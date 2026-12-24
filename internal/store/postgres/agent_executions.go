package postgres

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const agentExecutionColumns = `id::text,tenant_id::text,COALESCE(work_item_id::text, ''),
    temporal_workflow_id,temporal_run_id,effective_tier::text,tainted_untrusted_input,
    llm_provider_model,status,COALESCE(root_cause_tokenized_md,''),blast_radius_snapshot::text,
    created_at,completed_at`

func scanAgentExecution(row pgx.Row) (*v1.AgentExecution, error) {
	var ex v1.AgentExecution
	var tier, status string
	var createdAt time.Time
	var completedAt *time.Time
	if err := row.Scan(&ex.Id, &ex.TenantId, &ex.WorkItemId,
		&ex.TemporalWorkflowId, &ex.TemporalRunId, &tier,
		&ex.TaintedUntrustedInput, &ex.LlmProviderModel, &status,
		&ex.RootCauseTokenizedMd, &ex.BlastRadiusSnapshotJson,
		&createdAt, &completedAt); err != nil {
		return nil, err
	}
	ex.EffectiveTier = execution.ParseAutonomyTier(tier)
	ex.Status = FromSQLAgentExecStatus(status)
	ex.CreatedAt = timestamppb.New(createdAt)
	if completedAt != nil {
		ex.CompletedAt = timestamppb.New(*completedAt)
	}
	return &ex, nil
}

func (s *Store) CreateOrGetAgentExecution(ctx context.Context, sess SessionContext, ex *v1.AgentExecution) (*v1.AgentExecution, error) {
	execution.Prepare(ex)
	var out *v1.AgentExecution
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		out, err = scanAgentExecution(tx.QueryRow(ctx, `
   INSERT INTO public.agent_executions (
     id,tenant_id,work_item_id,temporal_workflow_id,temporal_run_id,
     effective_tier,tainted_untrusted_input,llm_provider_model,status,
     root_cause_tokenized_md,blast_radius_snapshot
   ) VALUES (
     $1::uuid,$2::uuid,NULLIF($3::text,'')::uuid,$4,$5,
     $6::autonomy_tier,$7,$8,$9,$10,$11::jsonb
   )
   ON CONFLICT (tenant_id,temporal_workflow_id,temporal_run_id) DO NOTHING
   RETURNING `+agentExecutionColumns, ex.Id, ex.TenantId, ex.WorkItemId, ex.TemporalWorkflowId, ex.TemporalRunId,
			execution.AutonomyTierName(ex.EffectiveTier), ex.TaintedUntrustedInput, ex.LlmProviderModel,
			ToSQLAgentExecStatus(ex.Status), nullableString(ex.RootCauseTokenizedMd), jsonOrEmptyObject(ex.BlastRadiusSnapshotJson)))
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// A separate statement sees a racing insert after ON CONFLICT waits for it.
		out, err = scanAgentExecution(tx.QueryRow(ctx, `SELECT `+agentExecutionColumns+`
   FROM public.agent_executions
   WHERE tenant_id=$1::uuid AND temporal_workflow_id=$2 AND temporal_run_id=$3`, ex.TenantId, ex.TemporalWorkflowId, ex.TemporalRunId))
		if err != nil {
			return err
		}
		return execution.CheckRun(out, ex)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) GetAgentExecution(ctx context.Context, sess SessionContext, tenantID, execID string) (*v1.AgentExecution, error) {
	var out *v1.AgentExecution
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		out, err = scanAgentExecution(tx.QueryRow(ctx, `SELECT `+agentExecutionColumns+`
   FROM public.agent_executions WHERE tenant_id=$1::uuid AND id=$2::uuid`, tenantID, execID))
		return err
	})
	return out, err
}

func (s *Store) ListAgentExecutions(ctx context.Context, sess SessionContext, tenantID, workItemID string) ([]*v1.AgentExecution, error) {
	var out []*v1.AgentExecution
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+agentExecutionColumns+`
   FROM public.agent_executions
   WHERE tenant_id=$1::uuid AND ($2::text='' OR work_item_id=NULLIF($2::text,'')::uuid)
   ORDER BY created_at DESC, id DESC`, tenantID, strings.TrimSpace(workItemID))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			ex, err := scanAgentExecution(rows)
			if err != nil {
				return err
			}
			out = append(out, ex)
		}
		return rows.Err()
	})
	return out, err
}

// LockRunningExecution serializes policy decisions with terminal trace frames
// and cancellation. Call inside the same command as the approval write.
func (s *Store) LockRunningExecution(ctx context.Context, sess SessionContext, tenantID, execID string) (*v1.AgentExecution, error) {
	var out *v1.AgentExecution
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		out, err = lockRunningExecutionTx(ctx, tx, tenantID, execID)
		return err
	})
	return out, err
}

func slidingHourUnits(ctx context.Context, tx pgx.Tx, tenant string, now time.Time) (int, error) {
	var total int
	err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(blast_units_charged), 0)
        FROM public.tier3_blast_budget_ledger
        WHERE tenant_id=$1 AND executed_at > $2`, tenant, now.Add(-time.Hour)).Scan(&total)
	return total, err
}

func (s *Store) SlidingHourUnits(ctx context.Context, sess SessionContext, tenant string, now time.Time) (int, error) {
	var used int
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		used, err = slidingHourUnits(ctx, tx, tenant, now)
		return err
	})
	return used, err
}

// ReserveBlastUnits rechecks the rolling budget under the tenant lock.
// The charge and command receipt must commit together.
func (s *Store) ReserveBlastUnits(ctx context.Context, sess SessionContext, tenant, run, target string, units, limit int, now time.Time) (bool, error) {
	if units <= 0 {
		return false, errors.New("a reservation requires positive blast units")
	}
	if limit <= 0 || units > limit {
		return false, nil
	}
	var accepted bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "tier3_blast:"+tenant); err != nil {
			return err
		}
		used, err := slidingHourUnits(ctx, tx, tenant, now)
		if err != nil {
			return err
		}
		if units > limit-used {
			return nil
		}
		_, err = tx.Exec(ctx, `INSERT INTO public.tier3_blast_budget_ledger
            (tenant_id,agent_execution_id,target_or_cfs_uri,blast_units_charged,executed_at)
            VALUES ($1,$2,$3,$4,$5)`, tenant, run, target, units, now)
		accepted = err == nil
		return err
	})
	return accepted, err
}

func lockRunningExecutionTx(ctx context.Context, tx pgx.Tx, tenantID, execID string) (*v1.AgentExecution, error) {
	out, err := scanAgentExecution(tx.QueryRow(ctx, `SELECT `+agentExecutionColumns+`
            FROM public.agent_executions WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenantID, execID))
	if err != nil {
		return nil, err
	}
	if out.CompletedAt != nil || execution.IsTerminal(out.Status) {
		return nil, execution.ErrAlreadyFinished
	}
	return out, nil
}
