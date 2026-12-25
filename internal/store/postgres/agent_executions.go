package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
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
		var constraint *pgconn.PgError
		if errors.As(err, &constraint) && constraint.Code == "23503" && constraint.ConstraintName == "agent_executions_tenant_id_work_item_id_fkey" {
			return pgx.ErrNoRows
		}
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

func (s *Store) ListAgentExecutions(ctx context.Context, sess SessionContext, tenantID, workItemID string, w EventWindow) ([]*v1.AgentExecution, int64, error) {
	var out []*v1.AgentExecution
	var total int64
	err := s.WithTxOptions(ctx, sess, w.readOptions(), func(tx pgx.Tx) error {
		const from = ` FROM public.agent_executions
        WHERE tenant_id=$1::uuid AND ($2::uuid IS NULL OR work_item_id=$2::uuid)`
		ticket := nullableString(workItemID)
		if w.IncludeTotal {
			if err := tx.QueryRow(ctx, `SELECT count(*)`+from, tenantID, ticket).Scan(&total); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `SELECT `+agentExecutionColumns+from+`
        AND ($3::timestamptz IS NULL OR (created_at,id)<($3,$4::uuid))
        ORDER BY created_at DESC,id DESC OFFSET $5 LIMIT NULLIF($6::int,0)`,
			tenantID, ticket, w.Before, nullableString(w.BeforeID), w.Offset, w.Limit)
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
	return out, total, err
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

// CancelAgentExecutionAtomic stops queued and leased tasks, expires pending
// approvals, seals the audit and queues cancellation of the recorded Temporal run.
func (s *Store) CancelAgentExecutionAtomic(
	ctx context.Context,
	sess SessionContext,
	tenantID, execID string,
	auditIn *AuditAppendInput,
) (*v1.AgentExecution, *audit.Entry, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, nil, err
	}
	var sealed *audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		// Trace completion and cancellation must observe the same locked status.
		var wfID, runID, status string
		var completed bool
		if err := tx.QueryRow(ctx, `SELECT COALESCE(temporal_workflow_id,''),COALESCE(temporal_run_id,''),status,completed_at IS NOT NULL
        FROM public.agent_executions WHERE tenant_id=$1::UUID AND id=$2::UUID FOR UPDATE`, tenantID, execID).Scan(&wfID, &runID, &status, &completed); err != nil {
			return err
		}
		if completed || execution.IsTerminal(FromSQLAgentExecStatus(status)) {
			return execution.ErrAlreadyFinished
		}
		if _, err := tx.Exec(ctx, `UPDATE public.agent_executions SET status='cancelled',completed_at=now()
      WHERE tenant_id=$1::UUID AND id=$2::UUID`, tenantID, execID); err != nil {
			return err
		}
		if _, gErr := tx.Exec(ctx, `SELECT set_config('app.current_scope_mode', 'system_projector', true)`); gErr != nil {
			return gErr
		}
		if _, eErr := tx.Exec(ctx, `
			UPDATE public.edge_tasks
			   SET status = 'cancelled', completed_at = now()
			 WHERE tenant_id = $1::UUID
			   AND agent_execution_id = $2::UUID
			   AND status IN ('queued', 'leased')
		`, tenantID, execID); eErr != nil {
			return eErr
		}
		if err := expireExecutionApprovalsTx(ctx, tx, tenantID, execID); err != nil {
			return err
		}
		if strings.TrimSpace(wfID) != "" {
			cancelJSON, _ := json.Marshal(map[string]any{
				"dispatchKind": "cancel_workflow",
				"tenantId":     tenantID,
				"workflowId":   strings.TrimSpace(wfID),
				"runId":        strings.TrimSpace(runID),
			})
			if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
				TenantID:      tenantID,
				NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", tenantID),
				Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
				EntityType:    "temporal_dispatch",
				EntityID:      strings.TrimSpace(wfID),
				EntityVersion: 1,
				Operation:     "signal_workflow",
				PayloadJSON:   cancelJSON,
				CEType:        "io.openmsp.v1.temporal.cancel_workflow",
			}); wErr != nil {
				return wErr
			}
		}
		if preAudit != nil {
			e, cErr := s.commitChainBoundAuditTx(ctx, tx, preAudit)
			if cErr != nil {
				return cErr
			}
			sealed = &e
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	ex, err := s.GetAgentExecution(ctx, sess, tenantID, execID)
	return ex, sealed, err
}
