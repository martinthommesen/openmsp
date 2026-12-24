package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
)

func (s *Store) EnqueueEdgeTask(ctx context.Context, sess SessionContext, task execution.EdgeTask) (string, error) {
	var effectiveID string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		effectiveID, err = EnqueueEdgeTaskTx(ctx, tx, task)
		return err
	})
	return effectiveID, err
}

// Check the pinned binding again on renewal. A disabled connector or a new
// binding revision invalidates a queued command even if its token is current.
func edgeBindingCurrent(ctx context.Context, tx pgx.Tx, tenant, zone string, env *v1.EdgeTaskEnvelope) (bool, error) {
	var current bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
     SELECT 1 FROM public.connector_bindings b JOIN public.tenants t ON t.id=b.tenant_id
      WHERE t.id=$1 AND t.status='active' AND b.id=$2 AND b.version=$3
        AND b.enabled AND b.execution_plane='private_edge' AND b.edge_zone=$4
      FOR SHARE OF b)`, tenant, env.ConnectorBindingId, env.ConnectorBindingVersion, zone).Scan(&current)
	return current, err
}

func EnqueueEdgeTaskTx(ctx context.Context, tx pgx.Tx, t execution.EdgeTask) (string, error) {
	if err := t.Validate(time.Now().UTC()); err != nil {
		return "", err
	}
	if _, err := lockRunningExecutionTx(ctx, tx, t.TenantID, t.AgentExecutionID); err != nil {
		return "", err
	}
	if current, err := edgeBindingCurrent(ctx, tx, t.TenantID, t.EdgeZone, t.Envelope); err != nil {
		return "", err
	} else if !current {
		return "", execution.ErrStaleOperation
	}
	raw, err := protoJSONMarshal.Marshal(t.Envelope)
	if err != nil {
		return "", err
	}
	var taskID string
	err = tx.QueryRow(ctx, `
     INSERT INTO public.edge_tasks (tenant_id, raw_token_id, edge_zone, agent_execution_id, mcp_tool_name,
             mutation_class, idempotency_key, envelope_json, expire_execution_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)
     ON CONFLICT DO NOTHING RETURNING raw_token_id`, t.TenantID, t.RawTokenID, t.EdgeZone, t.AgentExecutionID, t.Envelope.McpToolName,
		t.MutationClass, t.Envelope.IdempotencyKey, raw, t.Envelope.ExpireExecutionAt.AsTime()).Scan(&taskID)
	if !errors.Is(err, pgx.ErrNoRows) {
		return taskID, err
	}

	// Both the grant-derived task ID and the caller's idempotency key must
	// identify the same action. A conflict can involve two different rows.
	rows, err := tx.Query(ctx, `SELECT raw_token_id,edge_zone,agent_execution_id::text,mutation_class,envelope_json
   FROM public.edge_tasks WHERE tenant_id=$1 AND (raw_token_id=$2 OR idempotency_key=$3) FOR SHARE`,
		t.TenantID, t.RawTokenID, t.Envelope.IdempotencyKey)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		old := execution.EdgeTask{TenantID: t.TenantID, Envelope: &v1.EdgeTaskEnvelope{}}
		if err := rows.Scan(&old.RawTokenID, &old.EdgeZone, &old.AgentExecutionID, &old.MutationClass, &raw); err != nil {
			return "", err
		}
		if err := protoJSONUnmarshal.Unmarshal(raw, old.Envelope); err != nil {
			return "", err
		}
		if taskID != "" || !t.SameAction(old) {
			return "", ErrIdempotencyConflict
		}
		taskID = old.RawTokenID
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if taskID == "" {
		return "", ErrIdempotencyConflict
	}
	return taskID, nil
}

type EdgeSealer func(id string, epoch uint64) ([]byte, error)

func (s *Store) PollEdgeTask(ctx context.Context, sess SessionContext, tenant, zone string, seal EdgeSealer) (*v1.EdgeTaskEnvelope, error) {
	var out *v1.EdgeTaskEnvelope
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := expireEdgeTasksTx(ctx, tx, tenant, zone); err != nil {
			return err
		}
		var rawID string
		var raw []byte
		var epoch uint64
		// Only reads can be retried after a lease lapses. Use the database
		// clock across replicas and never persist the worker's sealed token.
		err := tx.QueryRow(ctx, `
   WITH candidate AS (
    SELECT raw_token_id FROM public.edge_tasks
      WHERE tenant_id=$1 AND edge_zone=$2 AND expire_execution_at>statement_timestamp()
        AND (status='queued' OR (status='leased' AND mutation_class='read_only' AND leased_until<=statement_timestamp()))
      ORDER BY created_at,raw_token_id LIMIT 1 FOR UPDATE SKIP LOCKED
   )
   UPDATE public.edge_tasks q
      SET status='leased',lease_epoch=lease_epoch+1,last_heartbeat_at=statement_timestamp(),
          leased_until=LEAST(expire_execution_at,statement_timestamp()+$3::interval)
     FROM candidate c WHERE q.tenant_id=$1 AND q.raw_token_id=c.raw_token_id
   RETURNING q.raw_token_id,q.envelope_json,q.lease_epoch`, tenant, zone, execution.EdgeLeaseDuration).Scan(&rawID, &raw, &epoch)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		env := &v1.EdgeTaskEnvelope{}
		if err := protoJSONUnmarshal.Unmarshal(raw, env); err != nil {
			return err
		}
		token, err := seal(rawID, epoch)
		if err != nil {
			return err
		}
		env.AeadSealedTaskToken = token
		out = env
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

type edgeAttempt struct {
	lease             execution.EdgeLease
	signal            dispatch.EdgeCompletionSignalPayload
	workflowID, runID string
	linked            bool
	finished          bool
	input             []byte
}

// Match the cancellation lock order, execution before task. Read the clock
// only after both rows are locked so wait time counts against the lease.
func lockEdgeAttempt(ctx context.Context, tx pgx.Tx, tenant, zone, rawID string) (edgeAttempt, error) {
	a := edgeAttempt{signal: dispatch.EdgeCompletionSignalPayload{TenantID: tenant, EdgeZone: zone, RawTaskTokenID: rawID}}
	var status string
	err := tx.QueryRow(ctx, `
    SELECT id::text,temporal_workflow_id,temporal_run_id,work_item_id IS NOT NULL,
           status,completed_at IS NOT NULL
      FROM public.agent_executions WHERE tenant_id=$1 AND id=(
        SELECT agent_execution_id FROM public.edge_tasks
        WHERE tenant_id=$1 AND edge_zone=$2 AND raw_token_id=$3)
    FOR UPDATE`, tenant, zone, rawID).Scan(&a.signal.AgentExecutionID, &a.workflowID, &a.runID, &a.linked, &status, &a.finished)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, execution.ErrEdgeNotFound
	}
	if err != nil {
		return a, err
	}
	a.finished = a.finished || execution.IsTerminal(FromSQLAgentExecStatus(status))
	var until *time.Time
	err = tx.QueryRow(ctx, `SELECT mcp_tool_name,status,lease_epoch,leased_until,expire_execution_at,envelope_json
    FROM public.edge_tasks WHERE tenant_id=$1 AND edge_zone=$2 AND raw_token_id=$3 AND agent_execution_id=$4 FOR UPDATE`,
		tenant, zone, rawID, a.signal.AgentExecutionID).Scan(&a.signal.MCPToolName, &a.lease.Status, &a.lease.Epoch, &until, &a.lease.ExpiresAt, &a.input)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, execution.ErrEdgeNotFound
	}
	if until != nil {
		a.lease.Until = *until
	}
	return a, err
}

func (s *Store) HeartbeatEdgeTask(ctx context.Context, sess SessionContext, tenant, zone, rawID string, epoch uint64) (time.Time, error) {
	var until time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		a, err := lockEdgeAttempt(ctx, tx, tenant, zone, rawID)
		if err != nil {
			return err
		}
		if a.finished || a.lease.Terminal() {
			return nil
		}
		var env v1.EdgeTaskEnvelope
		if err := protoJSONUnmarshal.Unmarshal(a.input, &env); err != nil {
			return err
		}
		current, err := edgeBindingCurrent(ctx, tx, tenant, zone, &env)
		if err != nil || !current {
			return err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		if a.lease.Check(epoch, now) != nil {
			return nil
		}
		until = a.lease.Deadline(now)
		_, err = tx.Exec(ctx, `UPDATE public.edge_tasks SET leased_until=$3,last_heartbeat_at=$4 WHERE tenant_id=$1 AND raw_token_id=$2`, tenant, rawID, until, now)
		return err
	})
	return until, err
}

func (a edgeAttempt) report(ctx context.Context, tx pgx.Tx, result execution.EdgeResult) error {
	signal := a.signal
	signal.EdgeResult = result
	frame := execution.EdgeReport(signal.EdgeZone, signal.MCPToolName, result.Status, result.Succeeded, a.linked)
	if _, err := appendAgentTraceFramesTx(ctx, tx, signal.TenantID, signal.AgentExecutionID, []*v1.AgentTraceFrame{frame}, ""); err != nil {
		return err
	}
	msg := signal.Envelope(a.workflowID, a.runID)
	if msg.WorkflowID == "" {
		return nil
	}
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = EmitWALRelayEventTx(ctx, tx, WALEventInput{
		TenantID: signal.TenantID, NATSSubject: "openmsp." + signal.TenantID + ".temporal",
		Visibility: v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL, EntityType: "temporal_dispatch",
		EntityID: msg.WorkflowID, EntityVersion: 1, Operation: "signal_workflow", PayloadJSON: raw,
		CEType: "io.openmsp.v1.temporal.signal_workflow",
	})
	return err
}

func (s *Store) CompleteEdgeTask(ctx context.Context, sess SessionContext, tenant, zone, rawID string, epoch uint64, result execution.EdgeResult, auditIn *AuditAppendInput) error {
	pre, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return err
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		a, err := lockEdgeAttempt(ctx, tx, tenant, zone, rawID)
		if err != nil {
			return err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			return err
		}
		if err := a.lease.Check(epoch, now); err != nil {
			return err
		}
		if a.finished {
			return execution.ErrEdgeInactive
		}
		if _, err := tx.Exec(ctx, `UPDATE public.edge_tasks SET status='completed',completed_at=$3,last_heartbeat_at=$3
   WHERE tenant_id=$1 AND raw_token_id=$2`, tenant, rawID, now); err != nil {
			return err
		}
		if err := a.report(ctx, tx, result); err != nil {
			return err
		}
		if pre != nil {
			_, err = s.commitChainBoundAuditTx(ctx, tx, pre)
		}
		return err
	})
}

// Keep a disappearing zone from stranding an execution. The same bounded
// sweep runs during polling and on a timer, including when all workers stop.
func (s *Store) ReapEdgeTasks(ctx context.Context, sess SessionContext) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := expireEdgeTasksTx(ctx, tx, "", ""); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
     DELETE FROM public.edge_tasks WHERE (tenant_id,raw_token_id) IN (
       SELECT tenant_id,raw_token_id FROM public.edge_tasks
       WHERE status IN ('completed','cancelled','failed')
         AND completed_at<statement_timestamp()-$1::interval
       ORDER BY completed_at LIMIT 500 FOR UPDATE SKIP LOCKED
     )`, execution.EdgeRetention)
		return err
	})
}

func expireEdgeTasksTx(ctx context.Context, tx pgx.Tx, tenant, zone string) error {
	rows, err := tx.Query(ctx, `
    WITH due AS (
     SELECT q.tenant_id,q.raw_token_id,e.temporal_workflow_id,e.temporal_run_id,e.work_item_id,
            CASE WHEN q.status='leased' AND q.mutation_class<>'read_only' THEN 'failed' ELSE 'cancelled' END AS outcome
     FROM public.edge_tasks q JOIN public.agent_executions e
       ON e.tenant_id=q.tenant_id AND e.id=q.agent_execution_id
     WHERE ($1::uuid IS NULL OR q.tenant_id=$1) AND ($2::text='' OR q.edge_zone=$2)
       AND q.status IN ('queued','leased')
       AND (q.expire_execution_at<=statement_timestamp() OR
            (q.status='leased' AND q.mutation_class<>'read_only' AND q.leased_until<=statement_timestamp()))
     ORDER BY q.expire_execution_at,q.tenant_id,q.raw_token_id LIMIT 100 FOR UPDATE OF e,q SKIP LOCKED
    )
    UPDATE public.edge_tasks q SET status=d.outcome,completed_at=statement_timestamp()
      FROM due d WHERE q.tenant_id=d.tenant_id AND q.raw_token_id=d.raw_token_id
    RETURNING q.tenant_id::text,q.raw_token_id,q.edge_zone,q.agent_execution_id::text,q.mcp_tool_name,q.status,
              d.temporal_workflow_id,d.temporal_run_id,d.work_item_id IS NOT NULL`, nullableUUID(tenant), zone)
	if err != nil {
		return err
	}
	batch, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (edgeAttempt, error) {
		var a edgeAttempt
		err := row.Scan(&a.signal.TenantID, &a.signal.RawTaskTokenID, &a.signal.EdgeZone, &a.signal.AgentExecutionID,
			&a.signal.MCPToolName, &a.lease.Status, &a.workflowID, &a.runID, &a.linked)
		return a, err
	})
	if err != nil {
		return err
	}
	for _, a := range batch {
		if err := a.report(ctx, tx, execution.EdgeTimeout(a.lease.Status)); err != nil {
			return err
		}
	}
	return nil
}
