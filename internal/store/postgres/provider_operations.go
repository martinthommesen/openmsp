package postgres

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
)

// Serialize against cancellation and binding edits. No database transaction
// remains open while a worker talks to a provider.
func (s *Store) ReserveProviderOperation(ctx context.Context, sess SessionContext, req *v1.ReserveProviderOperationRequest, proposed execution.ProviderOperation) (*v1.ReserveProviderOperationResponse, error) {
	var response *v1.ReserveProviderOperationResponse
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var status, workItem string
		var finished bool
		err := tx.QueryRow(ctx, `
     SELECT status,completed_at IS NOT NULL,COALESCE(work_item_id::text,'')
       FROM public.agent_executions WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
			req.TenantId, req.AgentExecutionId).Scan(&status, &finished, &workItem)
		if err != nil {
			return err
		}
		if finished || execution.IsTerminal(FromSQLAgentExecStatus(status)) {
			return execution.ErrAlreadyFinished
		}
		if !strings.EqualFold(workItem, req.WorkItemId) {
			return execution.ErrStaleOperation
		}
		var version int64
		err = tx.QueryRow(ctx, `SELECT version FROM public.connector_bindings
    WHERE tenant_id=$1 AND id=$2 AND enabled AND execution_plane='cloud_shared' FOR SHARE`,
			req.TenantId, req.ConnectorBindingId).Scan(&version)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && version != req.ConnectorBindingVersion {
			return execution.ErrStaleOperation
		}
		if err != nil {
			return err
		}
		op, err := lockProviderOperation(ctx, tx, req.TenantId, req.AgentExecutionId)
		if errors.Is(err, pgx.ErrNoRows) {
			op = proposed
			_, err = tx.Exec(ctx, `
   INSERT INTO public.provider_operations
    (tenant_id,agent_execution_id,operation_id,attempt_id,operation_name,connector_binding_id,connector_binding_version,intent_digest)
   VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
				req.TenantId, req.AgentExecutionId, op.ID, op.AttemptID, req.OperationName, req.ConnectorBindingId, req.ConnectorBindingVersion, op.Digest)
		}
		if err != nil {
			return err
		}
		response, err = op.Reservation(proposed)
		return err
	})
	return response, err
}

func lockProviderOperation(ctx context.Context, tx pgx.Tx, tenantID, executionID string) (execution.ProviderOperation, error) {
	var op execution.ProviderOperation
	err := tx.QueryRow(ctx, `SELECT operation_id::text,attempt_id::text,intent_digest,COALESCE(provider_output,'')
    FROM public.provider_operations WHERE tenant_id=$1 AND agent_execution_id=$2 FOR UPDATE`, tenantID, executionID).Scan(&op.ID, &op.AttemptID, &op.Digest, &op.Output)
	return op, err
}

// Keep evidence even when cancellation raced a write already on the wire.
func (s *Store) RecordProviderOutcome(ctx context.Context, sess SessionContext, tenantID, execID, operationID, output string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		op, err := lockProviderOperation(ctx, tx, tenantID, execID)
		if err != nil {
			return err
		}
		recorded := op.Output != ""
		if err := op.Record(operationID, output); err != nil {
			return err
		}
		if recorded {
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE public.provider_operations SET provider_output=$3,recorded_at=now()
    WHERE tenant_id=$1 AND agent_execution_id=$2`, tenantID, execID, op.Output)
		return err
	})
}
