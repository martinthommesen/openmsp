package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/martinthommesen/openmsp/internal/id"
)

// DispatchEvent holds the receipt lock until Temporal has answered. A competing
// dispatcher waits for commit or retries. A disconnected process leaves no
// committed reservation. The same event ID also identifies the Temporal RPC.
func (s *Store) DispatchEvent(ctx context.Context, tenantID, eventID, kind, workflowID string, send func(context.Context) (string, error)) (string, error) {
	if !id.IsUUID(tenantID) || eventID == "" || strings.TrimSpace(kind) == "" {
		return "", errors.New("missing Temporal event identity")
	}
	const actor = "system:temporal-bridge"
	method := "temporal:" + kind
	sess := SessionContext{ScopeMode: "system_projector", AuthorizedTenantIDs: []string{tenantID}, WriteTenantID: tenantID}
	var receipt struct {
		Workflow string `json:"workflow_id"`
		Run      string `json:"run_id"`
	}
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		raw, hit, op, err := ReserveOrReplayIdempotentCommandTx(ctx, tx, tenantID, actor, method, eventID, workflowID)
		if err != nil {
			return err
		}
		if hit {
			return json.Unmarshal(raw, &receipt)
		}
		receipt.Workflow = workflowID
		receipt.Run, err = send(ctx)
		if err != nil {
			return err
		}
		raw, err = json.Marshal(receipt)
		if err != nil {
			return err
		}
		// The stream can redeliver for seven days, beyond the RPC receipt TTL.
		if _, err := tx.Exec(ctx, `UPDATE public.command_idempotency_ledger SET expires_at=clock_timestamp()+interval '8 days' WHERE operation_id=$1`, op); err != nil {
			return err
		}
		return CompleteIdempotentCommandTx(ctx, tx, tenantID, actor, method, eventID, "COMPLETED", raw)
	})
	if err != nil {
		return "", err
	}
	return receipt.Run, nil
}
