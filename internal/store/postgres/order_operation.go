package postgres

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
)

func (s *Store) AdvanceServiceOrderOperation(ctx context.Context, sess SessionContext, r *v1.AdvanceServiceOrderOperationRequest) (*v1.AdvanceServiceOrderOperationResponse, []graph.AppliedAssertion, error) {
	var out *v1.AdvanceServiceOrderOperationResponse
	var records []graph.AppliedAssertion
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var orderState, requester string
		if err := tx.QueryRow(ctx, "SELECT lifecycle_state,requester_pseudonym_id::text FROM public.work_items WHERE tenant_id=$1 AND id=$2 AND kind='service_order' FOR UPDATE", r.TenantId, r.OrderWorkItemId).Scan(&orderState, &requester); err != nil {
			return err
		}
		ex, err := scanAgentExecution(tx.QueryRow(ctx, "SELECT "+agentExecutionColumns+" FROM public.agent_executions WHERE tenant_id=$1 AND id=$2 FOR UPDATE", r.TenantId, r.AgentExecutionId))
		if err != nil {
			return err
		}
		key := []any{r.TenantId, r.OrderWorkItemId, r.ItemCode}
		item, _, err := scanOrderItem(tx.QueryRow(ctx, "SELECT "+orderItemColumns+" FROM public.service_order_items WHERE tenant_id=$1 AND order_work_item_id=$2 AND item_code=$3 FOR UPDATE", key...))
		if err != nil {
			return err
		}
		op, err := readOrderOperation(ctx, tx, r.TenantId, r.OrderWorkItemId, item, true)
		if err != nil {
			return err
		}
		op.Requester = requester
		previous := func(itemID string) (serviceorder.Operation, error) {
			prev, orderID, err := scanOrderItem(tx.QueryRow(ctx, "SELECT "+orderItemColumns+" FROM public.service_order_items WHERE tenant_id=$1 AND id=$2", r.TenantId, itemID))
			if err != nil {
				return serviceorder.Operation{}, err
			}
			return readOrderOperation(ctx, tx, r.TenantId, orderID, prev, false)
		}
		if err := op.Authorize(r, ex, FromSQLLifecycleState(orderState)); err != nil {
			return err
		}
		now := time.Now().UTC()
		load := func() (graph.NodeSnapshot, bool, error) {
			if err := holdAliasesTx(ctx, tx, r.TenantId); err != nil {
				return graph.NodeSnapshot{}, false, err
			}
			target := item.TargetCfsUri
			resolved, err := resolveAliasURITx(ctx, tx, r.TenantId, target)
			if err != nil {
				return graph.NodeSnapshot{}, false, err
			}
			if resolved != target {
				return graph.NodeSnapshot{}, false, execution.ErrStaleOperation
			}
			if err := lockGraphSnapshotKeyTx(ctx, tx, r.TenantId, snapshotKeySHA256(false, target, "", "", "")); err != nil {
				return graph.NodeSnapshot{}, false, err
			}
			if !r.Compensate && r.Command == serviceorder.Reserve {
				// Re-read after acquiring the per-target advisory lock. Another
				// transaction may have just reserved it without publishing yet.
				if err := checkOrderTarget(ctx, tx, r, target); err != nil {
					return graph.NodeSnapshot{}, false, err
				}
			}
			return getGraphNodeTx(ctx, tx, r.TenantId, target)
		}
		var change *graph.Assertion
		out, change, err = op.Advance(r, load, previous, now)
		if err != nil {
			return err
		}
		if r.Command == serviceorder.Inspect {
			return nil
		}
		if out.Admitted {
			if err := lockBindingVersion(ctx, tx, r.TenantId, op.Plan.BindingID, op.Plan.BindingVersion); err != nil {
				return err
			}
		}
		if change != nil {
			records, err = applyGraphAssertionsTx(ctx, tx, sess, []graph.Assertion{*change})
			if err != nil {
				return err
			}
		}
		journal, err := json.Marshal(op.Journal)
		if err != nil {
			return err
		}
		ct, err := tx.Exec(ctx, "UPDATE public.service_order_operations SET journal=$4::jsonb,updated_at=now() WHERE tenant_id=$1 AND order_work_item_id=$2 AND item_code=$3", append(key, journal)...)
		if err != nil {
			return err
		}
		if ct.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		return nil
	})
	return out, records, err
}

func checkOrderTarget(ctx context.Context, tx pgx.Tx, r *v1.AdvanceServiceOrderOperationRequest, target string) error {
	rows, err := tx.Query(ctx, `SELECT w.lifecycle_state, op.journal
		FROM public.service_order_items i
		JOIN public.service_order_operations op USING(tenant_id, order_work_item_id, item_code)
		JOIN public.work_items w ON i.tenant_id=w.tenant_id AND i.order_work_item_id=w.id
		WHERE i.tenant_id=$1 AND i.target_cfs_uri=$2 AND w.id<>$3
		  AND w.lifecycle_state NOT IN ('completed','cancelled')`, r.TenantId, target, r.OrderWorkItemId)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var state string
		var j serviceorder.Journal
		if err := rows.Scan(&state, &j); err != nil {
			return err
		}
		if j.HoldsTarget(FromSQLLifecycleState(state)) {
			return execution.ErrStaleOperation
		}
	}
	return rows.Err()
}

func readOrderOperation(ctx context.Context, tx pgx.Tx, tenant, orderID string, item *v1.ServiceOrderItem, lock bool) (serviceorder.Operation, error) {
	op := serviceorder.Operation{Item: item}
	query := "SELECT plan,journal FROM public.service_order_operations WHERE tenant_id=$1 AND order_work_item_id=$2 AND item_code=$3"
	if lock {
		query += " FOR UPDATE"
	}
	err := tx.QueryRow(ctx, query, tenant, orderID, item.ItemCode).Scan(&op.Plan, &op.Journal)
	return op, err
}
