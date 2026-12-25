package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/martinthommesen/openmsp/internal/id"
)

type CommandResult struct {
	Replayed   bool
	DeliveryID string
}

type DeliveryHandler func(ctx context.Context, tenantID string, payload []byte) error

type DeliveryOrder int

const (
	TenantOrder DeliveryOrder = iota
	Independent
)

// QueueDelivery returns a ready operation ID only for standalone writes.
// Within a command the ID is released at commit. The transaction
// lock orders enqueue commits per tenant, including competing grant/revoke
// operations that would otherwise acquire sequence numbers in reverse order.
func (s *Store) QueueDelivery(ctx context.Context, tenantID string, order DeliveryOrder, payload []byte) (string, error) {
	c, ok := ctx.Value(commandKey{}).(*commandTx)
	var opID string
	if ok {
		if c.store != s || c.delivering {
			return "", errors.New("invalid command delivery scope")
		}
		opID = c.operationID
	} else {
		opID = id.NewV7()
	}
	if !id.IsUUID(tenantID) {
		return "", errors.New("invalid delivery tenant")
	}
	err := s.WithTx(ctx, SessionContext{ScopeMode: "system_projector", WriteTenantID: tenantID}, func(tx pgx.Tx) error {
		return queueDeliveryTx(ctx, tx, opID, tenantID, order, payload)
	})
	if err != nil {
		return "", err
	}
	if ok {
		c.queued = true
		return "", nil
	}
	return opID, nil
}

func queueDeliveryTx(ctx context.Context, tx pgx.Tx, opID, tenantID string, order DeliveryOrder, payload []byte) error {
	key := tenantID
	if order == Independent {
		key = opID
	} else if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('delivery:'||$1::text,0))`, tenantID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO public.command_deliveries(operation_id,tenant_id,ordering_key,payload) VALUES($1,$2,$3,$4)`, opID, tenantID, key, payload)
	return err
}

// An assignment edit revokes access to one ticket. A directory deletion
// or membership removal can also affect watchers and nested groups that
// have no SQL reference to the ticket. Withhold shared grants until those
// changes finish. The requester still has access through ownership.
type PendingAssignments struct {
	Tickets   map[string]bool
	Directory bool
}

func (s *Store) PendingAssignmentChanges(ctx context.Context, tenant, actor string) (PendingAssignments, error) {
	var pending PendingAssignments
	err := s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT COALESCE(payload->>'ticket','')
    FROM public.command_deliveries
   WHERE tenant_id=$1 AND ordering_key=$1 AND (
         payload->>'action' IN ('purge_team','purge_sub_unit') OR
        (payload->>'action'='write_relationships' AND payload ? 'delete' AND
          (payload ? 'ticket' OR payload->'delete' @> jsonb_build_array(jsonb_build_object(
             'ResourceType','team','SubjectType','user','SubjectID',$2::text
          ))))
   )`, tenant, actor)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ticket string
			if err := rows.Scan(&ticket); err != nil {
				return err
			}
			if ticket == "" {
				pending.Directory = true
				continue
			}
			if pending.Tickets == nil {
				pending.Tickets = make(map[string]bool)
			}
			pending.Tickets[ticket] = true
		}
		return rows.Err()
	})
	return pending, err
}

// DeliverCommand completes the requested operation in each required order. A caller
// that loses its response can retry without reissuing the database mutation.
func (s *Store) DeliverCommand(ctx context.Context, providerID, operationID string, deliver DeliveryHandler) error {
	if operationID == "" {
		return nil
	}
	if !id.IsUUID(operationID) {
		return errors.New("invalid command operation ID")
	}
	return s.deliverPending(ctx, providerID, operationID, deliver)
}

// RecoverDeliveries retries interrupted commands with this provider’s handlers.
func (s *Store) RecoverDeliveries(ctx context.Context, providerID string, deliver DeliveryHandler) error {
	return s.deliverPending(ctx, providerID, "", deliver)
}

func (s *Store) deliverPending(ctx context.Context, providerID, operationID string, deliver DeliveryHandler) error {
	type boundary struct {
		tenantID, key string
		last          int64
	}
	if !id.IsUUID(providerID) {
		return errors.New("invalid delivery provider ID")
	}
	var groups []boundary
	sess := SessionContext{ScopeMode: "system_projector", ProviderID: providerID}
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
    SELECT d.tenant_id::text, d.ordering_key::text, max(d.id)
      FROM public.command_deliveries d
      JOIN public.tenants t ON t.id = d.tenant_id
     WHERE t.provider_id = $1 AND ($2::uuid IS NULL OR d.operation_id = $2)
     GROUP BY d.tenant_id, d.ordering_key ORDER BY min(d.id)`, providerID, nullableUUID(operationID))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b boundary
			if err := rows.Scan(&b.tenantID, &b.key, &b.last); err != nil {
				return err
			}
			groups = append(groups, b)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	var failures []error
	for _, b := range groups {
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			done := false
			err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
				// Lock the oldest request until the provider acknowledges it. Only
				// repeatable operations belong here as an acknowledgement can be lost.
				var seq int64
				var opID string
				var payload []byte
				err := tx.QueryRow(ctx, `
      SELECT id,operation_id::text,payload FROM public.command_deliveries
       WHERE tenant_id=$1 AND id<=$2 AND ordering_key=$3 ORDER BY id LIMIT 1 FOR UPDATE`, b.tenantID, b.last, b.key).Scan(&seq, &opID, &payload)
				if errors.Is(err, pgx.ErrNoRows) {
					done = true
					return nil
				}
				if err != nil {
					return err
				}
				deliveryCtx := context.WithValue(ctx, commandKey{}, &commandTx{store: s, tx: tx, session: sess, operationID: opID, delivering: true})
				if err := deliver(deliveryCtx, b.tenantID, payload); err != nil {
					return fmt.Errorf("deliver command request %d: %w", seq, err)
				}
				_, err = tx.Exec(ctx, `DELETE FROM public.command_deliveries WHERE id=$1`, seq)
				return err
			})
			if err != nil {
				failures = append(failures, err)
				break
			}
			if done {
				break
			}
		}
	}
	return errors.Join(failures...)
}

// RecordDeliveryToken binds the provider's consistency token to its receipt
// in the same transaction that acknowledges this delivery.
func (s *Store) RecordDeliveryToken(ctx context.Context, token string) error {
	c, ok := ctx.Value(commandKey{}).(*commandTx)
	if !ok || c.store != s || !c.delivering {
		return errors.New("consistency token outside command delivery")
	}
	_, err := c.tx.Exec(ctx, `UPDATE public.command_idempotency_ledger SET delivery_token=$2 WHERE operation_id=$1`, c.operationID, token)
	return err
}

func (s *Store) CommandDeliveryToken(ctx context.Context, op string) (string, error) {
	var token string
	err := s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COALESCE(delivery_token,'') FROM public.command_idempotency_ledger WHERE operation_id=$1`, op).Scan(&token)
	})
	return token, err
}
