package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

var ErrReceiptRedacted = errors.New("the command completed, but its response has been removed for privacy. Check the current record before making another change")

type Command struct {
	TenantID      string
	ActorID       string
	Method        string
	Key           string
	RequestSHA256 string
}

type commandKey struct{}

// A command is synchronous. Its context must be passed through every store
// call and must never be retained by a goroutine or an external dispatcher.
type commandTx struct {
	store       *Store
	tx          pgx.Tx
	session     SessionContext
	operationID string
	queued      bool
	delivering  bool
}

// Each operation gets its own RLS scope. A savepoint rolls back the local
// settings as well as the write on failure. On success restore the caller's
// scope before returning to the enclosing command.
func (c *commandTx) scoped(ctx context.Context, sess SessionContext, fn func(pgx.Tx) error) error {
	child, err := c.tx.Begin(ctx)
	if err != nil {
		return err
	}
	defer child.Rollback(context.WithoutCancel(ctx))
	parent, prior := c.tx, c.session
	c.tx, c.session = child, sess
	defer func() { c.tx, c.session = parent, prior }()
	if err := applySession(ctx, child, sess); err != nil {
		return err
	}
	if err := fn(child); err != nil {
		return err
	}
	if err := applySession(ctx, child, prior); err != nil {
		return err
	}
	return child.Commit(ctx)
}

// WithDeliveries commits protocol writes that have no client idempotency key
// with their audit and delivery requests. Never persist a directory response.
func (s *Store) WithDeliveries(ctx context.Context, sess SessionContext, fn func(context.Context) error) (string, error) {
	if _, nested := ctx.Value(commandKey{}).(*commandTx); nested {
		return "", errors.New("cannot start a second delivery scope within a command")
	}
	var ready string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		c := &commandTx{store: s, tx: tx, session: sess, operationID: id.NewV7()}
		if err := fn(context.WithValue(ctx, commandKey{}, c)); err != nil {
			return err
		}
		if c.queued {
			ready = c.operationID
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return ready, nil
}

// ExecuteCommand makes the replay bytes visible at the same commit as the
// domain writes. An interrupted commit can be retried with the same key.
func (s *Store) ExecuteCommand(ctx context.Context, sess SessionContext, command Command, mutate func(context.Context) (proto.Message, error), out proto.Message) (CommandResult, error) {
	var result CommandResult
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		raw, hit, operationID, err := ReserveOrReplayIdempotentCommandTx(ctx, tx, command.TenantID, command.ActorID, command.Method, command.Key, command.RequestSHA256)
		if err != nil {
			return err
		}
		result.Replayed = hit
		if hit {
			result.DeliveryID = operationID
		} else {
			c := &commandTx{store: s, tx: tx, session: sess, operationID: operationID}
			msg, err := mutate(context.WithValue(ctx, commandKey{}, c))
			if err != nil {
				return err
			}
			if msg == nil || !msg.ProtoReflect().IsValid() {
				return errors.New("command returned an empty response")
			}
			if c.queued {
				result.DeliveryID = operationID
			}
			raw, err = proto.Marshal(msg)
			if err != nil {
				return fmt.Errorf("encode %s response: %w", command.Method, err)
			}
			if err := CompleteIdempotentCommandTx(ctx, tx, command.TenantID, command.ActorID, command.Method, command.Key, "COMPLETED", raw); err != nil {
				return err
			}
		}
		if err := proto.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode %s response: %w", command.Method, err)
		}
		return nil
	})
	if err != nil {
		return CommandResult{}, err
	}
	return result, nil
}

func normalizeIdempotencyActor(actorID string) string {
	trimmed := strings.TrimSpace(actorID)
	if trimmed == "" {
		return "anonymous"
	}
	return trimmed
}

// ReserveOrReplayIdempotentCommandTx assigns a stable ID to the request
// while the owning transaction holds its command ledger row.
func ReserveOrReplayIdempotentCommandTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, actorID, rpcMethod, idempotencyKey, requestSHA256 string,
) (cachedResponse []byte, replayed bool, operationID string, err error) {
	key := strings.TrimSpace(idempotencyKey)
	if key == "" {
		return nil, false, id.NewV7(), nil
	}
	normActor := normalizeIdempotencyActor(actorID)
	normMethod := strings.TrimSpace(rpcMethod)
	normSHA := strings.TrimSpace(requestSHA256)

	// Evict any expired row for this exact key first.
	if _, dErr := tx.Exec(ctx, `
		DELETE FROM public.command_idempotency_ledger
		 WHERE tenant_id = $1::UUID
		   AND actor_id = $2
		   AND rpc_method = $3
		   AND idempotency_key = $4
		   AND expires_at <= now() AND status_code IN ('COMPLETED','REDACTED')
           AND NOT EXISTS (SELECT 1 FROM public.command_deliveries d
                            WHERE d.operation_id=command_idempotency_ledger.operation_id)
	`, tenantID, normActor, normMethod, key); dErr != nil {
		return nil, false, "", dErr
	}

	insErr := tx.QueryRow(ctx, `
		INSERT INTO public.command_idempotency_ledger (
			tenant_id, actor_id, rpc_method, idempotency_key, request_sha256, status_code
		) VALUES ($1::UUID, $2, $3, $4, $5, 'PENDING')
		ON CONFLICT (tenant_id, actor_id, rpc_method, idempotency_key) DO NOTHING
		RETURNING operation_id::text
	`, tenantID, normActor, normMethod, key, normSHA).Scan(&operationID)
	if insErr == nil {
		return nil, false, operationID, nil
	}
	if !errors.Is(insErr, pgx.ErrNoRows) {
		return nil, false, "", insErr
	}

	var storedSHA, storedStatus string
	var storedResp []byte
	if qErr := tx.QueryRow(ctx, `
		SELECT request_sha256, status_code, response_bytes,operation_id::text
		  FROM public.command_idempotency_ledger
		 WHERE tenant_id = $1::UUID
		   AND actor_id = $2
		   AND rpc_method = $3
		   AND idempotency_key = $4
		 FOR UPDATE
	`, tenantID, normActor, normMethod, key).Scan(&storedSHA, &storedStatus, &storedResp, &operationID); qErr != nil {
		return nil, false, "", qErr
	}
	if normSHA != "" && storedSHA != "" && storedSHA != normSHA {
		return nil, false, "", fmt.Errorf("%w: key %q for %s", ErrIdempotencyConflict, key, normMethod)
	}
	if storedStatus == "REDACTED" {
		return nil, false, "", ErrReceiptRedacted
	}
	if strings.EqualFold(storedStatus, "COMPLETED") {
		return storedResp, true, operationID, nil
	}
	return nil, false, "", fmt.Errorf("%w: key %q for %s", ErrIdempotencyInFlight, key, normMethod)
}

// CompleteIdempotentCommandTx finalizes a reserved `command_idempotency_ledger` row with the
// exact serialized response inside the same ACID transaction as the mutation (`B01`).
func CompleteIdempotentCommandTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, actorID, rpcMethod, idempotencyKey, statusCode string,
	responseBytes []byte,
) error {
	key := strings.TrimSpace(idempotencyKey)
	if key == "" {
		return nil
	}
	if strings.TrimSpace(statusCode) == "" {
		statusCode = "COMPLETED"
	}
	tag, err := tx.Exec(ctx, `
		UPDATE public.command_idempotency_ledger
		   SET status_code = $5,
		       response_bytes = $6,
		       updated_at = now()
		 WHERE tenant_id = $1::UUID
		   AND actor_id = $2
		   AND rpc_method = $3
		   AND idempotency_key = $4 AND status_code='PENDING'
	`, tenantID, normalizeIdempotencyActor(actorID), strings.TrimSpace(rpcMethod), key, statusCode, responseBytes)
	if err == nil && tag.RowsAffected() != 1 {
		return errors.New("command lost its reservation")
	}
	return err
}
