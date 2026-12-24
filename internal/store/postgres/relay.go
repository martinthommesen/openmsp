package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// WALRelayOutboxRow represents a committed row from `public.wal_relay_events` used during
// failover / missing-slot outbox catch-up reconciliation.
type WALRelayOutboxRow struct {
	Position           int64
	EventID            string
	TenantID           string
	NATSSubject        string
	Visibility         string
	PreviousVisibility string
	EntityType         string
	EntityID           string
	EntityVersion      int64
	Operation          string
	TokenizedPayload   []byte
	CEType             string
	TraceID            string
	CreatedAt          time.Time
}

// ListPendingDeliveries returns a bounded page from the durable commit order.
// The high-water mark prevents live writes from starving slot recovery.
func (s *Store) ListPendingDeliveries(ctx context.Context, after, through int64, limit int) ([]WALRelayOutboxRow, error) {
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	var out []WALRelayOutboxRow
	err := s.WithTxOptions(ctx, SessionContext{ScopeMode: "system_projector"}, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT p.position, e.event_id::TEXT,
			       tenant_id::TEXT,
			       nats_subject,
			       visibility::TEXT,
			       COALESCE(previous_visibility::TEXT, ''),
			       entity_type,
			       entity_id,
			       entity_version,
			       operation,
			       tokenized_payload,
			       ce_type,
			       COALESCE(trace_id, ''),
			       e.created_at
			  FROM public.wal_relay_pending p
			  JOIN public.wal_relay_events e USING(event_id, created_at)
			 WHERE p.position > $1 AND p.position <= $2
			 ORDER BY p.position
			 LIMIT $3
		`, after, through, limit)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var r WALRelayOutboxRow
			if sErr := rows.Scan(
				&r.Position, &r.EventID,
				&r.TenantID,
				&r.NATSSubject,
				&r.Visibility,
				&r.PreviousVisibility,
				&r.EntityType,
				&r.EntityID,
				&r.EntityVersion,
				&r.Operation,
				&r.TokenizedPayload,
				&r.CEType,
				&r.TraceID,
				&r.CreatedAt,
			); sErr != nil {
				return sErr
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// PrepareRelaySlot persists a gap before slot creation. If a leader exits
// during repair, the next holder sees the same marker even with a new slot.
func (s *Store) PrepareRelaySlot(ctx context.Context, slot string) (bool, error) {
	var missing, required bool
	err := s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM pg_replication_slots WHERE slot_name=$1 AND database=current_database() AND plugin='pgoutput'), wal_recovery_required FROM public.store_metadata WHERE singleton_key`, slot).Scan(&missing, &required); err != nil {
			return err
		}
		if missing && !required {
			if _, err := tx.Exec(ctx, `UPDATE public.store_metadata SET wal_recovery_required=true WHERE singleton_key`); err != nil {
				return err
			}
		}
		return nil
	})
	return missing || required, err
}

func (s *Store) RelayRecoveryBoundary(ctx context.Context) (int64, error) {
	var boundary int64
	err := s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COALESCE(max(position),0) FROM public.wal_relay_pending`).Scan(&boundary)
	})
	return boundary, err
}

func (s *Store) FinishRelayRecovery(ctx context.Context) error {
	return s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE public.store_metadata SET wal_recovery_required=false WHERE singleton_key`)
		return err
	})
}

// PendingWALIDs excludes overlap with a completed recovery and commits
// already published when a previous holder lost its connection before ACK.
func (s *Store) PendingWALIDs(ctx context.Context, ids []string) (map[string]bool, error) {
	pending := make(map[string]bool, len(ids))
	err := s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT event_id::text FROM public.wal_relay_pending WHERE event_id=ANY($1::uuid[])`, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var eventID string
			if err := rows.Scan(&eventID); err != nil {
				return err
			}
			pending[eventID] = true
		}
		return rows.Err()
	})
	return pending, err
}

func (s *Store) AcknowledgeWAL(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	return s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.wal_relay_pending WHERE event_id=ANY($1::uuid[])`, ids)
		return err
	})
}
