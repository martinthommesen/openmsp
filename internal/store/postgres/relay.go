package postgres

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/hub"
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

// WALReceipt is the original JetStream position, including for a retried publish.
type WALReceipt struct {
	EventID  string
	Sequence uint64
}

// AcknowledgeWAL hands ownership from the relay to the delivery queue. Only
// pending events can produce callbacks. A failed handoff leaves them pending
// so a new relay owner can retry with JetStream's original sequence.
func (s *Store) AcknowledgeWAL(ctx context.Context, receipts []WALReceipt) error {
	if len(receipts) == 0 {
		return nil
	}
	ids := make([]string, len(receipts))
	positions := make([]int64, len(receipts))
	for i, r := range receipts {
		if r.Sequence == 0 || r.Sequence > math.MaxInt64 {
			return fmt.Errorf("invalid JetStream sequence %d for %s", r.Sequence, r.EventID)
		}
		ids[i], positions[i] = r.EventID, int64(r.Sequence)
	}
	return s.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		// Read routing metadata from the stored event even if the broker was
		// sent a pointer. Only text filters need the full payload outside SQL.
		rows, err := tx.Query(ctx, `
   WITH released AS (
    DELETE FROM public.wal_relay_pending p
     USING unnest($1::uuid[],$2::bigint[]) AS r(event_id,seq)
     WHERE p.event_id=r.event_id
     RETURNING p.event_id,p.created_at,r.seq
   )
   SELECT r.event_id::text, r.created_at, r.seq, s.id::text, s.tmf_api_code,
          e.entity_type, COALESCE(e.tokenized_payload->>'kind',''),
          COALESCE(e.tokenized_payload->>'SubjectLayer',''),
          s.query_filter, e.ce_type,
          CASE WHEN s.query_filter<>'' THEN e.tokenized_payload END
    FROM released r
    JOIN public.wal_relay_events e USING (event_id,created_at)
    JOIN public.tmf_hub_subscriptions s ON s.tenant_id=e.tenant_id
    WHERE s.active AND s.created_seq<r.seq AND e.visibility<>'msp_internal'
      AND e.entity_type IN ('work_item','alarm','graph_assertion','usage_statement')
    ORDER BY s.id,r.seq
    FOR UPDATE OF s
  `, ids, positions)
		if err != nil {
			return err
		}
		var match hubCandidate
		var batch hubBatch
		var subID string
		var filter hub.Filter
		var filterErr error
		_, err = pgx.ForEachRow(rows, []any{
			&match.event, &match.created, &match.seq, &match.subscription, &match.api,
			&match.entity, &match.kind, &match.layer, &match.filter, &match.eventType, &match.payload,
		}, func() error {
			if api := match.route(); api != "" && match.api == api {
				// Rows are ordered by subscription. Parse each query once.
				if match.subscription != subID {
					subID = match.subscription
					filter, filterErr = hub.ParseFilter(api, match.filter)
				}
				batch.add(match, filterErr == nil && filter.Matches(match.eventType, match.payload))
			}
			return nil
		})
		if err != nil || len(batch.ids) == 0 {
			return err
		}
		return batch.enqueue(ctx, tx)
	})
}

type hubCandidate struct {
	event                                                     string
	created                                                   time.Time
	seq                                                       int64
	subscription, api, entity, kind, layer, filter, eventType string
	payload                                                   []byte
}

func (c hubCandidate) route() string {
	switch c.entity {
	case "work_item":
		return hub.WorkAPI(v1.WorkItemKind(v1.WorkItemKind_value[c.kind]))
	case "graph_assertion":
		return hub.TopologyAPI(c.layer)
	case "alarm":
		return hub.Alarm
	case "usage_statement":
		return hub.Usage
	}
	return ""
}

type hubBatch struct {
	ids, subscriptions []string
	created            []time.Time
	sequences          []int64
	matched            []bool
}

func (b *hubBatch) add(c hubCandidate, matched bool) {
	b.ids = append(b.ids, c.event)
	b.created = append(b.created, c.created)
	b.subscriptions = append(b.subscriptions, c.subscription)
	b.sequences = append(b.sequences, c.seq)
	b.matched = append(b.matched, matched)
}

// The per-subscription watermark records every considered event, even
// when a text filter excludes it. Copy matching payloads inside PostgreSQL.
func (b *hubBatch) enqueue(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `
  WITH routes AS (
    SELECT * FROM unnest($1::uuid[],$2::timestamptz[],$3::uuid[],$4::bigint[],$5::boolean[])
      AS r(event_id,created_at,subscription_id,seq,matched)
  ), advanced AS (
    UPDATE public.tmf_hub_subscriptions s
       SET last_dispatched_seq=greatest(s.last_dispatched_seq,a.seq)
      FROM (SELECT subscription_id,max(seq) AS seq FROM routes GROUP BY subscription_id) a
     WHERE s.id=a.subscription_id
     RETURNING s.id,s.tenant_id
  )
  INSERT INTO public.tmf_webhook_deliveries
    (tenant_id,subscription_id,jetstream_seq,ce_type,event_payload)
  SELECT e.tenant_id,s.id,r.seq,e.ce_type,e.tokenized_payload
    FROM routes r
    JOIN public.wal_relay_events e USING (event_id,created_at)
    JOIN advanced s ON s.id=r.subscription_id AND s.tenant_id=e.tenant_id
   WHERE r.matched
   ORDER BY r.seq,s.id
  ON CONFLICT (tenant_id,subscription_id,jetstream_seq) WHERE jetstream_seq>0 DO NOTHING
 `, b.ids, b.created, b.subscriptions, b.sequences, b.matched)
	return err
}
