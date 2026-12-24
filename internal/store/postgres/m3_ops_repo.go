package postgres

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Store) ListActiveTenantIDsForBackgroundOps(ctx context.Context, providerID string) ([]string, error) {
	var ids []string
	err := s.WithTx(ctx, SessionContext{ScopeMode: "system_projector", ProviderID: providerID}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT
			  FROM public.tenants
			 WHERE status = 'active'
			 ORDER BY id ASC
		`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var tid string
			if err := rows.Scan(&tid); err != nil {
				return err
			}
			ids = append(ids, tid)
		}
		return rows.Err()
	})
	return ids, err
}

// =============================================================================
// 3. TMF `/hub` Outbound CloudEvents Webhook Queue & `FOR UPDATE SKIP LOCKED` Delivery
// =============================================================================

type ClaimedWebhookDelivery struct {
	ClaimID          string
	QueuedAt         time.Time
	DeliveryID       int64
	TenantID         string
	SubscriptionID   string
	CallbackURL      string
	TMFAPICode       string
	HMACSecretRefURI string
	JetStreamSeq     uint64
	AttemptCount     int32
	CEType           string
	EventPayloadJSON []byte
}

func (s *Store) EnqueueMatchingHubWebhooks(
	ctx context.Context,
	sess SessionContext,
	tenantID, tmfAPICode, ceType string,
	jetstreamSeq uint64,
	payloadJSON []byte,
) (int, error) {
	if len(payloadJSON) == 0 {
		payloadJSON = []byte("{}")
	}
	payloadLower := strings.ToLower(string(payloadJSON))
	enqueued := 0
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, query_filter
			  FROM public.tmf_hub_subscriptions
			 WHERE tenant_id = $1::UUID
			   AND active = true
			   AND (lower(tmf_api_code) = lower($2) OR tmf_api_code IN ('*', 'ALL', 'all'))
			   AND ($3::BIGINT = 0 OR created_seq < $3::BIGINT)
		`, tenantID, strings.TrimSpace(tmfAPICode), int64(jetstreamSeq))
		if err != nil {
			return err
		}
		type subCandidate struct {
			ID          string
			QueryFilter string
		}
		var subs []subCandidate
		for rows.Next() {
			var sc subCandidate
			if err := rows.Scan(&sc.ID, &sc.QueryFilter); err != nil {
				rows.Close()
				return err
			}
			subs = append(subs, sc)
		}
		if rErr := rows.Err(); rErr != nil {
			rows.Close()
			return rErr
		}
		rows.Close()

		for _, sub := range subs {
			if jetstreamSeq > 0 {
				if _, cErr := tx.Exec(ctx, `
					UPDATE public.tmf_hub_subscriptions
					   SET last_dispatched_seq = GREATEST(last_dispatched_seq, $3)
					 WHERE tenant_id = $1::UUID AND id = $2::UUID
				`, tenantID, sub.ID, int64(jetstreamSeq)); cErr != nil {
					return cErr
				}
			}
			if !MatchesSimpleHubQueryFilter(sub.QueryFilter, ceType, payloadLower) {
				continue
			}
			tag, iErr := tx.Exec(ctx, `
				INSERT INTO public.tmf_webhook_deliveries (
					tenant_id, subscription_id, jetstream_seq, attempt_count,
					status, next_attempt_at, ce_type, event_payload
				) VALUES (
					$1::UUID, $2::UUID, $3, 0,
					'pending', now(), $4, $5::JSONB
				)
				ON CONFLICT (tenant_id, subscription_id, jetstream_seq) WHERE jetstream_seq > 0 DO NOTHING
			`, tenantID, sub.ID, int64(jetstreamSeq), ceType, payloadJSON)
			if iErr != nil {
				return iErr
			}
			enqueued += int(tag.RowsAffected())
		}
		return nil
	})
	return enqueued, err
}

func MatchesSimpleHubQueryFilter(filter, ceType, payloadLower string) bool {
	f := strings.TrimSpace(filter)
	if f == "" {
		return true
	}
	for _, clause := range strings.Split(f, "&") {
		clause = strings.TrimSpace(clause)
		if clause == "" {
			continue
		}
		if kv := strings.SplitN(clause, "=", 2); len(kv) == 2 {
			val := strings.ToLower(strings.TrimSpace(kv[1]))
			if val != "" && !strings.Contains(strings.ToLower(ceType), val) && !strings.Contains(payloadLower, val) {
				return false
			}
		} else if !strings.Contains(strings.ToLower(ceType), strings.ToLower(clause)) && !strings.Contains(payloadLower, strings.ToLower(clause)) {
			return false
		}
	}
	return true
}

func (s *Store) ClaimPendingWebhookDeliveries(
	ctx context.Context,
	sess SessionContext,
	tenantID, subscriptionID string,
	now time.Time,
	batchSize int,
) ([]ClaimedWebhookDelivery, error) {
	if batchSize <= 0 || batchSize > 64 {
		batchSize = 16
	}
	var out []ClaimedWebhookDelivery
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH due AS (
				SELECT d.id,
				       h.callback_url,
				       h.tmf_api_code,
				       COALESCE(h.hmac_secret_ref_uri, '') AS hmac_secret_ref_uri
				  FROM public.tmf_webhook_deliveries d
				  JOIN public.tmf_hub_subscriptions h
				    ON h.tenant_id = d.tenant_id AND h.id = d.subscription_id
				 WHERE d.tenant_id = $1::UUID
				   AND d.status = 'pending'
				   AND ($4::TEXT = '' OR d.subscription_id = NULLIF($4::TEXT, '')::UUID)
				   AND d.next_attempt_at <= $2
				   AND h.active = true
				 ORDER BY d.next_attempt_at ASC, d.id ASC
				 LIMIT $3
				   FOR UPDATE OF d SKIP LOCKED
			),
			leased AS (
				UPDATE public.tmf_webhook_deliveries d
				   SET next_attempt_at = GREATEST($2, clock_timestamp()) + interval '30 seconds', claim_id=gen_random_uuid()
				  FROM due
				 WHERE d.id = due.id
				 RETURNING d.id, d.claim_id::TEXT, d.queued_at, d.tenant_id::TEXT, d.subscription_id::TEXT, d.jetstream_seq, d.attempt_count, d.ce_type, d.event_payload,
				           due.callback_url, due.tmf_api_code, due.hmac_secret_ref_uri
			)
			SELECT l.id, l.claim_id, l.queued_at, l.tenant_id, l.subscription_id, l.callback_url, l.tmf_api_code,
			       l.hmac_secret_ref_uri, l.jetstream_seq, l.attempt_count, l.ce_type, l.event_payload
			  FROM leased l
			 ORDER BY l.id ASC
		`, tenantID, now, batchSize, subscriptionID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c ClaimedWebhookDelivery
			var seq int64
			if err := rows.Scan(
				&c.DeliveryID, &c.ClaimID, &c.QueuedAt, &c.TenantID, &c.SubscriptionID, &c.CallbackURL, &c.TMFAPICode,
				&c.HMACSecretRefURI, &seq, &c.AttemptCount, &c.CEType, &c.EventPayloadJSON,
			); err != nil {
				return err
			}
			c.JetStreamSeq = uint64(max(int64(0), seq))
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

type WebhookAttemptResult struct {
	Status        string
	AttemptCount  int32
	HTTPStatus    int
	Error         string
	NextAttemptAt time.Time
}

// A lease can expire while the request is still in flight. A superseded
// worker has no receipt to commit and must not count a delivery.
func (s *Store) CompleteWebhookDeliveryAttempt(ctx context.Context, sess SessionContext, claim ClaimedWebhookDelivery, result WebhookAttemptResult) (bool, error) {
	applied := false
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
   UPDATE public.tmf_webhook_deliveries
      SET status=$4, attempt_count=$5, last_http_status=$6, next_attempt_at=$7,
          last_error=NULLIF($8,''), claim_id=NULL
    WHERE tenant_id=$1::UUID AND id=$2 AND claim_id=$3::UUID AND status='pending'
  `, claim.TenantID, claim.DeliveryID, claim.ClaimID, result.Status, result.AttemptCount, result.HTTPStatus, result.NextAttemptAt, strings.TrimSpace(result.Error))
		applied = tag.RowsAffected() == 1
		return err
	})
	return applied, err
}
