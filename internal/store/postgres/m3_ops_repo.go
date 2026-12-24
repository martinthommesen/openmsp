package postgres

import (
	"context"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func NormalizeKnowledgeEntryKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "runbook", "postmortem", "faq", "known_error", "provider_shared_runbook":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "runbook"
	}
}

// =============================================================================
// 1. `pgvector` 1024d (`BAAI/bge-m3`) + FTS Hybrid RRF RAG & GDPR Art. 17 Erasure
// =============================================================================

func (s *Store) UpsertKnowledgeEntryWithEmbedding(
	ctx context.Context,
	sess SessionContext,
	ke *v1.KnowledgeEntry,
	embeddingLiteral string,
	referencedSubjects []string,
) (*v1.KnowledgeEntry, error) {
	if ke.Id == "" || !id.IsUUID(ke.Id) {
		ke.Id = id.NewV7()
	}
	related := ke.RelatedCfsUris
	if related == nil {
		related = []string{}
	}
	refs := referencedSubjects
	if refs == nil {
		refs = []string{}
	}
	kind := NormalizeKnowledgeEntryKind(ke.EntryKind)
	var updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.knowledge_entries (
				id, provider_id, tenant_id, entry_kind, visibility, title,
				body_tokenized_markdown, referenced_subjects, source_work_item,
				related_cfs_uris, embedding, version
			) VALUES (
				$1::UUID, $2::UUID, $3, $4, $5::visibility_tier, $6,
				$7, $8::UUID[], $9,
				$10, NULLIF($11::TEXT, '')::vector(1024), $12
			)
			ON CONFLICT (id) DO UPDATE
			   SET entry_kind = EXCLUDED.entry_kind,
			       visibility = EXCLUDED.visibility,
			       title = EXCLUDED.title,
			       body_tokenized_markdown = EXCLUDED.body_tokenized_markdown,
			       referenced_subjects = EXCLUDED.referenced_subjects,
			       related_cfs_uris = EXCLUDED.related_cfs_uris,
			       embedding = EXCLUDED.embedding,
			       version = public.knowledge_entries.version + 1,
			       updated_at = now()
			 WHERE public.knowledge_entries.tenant_id IS NOT DISTINCT FROM EXCLUDED.tenant_id
			RETURNING id::TEXT, version, updated_at
		`,
			ke.Id, ke.ProviderId, nullableUUID(ke.TenantId), kind, ToSQLVisibility(ke.Visibility),
			ke.Title, ke.BodyTokenizedMarkdown, refs, nullableUUID(ke.SourceWorkItemId),
			related, strings.TrimSpace(embeddingLiteral), max(int64(1), ke.Version),
		).Scan(&ke.Id, &ke.Version, &updatedAt)
	})
	if err != nil {
		return nil, err
	}
	ke.EntryKind = kind
	ke.UpdatedAt = timestamppb.New(updatedAt)
	return ke, nil
}

// SearchKnowledgeEntriesHybridRRF executes a multi-tenant RLS-isolated hybrid search
// combining an index-backed `pgvector` HNSW top-K CTE (`idx_knowledge_entries_hnsw`, with
// `pg_settings`-guarded `hnsw.iterative_scan = 'relaxed_order'`) and an index-backed PostgreSQL
// FTS GIN top-K CTE (`idx_knowledge_entries_fts`) via Reciprocal Rank Fusion (RRF, k = 60),
// pre-filtering `visibility` in SQL before `LIMIT` (`M3H-Q5` / `C-11` / `H-13`).
func (s *Store) SearchKnowledgeEntriesHybridRRF(
	ctx context.Context,
	sess SessionContext,
	tenantID, queryText, queryVectorLiteral string,
	allowedVisibilities []string,
	limit int,
) ([]*v1.KnowledgeEntrySummary, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	if len(allowedVisibilities) == 0 {
		allowedVisibilities = []string{"public_requester"}
	}
	candLimit := max(limit*4, 60)
	qTrimmed := strings.TrimSpace(queryText)
	vecTrimmed := strings.TrimSpace(queryVectorLiteral)

	var out []*v1.KnowledgeEntrySummary
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		// Guard `hnsw.iterative_scan` via `pg_settings` so older pgvector minor builds never abort the transaction (`H-13`).
		_, _ = tx.Exec(ctx, `
			SELECT CASE
				WHEN EXISTS (SELECT 1 FROM pg_settings WHERE name = 'hnsw.iterative_scan')
				THEN set_config('hnsw.iterative_scan', 'relaxed_order', true)
				ELSE ''
			END
		`)

		rows, err := tx.Query(ctx, `
			WITH vec_top AS (
				SELECT id,
				       entry_kind,
				       visibility::TEXT AS vis_str,
				       title,
				       LEFT(coalesce(body_tokenized_markdown, ''), 600) AS snippet_md,
				       GREATEST(0.0, 1.0 - (embedding <=> NULLIF($2::TEXT, '')::vector(1024))) AS vec_sim,
				       ROW_NUMBER() OVER (ORDER BY embedding <=> NULLIF($2::TEXT, '')::vector(1024) ASC, id ASC) AS vec_rank
				  FROM public.knowledge_entries
				 WHERE $2::TEXT <> ''
				   AND embedding IS NOT NULL
				   AND ($1::TEXT = '' OR tenant_id IS NULL OR tenant_id = NULLIF($1::TEXT, '')::UUID)
				   AND visibility::TEXT = ANY($5::TEXT[])
				 ORDER BY embedding <=> NULLIF($2::TEXT, '')::vector(1024) ASC, id ASC
				 LIMIT $6
			),
			fts_raw AS (
				SELECT id,
				       entry_kind,
				       visibility::TEXT AS vis_str,
				       title,
				       LEFT(coalesce(body_tokenized_markdown, ''), 600) AS snippet_md,
				       ts_rank_cd(
				           to_tsvector('simple', coalesce(title, '') || ' ' || coalesce(body_tokenized_markdown, '')),
				           websearch_to_tsquery('simple', $3::TEXT)
				       ) + 0.15 AS fts_score
				  FROM public.knowledge_entries
				 WHERE $3::TEXT <> ''
				   AND ($1::TEXT = '' OR tenant_id IS NULL OR tenant_id = NULLIF($1::TEXT, '')::UUID)
				   AND visibility::TEXT = ANY($5::TEXT[])
				   AND to_tsvector('simple', coalesce(title, '') || ' ' || coalesce(body_tokenized_markdown, ''))
				       @@ websearch_to_tsquery('simple', $3::TEXT)
				 ORDER BY fts_score DESC, id ASC
				 LIMIT $6
			),
			fts_top AS (
				SELECT id, entry_kind, vis_str, title, snippet_md, fts_score,
				       ROW_NUMBER() OVER (ORDER BY fts_score DESC, id ASC) AS fts_rank
				  FROM fts_raw
			),
			browse_top AS (
				SELECT id,
				       entry_kind,
				       visibility::TEXT AS vis_str,
				       title,
				       LEFT(coalesce(body_tokenized_markdown, ''), 600) AS snippet_md,
				       0.0::FLOAT8 AS vec_sim,
				       0.0::FLOAT8 AS fts_score,
				       (1.0 / (60.0 + ROW_NUMBER() OVER (ORDER BY updated_at DESC, id ASC)::FLOAT8)) AS rrf_score
				  FROM public.knowledge_entries
				 WHERE $2::TEXT = '' AND $3::TEXT = ''
				   AND ($1::TEXT = '' OR tenant_id IS NULL OR tenant_id = NULLIF($1::TEXT, '')::UUID)
				   AND visibility::TEXT = ANY($5::TEXT[])
				 ORDER BY updated_at DESC, id ASC
				 LIMIT $4
			),
			fused AS (
				SELECT COALESCE(v.id, f.id) AS id,
				       COALESCE(v.entry_kind, f.entry_kind) AS entry_kind,
				       COALESCE(v.vis_str, f.vis_str) AS vis_str,
				       COALESCE(v.title, f.title) AS title,
				       COALESCE(v.snippet_md, f.snippet_md) AS snippet_md,
				       COALESCE(v.vec_sim, 0.0) AS vec_sim,
				       COALESCE(f.fts_score, 0.0) AS fts_score,
				       (CASE WHEN v.vec_rank IS NOT NULL THEN (1.0 / (60.0 + v.vec_rank::FLOAT8)) ELSE 0.0 END) +
				       (CASE WHEN f.fts_rank IS NOT NULL THEN (1.0 / (60.0 + f.fts_rank::FLOAT8)) ELSE 0.0 END) AS rrf_score
				  FROM vec_top v
				  FULL OUTER JOIN fts_top f ON v.id = f.id
				 WHERE COALESCE(v.vec_sim, 0.0) > 0.01 OR COALESCE(f.fts_score, 0.0) > 0.0
			),
			combined_results AS (
				SELECT id, entry_kind, vis_str, title, snippet_md, vec_sim, fts_score, rrf_score FROM fused
				UNION ALL
				SELECT id, entry_kind, vis_str, title, snippet_md, vec_sim, fts_score, rrf_score FROM browse_top
			)
			SELECT id::TEXT,
			       entry_kind,
			       vis_str,
			       title,
			       snippet_md,
			       vec_sim,
			       fts_score,
			       rrf_score
			  FROM combined_results
			 ORDER BY rrf_score DESC, vec_sim DESC, id ASC
			 LIMIT $4
		`, strings.TrimSpace(tenantID), vecTrimmed, qTrimmed, limit, allowedVisibilities, candLimit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sum v1.KnowledgeEntrySummary
			var visStr string
			var vecSim, ftsScore, rrfScore float64
			if err := rows.Scan(
				&sum.Id,
				&sum.EntryKind,
				&visStr,
				&sum.Title,
				&sum.SnippetMd,
				&vecSim,
				&ftsScore,
				&rrfScore,
			); err != nil {
				return err
			}
			sum.Visibility = FromSQLVisibility(visStr)
			combined := 0.65*vecSim + 0.35*math.Min(1.0, rrfScore*30.5+math.Min(0.5, ftsScore))
			if qTrimmed == "" && vecTrimmed == "" {
				combined = 0.82
			}
			sum.SimilarityScore = math.Min(0.999, math.Max(0.01, combined))
			out = append(out, &sum)
		}
		return rows.Err()
	})
	return out, err
}

type SubjectReferencedKnowledgeRow struct {
	ID                    string
	TenantID              string
	Title                 string
	BodyTokenizedMarkdown string
	ReferencedSubjects    []string
}

func (s *Store) ListKnowledgeEntriesReferencingSubject(
	ctx context.Context,
	sess SessionContext,
	tenantID, subjectID string,
) ([]SubjectReferencedKnowledgeRow, error) {
	var out []SubjectReferencedKnowledgeRow
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, COALESCE(tenant_id::TEXT, ''), title, body_tokenized_markdown, referenced_subjects::TEXT[]
			  FROM public.knowledge_entries
			 WHERE (tenant_id = $1::UUID OR tenant_id IS NULL)
			   AND (
			       $2::UUID = ANY(referenced_subjects)
			       OR position(lower($2::TEXT) in lower(coalesce(title, '') || ' ' || coalesce(body_tokenized_markdown, ''))) > 0
			   )
		`, tenantID, subjectID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r SubjectReferencedKnowledgeRow
			if err := rows.Scan(&r.ID, &r.TenantID, &r.Title, &r.BodyTokenizedMarkdown, &r.ReferencedSubjects); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) UpdateKnowledgeEntryAfterSubjectErasure(
	ctx context.Context,
	sess SessionContext,
	rowTenantID, entryID, scrubbedTitle, scrubbedMarkdown string,
	remainingSubjects []string,
	newEmbeddingLiteral string,
) error {
	if remainingSubjects == nil {
		remainingSubjects = []string{}
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE public.knowledge_entries
			   SET title = $3,
			       body_tokenized_markdown = $4,
			       referenced_subjects = $5::UUID[],
			       embedding = NULLIF($6::TEXT, '')::vector(1024),
			       version = version + 1,
			       updated_at = now()
			 WHERE (($1::TEXT = '' AND tenant_id IS NULL) OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND id = $2::UUID
		`, strings.TrimSpace(rowTenantID), entryID, scrubbedTitle, scrubbedMarkdown, remainingSubjects, strings.TrimSpace(newEmbeddingLiteral))
		return err
	})
}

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
