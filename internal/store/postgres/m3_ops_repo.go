package postgres

import (
	"context"
	"encoding/json"
	"fmt"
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

// =============================================================================
// 2. Multi-Pod-Safe Business-Calendar SLA Clock & Escalation Engine
// =============================================================================

type SLATimerEscalationEvent struct {
	TenantID      string
	WorkItemID    string
	DisplayKey    string
	MetricKind    string
	ThresholdKind string // "warned_75", "warned_90", "breached"
	ActiveSecs    int32
	TargetSecs    int32
}

// NormalizeSLALifecycleToken maps internal/TMF lifecycle state variants onto a canonical token
// so `PauseOnStates` (`["held", "pending"]` vs `"AWAITING_CLIENT_INFO"`) and terminal checks
// behave identically across PostgreSQL and in-memory engines (`M3H-Q5` / `H-15`).
func NormalizeSLALifecycleToken(raw string) string {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	cleaned = strings.ReplaceAll(cleaned, "_", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	if strings.HasPrefix(cleaned, "awaiting") || cleaned == "onhold" || cleaned == "waitingforcustomer" {
		return "held"
	}
	return cleaned
}

func IsTerminalSLAState(lifecycleState, metricKind string) bool {
	norm := NormalizeSLALifecycleToken(lifecycleState)
	switch norm {
	case "resolved", "closed", "cancelled", "canceled", "completed", "rejected", "failed", "aborted":
		return true
	}
	if strings.EqualFold(strings.TrimSpace(metricKind), "first_response") && norm == "inprogress" {
		return true
	}
	return false
}

func IsPausedSLAState(lifecycleState string, pauseOnStates []string) bool {
	normState := NormalizeSLALifecycleToken(lifecycleState)
	if len(pauseOnStates) == 0 {
		return normState == "held" || normState == "pending"
	}
	for _, ps := range pauseOnStates {
		normPause := NormalizeSLALifecycleToken(ps)
		if normPause == normState {
			return true
		}
		// Treat `held` and `pending` as aliases for `AWAITING_*` customer/quorum holds unless explicitly omitted
		if (normPause == "held" || normPause == "pending") && (normState == "held" || normState == "pending") {
			return true
		}
	}
	return false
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

func (s *Store) AdvanceTenantSLATimers(
	ctx context.Context,
	sess SessionContext,
	tenantID, systemActorID string,
	now time.Time,
	calcBusinessSeconds func(ianaTZ, weeklyWindowsJSON string, holidays []string, from, to time.Time) int32,
) ([]SLATimerEscalationEvent, error) {
	tickWhole := now.UTC().Truncate(time.Second)
	var escalations []SLATimerEscalationEvent
	visitedIDs := []string{}

	// Paginate across batches of 64 ordered by `t.last_resumed_at ASC, t.id ASC` (`idx_sla_timers_active_fair`)
	// so tenants with >64 open tickets never experience UUID starvation (`C-12`).
	const maxBatchesPerTick = 16
	for batch := 0; batch < maxBatchesPerTick; batch++ {
		batchCount := 0
		err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
			var defTZ, defWindowsJSON string
			var defHolidays []string
			_ = tx.QueryRow(ctx, `
				SELECT iana_timezone, weekly_windows::TEXT, COALESCE(ARRAY(SELECT to_char(d, 'YYYY-MM-DD') FROM unnest(holiday_iso_dates) AS d), ARRAY[]::TEXT[])
				  FROM public.business_calendars
				 WHERE tenant_id = $1::UUID
				 ORDER BY created_at ASC
				 LIMIT 1
			`, tenantID).Scan(&defTZ, &defWindowsJSON, &defHolidays)

			type claimedTimer struct {
				TimerID               string
				WorkItemID            string
				DisplayKey            string
				LifecycleState        string
				VisibilityStr         string
				MetricKind            string
				TargetSecs            int32
				AccumulatedActiveSecs int32
				ClockRunning          bool
				LastResumedAt         time.Time
				Warned75              bool
				Warned90              bool
				Breached              bool
				PauseOnStates         []string
				CalTZ                 string
				CalWindowsJSON        string
				CalHolidays           []string
			}

			rows, qErr := tx.Query(ctx, `
				SELECT t.id::TEXT,
				       t.work_item_id::TEXT,
				       w.display_key,
				       w.lifecycle_state,
				       w.visibility::TEXT,
				       t.metric_kind,
				       t.target_duration_secs,
				       t.accumulated_active_secs,
				       t.clock_running,
				       t.last_resumed_at,
				       t.warned_75_pct,
				       t.warned_90_pct,
				       t.breached,
				       COALESCE(sp.pause_on_states, ARRAY['held', 'pending']::TEXT[]),
				       COALESCE(bc.iana_timezone, ''),
				       COALESCE(bc.weekly_windows::TEXT, ''),
				       COALESCE(ARRAY(SELECT to_char(d, 'YYYY-MM-DD') FROM unnest(bc.holiday_iso_dates) AS d), ARRAY[]::TEXT[])
				  FROM public.work_item_sla_timers t
				  JOIN public.work_items w
				    ON w.tenant_id = t.tenant_id AND w.id = t.work_item_id
				  LEFT JOIN public.sla_policies sp
				    ON sp.tenant_id = w.tenant_id AND sp.id = w.sla_policy_id
				  LEFT JOIN public.business_calendars bc
				    ON bc.tenant_id = sp.tenant_id AND bc.id = sp.calendar_id
				 WHERE t.tenant_id = $1::UUID
				   AND t.completed_at IS NULL
				   AND NOT (t.id = ANY($2::UUID[]))
				 ORDER BY t.last_resumed_at ASC, t.id ASC
				 LIMIT 64
				   FOR UPDATE OF t SKIP LOCKED
			`, tenantID, visitedIDs)
			if qErr != nil {
				return qErr
			}
			var claimed []claimedTimer
			for rows.Next() {
				var ct claimedTimer
				if sErr := rows.Scan(
					&ct.TimerID, &ct.WorkItemID, &ct.DisplayKey, &ct.LifecycleState, &ct.VisibilityStr,
					&ct.MetricKind, &ct.TargetSecs, &ct.AccumulatedActiveSecs, &ct.ClockRunning,
					&ct.LastResumedAt, &ct.Warned75, &ct.Warned90, &ct.Breached,
					&ct.PauseOnStates, &ct.CalTZ, &ct.CalWindowsJSON, &ct.CalHolidays,
				); sErr != nil {
					rows.Close()
					return sErr
				}
				claimed = append(claimed, ct)
				visitedIDs = append(visitedIDs, ct.TimerID)
			}
			if rErr := rows.Err(); rErr != nil {
				rows.Close()
				return rErr
			}
			rows.Close()
			batchCount = len(claimed)
			if batchCount == 0 {
				return nil
			}

			for _, ct := range claimed {
				tz := ct.CalTZ
				winJSON := ct.CalWindowsJSON
				holidays := ct.CalHolidays
				if tz == "" && defTZ != "" {
					tz = defTZ
					winJSON = defWindowsJSON
					holidays = defHolidays
				}

				metricLower := strings.ToLower(strings.TrimSpace(ct.MetricKind))
				isTerminal := IsTerminalSLAState(ct.LifecycleState, metricLower)
				isPausedState := IsPausedSLAState(ct.LifecycleState, ct.PauseOnStates)

				resumedWhole := ct.LastResumedAt.UTC().Truncate(time.Second)
				totalActive := ct.AccumulatedActiveSecs
				cursorAdvanced := false
				if ct.ClockRunning && tickWhole.After(resumedWhole) {
					totalActive += calcBusinessSeconds(tz, winJSON, holidays, resumedWhole, tickWhole)
					cursorAdvanced = true
				}

				if isTerminal {
					if _, uErr := tx.Exec(ctx, `
						UPDATE public.work_item_sla_timers
						   SET accumulated_active_secs = $3,
						       clock_running = false,
						       completed_at = $4
						 WHERE tenant_id = $1::UUID AND id = $2::UUID
					`, tenantID, ct.TimerID, totalActive, now); uErr != nil {
						return uErr
					}
					continue
				}

				if isPausedState && ct.ClockRunning {
					newResumed := ct.LastResumedAt
					if cursorAdvanced {
						newResumed = tickWhole
					}
					if _, uErr := tx.Exec(ctx, `
						UPDATE public.work_item_sla_timers
						   SET accumulated_active_secs = $3,
						       last_resumed_at = $4,
						       clock_running = false,
						       paused_at = $5
						 WHERE tenant_id = $1::UUID AND id = $2::UUID
					`, tenantID, ct.TimerID, totalActive, newResumed, now); uErr != nil {
						return uErr
					}
					continue
				}
				if !isPausedState && !ct.ClockRunning {
					if _, uErr := tx.Exec(ctx, `
						UPDATE public.work_item_sla_timers
						   SET clock_running = true,
						       last_resumed_at = $3,
						       paused_at = NULL
						 WHERE tenant_id = $1::UUID AND id = $2::UUID
					`, tenantID, ct.TimerID, tickWhole); uErr != nil {
						return uErr
					}
					continue
				}
				if !ct.ClockRunning {
					continue
				}

				ratio := float64(totalActive) / float64(max(int32(1), ct.TargetSecs))
				newW75 := ct.Warned75 || ratio >= 0.75
				newW90 := ct.Warned90 || ratio >= 0.90
				newBreach := ct.Breached || ratio >= 1.0

				var fired []string
				if newBreach && !ct.Breached {
					fired = append(fired, "breached")
				} else if newW90 && !ct.Warned90 {
					fired = append(fired, "warned_90")
				} else if newW75 && !ct.Warned75 {
					fired = append(fired, "warned_75")
				}

				newResumed := ct.LastResumedAt
				if cursorAdvanced {
					newResumed = tickWhole
				}
				remSecs := max(int32(0), ct.TargetSecs-totalActive)
				projBreach := tickWhole.Add(time.Duration(remSecs) * time.Second)
				if _, uErr := tx.Exec(ctx, `
					UPDATE public.work_item_sla_timers
					   SET accumulated_active_secs = $3,
					       last_resumed_at = $4,
					       projected_breach_at = $5,
					       warned_75_pct = $6,
					       warned_90_pct = $7,
					       breached = $8
					 WHERE tenant_id = $1::UUID AND id = $2::UUID
				`, tenantID, ct.TimerID, totalActive, newResumed, projBreach, newW75, newW90, newBreach); uErr != nil {
					return uErr
				}

				for _, threshold := range fired {
					msg := fmt.Sprintf("SLA `%s` reached **%s** (%ds / %ds active business time).", metricLower, strings.ToUpper(threshold), totalActive, ct.TargetSecs)
					if _, tlErr := tx.Exec(ctx, `
						INSERT INTO public.work_item_timeline_entries (
							id, tenant_id, work_item_id, entry_type, visibility,
							author_pseudonym_id, author_kind, body_tokenized_md
						) VALUES (
							$1::UUID, $2::UUID, $3::UUID, 'state_transition', 'tenant_internal',
							$4::UUID, 'system', $5
						)
					`, id.NewV7(), tenantID, ct.WorkItemID, systemActorID, msg); tlErr != nil {
						return tlErr
					}

					evJSON, _ := json.Marshal(map[string]any{
						"id":            ct.WorkItemID,
						"tenantId":      tenantID,
						"displayKey":    ct.DisplayKey,
						"metricKind":    metricLower,
						"slaEscalation": threshold,
						"activeSecs":    totalActive,
						"targetSecs":    ct.TargetSecs,
					})
					if _, walErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
						TenantID:      tenantID,
						NATSSubject:   fmt.Sprintf("openmsp.%s.work_items", tenantID),
						Visibility:    FromSQLVisibility(ct.VisibilityStr),
						EntityType:    "work_item",
						EntityID:      ct.WorkItemID,
						EntityVersion: 1,
						Operation:     "state_change",
						PayloadJSON:   evJSON,
						CEType:        "io.openmsp.v1.sla." + threshold,
					}); walErr != nil {
						return walErr
					}

					escalations = append(escalations, SLATimerEscalationEvent{
						TenantID:      tenantID,
						WorkItemID:    ct.WorkItemID,
						DisplayKey:    ct.DisplayKey,
						MetricKind:    metricLower,
						ThresholdKind: threshold,
						ActiveSecs:    totalActive,
						TargetSecs:    ct.TargetSecs,
					})
				}
			}
			return nil
		})
		if err != nil {
			return escalations, err
		}
		if batchCount < 64 {
			break
		}
	}
	return escalations, nil
}

// =============================================================================
// 3. TMF `/hub` Outbound CloudEvents Webhook Queue & `FOR UPDATE SKIP LOCKED` Delivery
// =============================================================================

type ClaimedWebhookDelivery struct {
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
		`, tenantID, strings.TrimSpace(tmfAPICode))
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
	tenantID string,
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
				   AND d.next_attempt_at <= $2
				   AND h.active = true
				 ORDER BY d.next_attempt_at ASC, d.id ASC
				 LIMIT $3
				   FOR UPDATE OF d SKIP LOCKED
			),
			leased AS (
				UPDATE public.tmf_webhook_deliveries d
				   SET next_attempt_at = $2 + interval '30 seconds'
				  FROM due
				 WHERE d.id = due.id
				 RETURNING d.id, d.tenant_id::TEXT, d.subscription_id::TEXT, d.jetstream_seq, d.attempt_count, d.ce_type, d.event_payload,
				           due.callback_url, due.tmf_api_code, due.hmac_secret_ref_uri
			)
			SELECT l.id, l.tenant_id, l.subscription_id, l.callback_url, l.tmf_api_code,
			       l.hmac_secret_ref_uri, l.jetstream_seq, l.attempt_count, l.ce_type, l.event_payload
			  FROM leased l
			 ORDER BY l.id ASC
		`, tenantID, now, batchSize)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c ClaimedWebhookDelivery
			var seq int64
			if err := rows.Scan(
				&c.DeliveryID, &c.TenantID, &c.SubscriptionID, &c.CallbackURL, &c.TMFAPICode,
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

func (s *Store) CompleteWebhookDeliveryAttempt(
	ctx context.Context,
	sess SessionContext,
	tenantID string,
	deliveryID int64,
	delivered bool,
	httpStatus int,
	errMsg string,
	attemptCount int32,
	maxAttempts int32,
	nextAttemptAt time.Time,
) error {
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	newStatus := "pending"
	if delivered {
		newStatus = "delivered"
	} else if attemptCount >= maxAttempts {
		newStatus = "dead_letter"
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE public.tmf_webhook_deliveries
			   SET status = $3,
			       attempt_count = $4,
			       last_http_status = $5,
			       next_attempt_at = $6,
			       last_error = NULLIF($7, '')
			 WHERE tenant_id = $1::UUID AND id = $2
		`, tenantID, deliveryID, newStatus, attemptCount, httpStatus, nextAttemptAt, strings.TrimSpace(errMsg))
		return err
	})
}
