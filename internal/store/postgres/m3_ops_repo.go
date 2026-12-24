package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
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
// 2. Multi-Pod-Safe Business-Calendar SLA Clock & Escalation Engine (`B18`)
// =============================================================================

type SLATimerEscalationEvent struct {
	TenantID          string
	WorkItemID        string
	DisplayKey        string
	MetricKind        string
	ThresholdKind     string // "warned_75", "warned_90", "breached"
	ActiveSecs        int32
	TargetSecs        int32
	ProjectedBreachAt time.Time
}

// SLAScanCursor persists the durable keyset position `(LastDueAt, LastTimerID)` across
// active-timer scan batches (`B18`).
type SLAScanCursor struct {
	LastDueAt   time.Time
	LastTimerID string
	Exhausted   bool
}

type businessWindowSpec struct {
	Days  []int  `json:"days"`
	Start string `json:"start"`
	End   string `json:"end"`
}

type businessTimeInterval struct {
	start time.Time
	end   time.Time
}

func parseBusinessHHMM(raw string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || m < 0 || m >= 60 || h < 0 || h > 24 || (h == 24 && m > 0) {
		return 0, false
	}
	return h*60 + m, true
}

func businessDayMatches(day time.Time, days []int) bool {
	wd := day.Weekday()
	iso := int(wd)
	if iso == 0 {
		iso = 7
	}
	rawSunZero := int(wd)
	for _, d := range days {
		if d == iso || (d == 0 && rawSunZero == 0) {
			return true
		}
	}
	return false
}

func parseBusinessCalendarLocation(ianaTZ string) *time.Location {
	if strings.TrimSpace(ianaTZ) != "" {
		if loc, err := time.LoadLocation(strings.TrimSpace(ianaTZ)); err == nil && loc != nil {
			return loc
		}
	}
	return time.UTC
}

func parseBusinessHolidaySet(holidays []string) map[string]bool {
	out := make(map[string]bool, len(holidays))
	for _, h := range holidays {
		if trimmed := strings.TrimSpace(h); len(trimmed) >= 10 {
			out[trimmed[:10]] = true
		}
	}
	return out
}

func mergedDayIntervals(anchorDay time.Time, loc *time.Location, windows []businessWindowSpec, holidaySet map[string]bool) []businessTimeInterval {
	prevDay := anchorDay.AddDate(0, 0, -1)
	nextDay := anchorDay.AddDate(0, 0, 1)
	dateISO := anchorDay.Format("2006-01-02")
	prevISO := prevDay.Format("2006-01-02")
	var raw []businessTimeInterval

	// Carry-in tail of any overnight window starting on `prevDay` if `anchorDay` is not a holiday.
	if !holidaySet[dateISO] {
		for _, w := range windows {
			if !businessDayMatches(prevDay, w.Days) {
				continue
			}
			sMin, ok1 := parseBusinessHHMM(w.Start)
			eMin, ok2 := parseBusinessHHMM(w.End)
			if !ok1 || !ok2 || sMin <= eMin || eMin <= 0 {
				continue
			}
			wEnd := time.Date(anchorDay.Year(), anchorDay.Month(), anchorDay.Day(), eMin/60, eMin%60, 0, 0, loc)
			if wEnd.After(anchorDay) {
				raw = append(raw, businessTimeInterval{start: anchorDay, end: wEnd})
			}
		}
	}

	// Intra-day windows and first half of overnight windows starting on `anchorDay`.
	if !holidaySet[dateISO] {
		for _, w := range windows {
			if !businessDayMatches(anchorDay, w.Days) {
				continue
			}
			sMin, ok1 := parseBusinessHHMM(w.Start)
			eMin, ok2 := parseBusinessHHMM(w.End)
			if !ok1 || !ok2 || sMin == eMin {
				continue
			}
			wStart := time.Date(anchorDay.Year(), anchorDay.Month(), anchorDay.Day(), sMin/60, sMin%60, 0, 0, loc)
			var wEnd time.Time
			if eMin > sMin {
				if eMin == 24*60 {
					wEnd = nextDay
				} else {
					wEnd = time.Date(anchorDay.Year(), anchorDay.Month(), anchorDay.Day(), eMin/60, eMin%60, 0, 0, loc)
				}
			} else {
				wEnd = nextDay
			}
			if wEnd.After(wStart) {
				raw = append(raw, businessTimeInterval{start: wStart, end: wEnd})
			}
		}
	}
	if len(raw) == 0 {
		return nil
	}
	sort.Slice(raw, func(i, j int) bool {
		if !raw[i].start.Equal(raw[j].start) {
			return raw[i].start.Before(raw[j].start)
		}
		return raw[i].end.Before(raw[j].end)
	})
	_ = prevISO
	merged := make([]businessTimeInterval, 0, len(raw))
	cur := raw[0]
	for _, iv := range raw[1:] {
		if !iv.start.After(cur.end) {
			if iv.end.After(cur.end) {
				cur.end = iv.end
			}
		} else {
			merged = append(merged, cur)
			cur = iv
		}
	}
	merged = append(merged, cur)
	return merged
}

// CalculateActiveBusinessSecondsPG integrates active business seconds across `[from, to)`
// respecting IANA timezone (including DST shifts), weekly operating windows (including overnight
// shifts and merged overlapping windows), holidays, and arbitrary multi-day/week outages (`B18`).
func CalculateActiveBusinessSecondsPG(ianaTZ, weeklyWindowsJSON string, holidays []string, from, to time.Time) int32 {
	if !to.After(from) {
		return 0
	}
	trimmedWin := strings.TrimSpace(weeklyWindowsJSON)
	if trimmedWin == "" || trimmedWin == "[]" {
		secs := int64(to.Sub(from) / time.Second)
		if secs > math.MaxInt32 {
			return math.MaxInt32
		}
		return int32(secs)
	}
	var windows []businessWindowSpec
	if err := json.Unmarshal([]byte(trimmedWin), &windows); err != nil || len(windows) == 0 {
		secs := int64(to.Sub(from) / time.Second)
		if secs > math.MaxInt32 {
			return math.MaxInt32
		}
		return int32(secs)
	}

	loc := parseBusinessCalendarLocation(ianaTZ)
	holidaySet := parseBusinessHolidaySet(holidays)
	curLocal := from.In(loc)
	endLocal := to.In(loc)
	anchorDay := time.Date(curLocal.Year(), curLocal.Month(), curLocal.Day(), 0, 0, 0, 0, loc)

	var totalSecs int64
	const maxDays = 3660 // 10-year safety guard
	for d := 0; d < maxDays && anchorDay.Before(endLocal); d++ {
		for _, iv := range mergedDayIntervals(anchorDay, loc, windows, holidaySet) {
			s := iv.start
			e := iv.end
			if curLocal.After(s) {
				s = curLocal
			}
			if endLocal.Before(e) {
				e = endLocal
			}
			if e.After(s) {
				totalSecs += int64(e.Sub(s) / time.Second)
			}
		}
		anchorDay = anchorDay.AddDate(0, 0, 1)
	}
	if totalSecs > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(totalSecs)
}

// ProjectBusinessDeadline projects the exact UTC breach timestamp after consuming
// `remainingBusinessSecs` of active business calendar time starting at `from` (`B18`).
// Handles weekends, holidays, DST transitions, overnight shifts, and multi-day gaps.
func ProjectBusinessDeadline(ianaTZ, weeklyWindowsJSON string, holidays []string, from time.Time, remainingBusinessSecs int32) time.Time {
	base := from.UTC().Truncate(time.Second)
	if remainingBusinessSecs <= 0 {
		return base
	}
	trimmedWin := strings.TrimSpace(weeklyWindowsJSON)
	if trimmedWin == "" || trimmedWin == "[]" {
		return base.Add(time.Duration(remainingBusinessSecs) * time.Second)
	}
	var windows []businessWindowSpec
	if err := json.Unmarshal([]byte(trimmedWin), &windows); err != nil || len(windows) == 0 {
		return base.Add(time.Duration(remainingBusinessSecs) * time.Second)
	}

	loc := parseBusinessCalendarLocation(ianaTZ)
	holidaySet := parseBusinessHolidaySet(holidays)
	cur := base.In(loc)
	anchorDay := time.Date(cur.Year(), cur.Month(), cur.Day(), 0, 0, 0, 0, loc)
	rem := int64(remainingBusinessSecs)

	const maxDays = 3660 // 10-year guard against calendars with 0 active days
	for d := 0; d < maxDays; d++ {
		for _, iv := range mergedDayIntervals(anchorDay, loc, windows, holidaySet) {
			if !iv.end.After(cur) {
				continue
			}
			effStart := iv.start
			if cur.After(effStart) {
				effStart = cur
			}
			avail := int64(iv.end.Sub(effStart) / time.Second)
			if avail <= 0 {
				continue
			}
			if avail >= rem {
				return effStart.Add(time.Duration(rem) * time.Second).UTC()
			}
			rem -= avail
			cur = iv.end
		}
		anchorDay = anchorDay.AddDate(0, 0, 1)
		if anchorDay.After(cur) {
			cur = anchorDay
		}
	}
	return base.Add(time.Duration(remainingBusinessSecs) * time.Second)
}

// ProjectDeadlineWithCalculator projects `projected_breach_at` using `ProjectBusinessDeadline`
// when calendar windows are persisted in SQL, OR by monotonic exponential+binary search over
// a custom `calcBusinessSeconds` callback when DB calendar fields are unset (`B18`).
func ProjectDeadlineWithCalculator(
	ianaTZ, weeklyWindowsJSON string,
	holidays []string,
	from time.Time,
	remainingBusinessSecs int32,
	calcBusinessSeconds func(ianaTZ, weeklyWindowsJSON string, holidays []string, from, to time.Time) int32,
) time.Time {
	base := from.UTC().Truncate(time.Second)
	if remainingBusinessSecs <= 0 {
		return base
	}
	trimmedWin := strings.TrimSpace(weeklyWindowsJSON)
	if trimmedWin != "" && trimmedWin != "[]" {
		return ProjectBusinessDeadline(ianaTZ, weeklyWindowsJSON, holidays, base, remainingBusinessSecs)
	}
	if calcBusinessSeconds == nil {
		return base.Add(time.Duration(remainingBusinessSecs) * time.Second)
	}
	// Fast O(1) check for 24x7 calendars: wall-clock elapsed equals business elapsed.
	wallTarget := base.Add(time.Duration(remainingBusinessSecs) * time.Second)
	if calcBusinessSeconds(ianaTZ, weeklyWindowsJSON, holidays, base, wallTarget) >= remainingBusinessSecs {
		return wallTarget
	}
	// Caller supplied a custom business-calendar closure (even without a DB calendar row):
	// bracket `[lo, hi]` exponentially and binary-search to the exact second!
	lo := int64(remainingBusinessSecs)
	hi := max(lo*2, int64(3600))
	const maxHorizonSecs = int64(366 * 2 * 86400) // 2 years
	for hi < maxHorizonSecs {
		if calcBusinessSeconds(ianaTZ, weeklyWindowsJSON, holidays, base, base.Add(time.Duration(hi)*time.Second)) >= remainingBusinessSecs {
			break
		}
		lo = hi
		hi *= 2
	}
	if hi > maxHorizonSecs {
		hi = maxHorizonSecs
	}
	if calcBusinessSeconds(ianaTZ, weeklyWindowsJSON, holidays, base, base.Add(time.Duration(hi)*time.Second)) < remainingBusinessSecs {
		return wallTarget
	}
	for lo < hi {
		mid := lo + (hi-lo)/2
		if calcBusinessSeconds(ianaTZ, weeklyWindowsJSON, holidays, base, base.Add(time.Duration(mid)*time.Second)) >= remainingBusinessSecs {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return base.Add(time.Duration(lo) * time.Second)
}

// NormalizeSLALifecycleToken maps internal/TMF lifecycle state variants onto a canonical token
// so `PauseOnStates` (`["held", "pending"]` vs `"AWAITING_CLIENT_INFO"` / `"WAITING_CUSTOMER"`)
// and terminal checks behave identically across PostgreSQL and in-memory engines (`M3H-Q5` / `H-15` / `B06`).
func NormalizeSLALifecycleToken(raw string) string {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	cleaned = strings.ReplaceAll(cleaned, "_", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	if strings.HasPrefix(cleaned, "awaiting") || cleaned == "onhold" || cleaned == "waitingforcustomer" || cleaned == "waitingcustomer" {
		return "held"
	}
	return cleaned
}

func IsTerminalSLAState(lifecycleState, metricKind string) bool {
	norm := NormalizeSLALifecycleToken(lifecycleState)
	switch norm {
	case "resolved", "closed", "cancelled", "canceled", "completed", "rejected", "failed", "aborted", "compensationfailed":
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
		// Treat `held` and `pending` as aliases for `AWAITING_*` / `WAITING_CUSTOMER` holds unless explicitly omitted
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

// AdvanceTenantSLATimersFromCursor scans active/running timers using a durable
// `(projected_breach_at, id)` keyset cursor (`Pass A`), followed by a targeted resume/complete
// pass (`Pass B`) that skips still-paused timers in SQL so a prefix of 1,024+ paused timers
// can NEVER starve active SLA timers (`B18`).
func (s *Store) AdvanceTenantSLATimersFromCursor(
	ctx context.Context,
	sess SessionContext,
	tenantID, systemActorID string,
	now time.Time,
	startCursor SLAScanCursor,
	maxBatches int,
	calcBusinessSeconds func(ianaTZ, weeklyWindowsJSON string, holidays []string, from, to time.Time) int32,
	thresholdDelivery func(SLATimerEscalationEvent) ([]byte, error),
) ([]SLATimerEscalationEvent, SLAScanCursor, error) {
	if calcBusinessSeconds == nil {
		calcBusinessSeconds = CalculateActiveBusinessSecondsPG
	}
	if maxBatches <= 0 {
		maxBatches = 1024 // Up to 65,536 active timers per full drain
	}
	tickWhole := now.UTC().Truncate(time.Second)
	var escalations []SLATimerEscalationEvent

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
		SortDueAt             time.Time
		Warned75              bool
		Warned90              bool
		Breached              bool
		PauseOnStates         []string
		CalTZ                 string
		CalWindowsJSON        string
		CalHolidays           []string
	}

	processClaimed := func(tx pgx.Tx, defTZ, defWindowsJSON string, defHolidays []string, claimed []claimedTimer) error {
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
				remSecs := max(int32(0), ct.TargetSecs-totalActive)
				projBreach := ProjectDeadlineWithCalculator(tz, winJSON, holidays, tickWhole, remSecs, calcBusinessSeconds)
				if _, uErr := tx.Exec(ctx, `
					UPDATE public.work_item_sla_timers
					   SET clock_running = true,
					       last_resumed_at = $3,
					       projected_breach_at = $4,
					       paused_at = NULL
					 WHERE tenant_id = $1::UUID AND id = $2::UUID
				`, tenantID, ct.TimerID, tickWhole, projBreach); uErr != nil {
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
			projBreach := ProjectDeadlineWithCalculator(tz, winJSON, holidays, tickWhole, remSecs, calcBusinessSeconds)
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
					"envelope_kind":     "SLA_TIMER_UPDATE",
					"id":                ct.WorkItemID,
					"tenantId":          tenantID,
					"displayKey":        ct.DisplayKey,
					"metricKind":        metricLower,
					"slaEscalation":     threshold,
					"activeSecs":        totalActive,
					"targetSecs":        ct.TargetSecs,
					"projectedBreachAt": projBreach.UTC().Format(time.RFC3339Nano),
					"clockRunning":      true,
					"warned75Pct":       newW75,
					"warned90Pct":       newW90,
					"breached":          newBreach,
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

				event := SLATimerEscalationEvent{
					TenantID:          tenantID,
					WorkItemID:        ct.WorkItemID,
					DisplayKey:        ct.DisplayKey,
					MetricKind:        metricLower,
					ThresholdKind:     threshold,
					ActiveSecs:        totalActive,
					TargetSecs:        ct.TargetSecs,
					ProjectedBreachAt: projBreach,
				}
				payload, err := thresholdDelivery(event)
				if err != nil {
					return err
				}
				if len(payload) > 0 {
					if err := queueDeliveryTx(ctx, tx, id.NewV7(), tenantID, Independent, payload); err != nil {
						return err
					}
				}
				escalations = append(escalations, event)
			}
		}
		return nil
	}

	curCursor := startCursor
	const batchSize = 64

	// Pass A: Active/running timers ordered by `(COALESCE(projected_breach_at, last_resumed_at), id)`
	// using a keyset cursor. Paused timers (`clock_running = false`) NEVER enter this query!
	for batch := 0; batch < maxBatches; batch++ {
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

			hasCursor := !curCursor.LastDueAt.IsZero() && id.IsUUID(curCursor.LastTimerID)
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
				       COALESCE(t.projected_breach_at, t.last_resumed_at) AS sort_due_at,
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
				   AND t.clock_running = true
				   AND (
				       NOT $2::BOOLEAN
				       OR (COALESCE(t.projected_breach_at, t.last_resumed_at), t.id) > ($3::TIMESTAMPTZ, $4::UUID)
				   )
				 ORDER BY COALESCE(t.projected_breach_at, t.last_resumed_at) ASC, t.id ASC
				 LIMIT $5
				   FOR UPDATE OF t SKIP LOCKED
			`, tenantID, hasCursor, nullableTime(curCursor.LastDueAt), nullableUUID(curCursor.LastTimerID), batchSize)
			if qErr != nil {
				return qErr
			}
			var claimed []claimedTimer
			for rows.Next() {
				var ct claimedTimer
				if sErr := rows.Scan(
					&ct.TimerID, &ct.WorkItemID, &ct.DisplayKey, &ct.LifecycleState, &ct.VisibilityStr,
					&ct.MetricKind, &ct.TargetSecs, &ct.AccumulatedActiveSecs, &ct.ClockRunning,
					&ct.LastResumedAt, &ct.SortDueAt, &ct.Warned75, &ct.Warned90, &ct.Breached,
					&ct.PauseOnStates, &ct.CalTZ, &ct.CalWindowsJSON, &ct.CalHolidays,
				); sErr != nil {
					rows.Close()
					return sErr
				}
				claimed = append(claimed, ct)
			}
			if rErr := rows.Err(); rErr != nil {
				rows.Close()
				return rErr
			}
			rows.Close()
			batchCount = len(claimed)
			if batchCount == 0 {
				curCursor.Exhausted = true
				return nil
			}
			last := claimed[len(claimed)-1]
			curCursor = SLAScanCursor{
				LastDueAt:   last.SortDueAt.UTC(),
				LastTimerID: last.TimerID,
				Exhausted:   batchCount < batchSize,
			}
			return processClaimed(tx, defTZ, defWindowsJSON, defHolidays, claimed)
		})
		if err != nil {
			return escalations, curCursor, err
		}
		if batchCount < batchSize {
			break
		}
	}

	// Pass B: Resume or complete paused timers (`clock_running = false`) ONLY when their work item
	// is no longer in a paused hold state (skipping all still-paused timers directly in SQL!).
	var resumeCursorID string
	for batch := 0; batch < 16; batch++ {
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
				       COALESCE(t.projected_breach_at, t.last_resumed_at) AS sort_due_at,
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
				   AND t.clock_running = false
				   AND lower(w.lifecycle_state) NOT IN (
				       'held', 'pending', 'awaiting_client_info', 'awaiting_client_sign_off', 'waiting_customer'
				   )
				   AND ($2::UUID IS NULL OR t.id > $2::UUID)
				 ORDER BY t.id ASC
				 LIMIT $3
				   FOR UPDATE OF t SKIP LOCKED
			`, tenantID, nullableUUID(resumeCursorID), batchSize)
			if qErr != nil {
				return qErr
			}
			var claimed []claimedTimer
			for rows.Next() {
				var ct claimedTimer
				if sErr := rows.Scan(
					&ct.TimerID, &ct.WorkItemID, &ct.DisplayKey, &ct.LifecycleState, &ct.VisibilityStr,
					&ct.MetricKind, &ct.TargetSecs, &ct.AccumulatedActiveSecs, &ct.ClockRunning,
					&ct.LastResumedAt, &ct.SortDueAt, &ct.Warned75, &ct.Warned90, &ct.Breached,
					&ct.PauseOnStates, &ct.CalTZ, &ct.CalWindowsJSON, &ct.CalHolidays,
				); sErr != nil {
					rows.Close()
					return sErr
				}
				claimed = append(claimed, ct)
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
			resumeCursorID = claimed[len(claimed)-1].TimerID
			return processClaimed(tx, defTZ, defWindowsJSON, defHolidays, claimed)
		})
		if err != nil {
			return escalations, curCursor, err
		}
		if batchCount < batchSize {
			break
		}
	}

	return escalations, curCursor, nil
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
