package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

// WorkItemListFilter is normalized once, before either store reads its page.
type WorkItemListFilter struct {
	Kinds                []v1.WorkItemKind
	sqlStates            []string
	OnlySLABreached      bool
	ExcludeMSPInternal   bool
	AssignedTeamID       string
	AssigneePseudonymID  string
	RequesterPseudonymID string
	ImpactedCFSURI       string
	SearchQuery          string
	PageSize, Offset     int
}

func NewWorkItemListFilter(req *v1.ListWorkItemsRequest, offset, size int) (WorkItemListFilter, error) {
	actor := func(raw string) string {
		if strings.TrimSpace(raw) == "" {
			return ""
		}
		return id.CanonicalOrV5("actor", raw)
	}
	f := WorkItemListFilter{
		OnlySLABreached:      req.OnlySlaBreached,
		AssignedTeamID:       strings.TrimSpace(req.AssignedTeamId),
		AssigneePseudonymID:  actor(req.AssigneePseudonymId),
		RequesterPseudonymID: actor(req.RequesterPseudonymId),
		ImpactedCFSURI:       strings.TrimSpace(req.ImpactedCfsUri),
		SearchQuery:          strings.TrimSpace(req.SearchQuery),
		Offset:               offset, PageSize: size,
	}
	if strings.ContainsRune(f.SearchQuery, 0) || strings.ContainsRune(f.ImpactedCFSURI, 0) {
		return f, errors.New("work item filters cannot contain NUL")
	}
	if id.IsUUID(f.AssignedTeamID) {
		f.AssignedTeamID = strings.ToLower(f.AssignedTeamID)
	}
	for _, k := range req.Kinds {
		if k == v1.WorkItemKind_WORK_ITEM_KIND_UNSPECIFIED || slices.Contains(f.Kinds, k) {
			continue
		}
		if _, ok := v1.WorkItemKind_name[int32(k)]; !ok {
			return f, fmt.Errorf("unknown work item kind %d", k)
		}
		f.Kinds = append(f.Kinds, k)
	}
	// Filter by the displayed state. A command can resolve an order into
	// COMPLETED, but a RESOLVED filter must not include that order.
	for _, value := range req.LifecycleStates {
		state := strings.ToUpper(strings.TrimSpace(value))
		if state == "" {
			continue
		}
		stored := ToSQLLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_UNSPECIFIED, state)
		if strings.ContainsRune(state, 0) || FromSQLLifecycleState(stored) != state {
			return f, errors.New("expected a work item lifecycle state")
		}
		f.sqlStates = append(f.sqlStates, stored)
	}
	return f, nil
}

func (f WorkItemListFilter) Matches(wi *v1.WorkItem) bool {
	if len(f.Kinds) > 0 && !slices.Contains(f.Kinds, wi.Kind) {
		return false
	}
	if len(f.sqlStates) > 0 && !slices.Contains(f.sqlStates, ToSQLLifecycleState(wi.Kind, wi.LifecycleState)) {
		return false
	}
	if f.ExcludeMSPInternal && wi.Visibility == v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL {
		return false
	}
	if f.AssignedTeamID != "" && wi.AssignedTeamId != f.AssignedTeamID {
		return false
	}
	if f.ImpactedCFSURI != "" && !slices.Contains(wi.ImpactedCfsUris, f.ImpactedCFSURI) {
		return false
	}
	if f.AssigneePseudonymID != "" && (wi.AssigneePseudonymId == "" || id.CanonicalOrV5("actor", wi.AssigneePseudonymId) != f.AssigneePseudonymID) {
		return false
	}
	if f.RequesterPseudonymID != "" && (wi.RequesterPseudonymId == "" || id.CanonicalOrV5("actor", wi.RequesterPseudonymId) != f.RequesterPseudonymID) {
		return false
	}
	if f.OnlySLABreached && !slices.ContainsFunc(wi.SlaTimers, func(timer *v1.SlaTimerSnapshot) bool { return timer.GetBreached() }) {
		return false
	}
	if f.SearchQuery != "" {
		needle := strings.ToLower(f.SearchQuery)
		for _, field := range []string{wi.DisplayKey, wi.Title, wi.DescriptionTokenizedMd, wi.PrimaryResourceUri} {
			if strings.Contains(strings.ToLower(field), needle) {
				return true
			}
		}
		return false
	}
	return true
}

func (s *Store) ListWorkItems(ctx context.Context, sess SessionContext) ([]*v1.WorkItem, error) {
	items, _, _, err := s.ListWorkItemsFiltered(ctx, sess, WorkItemListFilter{})
	return items, err
}

func (s *Store) ListWorkItemsFiltered(ctx context.Context, sess SessionContext, f WorkItemListFilter) ([]*v1.WorkItem, int64, bool, error) {
	var clauses []string
	var args []any
	bind := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	if len(f.Kinds) > 0 {
		kinds := make([]string, 0, len(f.Kinds))
		for _, k := range f.Kinds {
			kinds = append(kinds, ToSQLWorkItemKind(k))
		}
		clauses = append(clauses, "w.kind = ANY("+bind(kinds)+"::text[]::work_item_kind[])")
	}
	if len(f.sqlStates) > 0 {
		clauses = append(clauses, "w.lifecycle_state = ANY("+bind(f.sqlStates)+"::text[])")
	}
	if f.ExcludeMSPInternal {
		clauses = append(clauses, "w.visibility <> 'msp_internal'")
	}
	if f.OnlySLABreached {
		clauses = append(clauses, `EXISTS (
   SELECT 1 FROM public.work_item_sla_timers tm
   WHERE tm.tenant_id = w.tenant_id AND tm.work_item_id = w.id AND tm.breached
  )`)
	}
	if f.AssigneePseudonymID != "" {
		clauses = append(clauses, "w.assignee_pseudonym_id = "+bind(f.AssigneePseudonymID)+"::uuid")
	}
	if f.RequesterPseudonymID != "" {
		clauses = append(clauses, "w.requester_pseudonym_id = "+bind(f.RequesterPseudonymID)+"::uuid")
	}
	if f.AssignedTeamID != "" {
		if !id.IsUUID(f.AssignedTeamID) {
			return nil, 0, false, nil
		}
		clauses = append(clauses, "w.assigned_team_id = "+bind(f.AssignedTeamID)+"::uuid")
	}
	if f.ImpactedCFSURI != "" {
		clauses = append(clauses, "w.impacted_cfs_uris @> ARRAY["+bind(f.ImpactedCFSURI)+"]::text[]")
	}
	if f.SearchQuery != "" {
		q := bind(f.SearchQuery)
		clauses = append(clauses, fmt.Sprintf(`(strpos(lower(w.display_key), lower(%[1]s)) > 0
   OR strpos(lower(w.title), lower(%[1]s)) > 0
   OR strpos(lower(w.description_tokenized_md), lower(%[1]s)) > 0
   OR strpos(lower(w.primary_resource_uri), lower(%[1]s)) > 0)`, q))
	}
	from := " FROM public.work_items w"
	if len(clauses) > 0 {
		from += " WHERE " + strings.Join(clauses, " AND ")
	}
	predicates := len(args)
	query := "SELECT " + workItemSelectCols + from + ` ORDER BY w.priority, w.tenant_id, w.display_key COLLATE "C", w.id`
	limit, offset := min(f.PageSize, 500), max(f.Offset, 0)
	if limit > 0 {
		query += " LIMIT " + bind(limit)
	}
	if offset > 0 {
		query += " OFFSET " + bind(offset)
	}

	var items []*v1.WorkItem
	var count int64
	// Keep the page, count and child records at a single snapshot. An empty
	// page beyond the end has no row from which to read a window count.
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*v1.WorkItem, error) { return scanWorkItemBaseRow(row.Scan) })
		if err != nil {
			return err
		}
		if (limit > 0 && len(items) == limit) || (offset > 0 && len(items) == 0) {
			if err := tx.QueryRow(ctx, "SELECT count(*)"+from, args[:predicates]...).Scan(&count); err != nil {
				return err
			}
		} else {
			count = int64(offset) + int64(len(items))
		}
		return hydrateWorkItemChildrenTx(ctx, tx, items)
	})
	return items, count, count > int64(offset)+int64(len(items)), err
}
