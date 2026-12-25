package graph

import (
	"cmp"
	"slices"
	"time"
)

const (
	maxCorrelatedChanges = 15
	MaxChangeLookback    = 7 * 24 * time.Hour
)

type correlationWindow struct{ start, end, now int64 }

// Both stores compare at millisecond resolution and allow a minute of clock skew.
func changeWindow(now time.Time, lookback time.Duration) correlationWindow {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if lookback <= 0 || lookback > MaxChangeLookback {
		lookback = 2 * time.Hour
	}
	return correlationWindow{start: now.Add(-lookback).UnixMilli(), end: now.Add(time.Minute).UnixMilli(), now: now.UnixMilli()}
}

// JSON attributes arrive as float64. Time must round-trip exactly through
// the SID properties, Bolt and a google.protobuf.Timestamp.
func epochMillis(value any) (int64, bool) {
	var ms int64
	switch v := value.(type) {
	case int64:
		ms = v
	case int:
		ms = int64(v)
	case float64:
		ms = int64(v)
		if float64(ms) != v {
			return 0, false
		}
	default:
		return 0, false
	}
	year := time.UnixMilli(ms).UTC().Year()
	return ms, year >= 1 && year <= 9999
}

func eventTimeMS(attrs map[string]any, observed time.Time) int64 {
	if ms, ok := epochMillis(attrs["occurred_at_epoch_ms"]); ok {
		return ms
	}
	return observed.UnixMilli()
}

// CorrelateRecentChanges implements `TEMPLATE C` (commit-grouped GitOps root-cause correlation).
func (e *Engine) CorrelateRecentChanges(originTenantID, originURI string, traversableTenants map[string]bool, lookback time.Duration, maxHops int, now time.Time) []CorrelatedChange {
	window := changeWindow(now, lookback)
	e.mu.RLock()
	defer e.mu.RUnlock()
	dist := e.distancesLocked(originTenantID, originURI, traversableTenants, maxHops, "DEPENDS_ON", "REALIZED_BY")
	if len(dist) == 0 {
		return nil
	}

	byChange := make(map[string]*CorrelatedChange)
	for _, edge := range e.edges {
		if !edge.Active || edge.Predicate != "MODIFIED" || edge.SubjectTenantID != edge.ObjectTenantID {
			continue
		}
		depKey := nodeKey(edge.ObjectTenantID, edge.ObjectURI)
		hopDist, inNeighborhood := dist[depKey]
		if !inNeighborhood {
			continue
		}
		ck := nodeKey(edge.SubjectTenantID, edge.SubjectURI)
		chgNode := e.nodes[ck]
		if !activeLayer(chgNode, "change_event") {
			continue
		}
		occurred := eventTimeMS(chgNode.MergedProperties, chgNode.UpdatedAt)
		if occurred < window.start || occurred > window.end {
			continue
		}
		cc, exists := byChange[ck]
		if !exists {
			cc = &CorrelatedChange{
				ChangeTenantID:    chgNode.TenantID,
				ChangeURI:         chgNode.SidURI,
				ChangeKind:        chgNode.Subtype,
				CommitOrRunID:     strOrDefault(chgNode.MergedProperties["external_ref"], chgNode.SidURI),
				RepoURL:           strOrDefault(chgNode.MergedProperties["repo_url"], ""),
				RollbackTarget:    strOrDefault(chgNode.MergedProperties["rollback_ref"], ""),
				MinDependencyHops: hopDist,
				OccurredAt:        time.UnixMilli(occurred).UTC(),
			}
			byChange[ck] = cc
		}
		cc.ModifiedNodeURIs = append(cc.ModifiedNodeURIs, edge.ObjectURI)
		if hopDist < cc.MinDependencyHops {
			cc.MinDependencyHops = hopDist
		}
		if depNode := e.nodes[depKey]; depNode != nil && depNode.StaleAfterEpochMS <= window.now {
			cc.AnyModifiedStale = true
		}
	}

	if len(byChange) == 0 {
		return nil
	}
	for _, edge := range e.edges {
		if !edge.Active || edge.Predicate != "AUTHORED_BY" || edge.SubjectTenantID != edge.ObjectTenantID {
			continue
		}
		change := byChange[nodeKey(edge.SubjectTenantID, edge.SubjectURI)]
		if change == nil || !activeLayer(e.nodes[nodeKey(edge.ObjectTenantID, edge.ObjectURI)], "identity") {
			continue
		}
		if change.AuthorIdentityURI == "" || edge.ObjectURI < change.AuthorIdentityURI {
			change.AuthorIdentityURI = edge.ObjectURI
		}
	}

	out := make([]CorrelatedChange, 0, len(byChange))
	for key, c := range byChange {
		if c.AuthorIdentityURI == "" {
			c.AuthorIdentityURI = strOrDefault(e.nodes[key].MergedProperties["author_uri"], "")
		}
		slices.Sort(c.ModifiedNodeURIs)
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b CorrelatedChange) int {
		return cmp.Or(
			cmp.Compare(a.MinDependencyHops, b.MinDependencyHops), b.OccurredAt.Compare(a.OccurredAt),
			cmp.Compare(a.ChangeTenantID, b.ChangeTenantID), cmp.Compare(a.ChangeURI, b.ChangeURI),
		)
	})
	if len(out) > maxCorrelatedChanges {
		out = out[:maxCorrelatedChanges]
	}
	return out
}
