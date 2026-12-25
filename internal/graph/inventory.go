package graph

import (
	"cmp"
	"slices"
	"sort"
	"strings"
)

// URIWindow uses a strict continuation within one tenant. Multi-tenant
// TMF reads use offsets and break ties by tenant ID. A zero limit means
// the caller needs all matches.
type URIWindow struct {
	After         string
	Offset, Limit int
	IncludeTotal  bool
}

func pageByURI[T any](rows []T, w URIWindow, uri func(T) string) ([]T, int64) {
	var total int64
	if w.IncludeTotal {
		total = int64(len(rows))
	}
	start := min(w.Offset, len(rows))
	if w.After != "" {
		start = sort.Search(len(rows), func(i int) bool { return uri(rows[i]) > w.After })
	}
	rows = rows[start:]
	if w.Limit > 0 {
		rows = rows[:min(w.Limit, len(rows))]
	}
	return rows, total
}

// NodeFilter matches operational inventory within an authorized set of tenants.
// A URI may be an alias and resolves independently in each tenant.
type NodeFilter struct {
	URI     string
	Name    string
	Page    URIWindow
	Layer   string
	Subtype string
}

func (e *Engine) Inventory(tenantIDs []string, filter NodeFilter) ([]NodeSnapshot, int64) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	scope := make(map[string]bool, len(tenantIDs))
	for _, tid := range tenantIDs {
		scope[tid] = true
	}
	var matches []*NodeSnapshot
	appendNode := func(n *NodeSnapshot) {
		if n == nil || !n.Active || (filter.Layer != "" && n.SidLayer != filter.Layer) || (filter.Subtype != "" && n.Subtype != filter.Subtype) {
			return
		}
		if filter.Name == "" || strings.EqualFold(n.DisplayName, filter.Name) {
			matches = append(matches, n)
		}
	}
	if filter.URI != "" {
		for tid := range scope {
			appendNode(e.nodes[nodeKey(tid, e.resolveURI(tid, filter.URI))])
		}
	} else {
		for _, n := range e.nodes {
			if scope[n.TenantID] {
				appendNode(n)
			}
		}
	}
	slices.SortFunc(matches, func(a, b *NodeSnapshot) int {
		return cmp.Or(cmp.Compare(a.SidURI, b.SidURI), cmp.Compare(a.TenantID, b.TenantID))
	})
	page, total := pageByURI(matches, filter.Page, func(n *NodeSnapshot) string { return n.SidURI })
	out := make([]NodeSnapshot, len(page))
	for i, n := range page {
		out[i] = cloneNodeSnapshot(n)
	}
	return out, total
}

func (e *Engine) ListAliases(tenantID, canonical string, w URIWindow) ([]Alias, int64) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []Alias
	for _, a := range e.aliases[tenantID] {
		if canonical == "" || a.CanonicalURI == canonical {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URI < out[j].URI })
	return pageByURI(out, w, func(a Alias) string { return a.URI })
}
