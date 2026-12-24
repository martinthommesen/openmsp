package graph

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/martinthommesen/openmsp/internal/id"
)

var (
	ErrStaleAlias   = errors.New("the mapping changed or no longer exists. Refresh the aliases before saving")
	ErrInvalidAlias = errors.New("invalid entity alias")
)

type Alias struct {
	URI, CanonicalURI, Source, Revision string
	UpdatedAt                           time.Time
}

func aliasURI(raw string) bool {
	if raw == "" || strings.ContainsFunc(raw, unicode.IsSpace) || strings.ContainsRune(raw, '|') {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme != "" && (u.Host != "" || u.Path != "" || u.Opaque != "")
}

func NormalizeAliases(input []Alias) ([]Alias, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("%w: supply at least one mapping", ErrInvalidAlias)
	}
	out := make([]Alias, len(input))
	seen := make(map[string]bool, len(input))
	for i, a := range input {
		a.URI = strings.TrimSpace(a.URI)
		a.CanonicalURI = strings.TrimSpace(a.CanonicalURI)
		a.Source = strings.TrimSpace(a.Source)
		if a.Source == "" {
			a.Source = "manual"
		}
		parts := strings.Split(a.CanonicalURI, ":")
		if !aliasURI(a.URI) || !aliasURI(a.CanonicalURI) || len(parts) < 3 || parts[0] != "sid" || parts[1] == "" || parts[2] == "" {
			return nil, fmt.Errorf("%w: mapping %d requires an external URI and a canonical SID URI", ErrInvalidAlias, i+1)
		}
		if a.URI == a.CanonicalURI || seen[a.URI] {
			return nil, fmt.Errorf("%w: duplicate or self-referencing mapping %d", ErrInvalidAlias, i+1)
		}
		if a.Revision != "" && !id.IsUUID(a.Revision) {
			return nil, fmt.Errorf("%w: mapping %d has an invalid revision", ErrInvalidAlias, i+1)
		}
		seen[a.URI] = true
		out[i] = a
	}
	return out, nil
}

// A graph lookup resolves exactly one hop. Check the final set so the
// outcome does not depend on the order of edits within a request.
func PlanAliases(current map[string]Alias, edits []Alias, now time.Time) ([]Alias, error) {
	view := maps.Clone(current)
	if view == nil {
		view = make(map[string]Alias)
	}
	result := make([]Alias, len(edits))
	for i, a := range edits {
		if view[a.URI].Revision != a.Revision {
			return nil, ErrStaleAlias
		}
		a.Revision = id.NewV7()
		a.UpdatedAt = now
		view[a.URI] = a
		result[i] = a
	}
	for _, a := range view {
		if _, chained := view[a.CanonicalURI]; chained {
			return nil, fmt.Errorf("%w: map each alias directly to a canonical node", ErrInvalidAlias)
		}
	}
	return result, nil
}

func (e *Engine) SaveAliases(tenantID string, edits []Alias) error {
	normalized, err := NormalizeAliases(edits)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	changes, err := PlanAliases(e.aliases[tenantID], normalized, time.Now().UTC())
	if err != nil {
		return err
	}
	for _, a := range changes {
		e.storeAlias(tenantID, a)
	}
	return nil
}

// RestoreAlias loads an already committed row into a snapshot engine.
func (e *Engine) RestoreAlias(tenantID string, a Alias) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.storeAlias(tenantID, a)
}

func (e *Engine) storeAlias(tenantID string, a Alias) {
	if e.aliases[tenantID] == nil {
		e.aliases[tenantID] = make(map[string]Alias)
	}
	e.aliases[tenantID][a.URI] = a
}

func (e *Engine) ListAliases(tenantID, canonical string) []Alias {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []Alias
	for _, a := range e.aliases[tenantID] {
		if canonical == "" || a.CanonicalURI == canonical {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URI < out[j].URI })
	return out
}

func (e *Engine) DeleteAlias(tenantID, uri, revision string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if revision == "" || e.aliases[tenantID][uri].Revision != revision {
		return ErrStaleAlias
	}
	delete(e.aliases[tenantID], uri)
	return nil
}

func (e *Engine) resolveURI(tenantID, uri string) string {
	uri = strings.TrimSpace(uri)
	if a, ok := e.aliases[tenantID][uri]; ok {
		return a.CanonicalURI
	}
	return uri
}

func (e *Engine) ResolveAliases(tenant string, uris []string) []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	resolved := make([]string, len(uris))
	for i, uri := range uris {
		resolved[i] = e.resolveURI(tenant, uri)
	}
	return resolved
}
