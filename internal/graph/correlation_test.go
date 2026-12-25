package graph

import (
	"fmt"
	"testing"
	"time"
)

func TestChangeCorrelationRanksEqualTimesBeforeLimiting(t *testing.T) {
	e := NewEngine("infra")
	now := time.Date(2026, 12, 4, 11, 27, 9, 900123456, time.UTC)
	at := now.Add(-time.Minute).UnixMilli()
	batch := []Assertion{
		{Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: "api"},
		{Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: "worker"},
		{Kind: "edge_upsert", SubjectLayer: "resource", SubjectURI: "api", Predicate: "DEPENDS_ON", ObjectURI: "worker", ObjectLayer: "resource"},
	}
	addChange := func(name, target string, ms int64) {
		batch = append(batch, Assertion{Kind: "node_upsert", SubjectLayer: "change_event", SubjectURI: name, Attributes: map[string]any{"occurred_at_epoch_ms": ms}},
			Assertion{Kind: "edge_upsert", SubjectLayer: "change_event", SubjectURI: name, Predicate: "MODIFIED", ObjectLayer: "resource", ObjectURI: target})
	}
	for i := 17; i >= 0; i-- {
		addChange(fmt.Sprintf("c%02d", i), "worker", at)
	}
	addChange("local", "api", at-1)
	addChange("expired", "api", now.Add(-time.Hour).UnixMilli()-1)
	addChange("future", "worker", now.Add(time.Minute).UnixMilli()+1)
	for i := range batch {
		batch[i].TenantID = "service"
		batch[i].Now = now
	}
	if _, err := e.ApplyAssertions(batch); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		changes := e.CorrelateRecentChanges("service", "api", map[string]bool{"service": true}, time.Hour, 1, now)
		if len(changes) != 15 || changes[0].ChangeURI != "local" || changes[0].MinDependencyHops != 0 {
			t.Fatalf("want local change then 14 tied changes, got %v", changes)
		}
		for i, c := range changes[1:] {
			if c.ChangeURI != fmt.Sprintf("c%02d", i) || c.MinDependencyHops != 1 || c.OccurredAt.UnixMilli() != at {
				t.Fatalf("rank %d: %+v", i+2, c)
			}
		}
	}
}

func TestChangeCorrelationUsesTheActiveAuthorInTheChangeTenant(t *testing.T) {
	e := NewEngine("infra")
	now := time.Now().UTC()
	apply := func(a Assertion) {
		t.Helper()
		a.Now = now
		a.CallerIsMSP = true
		if err := e.ApplyAssertion(a); err != nil {
			t.Fatal(err)
		}
	}
	for _, tenant := range []string{"a", "infra"} {
		apply(Assertion{TenantID: tenant, Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: "api"})
		apply(Assertion{TenantID: tenant, Kind: "node_upsert", SubjectLayer: "change_event", SubjectURI: "change", Attributes: map[string]any{"author_uri": "metadata"}})
		apply(Assertion{TenantID: tenant, Kind: "edge_upsert", SubjectLayer: "change_event", SubjectURI: "change", Predicate: "MODIFIED", ObjectTenantID: "a", ObjectLayer: "resource", ObjectURI: "api"})
	}
	for _, name := range []string{"z", "a"} {
		apply(Assertion{TenantID: "a", Kind: "node_upsert", SubjectLayer: "identity", SubjectURI: name})
		apply(Assertion{TenantID: "a", Kind: "edge_upsert", SubjectLayer: "change_event", SubjectURI: "change", Predicate: "AUTHORED_BY", ObjectLayer: "identity", ObjectURI: name})
	}
	visible := map[string]bool{"a": true, "infra": true}
	for _, want := range []string{"a", "z", "metadata"} {
		changes := e.CorrelateRecentChanges("a", "api", visible, time.Hour, 2, now)
		if len(changes) != 1 || changes[0].ChangeTenantID != "a" || changes[0].AuthorIdentityURI != want {
			t.Fatalf("expected one local change by %q, got %+v", want, changes)
		}
		if want != "metadata" {
			apply(Assertion{TenantID: "a", Kind: "node_retire", SubjectLayer: "identity", SubjectURI: want})
		}
	}
}

func TestChangeCorrelationRequiresAssertedChangeAndAuthor(t *testing.T) {
	e := NewEngine("infra")
	now := time.Now().UTC()
	for _, a := range []Assertion{
		{Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: "root"},
		{Kind: "edge_upsert", SubjectURI: "change", SubjectLayer: "change_event", Predicate: "MODIFIED", ObjectLayer: "resource", ObjectURI: "root"},
		{Kind: "edge_upsert", SubjectURI: "change", SubjectLayer: "change_event", Predicate: "AUTHORED_BY", ObjectLayer: "identity", ObjectURI: "pending"},
	} {
		a.TenantID = "tenant"
		a.Now = now
		if err := e.ApplyAssertion(a); err != nil {
			t.Fatal(err)
		}
	}
	read := func(visible bool) []CorrelatedChange {
		return e.CorrelateRecentChanges("tenant", "root", map[string]bool{"tenant": visible}, time.Hour, 3, now)
	}
	if result := read(true); len(result) != 0 {
		t.Errorf("inferred a change from a stub: %+v", result)
	}
	if err := e.ApplyAssertion(Assertion{Kind: "node_upsert", TenantID: "tenant", SubjectLayer: "change_event", SubjectURI: "change", Now: now}); err != nil {
		t.Fatal(err)
	}
	if result := read(false); len(result) != 0 {
		t.Errorf("traversed a hidden root: %+v", result)
	}
	if result := read(true); len(result) != 1 || result[0].AuthorIdentityURI != "" {
		t.Errorf("inferred an author from a stub: %+v", result)
	}
}

func TestChangeTimestamp(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	occurred := now.Add(-time.Hour)
	a := Assertion{Kind: "node_upsert", TenantID: "tenant", SubjectLayer: "change_event", SubjectURI: "change", Now: now}
	for _, bad := range []any{nil, "yesterday", true, 1.5, int64(253402300800000), int64(-62135596800001)} {
		a.Attributes = map[string]any{"occurred_at_epoch_ms": bad}
		if err := a.Prepare(); err == nil {
			t.Errorf("accepted invalid epoch %v", bad)
		}
	}
	for _, ms := range []any{occurred.UnixMilli(), float64(occurred.UnixMilli())} {
		a.Attributes = map[string]any{"occurred_at_epoch_ms": ms, "last_observed_epoch_ms": int64(0)}
		if err := a.Prepare(); err != nil {
			t.Fatal(err)
		}
		props, _ := BuildCompleteNodePropertyMap(1, a)
		n := neo4jPropsToNodeSnapshot(props)
		if props["occurred_at_epoch_ms"] != occurred.UnixMilli() || !n.UpdatedAt.Equal(now) || n.MergedProperties["last_observed_epoch_ms"] != nil {
			t.Errorf("mixed observation and event clocks: %+v", n)
		}
	}
}
