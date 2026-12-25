package postgres

import (
	"testing"
	"time"

	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestGraphRestoresOriginalDeadlinesAndIndependentAttributes(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	uri := "sid:resource:clock:" + id.NewV7()
	start := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	expired := graph.Assertion{TenantID: tenant, Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: uri, SubjectSubtype: "Probe", SourceConnector: "detector", TTLSeconds: 5, SourcePriority: 50, Now: start}
	expected := start.Add(5 * time.Second).UnixMilli()
	current := expired
	current.SourceConnector = "manual"
	current.SourcePriority = 100
	current.FreshnessPolicy = "human_attested"
	current.Attributes = map[string]any{"display_name": "Temporary label"}
	retire := current
	retire.Kind = "node_retire"
	retire.Now = start.Add(30 * time.Second)
	if _, err := st.AssertTopologyBatch(ctx, sess, []graph.Assertion{current, expired, retire}); err != nil {
		t.Fatal(err)
	}
	verify := func(source string, n graph.NodeSnapshot) {
		t.Helper()
		if n.DisplayName != uri || n.StaleAfterEpochMS != expected || len(n.ActiveSources) != 1 {
			t.Errorf("%s restored expired attributes or extended freshness: %+v", source, n)
		}
	}
	n, found, err := st.GetGraphNode(ctx, sess, tenant, uri)
	if err != nil || !found {
		t.Fatalf("inventory read: %v %v", found, err)
	}
	verify("inventory", n)
	eng, _, err := st.hydrateAuthorizedSnapshotEngine(ctx, sess, "")
	if err != nil {
		t.Fatal(err)
	}
	fallback, ok := eng.GetNode(tenant, uri)
	if !ok {
		t.Fatal("node missing from fallback")
	}
	verify("fallback", fallback)
	snapshot, err := st.LoadAllCompactedGraphAssertions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range snapshot {
		if a.TenantID == tenant && a.SubjectURI == uri {
			_, stale := graph.BuildCompleteNodePropertyMap(12, a)
			if stale != expected {
				t.Errorf("cold projection renewed stale snapshot: got %d want %d", stale, expected)
			}
			return
		}
	}
	t.Fatal("missing cold projection")
}

func TestGraphSnapshotKeepsObservationMilliseconds(t *testing.T) {
	store, _, tenant, _, sess := openHardeningTestStore(t)
	observed := time.Date(2026, 12, 15, 12, 4, 23, 876543210, time.UTC)
	resource := "sid:resource:meter:" + id.NewV7()
	change := "sid:change:" + id.NewV7()
	_, err := store.AssertTopologyBatch(t.Context(), sess, []graph.Assertion{
		{TenantID: tenant, Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: resource, Now: observed},
		{TenantID: tenant, Kind: "node_upsert", SubjectLayer: "change_event", SubjectURI: change, Now: observed},
		{TenantID: tenant, Kind: "edge_upsert", SubjectLayer: "change_event", SubjectURI: change, Predicate: "MODIFIED", ObjectLayer: "resource", ObjectURI: resource, Now: observed},
	})
	if err != nil {
		t.Fatal(err)
	}
	n, ok, err := store.GetGraphNode(t.Context(), sess, tenant, change)
	if err != nil || !ok || n.UpdatedAt.UnixMilli() != observed.UnixMilli() {
		t.Fatalf("inventory observation: %v %t %v", n.UpdatedAt, ok, err)
	}
	changes, err := store.CorrelateFallbackRecentChanges(t.Context(), sess, "", tenant, resource, time.Hour, 1, observed.Add(time.Hour))
	if err != nil || len(changes) != 1 || changes[0].OccurredAt.UnixMilli() != observed.UnixMilli() {
		t.Fatalf("exact inclusive window lost change: %+v %v", changes, err)
	}
}
