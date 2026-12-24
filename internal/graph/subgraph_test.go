package graph

import (
	"testing"
	"time"
)

func TestSubgraphKeepsTenantAndDepth(t *testing.T) {
	e := NewEngine("root")
	start := time.Now().UTC()
	for _, tenant := range []string{"a", "b"} {
		for _, uri := range []string{"shared", "mid", "far"} {
			if err := e.ApplyAssertion(Assertion{TenantID: tenant, Kind: "node_upsert", SubjectURI: uri, SubjectLayer: "resource", SourceConnector: "test", Now: start}); err != nil {
				t.Fatal(err)
			}
		}
		for _, pair := range [][2]string{{"shared", "mid"}, {"mid", "far"}} {
			if err := e.ApplyAssertion(Assertion{TenantID: tenant, Kind: "edge_upsert", SubjectLayer: "resource", SubjectURI: pair[0], ObjectLayer: "resource", ObjectURI: pair[1], Predicate: "DEPENDS_ON", SourceConnector: "test", Now: start}); err != nil {
				t.Fatal(err)
			}
		}
	}
	authorized := map[string]bool{"a": true, "b": true}
	for range 8 {
		nodes, edges := e.SubgraphFromRoot("a", "shared", authorized, 1)
		if len(nodes) != 2 || len(edges) != 1 || edges[0].SubjectTenantID != "a" || edges[0].ObjectURI != "mid" {
			t.Fatalf("one hop included an unrelated tenant or another level: %d nodes %d edges", len(nodes), len(edges))
		}
	}
}

func TestBlastRadiusLongerStalePath(t *testing.T) {
	e := NewEngine("root")
	now := time.Now().UTC()
	const tenant = "a"
	for _, item := range []struct{ uri, layer string }{{"app", "resource"}, {"proxy", "resource"}, {"service", "customer_facing_service"}} {
		if err := e.ApplyAssertion(Assertion{TenantID: tenant, Kind: "node_upsert", SubjectURI: item.uri, SubjectLayer: item.layer, SourceConnector: "test", Now: now}); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []struct {
		src, dst, layer string
		ttl             int
	}{{"service", "app", "customer_facing_service", 600}, {"service", "proxy", "customer_facing_service", 600}, {"proxy", "app", "resource", 1}} {
		if err := e.ApplyAssertion(Assertion{TenantID: tenant, Kind: "edge_upsert", SubjectLayer: a.layer, SubjectURI: a.src, ObjectLayer: "resource", ObjectURI: a.dst, Predicate: "DEPENDS_ON", SourceConnector: "test", TTLSeconds: a.ttl, Now: now}); err != nil {
			t.Fatal(err)
		}
	}
	report := e.ComputeBlastRadius(tenant, []string{"app"}, map[string]bool{tenant: true}, now.Add(10*time.Second))
	if len(report.AuthorizedImpacted) != 1 || !report.AuthorizedImpacted[0].HasStaleTopologyHop || report.AuthorizedImpacted[0].MinHopDistance != 1 {
		t.Errorf("stale path or minimum distance lost: %+v", report.AuthorizedImpacted)
	}
}
