package graph

import (
	"testing"
	"time"
)

func TestSourceMerging(t *testing.T) {
	now := time.Now().UTC()
	engine := NewEngine("provider")
	apply := func(a Assertion) {
		t.Helper()
		if err := engine.ApplyAssertion(a); err != nil {
			t.Fatal(err)
		}
	}
	node := Assertion{TenantID: "tenant", Kind: "node_upsert", SubjectLayer: "resource", SubjectURI: "sid:resource:checkout", SubjectSubtype: "Deployment", SourceConnector: "gitops", SourcePriority: 95, Attributes: map[string]any{"display_name": "Checkout", "require_client_prod_cosign": true}, Now: now, TTLSeconds: 30}
	apply(node)
	telemetry := node
	telemetry.SourceConnector = "otel"
	telemetry.SourcePriority = 40
	telemetry.SubjectSubtype = "Service"
	telemetry.Attributes = map[string]any{"display_name": "wrong", "require_client_prod_cosign": false}
	telemetry.TTLSeconds = 300
	apply(telemetry)
	before, ok := engine.GetNode("tenant", node.SubjectURI)
	if !ok || !before.RequireClientProdCosign || before.DisplayName != "Checkout" || before.Subtype != "Deployment" {
		t.Errorf("priority and co-sign lost: %+v", before)
	}
	telemetry.Kind = "node_retire"
	apply(telemetry)
	after, ok := engine.GetNode("tenant", node.SubjectURI)
	if !ok || !after.RequireClientProdCosign || after.Subtype != "Deployment" || after.StaleAfterEpochMS != now.Add(30*time.Second).UnixMilli() {
		t.Errorf("retirement corrupted existing contribution: %+v", after)
	}
	edge := Assertion{TenantID: node.TenantID, Kind: "edge_upsert", SubjectLayer: node.SubjectLayer, SubjectURI: node.SubjectURI, Predicate: "DEPENDS_ON", ObjectLayer: "resource", ObjectURI: "sid:resource:database", SourceConnector: "gitops", SourcePriority: 95, Now: now, TTLSeconds: 30}
	apply(edge)
	edge.SourceConnector = "otel"
	edge.SourcePriority = 40
	edge.TTLSeconds = 300
	apply(edge)
	edge.Kind = "edge_retire"
	apply(edge)
	// The relationship survives while the database endpoint is pending.
	pending, links := engine.SubgraphFromRoot(node.TenantID, node.SubjectURI, map[string]bool{node.TenantID: true}, 1)
	if len(pending) != 1 || len(links) != 0 {
		t.Fatalf("unexpected discovery before the database arrived: %+v %+v", pending, links)
	}
	apply(Assertion{TenantID: node.TenantID, Kind: "node_upsert", SubjectLayer: edge.ObjectLayer, SubjectURI: edge.ObjectURI, SourceConnector: "inventory", Now: now})
	_, edges := engine.SubgraphFromRoot(node.TenantID, node.SubjectURI, map[string]bool{node.TenantID: true}, 1)
	if len(edges) != 1 || edges[0].HighestSource != "gitops" || edges[0].StaleAfterEpochMS != now.Add(30*time.Second).UnixMilli() {
		t.Fatalf("surviving relationship lost: %+v", edges)
	}
}
