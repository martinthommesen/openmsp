package integration

import (
	"context"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/server"
)

func seedGraphCollision(t *testing.T, ctx context.Context, client openmspv1connect.TopologyServiceClient) func(ctx context.Context) error {
	t.Helper()
	const origin = "sid:resource:site:api"
	const mid = "sid:resource:site:proxy"
	const service = "sid:cfs:site:service"
	const alias = "prom://site/api"
	const r = v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE
	const c = v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE
	node := func(uri string, layer v1.SidEntityLayer) *v1.GraphAssertionInput {
		return &v1.GraphAssertionInput{SubjectUri: uri, SubjectLayer: layer, AssertionKind: v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT, SubjectSubtype: "Site", AttributesJson: "{}", TtlSeconds: 3600}
	}
	edge := func(src, dst string, layer v1.SidEntityLayer, ttl int32) *v1.GraphAssertionInput {
		predicate := "DEPENDS_ON"
		if layer == c {
			predicate = "REALIZED_BY"
		}
		return &v1.GraphAssertionInput{SubjectUri: src, SubjectLayer: layer, ObjectUri: dst, ObjectLayer: r, Predicate: predicate, AssertionKind: v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT, TtlSeconds: ttl}
	}
	tenants := []string{id.DemoTenantFjordBankID, id.DemoTenantOsloLogisticsID}
	for _, tenant := range tenants {
		if _, err := client.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{TenantId: tenant, IdempotencyKey: id.NewV7(), Assertions: []*v1.GraphAssertionInput{
			node(origin, r), node(mid, r), node(service, c), edge(service, origin, c, 3600), edge(service, mid, c, 3600), edge(mid, origin, r, 1),
		}})); err != nil {
			t.Fatal(err)
		}
		if _, err := client.UpsertEntityAliases(ctx, connect.NewRequest(&v1.UpsertEntityAliasesRequest{TenantId: tenant, IdempotencyKey: id.NewV7(), Aliases: []*v1.EntityAlias{{AliasUri: alias, CanonicalSidUri: origin, SourceConnector: "test"}}})); err != nil {
			t.Fatal(err)
		}
	}
	return func(ctx context.Context) error {
		for _, tenant := range tenants {
			res, err := client.GetBlastRadius(ctx, connect.NewRequest(&v1.GetBlastRadiusRequest{TargetTenantId: tenant, TargetSidUris: []string{alias}}))
			if err != nil {
				return err
			}
			m := res.Msg
			if len(m.SubgraphNodes) != 3 || len(m.SubgraphEdges) != 3 || len(m.AuthorizedImpactedServices) != 1 {
				return fmt.Errorf("impact includes %d nodes %d edges and %d services", len(m.SubgraphNodes), len(m.SubgraphEdges), len(m.AuthorizedImpactedServices))
			}
			svc := m.AuthorizedImpactedServices[0]
			if svc.TenantId != tenant || svc.MinHopDistance != 1 || !svc.HasStaleTopologyHop {
				return fmt.Errorf("unexpected impact details %+v", svc)
			}
			for _, n := range m.SubgraphNodes {
				if n.TenantId != tenant {
					return fmt.Errorf("tenant %s returned node %s from %s", tenant, n.SidUri, n.TenantId)
				}
			}
			sub, err := client.GetServiceSubgraph(ctx, connect.NewRequest(&v1.GetServiceSubgraphRequest{TenantId: tenant, RootSidUri: alias, MaxDepth: 1}))
			if err != nil {
				return err
			}
			if len(sub.Msg.Nodes) != 3 || len(sub.Msg.Edges) != 3 {
				return fmt.Errorf("tenant %s returned %d nodes and %d edges", tenant, len(sub.Msg.Nodes), len(sub.Msg.Edges))
			}
		}
		return nil
	}
}

func waitSeededGraph(t *testing.T, ctx context.Context, state *server.State) uint64 {
	t.Helper()
	var target uint64
	waitReady(t, ctx, "seeded graph", 35*time.Second, func(ctx context.Context) error {
		seq, _, ok := state.StreamBus.GraphAssertionWatermark(ctx)
		if !ok || seq == 0 {
			return fmt.Errorf("no graph assertions published")
		}
		for _, pod := range state.Neo4j.Pods {
			projected, epoch, _, err := pod.WatermarkWithEpoch(ctx)
			if err != nil {
				return err
			}
			if projected < seq || epoch != state.StoreEpochID() {
				return fmt.Errorf("pod %d at %s/%d, want %s/%d", pod.Ordinal, epoch, projected, state.StoreEpochID(), seq)
			}
		}
		target = seq
		return nil
	})
	return target
}

// A watermark sampled immediately after a write can predate its WAL delivery.
// Wait for the specific change that triage must correlate with this resource.
func waitProjectedChange(t *testing.T, ctx context.Context, state *server.State, tenant, resource, change string) {
	t.Helper()
	waitReady(t, ctx, "project "+change, 25*time.Second, func(ctx context.Context) error {
		changes, err := state.Neo4j.Pods[0].CorrelateRecentChanges(ctx, tenant, resource, map[string]bool{tenant: true}, time.Hour, 1, time.Now().UTC())
		if err != nil {
			return err
		}
		for _, c := range changes {
			if c.ChangeTenantID == tenant && c.ChangeURI == change {
				return nil
			}
		}
		return fmt.Errorf("no matching change for %s", resource)
	})
}
