package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTopologyWrites(t *testing.T) {
	st, _, srv, _, _ := v101StartMemServer(t)
	opt, _ := bearerOption(t, st, id.DemoActorAstridID, "msp_lead", "")
	checkTopologyWrites(t, st, srv, opt, id.DemoTenantFjordBankID)
}

func TestPostgresTopologyWrites(t *testing.T) {
	st, sess, actor := postgresCommandState(t)
	mem, _, _, _, _ := v101StartMemServer(t)
	st.Config, st.TokenAuth = mem.Config, mem.TokenAuth
	srv := httptest.NewServer(NewControlPlaneServer(st).Handler())
	defer srv.Close()
	opt, _ := bearerOption(t, st, actor.SubjectID, actor.Role, "")
	checkTopologyWrites(t, st, srv, opt, sess.WriteTenantID)
}

func checkTopologyWrites(t *testing.T, st *State, srv *httptest.Server, opt connect.ClientOption, tenant string) {
	ctx := t.Context()
	api := openmspv1connect.NewTopologyServiceClient(srv.Client(), srv.URL, opt)
	const layer = v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE
	node := func(uri string) *v1.GraphAssertionInput {
		return &v1.GraphAssertionInput{AssertionKind: v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT, SubjectUri: uri, SubjectLayer: layer, SubjectSubtype: "Worker", AttributesJson: `{"display_name":"Worker"}`, FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED}
	}
	ingest := func(binding string, items ...*v1.GraphAssertionInput) error {
		_, err := api.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{TenantId: tenant, IdempotencyKey: id.NewV7(), ConnectorBindingId: binding, Assertions: items}))
		return err
	}
	t.Run("atomic", func(t *testing.T) {
		first := node("sid:resource:atomic")
		unsupported := &v1.GraphAssertionInput{AssertionKind: v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT, SubjectUri: first.SubjectUri, SubjectLayer: layer, Predicate: "MAY_REACH", ObjectUri: "sid:resource:other", ObjectLayer: layer}
		if err := ingest("", first, unsupported); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("unsupported predicate accepted: %v", err)
		}
		if _, err := api.GetNode(ctx, connect.NewRequest(&v1.GetNodeRequest{TenantId: tenant, SidUri: first.SubjectUri})); connect.CodeOf(err) != connect.CodeNotFound {
			t.Errorf("partial write: %v", err)
		}
	})
	t.Run("connector", func(t *testing.T) {
		a := node("sid:resource:bad-discovery")
		a.FreshnessPolicy = v1.FreshnessPolicy_FRESHNESS_POLICY_CONNECTOR_HEARTBEAT_TTL
		if err := ingest(id.NewV7(), a); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("version required for binding: %v", err)
		}
		_, err := api.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{
			TenantId: tenant, IdempotencyKey: id.NewV7(), ConnectorBindingId: id.NewV7(), ConnectorBindingVersion: 1,
			Assertions: []*v1.GraphAssertionInput{a},
		}))
		if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Errorf("unknown discovery binding: %v", err)
		}
	})
	t.Run("bindings", func(t *testing.T) {
		connector := openmspv1connect.NewConnectorServiceClient(srv.Client(), srv.URL, opt)
		reg := func(name string) *v1.ConnectorBinding {
			t.Helper()
			response, err := connector.RegisterConnectorBinding(ctx, connect.NewRequest(&v1.RegisterConnectorBindingRequest{TenantId: tenant, IdempotencyKey: id.NewV7(), Name: name, ExecutionPlane: "CONTROL_PLANE", ConnectorType: "observability.otel", SecretRefUri: "openbao://tenants/" + tenant + "/telemetry", ConfigPayloadJson: "{}"}))
			if err != nil {
				t.Fatal(err)
			}
			return response.Msg.Binding
		}
		east, west := reg("East"), reg("West")
		const uri = "sid:cfs:mirrored"
		send := func(cb *v1.ConnectorBinding, input *v1.GraphAssertionInput) error {
			_, err := api.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{TenantId: tenant, IdempotencyKey: id.NewV7(), ConnectorBindingId: cb.Id, ConnectorBindingVersion: cb.Version, Assertions: []*v1.GraphAssertionInput{input}}))
			return err
		}
		item := node(uri)
		item.SubjectLayer = v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE
		if err := send(east, item); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("connector attested for a human: %v", err)
		}
		item.FreshnessPolicy = v1.FreshnessPolicy_FRESHNESS_POLICY_CONNECTOR_HEARTBEAT_TTL
		item.Confidence = proto.Float64(0)
		for _, cb := range []*v1.ConnectorBinding{east, west} {
			item.AttributesJson = fmt.Sprintf(`{"display_name":%q}`, cb.Name)
			if err := send(cb, item); err != nil {
				t.Fatal(err)
			}
		}
		item.AssertionKind = v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE
		if err := send(west, item); err != nil {
			t.Fatal(err)
		}
		checkServiceAnchor(t, st, tenant, uri, true)
		res, err := api.GetNode(ctx, connect.NewRequest(&v1.GetNodeRequest{TenantId: tenant, SidUri: uri}))
		if err != nil || res.Msg.GetNode().GetDisplayName() != "East" {
			t.Fatalf("failed to preserve another binding: %v %v", res, err)
		}
		history, err := api.ListNodeAssertions(ctx, connect.NewRequest(&v1.ListNodeAssertionsRequest{TenantId: tenant, SubjectUri: uri}))
		if err != nil || len(history.Msg.Assertions) != 3 || history.Msg.Assertions[0].SourceBindingId != west.Id || history.Msg.Assertions[2].SourceBindingId != east.Id || history.Msg.Assertions[2].Confidence != 0 {
			t.Fatalf("binding provenance lost: %v %v", history, err)
		}
		toggle := func(cb *v1.ConnectorBinding, on bool) *v1.ConnectorBinding {
			t.Helper()
			res, err := connector.UpdateConnectorBinding(ctx, connect.NewRequest(&v1.UpdateConnectorBindingRequest{TenantId: tenant, IdempotencyKey: id.NewV7(), ConnectorBindingId: cb.Id, ExpectedVersion: cb.Version, Enabled: proto.Bool(on)}))
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg.Binding
		}
		paused := toggle(east, false)
		if err := send(paused, item); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("accepted disabled binding: %v", err)
		}
		live := toggle(paused, true)
		if err := send(east, item); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("accepted old version: %v", err)
		}
		if err := send(live, item); err != nil {
			t.Fatal(err)
		}
		if _, err := api.GetNode(ctx, connect.NewRequest(&v1.GetNodeRequest{TenantId: tenant, SidUri: uri})); connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("node visible after retirement: %v", err)
		}
		checkServiceAnchor(t, st, tenant, uri, false)
		// Removing a binding withdraws its remaining inventory, even while
		// paused. Another source of the same type keeps the shared service.
		const exclusive = "sid:cfs:exclusive"
		item.AssertionKind = v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT
		for _, cb := range []*v1.ConnectorBinding{live, west} {
			item.AttributesJson = fmt.Sprintf(`{"display_name":%q}`, cb.Name)
			if err := send(cb, item); err != nil {
				t.Fatal(err)
			}
		}
		item.SubjectUri = exclusive
		if err := send(west, item); err != nil {
			t.Fatal(err)
		}
		link := &v1.GraphAssertionInput{
			AssertionKind: v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT,
			SubjectLayer:  item.SubjectLayer, SubjectUri: uri,
			Predicate: "DEPENDS_ON", ObjectLayer: item.SubjectLayer, ObjectUri: exclusive,
		}
		if err := send(west, link); err != nil {
			t.Fatal(err)
		}
		west = toggle(west, false)
		remove := &v1.DeleteConnectorBindingRequest{
			TenantId: tenant, ConnectorBindingId: west.Id,
			ExpectedVersion: west.Version, IdempotencyKey: id.NewV7(),
		}
		for range 2 {
			if _, err := connector.DeleteConnectorBinding(ctx, connect.NewRequest(remove)); err != nil {
				t.Fatal(err)
			}
		}
		checkServiceAnchor(t, st, tenant, exclusive, false)
		checkServiceAnchor(t, st, tenant, uri, true)
		if _, err := api.GetNode(ctx, connect.NewRequest(&v1.GetNodeRequest{TenantId: tenant, SidUri: exclusive})); connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("exclusive service survived deletion: %v", err)
		}
		res, err = api.GetNode(ctx, connect.NewRequest(&v1.GetNodeRequest{TenantId: tenant, SidUri: uri}))
		if err != nil || res.Msg.Node.GetDisplayName() != "East" {
			t.Fatalf("unrelated source lost after deletion: %v %v", res, err)
		}
		history, err = api.ListNodeAssertions(ctx, connect.NewRequest(&v1.ListNodeAssertionsRequest{TenantId: tenant, SubjectUri: uri}))
		if err != nil {
			t.Fatal(err)
		}
		kinds := map[v1.AssertionKind]int{}
		for _, r := range history.Msg.Assertions {
			kinds[r.AssertionKind]++
		}
		if kinds[v1.AssertionKind_ASSERTION_KIND_EDGE_RETIRE] != 1 || kinds[v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE] != 3 {
			t.Fatalf("wrong retirement count after delete and retry: %v", kinds)
		}

	})
	t.Run("history", func(t *testing.T) {
		const canonical = "sid:resource:worker"
		const alias = "metrics://worker"
		_, err := api.UpsertEntityAliases(ctx, connect.NewRequest(&v1.UpsertEntityAliasesRequest{TenantId: tenant, IdempotencyKey: id.NewV7(), Aliases: []*v1.EntityAlias{{AliasUri: alias, CanonicalSidUri: canonical}}}))
		if err != nil {
			t.Fatal(err)
		}
		from := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
		until := from.Add(48 * time.Hour)
		batch := make([]*v1.GraphAssertionInput, 270)
		for i := range batch {
			batch[i] = node(alias)
			batch[i].ValidFrom = timestamppb.New(from)
			batch[i].ValidTo = timestamppb.New(until)
			batch[i].AttributesJson = fmt.Sprintf(`{"i":%d,"active":false}`, i)
		}
		if err := ingest("", batch...); err != nil {
			t.Fatal(err)
		}
		previous := int64(0)
		count := 0
		for token := ""; ; {
			lookup := canonical
			if count > 0 {
				lookup = alias
			}
			res, err := api.ListNodeAssertions(ctx, connect.NewRequest(&v1.ListNodeAssertionsRequest{TenantId: tenant, SubjectUri: lookup, Page: &v1.PageRequest{PageSize: 41, PageToken: token, IncludeTotalCount: true}}))
			if err != nil {
				t.Fatal(err)
			}
			expectedTotal := int64(len(batch))
			if count > 0 {
				expectedTotal++
			}
			if res.Msg.GetPage().GetTotalCount() != expectedTotal {
				t.Fatalf("history truncated to %d", res.Msg.GetPage().GetTotalCount())
			}
			for _, r := range res.Msg.Assertions {
				if r.AssertionId <= 0 || previous != 0 && r.AssertionId >= previous {
					t.Fatalf("assertion IDs not strictly decreasing at %d: %d after %d", count, r.AssertionId, previous)
				}
				var got map[string]any
				if json.Unmarshal([]byte(r.AttributesJson), &got) != nil || got["i"] != float64(len(batch)-1-count) || got["active"] != nil {
					t.Fatalf("unexpected attributes or order at %d: %v", count, got)
				}
				if !r.ValidFrom.AsTime().Equal(from) || !r.ValidTo.AsTime().Equal(until) || r.TtlSeconds != 90*86400 {
					t.Fatalf("validity or effective TTL missing: %v", r)
				}
				previous = r.AssertionId
				count++
			}
			if token == "" {
				for _, other := range []*v1.ListNodeAssertionsRequest{
					{TenantId: tenant, SubjectUri: "sid:resource:different", Page: &v1.PageRequest{PageToken: res.Msg.Page.NextPageToken}},
					{TenantId: tenant, SubjectUri: alias, Page: &v1.PageRequest{PageToken: res.Msg.Page.NextPageToken, Offset: 1}},
					{TenantId: tenant, SubjectUri: alias, Page: &v1.PageRequest{PageToken: "bogus"}},
				} {
					if _, err := api.ListNodeAssertions(ctx, connect.NewRequest(other)); connect.CodeOf(err) != connect.CodeInvalidArgument {
						t.Fatalf("accepted invalid history cursor %v: %v", other, err)
					}
				}
				if err := ingest("", node(canonical)); err != nil {
					t.Fatal(err)
				}
			}
			token = res.Msg.Page.NextPageToken
			if token == "" {
				break
			}
			if count >= len(batch) || len(res.Msg.Assertions) == 0 {
				t.Fatal("page token made no progress")
			}
		}
		if count != len(batch) {
			t.Errorf("got %d records", count)
		}
	})
}
