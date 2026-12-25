package server

import (
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestTopologyAliases(t *testing.T) {
	st, _, srv, _, _ := v101StartMemServer(t)
	opt, _ := bearerOption(t, st, id.DemoActorAstridID, "msp_lead", "")
	checkTopologyAliases(t, srv, opt, id.DemoTenantFjordBankID, false)
}

func TestPostgresTopologyAliases(t *testing.T) {
	st, sess, actor := postgresCommandState(t)
	mem, _, _, _, _ := v101StartMemServer(t)
	st.Config, st.TokenAuth = mem.Config, mem.TokenAuth
	srv := httptest.NewServer(NewControlPlaneServer(st).Handler())
	defer srv.Close()
	opt, _ := bearerOption(t, st, actor.SubjectID, actor.Role, "")
	checkTopologyAliases(t, srv, opt, sess.WriteTenantID, true)
}

func checkTopologyAliases(t *testing.T, srv *httptest.Server, opt connect.ClientOption, tenant string, fallback bool) {
	ctx := t.Context()
	c := openmspv1connect.NewTopologyServiceClient(srv.Client(), srv.URL, opt)
	save := func(key string, edits ...*v1.EntityAlias) error {
		_, err := c.UpsertEntityAliases(ctx, connect.NewRequest(&v1.UpsertEntityAliasesRequest{TenantId: tenant, IdempotencyKey: key, Aliases: edits}))
		return err
	}
	const uri = "prom://europe/apps/pay"
	find := func(uri string) *v1.EntityAlias {
		t.Helper()
		res, err := c.ListEntityAliases(ctx, connect.NewRequest(&v1.ListEntityAliasesRequest{TenantId: tenant}))
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range res.Msg.Aliases {
			if a.AliasUri == uri {
				return a
			}
		}
		return nil
	}
	initial := &v1.EntityAlias{AliasUri: uri, CanonicalSidUri: "sid:resource:test:pay", SourceConnector: "prometheus"}
	second := &v1.EntityAlias{AliasUri: "prom://europe/apps/a", CanonicalSidUri: "sid:resource:test:a"}
	if err := save(id.NewV7(), second, &v1.EntityAlias{AliasUri: "broken"}); connect.CodeOf(err) != connect.CodeInvalidArgument || find(second.AliasUri) != nil {
		t.Fatalf("partial batch: %v", err)
	}
	key := id.NewV7()
	for range 2 {
		if err := save(key, initial); err != nil {
			t.Fatal(err)
		}
	}
	first := find(uri)
	if first.GetSourceConnector() != initial.SourceConnector || !id.IsUUID(first.GetRevision()) || !first.UpdatedAt.IsValid() || !proto.Equal(first, find(uri)) {
		t.Fatalf("unstable alias: %v", first)
	}
	if err := save(id.NewV7(), &v1.EntityAlias{AliasUri: initial.CanonicalSidUri, CanonicalSidUri: second.CanonicalSidUri}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("accepted an alias chain: %v", err)
	}
	blast := func(targets ...string) (*v1.GetBlastRadiusResponse, error) {
		result, err := c.GetBlastRadius(ctx, connect.NewRequest(&v1.GetBlastRadiusRequest{TargetTenantId: tenant, TargetSidUris: targets}))
		if err != nil {
			return nil, err
		}
		return result.Msg, nil
	}
	if _, err := blast(uri, " "); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("accepted blank target: %v", err)
	}
	data, err := blast(" "+uri, uri, initial.CanonicalSidUri)
	if err != nil || data.GetRedactedSummary().GetUnresolvedTargetCount() != 1 || len(data.GetMatchedTargetSidUris()) != 0 {
		t.Fatalf("expected one distinct missing target: %v %v", data, err)
	}
	_, err = c.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{
		TenantId: tenant, IdempotencyKey: id.NewV7(), Assertions: []*v1.GraphAssertionInput{{
			SubjectUri: uri, SubjectLayer: v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
			AssertionKind:   v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
			FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED,
			SubjectSubtype:  "Server", AttributesJson: `{"display_name":"Payments"}`, Confidence: proto.Float64(1),
		}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	data, err = blast(uri, initial.CanonicalSidUri, "\t"+uri+" ")
	if err != nil || data.TargetIsStale != fallback || data.GetRedactedSummary().GetUnresolvedTargetCount() != 0 || len(data.MatchedTargetSidUris) != 1 || data.MatchedTargetSidUris[0] != initial.CanonicalSidUri || len(data.SubgraphNodes) != 1 || data.SubgraphNodes[0].SidUri != initial.CanonicalSidUri {
		t.Fatalf("wrong impact or snapshot freshness: %v %v", data, err)
	}
	ready := make(chan struct{})
	results := make(chan error, 2)
	for _, target := range []string{"east", "west"} {
		edit := proto.Clone(first).(*v1.EntityAlias)
		edit.CanonicalSidUri = "sid:resource:test:" + target
		go func() { <-ready; results <- save(id.NewV7(), edit) }()
	}
	close(ready)
	a, b := <-results, <-results
	if a == nil {
		a, b = b, a
	}
	if b != nil || connect.CodeOf(a) != connect.CodeAborted {
		t.Fatalf("two editors got %v, %v", a, b)
	}
	if err := save(id.NewV7(), second, first); connect.CodeOf(err) != connect.CodeAborted || find(second.AliasUri) != nil {
		t.Fatalf("stale batch %v", err)
	}
	remove := func(key string, record *v1.EntityAlias) error {
		_, err := c.DeleteEntityAlias(ctx, connect.NewRequest(&v1.DeleteEntityAliasRequest{TenantId: tenant, AliasUri: uri, ExpectedRevision: record.Revision, IdempotencyKey: key}))
		return err
	}
	current := find(uri)
	if err := remove(id.NewV7(), first); connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("stale delete: %v", err)
	}
	deletion := id.NewV7()
	if err := remove(deletion, current); err != nil || find(uri) != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := save(id.NewV7(), initial); err != nil {
		t.Fatal(err)
	}
	if err := remove(deletion, current); err != nil || find(uri) == nil {
		t.Fatalf("delete replay affected new mapping: %v", err)
	}
	if err := remove(id.NewV7(), first); connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("recreated alias reused the first revision: %v", err)
	}
}
