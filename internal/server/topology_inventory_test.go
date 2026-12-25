package server

import (
	"fmt"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestTopologyInventoryPages(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			const layer = v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE
			const sub = "Probe|rack"
			const prefix = "sid:resource:inventory:"
			const alias = "probe://store/"
			const canonical = "sid:resource:store"
			mutate := func(kind v1.AssertionKind, suffixes ...string) {
				t.Helper()
				batch := &v1.IngestAssertionsRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7()}
				for _, name := range suffixes {
					batch.Assertions = append(batch.Assertions, &v1.GraphAssertionInput{AssertionKind: kind, SubjectLayer: layer, SubjectUri: prefix + name, SubjectSubtype: sub})
				}
				if _, err := c.cp.IngestAssertions(ctx, v101AuthReq(batch, c.token)); err != nil {
					t.Fatal(err)
				}
			}
			aliases := func(suffixes ...string) {
				t.Helper()
				batch := &v1.UpsertEntityAliasesRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7()}
				for _, name := range suffixes {
					batch.Aliases = append(batch.Aliases, &v1.EntityAlias{AliasUri: alias + name, CanonicalSidUri: canonical})
				}
				if _, err := c.cp.UpsertEntityAliases(ctx, v101AuthReq(batch, c.token)); err != nil {
					t.Fatal(err)
				}
			}
			nodes := func(typ string, kind v1.SidEntityLayer, page *v1.PageRequest) (*v1.ListNodesResponse, error) {
				out, err := c.cp.ListNodes(ctx, v101AuthReq(&v1.ListNodesRequest{TenantId: c.tenant, SidLayer: kind, Subtype: typ, Page: page}, c.token))
				if err != nil {
					return nil, err
				}
				return out.Msg, nil
			}
			mappings := func(target string, page *v1.PageRequest) (*v1.ListEntityAliasesResponse, error) {
				out, err := c.cp.ListEntityAliases(ctx, v101AuthReq(&v1.ListEntityAliasesRequest{TenantId: c.tenant, CanonicalSidUri: target, Page: page}, c.token))
				if err != nil {
					return nil, err
				}
				return out.Msg, nil
			}
			items := []string{"b", "c", "ø"}
			mutate(v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT, items...)
			aliases(items...)
			first := &v1.PageRequest{PageSize: 1, IncludeTotalCount: true}
			n, err := nodes(sub, layer, first)
			if err != nil || len(n.Nodes) != 1 || n.Nodes[0].SidUri != prefix+"b" || n.Page.TotalCount != 3 || n.Page.NextPageToken == "" {
				t.Fatalf("first node: %v %v", n, err)
			}
			a, err := mappings(canonical, first)
			if err != nil || len(a.Aliases) != 1 || a.Aliases[0].AliasUri != alias+"b" || a.Page.TotalCount != 3 || a.Page.NextPageToken == "" {
				t.Fatalf("first alias: %v %v", a, err)
			}
			nextNodes := &v1.PageRequest{PageSize: 1, PageToken: n.Page.NextPageToken}
			nextAliases := &v1.PageRequest{PageSize: 1, PageToken: a.Page.NextPageToken}
			for _, other := range []*v1.PageRequest{nextAliases, {PageSize: 1, PageToken: nextNodes.PageToken, Offset: 1}, {PageToken: "bad"}} {
				if _, err := nodes(sub, layer, other); connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Errorf("accepted unrelated or mixed page: %v", err)
				}
			}
			if _, err := nodes("", layer, nextNodes); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("lost subtype: %v", err)
			}
			if _, err := nodes(sub, 0, nextNodes); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("lost layer: %v", err)
			}
			if _, err := nodes(sub, 999, first); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("accepted unknown layer: %v", err)
			}
			if _, err := mappings("", nextAliases); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("lost canonical target: %v", err)
			}
			mutate(v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE, "b")
			if _, err := c.cp.DeleteEntityAlias(ctx, v101AuthReq(&v1.DeleteEntityAliasRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), AliasUri: alias + "b", ExpectedRevision: a.Aliases[0].Revision}, c.token)); err != nil {
				t.Fatal(err)
			}
			n, err = nodes(sub, layer, nextNodes)
			if err != nil || len(n.Nodes) != 1 || n.Nodes[0].SidUri != prefix+"c" || n.Page.TotalCount != 0 || n.Page.NextPageToken == "" {
				t.Errorf("node after deleting previous row: %v %v", n, err)
			}
			a, err = mappings(canonical, nextAliases)
			if err != nil || len(a.Aliases) != 1 || a.Aliases[0].AliasUri != alias+"c" || a.Page.TotalCount != 0 || a.Page.NextPageToken == "" {
				t.Errorf("alias after deleting previous row: %v %v", a, err)
			}
			var suffixes []string
			for i := range 101 {
				suffixes = append(suffixes, fmt.Sprintf("B%d", i))
			}
			mutate(v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT, suffixes...)
			aliases(suffixes...)
			n, err = nodes(sub, layer, nil)
			if err != nil || len(n.Nodes) != 100 || n.Nodes[0].SidUri != prefix+"B0" || n.Page.NextPageToken == "" || n.Page.TotalCount != 0 {
				t.Errorf("default node window: %d %v %v", len(n.GetNodes()), n.GetPage(), err)
			}
			a, err = mappings(canonical, nil)
			if err != nil || len(a.Aliases) != 100 || a.Aliases[0].AliasUri != alias+"B0" || a.Page.NextPageToken == "" || a.Page.TotalCount != 0 {
				t.Errorf("default alias window: %d %v %v", len(a.GetAliases()), a.GetPage(), err)
			}
			n, err = nodes(sub, layer, nextNodes)
			if err != nil || len(n.Nodes) != 1 || n.Nodes[0].SidUri != prefix+"c" {
				t.Errorf("insert before cursor displaced node: %v %v", n, err)
			}
			a, err = mappings(canonical, nextAliases)
			if err != nil || len(a.Aliases) != 1 || a.Aliases[0].AliasUri != alias+"c" {
				t.Errorf("insert before cursor displaced alias: %v %v", a, err)
			}
			last := &v1.PageRequest{Offset: 500, PageSize: 10, IncludeTotalCount: true}
			n, err = nodes(sub, layer, last)
			if err != nil || len(n.Nodes) != 0 || n.Page.TotalCount != 103 || n.Page.NextPageToken != "" {
				t.Errorf("empty page lost totals: %v %v", n, err)
			}
		})
	}
}
