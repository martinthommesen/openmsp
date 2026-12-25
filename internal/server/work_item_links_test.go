package server

import (
	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
	"strings"
	"testing"
)

func TestTicketLinks(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		src := c.ticket(t, "Checkout", v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER)
		dst := c.ticket(t, "Queue", v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL)
		hidden := c.ticket(t, "Provider diagnostics", v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL)
		_, it := bearerOption(t, c.cp.State, id.NewV7(), "client_it_staff", c.tenant)
		list := func(token, ticket string) []*v1.WorkItemLink {
			t.Helper()
			res, err := c.cp.ListWorkItemLinks(ctx, v101AuthReq(&v1.ListWorkItemLinksRequest{TenantId: c.tenant, WorkItemId: ticket}, token))
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg.Links
		}
		link := func(token, key, to, kind string) (*connect.Response[v1.LinkWorkItemsResponse], error) {
			return c.cp.LinkWorkItems(ctx, v101AuthReq(&v1.LinkWorkItemsRequest{TenantId: c.tenant, IdempotencyKey: key, SourceWorkItemId: strings.ToUpper(src.Id), TargetWorkItemId: to, LinkKind: kind}, token))
		}
		for _, bad := range []struct {
			key, to, kind string
			code          connect.Code
		}{
			{"", dst.Id, "blocks", connect.CodeInvalidArgument}, {"x", src.DisplayKey, "blocks", connect.CodeInvalidArgument},
			{"x", dst.Id, "depends", connect.CodeInvalidArgument}, {"x", id.NewV7(), "caused_by", connect.CodeNotFound},
			{"x", hidden.Id, "caused_by", connect.CodeNotFound},
		} {
			if _, err := link(it, bad.key, bad.to, bad.kind); connect.CodeOf(err) != bad.code {
				t.Fatalf("%+v: %v", bad, err)
			}
		}
		first, err := link(c.token, "queue", " "+dst.DisplayKey, " Blocks ")
		if err != nil {
			t.Fatal(err)
		}
		l := first.Msg.Link
		if l.SourceWorkItemId != src.Id || l.TargetWorkItemId != dst.Id || l.SourceDisplayKey != src.DisplayKey || l.TargetDisplayKey != dst.DisplayKey || l.LinkKind != "blocks" || l.CreatedAt == nil || !id.IsUUID(l.Id) || first.Msg.AuditSeal == nil {
			t.Fatalf("link: %v", first.Msg)
		}
		if again, err := link(c.token, "queue", " "+dst.DisplayKey, " Blocks "); err != nil || !proto.Equal(first.Msg, again.Msg) {
			t.Fatalf("replay: %v %v", again, err)
		}
		if _, err := link(c.token, "copy", dst.Id, "blocks"); connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("duplicate: %v", err)
		}
		secret, err := link(c.token, "private", hidden.Id, "known_error_for")
		if err != nil {
			t.Fatal(err)
		}
		if result := list(c.token, src.Id); len(result) != 2 || result[1].Id != secret.Msg.Link.Id {
			t.Fatalf("provider links: %v", result)
		}
		for _, key := range []string{src.DisplayKey, dst.Id} {
			if links := list(it, key); len(links) != 1 || !proto.Equal(links[0], l) {
				t.Fatalf("%s should see one directed link: %v", key, links)
			}
		}
		remove := func(token, key, link string) (*connect.Response[v1.UnlinkWorkItemsResponse], error) {
			return c.cp.UnlinkWorkItems(ctx, v101AuthReq(&v1.UnlinkWorkItemsRequest{TenantId: c.tenant, IdempotencyKey: key, LinkId: link}, token))
		}
		if _, err := remove(it, "private", secret.Msg.Link.Id); connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("hidden removal: %v", err)
		}
		if _, err := remove(it, "", l.Id); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("missing key: %v", err)
		}
		gone, err := remove(it, "remove", l.Id)
		if err != nil || gone.Msg.AuditSeal == nil || len(list(it, dst.Id)) != 0 {
			t.Fatalf("remove: %v %v", gone, err)
		}
		replacement := singleCommit(t, 5, connect.CodeAlreadyExists, func(int) (*connect.Response[v1.LinkWorkItemsResponse], error) {
			return link(it, id.NewV7(), dst.Id, "blocks")
		})
		if replacement.Link.Id == l.Id {
			t.Fatal("reused old link identity")
		}
		if replay, err := remove(it, "remove", l.Id); err != nil || !proto.Equal(replay.Msg, gone.Msg) {
			t.Fatalf("lost reply: %v %v", replay, err)
		}
		if _, err := remove(it, "late", l.Id); connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("stale removal: %v", err)
		}
		if links := list(c.token, src.Id); len(links) != 2 || links[0].Id != secret.Msg.Link.Id || links[1].Id != replacement.Link.Id {
			t.Fatalf("replacement or hidden link lost: %v", links)
		}
	})
}
