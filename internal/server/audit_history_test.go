package server

import (
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestAuditAnchorHistory(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			cp, ctx, tenant, token := c.cp, t.Context(), c.tenant, c.token
			if _, err := cp.SealMerkleAnchor(ctx, v101AuthReq(&v1.SealMerkleAnchorRequest{TenantId: tenant, IdempotencyKey: "  "}, token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("missing seal key: %v", err)
			}
			appendEntry := func() {
				t.Helper()
				c.ticket(t, "Support request", v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL)
			}
			seal := func(key string) *v1.SealMerkleAnchorResponse {
				t.Helper()
				res, err := cp.SealMerkleAnchor(ctx, v101AuthReq(&v1.SealMerkleAnchorRequest{TenantId: tenant, MaxBatchEntries: 512, IdempotencyKey: key}, token))
				if err != nil {
					t.Fatal(err)
				}
				return res.Msg
			}
			appendEntry()
			key, emptyKey := id.NewV7(), id.NewV7()
			first := seal(key)
			empty := seal(emptyKey)
			if first.GetAnchor().GetId() <= 0 || first.NoUnanchoredEntries || !empty.NoUnanchoredEntries || empty.Anchor != nil {
				t.Fatalf("initial seal and empty receipt: %v %v", first, empty)
			}
			appendEntry()
			if !proto.Equal(first, seal(key)) || !proto.Equal(empty, seal(emptyKey)) {
				t.Fatal("replay consumed a later batch")
			}
			second := seal(id.NewV7())
			list := func(page *v1.PageRequest) (*v1.ListMerkleAnchorsResponse, error) {
				res, err := cp.ListMerkleAnchors(ctx, v101AuthReq(&v1.ListMerkleAnchorsRequest{TenantId: tenant, Page: page}, token))
				if err != nil {
					return nil, err
				}
				return res.Msg, nil
			}
			latest, err := list(&v1.PageRequest{PageSize: 1, IncludeTotalCount: true})
			if err != nil || len(latest.Anchors) != 1 || !proto.Equal(latest.Anchors[0], second.Anchor) || latest.Page.GetTotalCount() != 2 || latest.Page.GetNextPageToken() == "" {
				t.Fatalf("newest batch: %v %v", latest, err)
			}
			cursor := latest.Page.NextPageToken
			appendEntry()
			seal(id.NewV7())
			older, err := list(&v1.PageRequest{PageSize: 1, PageToken: cursor})
			if err != nil || len(older.Anchors) != 1 || !proto.Equal(older.Anchors[0], first.Anchor) || older.Page.GetTotalCount() != 0 || older.Page.GetNextPageToken() != "" {
				t.Errorf("resumed after a new seal: %v %v", older, err)
			}
			middle, err := list(&v1.PageRequest{PageSize: 1, Offset: 1, IncludeTotalCount: true})
			if err != nil || len(middle.Anchors) != 1 || !proto.Equal(middle.Anchors[0], second.Anchor) || middle.Page.GetTotalCount() != 3 {
				t.Errorf("offset after a new seal: %v %v", middle, err)
			}
			for _, p := range []*v1.PageRequest{{Offset: -1}, {PageToken: cursor, Offset: 1}, {PageToken: "invalid!"}} {
				if _, err := list(p); connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Errorf("page %v: %v", p, err)
				}
			}
		})
	}
}

func TestAuditEntriesHistory(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			_, viewer := c.clientIdentity(t, "client_admin", "client_operator")
			_, portal := c.clientIdentity(t, "client_admin", "client_requester")
			appendEntry := func() {
				t.Helper()
				c.ticket(t, "Help with printer", v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL)
			}
			appendEntry()
			appendEntry()
			page := func(token string, descending bool, cursor string) (*v1.ListAuditEntriesResponse, error) {
				res, err := c.cp.ListAuditEntries(t.Context(), v101AuthReq(&v1.ListAuditEntriesRequest{
					TenantId: c.tenant, Descending: descending, Page: &v1.PageRequest{PageSize: 1, PageToken: cursor, IncludeTotalCount: true},
				}, token))
				if err != nil {
					return nil, err
				}
				return res.Msg, nil
			}
			if _, err := page(portal, true, ""); connect.CodeOf(err) != connect.CodePermissionDenied {
				t.Errorf("requester after role change: %v", err)
			}
			meta, err := page(viewer, true, "")
			if err != nil || len(meta.Entries) != 1 || meta.Entries[0].DecryptedForensicPayloadJson != "" {
				t.Fatalf("expected a metadata-only result for the current operator role, err=%v", err)
			}
			latest, err := page(c.token, true, "")
			if err != nil || len(latest.Entries) != 1 || latest.Entries[0].DecryptedForensicPayloadJson == "" || !proto.Equal(meta.Entries[0].Seal, latest.Entries[0].Seal) || latest.HeadSeq != latest.Entries[0].Seal.TenantSeq || latest.Page.GetNextPageToken() == "" {
				t.Fatalf("missing full entry at ledger head, err=%v", err)
			}
			summary, err := c.cp.ListAuditEntries(t.Context(), v101AuthReq(&v1.ListAuditEntriesRequest{
				TenantId: c.tenant, FromSeq: latest.HeadSeq, ToSeq: latest.HeadSeq, MetadataOnly: true,
			}, c.token))
			if err != nil || len(summary.Msg.Entries) != 1 || !proto.Equal(meta.Entries[0], summary.Msg.Entries[0]) || summary.Msg.Page.GetTotalCount() != 0 || summary.Msg.Page.GetNextPageToken() != "" {
				t.Fatalf("unexpected operator summary, err=%v", err)
			}
			cursor := latest.Page.NextPageToken
			appendEntry()
			older, err := page(c.token, true, cursor)
			if err != nil || len(older.Entries) != 1 || older.Entries[0].Seal.TenantSeq != latest.HeadSeq-1 || older.HeadSeq <= latest.HeadSeq || older.Page.GetTotalCount() != older.HeadSeq {
				t.Errorf("descending page repeated or skipped an entry after append, err=%v", err)
			}
			if _, err := page(c.token, false, cursor); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("reversed direction with descending token, err=%v", err)
			}
			first, err := page(c.token, false, "")
			if err != nil || len(first.Entries) != 1 || first.Entries[0].Seal.TenantSeq != 1 || first.Page.GetNextPageToken() == "" {
				t.Fatalf("first ascending entry: %v", err)
			}
			next, err := page(c.token, false, first.Page.NextPageToken)
			if err != nil || len(next.Entries) != 1 || next.Entries[0].Seal.TenantSeq != 2 {
				t.Errorf("ascending next entry: %v", err)
			}
		})
	}
}
