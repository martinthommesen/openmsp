package server

import (
	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"slices"
	"testing"
)

func TestWorkItemListing(t *testing.T) {
	for _, name := range []string{"memory", "postgres"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			st, _, _, _, _ := v101StartMemServer(t)
			tenant := id.NewV7()
			var sess postgres.SessionContext
			if name == "postgres" {
				db, scope, _ := postgresCommandState(t)
				db.Config, db.TokenAuth = st.Config, st.TokenAuth
				st, sess, tenant = db, scope, scope.WriteTenantID
			} else {
				st.tenants[tenant] = &v1.Tenant{Id: tenant, Slug: "test-" + tenant, Status: v1.TenantStatus_TENANT_STATUS_ACTIVE}
			}
			cp := NewControlPlaneServer(st)
			viewer, other := id.NewV7(), id.NewV7()
			_, jwt := bearerOption(t, st, viewer, "client_requester", tenant)
			_, adminJWT := bearerOption(t, st, id.NewV7(), "client_admin", tenant)
			ticket := v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET
			problem := v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM
			public := v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
			add := func(title, owner string, priority int32, k v1.WorkItemKind, vis v1.VisibilityTier, cfs ...string) string {
				t.Helper()
				wi := &v1.WorkItem{
					Id: id.NewV7(), TenantId: tenant, DisplayKey: "ITEM-" + id.NewV7(),
					Title: title, RequesterPseudonymId: owner, LifecycleState: "OPEN",
					Priority: priority, Version: 1, Kind: k, Visibility: vis,
					PrimaryResourceUri: "sid:resource:asset-" + title, ImpactedCfsUris: cfs,
				}
				if st.PGStore != nil {
					var err error
					wi, _, err = st.PGStore.CreateWorkItemAtomic(ctx, sess, postgres.CreateWorkItemAtomicInput{WorkItem: wi})
					if err != nil {
						t.Fatal(err)
					}
				} else {
					st.workItems[wi.Id] = wi
				}
				if err := st.syncWorkItemGrants(ctx, nil, wi); err != nil {
					t.Fatal(err)
				}
				return wi.Id
			}
			const service = "sid:cfs:mail"
			own := add("My 50% limit", viewer, 3, ticket, public, service)
			shared := add("Queue_delay", other, 1, problem, public, service)
			hidden := add("Other ticket", other, 2, ticket, public)
			private := add("Staff notes", viewer, 4, ticket, v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, service)
			if _, err := st.Authz.WriteRelationships(ctx, authz.Changes{Touch: []authz.Relationship{
				{ResourceType: authz.TypeTenantOrg, ResourceID: tenant, Relation: "client_requester", SubjectType: authz.TypeUser, SubjectID: viewer},
				{ResourceType: authz.TypeWorkItem, ResourceID: shared, Relation: "watcher", SubjectType: authz.TypeUser, SubjectID: viewer},
			}}); err != nil {
				t.Fatal(err)
			}
			check := func(token string, req *v1.ListWorkItemsRequest, count int64, want ...string) *v1.PageResponse {
				t.Helper()
				resp, err := cp.ListWorkItems(ctx, v101AuthReq(req, token))
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, wi := range resp.Msg.Items {
					got = append(got, wi.Id)
				}
				if !slices.Equal(got, want) || resp.Msg.Page.GetTotalCount() != count {
					t.Errorf("%v: got %v total %d, want %v total %d", req, got, resp.Msg.Page.GetTotalCount(), want, count)
				}
				return resp.Msg.Page
			}
			check(jwt, &v1.ListWorkItemsRequest{}, 2, shared, own)
			direct, err := cp.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{TenantId: tenant, IdOrDisplayKey: shared}, jwt))
			if err != nil || direct.Msg.WorkItem.GetId() != shared {
				t.Fatalf("get shared item: %v, %v", direct, err)
			}
			snap, err := cp.BootstrapSyncSnapshot(ctx, v101AuthReq(&v1.BootstrapSyncSnapshotRequest{TenantIds: []string{"test-" + tenant}}, jwt))
			if err != nil || len(snap.Msg.WorkItems) != 2 || snap.Msg.WorkItems[0].Id != shared || snap.Msg.WorkItems[1].Id != own {
				t.Fatalf("requester snapshot disagrees with list: %v, %v", snap, err)
			}
			check(jwt, &v1.ListWorkItemsRequest{RequesterPseudonymId: other}, 1, shared)
			check(jwt, &v1.ListWorkItemsRequest{RequesterPseudonymId: viewer}, 1, own)
			check(adminJWT, &v1.ListWorkItemsRequest{TenantIds: []string{"test-" + tenant}}, 4, shared, hidden, own, private)
			check(adminJWT, &v1.ListWorkItemsRequest{TenantIds: []string{" "}}, 0)
			check(adminJWT, &v1.ListWorkItemsRequest{TenantIds: []string{id.NewV7()}}, 0)
			check(adminJWT, &v1.ListWorkItemsRequest{SearchQuery: "%"}, 1, own)
			check(adminJWT, &v1.ListWorkItemsRequest{SearchQuery: "_"}, 1, shared)
			check(adminJWT, &v1.ListWorkItemsRequest{SearchQuery: "asset-other"}, 1, hidden)
			check(adminJWT, &v1.ListWorkItemsRequest{Page: &v1.PageRequest{Offset: 99, PageSize: 1}}, 4)
			check(adminJWT, &v1.ListWorkItemsRequest{Page: &v1.PageRequest{Offset: 3}}, 4, private)
			page := &v1.PageRequest{PageSize: 1}
			filtered := &v1.ListWorkItemsRequest{Kinds: []v1.WorkItemKind{ticket, problem}, ImpactedCfsUri: service, Page: page, LifecycleStates: []string{" open "}}
			page.PageToken = check(jwt, filtered, 2, shared).NextPageToken
			if page.PageToken == "" || check(jwt, filtered, 2, own).NextPageToken != "" {
				t.Error("incorrect next page token")
			}
			if _, err := cp.ListWorkItems(ctx, v101AuthReq(&v1.ListWorkItemsRequest{Kinds: []v1.WorkItemKind{99}}, adminJWT)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("unknown work item kind: %v", err)
			}
			st.Authz = unavailableWorkItemGrants{st.Authz}
			if _, err := cp.ListWorkItems(ctx, v101AuthReq(&v1.ListWorkItemsRequest{}, jwt)); connect.CodeOf(err) != connect.CodeUnavailable {
				t.Errorf("listing with incomplete authorization: %v", err)
			}
		})
	}
}
