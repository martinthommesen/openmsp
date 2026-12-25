package server

import (
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

func TestWorkItemCommands(t *testing.T) {
	for _, backend := range []string{"memory", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := t.Context()
			st, _, _, _, _ := v101StartMemServer(t)
			tenant := id.NewV7()
			sess := postgres.SessionContext{WriteTenantID: tenant, ActorPseudonymID: id.NewV7()}
			if backend == "postgres" {
				db, scope, _ := postgresCommandState(t)
				db.Config, db.TokenAuth = st.Config, st.TokenAuth
				st, sess, tenant = db, scope, scope.WriteTenantID
			} else {
				st.tenants[tenant] = &v1.Tenant{Id: tenant, Slug: "tickets-" + tenant, Status: v1.TenantStatus_TENANT_STATUS_ACTIVE}
			}
			cp := NewControlPlaneServer(st)
			writeCtx := postgresWorkerContext(t, sess)
			team := &v1.Team{Id: id.NewV7(), TenantId: tenant, Slug: "operations", DisplayName: "Operations"}
			if st.PGStore != nil {
				if err := st.PGStore.UpsertTeam(ctx, sess, team); err != nil {
					t.Fatal(err)
				}
			} else {
				st.teams[tenant] = []*v1.Team{team}
			}

			t.Run("creation", func(t *testing.T) {
				for name, req := range map[string]*v1.CreateWorkItemRequest{
					"policy":   {SlaPolicyId: "not-an-id"},
					"negative": {Priority: -1}, "too high": {Priority: 6}, "team": {AssignedTeamId: "gone"},
					"kind": {Kind: 99}, "severity": {Severity: 99}, "payload": {CustomFieldsJson: "[]"},
				} {
					req.Title = "Bad data"
					req.TenantId, req.IdempotencyKey = tenant, "create-"+name
					if _, err := cp.CreateWorkItem(writeCtx, connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeInvalidArgument {
						t.Errorf("%s: got %v, want invalid argument", name, err)
					}
				}
			})
			_, admin := bearerOption(t, st, id.NewV7(), "client_admin", tenant)
			create := func(t *testing.T, key string, assignee string) *v1.WorkItem {
				t.Helper()
				res, err := cp.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
					IdempotencyKey: key, TenantId: tenant, Title: "Delayed delivery", AssignedTeamId: team.Slug, AssigneePseudonymId: assignee,
				}, admin))
				if err != nil {
					t.Fatal(err)
				}
				item := res.Msg.WorkItem
				if item.AssignedTeamId != team.Id || item.AssigneePseudonymId != assignee || item.Priority != 2 {
					t.Fatalf("wrong ticket assignment or priority: %v", item)
				}
				return item
			}
			t.Run("updates", func(t *testing.T) {
				for name, req := range map[string]*v1.UpdateWorkItemRequest{
					"negative": {Priority: proto.Int32(-1)}, "zero": {Priority: proto.Int32(0)}, "high": {Priority: proto.Int32(6)},
					"team": {AssignedTeamId: proto.String("unknown")}, "severity": {Severity: v1.SeverityLevel(99).Enum()},
					"malformed policy": {SlaPolicyId: proto.String("bad")}, "policy": {SlaPolicyId: proto.String(id.NewV7())}, "version": {},
				} {
					item := create(t, "before-"+name, "")
					if name != "version" {
						req.ExpectedVersion = item.Version
					}
					req.TenantId, req.IdempotencyKey, req.WorkItemId = tenant, "update-"+name, item.Id
					req.Title = proto.String("Changed")
					if _, err := cp.UpdateWorkItem(writeCtx, connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeInvalidArgument {
						t.Errorf("%s: got %v, want invalid argument", name, err)
					}
					got, err := cp.GetWorkItem(writeCtx, connect.NewRequest(&v1.GetWorkItemRequest{TenantId: tenant, IdOrDisplayKey: item.Id}))
					if err != nil {
						t.Fatal(err)
					}
					if wi := got.Msg.WorkItem; wi.AssignedTeamId != team.Id || wi.Priority != 2 || wi.Title != item.Title || wi.Version != 1 {
						t.Errorf("%s left a partial edit at version %d", name, wi.Version)
					}
				}
			})
			t.Run("assignment", func(t *testing.T) {
				first, second, member, watcher := id.NewV7(), id.NewV7(), id.NewV7(), id.NewV7()
				item := create(t, "route", first)
				grants := []authz.Relationship{
					{ResourceType: authz.TypeTeam, ResourceID: team.Id, Relation: "member", SubjectType: authz.TypeUser, SubjectID: member},
					{ResourceType: authz.TypeWorkItem, ResourceID: item.Id, Relation: "watcher", SubjectType: authz.TypeUser, SubjectID: watcher},
				}
				for _, sub := range []string{first, second, member, watcher} {
					grants = append(grants, authz.Relationship{ResourceType: authz.TypeTenantOrg, ResourceID: tenant, Relation: "client_requester", SubjectType: authz.TypeUser, SubjectID: sub})
				}
				if _, err := st.Authz.WriteRelationships(ctx, authz.Changes{Touch: grants}); err != nil {
					t.Fatal(err)
				}
				check := func(subject string, want bool) {
					t.Helper()
					_, jwt := bearerOption(t, st, subject, "client_requester", tenant)
					list, err := cp.ListWorkItems(ctx, v101AuthReq(&v1.ListWorkItemsRequest{TenantIds: []string{tenant}}, jwt))
					if err != nil {
						t.Fatal(err)
					}
					listed := false
					for _, wi := range list.Msg.Items {
						if wi.Id == item.Id {
							listed = true
						}
					}
					_, err = cp.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{TenantId: tenant, IdOrDisplayKey: item.Id}, jwt))
					if listed != want || (err == nil) != want || (err != nil && connect.CodeOf(err) != connect.CodeNotFound) {
						t.Errorf("view=%t: listed=%t, get=%v", want, listed, err)
					}
				}
				check(first, true)
				check(member, true)
				check(watcher, true)
				check(second, false)
				if st.PGStore != nil {
					// Only the subject being removed should lose team access while
					// delivery is pending. Independent viewers keep working.
					remove := &v1.SetTeamMemberRequest{TenantId: tenant, TeamId: team.Id, SubjectPseudonymId: member, Remove: true, IdempotencyKey: "member-remove"}
					engine := st.Authz
					st.Authz = unavailableAuthz{engine}
					_, err := cp.SetTeamMember(ctx, v101AuthReq(remove, admin))
					st.Authz = engine
					if connect.CodeOf(err) != connect.CodeUnavailable {
						t.Fatalf("pending removal: %v", err)
					}
					check(member, false)
					check(first, true)
					check(watcher, true)
					if _, err := cp.SetTeamMember(ctx, v101AuthReq(remove, admin)); err != nil {
						t.Fatal(err)
					}
					check(member, false)
					if _, err := cp.SetTeamMember(ctx, v101AuthReq(&v1.SetTeamMemberRequest{TenantId: tenant, TeamId: team.Id, SubjectPseudonymId: member, IdempotencyKey: "member-restore"}, admin)); err != nil {
						t.Fatal(err)
					}
					check(member, true)
				}
				update := &v1.UpdateWorkItemRequest{TenantId: tenant, IdempotencyKey: "route-edit", WorkItemId: item.Id, ExpectedVersion: 1, AssignedTeamId: proto.String(""), AssigneePseudonymId: &second}
				engine := st.Authz
				st.Authz = unavailableAuthz{engine}
				_, failed := cp.UpdateWorkItem(writeCtx, connect.NewRequest(update))
				st.Authz = engine
				if failed == nil {
					t.Fatal("acknowledged a failed relationship change")
				}
				if st.PGStore != nil {
					if connect.CodeOf(failed) != connect.CodeUnavailable {
						t.Fatal(failed)
					}
					// The ticket has committed, but the previous grants haven't been removed yet.
					check(first, false)
					check(member, false)
				} else {
					// A failed embedded write has no committed ticket change to replay.
					check(first, true)
					check(member, true)
				}
				check(second, false)
				saved, err := cp.UpdateWorkItem(writeCtx, connect.NewRequest(update))
				if err != nil {
					t.Fatal(err)
				}
				check(first, false)
				check(member, false)
				check(watcher, true)
				check(second, true)
				_, err = cp.TransitionWorkItem(writeCtx, connect.NewRequest(&v1.TransitionWorkItemRequest{TenantId: tenant, IdempotencyKey: "start", WorkItemId: item.Id, ExpectedVersion: saved.Msg.WorkItem.Version, TargetLifecycleState: "IN_PROGRESS", AssigneePseudonymId: proto.String("")}))
				if err != nil {
					t.Fatal(err)
				}
				check(second, false)
				check(watcher, true)
			})
		})
	}
}
