package server

import (
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func (c tenantClient) teamMember(t *testing.T, team, member string) bool {
	t.Helper()
	members, err := c.cp.State.Authz.LookupRelationSubjects(t.Context(), authz.TypeTeam, team, "member", authz.TypeUser)
	if err != nil {
		t.Fatal(err)
	}
	return slices.Contains(members, member)
}

func (c tenantClient) deleteTeam(t *testing.T, team string, version int64) error {
	t.Helper()
	_, err := c.cp.DeleteTeam(t.Context(), v101AuthReq(&v1.DeleteTeamRequest{TenantId: c.tenant, TeamId: team, ExpectedVersion: version, IdempotencyKey: id.NewV7()}, c.token))
	return err
}

func TestTeamChangeOwnership(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			do := c.scim(t).do
			user := do("POST", "/Users", `{"externalId":"ops","userName":"ops@corp.example"}`, 201)["id"].(string)
			group := do("POST", "/Groups", `{"externalId":"g","displayName":"Managed Team","members":[{"value":"`+user+`"}]}`, 201)["id"].(string)
			set := func(team, pid string, remove bool) error {
				_, err := c.cp.SetTeamMember(ctx, v101AuthReq(&v1.SetTeamMemberRequest{TenantId: c.tenant, TeamId: team, SubjectPseudonymId: pid, Remove: remove, IdempotencyKey: id.NewV7()}, c.token))
				return err
			}
			if err := set(group, user, true); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("manual member removal: %v", err)
			}
			if err := c.deleteTeam(t, group, 1); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("manual group removal: %v", err)
			}
			save := func(slug string) (*connect.Response[v1.UpsertTeamResponse], error) {
				return c.cp.UpsertTeam(ctx, v101AuthReq(&v1.UpsertTeamRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Slug: slug, DisplayName: "Manual"}, c.token))
			}
			if _, err := save("managed-team"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("manual rename: %v", err)
			}
			if !c.teamMember(t, group, user) || !c.hasTeam(t, group) {
				t.Fatal("managed membership lost")
			}
			absent := id.NewV7()
			if _, err := c.cp.State.Authz.WriteRelationships(ctx, authz.Changes{Touch: []authz.Relationship{{ResourceType: authz.TypeTeam, ResourceID: absent, Relation: "member", SubjectType: authz.TypeUser, SubjectID: user}}}); err != nil {
				t.Fatal(err)
			}
			if err := c.deleteTeam(t, absent, 1); connect.CodeOf(err) != connect.CodeNotFound || !c.teamMember(t, absent, user) {
				t.Fatalf("deleted unrelated team: %v", err)
			}
			if err := set(absent, user, false); connect.CodeOf(err) != connect.CodeNotFound {
				t.Fatalf("absent member write: %v", err)
			}
			team, err := save("manual")
			if err != nil {
				t.Fatal(err)
			}
			target := team.Msg.Team.Id
			if err := set(target, "", false); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("empty user: %v", err)
			}
			if err := set(target, user, false); err != nil || !c.teamMember(t, target, user) {
				t.Fatalf("failed membership: %v", err)
			}
			do("DELETE", "/Users/"+user, "", 204)
			if c.teamMember(t, target, user) || c.teamMember(t, group, user) {
				t.Fatal("membership survived deprovisioning")
			}
			if err := set(target, user, false); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("added deleted user: %v", err)
			}
			if err := c.deleteTeam(t, target, 1); err != nil || c.hasTeam(t, target) {
				t.Fatalf("delete manual team: %v", err)
			}
		})
	}
}

func TestPartyRoleLifecycle(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			do := c.scim(t).do
			user := do("POST", "/Users", `{"externalId":"tester","userName":"tester@corp.example"}`, 201)["id"].(string)
			grant := func() (*connect.Response[v1.UpsertPartyRoleResponse], error) {
				return c.cp.UpsertPartyRole(ctx, v101AuthReq(&v1.UpsertPartyRoleRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), RoleName: "Operator", EngagedSubjectId: user, SpicedbRelation: "client_operator"}, c.token))
			}
			g, err := grant()
			if err != nil {
				t.Fatal(err)
			}
			roleID := g.Msg.PartyRoleId
			if again, e := grant(); e != nil || roleID == "" || again.Msg.PartyRoleId != roleID || !c.canTriage(t, user) {
				t.Fatalf("duplicate: %v %v", again, e)
			}
			key := id.NewV7()
			revoke := func(nonce string) (*connect.Response[v1.RevokePartyRoleResponse], error) {
				return c.cp.RevokePartyRole(ctx, v101AuthReq(&v1.RevokePartyRoleRequest{TenantId: c.tenant, IdempotencyKey: nonce, PartyRoleId: roleID}, c.token))
			}
			gone, err := revoke(key)
			if err != nil || c.canTriage(t, user) {
				t.Fatalf("revoke failed: %v", err)
			}
			if next, e := grant(); e != nil || next.Msg.PartyRoleId == roleID {
				t.Fatalf("grant reused ID: %v %v", next, e)
			}
			if replay, e := revoke(key); e != nil || !proto.Equal(gone.Msg, replay.Msg) {
				t.Fatalf("revoke replay: %v %v", replay, e)
			}
			if _, e := revoke(id.NewV7()); connect.CodeOf(e) != connect.CodeNotFound || !c.canTriage(t, user) {
				t.Fatalf("stale revoke: %v", e)
			}
			actor := CallerPrincipal{SubjectID: user, Role: "client_it_staff", BoundTenantID: c.tenant}
			checkScope := func(enabled bool) {
				t.Helper()
				direct := c.cp.State.CheckPermissionContext(ctx, actor, c.tenant, PermManageWorkItemOps, true)
				allowed, e := c.cp.State.AuthorizedTenantMapContext(ctx, actor, PermManageWorkItemOps, true, "")
				if (direct == nil) != enabled || e != nil || allowed[c.tenant] != enabled {
					t.Errorf("tenant access want=%v direct=%v list=%v err=%v", enabled, direct, allowed, e)
				}
			}
			checkScope(true)
			do("PATCH", "/Users/"+user, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 200)
			if _, err := grant(); connect.CodeOf(err) != connect.CodeFailedPrecondition || c.canTriage(t, user) {
				t.Fatalf("disabled user regained role: %v", err)
			}
			checkScope(false)
			do("PATCH", "/Users/"+user, `{"Operations":[{"op":"replace","path":"active","value":true}]}`, 200)
			if c.canTriage(t, user) {
				t.Fatal("reactivation restored withdrawn grant")
			}
			checkScope(false)
			if _, err := grant(); err != nil || !c.canTriage(t, user) {
				t.Fatalf("explicit role assignment failed: %v", err)
			}
			checkScope(true)
			do("DELETE", "/Users/"+user, "", 204)
			checkScope(false)
		})
	}
}

// Exercise role selection as the tenant administrator through the ordinary
// RLS session. The same caller's old token stops working after the group is removed.
func TestDirectoryAdminScope(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			do := c.scim(t).do
			user := do("POST", "/Users", `{"userName":"admin@tenant.example","externalId":"admin"}`, 201)["id"].(string)
			team := do("POST", "/Groups", `{"externalId":"admins","displayName":"Directory administrators","members":[{"value":"`+user+`"}]}`, 201)["id"].(string)
			_, token := bearerOption(t, c.cp.State, user, "client_admin", c.tenant)
			list := func(want bool) {
				t.Helper()
				response, err := c.cp.ListScimGroupRoleMappings(ctx, v101AuthReq(&v1.ListScimGroupRoleMappingsRequest{TenantId: c.tenant}, token))
				if want {
					if err != nil || len(response.Msg.Groups) != 1 || response.Msg.Groups[0].Id != team {
						t.Fatalf("directory: %v %v", response, err)
					}
				} else if connect.CodeOf(err) != connect.CodePermissionDenied {
					t.Fatalf("wanted denial, got %v %v", response, err)
				}
			}
			list(false)
			grant := func(jwt, rel string) *v1.ScimGroupRoleMapping {
				t.Helper()
				response, err := c.cp.UpsertScimGroupRoleMapping(ctx, v101AuthReq(&v1.UpsertScimGroupRoleMappingRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), GroupId: team, SpicedbRelation: rel}, jwt))
				if err != nil {
					t.Fatal(err)
				}
				return response.Msg.Mapping
			}
			grant(c.token, "client_requester")
			list(false)
			grant(c.token, "client_admin")
			list(true)
			assignment := grant(token, "client_approver")
			if _, err := c.cp.DeleteScimGroupRoleMapping(ctx, v101AuthReq(&v1.DeleteScimGroupRoleMappingRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), MappingId: assignment.Id}, token)); err != nil {
				t.Fatal(err)
			}
			do("DELETE", "/Groups/"+team, "", 204)
			list(false)
		})
	}
}

func TestConcurrentPartyGrants(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			user := id.NewV7()
			requests := []*v1.UpsertPartyRoleRequest{
				{TenantId: c.tenant, IdempotencyKey: id.NewV7(), EngagedSubjectId: user, RoleName: "Primary", SpicedbRelation: "client_operator", CreateOnly: true},
				{TenantId: c.tenant, IdempotencyKey: id.NewV7(), EngagedSubjectId: strings.ToUpper(user), RoleName: "Secondary", SpicedbRelation: "client_operator", CreateOnly: true},
			}
			send := func(i int) (*connect.Response[v1.UpsertPartyRoleResponse], error) {
				return c.cp.UpsertPartyRole(ctx, v101AuthReq(proto.CloneOf(requests[i]), c.token))
			}
			result := singleCommit(t, len(requests), connect.CodeAlreadyExists, send)
			listed, err := c.cp.ListPartyRoles(ctx, v101AuthReq(&v1.ListPartyRolesRequest{TenantId: c.tenant}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			matches := slices.DeleteFunc(listed.Msg.PartyRoles, func(r *v1.PartyRole) bool { return r.EngagedSubjectId != user })
			if len(matches) != 1 || matches[0].Id != result.PartyRoleId || matches[0].Status != "approved" {
				t.Fatalf("saved grants: %v, want only %v", matches, result.PartyRoleId)
			}
			i := slices.IndexFunc(requests, func(r *v1.UpsertPartyRoleRequest) bool { return r.RoleName == matches[0].RoleName })
			if i < 0 {
				t.Fatalf("unexpected role label: %v", matches[0])
			}
			if replay, err := send(i); err != nil || !proto.Equal(replay.Msg, result) {
				t.Fatalf("stored label did not match the winning request: %v %v", replay, err)
			}
		})
	}
}

func TestTeamConfigurationReviews(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			save := func(req *v1.UpsertTeamRequest) (*connect.Response[v1.UpsertTeamResponse], error) {
				return c.cp.UpsertTeam(ctx, v101AuthReq(proto.CloneOf(req), c.token))
			}
			create := &v1.UpsertTeamRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Slug: "Platform", DisplayName: "Original", PagingWebhook: "https://pager.example.test/v1/receive", PagingWebhookSecretRefUri: "openbao://tenants/" + c.tenant + "/pager"}
			first, err := save(create)
			if err != nil {
				t.Fatal(err)
			}
			tm := first.Msg.Team
			if tm.Version != 1 || tm.Slug != "platform" || tm.PagingWebhookHost != "pager.example.test" || tm.ScimManaged == nil || tm.GetScimManaged() {
				t.Errorf("created configuration: %v", tm)
			}
			if replay, err := save(create); err != nil || !proto.Equal(first.Msg, replay.Msg) {
				t.Fatal("lost create receipt", err)
			}
			duplicate := proto.CloneOf(create)
			duplicate.IdempotencyKey = id.NewV7()
			duplicate.PagingWebhook = ""
			duplicate.PagingWebhookSecretRefUri = ""
			if _, err := save(duplicate); connect.CodeOf(err) != connect.CodeAlreadyExists {
				t.Errorf("unreviewed update: %v", err)
			}
			duplicate.IdempotencyKey = id.NewV7()
			duplicate.Slug = "PLATFORM"
			if _, err := save(duplicate); connect.CodeOf(err) != connect.CodeAlreadyExists {
				t.Errorf("ambiguous route: %v", err)
			}
			for _, bad := range []string{"", "contains blanks", id.NewV7()} {
				duplicate.IdempotencyKey = id.NewV7()
				duplicate.Slug = bad
				if _, err := save(duplicate); connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Errorf("bad routing key %q: %v", bad, err)
				}
			}
			edit := proto.CloneOf(create)
			edit.TeamId = proto.String(strings.ToUpper(tm.Id))
			edit.IdempotencyKey = id.NewV7()
			if _, err := save(edit); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("missing team version: %v", err)
			}
			edit.ExpectedVersion = 1
			edit.Slug = "another-team"
			edit.IdempotencyKey = id.NewV7()
			if _, err := save(edit); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("mutable slug: %v", err)
			}
			edit.Slug = tm.Slug
			winner := singleCommit(t, 2, connect.CodeAborted, func(i int) (*connect.Response[v1.UpsertTeamResponse], error) {
				req := proto.CloneOf(edit)
				req.IdempotencyKey = id.NewV7()
				req.DisplayName = []string{"North", "South"}[i]
				return save(req)
			})
			if winner.Team.Id != tm.Id || winner.Team.Version != 2 || !proto.Equal(winner.Team.CreatedAt, tm.CreatedAt) {
				t.Fatal(winner)
			}
			remove := &v1.DeleteTeamRequest{TenantId: c.tenant, TeamId: tm.Id, IdempotencyKey: id.NewV7(), ExpectedVersion: 1}
			if _, err := c.cp.DeleteTeam(ctx, v101AuthReq(remove, c.token)); connect.CodeOf(err) != connect.CodeAborted {
				t.Errorf("stale deletion: %v", err)
			}
			rows, err := c.cp.ListTeams(ctx, v101AuthReq(&v1.ListTeamsRequest{TenantId: c.tenant}, c.token))
			if err != nil || !slices.ContainsFunc(rows.Msg.Teams, func(row *v1.Team) bool { return proto.Equal(row, winner.Team) }) {
				t.Fatalf("current team: %v %v", rows, err)
			}
			remove.ExpectedVersion = winner.Team.Version
			remove.IdempotencyKey = id.NewV7()
			if _, err := c.cp.DeleteTeam(ctx, v101AuthReq(remove, c.token)); err != nil {
				t.Fatal(err)
			}
			create.IdempotencyKey = id.NewV7()
			next, err := save(create)
			if err != nil || next.Msg.Team.Id == tm.Id {
				t.Fatalf("recreated team: %v %v", next, err)
			}
			if _, err := save(edit); connect.CodeOf(err) != connect.CodeNotFound {
				t.Errorf("old edit replaced new team: %v", err)
			}
		})
	}
}

func TestTeamDirectoryProjection(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			do := c.scim(t).do
			user := do("POST", "/Users", `{"externalId":"reader","userName":"reader@corp.example"}`, 201)["id"].(string)
			if _, err := c.cp.UpsertPartyRole(ctx, v101AuthReq(&v1.UpsertPartyRoleRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), RoleName: "Operator", EngagedSubjectId: user, SpicedbRelation: "client_operator"}, c.token)); err != nil {
				t.Fatal(err)
			}
			_, operator := bearerOption(t, c.cp.State, user, "client_it_staff", c.tenant)
			lookup := func(token, key string) *v1.Team {
				t.Helper()
				rows, err := c.cp.ListTeams(ctx, v101AuthReq(&v1.ListTeamsRequest{TenantId: c.tenant}, token))
				if err != nil {
					t.Fatal(err)
				}
				for _, row := range rows.Msg.Teams {
					if row.Id == key {
						return row
					}
				}
				t.Fatalf("missing team %s", key)
				return nil
			}
			group := do("POST", "/Groups", `{"externalId":"staff","displayName":"Payroll"}`, 201)["id"].(string)
			do("PUT", "/Groups/"+group, `{"externalId":"staff","displayName":"Finance","members":[]}`, 200)
			if row := lookup(c.token, group); row.Slug != "payroll" || row.DisplayName != "Finance" || row.Version != 2 || !row.GetScimManaged() {
				t.Fatal(row)
			}
			req := &v1.UpsertTeamRequest{TenantId: c.tenant, Slug: "finance", PagingWebhookSecretRefUri: "openbao://tenants/" + c.tenant + "/pager"}
			for _, url := range []string{"", "https://pager.example.test/receive#fragment", "https://pager.example.test:0", "https://pager.example.test:65536"} {
				req.IdempotencyKey = id.NewV7()
				req.PagingWebhook = url
				if _, err := c.cp.UpsertTeam(ctx, v101AuthReq(req, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Fatalf("webhook %q: %v", url, err)
				}
			}
			req.IdempotencyKey = id.NewV7()
			req.PagingWebhook = "https://pager.example.test:8443/hooks/receive?queue=accounts"
			created, err := c.cp.UpsertTeam(ctx, v101AuthReq(req, c.token))
			if err != nil {
				t.Fatal(err)
			}
			team := created.Msg.Team
			if row := lookup(operator, team.Id); row.PagingWebhook != "" || row.PagingWebhookSecretRefUri != "" || row.ScimManaged != nil || row.PagingWebhookHost != "pager.example.test:8443" {
				t.Errorf("operator projection: %v", row)
			}
			if row := lookup(c.token, team.Id); !proto.Equal(row, team) {
				t.Errorf("administrator projection: %v", row)
			}
		})
	}
}
