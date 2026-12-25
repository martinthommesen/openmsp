package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/scim"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

func TestSCIMDirectoryErasure(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			do := c.scim(t).do
			const user = `{"externalId":"employee-1","userName":"user@example.test","displayName":"Original user","active":true}`
			pid := do("POST", "/Users", user, 201)["id"].(string)
			do("POST", "/Users", strings.Replace(user, "Original user", "Duplicate", 1), 409)
			if res := do("GET", "/Users/"+pid, "", 200); res["displayName"] != "Original user" {
				t.Fatalf("duplicate user changed the profile: %v", res)
			}
			group := `{"externalId":"group-one","displayName":"Reviewers","members":[{"value":"` + pid + `"}]}`
			teamID := do("POST", "/Groups", group, 201)["id"].(string)
			do("POST", "/Groups", strings.Replace(group, "Reviewers", "Duplicate", 1), 409)
			teams, err := c.cp.ListTeams(ctx, v101AuthReq(&v1.ListTeamsRequest{TenantId: c.tenant}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			var teamName string
			for _, team := range teams.Msg.Teams {
				if team.Id == teamID {
					teamName = team.DisplayName
				}
			}
			if teamName != "Reviewers" {
				t.Fatalf("duplicate changed team to %q", teamName)
			}
			lookup := func() *v1.ResolvedSubject {
				t.Helper()
				res, e := c.cp.BatchResolveSubjects(ctx, v101AuthReq(&v1.BatchResolveSubjectsRequest{TenantId: c.tenant, SubjectPseudonymIds: []string{pid}}, c.token))
				if e != nil || len(res.Msg.Subjects) != 1 {
					t.Fatalf("lookup: %v %v", res, e)
				}
				return res.Msg.Subjects[0]
			}
			if profile := lookup(); profile.ProfileVersion != 1 || profile.Email != "user@example.test" {
				t.Fatalf("registration mismatch: %v", profile)
			}
			do("PATCH", "/Users/"+pid, `{"Operations":[{"op":"replace","path":"displayName","value":"Reviewed"}]}`, 200)
			req := &v1.EraseSubjectPiiRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), GdprRequestReference: "E-182", SubjectPseudonymId: pid, ExpectedProfileVersion: 1}
			if _, err := c.cp.EraseSubjectPii(ctx, v101AuthReq(req, c.token)); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("stale erasure: %v", err)
			}
			if profile := lookup(); profile.ProfileVersion != 2 || profile.DisplayName != "Reviewed" {
				t.Fatalf("profile: %v", profile)
			}
			if members := do("GET", "/Groups/"+teamID, "", 200)["members"].([]any); len(members) != 1 {
				t.Fatal(members)
			}
			req.ExpectedProfileVersion = 2
			req.IdempotencyKey = id.NewV7()
			erased, err := c.cp.EraseSubjectPii(ctx, v101AuthReq(req, c.token))
			if err != nil || !erased.Msg.DekShredded {
				t.Fatalf("erase: %v %v", erased, err)
			}
			if !lookup().IsShredded {
				t.Fatal("profile still active")
			}
			do("GET", "/Users/"+pid, "", 404)
			if res := do("GET", "/Users", "", 200); res["totalResults"] != float64(0) {
				t.Fatal(res)
			}
			if members := do("GET", "/Groups/"+teamID, "", 200)["members"].([]any); len(members) != 0 {
				t.Fatal(members)
			}
			do("POST", "/Users", user, 409)
		})
	}
}

type scimClient struct {
	t      *testing.T
	ctx    context.Context
	mux    *http.ServeMux
	bearer string
}

func (c tenantClient) scim(t *testing.T) scimClient {
	t.Helper()
	token, err := c.cp.CreateScimToken(t.Context(), v101AuthReq(&v1.CreateScimTokenRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Description: "Tenant directory"}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	c.cp.mountSCIMv2Endpoints(mux)
	return scimClient{t, t.Context(), mux, token.Msg.PlaintextBearerToken}
}
func (c scimClient) request(method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(c.ctx, method, "/scim/v2"+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+c.bearer)
	w := httptest.NewRecorder()
	c.mux.ServeHTTP(w, r)
	return w
}
func (c scimClient) do(method, path, body string, status int) map[string]any {
	c.t.Helper()
	w := c.request(method, path, body)
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
		c.t.Fatalf("%s %s: expected %d, got %d: %s", method, path, status, w.Code, w.Body.String())
	}
	var payload map[string]any
	if status != 204 {
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			c.t.Fatal(err)
		}
	}
	return payload
}

type delayedTeamGrant struct {
	authz.Engine
	arrived chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *delayedTeamGrant) WriteRelationships(ctx context.Context, changes authz.Changes) (string, error) {
	for _, r := range changes.Touch {
		if r.ResourceType == authz.TypeTeam && r.Relation == "member" {
			g.once.Do(func() { close(g.arrived) })
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-g.release:
			}
			break
		}
	}
	return g.Engine.WriteRelationships(ctx, changes)
}

func (c tenantClient) canTriage(t *testing.T, user string) bool {
	t.Helper()
	ok, _, err := c.cp.State.Authz.CheckPermission(t.Context(), authz.CheckRequest{ResourceType: authz.TypeTenantOrg, ResourceID: c.tenant, Permission: "triage_operations", SubjectType: authz.TypeUser, SubjectID: user})
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestSCIMDelayedGroupGrant(t *testing.T) {
	c := commandClient(t, true)
	client := c.scim(t)
	st := c.cp.State
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	client.ctx = ctx
	user := client.do("POST", "/Users", `{"externalId":"reviewer","userName":"member@tenant.example","active":true}`, 201)["id"].(string)
	group := client.do("POST", "/Groups", `{"externalId":"ops","displayName":"Operations"}`, 201)["id"].(string)
	if _, err := c.cp.UpsertScimGroupRoleMapping(ctx, v101AuthReq(&v1.UpsertScimGroupRoleMappingRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), GroupId: group, SpicedbRelation: "client_operator"}, c.token)); err != nil {
		t.Fatal(err)
	}
	gate := &delayedTeamGrant{Engine: st.Authz, arrived: make(chan struct{}), release: make(chan struct{})}
	st.Authz = gate
	granting := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		granting <- client.request("PATCH", "/Groups/"+group, `{"Operations":[{"op":"add","path":"members","value":[{"value":"`+user+`"}]}]}`)
	}()
	select {
	case <-gate.arrived:
	case w := <-granting:
		t.Fatalf("grant returned before reaching authorization: %d %s", w.Code, w.Body.String())
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	disabling := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		disabling <- client.request("PATCH", "/Users/"+user, `{"Operations":[{"op":"replace","path":"active","value":false}]}`)
	}()
	// Hold the provider call until the deletion is committed. Recovery must
	// observe the same order even when another handler is already delivering.
	provider, _ := st.ProviderIDs()
	sess := scimSystemSession(provider, c.tenant, id.NewV7())
	var finished *httptest.ResponseRecorder
	var queued bool
	for finished == nil && !queued {
		select {
		case finished = <-disabling:
			continue
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		default:
		}
		if err := st.PGStore.WithTx(ctx, sess, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT
                EXISTS (SELECT 1 FROM public.command_deliveries WHERE tenant_id=$1
                  AND payload->>'action'='withdraw_directory_access' AND payload->>'actor'=$2)
                AND EXISTS (SELECT 1 FROM public.command_deliveries WHERE tenant_id=$1
                  AND payload->>'action'='write_relationships' AND payload ? 'touch')`, c.tenant, user).Scan(&queued)
		}); err != nil {
			t.Fatal(err)
		}
	}
	close(gate.release)
	if w := <-granting; w.Code != 200 {
		t.Fatalf("membership update: %d %s", w.Code, w.Body.String())
	}
	if finished == nil {
		finished = <-disabling
	}
	if finished.Code != 200 {
		t.Fatalf("deactivation: %d %s", finished.Code, finished.Body.String())
	}
	if c.canTriage(t, user) {
		t.Fatal("a delayed group grant restored triage after deactivation")
	}
	if len(client.do("GET", "/Groups/"+group, "", 200)["members"].([]any)) != 0 {
		t.Fatal("inactive user remained in group")
	}
}

func (c tenantClient) directoryRoles(t *testing.T) *v1.ListScimGroupRoleMappingsResponse {
	t.Helper()
	out, err := c.cp.ListScimGroupRoleMappings(t.Context(), v101AuthReq(&v1.ListScimGroupRoleMappingsRequest{TenantId: c.tenant}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	return out.Msg
}

func (c tenantClient) hasTeam(t *testing.T, team string) bool {
	t.Helper()
	res, err := c.cp.ListTeams(t.Context(), v101AuthReq(&v1.ListTeamsRequest{TenantId: c.tenant}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(res.Msg.Teams, func(row *v1.Team) bool { return row.Id == team })
}

func TestSCIMGroupRolesFollowIDs(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			cp := c.cp
			ctx := t.Context()
			do := c.scim(t).do
			first := do("POST", "/Users", `{"externalId":"member1","userName":"member1@org.example"}`, 201)["id"].(string)
			second := do("POST", "/Users", `{"externalId":"member2","userName":"member2@org.example"}`, 201)["id"].(string)
			body := `{"externalId":"group-one","displayName":"Reviewers","members":[{"value":"` + first + `"}]}`
			do("POST", "/Groups", body+` {}`, 400)
			group := do("POST", "/Groups", body, 201)["id"].(string)
			other := do("POST", "/Groups", `{"externalId":"group-two","displayName":"Reviewers","members":[{"value":"`+second+`"}]}`, 201)["id"].(string)
			grant := func(target, role, nonce string) (*connect.Response[v1.UpsertScimGroupRoleMappingResponse], error) {
				return cp.UpsertScimGroupRoleMapping(ctx, v101AuthReq(&v1.UpsertScimGroupRoleMappingRequest{TenantId: c.tenant, GroupId: target, SpicedbRelation: role, IdempotencyKey: nonce}, c.token))
			}
			const ops = "client_operator"
			for _, tc := range []struct {
				target, role, key string
				want              connect.Code
			}{
				{id.NewV7(), ops, id.NewV7(), connect.CodeNotFound},
				{"Reviewers", ops, id.NewV7(), connect.CodeInvalidArgument},
				{group, ops, "", connect.CodeInvalidArgument},
				{group, "provider_admin", id.NewV7(), connect.CodeInvalidArgument},
			} {
				if _, err := grant(tc.target, tc.role, tc.key); connect.CodeOf(err) != tc.want {
					t.Fatalf("acceptance %v: %v", tc, err)
				}
			}
			key := id.NewV7()
			g, err := grant(group, ops, key)
			if err != nil {
				t.Fatal(err)
			}
			if retry, e := grant(group, ops, key); e != nil || !proto.Equal(g.Msg, retry.Msg) {
				t.Fatalf("grant replay: %v %v", retry, e)
			}
			if retry, e := grant(group, ops, id.NewV7()); e != nil || g.Msg.Mapping.Id != retry.Msg.Mapping.Id {
				t.Fatalf("mapping changed ID: %v %v", retry, e)
			}
			list := c.directoryRoles(t)
			if len(list.Groups) != 2 || len(list.Mappings) != 1 || list.Mappings[0].GroupId != group || !slices.ContainsFunc(list.Groups, func(o *v1.ScimGroupOption) bool { return o.Id == other && o.ExternalId == "group-two" }) {
				t.Fatal(list)
			}
			check := func(enabled bool) {
				t.Helper()
				if c.canTriage(t, first) != enabled || c.canTriage(t, second) {
					t.Fatalf("unexpected membership, wanted first=%t second=false", enabled)
				}
			}
			check(true)
			provider, _ := cp.State.ProviderIDs()
			sess := scimSystemSession(provider, c.tenant, id.NewV7())
			snapshot, err := cp.lookupSCIMIdentity(ctx, sess, c.tenant, "Group", group)
			if err != nil || snapshot == nil {
				t.Fatalf("snapshot: %v %v", snapshot, err)
			}
			do("PATCH", "/Groups/"+group, `{"Operations":[{"op":"replace","path":"displayName","value":"After review"}]}`, 200)
			if err := cp.State.deleteSCIMGroup(ctx, sess, *snapshot); !errors.Is(err, postgres.ErrVersionConflict) {
				t.Fatalf("stale delete: %v", err)
			}
			if _, err = grant(group, "client_requester", id.NewV7()); err != nil {
				t.Fatal(err)
			}
			if list = c.directoryRoles(t); len(list.Mappings) != 2 || !slices.ContainsFunc(list.Groups, func(o *v1.ScimGroupOption) bool { return o.Id == group && o.DisplayName == "After review" }) {
				t.Fatal(list)
			}
			check(true)
			revoke := v101AuthReq(&v1.DeleteScimGroupRoleMappingRequest{TenantId: c.tenant, MappingId: g.Msg.Mapping.Id, IdempotencyKey: id.NewV7()}, c.token)
			removed, err := cp.DeleteScimGroupRoleMapping(ctx, revoke)
			if err != nil {
				t.Fatal(err)
			}
			check(false)
			if res, e := grant(group, ops, id.NewV7()); e != nil || res.Msg.Mapping.Id == g.Msg.Mapping.Id {
				t.Fatalf("new grant: %v %v", res, e)
			}
			if replay, e := cp.DeleteScimGroupRoleMapping(ctx, revoke); e != nil || !proto.Equal(replay.Msg, removed.Msg) {
				t.Fatalf("withdrawal replay: %v %v", replay, e)
			}
			check(true)
			do("DELETE", "/Groups/"+group, "", 204)
			check(false)
			if list = c.directoryRoles(t); len(list.Groups) != 1 || len(list.Mappings) != 0 || c.hasTeam(t, group) || !c.hasTeam(t, other) {
				t.Fatal(list)
			}
			replaced := do("POST", "/Groups", body, 201)["id"].(string)
			if replaced == group {
				t.Fatal("ID reused after delete")
			}
			check(false)
			do("DELETE", "/Users/"+first, "", 204)
			do("PUT", "/Groups/"+replaced, body, 400)
		})
	}
}

func TestSCIMRetainsTeamWithSchedule(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			do := c.scim(t).do
			group := do("POST", "/Groups", `{"externalId":"ops","displayName":"Operations"}`, 201)["id"].(string)
			sched, err := c.cp.UpsertOnCallSchedule(t.Context(), v101AuthReq(&v1.UpsertOnCallScheduleRequest{
				TenantId: c.tenant, TeamId: group, Name: "Weekend cover", IanaTimezone: "Europe/Oslo", IdempotencyKey: id.NewV7(),
				Layers: []*v1.OnCallRotationLayer{{Name: "Primary", ParticipantPseudonymIds: []string{id.DemoActorAstridID}, RotationIntervalHours: 168, HandoffHourLocal: 9}},
			}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			do("DELETE", "/Groups/"+group, "", 204)
			if !c.hasTeam(t, group) || len(c.directoryRoles(t).Groups) != 0 {
				t.Fatal("expected a retained team without a directory group")
			}
			if err := c.deleteTeam(t, group, 1); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("outdated directory ownership: %v", err)
			}
			if err := c.deleteTeam(t, group, 2); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("deleted team with active schedule: %v", err)
			}
			got, err := c.cp.ListOnCallSchedules(t.Context(), v101AuthReq(&v1.ListOnCallSchedulesRequest{TenantId: c.tenant}, c.token))
			if err != nil || !slices.ContainsFunc(got.Msg.Schedules, func(row *v1.OnCallSchedule) bool { return row.Id == sched.Msg.Schedule.Id && row.TeamId == group }) {
				t.Fatalf("schedule lost: %v %v", got, err)
			}
		})
	}
}

func TestSCIMRollbackWithoutAudit(t *testing.T) {
	c := commandClient(t, true)
	do := c.scim(t).do
	db := c.cp.State.PGStore
	ctx := t.Context()
	pid := do("POST", "/Users", `{"externalId":"staff","userName":"staff@org.example"}`, 201)["id"].(string)
	group := do("POST", "/Groups", `{"externalId":"ops","displayName":"Operations","members":[{"value":"`+pid+`"}]}`, 201)["id"].(string)
	req := v101AuthReq(&v1.UpsertScimGroupRoleMappingRequest{TenantId: c.tenant, GroupId: group, SpicedbRelation: "client_operator", IdempotencyKey: id.NewV7()}, c.token)
	signer := db.KMS
	db.KMS = unavailableAuditSigner{signer}
	if _, err := c.cp.UpsertScimGroupRoleMapping(ctx, req); err == nil {
		t.Fatal("unaudited grant")
	}
	db.KMS = signer
	if len(c.directoryRoles(t).Mappings) != 0 || c.canTriage(t, pid) {
		t.Fatal("grant leaked")
	}
	if _, err := c.cp.UpsertScimGroupRoleMapping(ctx, req); err != nil {
		t.Fatal(err)
	}
	db.KMS = unavailableAuditSigner{signer}
	do("PUT", "/Groups/"+group, `{"displayName":"Changed","members":[]}`, 503)
	do("DELETE", "/Groups/"+group, "", 503)
	do("DELETE", "/Users/"+pid, "", 503)
	db.KMS = signer
	do("GET", "/Users/"+pid, "", 200)
	row := do("GET", "/Groups/"+group, "", 200)
	if row["displayName"] != "Operations" || len(row["members"].([]any)) != 1 || !c.canTriage(t, pid) || len(c.directoryRoles(t).Mappings) != 1 {
		t.Fatalf("partial writes: %v", row)
	}
}

// A mixed update must not lose the original assignment when granting
// a replacement would fail.
func TestSCIMRelationshipOutage(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			do := c.scim(t).do
			first := do("POST", "/Users", `{"externalId":"a","userName":"a@org.example"}`, 201)["id"].(string)
			second := do("POST", "/Users", `{"externalId":"b","userName":"b@org.example"}`, 201)["id"].(string)
			group := do("POST", "/Groups", `{"externalId":"ops","displayName":"Operations","members":[{"value":"`+first+`"}]}`, 201)["id"].(string)
			st := c.cp.State
			online := st.Authz
			st.Authz = unavailableAuthz{online}
			change := `{"displayName":"Next","members":[{"value":"` + second + `"}]}`
			do("PUT", "/Groups/"+group, change, 503)
			if !c.teamMember(t, group, first) || c.teamMember(t, group, second) {
				t.Fatal("partial write to authorization service")
			}
			current := do("GET", "/Groups/"+group, "", 200)
			if pg {
				if current["displayName"] != "Next" {
					t.Fatal("committed change lost")
				}
				st.Authz = online
				providerID, _ := st.ProviderIDs()
				if err := st.PGStore.RecoverDeliveries(ctx, providerID, st.deliverCommand); err != nil {
					t.Fatal(err)
				}
			} else {
				if current["displayName"] != "Operations" {
					t.Fatal("failed command changed group")
				}
				do("PATCH", "/Users/"+first, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 503)
				if user := do("GET", "/Users/"+first, "", 200); user["active"] != true {
					t.Fatal("failed update changed profile")
				}
				st.Authz = online
				do("PUT", "/Groups/"+group, change, 200)
			}
			if c.teamMember(t, group, first) || !c.teamMember(t, group, second) {
				t.Fatal("recovery left incorrect membership")
			}
		})
	}
}

type limitedDirectory struct {
	authz.Engine
	delivered []authz.Changes
	interrupt bool
}

func (l *limitedDirectory) WriteRelationships(ctx context.Context, change authz.Changes) (string, error) {
	if len(change.Delete)+len(change.Touch) > 1000 {
		return "", errors.New("too many updates")
	}
	if l.interrupt && len(l.delivered) == 1 {
		return "", errors.New("directory offline")
	}
	l.delivered = append(l.delivered, change)
	return l.Engine.WriteRelationships(ctx, change)
}

func TestSCIMRecoversLargeGroupInOrder(t *testing.T) {
	st, sess, _ := postgresCommandState(t)
	ctx := t.Context()
	supplier := &limitedDirectory{Engine: st.Authz, interrupt: true}
	st.Authz = supplier
	tenant := sess.WriteTenantID
	group := id.NewV7()
	var oldIDs, newIDs []string
	for range 1030 {
		oldIDs = append(oldIDs, id.NewV7())
	}
	for range 1005 {
		newIDs = append(newIDs, id.NewV7())
	}
	entry := scim.Identity{TenantID: tenant, InternalEntityID: group, MemberIDs: newIDs}
	op, err := st.PGStore.WithDeliveries(ctx, sess, func(ctx context.Context) error {
		return st.syncTeamMembers(ctx, entry, oldIDs)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.completeCommand(ctx, op); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("middle batch should be pending: %v", err)
	}
	supplier.interrupt = false
	if err := st.completeCommand(ctx, op); err != nil {
		t.Fatal(err)
	}
	if len(supplier.delivered) != 3 {
		t.Fatalf("expected three batches, got %d", len(supplier.delivered))
	}
	var deletes, touches []string
	for _, delivered := range supplier.delivered {
		if len(touches) > 0 && len(delivered.Delete) > 0 {
			t.Fatal("added a member before all removals were delivered")
		}
		for _, r := range delivered.Delete {
			deletes = append(deletes, r.SubjectID)
		}
		for _, r := range delivered.Touch {
			touches = append(touches, r.SubjectID)
		}
	}
	slices.Sort(deletes)
	slices.Sort(oldIDs)
	if !slices.Equal(deletes, oldIDs) || !slices.Equal(touches, newIDs) {
		t.Fatal("membership updates repeated, omitted or reordered during recovery")
	}
}
