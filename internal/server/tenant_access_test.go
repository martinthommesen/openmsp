package server

import (
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestPostgresEmbeddedTenantAccess(t *testing.T) {
	st, sess, lead := postgresCommandState(t)
	ctx := t.Context()
	tenant := sess.WriteTenantID
	_, root := st.ProviderIDs()
	check := func(c CallerPrincipal, p Permission, allowed bool) {
		t.Helper()
		err := st.CheckPermissionContext(ctx, c, tenant, p, true)
		if (err == nil) != allowed || err != nil && connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("direct %s %d want allowed=%v: %v", c.Role, p, allowed, err)
		}
		ids, err := st.AuthorizedTenantMapContext(ctx, c, p, true, "")
		if err != nil || ids[tenant] != allowed {
			t.Errorf("list %s %d want allowed=%v: %v %v", c.Role, p, allowed, ids[tenant], err)
		}
		for tid := range ids {
			if tid != tenant && tid != root {
				t.Fatalf("unrelated tenant %q in %s's scope", tid, c.Role)
			}
		}
	}
	checkAudit := func(want bool) {
		t.Helper()
		org, access, err := st.tenantAuditAccess(ctx, lead, tenant, "")
		if err != nil || org == nil || (access == auditFull) != want || !want && access != auditDenied {
			t.Errorf("audit history access want %v: access=%v error=%v", want, access, err)
		}
	}
	checkAudit(true)
	check(lead, PermManageTenantAdmin, true)
	check(lead, Permission(123), false)
	check(CallerPrincipal{SubjectID: id.NewV7(), Role: "client_admin", BoundTenantID: root}, PermManageTenantAdmin, false)
	check(CallerPrincipal{SubjectID: id.NewV7(), Role: "client_requester", BoundTenantID: tenant}, PermReadOperational, false)
	check(CallerPrincipal{SubjectID: id.NewV7(), Role: "compliance_auditor"}, PermReadPortal, false)
	org, err := st.PGStore.GetTenant(ctx, sess, tenant)
	if err != nil {
		t.Fatal(err)
	}
	org.AutonomyGovernance.RequireJitForMsp = true
	if err := st.PGStore.UpdateTenant(ctx, sess, org, org.Version); err != nil {
		t.Fatal(err)
	}
	check(lead, PermReadOperational, false)
	checkAudit(false)
	check(CallerPrincipal{SubjectID: id.NewV7(), Role: "client_admin", BoundTenantID: tenant}, PermReadPortal, true)
	grant := func(expiry time.Time) {
		t.Helper()
		if _, err := st.Authz.GrantJITElevation(ctx, tenant, lead.SubjectID, id.NewV7(), expiry, expiry); err != nil {
			t.Fatal(err)
		}
	}
	grant(time.Now().Add(-time.Minute))
	check(lead, PermReadOperational, false)
	checkAudit(false)
	grant(time.Now().Add(time.Minute))
	check(lead, PermReadOperational, true)
	checkAudit(true)
	check(CallerPrincipal{SubjectID: id.NewV7(), Role: "msp_operator"}, PermReadOperational, false)
	if _, err = st.Authz.RevokeJITElevation(ctx, tenant, lead.SubjectID); err != nil {
		t.Fatal(err)
	}
	check(lead, PermReadOperational, false)
	checkAudit(false)
	worker := CallerPrincipal{SubjectID: id.NewV7(), Role: "system_temporal_worker"}
	check(worker, PermAgentExecution, false)
	role := &v1.PartyRole{TenantId: tenant, RoleName: "Autonomous triage", SpicedbRelation: "active_agent", EngagedSubjectId: worker.SubjectID}
	if err := st.PGStore.UpsertPartyRole(ctx, sess, role, false); err != nil {
		t.Fatal(err)
	}
	check(worker, PermAgentExecution, true)
	worker.BoundTenantID = root
	check(worker, PermAgentExecution, false)
	worker.BoundTenantID = ""
	if _, err = st.PGStore.RevokePartyRole(ctx, sess, tenant, role.Id); err != nil {
		t.Fatal(err)
	}
	check(worker, PermAgentExecution, false)
}

func TestTenantDirectoryCountsDistinctTargetsAndRedactsAuditRows(t *testing.T) {
	st, cp, _, _, operator := v101StartMemServer(t)
	ctx := t.Context()
	list := func(token string, page *v1.PageRequest) *v1.ListAuthorizedTenantsResponse {
		t.Helper()
		res, err := cp.ListAuthorizedTenants(ctx, v101AuthReq(&v1.ListAuthorizedTenantsRequest{Page: page}, token))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg
	}
	tenant := id.DemoTenantNordicDefenseID
	before := list(operator, nil)
	total := before.Page.TotalCount
	if total != int64(len(before.Tenants)+len(before.JitTargets)) || total < 2 || len(before.JitTargets) != 1 {
		t.Fatalf("unexpected directory: %d authorized, %d targets, %d total", len(before.Tenants), len(before.JitTargets), total)
	}
	st.mu.Lock()
	st.jitGrants[tenant+"|"+id.DemoActorErikID] = &jitElevationGrant{TenantID: tenant, SubjectID: id.DemoActorErikID, State: v1.JitGrantState_JIT_GRANT_STATE_ACTIVE, ExpiresAt: time.Now().Add(time.Minute)}
	st.mu.Unlock()
	ids := map[string]bool{}
	page := &v1.PageRequest{PageSize: 1}
	for range total {
		result := list(operator, page)
		if result.Page.TotalCount != total || len(result.Tenants) != 1 {
			t.Fatalf("unexpected page %v", result)
		}
		org := result.Tenants[0]
		if ids[org.Id] {
			t.Fatalf("duplicate tenant %q", org.Id)
		}
		ids[org.Id] = true
		if org.Id == tenant {
			if len(result.JitTargets) != 1 || result.JitTargets[0].Id != tenant || !result.JitTargets[0].Active {
				t.Fatal("grant split across pages")
			}
		} else if len(result.JitTargets) != 0 {
			t.Fatal("target appeared on unrelated page")
		}
		page.PageToken = result.Page.NextPageToken
	}
	if !ids[tenant] || page.PageToken != "" {
		t.Fatal("incomplete pagination")
	}

	_, audit := bearerOption(t, st, id.NewV7(), "compliance_auditor", "")
	directory := list(audit, nil)
	if len(directory.JitTargets) > 0 || int64(len(directory.Tenants)) != total {
		t.Fatalf("audit directory count: %d", len(directory.Tenants))
	}
	for _, row := range directory.Tenants {
		if !ids[row.Id] || row.DisplayName == "" || !proto.Equal(row, &v1.Tenant{Id: row.Id, DisplayName: row.DisplayName}) {
			t.Errorf("unexpected audit metadata: %v", row)
		}
	}
}

func TestWorkerAssignmentsSurviveTenantPolicyChanges(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			created, err := c.cp.CreateTenant(ctx, v101AuthReq(&v1.CreateTenantRequest{IdempotencyKey: id.NewV7(), Slug: "managed-" + id.NewV7(), DisplayName: "Managed"}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			org := created.Msg.Tenant
			st := c.cp.State
			check := func(operation string, want bool) {
				t.Helper()
				for _, role := range []string{"system_temporal_worker", "agent_worker"} {
					worker := CallerPrincipal{Role: role, SubjectID: id.TemporalWorkerID, BoundTenantID: org.Id}
					err := st.CheckPermissionContext(ctx, worker, org.Id, PermAgentExecution, true)
					list, lerr := st.AuthorizedTenantMapContext(ctx, worker, PermAgentExecution, true, "")
					if (err == nil) != want || (err != nil && connect.CodeOf(err) != connect.CodePermissionDenied) || lerr != nil || list[org.Id] != want {
						t.Errorf("%s, %s: direct %v, list %v %v, want %t", operation, role, err, list, lerr, want)
					}
				}
				if pg && org.Status == v1.TenantStatus_TENANT_STATUS_ACTIVE {
					got, _, err := st.Authz.CheckPermission(ctx, authz.CheckRequest{ResourceType: authz.TypeTenantOrg, ResourceID: org.Id, Permission: "execute_as_tenant_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.TemporalWorkerID})
					if got != want || err != nil {
						t.Errorf("%s: graph permission %t, want %t: %v", operation, got, want, err)
					}
				}
			}
			check("create", true)
			status := func(status v1.TenantStatus) {
				t.Helper()
				res, err := c.cp.UpdateTenant(ctx, v101AuthReq(&v1.UpdateTenantRequest{TenantId: org.Id, ExpectedVersion: org.Version, IdempotencyKey: id.NewV7(), Status: status.Enum()}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				org = res.Msg.Tenant
			}
			status(v1.TenantStatus_TENANT_STATUS_SUSPENDED)
			check("suspend", false)
			status(v1.TenantStatus_TENANT_STATUS_ACTIVE)
			check("resume", true)
			grant := func() string {
				t.Helper()
				role, err := c.cp.UpsertPartyRole(ctx, v101AuthReq(&v1.UpsertPartyRoleRequest{IdempotencyKey: id.NewV7(), TenantId: org.Id, EngagedSubjectId: id.TemporalWorkerID, SpicedbRelation: "active_agent", RoleName: "Approved automation"}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return role.Msg.PartyRoleId
			}
			revoke := func(key, token string) {
				t.Helper()
				if _, err := c.cp.RevokePartyRole(ctx, v101AuthReq(&v1.RevokePartyRoleRequest{IdempotencyKey: id.NewV7(), TenantId: org.Id, PartyRoleId: key}, token)); err != nil {
					t.Fatal(err)
				}
			}
			revoke(grant(), c.token)
			check("revoke role while globally available", true)
			key := grant()
			admin := id.NewV7()
			if _, err := c.cp.UpsertPartyRole(ctx, v101AuthReq(&v1.UpsertPartyRoleRequest{IdempotencyKey: id.NewV7(), TenantId: org.Id, EngagedSubjectId: admin, SpicedbRelation: "client_admin", RoleName: "Owner"}, c.token)); err != nil {
				t.Fatal(err)
			}
			_, token := bearerOption(t, st, admin, "client_admin", org.Id)
			policy := proto.CloneOf(org.AutonomyGovernance)
			policy.RequireJitForMsp = true
			if _, err := c.cp.UpdateTenant(ctx, v101AuthReq(&v1.UpdateTenantRequest{IdempotencyKey: id.NewV7(), TenantId: org.Id, ExpectedVersion: org.Version, AutonomyGovernance: policy}, token)); err != nil {
				t.Fatal(err)
			}
			check("require JIT with existing assignment", true)
			revoke(key, token)
			check("remove final grant", false)
			if pg {
				// A committed revocation can still be awaiting SpiceDB delivery.
				st.Drivers.Authz = drivers.AuthzSpiceDB
				stale := authz.Relationship{ResourceType: authz.TypeTenantOrg, ResourceID: org.Id, Relation: "active_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.TemporalWorkerID}
				if _, err := st.Authz.WriteRelationships(ctx, authz.Changes{Touch: []authz.Relationship{stale}}); err != nil {
					t.Fatal(err)
				}
				worker := CallerPrincipal{Role: "system_temporal_worker", SubjectID: id.TemporalWorkerID}
				if err := st.CheckPermissionContext(ctx, worker, org.Id, PermAgentExecution, true); connect.CodeOf(err) != connect.CodePermissionDenied {
					t.Errorf("stale grant: %v", err)
				}
				if list, err := st.AuthorizedTenantMapContext(ctx, worker, PermReadOperational, true, ""); err != nil || list[org.Id] {
					t.Errorf("stale directory: %v %v", list, err)
				}
			}
		})
	}
}

func TestPostgresSingleTenantScope(t *testing.T) {
	c := commandClient(t, true)
	st := c.cp.State
	hdr := v101AuthReq(&v1.GetTenantRequest{}, c.token).Header()
	for _, write := range []bool{false, true} {
		scope, err := st.tenantScope(t.Context(), hdr, strings.ToUpper(c.tenant), PermReadOperational, write)
		if err != nil {
			t.Fatal(err)
		}
		ids := scope.session.AuthorizedTenantIDs
		if len(ids) != 1 || ids[0] != c.tenant || scope.tenant != c.tenant {
			t.Errorf("unexpected single-tenant scope: %v", scope)
		}
		expected := ""
		if write {
			expected = c.tenant
		}
		if got := scope.session.WriteTenantID; got != expected {
			t.Errorf("write=%v: write tenant=%q want %q", write, got, expected)
		}
		_, root := st.ProviderIDs()
		granted, err := st.AuthorizedTenantMapContext(t.Context(), scope.caller, PermReadOperational, true, "")
		if err != nil || !granted[c.tenant] || !granted[root] || root == c.tenant {
			t.Fatalf("expected multi-tenant operator: %v, %v", granted, err)
		}
	}
}
