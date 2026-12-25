package integration

import (
	"context"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/server"
)

// Write through one replica and verify all worker permissions on the other.
func checkWorkerGrants(t *testing.T, ctx context.Context, operator openmspv1connect.PartyServiceClient, pod *httptest.Server, other *server.State) {
	t.Helper()
	created, err := operator.CreateTenant(ctx, connect.NewRequest(&v1.CreateTenantRequest{IdempotencyKey: id.NewV7(), Slug: "operations-" + id.NewV7(), DisplayName: "Operations"}))
	if err != nil {
		t.Fatal(err)
	}
	org := created.Msg.Tenant
	worker := server.CallerPrincipal{Role: "system_temporal_worker", SubjectID: id.TemporalWorkerID}
	expect := func(want bool) {
		t.Helper()
		for _, p := range []server.Permission{server.PermReadOperational, server.PermManageWorkItemOps, server.PermAgentExecution} {
			err := other.CheckPermissionContext(ctx, worker, org.Id, p, true)
			if (err == nil) != want || (err != nil && connect.CodeOf(err) != connect.CodePermissionDenied) {
				t.Fatalf("worker permission %v, want %t: %v", p, want, err)
			}
		}
	}
	grant := func(subject, relation string) string {
		t.Helper()
		role, err := operator.UpsertPartyRole(ctx, connect.NewRequest(&v1.UpsertPartyRoleRequest{IdempotencyKey: id.NewV7(), TenantId: org.Id, EngagedSubjectId: subject, SpicedbRelation: relation, RoleName: relation}))
		if err != nil {
			t.Fatal(err)
		}
		return role.Msg.PartyRole.Id
	}
	revoke := func(c openmspv1connect.PartyServiceClient, roleID string) {
		t.Helper()
		if _, err := c.RevokePartyRole(ctx, connect.NewRequest(&v1.RevokePartyRoleRequest{IdempotencyKey: id.NewV7(), TenantId: org.Id, PartyRoleId: roleID})); err != nil {
			t.Fatal(err)
		}
	}
	expect(true)
	revoke(operator, grant(worker.SubjectID, "active_agent"))
	expect(true)
	role := grant(worker.SubjectID, "active_agent")
	admin := id.NewV7()
	grant(admin, "client_admin")
	customer := openmspv1connect.NewPartyServiceClient(pod.Client(), pod.URL, bearerOpt(t, other, admin, "client_admin", org.Id))
	org.AutonomyGovernance.RequireJitForMsp = true
	if _, err := customer.UpdateTenant(ctx, connect.NewRequest(&v1.UpdateTenantRequest{IdempotencyKey: id.NewV7(), TenantId: org.Id, ExpectedVersion: org.Version, AutonomyGovernance: org.AutonomyGovernance})); err != nil {
		t.Fatal(err)
	}
	expect(true)
	revoke(customer, role)
	expect(false)
}
