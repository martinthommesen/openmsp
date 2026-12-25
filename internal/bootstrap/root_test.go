package bootstrap

import (
	"context"
	"testing"

	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestRootPolicySurvivesBootstrap(t *testing.T) {
	ctx := context.Background()
	engine := authz.NewEmbeddedEngine()
	apply := func(initial, allow bool, admin string) {
		t.Helper()
		if _, err := reconcileRoot(ctx, engine, "provider", "root", admin, initial, allow, true); err != nil {
			t.Fatal(err)
		}
	}
	check := func(actor, kind string, want bool) {
		t.Helper()
		got, _, err := engine.CheckPermission(ctx, authz.CheckRequest{ResourceType: authz.TypeTenantOrg, ResourceID: "root", Permission: "read_operational", SubjectType: kind, SubjectID: actor})
		if err != nil || got != want {
			t.Fatalf("%s has access %t, want %t (err %v)", actor, got, want, err)
		}
	}
	apply(true, true, "initial")
	check("initial", authz.TypeUser, true)
	check(id.TemporalWorkerID, authz.TypeAgentPrincipal, true)
	apply(false, false, "replacement")
	check("initial", authz.TypeUser, false)
	check(id.TemporalWorkerID, authz.TypeAgentPrincipal, false)
	apply(false, true, "replacement")
	check("initial", authz.TypeUser, true)
	check("replacement", authz.TypeUser, false)
}

func TestRootPolicyDoesNotRevokeAssignedWorker(t *testing.T) {
	ctx := t.Context()
	engine := authz.NewEmbeddedEngine()
	if _, err := reconcileRoot(ctx, engine, "provider", "root", "initial", true, true, true); err != nil {
		t.Fatal(err)
	}
	assigned := authz.Relationship{ResourceType: authz.TypeTenantOrg, ResourceID: "root", Relation: "active_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.TemporalWorkerID}
	if _, err := engine.WriteRelationships(ctx, authz.Changes{Touch: []authz.Relationship{assigned}}); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcileRoot(ctx, engine, "provider", "root", "initial", false, false, true); err != nil {
		t.Fatal(err)
	}
	allowed, _, err := engine.CheckPermission(ctx, authz.CheckRequest{ResourceType: authz.TypeTenantOrg, ResourceID: "root", Permission: "execute_as_tenant_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.TemporalWorkerID})
	if err != nil || !allowed {
		t.Fatalf("explicit root assignment lost: %v", err)
	}
}
