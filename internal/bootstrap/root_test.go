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
	check(id.DemoActorAgentID, authz.TypeAgentPrincipal, true)
	apply(false, false, "replacement")
	check("initial", authz.TypeUser, false)
	check(id.DemoActorAgentID, authz.TypeAgentPrincipal, false)
	apply(false, true, "replacement")
	check("initial", authz.TypeUser, true)
	check("replacement", authz.TypeUser, false)
}
