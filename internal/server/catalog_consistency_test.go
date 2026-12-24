package server

import (
	"sync"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestCatalogRevisions(t *testing.T) {
	st, cp, _, token, _ := v101StartMemServer(t)
	exerciseCatalog(t, st, cp, id.DemoTenantOsloLogisticsID, token)
}

func TestPostgresCatalogRevisions(t *testing.T) {
	st, sess, actor := postgresCommandState(t)
	mem, _, _, _, _ := v101StartMemServer(t)
	st.Config, st.TokenAuth, st.CEL = mem.Config, mem.TokenAuth, mem.CEL
	_, token := bearerOption(t, st, actor.SubjectID, actor.Role, "")
	exerciseCatalog(t, st, NewControlPlaneServer(st), sess.WriteTenantID, token)
}

func exerciseCatalog(t *testing.T, st *State, cp *ControlPlaneServer, tenant, token string) {
	t.Helper()
	ctx := t.Context()
	key := "catalog.test." + id.NewV7()
	apply := func(req *v1.ApplyBlueprintRequest, want connect.Code) *v1.Blueprint {
		t.Helper()
		res, err := cp.ApplyBlueprint(ctx, v101AuthReq(req, token))
		if want != 0 {
			if connect.CodeOf(err) != want {
				t.Errorf("apply %s v%d.%d: got %v, want %v", req.Title, req.MajorVersion, req.MinorVersion, err, want)
			}
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg.Blueprint
	}
	ov := &v1.ApplyTenantBlueprintOverrideRequest{TenantId: tenant, BlueprintKey: key, CompatibleMajorVersion: 1, Enabled: true, CelGuardExtensions: &v1.BlueprintCelRules{UiVisibilityExpr: "false", TransitionGuardExpr: "true"}, SchemaSubtypePatchJson: `{"properties":{"size":{"maximum":5}}}`}
	if _, err := cp.ApplyTenantBlueprintOverride(ctx, v101AuthReq(ov, token)); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("accepted override without published base: %v", err)
	}
	req := &v1.ApplyBlueprintRequest{Key: key, Title: "Test catalog", MajorVersion: 1, MinorVersion: 7, CelRules: &v1.BlueprintCelRules{UiVisibilityExpr: "true", TransitionGuardExpr: "false"},
		JsonSchema: `{"type":"object","properties":{"size":{"type":"integer","maximum":4}}}`}
	apply(req, 0)
	req.ReleaseGitopsLocks = map[string]string{id.NewV7(): "missing"}
	apply(req, connect.CodeFailedPrecondition)
	req.ReleaseGitopsLocks = nil
	req.OwnerTenantId = tenant
	req.MinorVersion = 0
	req.JsonSchema = `{"type":"object","properties":{"size":{"type":"integer","maximum":8}}}`
	apply(req, 0)
	req.MinorVersion = 1
	published := apply(req, 0)
	req.MinorVersion = 2
	req.Status = v1.BlueprintStatus_BLUEPRINT_STATUS_DRAFT
	req.JsonSchema = `{"type":"object","properties":{"size":{"type":"integer","minimum":6,"maximum":8}}}`
	apply(req, 0)

	_, admin := bearerOption(t, st, id.NewV7(), "client_admin", tenant)
	read := func() *v1.TenantBlueprintOverride {
		t.Helper()
		res, err := cp.GetTenantBlueprintOverride(ctx, v101AuthReq(&v1.GetTenantBlueprintOverrideRequest{TenantId: tenant, BlueprintKey: key, CompatibleMajorVersion: 1}, admin))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg.Override
	}
	save := func(r *v1.ApplyTenantBlueprintOverrideRequest) *v1.ApplyTenantBlueprintOverrideResponse {
		t.Helper()
		res, err := cp.ApplyTenantBlueprintOverride(ctx, v101AuthReq(r, admin))
		if err != nil {
			t.Fatal(err)
		}
		if res.Msg.AuditSeal.GetAction() != "blueprint.override_applied" {
			t.Fatal("missing apply seal")
		}
		return res.Msg
	}
	ov.IdempotencyKey = id.NewV7()
	first := save(ov)
	if first.Override.OverrideVersion != 1 || !proto.Equal(first, save(ov)) || !proto.Equal(first.Override, read()) {
		t.Fatal("override create and replay disagree")
	}
	ov.IdempotencyKey = id.NewV7()
	if _, err := cp.ApplyTenantBlueprintOverride(ctx, v101AuthReq(ov, admin)); connect.CodeOf(err) != connect.CodeAborted {
		t.Errorf("duplicate create: %v", err)
	}
	ov.ExpectedOverrideId = first.Override.Id
	ov.ExpectedOverrideVersion = proto.Int32(1)
	var outcomes [2]error
	var wg sync.WaitGroup
	for i, patch := range []string{`{"properties":{"size":{"maximum":6}}}`, `{"properties":{"size":{"maximum":7}}}`} {
		update := proto.Clone(ov).(*v1.ApplyTenantBlueprintOverrideRequest)
		update.SchemaSubtypePatchJson = patch
		update.IdempotencyKey = id.NewV7()
		wg.Go(func() { _, outcomes[i] = cp.ApplyTenantBlueprintOverride(ctx, v101AuthReq(update, admin)) })
	}
	wg.Wait()
	if outcomes[0] != nil {
		outcomes[0], outcomes[1] = outcomes[1], outcomes[0]
	}
	current := read()
	if outcomes[0] != nil || connect.CodeOf(outcomes[1]) != connect.CodeAborted || current.OverrideVersion != 2 || current.Id != first.Override.Id {
		t.Fatalf("concurrent saves: %v, current=%v", outcomes, current)
	}
	effective, err := cp.ResolveEffectiveCatalog(ctx, v101AuthReq(&v1.ResolveEffectiveCatalogRequest{TenantId: tenant}, admin))
	if err != nil {
		t.Fatal(err)
	}
	var selected []string
	for _, bp := range effective.Msg.EffectiveCatalogSpecs {
		if bp.Key == key {
			selected = append(selected, bp.Id)
			if bp.GetCelRules().GetUiVisibilityExpr() != "(true) && (false)" || bp.GetCelRules().GetTransitionGuardExpr() != "(false) && (true)" {
				t.Fatalf("missing composite rules: %v", bp.CelRules)
			}
		}
	}
	if len(selected) != 1 || selected[0] != published.Id {
		t.Fatalf("effective catalog has %v, expected %s", selected, published.Id)
	}
	del := &v1.DeleteTenantBlueprintOverrideRequest{TenantId: tenant, BlueprintKey: key, CompatibleMajorVersion: 1, ExpectedOverrideId: current.Id, ExpectedOverrideVersion: 1}
	if _, err := cp.DeleteTenantBlueprintOverride(ctx, v101AuthReq(del, admin)); connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("stale delete: %v", err)
	}
	del.ExpectedOverrideVersion = 2
	del.IdempotencyKey = id.NewV7()
	removed, err := cp.DeleteTenantBlueprintOverride(ctx, v101AuthReq(del, admin))
	if err != nil || removed.Msg.AuditSeal.GetAction() != "blueprint.override_deleted" {
		t.Fatalf("delete: %v, %v", err, removed)
	}
	fresh := proto.Clone(ov).(*v1.ApplyTenantBlueprintOverrideRequest)
	fresh.ExpectedOverrideVersion = nil
	fresh.Enabled = false
	fresh.ExpectedOverrideId = ""
	fresh.IdempotencyKey = id.NewV7()
	replaced := save(fresh)
	if replaced.Override.Id == first.Override.Id {
		t.Fatal("delete/recreate reused the ID")
	}
	effective, err = cp.ResolveEffectiveCatalog(ctx, v101AuthReq(&v1.ResolveEffectiveCatalogRequest{TenantId: tenant}, admin))
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, bp := range effective.Msg.EffectiveCatalogSpecs {
		if bp.Id == published.Id {
			seen = true
			if bp.GetCelRules().GetUiVisibilityExpr() != "true" || bp.GetCelRules().GetTransitionGuardExpr() != "false" {
				t.Fatalf("disabled override is active: %v", bp.CelRules)
			}
		}
	}
	if !seen {
		t.Fatal("disabled override hid blueprint")
	}
	ov.IdempotencyKey = id.NewV7()
	if _, err := cp.ApplyTenantBlueprintOverride(ctx, v101AuthReq(ov, admin)); connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("applied old version 1 over replacement: %v", err)
	}
	replay, err := cp.DeleteTenantBlueprintOverride(ctx, v101AuthReq(del, admin))
	if err != nil || !proto.Equal(replay.Msg, removed.Msg) || read().Id != replaced.Override.Id {
		t.Fatalf("delete replay affected replacement: %v", err)
	}
	// A new minor can make an existing patch incompatible. Keep other
	// offerings usable and the affected edition visible for repair.
	fresh.IdempotencyKey = id.NewV7()
	fresh.ExpectedOverrideId = replaced.Override.Id
	fresh.ExpectedOverrideVersion = proto.Int32(replaced.Override.OverrideVersion)
	fresh.Enabled = true
	save(fresh)
	req.Status = v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED
	incompatible := apply(req, 0)
	req.MajorVersion = 2
	other := apply(req, 0)
	effective, err = cp.ResolveEffectiveCatalog(ctx, v101AuthReq(&v1.ResolveEffectiveCatalogRequest{TenantId: tenant}, admin))
	if err != nil {
		t.Fatalf("one incompatible patch blocked the catalog: %v", err)
	}
	var blocked, available bool
	for _, bp := range effective.Msg.EffectiveCatalogSpecs {
		switch bp.Id {
		case incompatible.Id:
			blocked = bp.OrderUnavailableReason != "" && bp.JsonSchema == ""
		case other.Id:
			available = bp.JsonSchema != ""
		}
	}
	if !blocked || !available {
		t.Fatalf("incompatible patch isolation: blocked %v available %v", blocked, available)
	}

}
