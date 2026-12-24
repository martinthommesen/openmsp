package server

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestTenantSettings(t *testing.T) {
	_, cp, _, lead, _ := v101StartMemServer(t)
	checkTenantSettings(t, cp, lead)
}

func TestPostgresTenantSettings(t *testing.T) {
	st, _, actor := postgresCommandState(t)
	mem, _, _, _, _ := v101StartMemServer(t)
	st.Config, st.TokenAuth = mem.Config, mem.TokenAuth
	_, token := bearerOption(t, st, actor.SubjectID, actor.Role, "")
	checkTenantSettings(t, NewControlPlaneServer(st), token)
}

func checkTenantSettings(t *testing.T, cp *ControlPlaneServer, token string) {
	t.Helper()
	ctx := t.Context()
	create := func(req *v1.CreateTenantRequest) *v1.Tenant {
		req.IdempotencyKey = id.NewV7()
		if req.Slug == "" {
			req.Slug = "new-" + id.NewV7()
		}
		req.DisplayName = "Customer"
		res, err := cp.CreateTenant(ctx, v101AuthReq(req, token))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg.Tenant
	}
	initial := create(&v1.CreateTenantRequest{})
	if initial.AutonomyGovernance.GetMinAutoConfidence() != 0.85 || initial.AutonomyGovernance.GetTier3HourlyCfsBlastBudget() != 5 {
		t.Fatalf("create defaults: %v", initial)
	}
	read := func(id string) *v1.Tenant {
		res, err := cp.GetTenant(ctx, v101AuthReq(&v1.GetTenantRequest{TenantId: id}, token))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg.Tenant
	}
	for _, test := range []struct {
		name string
		req  *v1.UpdateTenantRequest
	}{
		{"shred", &v1.UpdateTenantRequest{Status: v1.TenantStatus_TENANT_STATUS_SHREDDED.Enum()}},
		{"offboard", &v1.UpdateTenantRequest{Status: v1.TenantStatus_TENANT_STATUS_OFFBOARDING.Enum()}},
		{"unknown", &v1.UpdateTenantRequest{Status: v1.TenantStatus(910).Enum()}},
		{"tier", &v1.UpdateTenantRequest{DefaultAutonomyTier: v1.AutonomyTier(76).Enum()}},
		{"confidence", &v1.UpdateTenantRequest{AutonomyGovernance: &v1.AutonomyGovernancePolicy{MinTier3Confidence: -0.12}}},
		{"budget", &v1.UpdateTenantRequest{AutonomyGovernance: &v1.AutonomyGovernancePolicy{Tier3HourlyCfsBlastBudget: -1}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			org := create(&v1.CreateTenantRequest{})
			test.req.TenantId = org.Id
			test.req.ExpectedVersion = org.Version
			test.req.IdempotencyKey = id.NewV7()
			if _, err := cp.UpdateTenant(ctx, v101AuthReq(test.req, token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("invalid tenant configuration accepted or misreported: %v", err)
			}
			if got := read(org.Id); got.Status != org.Status || got.Version != org.Version {
				t.Fatalf("rejected edit changed tenant: %v", got)
			}
		})
	}
	edit := func(req *v1.UpdateTenantRequest, code connect.Code) *v1.Tenant {
		t.Helper()
		req.TenantId = initial.Id
		if req.IdempotencyKey == "" {
			req.IdempotencyKey = id.NewV7()
		}
		res, err := cp.UpdateTenant(ctx, v101AuthReq(req, token))
		if err != nil && connect.CodeOf(err) != code || err == nil && code != 0 {
			t.Fatalf("want status %v, got %v", code, err)
		}
		if err != nil {
			return nil
		}
		return res.Msg.Tenant
	}
	edit(&v1.UpdateTenantRequest{DisplayName: proto.String("Missing version")}, connect.CodeInvalidArgument)
	orgID := "org-" + id.NewV7()
	settings := &v1.UpdateTenantRequest{ExpectedVersion: initial.Version, ZitadelOrgId: &orgID, DisplayName: proto.String("Updated"), Status: v1.TenantStatus_TENANT_STATUS_SUSPENDED.Enum()}
	suspended := edit(settings, 0)
	if suspended.ZitadelOrgId != orgID || suspended.Version != initial.Version+1 || suspended.Status != v1.TenantStatus_TENANT_STATUS_SUSPENDED || suspended.DisplayName != "Updated" {
		t.Fatalf("incomplete edit: %v", suspended)
	}
	if got := read(initial.Id); got.ZitadelOrgId != orgID || got.Version != suspended.Version || got.Status != suspended.Status {
		t.Fatalf("stored tenant differs: %v", got)
	}
	if replay := edit(settings, 0); !proto.Equal(replay, suspended) {
		t.Fatalf("different replay: %v", replay)
	}
	for _, duplicate := range []*v1.CreateTenantRequest{
		{Slug: strings.ToUpper(initial.Slug)},
		{Slug: "unique-" + id.NewV7(), ZitadelOrgId: orgID},
	} {
		duplicate.IdempotencyKey = id.NewV7()
		duplicate.DisplayName = "Duplicate"
		if _, err := cp.CreateTenant(ctx, v101AuthReq(duplicate, token)); connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("expected identity conflict, got %v", err)
		}
	}
	another := create(&v1.CreateTenantRequest{ZitadelOrgId: "separate-" + id.NewV7()})
	edit(&v1.UpdateTenantRequest{ExpectedVersion: suspended.Version, ZitadelOrgId: &another.ZitadelOrgId}, connect.CodeAlreadyExists)
	if got := read(suspended.Id); got.ZitadelOrgId != orgID || got.Version != suspended.Version {
		t.Fatalf("conflict changed tenant: %+v", got)
	}
	_, customer := bearerOption(t, cp.State, id.NewV7(), "client_admin", initial.Id)
	if _, err := cp.UpdateTenant(ctx, v101AuthReq(&v1.UpdateTenantRequest{TenantId: initial.Id, IdempotencyKey: id.NewV7(), ExpectedVersion: suspended.Version, ZitadelOrgId: proto.String("")}, customer)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("customer changed identity binding: %v", err)
	}
	edit(&v1.UpdateTenantRequest{ExpectedVersion: initial.Version, DisplayName: proto.String("Late write")}, connect.CodeAborted)
	active := edit(&v1.UpdateTenantRequest{ExpectedVersion: suspended.Version, ZitadelOrgId: proto.String(""), Status: v1.TenantStatus_TENANT_STATUS_ACTIVE.Enum()}, 0)
	if active.ZitadelOrgId != "" || read(active.Id).ZitadelOrgId != "" {
		t.Fatal("identity binding not cleared")
	}
	off, err := cp.InitiateTenantOffboarding(ctx, v101AuthReq(&v1.InitiateTenantOffboardingRequest{IdempotencyKey: id.NewV7(), TenantId: active.Id, ExpectedVersion: active.Version}, token))
	if err != nil || off.Msg.Status != v1.TenantStatus_TENANT_STATUS_OFFBOARDING {
		t.Fatalf("offboarding: %v, %v", off, err)
	}
	pending := read(active.Id)
	if pending.Version != active.Version+1 || pending.Status != v1.TenantStatus_TENANT_STATUS_OFFBOARDING {
		t.Fatalf("offboarding not versioned: %v", pending)
	}
	edit(&v1.UpdateTenantRequest{ExpectedVersion: pending.Version, Status: v1.TenantStatus_TENANT_STATUS_ACTIVE.Enum()}, connect.CodeFailedPrecondition)
}
