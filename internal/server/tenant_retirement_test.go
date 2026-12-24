package server

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/scim"
	"github.com/martinthommesen/openmsp/internal/subject"
)

func TestTenantRetirementChecks(t *testing.T) {
	for _, pg := range []bool{false, true} {
		for _, cause := range []string{"missing version", "missing key", "stale", "hold", "retired directory"} {
			kind := map[bool]string{true: "postgres", false: "memory"}[pg]
			t.Run(kind+"/"+cause, func(t *testing.T) {
				c := knowledgeClient(t, pg)
				ctx := t.Context()
				state := c.cp.State
				read := func() *v1.Tenant {
					t.Helper()
					row, exists, err := state.LookupTenantInternal(ctx, c.tenant)
					if err != nil || !exists {
						t.Fatalf("lookup: %v %v", exists, err)
					}
					return row
				}
				before := read()
				m := &v1.InitiateTenantOffboardingRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), ExpectedVersion: before.Version, ShredOpenbaoTransitKek: true}
				register := func(held bool) error {
					_, err := c.cp.UpsertSubject(ctx, v101AuthReq(&v1.UpsertSubjectRequest{TenantId: c.tenant, Email: "hold@tenant.example", IsPrivilegedNis2Role: held, IdempotencyKey: id.NewV7()}, c.token))
					return err
				}
				want := connect.CodeInvalidArgument
				switch cause {
				case "missing version":
					m.ExpectedVersion = 0
				case "missing key":
					m.IdempotencyKey = ""
				case "stale":
					m.ExpectedVersion++
					want = connect.CodeAborted
				case "hold":
					if err := register(true); err != nil {
						t.Fatal(err)
					}
					want = connect.CodeFailedPrecondition
				case "retired directory":
					m.ShredOpenbaoTransitKek = false
					if _, err := c.cp.InitiateTenantOffboarding(ctx, v101AuthReq(m, c.token)); err != nil {
						t.Fatal(err)
					}
					if err := register(true); connect.CodeOf(err) != connect.CodeFailedPrecondition {
						t.Fatalf("created a profile during offboarding: %v", err)
					}
					review, err := c.cp.GetTenant(ctx, v101AuthReq(&v1.GetTenantRequest{TenantId: c.tenant}, c.token))
					if err != nil {
						t.Fatal(err)
					}
					m.ShredOpenbaoTransitKek = true
					m.ExpectedVersion = review.Msg.Tenant.Version
					if _, err := c.cp.InitiateTenantOffboarding(ctx, v101AuthReq(m, c.token)); connect.CodeOf(err) != connect.CodeAlreadyExists {
						t.Fatalf("reused a non-destructive command key for destruction: %v", err)
					}
					m.IdempotencyKey = id.NewV7()
					done, err := c.cp.InitiateTenantOffboarding(ctx, v101AuthReq(m, c.token))
					if err != nil || done.Msg.Status != v1.TenantStatus_TENANT_STATUS_SHREDDED || done.Msg.AuditSeal == nil {
						t.Fatalf("second retirement step: %v, %v", done, err)
					}
					return
				}
				if _, err := c.cp.InitiateTenantOffboarding(ctx, v101AuthReq(m, c.token)); connect.CodeOf(err) != want {
					t.Fatalf("wanted %v for %s, got %v", want, cause, err)
				}
				if after := read(); after.Status != before.Status || after.Version != before.Version {
					t.Fatal("rejected retirement mutated the tenant")
				}
			})
		}
	}
}

func TestTenantRetirementPreservesHoldBeforeExternalDeletes(t *testing.T) {
	st, sess, _ := postgresCommandState(t)
	db, ctx, tenant := st.PGStore, t.Context(), sess.WriteTenantID
	until := time.Now().UTC().Add(24 * time.Hour)
	if _, err := db.RegisterSubject(ctx, sess, tenant, subject.Registration{ID: id.NewV7(), HoldUntil: &until}); err != nil {
		t.Fatal(err)
	}
	if err := db.BeginTenantOffboarding(ctx, sess, tenant, 1, false); err != nil {
		t.Fatal(err)
	}
	called := false
	err := db.CompleteTenantShred(ctx, sess, tenant, func(_ context.Context, _ string, _ []string) error { called = true; return nil })
	if err == nil || called {
		t.Fatalf("active hold allowed file or key destruction: purge=%v, err=%v", called, err)
	}
}

func TestTenantRetirementRemovesDirectoryCopies(t *testing.T) {
	for _, pg := range []bool{false, true} {
		c := knowledgeClient(t, pg)
		ctx := t.Context()
		st := c.cp.State
		provider, _ := st.ProviderIDs()
		sess := scimSystemSession(provider, c.tenant, id.NewV7())
		pid := id.NewV7()
		_, _, err := st.saveSCIMUser(ctx, sess, scim.Identity{TenantID: c.tenant, ResourceKind: "User", ScimExternalID: "employee@tenant.example", InternalEntityID: pid, Active: true}, "Employee", "employee@tenant.example", nil)
		if err != nil {
			t.Fatal(err)
		}
		before, _, err := st.LookupTenantInternal(ctx, c.tenant)
		if err != nil {
			t.Fatal(err)
		}
		m := &v1.InitiateTenantOffboardingRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), ExpectedVersion: before.Version, ShredOpenbaoTransitKek: true}
		if _, err := c.cp.InitiateTenantOffboarding(ctx, v101AuthReq(m, c.token)); err != nil {
			t.Fatal(err)
		}
		if rows, err := c.cp.listSCIMIdentities(ctx, sess, c.tenant, "User"); err != nil || len(rows) != 0 {
			t.Fatalf("directory users left after tenant key destruction: %d %v", len(rows), err)
		}
	}
}
