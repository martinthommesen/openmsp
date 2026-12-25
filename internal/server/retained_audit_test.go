package server

import (
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestPostgresRetainedAuditAfterTenantPurge(t *testing.T) {
	st, sess, actor := postgresCommandState(t)
	mem, _, _, _, _ := v101StartMemServer(t)
	st.TokenAuth, st.Config = mem.TokenAuth, mem.Config
	st.Drivers.Authz = drivers.AuthzSpiceDB
	cp := NewControlPlaneServer(st)
	ctx := t.Context()
	tenant := sess.WriteTenantID
	auditor := CallerPrincipal{Role: "compliance_auditor", SubjectID: id.NewV7()}
	_, token := bearerOption(t, st, auditor.SubjectID, auditor.Role, "")
	relation := []authz.Relationship{{ResourceType: authz.TypeProviderOrg, ResourceID: sess.ProviderID,
		Relation: "compliance_auditor", SubjectType: authz.TypeUser, SubjectID: auditor.SubjectID}}
	if _, err := st.Authz.WriteRelationships(ctx, authz.Changes{Touch: relation}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendAuditContext(ctx, sess, tenant, actor, "tenant.offboarding_initiated", "openmsp://tenant/"+tenant, map[string]any{"case": "test"}); err != nil {
		t.Fatal(err)
	}
	if err := st.PGStore.BeginTenantOffboarding(ctx, sess, tenant, 1, true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Authz.PurgeTenantRelationships(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	if err := st.PGStore.CompleteTenantShred(ctx, sess, tenant, st.purgeTenantAttachments); err != nil {
		t.Fatal(err)
	}
	verify := func() error {
		res, err := cp.VerifyAuditChain(ctx, v101AuthReq(&v1.VerifyAuditChainRequest{TenantId: tenant}, token))
		if err == nil && (!res.Msg.ChainIntact || !res.Msg.OpenbaoHmacsVerified || res.Msg.VerifiedEntryCount != 1) {
			t.Fatalf("unexpected ledger verification: %v", res.Msg)
		}
		return err
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	page, err := cp.ListAuditEntries(ctx, v101AuthReq(&v1.ListAuditEntriesRequest{TenantId: tenant}, token))
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Msg.Entries) != 1 || page.Msg.Entries[0].Seal.EntryHash == "" || page.Msg.Entries[0].DecryptedForensicPayloadJson != "" {
		t.Fatalf("expected retained metadata only: %v", page.Msg)
	}
	if _, err := cp.ListTenantUsageStatements(ctx, v101AuthReq(&v1.ListTenantUsageStatementsRequest{TenantId: tenant}, token)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("retained audit scope leaked into billing: %v", err)
	}
	if _, err := st.Authz.WriteRelationships(ctx, authz.Changes{Delete: relation}); err != nil {
		t.Fatal(err)
	}
	relation[0].ResourceID = id.NewV7()
	if _, err := st.Authz.WriteRelationships(ctx, authz.Changes{Touch: relation}); err != nil {
		t.Fatal(err)
	}
	if err := verify(); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("unrelated provider auditor: %v", err)
	}
}
