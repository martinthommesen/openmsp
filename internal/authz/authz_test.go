package authz

import (
	"context"
	"testing"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/schemas"
)

func TestEmbeddedEngineZanzibarSemanticsJITCaveatAndAuditorIsolation(t *testing.T) {
	ctx := context.Background()
	eng := NewEmbeddedEngine()

	if err := eng.WriteSchema(ctx, schemas.SpiceDBSchemaZed); err != nil {
		t.Fatalf("WriteSchema: %v", err)
	}

	prov := id.DemoProviderNordicCloudID
	tFjord := id.DemoTenantFjordBankID
	tDefense := id.DemoTenantNordicDefenseID
	astrid := id.DemoActorAstridID
	henrik := id.DemoActorHenrikID
	auditor := id.DemoActorAuditorID

	_, err := eng.WriteRelationships(ctx, Changes{Touch: []Relationship{
		{ResourceType: TypeProviderOrg, ResourceID: prov, Relation: "global_triage_operator", SubjectType: TypeUser, SubjectID: astrid},
		{ResourceType: TypeProviderOrg, ResourceID: prov, Relation: "compliance_auditor", SubjectType: TypeUser, SubjectID: auditor},

		// FjordBank allows standing MSP global triage
		{ResourceType: TypeTenantOrg, ResourceID: tFjord, Relation: "provider", SubjectType: TypeProviderOrg, SubjectID: prov},
		{ResourceType: TypeTenantOrg, ResourceID: tFjord, Relation: "provider_global_access_enabled", SubjectType: TypeProviderOrg, SubjectID: prov},
		{ResourceType: TypeTenantOrg, ResourceID: tFjord, Relation: "client_approver", SubjectType: TypeUser, SubjectID: henrik},

		// Nordic Defense is Customer Lockbox / JIT-only (NO provider_global_access_enabled!)
		{ResourceType: TypeTenantOrg, ResourceID: tDefense, Relation: "provider", SubjectType: TypeProviderOrg, SubjectID: prov},
		{ResourceType: TypeTenantOrg, ResourceID: tDefense, Relation: "eligible_jit_operator", SubjectType: TypeUser, SubjectID: astrid},
	}})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()

	// 1. Astrid sees FjordBank in LookupAuthorizedTenants, NOT Nordic Defense prior to JIT
	tenants, _, err := eng.LookupAuthorizedTenants(ctx, TypeUser, astrid, "access_client_portal", ConsistencyAtLeastAsFresh, "", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(tenants) != 1 || tenants[0] != tFjord {
		t.Fatalf("expected Astrid authorized for FjordBank only before JIT, got %v", tenants)
	}

	// 2. Client production co-sign excludes MSP operator (`approve_client_only_remediation`)
	mspCanClientSign, _, _ := eng.CheckPermission(ctx, CheckRequest{
		ResourceType: TypeTenantOrg, ResourceID: tFjord, Permission: "approve_client_only_remediation",
		SubjectType: TypeUser, SubjectID: astrid, Consistency: ConsistencyFullyConsistent, Now: now,
	})
	if mspCanClientSign {
		t.Fatal("MSP operator must NOT satisfy approve_client_only_remediation")
	}
	henrikCanClientSign, _, _ := eng.CheckPermission(ctx, CheckRequest{
		ResourceType: TypeTenantOrg, ResourceID: tFjord, Permission: "approve_client_only_remediation",
		SubjectType: TypeUser, SubjectID: henrik, Consistency: ConsistencyFullyConsistent, Now: now,
	})
	if !henrikCanClientSign {
		t.Fatal("FjordBank client_approver Henrik must satisfy approve_client_only_remediation")
	}

	// 3. Compliance Auditor holds `read_audit_chain_metadata` on Nordic Defense, NOT `read_audit_ledger_full` or `access_client_portal`
	audMeta, _, _ := eng.CheckPermission(ctx, CheckRequest{
		ResourceType: TypeTenantOrg, ResourceID: tDefense, Permission: "read_audit_chain_metadata",
		SubjectType: TypeUser, SubjectID: auditor, Consistency: ConsistencyFullyConsistent, Now: now,
	})
	audFull, _, _ := eng.CheckPermission(ctx, CheckRequest{
		ResourceType: TypeTenantOrg, ResourceID: tDefense, Permission: "read_audit_ledger_full",
		SubjectType: TypeUser, SubjectID: auditor, Consistency: ConsistencyFullyConsistent, Now: now,
	})
	if !audMeta || audFull {
		t.Fatalf("expected auditor metadata=true full=false, got meta=%v full=%v", audMeta, audFull)
	}

	// 4. Grant JIT Break-Glass for 15 minutes -> unlocks Nordic Defense while `now < expires_at`, expires automatically after!
	zedTok, err := eng.GrantJITElevation(ctx, tDefense, astrid, "ND-SEC-881", now.Add(15*time.Minute), now.Add(60*time.Minute))
	if err != nil || zedTok == "" {
		t.Fatalf("GrantJITElevation: tok=%q err=%v", zedTok, err)
	}
	activeAllowed, _, _ := eng.CheckPermission(ctx, CheckRequest{
		ResourceType: TypeTenantOrg, ResourceID: tDefense, Permission: "triage_operations",
		SubjectType: TypeUser, SubjectID: astrid, Consistency: ConsistencyFullyConsistent, MinZedToken: zedTok, Now: now.Add(5 * time.Minute),
	})
	expiredAllowed, _, _ := eng.CheckPermission(ctx, CheckRequest{
		ResourceType: TypeTenantOrg, ResourceID: tDefense, Permission: "triage_operations",
		SubjectType: TypeUser, SubjectID: astrid, Consistency: ConsistencyFullyConsistent, MinZedToken: zedTok, Now: now.Add(16 * time.Minute),
	})
	if !activeAllowed || expiredAllowed {
		t.Fatalf("expected JIT active=true expired=false, got active=%v expired=%v", activeAllowed, expiredAllowed)
	}

	// Explicit revocation immediately removes access even before original expiry
	_, _ = eng.RevokeJITElevation(ctx, tDefense, astrid)
	revokedAllowed, _, _ := eng.CheckPermission(ctx, CheckRequest{
		ResourceType: TypeTenantOrg, ResourceID: tDefense, Permission: "triage_operations",
		SubjectType: TypeUser, SubjectID: astrid, Consistency: ConsistencyFullyConsistent, Now: now.Add(1 * time.Minute),
	})
	if revokedAllowed {
		t.Fatal("expected RevokeJITElevation to revoke access immediately")
	}
}
