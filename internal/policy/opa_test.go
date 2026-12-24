package policy

import (
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/policies/opa"
)

func autonomyEngine(t *testing.T) *Engine {
	t.Helper()
	engine, err := NewEngineFromSource(t.Context(), "agent_autonomy.rego", opa.AgentAutonomyRego)
	if err != nil {
		t.Fatal(err)
	}
	return engine
}

func TestEmbeddedOPAAgentAutonomyPolicy(t *testing.T) {
	ctx := t.Context()
	eng := autonomyEngine(t)
	baseTenant := func(tier string) TenantInput {
		return TenantInput{
			ID:           "tenant-acme",
			Status:       "active",
			AutonomyTier: tier,
			AutonomyGovernance: &v1.AutonomyGovernancePolicy{
				DeniedMcpTools:             []string{"opentofu.destroyWorkspace"},
				ProtectedResourceUris:      []string{"sid:resource:db:prod-core-ledger"},
				Tier2MaxImpactedCfs:        1,
				Tier3MaxImpactedCfsPerCall: 3,
				Tier3HourlyCfsBlastBudget:  5,
				MinAutoConfidence:          0.85,
				MinTier3Confidence:         0.92,
			},
		}
	}

	// 1. Tier 1 (100% Supervised) MUST pause even on untainted low_risk_catalog
	d1, err := eng.Evaluate(ctx, EvaluationInput{
		Tenant:  baseTenant("tier_1_supervised"),
		Agent:   AgentInput{BoundTenantID: "tenant-acme", Confidence: 0.99, TaintedUntrustedInput: false},
		Tool:    ToolInput{Name: "argocd.syncApplication", MutationClass: "low_risk_catalog"},
		Targets: []TargetInput{{TenantID: "tenant-acme", SidURI: "sid:resource:k8s:dev:app"}},
	})
	if err != nil || d1.Outcome != "REQUIRE_HUMAN_APPROVAL" {
		t.Fatalf("expected tier_1_supervised REQUIRE_HUMAN_APPROVAL, got err=%v dec=%+v", err, d1)
	}

	// 2. Tainted input MUST block unattended low_risk_catalog in Tier 3
	d2, err := eng.Evaluate(ctx, EvaluationInput{
		Tenant:  baseTenant("tier_3_autonomous"),
		Agent:   AgentInput{BoundTenantID: "tenant-acme", Confidence: 0.99, TaintedUntrustedInput: true},
		Tool:    ToolInput{Name: "argocd.syncApplication", MutationClass: "low_risk_catalog"},
		Targets: []TargetInput{{TenantID: "tenant-acme", SidURI: "sid:resource:k8s:dev:app"}},
	})
	if err != nil || d2.Outcome != "REQUIRE_HUMAN_APPROVAL" {
		t.Fatalf("expected tainted low_risk_catalog to pause, got err=%v dec=%+v", err, d2)
	}

	// 3. Clean Tier 3 within sliding budget auto-executes and charges >= 1 blast unit
	clean := EvaluationInput{
		Tenant:  baseTenant("tier_3_autonomous"),
		Agent:   AgentInput{BoundTenantID: "tenant-acme", Confidence: 0.96, TaintedUntrustedInput: false},
		Tool:    ToolInput{Name: "argocd.rollbackToRevision", MutationClass: "state_mutation"},
		Targets: []TargetInput{{TenantID: "tenant-acme", SidURI: "sid:resource:k8s:prod:worker"}},
		BlastRadius: BlastRadiusInput{
			AuthorizedImpactedServices: []ServiceImpactInput{{
				CFSURI:      "sid:cfs:acme:internal-api",
				Environment: "production",
				SLATier:     "silver",
			}},
		},
	}
	d3, err := eng.Evaluate(ctx, clean)
	if err != nil || d3.Outcome != "ALLOW_AUTO" || d3.BlastUnitsToCharge != 1 {
		t.Fatalf("expected ALLOW_AUTO charging 1 unit, got err=%v dec=%+v", err, d3)
	}

	clean.RequireHumanReview = true
	supervised, err := eng.Evaluate(ctx, clean)
	if err != nil || supervised.Outcome != "REQUIRE_HUMAN_APPROVAL" || len(supervised.RequiredQuorum.AllProductionCFSURIs) != 1 || supervised.RequiredQuorum.AllProductionCFSURIs[0] != "sid:cfs:acme:internal-api" || supervised.BlastUnitsToCharge != 0 {
		t.Fatalf("forced review lost its production service quorum: %+v, %v", supervised, err)
	}

	// 4. Exhausted 0-CFS sliding budget pauses!
	d4, err := eng.Evaluate(ctx, EvaluationInput{
		Tenant:      baseTenant("tier_3_autonomous"),
		Agent:       AgentInput{BoundTenantID: "tenant-acme", Confidence: 0.96, TaintedUntrustedInput: false},
		Tool:        ToolInput{Name: "argocd.rollbackToRevision", MutationClass: "state_mutation"},
		Targets:     []TargetInput{{TenantID: "tenant-acme", SidURI: "sid:resource:k8s:unmapped"}},
		BlastRadius: BlastRadiusInput{Tier3HourlyUnitsUsed: 5},
	})
	if err != nil || d4.Outcome != "REQUIRE_HUMAN_APPROVAL" {
		t.Fatalf("expected exhausted 0-Cfs budget to pause, got err=%v dec=%+v", err, d4)
	}
}

func TestAutonomyGuardrails(t *testing.T) {
	eng := autonomyEngine(t)
	const catalog = "tier_2_catalog_autopilot"
	const autonomous = "tier_3_autonomous"

	for _, tc := range []struct {
		name, tier    string
		change        func(*EvaluationInput)
		allow, cosign bool
	}{
		{"last unit", catalog, func(in *EvaluationInput) { in.BlastRadius.Tier3HourlyUnitsUsed = 4 }, true, false},
		{"no budget", catalog, func(in *EvaluationInput) { in.Tenant.AutonomyGovernance.Tier3HourlyCfsBlastBudget = 0 }, false, false},
		{"budget reached", catalog, func(in *EvaluationInput) { in.BlastRadius.Tier3HourlyUnitsUsed = 5 }, false, false},
		{"budget reached on autonomous catalog", autonomous, func(in *EvaluationInput) { in.BlastRadius.Tier3HourlyUnitsUsed = 5 }, false, false},
		{"autonomous per-call limit", autonomous, func(in *EvaluationInput) { in.Tenant.AutonomyGovernance.Tier3MaxImpactedCfsPerCall = 0 }, false, false},
		{"autonomous confidence", autonomous, func(in *EvaluationInput) { in.Agent.Confidence = 0.90 }, false, false},
		{"unspecified minimum", catalog, func(in *EvaluationInput) { in.Tenant.AutonomyGovernance.MinAutoConfidence = 0; in.Agent.Confidence = 0 }, false, false},
		{"clean production", autonomous, func(in *EvaluationInput) { in.BlastRadius.AuthorizedImpactedServices[0].Environment = "prod" }, true, false},
		{"tenant production signoff", autonomous, func(in *EvaluationInput) {
			in.Tool.MutationClass = "state_mutation"
			in.BlastRadius.AuthorizedImpactedServices[0].Environment = "prod"
			in.Tenant.AutonomyGovernance.RequireClientProductionSignoff = true
		}, false, true},
		{"service production signoff", autonomous, func(in *EvaluationInput) {
			in.BlastRadius.AuthorizedImpactedServices[0].Environment = "LIVE"
			in.BlastRadius.AuthorizedImpactedServices[0].RequireClientProdCosign = true
		}, false, true},
		{"production with padded labels", autonomous, func(in *EvaluationInput) {
			in.BlastRadius.AuthorizedImpactedServices[0].Environment = " Production "
			in.Tenant.AutonomyGovernance.RequireClientProductionSignoff = true
		}, false, true},
		{"premium with padded labels", catalog, func(in *EvaluationInput) { in.BlastRadius.AuthorizedImpactedServices[0].SLATier = " Gold " }, false, false},
		{"bad confidence", autonomous, func(in *EvaluationInput) { in.Agent.Confidence = 1.002 }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := EvaluationInput{
				Tenant: TenantInput{ID: "tenant", Status: "active", AutonomyTier: tc.tier, AutonomyGovernance: &v1.AutonomyGovernancePolicy{
					Tier2MaxImpactedCfs: 1, Tier3MaxImpactedCfsPerCall: 3, Tier3HourlyCfsBlastBudget: 5,
					MinAutoConfidence: 0.85, MinTier3Confidence: 0.92,
				}},
				Agent:       AgentInput{BoundTenantID: "tenant", Confidence: 0.99},
				Tool:        ToolInput{Name: "argocd.syncApplication", MutationClass: "low_risk_catalog"},
				Targets:     []TargetInput{{TenantID: "tenant", SidURI: "sid:resource:app"}},
				BlastRadius: BlastRadiusInput{AuthorizedImpactedServices: []ServiceImpactInput{{CFSURI: "sid:cfs:api", Environment: "staging", SLATier: "silver"}}},
			}
			tc.change(&in)
			dec, err := eng.Evaluate(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			outcome, charge := "REQUIRE_HUMAN_APPROVAL", 0
			if tc.allow {
				outcome, charge = "ALLOW_AUTO", 1
			}
			if dec.Outcome != outcome || dec.BlastUnitsToCharge != charge || dec.RequiredQuorum.RequireClientProdCosign != tc.cosign {
				t.Fatalf("want %s, charged=%d, cosign=%v, got %+v", outcome, charge, tc.cosign, dec)
			}
			q := dec.RequiredQuorum
			if tc.cosign && (len(q.AllProductionCFSURIs) != 1 || q.AllProductionCFSURIs[0] != "sid:cfs:api" || q.CFSPermission != "approve_client_production_signoff") {
				t.Fatalf("incomplete service quorum: %+v", q)
			}
		})
	}
}

func TestMissingAutonomyPolicyDeniesAction(t *testing.T) {
	eng := autonomyEngine(t)
	dec, err := eng.Evaluate(t.Context(), EvaluationInput{
		Tenant:  TenantInput{ID: "tenant", Status: "active", AutonomyTier: "tier_3_autonomous"},
		Agent:   AgentInput{BoundTenantID: "tenant", Confidence: 1},
		Tool:    ToolInput{Name: "argocd.syncApplication", MutationClass: "low_risk_catalog"},
		Targets: []TargetInput{{TenantID: "tenant", SidURI: "sid:resource:app"}},
	})
	if err != nil || dec.Outcome != "DENY" || len(dec.DenyReasons) != 1 || dec.DenyReasons[0] != "missing_tenant_autonomy_governance" {
		t.Fatalf("missing settings did not deny execution: %+v, %v", dec, err)
	}
}

func TestMissingTargetsDenyReadsAndWrites(t *testing.T) {
	eng := autonomyEngine(t)
	for _, class := range []string{"read_only", "low_risk_catalog"} {
		for _, targets := range [][]TargetInput{nil, {}, {{TenantID: "tenant", SidURI: "   "}}} {
			dec, err := eng.Evaluate(t.Context(), EvaluationInput{
				Tenant: TenantInput{ID: "tenant", Status: "active", AutonomyTier: "tier_3_autonomous", AutonomyGovernance: &v1.AutonomyGovernancePolicy{}},
				Agent:  AgentInput{BoundTenantID: "tenant", Confidence: 1},
				Tool:   ToolInput{Name: "test", MutationClass: class}, Targets: targets,
			})
			if err != nil || dec.Outcome != "DENY" || len(dec.DenyReasons) != 1 || dec.DenyReasons[0] != "tool_missing_resolved_targets" {
				t.Errorf("%s %v: %+v, %v", class, targets, dec, err)
			}
		}
	}
}
