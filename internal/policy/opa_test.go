package policy

import (
	"context"
	"path/filepath"
	"testing"
)

func TestEmbeddedOPAAgentAutonomyPolicy(t *testing.T) {
	ctx := context.Background()
	regoPath := filepath.Join("..", "..", "policies", "opa", "agent_autonomy.rego")
	eng, err := NewEngineFromFile(ctx, regoPath)
	if err != nil {
		t.Fatalf("compile agent_autonomy.rego: %v", err)
	}

	baseTenant := func(tier string) TenantInput {
		return TenantInput{
			ID:           "tenant-acme",
			Status:       "active",
			AutonomyTier: tier,
			AutonomyGovernance: GovernanceConfig{
				DeniedMCPTools:             []string{"opentofu.destroyWorkspace"},
				ProtectedResourceURIs:      []string{"sid:resource:db:prod-core-ledger"},
				Tier2MaxImpactedCFS:        1,
				Tier3MaxImpactedCFSPerCall: 3,
				Tier3HourlyCFSBlastBudget:  5,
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
		t.Fatalf("expected exhausted 0-CFS budget to pause, got err=%v dec=%+v", err, d4)
	}
}
