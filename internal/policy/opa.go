package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

type GovernanceConfig struct {
	DeniedMCPTools                 []string `json:"denied_mcp_tools"`
	ProtectedResourceURIs          []string `json:"protected_resource_uris"`
	Tier2MaxImpactedCFS            int      `json:"tier2_max_impacted_cfs"`
	Tier3MaxImpactedCFSPerCall     int      `json:"tier3_max_impacted_cfs_per_call"`
	Tier3HourlyCFSBlastBudget      int      `json:"tier3_hourly_cfs_blast_budget"`
	MinAutoConfidence              float64  `json:"min_auto_confidence"`
	MinTier3Confidence             float64  `json:"min_tier3_confidence"`
	RequireClientProductionSignoff bool     `json:"require_client_production_signoff"`
}

type TenantInput struct {
	ID                 string           `json:"id"`
	Status             string           `json:"status"`
	AutonomyTier       string           `json:"autonomy_tier"`
	ChangeFreezeActive bool             `json:"change_freeze_active"`
	AutonomyGovernance GovernanceConfig `json:"autonomy_governance"`
}

type AgentInput struct {
	BoundTenantID         string  `json:"bound_tenant_id"`
	Confidence            float64 `json:"confidence"`
	TaintedUntrustedInput bool    `json:"tainted_untrusted_input"`
}

type BlueprintInput struct {
	MaxAutonomyTier string `json:"max_autonomy_tier"`
}

type OverrideInput struct {
	AutonomyCap string `json:"autonomy_cap,omitempty"`
}

type ToolInput struct {
	Name                         string `json:"name"`
	MutationClass                string `json:"mutation_class"`
	ExplicitDestructiveAllowlist bool   `json:"explicit_destructive_allowlist,omitempty"`
}

type TargetInput struct {
	TenantID             string `json:"tenant_id"`
	SidURI               string `json:"sid_uri"`
	IsProviderRootInfra  bool   `json:"is_provider_root_infra,omitempty"`
	InChangeFreezeWindow bool   `json:"in_change_freeze_window,omitempty"`
}

type ServiceImpactInput struct {
	CFSURI                  string `json:"cfs_uri"`
	Environment             string `json:"environment"`
	SLATier                 string `json:"sla_tier"`
	VIPSubscriber           bool   `json:"vip_subscriber"`
	RequireClientProdCosign bool   `json:"require_client_prod_cosign"`
	HasStaleTopologyHop     bool   `json:"has_stale_topology_hop"`
}

type RedactedSummaryInput struct {
	RedactedTotalCFSCount        int `json:"redacted_total_cfs_count"`
	RedactedProductionCFSCount   int `json:"redacted_production_cfs_count"`
	RedactedPlatinumGoldCFSCount int `json:"redacted_platinum_gold_cfs_count"`
	RedactedVIPCFSCount          int `json:"redacted_vip_cfs_count"`
}

type BlastRadiusInput struct {
	UnresolvedTargetCount      int                  `json:"unresolved_target_count"`
	OutboxProjectorLagging     bool                 `json:"outbox_projector_lagging"`
	TargetIsStale              bool                 `json:"target_is_stale"`
	Tier3HourlyUnitsUsed       int                  `json:"tier3_hourly_units_used"`
	AuthorizedImpactedServices []ServiceImpactInput `json:"authorized_impacted_services"`
	RedactedSummary            RedactedSummaryInput `json:"redacted_summary"`
}

type EvaluationInput struct {
	RequireHumanReview bool             `json:"require_human_review"`
	Tenant             TenantInput      `json:"tenant"`
	Agent              AgentInput       `json:"agent"`
	Blueprint          *BlueprintInput  `json:"blueprint"`
	TenantOverride     *OverrideInput   `json:"tenant_override"`
	Tool               ToolInput        `json:"tool"`
	Targets            []TargetInput    `json:"targets"`
	BlastRadius        BlastRadiusInput `json:"blast_radius"`
}

type RequiredQuorum struct {
	AllProductionCFSURIs    []string `json:"all_production_cfs_uris"`
	CFSPermission           string   `json:"cfs_permission"`
	RequireClientProdCosign bool     `json:"require_client_prod_cosign"`
	FallbackSpiceDBRelation string   `json:"fallback_spicedb_relation"`
	EnforceFourEyes         bool     `json:"enforce_four_eyes"`
}

type Decision struct {
	Outcome            string         `json:"outcome"`
	EffectiveTier      string         `json:"effective_tier"`
	BlastUnitsToCharge int            `json:"blast_units_to_charge"`
	RequiredQuorum     RequiredQuorum `json:"required_quorum"`
	DenyReasons        []string       `json:"deny_reasons"`
}

type Engine struct {
	prepared rego.PreparedEvalQuery
}

func NewEngineFromFile(ctx context.Context, regoPath string) (*Engine, error) {
	raw, err := os.ReadFile(regoPath)
	if err != nil {
		return nil, fmt.Errorf("read rego policy %s: %w", regoPath, err)
	}
	return NewEngineFromSource(ctx, regoPath, string(raw))
}

func NewEngineFromSource(ctx context.Context, name, regoSource string) (*Engine, error) {
	pq, err := rego.New(
		rego.Query("data.openmsp.autonomy.decision"),
		rego.Module(name, regoSource),
		rego.SetRegoVersion(ast.RegoV1),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("compile OPA Rego v1 policy: %w", err)
	}
	return &Engine{prepared: pq}, nil
}

func (e *Engine) Evaluate(ctx context.Context, in EvaluationInput) (Decision, error) {
	// Round-trip through JSON so map/nil shapes match Rego's JSON object model identically
	rawIn, err := json.Marshal(in)
	if err != nil {
		return Decision{}, err
	}
	var genericInput any
	if err := json.Unmarshal(rawIn, &genericInput); err != nil {
		return Decision{}, err
	}

	rs, err := e.prepared.Eval(ctx, rego.EvalInput(genericInput))
	if err != nil {
		return Decision{}, fmt.Errorf("eval OPA policy: %w", err)
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return Decision{Outcome: "DENY", DenyReasons: []string{"empty_opa_evaluation"}}, nil
	}
	rawOut, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		return Decision{}, err
	}
	var dec Decision
	if err := json.Unmarshal(rawOut, &dec); err != nil {
		return Decision{}, err
	}
	return dec, nil
}
