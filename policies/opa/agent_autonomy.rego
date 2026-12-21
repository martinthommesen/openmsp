# =============================================================================
# OpenMSP OPA Policy: Tier 0-3 AI Agent & MCP Tool Blast-Radius Governance
# Syntax: Rego v1
# Evaluates whether a Temporal + Effect-TS AI Agent MCP tool call is:
#   - "ALLOW_AUTO"             (execute immediately within Temporal activity)
#   - "REQUIRE_HUMAN_APPROVAL" (pause Temporal workflow on durable Signal)
#   - "DENY"                   (hard block — even under Tier 3 Autonomous mode)
# =============================================================================

package openmsp.autonomy

import rego.v1

default decision := {
    "outcome": "DENY",
    "effective_tier": "disabled",
    "required_spicedb_permission": "",
    "deny_reasons": ["unhandled_policy_state"],
}

# -----------------------------------------------------------------------------
# Tier Rank Helper (Computes effective tier = min(tenant_tier, blueprint_cap))
# -----------------------------------------------------------------------------

tier_rank := {
    "disabled": 0,
    "tier_0_observe": 1,
    "tier_1_catalog_autopilot": 2,
    "tier_2_supervised": 3,
    "tier_3_autonomous": 4,
}

rank_to_tier := {v: k | some k, v in tier_rank}

effective_tier_rank := min([
    tier_rank[input.tenant.autonomy_tier],
    tier_rank[object.get(input.blueprint, "max_autonomy_tier", "tier_3_autonomous")],
])

effective_tier := rank_to_tier[effective_tier_rank]

# -----------------------------------------------------------------------------
# Hard Explicit Deny Guardrails (Apply Across ALL Tiers, Including Tier 3!)
# -----------------------------------------------------------------------------

# 1. Cross-tenant resource boundary violation
deny_reasons contains "cross_tenant_target_forbidden" if {
    some target in input.targets
    target.tenant_id != input.tenant.id
}

# 2. Agent principal not bound to active tenant
deny_reasons contains "agent_tenant_mismatch" if {
    input.agent.bound_tenant_id != input.tenant.id
}

# 3. Autonomy disabled for tenant or blueprint
deny_reasons contains "autonomy_disabled" if {
    effective_tier_rank == 0
}

# 4. Tier-0 (Observe-Only) attempting any state-mutating tool
deny_reasons contains "tier_0_forbids_mutations" if {
    effective_tier == "tier_0_observe"
    input.tool.mutation_class != "read_only"
}

# 5. Destructive MCP tools (e.g. drop volume / delete prod cluster) are strictly
#    blocked from AI agent execution unless explicitly whitelisted by policy
deny_reasons contains "destructive_tool_blocked_for_agents" if {
    input.tool.mutation_class == "destructive"
    not input.tool.explicit_destructive_allowlist
}

# 6. Explicit tenant-configured tool or resource deny-list (Tier-3 safety fence)
deny_reasons contains sprintf("tool_explicitly_denied:%s", [input.tool.name]) if {
    input.tool.name in input.tenant.denied_mcp_tools
}

deny_reasons contains sprintf("protected_resource_denied:%s", [target.sid_uri]) if {
    some target in input.targets
    target.sid_uri in input.tenant.protected_resource_uris
}

# 7. Active Change Freeze window on any impacted production CustomerFacingService
#    blocks unattended Tier 1 / Tier 3 auto-mutations unless break-glass emergency
deny_reasons contains "change_freeze_blocks_unattended_execution" if {
    input.tool.mutation_class != "read_only"
    input.tenant.change_freeze_active == true
    impacts_production_cfs
    not input.context.emergency_sev1_override
}

# -----------------------------------------------------------------------------
# Neo4j SID Blast-Radius Derived Facts
# -----------------------------------------------------------------------------

impacts_production_cfs if {
    some svc in input.blast_radius.impacted_services
    svc.environment == "production"
}

impacts_vip_subscriber if {
    some svc in input.blast_radius.impacted_services
    svc.vip_subscriber == true
}

impacts_platinum_or_gold_sla if {
    some svc in input.blast_radius.impacted_services
    svc.sla_tier in {"platinum", "gold"}
}

impacted_cfs_count := count({svc.cfs_uri |
    some svc in input.blast_radius.impacted_services
    svc.cfs_uri != null
})

elevated_blast_radius if {
    impacts_production_cfs
}

elevated_blast_radius if {
    impacts_vip_subscriber
}

elevated_blast_radius if {
    impacts_platinum_or_gold_sla
}

elevated_blast_radius if {
    impacted_cfs_count > object.get(input.tenant, "tier1_max_impacted_cfs", 1)
}

exceeds_tier3_auto_blast_ceiling if {
    max_ceiling := object.get(input.tenant, "tier3_max_impacted_cfs_ceiling", 5)
    impacted_cfs_count > max_ceiling
}

# -----------------------------------------------------------------------------
# Final Outcome Resolution
# -----------------------------------------------------------------------------

# Case A: Any explicit deny guardrail fired -> Hard DENY
decision := {
    "outcome": "DENY",
    "effective_tier": effective_tier,
    "required_spicedb_permission": "",
    "deny_reasons": sort([r | some r in deny_reasons]),
} if {
    count(deny_reasons) > 0
}

# Case B: Read-only diagnostic / topology / observability queries -> Auto-Allow (Tier 0+)
decision := {
    "outcome": "ALLOW_AUTO",
    "effective_tier": effective_tier,
    "required_spicedb_permission": "",
    "deny_reasons": [],
} if {
    count(deny_reasons) == 0
    effective_tier_rank >= 1
    input.tool.mutation_class == "read_only"
}

# Case C: Low-risk pre-approved Catalog Runbook with non-elevated blast radius -> Auto-Allow (Tier 1+)
decision := {
    "outcome": "ALLOW_AUTO",
    "effective_tier": effective_tier,
    "required_spicedb_permission": "",
    "deny_reasons": [],
} if {
    count(deny_reasons) == 0
    effective_tier_rank >= 2
    input.tool.mutation_class == "low_risk_catalog"
    not elevated_blast_radius
    input.agent.confidence >= object.get(input.tenant, "min_auto_confidence", 0.85)
}

# Case D: Tier 3 Autonomous Autopilot for dynamic multi-step state mutations
#         within tenant blast-radius ceiling (and zero explicit deny hits)
decision := {
    "outcome": "ALLOW_AUTO",
    "effective_tier": effective_tier,
    "required_spicedb_permission": "",
    "deny_reasons": [],
} if {
    count(deny_reasons) == 0
    effective_tier == "tier_3_autonomous"
    input.tool.mutation_class in {"low_risk_catalog", "state_mutation"}
    not exceeds_tier3_auto_blast_ceiling
    input.agent.confidence >= object.get(input.tenant, "min_tier3_confidence", 0.90)
}

# Case E: Supervised escalation -> Pause Temporal workflow on Human Approval Signal
#         (Triggered by Tier 2 mutations, Tier 1 elevated blast radius, or Tier 3
#         exceeding blast-radius ceiling / confidence threshold)
decision := {
    "outcome": "REQUIRE_HUMAN_APPROVAL",
    "effective_tier": effective_tier,
    "required_spicedb_permission": required_approval_permission,
    "deny_reasons": [],
} if {
    count(deny_reasons) == 0
    effective_tier_rank >= 2
    input.tool.mutation_class in {"low_risk_catalog", "state_mutation"}
    not auto_execution_eligible
}

auto_execution_eligible if {
    effective_tier_rank >= 2
    input.tool.mutation_class == "low_risk_catalog"
    not elevated_blast_radius
    input.agent.confidence >= object.get(input.tenant, "min_auto_confidence", 0.85)
}

auto_execution_eligible if {
    effective_tier == "tier_3_autonomous"
    input.tool.mutation_class in {"low_risk_catalog", "state_mutation"}
    not exceeds_tier3_auto_blast_ceiling
    input.agent.confidence >= object.get(input.tenant, "min_tier3_confidence", 0.90)
}

required_approval_permission := "approve_production_mutation" if {
    impacts_production_cfs
} else := "approve_remediation"
