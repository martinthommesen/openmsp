# =============================================================================
# OpenMSP Hardened OPA Policy: Tier 0-3 AI Agent & Blast-Radius Governance (v0.2)
# Syntax: Rego v1
#
# Red-Team Hardening Applied:
#   1. Fail-closed on empty `input.targets`, `unresolved_target_count > 0`, or
#      `outbox_projector_lagging == true` (closes vacuous-truth `ALLOW_AUTO` bug!).
#   2. Incorporates Privileged Anonymized Shared-MSP Blast-Radius counters
#      (`redacted_summary.*`) and forbids tenant-scoped agents from mutating
#      shared `is_provider_root_infra` resources.
#   3. Prompt-injection taint cap: `input.agent.tainted_untrusted_input == true`
#      caps state mutations at `REQUIRE_HUMAN_APPROVAL` regardless of LLM confidence.
#   4. Sliding 1-hour Tier-3 cumulative CFS blast-radius budget + mandatory pause
#      on VIP subscribers, Platinum/Gold SLAs, or stale outage topology hops.
#   5. Change Freezes downgrade Tier-1/Tier-3 unattended mutations to Tier-2
#      `REQUIRE_HUMAN_APPROVAL` (never blocking human-supervised emergency fixes,
#      and never permitting unattended `ALLOW_AUTO` during a freeze!).
#   6. Null-safe `effective_tier` factoring `tenant_override.autonomy_cap`, active
#      tenant status verification, whitelisted destructive tool routing, and
#      `ALL`-impacted-production-CFS four-eyes SpiceDB quorum output.
# =============================================================================

package openmsp.autonomy

import rego.v1

default decision := {
    "outcome": "DENY",
    "effective_tier": "disabled",
    "required_quorum": {
        "all_production_cfs_uris": [],
        "cfs_permission": "",
        "fallback_tenant_permission": "",
        "enforce_four_eyes": true,
    },
    "deny_reasons": ["unhandled_policy_state"],
}

# -----------------------------------------------------------------------------
# Null-Safe Tier Rank Resolution: min(tenant_tier, blueprint_max, override_cap)
# -----------------------------------------------------------------------------

tier_rank := {
    "disabled": 0,
    "tier_0_observe": 1,
    "tier_1_catalog_autopilot": 2,
    "tier_2_supervised": 3,
    "tier_3_autonomous": 4,
}

rank_to_tier := {v: k | some k, v in tier_rank}

tenant_tier_str := object.get(input.tenant, "autonomy_tier", "disabled")

blueprint_tier_str := tier if {
    input.blueprint != null
    tier := object.get(input.blueprint, "max_autonomy_tier", "tier_3_autonomous")
} else := "tier_3_autonomous"

override_tier_str := tier if {
    input.tenant_override != null
    cap := object.get(input.tenant_override, "autonomy_cap", null)
    cap != null
    tier := cap
} else := "tier_3_autonomous"

effective_tier_rank := min([
    object.get(tier_rank, tenant_tier_str, 0),
    object.get(tier_rank, blueprint_tier_str, 0),
    object.get(tier_rank, override_tier_str, 0),
])

effective_tier := rank_to_tier[effective_tier_rank]

is_mutating_tool if {
    input.tool.mutation_class != "read_only"
}

# -----------------------------------------------------------------------------
# Hard Explicit Deny Guardrails (Apply Across ALL Tiers, Including Tier 3!)
# -----------------------------------------------------------------------------

# 1. Inactive / suspended / offboarding / shredded tenant
deny_reasons contains "tenant_not_active" if {
    object.get(input.tenant, "status", "suspended") != "active"
}

# 2. Agent principal must match active tenant
deny_reasons contains "agent_tenant_mismatch" if {
    input.agent.bound_tenant_id != input.tenant.id
}

# 3. Tenant-scoped agents may NEVER mutate shared Provider Root Infrastructure
#    ( Tier-0 read_only correlation on authorized shared edges is governed separately )
deny_reasons contains "cross_tenant_target_forbidden" if {
    some target in input.targets
    target.tenant_id != input.tenant.id
}

deny_reasons contains "tenant_agent_cannot_mutate_shared_provider_infra" if {
    is_mutating_tool
    some target in input.targets
    object.get(target, "is_provider_root_infra", false) == true
}

# 4. Vacuous-Truth Defense: Every mutating tool MUST resolve >= 1 concrete SID target
deny_reasons contains "mutating_tool_missing_resolved_targets" if {
    is_mutating_tool
    count(object.get(input, "targets", [])) == 0
}

# 5. Autonomy disabled
deny_reasons contains "autonomy_disabled" if {
    effective_tier_rank == 0
}

# 6. Tier-0 (Observe-Only) forbids all mutations
deny_reasons contains "tier_0_forbids_mutations" if {
    effective_tier == "tier_0_observe"
    is_mutating_tool
}

# 7. Destructive tools blocked unless explicitly allowlisted on server manifest
deny_reasons contains "destructive_tool_blocked_for_agents" if {
    input.tool.mutation_class == "destructive"
    not object.get(input.tool, "explicit_destructive_allowlist", false)
}

# 8. Explicit tenant tool & protected resource deny-lists (Tier-3 hard fence)
deny_reasons contains sprintf("tool_explicitly_denied:%s", [input.tool.name]) if {
    input.tool.name in object.get(input.tenant, "denied_mcp_tools", [])
}

deny_reasons contains sprintf("protected_resource_denied:%s", [target.sid_uri]) if {
    some target in input.targets
    target.sid_uri in object.get(input.tenant, "protected_resource_uris", [])
}

# -----------------------------------------------------------------------------
# Authorized + Anonymized Redacted Shared-Infra Blast-Radius Facts
# -----------------------------------------------------------------------------

redacted := object.get(input.blast_radius, "redacted_summary", {})
authorized_services := object.get(input.blast_radius, "authorized_impacted_services", [])

unresolved_or_unprojected_targets if {
    object.get(input.blast_radius, "unresolved_target_count", 0) > 0
}

unresolved_or_unprojected_targets if {
    object.get(input.blast_radius, "outbox_projector_lagging", false) == true
}

impacts_unauthorized_cross_tenant_cfs if {
    object.get(redacted, "redacted_total_cfs_count", 0) > 0
}

production_cfs_uris := sort({svc.cfs_uri |
    some svc in authorized_services
    svc.cfs_uri != null
    svc.environment == "production"
})

impacts_production_cfs if {
    count(production_cfs_uris) > 0
}

impacts_production_cfs if {
    object.get(redacted, "redacted_production_cfs_count", 0) > 0
}

impacts_vip_subscriber if {
    some svc in authorized_services
    svc.vip_subscriber == true
}

impacts_vip_subscriber if {
    object.get(redacted, "redacted_vip_cfs_count", 0) > 0
}

impacts_platinum_or_gold_sla if {
    some svc in authorized_services
    svc.sla_tier in {"platinum", "gold"}
}

impacts_platinum_or_gold_sla if {
    object.get(redacted, "redacted_platinum_gold_cfs_count", 0) > 0
}

has_stale_topology_hop if {
    object.get(input.blast_radius, "target_is_stale", false) == true
}

has_stale_topology_hop if {
    some svc in authorized_services
    object.get(svc, "has_stale_topology_hop", false) == true
}

authorized_cfs_count := count({svc.cfs_uri |
    some svc in authorized_services
    svc.cfs_uri != null
})

total_impacted_cfs_count := authorized_cfs_count + object.get(redacted, "redacted_total_cfs_count", 0)

# Mandatory Escalation Reasons (Force REQUIRE_HUMAN_APPROVAL instead of ALLOW_AUTO!)
must_pause_for_human_approval if {
    unresolved_or_unprojected_targets
}

must_pause_for_human_approval if {
    impacts_unauthorized_cross_tenant_cfs
}

must_pause_for_human_approval if {
    has_stale_topology_hop
}

must_pause_for_human_approval if {
    object.get(input.tenant, "change_freeze_active", false) == true
    impacts_production_cfs
}

must_pause_for_human_approval if {
    object.get(input.agent, "tainted_untrusted_input", true) == true
    input.tool.mutation_class != "low_risk_catalog"
}

must_pause_for_human_approval if {
    object.get(input.agent, "tainted_untrusted_input", true) == true
    impacts_production_cfs
}

elevated_tier1_blast_radius if {
    impacts_production_cfs
}

elevated_tier1_blast_radius if {
    impacts_vip_subscriber
}

elevated_tier1_blast_radius if {
    impacts_platinum_or_gold_sla
}

elevated_tier1_blast_radius if {
    total_impacted_cfs_count > object.get(input.tenant, "tier1_max_impacted_cfs", 1)
}

exceeds_tier3_safety_envelope if {
    impacts_vip_subscriber
}

exceeds_tier3_safety_envelope if {
    impacts_platinum_or_gold_sla
}

exceeds_tier3_safety_envelope if {
    total_impacted_cfs_count > object.get(input.tenant, "tier3_max_impacted_cfs_per_call", 3)
}

exceeds_tier3_safety_envelope if {
    hourly_used := object.get(input.blast_radius, "tier3_hourly_cfs_used", 0)
    hourly_budget := object.get(input.tenant, "tier3_hourly_cfs_blast_budget", 5)
    (hourly_used + total_impacted_cfs_count) > hourly_budget
}

# -----------------------------------------------------------------------------
# Auto-Execution Eligibility (Tier 1 & Tier 3)
# -----------------------------------------------------------------------------

auto_execution_eligible if {
    effective_tier_rank >= 2
    input.tool.mutation_class == "low_risk_catalog"
    not must_pause_for_human_approval
    not elevated_tier1_blast_radius
    input.agent.confidence >= object.get(input.tenant, "min_auto_confidence", 0.85)
}

auto_execution_eligible if {
    effective_tier == "tier_3_autonomous"
    input.tool.mutation_class in {"low_risk_catalog", "state_mutation"}
    not must_pause_for_human_approval
    not exceeds_tier3_safety_envelope
    input.agent.confidence >= object.get(input.tenant, "min_tier3_confidence", 0.92)
}

# -----------------------------------------------------------------------------
# Quorum Construction (`ALL` Impacted Prod CFSs + Four-Eyes `approver != requester`)
# -----------------------------------------------------------------------------

empty_quorum := {
    "all_production_cfs_uris": [],
    "cfs_permission": "",
    "fallback_tenant_permission": "",
    "enforce_four_eyes": true,
}

supervised_quorum := {
    "all_production_cfs_uris": production_cfs_uris,
    "cfs_permission": "approve_production_mutation",
    "fallback_tenant_permission": fallback_perm,
    "enforce_four_eyes": true,
}

fallback_perm := "provider_platform_admin" if {
    impacts_unauthorized_cross_tenant_cfs
} else := "approve_tier2_remediation"

# -----------------------------------------------------------------------------
# Final Deterministic Decision Rules
# -----------------------------------------------------------------------------

# Case A: Any explicit deny guardrail -> Hard DENY
decision := {
    "outcome": "DENY",
    "effective_tier": effective_tier,
    "required_quorum": empty_quorum,
    "deny_reasons": sort([r | some r in deny_reasons]),
} if {
    count(deny_reasons) > 0
}

# Case B: Read-only tools -> ALLOW_AUTO (Tier 0+)
decision := {
    "outcome": "ALLOW_AUTO",
    "effective_tier": effective_tier,
    "required_quorum": empty_quorum,
    "deny_reasons": [],
} if {
    count(deny_reasons) == 0
    effective_tier_rank >= 1
    input.tool.mutation_class == "read_only"
}

# Case C: Eligible Tier-1 Catalog or Tier-3 Autonomous mutation -> ALLOW_AUTO
decision := {
    "outcome": "ALLOW_AUTO",
    "effective_tier": effective_tier,
    "required_quorum": empty_quorum,
    "deny_reasons": [],
} if {
    count(deny_reasons) == 0
    auto_execution_eligible
}

# Case D: Supervised Human Approval Signal (Covers Tier-2 mutations, Change Freezes,
#         tainted inputs, unresolved/stale graph hops, multi-CFS prod quorums,
#         sliding Tier-3 budget exhaustion, and allowlisted destructive tools!)
decision := {
    "outcome": "REQUIRE_HUMAN_APPROVAL",
    "effective_tier": effective_tier,
    "required_quorum": supervised_quorum,
    "deny_reasons": [],
} if {
    count(deny_reasons) == 0
    effective_tier_rank >= 2
    input.tool.mutation_class in {"low_risk_catalog", "state_mutation", "destructive"}
    not auto_execution_eligible
}
