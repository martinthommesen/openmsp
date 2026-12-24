# =============================================================================
# OpenMSP Hardened OPA Policy: Monotonic Tier 0-3 AI Agent Governance (v0.3)
# Syntax: Rego v1
#
# Round-2 Zero-Trust Audit Fixes Applied:
#   1. Strictly Monotonic 4-Tier Ladder:
#        - `disabled` (0): Hard deny
#        - `tier_0_observe` (1): Read-only enrichment; mutating tools hard-denied
#        - `tier_1_supervised` (2): 100% Human-Supervised Proposals (ZERO ALLOW_AUTO)
#        - `tier_2_catalog_autopilot` (3): Untainted low-risk catalog auto-exec
#        - `tier_3_autonomous` (4): Bounded auto-remediation within sliding budget
#   2. Complete Taint Cap: `tainted_untrusted_input == true` pauses ALL mutating
#      tools (including `low_risk_catalog`!) on `REQUIRE_HUMAN_APPROVAL`.
#   3. Nested `input.tenant.autonomy_governance` validation (fails closed if missing).
#   4. Zero-CFS Infinite Budget Fix: charges `max(1, total_impacted_cfs_count)`
#      blast units per mutation against `tier3_hourly_cfs_blast_budget`.
#   5. Case-insensitive environment/SLA checks (`"prod"`, `"production"`, `"live"`,
#      `"unmapped"` prod SLA fails conservative), tenant-wide & per-target
#      `in_change_freeze_window` pause, empty-target `read_only` guard, and
#      `require_client_prod_cosign` + `provider_org#approve_shared_infra_escalation`.
# =============================================================================

package openmsp.autonomy

import rego.v1

default decision := {
    "outcome": "DENY",
    "effective_tier": "disabled",
    "blast_units_to_charge": 0,
    "required_quorum": {
        "all_production_cfs_uris": [],
        "cfs_permission": "",
        "require_client_prod_cosign": false,
        "fallback_spicedb_relation": "",
        "enforce_four_eyes": true,
    },
    "deny_reasons": ["unhandled_policy_state"],
}

# -----------------------------------------------------------------------------
# Strictly Monotonic Tier Rank Resolution
# -----------------------------------------------------------------------------

tier_rank := {
    "disabled": 0,
    "tier_0_observe": 1,
    "tier_1_supervised": 2,
    "tier_2_catalog_autopilot": 3,
    "tier_3_autonomous": 4,
}

rank_to_tier := {v: k | some k, v in tier_rank}

gov := object.get(input.tenant, "autonomy_governance", null)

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

deny_reasons contains "missing_tenant_autonomy_governance" if {
    gov == null
}

deny_reasons contains "tenant_not_active" if {
    object.get(input.tenant, "status", "suspended") != "active"
}

deny_reasons contains "agent_tenant_mismatch" if {
    input.agent.bound_tenant_id != input.tenant.id
}

# Both read_only and mutating connector tools MUST resolve >= 1 scoped target URI
deny_reasons contains "tool_missing_resolved_targets" if {
    count(object.get(input, "targets", [])) == 0
}

deny_reasons contains "cross_tenant_target_forbidden" if {
    some target in input.targets
    target.tenant_id != input.tenant.id
}

deny_reasons contains "tenant_agent_cannot_mutate_shared_provider_infra" if {
    is_mutating_tool
    some target in input.targets
    object.get(target, "is_provider_root_infra", false) == true
}

deny_reasons contains "autonomy_disabled" if {
    effective_tier_rank == 0
}

deny_reasons contains "tier_0_forbids_mutations" if {
    effective_tier == "tier_0_observe"
    is_mutating_tool
}

deny_reasons contains "destructive_tool_blocked_for_agents" if {
    input.tool.mutation_class == "destructive"
    not object.get(input.tool, "explicit_destructive_allowlist", false)
}

deny_reasons contains sprintf("tool_explicitly_denied:%s", [input.tool.name]) if {
    gov != null
    input.tool.name in object.get(gov, "denied_mcp_tools", [])
}

deny_reasons contains sprintf("protected_resource_denied:%s", [target.sid_uri]) if {
    gov != null
    some target in input.targets
    target.sid_uri in object.get(gov, "protected_resource_uris", [])
}

# -----------------------------------------------------------------------------
# Case-Normalized Blast-Radius & Change-Freeze Facts
# -----------------------------------------------------------------------------

redacted := object.get(input.blast_radius, "redacted_summary", {})
authorized_services := object.get(input.blast_radius, "authorized_impacted_services", [])

is_prod_env(env) if {
    lower(env) in {"production", "prod", "live"}
}

is_high_sla(sla, env) if {
    lower(sla) in {"platinum", "gold"}
}

# Unmapped SLA on a production CFS fails conservative as high-SLA!
is_high_sla(sla, env) if {
    is_prod_env(env)
    lower(sla) in {"unmapped", ""}
}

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
    is_prod_env(object.get(svc, "environment", "production"))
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
    is_high_sla(object.get(svc, "sla_tier", "unmapped"), object.get(svc, "environment", "production"))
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

in_active_change_freeze if {
    object.get(input.tenant, "change_freeze_active", false) == true
}

in_active_change_freeze if {
    some target in input.targets
    object.get(target, "in_change_freeze_window", false) == true
}

authorized_cfs_count := count({svc.cfs_uri |
    some svc in authorized_services
    svc.cfs_uri != null
})

total_impacted_cfs_count := authorized_cfs_count + object.get(redacted, "redacted_total_cfs_count", 0)

# Minimum 1 blast unit charged even when 0 CFSs sit upstream (blocks 0-CFS infinite loops!)
call_blast_units := max([1, total_impacted_cfs_count]) if {
    is_mutating_tool
} else := 0

# -----------------------------------------------------------------------------
# Mandatory Pause Conditions (Force `REQUIRE_HUMAN_APPROVAL` Across All Tiers!)
# -----------------------------------------------------------------------------

# A changed proposal stays supervised. A concurrent hourly reservation
# can also force a new evaluation with the full service quorum.
must_pause_for_human_approval if {
    input.require_human_review == true
}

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
    in_active_change_freeze
}

# Complete Taint Cap: ANY mutating tool with untrusted external input taint pauses!
must_pause_for_human_approval if {
    is_mutating_tool
    object.get(input.agent, "tainted_untrusted_input", true) == true
}

elevated_tier2_blast_radius if {
    impacts_production_cfs
}

elevated_tier2_blast_radius if {
    impacts_vip_subscriber
}

elevated_tier2_blast_radius if {
    impacts_platinum_or_gold_sla
}

elevated_tier2_blast_radius if {
    gov != null
    total_impacted_cfs_count > object.get(gov, "tier2_max_impacted_cfs", 1)
}

exceeds_tier3_safety_envelope if {
    impacts_vip_subscriber
}

exceeds_tier3_safety_envelope if {
    impacts_platinum_or_gold_sla
}

exceeds_tier3_safety_envelope if {
    gov != null
    total_impacted_cfs_count > object.get(gov, "tier3_max_impacted_cfs_per_call", 3)
}

exceeds_tier3_safety_envelope if {
    gov != null
    hourly_used := object.get(input.blast_radius, "tier3_hourly_units_used", 0)
    hourly_budget := object.get(gov, "tier3_hourly_cfs_blast_budget", 5)
    (hourly_used + call_blast_units) > hourly_budget
}

# -----------------------------------------------------------------------------
# Unattended Auto-Execution Eligibility (Strictly Tier 2 Catalog & Tier 3 Auto;
# Tier 1 `tier_1_supervised` NEVER qualifies for unattended `ALLOW_AUTO`!)
# -----------------------------------------------------------------------------

auto_execution_eligible if {
    gov != null
    effective_tier_rank >= 3 # tier_2_catalog_autopilot or tier_3_autonomous
    input.tool.mutation_class == "low_risk_catalog"
    not must_pause_for_human_approval
    not elevated_tier2_blast_radius
    input.agent.confidence >= object.get(gov, "min_auto_confidence", 0.85)
}

auto_execution_eligible if {
    gov != null
    effective_tier == "tier_3_autonomous"
    input.tool.mutation_class in {"low_risk_catalog", "state_mutation"}
    not must_pause_for_human_approval
    not exceeds_tier3_safety_envelope
    input.agent.confidence >= object.get(gov, "min_tier3_confidence", 0.92)
}

# -----------------------------------------------------------------------------
# Quorum Construction (Per-CFS Co-Sign + Client Production Lockbox Support)
# -----------------------------------------------------------------------------

require_client_cosign if {
    gov != null
    impacts_production_cfs
    object.get(gov, "require_client_production_signoff", false) == true
}

require_client_cosign if {
    some svc in authorized_services
    is_prod_env(object.get(svc, "environment", "production"))
    object.get(svc, "require_client_prod_cosign", false) == true
}

cfs_perm_name := "approve_client_production_signoff" if {
    require_client_cosign
} else := "approve_production_mutation"

fallback_spicedb_rel := "provider_org#approve_shared_infra_escalation" if {
    impacts_unauthorized_cross_tenant_cfs
} else := "tenant_org#approve_client_only_remediation" if {
    require_client_cosign
} else := "tenant_org#approve_tier2_remediation"

empty_quorum := {
    "all_production_cfs_uris": [],
    "cfs_permission": "",
    "require_client_prod_cosign": false,
    "fallback_spicedb_relation": "",
    "enforce_four_eyes": true,
}

supervised_quorum := {
    "all_production_cfs_uris": production_cfs_uris,
    "cfs_permission": cfs_perm_name,
    "require_client_prod_cosign": has_client_cosign,
    "fallback_spicedb_relation": fallback_spicedb_rel,
    "enforce_four_eyes": true,
}

has_client_cosign := true if {
    require_client_cosign
} else := false

# -----------------------------------------------------------------------------
# Final Deterministic Decision Rules
# -----------------------------------------------------------------------------

decision := {
    "outcome": "DENY",
    "effective_tier": effective_tier,
    "blast_units_to_charge": 0,
    "required_quorum": empty_quorum,
    "deny_reasons": sort([r | some r in deny_reasons]),
} if {
    count(deny_reasons) > 0
}

decision := {
    "outcome": "ALLOW_AUTO",
    "effective_tier": effective_tier,
    "blast_units_to_charge": 0,
    "required_quorum": empty_quorum,
    "deny_reasons": [],
} if {
    count(deny_reasons) == 0
    effective_tier_rank >= 1
    input.tool.mutation_class == "read_only"
}

decision := {
    "outcome": "ALLOW_AUTO",
    "effective_tier": effective_tier,
    "blast_units_to_charge": call_blast_units,
    "required_quorum": empty_quorum,
    "deny_reasons": [],
} if {
    count(deny_reasons) == 0
    auto_execution_eligible
}

decision := {
    "outcome": "REQUIRE_HUMAN_APPROVAL",
    "effective_tier": effective_tier,
    "blast_units_to_charge": 0,
    "required_quorum": supervised_quorum,
    "deny_reasons": [],
} if {
    count(deny_reasons) == 0
    effective_tier_rank >= 2 # tier_1_supervised, tier_2_catalog_autopilot, tier_3_autonomous
    input.tool.mutation_class in {"low_risk_catalog", "state_mutation", "destructive"}
    not auto_execution_eligible
}
