# Evaluate the least permissive tenant, blueprint and override tier.
# Every unattended mutation must fit both the effective tier and the
# tenant-wide hourly budget. The backend rechecks usage under lock.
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
    not is_object(gov)
}

deny_reasons contains "tenant_not_active" if {
    object.get(input.tenant, "status", "suspended") != "active"
}

deny_reasons contains "agent_tenant_mismatch" if {
    object.get(input.agent, "bound_tenant_id", "") != input.tenant.id
}

# A nil Go slice arrives as null. count(null) is undefined in Rego.
resolved_targets if {
    is_array(input.targets)
    count(input.targets) > 0
    every target in input.targets {
        trim_space(target.sid_uri) != ""
    }
}

deny_reasons contains "tool_missing_resolved_targets" if {
    not resolved_targets
}

deny_reasons contains "cross_tenant_target_forbidden" if {
    some target in input.targets
    object.get(target, "tenant_id", "") != input.tenant.id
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
    lower(trim_space(env)) in {"production", "prod", "live"}
}

is_high_sla(sla, env) if {
    lower(trim_space(sla)) in {"platinum", "gold"}
}

# Unmapped SLA on a production CFS fails conservative as high-SLA!
is_high_sla(sla, env) if {
    is_prod_env(env)
    lower(trim_space(sla)) in {"unmapped", ""}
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
    not input.agent.tainted_untrusted_input == false
}

must_pause_for_human_approval if {
    require_client_cosign
}

must_pause_for_human_approval if {
    impacts_vip_subscriber
}

must_pause_for_human_approval if {
    impacts_platinum_or_gold_sla
}

# Governance is a protobuf message. Omitted scalar fields are zero.
# A missing budget or confidence threshold cannot permit automation.
fits_hourly_budget if {
    hourly_used := object.get(input.blast_radius, "tier3_hourly_units_used", 0)
    is_number(hourly_used)
    is_number(gov.tier3_hourly_cfs_blast_budget)
    hourly_used >= 0
    hourly_used + call_blast_units <= gov.tier3_hourly_cfs_blast_budget
}

meets_confidence(minimum) if {
    is_number(minimum)
    is_number(input.agent.confidence)
    minimum > 0
    input.agent.confidence >= minimum
    input.agent.confidence <= 1
}

within_effective_tier if {
    effective_tier == "tier_2_catalog_autopilot"
    input.tool.mutation_class == "low_risk_catalog"
    not impacts_production_cfs
    limit := object.get(gov, "tier2_max_impacted_cfs", 0)
    is_number(limit)
    total_impacted_cfs_count <= limit
    meets_confidence(gov.min_auto_confidence)
}

within_effective_tier if {
    effective_tier == "tier_3_autonomous"
    input.tool.mutation_class in {"low_risk_catalog", "state_mutation"}
    limit := object.get(gov, "tier3_max_impacted_cfs_per_call", 0)
    is_number(limit)
    total_impacted_cfs_count <= limit
    meets_confidence(gov.min_tier3_confidence)
}

auto_execution_eligible if {
    not must_pause_for_human_approval
    fits_hourly_budget
    within_effective_tier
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
