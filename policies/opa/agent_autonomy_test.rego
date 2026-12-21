package openmsp.autonomy_test

import data.openmsp.autonomy
import rego.v1

base_tenant(tier) := {
    "id": "tenant-acme",
    "status": "active",
    "autonomy_tier": tier,
    "denied_mcp_tools": ["opentofu.destroyWorkspace"],
    "protected_resource_uris": ["sid:resource:db:prod-core-ledger"],
    "change_freeze_active": false,
    "tier1_max_impacted_cfs": 1,
    "tier3_max_impacted_cfs_per_call": 3,
    "tier3_hourly_cfs_blast_budget": 5,
    "min_auto_confidence": 0.85,
    "min_tier3_confidence": 0.92,
}

clean_blast(services) := {
    "unresolved_target_count": 0,
    "outbox_projector_lagging": false,
    "target_is_stale": false,
    "tier3_hourly_cfs_used": 0,
    "authorized_impacted_services": services,
    "redacted_summary": {
        "redacted_total_cfs_count": 0,
        "redacted_production_cfs_count": 0,
        "redacted_platinum_gold_cfs_count": 0,
        "redacted_vip_cfs_count": 0,
    },
}

test_vacuous_empty_targets_fails_closed if {
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_3_autonomous"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99, "tainted_untrusted_input": false},
        "blueprint": null,
        "tenant_override": null,
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation"},
        "targets": [],
        "blast_radius": clean_blast([]),
    }
    res.outcome == "DENY"
    "mutating_tool_missing_resolved_targets" in res.deny_reasons
}

test_unprojected_neo4j_target_escalates_to_human_approval if {
    blast := object.union(clean_blast([]), {"unresolved_target_count": 1})
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_3_autonomous"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99, "tainted_untrusted_input": false},
        "blueprint": null,
        "tenant_override": null,
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:new-pod"}],
        "blast_radius": blast,
    }
    res.outcome == "REQUIRE_HUMAN_APPROVAL"
}

test_prompt_injection_taint_blocks_unattended_tier3_state_mutation if {
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_3_autonomous"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99, "tainted_untrusted_input": true},
        "blueprint": {"max_autonomy_tier": "tier_3_autonomous"},
        "tenant_override": null,
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:prod:checkout"}],
        "blast_radius": clean_blast([{
            "cfs_uri": "sid:cfs:acme:checkout",
            "environment": "production",
            "sla_tier": "silver",
            "vip_subscriber": false,
        }]),
    }
    res.outcome == "REQUIRE_HUMAN_APPROVAL"
    res.required_quorum.all_production_cfs_uris == ["sid:cfs:acme:checkout"]
    res.required_quorum.enforce_four_eyes == true
}

test_tier3_clean_context_allows_within_budget_but_pauses_when_sliding_budget_exhausted if {
    svc := [{
        "cfs_uri": "sid:cfs:acme:internal-api",
        "environment": "production",
        "sla_tier": "silver",
        "vip_subscriber": false,
    }]

    res_ok := autonomy.decision with input as {
        "tenant": base_tenant("tier_3_autonomous"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.95, "tainted_untrusted_input": false},
        "blueprint": {"max_autonomy_tier": "tier_3_autonomous"},
        "tenant_override": null,
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:prod:internal-api"}],
        "blast_radius": clean_blast(svc),
    }
    res_ok.outcome == "ALLOW_AUTO"

    exhausted_blast := object.union(clean_blast(svc), {"tier3_hourly_cfs_used": 5})
    res_paused := autonomy.decision with input as {
        "tenant": base_tenant("tier_3_autonomous"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.95, "tainted_untrusted_input": false},
        "blueprint": {"max_autonomy_tier": "tier_3_autonomous"},
        "tenant_override": null,
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:prod:internal-api"}],
        "blast_radius": exhausted_blast,
    }
    res_paused.outcome == "REQUIRE_HUMAN_APPROVAL"
}

test_anonymized_shared_infra_redacted_clients_fail_closed_to_platform_admin if {
    shared_blast := object.union(clean_blast([]), {
        "redacted_summary": {
            "redacted_total_cfs_count": 14,
            "redacted_production_cfs_count": 14,
            "redacted_platinum_gold_cfs_count": 6,
            "redacted_vip_cfs_count": 2,
        },
    })
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_3_autonomous"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99, "tainted_untrusted_input": false},
        "blueprint": null,
        "tenant_override": null,
        "tool": {"name": "argocd.syncApplication", "mutation_class": "low_risk_catalog"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:shared-gw"}],
        "blast_radius": shared_blast,
    }
    res.outcome == "REQUIRE_HUMAN_APPROVAL"
    res.required_quorum.fallback_tenant_permission == "provider_platform_admin"
}

test_change_freeze_downgrades_to_human_approval_and_allowlisted_destructive_routes_cleanly if {
    frozen_tenant := object.union(base_tenant("tier_3_autonomous"), {"change_freeze_active": true})
    svc := [{
        "cfs_uri": "sid:cfs:acme:api-a",
        "environment": "production",
        "sla_tier": "silver",
        "vip_subscriber": false,
    }, {
        "cfs_uri": "sid:cfs:acme:api-b",
        "environment": "production",
        "sla_tier": "silver",
        "vip_subscriber": false,
    }]

    res_freeze := autonomy.decision with input as {
        "tenant": frozen_tenant,
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99, "tainted_untrusted_input": false},
        "blueprint": null,
        "tenant_override": null,
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation", "explicit_destructive_allowlist": true},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:prod:shared"}],
        "blast_radius": clean_blast(svc),
    }
    res_freeze.outcome == "REQUIRE_HUMAN_APPROVAL"
    res_freeze.required_quorum.all_production_cfs_uris == ["sid:cfs:acme:api-a", "sid:cfs:acme:api-b"]

    res_destructive := autonomy.decision with input as {
        "tenant": base_tenant("tier_2_supervised"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99, "tainted_untrusted_input": false},
        "blueprint": null,
        "tenant_override": null,
        "tool": {"name": "k8s.deleteStuckPod", "mutation_class": "destructive", "explicit_destructive_allowlist": true},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:prod:pod-1"}],
        "blast_radius": clean_blast(svc),
    }
    res_destructive.outcome == "REQUIRE_HUMAN_APPROVAL"
}
