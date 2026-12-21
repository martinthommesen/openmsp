package openmsp.autonomy_test

import data.openmsp.autonomy
import rego.v1

base_tenant(tier) := {
    "id": "tenant-acme",
    "autonomy_tier": tier,
    "denied_mcp_tools": ["opentofu.destroyWorkspace"],
    "protected_resource_uris": ["sid:resource:db:prod-core-ledger"],
    "change_freeze_active": false,
    "tier1_max_impacted_cfs": 1,
    "tier3_max_impacted_cfs_ceiling": 5,
    "min_auto_confidence": 0.85,
    "min_tier3_confidence": 0.90,
}

test_tier0_allows_read_only_observability if {
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_0_observe"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99},
        "blueprint": {"max_autonomy_tier": "tier_3_autonomous"},
        "tool": {"name": "prometheus.queryRange", "mutation_class": "read_only"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:staging:checkout"}],
        "blast_radius": {"impacted_services": []},
        "context": {},
    }
    res.outcome == "ALLOW_AUTO"
}

test_tier0_denies_state_mutation if {
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_0_observe"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99},
        "blueprint": {"max_autonomy_tier": "tier_3_autonomous"},
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:staging:checkout"}],
        "blast_radius": {"impacted_services": []},
        "context": {},
    }
    res.outcome == "DENY"
    "tier_0_forbids_mutations" in res.deny_reasons
}

test_tier1_auto_executes_low_blast_catalog_action if {
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_1_catalog_autopilot"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.92},
        "blueprint": {"max_autonomy_tier": "tier_2_supervised"},
        "tool": {"name": "argocd.syncApplication", "mutation_class": "low_risk_catalog"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:staging:preview-env"}],
        "blast_radius": {"impacted_services": [{
            "cfs_uri": "sid:cfs:acme:staging-preview",
            "environment": "staging",
            "sla_tier": "bronze",
            "vip_subscriber": false,
        }]},
        "context": {},
    }
    res.outcome == "ALLOW_AUTO"
}

test_tier2_pauses_for_approval_on_production_cfs_blast_radius if {
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_2_supervised"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.96},
        "blueprint": {"max_autonomy_tier": "tier_2_supervised"},
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:prod:payments"}],
        "blast_radius": {"impacted_services": [{
            "cfs_uri": "sid:cfs:acme:payments-api",
            "environment": "production",
            "sla_tier": "platinum",
            "vip_subscriber": true,
        }]},
        "context": {},
    }
    res.outcome == "REQUIRE_HUMAN_APPROVAL"
    res.required_spicedb_permission == "approve_production_mutation"
}

test_tier3_autonomously_executes_gitops_remediation_within_ceiling if {
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_3_autonomous"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.95},
        "blueprint": {"max_autonomy_tier": "tier_3_autonomous"},
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:prod:payments"}],
        "blast_radius": {"impacted_services": [{
            "cfs_uri": "sid:cfs:acme:payments-api",
            "environment": "production",
            "sla_tier": "gold",
            "vip_subscriber": false,
        }]},
        "context": {},
    }
    res.outcome == "ALLOW_AUTO"
    res.effective_tier == "tier_3_autonomous"
}

test_tier3_still_hard_denies_explicit_deny_policy_and_cross_tenant if {
    res_denied_tool := autonomy.decision with input as {
        "tenant": base_tenant("tier_3_autonomous"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99},
        "blueprint": {"max_autonomy_tier": "tier_3_autonomous"},
        "tool": {"name": "opentofu.destroyWorkspace", "mutation_class": "state_mutation"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:iac:prod"}],
        "blast_radius": {"impacted_services": []},
        "context": {},
    }
    res_denied_tool.outcome == "DENY"
    "tool_explicitly_denied:opentofu.destroyWorkspace" in res_denied_tool.deny_reasons

    res_cross_tenant := autonomy.decision with input as {
        "tenant": base_tenant("tier_3_autonomous"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99},
        "blueprint": {"max_autonomy_tier": "tier_3_autonomous"},
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation"},
        "targets": [{"tenant_id": "tenant-other-client", "sid_uri": "sid:resource:k8s:prod:api"}],
        "blast_radius": {"impacted_services": []},
        "context": {},
    }
    res_cross_tenant.outcome == "DENY"
    "cross_tenant_target_forbidden" in res_cross_tenant.deny_reasons
}
