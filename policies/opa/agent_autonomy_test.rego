package openmsp.autonomy_test

import data.openmsp.autonomy
import rego.v1

base_tenant(tier) := {
    "id": "tenant-acme",
    "status": "active",
    "autonomy_tier": tier,
    "change_freeze_active": false,
    "autonomy_governance": {
        "denied_mcp_tools": ["opentofu.destroyWorkspace"],
        "protected_resource_uris": ["sid:resource:db:prod-core-ledger"],
        "tier2_max_impacted_cfs": 1,
        "tier3_max_impacted_cfs_per_call": 3,
        "tier3_hourly_cfs_blast_budget": 5,
        "min_auto_confidence": 0.85,
        "min_tier3_confidence": 0.92,
        "require_client_production_signoff": false,
    },
}

clean_blast(services) := {
    "unresolved_target_count": 0,
    "outbox_projector_lagging": false,
    "target_is_stale": false,
    "tier3_hourly_units_used": 0,
    "authorized_impacted_services": services,
    "redacted_summary": {
        "redacted_total_cfs_count": 0,
        "redacted_production_cfs_count": 0,
        "redacted_platinum_gold_cfs_count": 0,
        "redacted_vip_cfs_count": 0,
    },
}

test_tier1_supervised_never_auto_executes_even_clean_low_risk_catalog if {
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_1_supervised"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99, "tainted_untrusted_input": false},
        "blueprint": null,
        "tenant_override": null,
        "tool": {"name": "argocd.syncApplication", "mutation_class": "low_risk_catalog"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:dev:preview"}],
        "blast_radius": clean_blast([{
            "cfs_uri": "sid:cfs:acme:dev-preview",
            "environment": "staging",
            "sla_tier": "bronze",
            "vip_subscriber": false,
        }]),
    }
    res.outcome == "REQUIRE_HUMAN_APPROVAL"
    res.effective_tier == "tier_1_supervised"
}

test_tainted_input_blocks_unattended_low_risk_catalog_in_tier2_and_tier3 if {
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_3_autonomous"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99, "tainted_untrusted_input": true},
        "blueprint": null,
        "tenant_override": null,
        "tool": {"name": "argocd.syncApplication", "mutation_class": "low_risk_catalog"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:staging:app"}],
        "blast_radius": clean_blast([]),
    }
    res.outcome == "REQUIRE_HUMAN_APPROVAL"
}

test_zero_cfs_infra_mutations_still_consume_sliding_blast_units if {
    exhausted := object.union(clean_blast([]), {"tier3_hourly_units_used": 5})
    res := autonomy.decision with input as {
        "tenant": base_tenant("tier_3_autonomous"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.96, "tainted_untrusted_input": false},
        "blueprint": null,
        "tenant_override": null,
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:unmapped-worker"}],
        "blast_radius": exhausted,
    }
    res.outcome == "REQUIRE_HUMAN_APPROVAL"
}

test_client_production_signoff_routes_to_client_only_permission if {
    t := json.patch(base_tenant("tier_3_autonomous"), [{
        "op": "replace",
        "path": "/autonomy_governance/require_client_production_signoff",
        "value": true,
    }])
    res := autonomy.decision with input as {
        "tenant": t,
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99, "tainted_untrusted_input": false},
        "blueprint": null,
        "tenant_override": null,
        "tool": {"name": "argocd.rollbackToRevision", "mutation_class": "state_mutation"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:k8s:prod:payments"}],
        "blast_radius": clean_blast([{
            "cfs_uri": "sid:cfs:acme:payments",
            "environment": "PROD",
            "sla_tier": "SILVER",
            "vip_subscriber": false,
        }]),
    }
    res.outcome == "REQUIRE_HUMAN_APPROVAL"
    res.required_quorum.require_client_prod_cosign == true
    res.required_quorum.cfs_permission == "approve_client_production_signoff"
    res.required_quorum.fallback_spicedb_relation == "tenant_org#approve_client_only_remediation"
}

test_shared_infra_redacted_clients_route_to_valid_provider_org_permission if {
    shared_blast := object.union(clean_blast([]), {
        "redacted_summary": {
            "redacted_total_cfs_count": 8,
            "redacted_production_cfs_count": 8,
            "redacted_platinum_gold_cfs_count": 3,
            "redacted_vip_cfs_count": 1,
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
    res.required_quorum.fallback_spicedb_relation == "provider_org#approve_shared_infra_escalation"
}

test_read_only_missing_targets_fails_closed if {
    res_empty := autonomy.decision with input as {
        "tenant": base_tenant("tier_0_observe"),
        "agent": {"bound_tenant_id": "tenant-acme", "confidence": 0.99},
        "blueprint": null,
        "tenant_override": null,
        "tool": {"name": "prometheus.queryRange", "mutation_class": "read_only"},
        "targets": [],
        "blast_radius": clean_blast([]),
    }
    res_empty.outcome == "DENY"
    "tool_missing_resolved_targets" in res_empty.deny_reasons
}

test_missing_governance_fails_closed if {
    res := autonomy.decision with input as {
        "tenant": object.remove(base_tenant("tier_0_observe"), ["autonomy_governance"]),
        "agent": {"bound_tenant_id": "tenant-acme"},
        "tool": {"name": "prometheus.queryRange", "mutation_class": "read_only"},
        "targets": [{"tenant_id": "tenant-acme", "sid_uri": "sid:resource:app"}],
        "blast_radius": clean_blast([]),
    }
    res.outcome == "DENY"
    "missing_tenant_autonomy_governance" in res.deny_reasons
}
