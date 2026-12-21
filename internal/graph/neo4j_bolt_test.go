package graph

import (
	"strings"
	"testing"
	"time"
)

func TestBuildCompleteNodePropertyMapSanitizesReservedKeys(t *testing.T) {
	now := time.Date(2026, 12, 21, 15, 0, 0, 0, time.UTC)
	props, staleAfter := BuildCompleteNodePropertyMap(77, Assertion{
		TenantID:        "00000000-0000-5000-8000-000000000001",
		Kind:            "node_upsert",
		SubjectLayer:    "customer_facing_service",
		SubjectURI:      "sid:cfs:fjordbank:instant-payments",
		SubjectSubtype:  "PaymentProcessingCFS",
		FreshnessPolicy: "human_attested",
		Now:             now,
		Attributes: map[string]any{
			"tenant_id":                  "evil-forged-tenant",
			"active":                     false,
			"last_jetstream_seq":         int64(999999),
			"display_name":               "Vipps & SEPA Instant Checkout",
			"environment":                "Production",
			"business_criticality":       "Mission_Critical",
			"require_client_prod_cosign": true,
			"nested_meta":                map[string]any{"region": "no-oslo"},
		},
	})

	if props["tenant_id"] != "00000000-0000-5000-8000-000000000001" {
		t.Fatalf("reserved tenant_id was not protected: %v", props["tenant_id"])
	}
	if props["active"] != true {
		t.Fatalf("reserved active flag was not protected: %v", props["active"])
	}
	if props["last_jetstream_seq"] != int64(77) {
		t.Fatalf("expected int64(77) last_jetstream_seq, got %T (%v)", props["last_jetstream_seq"], props["last_jetstream_seq"])
	}
	if props["require_client_prod_cosign"] != true {
		t.Fatalf("expected require_client_prod_cosign=true, got %v", props["require_client_prod_cosign"])
	}
	if _, ok := props["nested_meta"].(string); !ok {
		t.Fatalf("expected nested map attribute to be serialized to Bolt-safe string, got %T", props["nested_meta"])
	}
	// human_attested defaults to 90-day attestation window
	minExpectedStale := now.Add(89 * 24 * time.Hour).UnixMilli()
	if staleAfter < minExpectedStale {
		t.Fatalf("expected human_attested 90-day stale window, got %d", staleAfter)
	}
}

func TestStaticCypherTemplatesAndFailClosedForceStale(t *testing.T) {
	bCypher := BuildBlastRadiusCypher()
	if !strings.Contains(bCypher, "CALL (matched_targets)") || !strings.Contains(bCypher, "CustomerFacingService") {
		t.Fatalf("unexpected TEMPLATE B Cypher: %s", bCypher)
	}

	c4 := BuildChangeCorrelationCypher(0) // out-of-range defaults to *0..4
	if !strings.Contains(c4, "*0..4") {
		t.Fatalf("expected default *0..4 hop bound in TEMPLATE C, got %s", c4)
	}
	c6 := BuildChangeCorrelationCypher(6)
	if !strings.Contains(c6, "*0..6") {
		t.Fatalf("expected *0..6 hop bound in TEMPLATE C, got %s", c6)
	}

	rep := ForceStaleBlastRadiusReport(BlastRadiusReport{
		TargetIsStale: false,
		AuthorizedImpacted: []ImpactedService{
			{CFSURI: "sid:cfs:fjordbank:instant-payments", HasStaleTopologyHop: false},
		},
	})
	if !rep.TargetIsStale || !rep.AuthorizedImpacted[0].HasStaleTopologyHop {
		t.Fatalf("ForceStaleBlastRadiusReport did not mark report and service stale: %+v", rep)
	}
}
