package graph

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestCypherGuardOutOfOrderEdgesAndAnonymizedSharedBlastRadius(t *testing.T) {
	now := time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC)
	eng := NewEngine("tenant-provider-root")

	err := eng.ApplyAssertion(Assertion{
		TenantID:       "tenant-acme",
		Kind:           "edge_upsert",
		SubjectLayer:   "customer_facing_service",
		SubjectURI:     "sid:cfs:acme:fake",
		Predicate:      "DEPENDS_ON",
		ObjectTenantID: "tenant-victim",
		ObjectLayer:    "resource",
		ObjectURI:      "sid:res:victim:db",
		CallerIsMSP:    true,
		Now:            now,
	})
	if err == nil {
		t.Fatal("expected sibling-to-sibling cross-tenant graph edge to be rejected")
	}

	err = eng.ApplyAssertion(Assertion{
		TenantID:        "tenant-restricted-bank",
		Kind:            "edge_upsert",
		SubjectLayer:    "customer_facing_service",
		SubjectURI:      "sid:cfs:bank:core-payments",
		Predicate:       "REALIZED_BY",
		ObjectTenantID:  "tenant-provider-root",
		ObjectLayer:     "resource_facing_service",
		ObjectURI:       "sid:rfs:msp:shared-eu-k8s",
		SourceConnector: "argocd",
		CallerIsMSP:     true,
		Now:             now,
	})
	if err != nil {
		t.Fatalf("valid shared-MSP cross-tenant edge failed: %v", err)
	}

	_ = eng.ApplyAssertion(Assertion{
		TenantID:        "tenant-restricted-bank",
		Kind:            "node_upsert",
		SubjectLayer:    "customer_facing_service",
		SubjectURI:      "sid:cfs:bank:core-payments",
		SubjectSubtype:  "PaymentGateway",
		FreshnessPolicy: "human_attested",
		SourceConnector: "openmsp-catalog",
		SourcePriority:  100,
		Attributes: map[string]any{
			"display_name": "Core Banking Payments",
			"environment":  "production",
			"tenant_id":    "hijack-attempt",
		},
		Now: now,
	})
	_ = eng.ApplyAssertion(Assertion{
		TenantID:        "tenant-provider-root",
		Kind:            "node_upsert",
		SubjectLayer:    "resource_facing_service",
		SubjectURI:      "sid:rfs:msp:shared-eu-k8s",
		SubjectSubtype:  "KubernetesCluster",
		SourceConnector: "opentofu",
		SourcePriority:  100,
		Attributes:      map[string]any{"environment": "production"},
		Now:             now,
	})
	_ = eng.ApplyAssertion(Assertion{
		TenantID:        "tenant-provider-root",
		Kind:            "node_upsert",
		SubjectLayer:    "resource_facing_service",
		SubjectURI:      "sid:rfs:msp:shared-eu-k8s",
		SubjectSubtype:  "KubernetesCluster",
		SourceConnector: "otel",
		SourcePriority:  40,
		Attributes:      map[string]any{"environment": "staging"},
		Now:             now,
	})

	sharedNode, ok := eng.GetNode("tenant-provider-root", "sid:rfs:msp:shared-eu-k8s")
	if !ok || sharedNode.Environment != "production" {
		t.Fatalf("expected IaC priority 100 to preserve production, got %+v", sharedNode)
	}

	rep := eng.ComputeBlastRadius(
		"tenant-provider-root",
		[]string{"sid:rfs:msp:shared-eu-k8s"},
		map[string]bool{"tenant-provider-root": true},
		now.Add(7*24*time.Hour),
	)
	if len(rep.AuthorizedImpacted) != 0 {
		t.Fatalf("expected 0 authorized CFS leaks, got %+v", rep.AuthorizedImpacted)
	}
	if rep.RedactedSummary.RedactedTenantCount != 1 || rep.RedactedSummary.RedactedProductionCFSCount != 1 {
		t.Fatalf("expected anonymized rollup to report 1 redacted prod tenant/CFS, got %+v", rep.RedactedSummary)
	}
}

func TestConcurrentNodeReadWriteNoMapRace(t *testing.T) {
	eng := NewEngine("tenant-root")
	now := time.Now().UTC()
	var wg sync.WaitGroup

	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			conn := fmt.Sprintf("conn-%d", worker)
			for i := 0; i < 60; i++ {
				_ = eng.ApplyAssertion(Assertion{
					TenantID:        "tenant-a",
					Kind:            "node_upsert",
					SubjectLayer:    "resource",
					SubjectURI:      "sid:resource:k8s:deploy/hot",
					SubjectSubtype:  "KubernetesDeployment",
					SourceConnector: conn,
					SourcePriority:  80 + worker,
					Attributes:      map[string]any{"rev": i, "worker": worker},
					Now:             now,
				})
			}
		}(w)
	}

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 60; i++ {
				if snap, ok := eng.GetNode("tenant-a", "sid:resource:k8s:deploy/hot"); ok {
					_, _ = json.Marshal(snap.ActiveSources)
					_, _ = json.Marshal(snap.MergedProperties)
				}
				for _, snap := range eng.Inventory([]string{"tenant-a"}, NodeFilter{}) {
					_, _ = json.Marshal(snap.ActiveSources)
				}
				nodes, _ := eng.BlastSubgraph(map[string]bool{"tenant-a": true}, []NodeRef{{"tenant-a", "sid:resource:k8s:deploy/hot"}})
				for _, snap := range nodes {
					_, _ = json.Marshal(snap.ActiveSources)
				}
			}
		}()
	}

	wg.Wait()
}
