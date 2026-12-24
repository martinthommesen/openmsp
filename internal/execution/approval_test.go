package execution

import (
	"slices"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

func TestProductionServicesRequireIndependentCoverage(t *testing.T) {
	q := &v1.RequiredApprovalQuorum{RequireClientProdCosign: true, AllProductionCfsUris: []string{"payments", "orders"}}
	apr := &v1.ApprovalRequestSummary{Quorum: q, CurrentPayloadJcsSha256: "new"}
	vote := func(client bool, revision string, services ...string) {
		apr.Decisions = append(apr.Decisions, &v1.ApprovalDecisionRecord{
			ApproverIsClientRole: client, Approved: true, ApprovedPayloadJcsSha256: revision, SatisfiedCfsUris: services,
		})
	}
	vote(false, "new", "payments")
	vote(true, "new", "orders")
	vote(false, "old", "orders")
	if UpdateQuorum(apr) || len(q.SatisfiedCfsUris) != 0 {
		t.Fatalf("disjoint votes granted coverage: %v", q)
	}
	vote(true, "new", "payments")
	if UpdateQuorum(apr) || !slices.Equal(q.SatisfiedCfsUris, []string{"payments"}) {
		t.Fatalf("partial coverage: %v", q)
	}
	vote(false, "new", "orders")
	if !UpdateQuorum(apr) || !slices.Equal(q.SatisfiedCfsUris, q.AllProductionCfsUris) {
		t.Fatalf("complete coverage: %v", q)
	}
}
