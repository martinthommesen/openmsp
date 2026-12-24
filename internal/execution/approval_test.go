package execution

import (
	"slices"
	"testing"
	"time"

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

func TestCommittedApprovalBeatsDelayedNotification(t *testing.T) {
	deadline := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		status string
		want   v1.ActionApprovalOutcome
	}{
		{"APPROVED", v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_APPROVED},
		{"REJECTED", v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_REJECTED},
		{"PENDING", v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_EXPIRED},
		{"EXPIRED", v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_EXPIRED},
	} {
		for _, now := range []time.Time{deadline, deadline.Add(time.Minute)} {
			result, err := ActionDecision(test.status, "{}", "edge", deadline, now)
			if err != nil || result.Outcome != test.want || result.RemainingMs != 0 {
				t.Fatalf("%s: %v %v", test.status, result, err)
			}
			if test.status != "APPROVED" && (result.ApprovedPayloadJson != "" || result.DispatchedEdgeTaskId != "") {
				t.Fatalf("unexpected dispatch: %v", result)
			}
		}
	}
}
