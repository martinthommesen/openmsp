package execution

import (
	"slices"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

// RecordDecision keeps the partial service coverage shown to reviewers in
// sync with the votes that can count toward this specific revision.
func RecordDecision(apr *v1.ApprovalRequestSummary, d *v1.ApprovalDecisionRecord) {
	apr.Decisions = append(apr.Decisions, d)
	if !d.Approved || apr.Quorum == nil || d.ApprovedPayloadJcsSha256 != apr.CurrentPayloadJcsSha256 {
		return
	}
	for _, service := range d.SatisfiedCfsUris {
		if !slices.Contains(apr.Quorum.SatisfiedCfsUris, service) {
			apr.Quorum.SatisfiedCfsUris = append(apr.Quorum.SatisfiedCfsUris, service)
		}
	}
}

func QuorumSatisfied(apr *v1.ApprovalRequestSummary) bool {
	mspApproveCount := 0
	clientApproveCount := 0
	satisfiedSet := make(map[string]bool)
	for _, d := range apr.Decisions {
		if d.Approved && d.ApprovedPayloadJcsSha256 == apr.CurrentPayloadJcsSha256 {
			if d.ApproverIsClientRole {
				clientApproveCount++
			} else {
				mspApproveCount++
			}
			for _, u := range d.SatisfiedCfsUris {
				satisfiedSet[u] = true
			}
		}
	}
	if apr.SubjectKind == "JIT_BREAK_GLASS" {
		if apr.GetQuorum().GetRequireClientProdCosign() {
			return clientApproveCount >= 1
		}
		return mspApproveCount >= 1
	}
	for _, reqCFS := range apr.GetQuorum().GetAllProductionCfsUris() {
		if !satisfiedSet[reqCFS] {
			return false
		}
	}
	if apr.GetQuorum().GetRequireClientProdCosign() {
		return mspApproveCount >= 1 && clientApproveCount >= 1
	}
	return (mspApproveCount + clientApproveCount) >= 1
}
