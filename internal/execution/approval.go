package execution

import (
	"errors"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

// UpdateQuorum derives the displayed service coverage and the decision
// from the same votes. When a co-sign is required, an MSP vote for service A
// and a client vote for service B do not authorize a change to either service.
func UpdateQuorum(apr *v1.ApprovalRequestSummary) bool {
	q := apr.GetQuorum()
	if q == nil {
		return false
	}
	q.SatisfiedCfsUris = nil
	const (
		msp = 1 << iota
		client
	)
	roles := 0
	coverage := make(map[string]int)
	for _, vote := range apr.Decisions {
		if !vote.Approved || vote.ApprovedPayloadJcsSha256 != apr.CurrentPayloadJcsSha256 {
			continue
		}
		role := msp
		if vote.ApproverIsClientRole {
			role = client
		}
		roles |= role
		for _, uri := range vote.SatisfiedCfsUris {
			coverage[uri] |= role
		}
	}
	if apr.SubjectKind == "JIT_BREAK_GLASS" {
		if q.RequireClientProdCosign {
			return roles&client != 0
		}
		return roles&msp != 0
	}
	enough := func(mask int) bool {
		if q.RequireClientProdCosign {
			return mask == msp|client
		}
		return mask != 0
	}
	for _, uri := range q.AllProductionCfsUris {
		if enough(coverage[uri]) {
			q.SatisfiedCfsUris = append(q.SatisfiedCfsUris, uri)
		}
	}
	return enough(roles) && len(q.SatisfiedCfsUris) == len(q.AllProductionCfsUris)
}

// Amendment captures the complete mutable part of an evaluated proposal.
// The target precondition, binding and quorum stay pinned for its lifetime.
type Amendment struct {
	Payload     string
	Digest      string
	BlastRadius string
	Decision    string
}

// ActionDecision hides the draft until approved. The deadline only applies
// to pending proposals. A delayed worker may still observe an earlier commit.
func ActionDecision(status, body, edgeID string, expires, now time.Time) (*v1.GetActionApprovalDecisionResponse, error) {
	r := &v1.GetActionApprovalDecisionResponse{}
	switch status {
	case "PENDING":
		if !now.Before(expires) {
			r.Outcome = v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_EXPIRED
			break
		}
		r.Outcome = v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_PENDING
		remaining := min(45*time.Minute, expires.Sub(now))
		r.RemainingMs = uint32((remaining + time.Millisecond - 1) / time.Millisecond)
	case "REJECTED":
		r.Outcome = v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_REJECTED
	case "EXPIRED":
		r.Outcome = v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_EXPIRED
	case "APPROVED":
		if body == "" {
			return nil, errors.New("approved action has no tool input")
		}
		r.Outcome = v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_APPROVED
		r.ApprovedPayloadJson = body
		r.DispatchedEdgeTaskId = edgeID
	default:
		return nil, errors.New("unknown action approval status")
	}
	return r, nil
}
