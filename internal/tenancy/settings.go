// Package tenancy defines the settings shared by tenant creation, edits and storage.
package tenancy

import (
	"errors"
	"math"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

func DefaultGovernance() *v1.AutonomyGovernancePolicy {
	return &v1.AutonomyGovernancePolicy{
		Tier2MaxImpactedCfs: 1, Tier3MaxImpactedCfsPerCall: 3, Tier3HourlyCfsBlastBudget: 5,
		MinAutoConfidence: 0.85, MinTier3Confidence: 0.92,
	}
}

// A zero budget or confidence threshold explicitly pauses automatic changes.
// Never merge partial settings into a more permissive default on read.
func ValidateGovernance(g *v1.AutonomyGovernancePolicy) error {
	if g == nil {
		return errors.New("autonomy_governance must be an object")
	}
	if g.Tier2MaxImpactedCfs < 0 || g.Tier3MaxImpactedCfsPerCall < 0 || g.Tier3HourlyCfsBlastBudget < 0 {
		return errors.New("service impact limits and the hourly budget must be nonnegative")
	}
	for _, v := range []float64{g.MinAutoConfidence, g.MinTier3Confidence} {
		if math.IsNaN(v) || v < 0 || v > 1 {
			return errors.New("confidence thresholds must be between 0 and 1")
		}
	}
	if _, ok := v1.JitApprovalMode_name[int32(g.JitApprovalMode)]; !ok {
		return errors.New("unrecognized JIT approval mode")
	}
	if g.MaxJitDurationSecs < 0 {
		return errors.New("max_jit_duration_secs must be nonnegative")
	}
	return nil
}
