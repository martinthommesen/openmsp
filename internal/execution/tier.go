package execution

import v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"

// OPA and the database use the same tier names. An absent cap disables automation.
func AutonomyTierName(t v1.AutonomyTier) string {
	switch t {
	case v1.AutonomyTier_AUTONOMY_TIER_0_OBSERVE:
		return "tier_0_observe"
	case v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED:
		return "tier_1_supervised"
	case v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT:
		return "tier_2_catalog_autopilot"
	case v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS:
		return "tier_3_autonomous"
	default:
		return "disabled"
	}
}

func ParseAutonomyTier(s string) v1.AutonomyTier {
	switch s {
	case "tier_0_observe":
		return v1.AutonomyTier_AUTONOMY_TIER_0_OBSERVE
	case "tier_1_supervised":
		return v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED
	case "tier_2_catalog_autopilot":
		return v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT
	case "tier_3_autonomous":
		return v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS
	case "disabled":
		return v1.AutonomyTier_AUTONOMY_TIER_DISABLED
	default:
		return v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED
	}
}
