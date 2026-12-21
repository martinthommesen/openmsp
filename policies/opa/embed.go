package opa

import _ "embed"

// AgentAutonomyRego embeds the canonical Rego v1 monotonic Tier 0-3 governance
// policy so control-plane binaries and tests work independent of working directory.
//
//go:embed agent_autonomy.rego
var AgentAutonomyRego string
