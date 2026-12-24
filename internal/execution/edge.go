package execution

import (
	"encoding/json"
	"fmt"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

// A successful edge report is only provider evidence for an incident.
// A standalone discovery has no ticket transition left to commit.
func EdgeReport(zone, tool, status string, success, linked bool) *v1.AgentTraceFrame {
	phase := v1.TracePhase_TRACE_PHASE_ERROR
	state := "FAILED"
	if success {
		phase = v1.TracePhase_TRACE_PHASE_COMPLETE
		state = "COMPLETED"
		if linked {
			phase = v1.TracePhase_TRACE_PHASE_ACT_MCP
			state = "RUNNING"
		}
	} else if status == "LEASE_EXPIRED_UNKNOWN_OUTCOME" || status == "RETRYABLE_ERROR" {
		state = "RECONCILIATION_REQUIRED"
	}
	detail, _ := json.Marshal(map[string]string{"plane": "EDGE_MTLS", "status": status, "executionStatus": state})
	return &v1.AgentTraceFrame{Phase: phase, Summary: fmt.Sprintf("Edge worker in %s reported %s for %s", zone, status, tool), TokenizedDetailJson: string(detail)}
}
