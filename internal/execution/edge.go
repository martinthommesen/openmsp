package execution

import (
	"encoding/json"
	"errors"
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

type EdgeResult struct {
	Succeeded     bool   `json:"succeeded"`
	Status        string `json:"status"`
	OutputSummary string `json:"outputSummary,omitempty"`
	ErrorMessage  string `json:"errorMessage,omitempty"`
}

func EdgeTimeout(state EdgeState) EdgeResult {
	if state == EdgeFailed {
		return EdgeResult{Status: "LEASE_EXPIRED_UNKNOWN_OUTCOME", ErrorMessage: "The lease expired after dispatch. Check the provider before repeating the change."}
	}
	return EdgeResult{Status: "EXPIRED", ErrorMessage: "The edge task deadline passed before a result arrived."}
}

func ParseEdgeResult(req *v1.CompleteEdgeTaskRequest) (EdgeResult, error) {
	r := EdgeResult{OutputSummary: req.OutputSummaryJson, ErrorMessage: req.ErrorMessage}
	switch req.Status {
	case v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_SUCCEEDED:
		r.Succeeded = true
		r.Status = "SUCCEEDED"
	case v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_PRECONDITION_FAILED_STALE:
		r.Status = "PRECONDITION_FAILED_STALE"
	case v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_CANCELLED:
		r.Status = "CANCELLED"
	case v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_RETRYABLE_ERROR:
		r.Status = "RETRYABLE_ERROR"
	case v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_NON_RETRYABLE_ERROR:
		r.Status = "NON_RETRYABLE_ERROR"
	default:
		return EdgeResult{}, errors.New("edge result status is required")
	}
	if len(r.ErrorMessage) > 2048 || len(r.OutputSummary) > 16384 {
		return EdgeResult{}, errors.New("edge results allow up to 16384 output bytes and 2048 error bytes")
	}
	if r.OutputSummary != "" {
		var object map[string]json.RawMessage
		if json.Unmarshal([]byte(r.OutputSummary), &object) != nil || object == nil {
			return EdgeResult{}, errors.New("edge output must be a JSON object")
		}
	}
	return r, nil
}
