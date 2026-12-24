// Package execution defines how accepted trace frames affect an agent run.
package execution

import (
	"encoding/json"
	"errors"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

var ErrAlreadyFinished = errors.New("agent execution has already finished")

func IsTerminal(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "COMPLETED",
		"OBSERVED_NO_ACTION", "DENIED_BY_POLICY",
		"APPROVAL_REJECTED", "APPROVAL_EXPIRED",
		"FAILED", "REMEDIATION_FAILED", "RECONCILIATION_REQUIRED", "CANCELLED":
		return true
	}
	return false
}

// AfterFrame consumes a single newly stored frame. A later diagnostic can
// extend the trace without changing the first terminal outcome.
func AfterFrame(current string, frame *v1.AgentTraceFrame) string {
	if IsTerminal(current) {
		return current
	}
	var detail struct {
		Status string `json:"executionStatus"`
	}
	if json.Unmarshal([]byte(frame.TokenizedDetailJson), &detail) == nil {
		status := strings.ToUpper(strings.TrimSpace(detail.Status))
		if IsTerminal(status) {
			return status
		}
		switch status {
		case "WAITING_CHANGE", "AWAITING_HUMAN_APPROVAL", "DISPATCHED_TO_EDGE", "APPROVED_READY_FOR_WORKER", "RUNNING":
			return status
		}
	}
	switch frame.Phase {
	case v1.TracePhase_TRACE_PHASE_ERROR:
		return "FAILED"
	case v1.TracePhase_TRACE_PHASE_COMPLETE:
		return "COMPLETED"
	default:
		return current
	}
}
