package server

import (
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestTerminalFrameExpiresPendingApprovals(t *testing.T) {
	st, _, _, _, _ := v101StartMemServer(t)
	st.mu.Lock()
	defer st.mu.Unlock()
	ex := st.agentExecs[id.DemoAgentExec701ID]
	frame := &v1.AgentTraceFrame{FrameId: "timeout", Phase: v1.TracePhase_TRACE_PHASE_ERROR, TokenizedDetailJson: `{"executionStatus":"APPROVAL_EXPIRED"}`}
	st.appendAgentFramesLocked(ex, frame, frame)
	got := st.approvals[id.DemoApprovalApr501ID]
	if ex.Status != "APPROVAL_EXPIRED" || got.Status != "EXPIRED" || got.ResolvedAt == nil || got.Version != 2 {
		t.Fatalf("expired approval: %v, %v", ex, got)
	}
}
