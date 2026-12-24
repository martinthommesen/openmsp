package postgres

import (
	"errors"
	"github.com/martinthommesen/openmsp/internal/execution"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"google.golang.org/protobuf/proto"
)

func TestExecutionReplayPreservesCommittedOutcome(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	ex, err := st.CreateOrGetAgentExecution(ctx, sess, &v1.AgentExecution{TenantId: tenant, Status: "RUNNING", EffectiveTier: v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED})
	if err != nil {
		t.Fatal(err)
	}
	wait := &v1.AgentTraceFrame{FrameId: "gate", StepIndex: 92, Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, TokenizedDetailJson: `{"executionStatus":"WAITING_CHANGE"}`}
	complete := &v1.AgentTraceFrame{FrameId: "done", Phase: v1.TracePhase_TRACE_PHASE_COMPLETE}
	appendFrames := func(step int64, frames ...*v1.AgentTraceFrame) *v1.AgentExecution {
		t.Helper()
		if n, err := st.AppendAgentTraceFramesAtomic(ctx, sess, tenant, ex.Id, frames); err != nil || n != step {
			t.Fatalf("append step=%d, want %d: %v", n, step, err)
		}
		stored, err := st.GetAgentExecution(ctx, sess, tenant, ex.Id)
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	if pending := appendFrames(1, wait, &v1.AgentTraceFrame{FrameId: " gate ", Phase: v1.TracePhase_TRACE_PHASE_ERROR}); pending.Status != "WAITING_CHANGE" || pending.CompletedAt != nil {
		t.Fatalf("duplicate changed pending execution: %v", pending)
	}
	done := appendFrames(2, complete, wait)
	if done.Status != "COMPLETED_REMEDIATED" || done.CompletedAt == nil {
		t.Fatalf("completion missing: %v", done)
	}
	if replay := appendFrames(2, wait); !proto.Equal(replay, done) {
		t.Fatalf("execution changed on replay: %v -> %v", done, replay)
	}
	frames, err := st.ListAgentTraceFrames(ctx, sess, tenant, ex.Id, 0)
	if err != nil || len(frames) != 2 || frames[0].StepIndex != 1 || frames[1].StepIndex != 2 {
		t.Fatalf("stored frames: %v %v", frames, err)
	}
	if late := appendFrames(3, &v1.AgentTraceFrame{FrameId: "diagnostic", Phase: v1.TracePhase_TRACE_PHASE_ERROR}); !proto.Equal(done, late) {
		t.Fatalf("terminal outcome changed: %v", late)
	}
	if _, _, err := st.CancelAgentExecutionAtomic(ctx, sess, tenant, ex.Id, nil); !errors.Is(err, execution.ErrAlreadyFinished) {
		t.Fatalf("expected a terminal execution error: %v", err)
	}
	if stored, err := st.GetAgentExecution(ctx, sess, tenant, ex.Id); err != nil || !proto.Equal(stored, done) {
		t.Fatalf("late cancellation changed completed execution: %v %v", stored, err)
	}
}
