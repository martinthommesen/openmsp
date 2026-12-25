package postgres

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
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
	if done.Status != "COMPLETED" || done.CompletedAt == nil {
		t.Fatalf("completion missing: %v", done)
	}
	if replay := appendFrames(2, wait); !proto.Equal(replay, done) {
		t.Fatalf("execution changed on replay: %v -> %v", done, replay)
	}
	batch, err := st.ReadAgentTrace(ctx, sess, tenant, ex.Id, 0)
	frames := batch.Frames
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

func TestExecutionIdentityFollowsTemporalRun(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	create := func(run string) *v1.AgentExecution {
		t.Helper()
		ex, err := st.CreateOrGetAgentExecution(ctx, sess, &v1.AgentExecution{TenantId: tenant, Status: "RUNNING", TemporalWorkflowId: "incident", TemporalRunId: run, LlmProviderModel: "local_vllm", EffectiveTier: v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED})
		if err != nil {
			t.Fatal(err)
		}
		return ex
	}
	first := create("attempt-a")
	if _, err := st.AppendAgentTraceFramesAtomic(ctx, sess, tenant, first.Id, []*v1.AgentTraceFrame{{Phase: v1.TracePhase_TRACE_PHASE_COMPLETE, FrameId: "done"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateOrGetAgentExecution(ctx, sess, &v1.AgentExecution{TenantId: tenant, Status: "RUNNING", TemporalWorkflowId: "incident", TemporalRunId: "attempt-a", TaintedUntrustedInput: true, EffectiveTier: first.EffectiveTier}); !errors.Is(err, execution.ErrRunConflict) {
		t.Fatalf("changed trust level reused a run: %v", err)
	}
	second := create("attempt-b")
	if first.Id == second.Id || second.Status != "RUNNING" || second.CompletedAt != nil {
		t.Fatalf("second execution inherited first: %v", second)
	}
	if old := create("attempt-a"); old.Id != first.Id || old.Status != "COMPLETED" || old.CompletedAt == nil {
		t.Fatalf("old execution changed: %v", old)
	}
	if n, err := st.AppendAgentTraceFramesAtomic(ctx, sess, tenant, second.Id, []*v1.AgentTraceFrame{{Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, FrameId: "done"}}); err != nil || n != 1 {
		t.Fatalf("second trace: step %d, error %v", n, err)
	}
}

// One committed batch emits one wakeup. Payloads stay in the trace table.
func TestExecutionTraceNotifications(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	ex, err := st.CreateOrGetAgentExecution(ctx, sess, &v1.AgentExecution{TenantId: tenant, Status: "RUNNING", EffectiveTier: v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED})
	if err != nil {
		t.Fatal(err)
	}
	frames := []*v1.AgentTraceFrame{
		{FrameId: "a", Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, Summary: "Seen in trace"},
		{FrameId: "b", Phase: v1.TracePhase_TRACE_PHASE_GRAPH_CORRELATE, TokenizedDetailJson: `{"diagnostic":"ticket"}`},
	}
	for range 2 {
		if n, err := st.AppendAgentTraceFramesAtomic(ctx, sess, tenant, ex.Id, frames); err != nil || n != 2 {
			t.Fatalf("append: %d %v", n, err)
		}
	}
	if _, _, err := st.CancelAgentExecutionAtomic(ctx, sess, tenant, ex.Id, nil); err != nil {
		t.Fatal(err)
	}
	err = st.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		var all, created, updated int
		if err := tx.QueryRow(ctx, `SELECT count(*),
            count(*) FILTER (WHERE tokenized_payload='{"last_step_index":0}'::jsonb),
            count(*) FILTER (WHERE tokenized_payload='{"last_step_index":2}'::jsonb)
            FROM public.wal_relay_events
            WHERE tenant_id=$1 AND entity_id=$2 AND nats_subject=$3`, tenant, ex.Id, "openmsp."+tenant+".agent_traces").Scan(&all, &created, &updated); err != nil {
			return err
		}
		if all != 3 || created != 1 || updated != 2 {
			t.Errorf("notifications %d total, %d new, %d after append or cancel", all, created, updated)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
