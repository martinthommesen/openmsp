package server

import (
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestTraceAppendDoesNotReplayStatus(t *testing.T) {
	_, cp, _, _, token := v101StartMemServer(t)
	ctx := t.Context()
	tenant := id.DemoTenantFjordBankID
	created, err := cp.CreateAgentExecution(ctx, v101AuthReq(&v1.CreateAgentExecutionRequest{TenantId: tenant, TemporalWorkflowId: "trace-test", TemporalRunId: "run-1", IdempotencyKey: id.NewV7()}, token))
	if err != nil {
		t.Fatal(err)
	}
	execID := created.Msg.Execution.Id
	send := func(step int64, frames ...*v1.AgentTraceFrame) *v1.AgentExecution {
		t.Helper()
		res, err := cp.AppendAgentTraceFrames(ctx, v101AuthReq(&v1.AppendAgentTraceFramesRequest{TenantId: tenant, AgentExecutionId: execID, Frames: frames}, token))
		if err != nil {
			t.Fatal(err)
		}
		if res.Msg.LatestStepIndex != step {
			t.Fatalf("latest step %d, want %d", res.Msg.LatestStepIndex, step)
		}
		read, err := cp.GetAgentExecution(ctx, v101AuthReq(&v1.GetAgentExecutionRequest{TenantId: tenant, AgentExecutionId: execID}, token))
		if err != nil {
			t.Fatal(err)
		}
		return read.Msg.Execution
	}
	wait := &v1.AgentTraceFrame{FrameId: "waiting", Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, TokenizedDetailJson: `{"executionStatus":"WAITING_CHANGE"}`}
	if pending := send(1, wait); pending.Status != "WAITING_CHANGE" || pending.CompletedAt != nil {
		t.Fatalf("pending status: %v", pending)
	}
	if running := send(2, &v1.AgentTraceFrame{FrameId: "active", Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, TokenizedDetailJson: `{"executionStatus":"RUNNING"}`}, wait); running.Status != "RUNNING" {
		t.Fatalf("duplicate reverted progress: %v", running)
	}
	done := send(3, &v1.AgentTraceFrame{FrameId: "done", Phase: v1.TracePhase_TRACE_PHASE_COMPLETE}, wait)
	if done.Status != "COMPLETED" || done.CompletedAt == nil {
		t.Fatalf("completion: %v", done)
	}
	if replay := send(3, wait); !proto.Equal(done, replay) {
		t.Fatalf("replayed status: %v -> %v", done, replay)
	}
}

func TestExecutionIdentityFollowsTemporalRun(t *testing.T) {
	_, cp, _, _, token := v101StartMemServer(t)
	ctx := t.Context()
	create := func(run string) *v1.AgentExecution {
		t.Helper()
		res, err := cp.CreateAgentExecution(ctx, v101AuthReq(&v1.CreateAgentExecutionRequest{TenantId: id.DemoTenantFjordBankID, TemporalWorkflowId: "incident", TemporalRunId: run, IdempotencyKey: id.NewV7()}, token))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg.Execution
	}
	first, second := create("attempt-a"), create("attempt-b")
	if first.Id == second.Id || create("attempt-a").Id != first.Id || create("attempt-b").Id != second.Id {
		t.Fatalf("unstable run identity: %s, %s", first.Id, second.Id)
	}
}
