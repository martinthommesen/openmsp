package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	rpc "github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
)

func (c tenantClient) recordFrames(t *testing.T, ex string, frames ...*v1.AgentTraceFrame) {
	t.Helper()
	res, err := c.cp.AppendAgentTraceFrames(t.Context(), v101AuthReq(&v1.AppendAgentTraceFramesRequest{TenantId: c.tenant, AgentExecutionId: ex, Frames: frames}, c.token))
	if err != nil || res.Msg.LatestStepIndex < int64(len(frames)) {
		t.Fatalf("append frames: %v %v", res, err)
	}
}

func (c tenantClient) openTrace(t *testing.T, ex string, since int64, once bool) *connect.ServerStreamForClient[v1.StreamAgentTraceResponse] {
	t.Helper()
	_, handler := rpc.NewIntelligenceServiceHandler(c.cp)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := rpc.NewIntelligenceServiceClient(server.Client(), server.URL)
	req := v101AuthReq(&v1.StreamAgentTraceRequest{TenantId: c.tenant, AgentExecutionId: ex, SinceStepIndex: since}, c.token)
	if once {
		req.Header().Set("X-OpenMSP-Stream-Mode", "catchup_once")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	stream, err := client.StreamAgentTrace(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream.Close() })
	return stream
}

func TestExecutionTraceFollowsCommittedStatus(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ex := c.startRun(t, "")
		c.recordFrames(t, ex.Id, &v1.AgentTraceFrame{FrameId: "awaiting", Phase: v1.TracePhase_TRACE_PHASE_COMPLETE, TokenizedDetailJson: `{"executionStatus":"WAITING_CHANGE"}`})
		stream := c.openTrace(t, ex.Id, 0, false)
		receive := func(step int64, key string) {
			t.Helper()
			if !stream.Receive() {
				t.Fatalf("step %d (%s) missing: %v", step, key, stream.Err())
			}
			f := stream.Msg().Frame
			if f.GetStepIndex() != step || f.GetFrameId() != key || f.GetTimestamp() == nil {
				t.Fatalf("step %d: %v", step, f)
			}
		}
		receive(1, "awaiting")
		c.recordFrames(t, ex.Id,
			&v1.AgentTraceFrame{FrameId: "deployed", Phase: v1.TracePhase_TRACE_PHASE_COMPLETE},
			&v1.AgentTraceFrame{FrameId: "diagnostic", Phase: v1.TracePhase_TRACE_PHASE_OBSERVE})
		receive(2, "deployed")
		receive(3, "diagnostic")
		if stream.Receive() || stream.Err() != nil {
			t.Fatalf("stream did not end after the final diagnostic: %v", stream.Err())
		}
	})
}

func TestExecutionTraceCatchup(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ex := c.startRun(t, "")
		frames := make([]*v1.AgentTraceFrame, 289)
		for i := range frames {
			frames[i] = &v1.AgentTraceFrame{FrameId: fmt.Sprint(i + 1), Phase: v1.TracePhase_TRACE_PHASE_OBSERVE}
		}
		c.recordFrames(t, ex.Id, frames...)
		stream := c.openTrace(t, ex.Id, 7, true)
		step := int64(7)
		for stream.Receive() {
			step++
			f := stream.Msg().Frame
			if f.GetStepIndex() != step || f.GetFrameId() != fmt.Sprint(step) {
				t.Fatalf("step %d: %v", step, f)
			}
		}
		if stream.Err() != nil || step != int64(len(frames)) {
			t.Fatalf("catchup through step %d: %v", step, stream.Err())
		}
		invalid := c.openTrace(t, ex.Id, -1, true)
		if invalid.Receive() || connect.CodeOf(invalid.Err()) != connect.CodeInvalidArgument {
			t.Fatalf("negative step index: %v", invalid.Err())
		}
	})
}

type tracePermission struct {
	authz.Engine
	revoked atomic.Bool
}

func (g *tracePermission) CheckPermission(_ context.Context, req authz.CheckRequest) (bool, string, error) {
	return req.Permission != "read_operational" || !g.revoked.Load(), "", nil
}

func TestExecutionTraceRechecksAccess(t *testing.T) {
	c := commandClient(t, false)
	ex := c.startRun(t, "")
	st := c.cp.State
	grant := &tracePermission{Engine: st.Authz}
	st.Drivers.Authz = drivers.AuthzSpiceDB
	st.Authz = grant
	c.recordFrames(t, ex.Id, &v1.AgentTraceFrame{FrameId: "first", Phase: v1.TracePhase_TRACE_PHASE_OBSERVE})
	stream := c.openTrace(t, ex.Id, 0, false)
	if !stream.Receive() || stream.Msg().Frame.GetFrameId() != "first" {
		t.Fatalf("first frame: %v", stream.Err())
	}
	grant.revoked.Store(true)
	c.recordFrames(t, ex.Id, &v1.AgentTraceFrame{FrameId: "after-revocation", Phase: v1.TracePhase_TRACE_PHASE_COMPLETE})
	if stream.Receive() || connect.CodeOf(stream.Err()) != connect.CodePermissionDenied {
		t.Fatalf("expected stream to stop on revoked access: %v", stream.Err())
	}
}

func TestExecutionTraceAtomicValidation(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ex := c.startRun(t, "")
		for _, bad := range []*v1.AgentTraceFrame{
			{FrameId: "bad-json", Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, TokenizedDetailJson: "{"},
			{FrameId: "bad-phase", Phase: v1.TracePhase(123)},
			{Phase: v1.TracePhase_TRACE_PHASE_OBSERVE},
			{FrameId: "missing-phase"},
		} {
			_, err := c.cp.AppendAgentTraceFrames(t.Context(), v101AuthReq(&v1.AppendAgentTraceFramesRequest{
				TenantId: c.tenant, AgentExecutionId: ex.Id,
				Frames: []*v1.AgentTraceFrame{{FrameId: "valid", Phase: v1.TracePhase_TRACE_PHASE_COMPLETE}, bad},
			}, c.token))
			if connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("invalid frame %v: %v", bad, err)
			}
		}
		stream := c.openTrace(t, ex.Id, 0, true)
		if stream.Receive() || stream.Err() != nil {
			t.Fatalf("partial append: %v", stream.Err())
		}
		result, err := c.cp.GetAgentExecution(t.Context(), v101AuthReq(&v1.GetAgentExecutionRequest{TenantId: c.tenant, AgentExecutionId: ex.Id}, c.token))
		if err != nil || result.Msg.Execution.Status != "RUNNING" {
			t.Fatalf("partial outcome: %v %v", result, err)
		}
	})
}
