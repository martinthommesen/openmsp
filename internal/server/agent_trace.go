package server

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *ControlPlaneServer) AppendAgentTraceFrames(ctx context.Context, req *connect.Request[v1.AppendAgentTraceFramesRequest]) (*connect.Response[v1.AppendAgentTraceFramesResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.tenantScope(ctx, req.Header(), m.TenantId, PermAgentExecution, true)
	if err != nil {
		return nil, err
	}
	execID, err := requiredUUID(m.AgentExecutionId, "agent_execution_id")
	if err != nil {
		return nil, err
	}
	if err := execution.ValidateFrames(m.Frames); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if db := st.PGStore; db != nil {
		latest, err := db.AppendAgentTraceFramesAtomic(ctx, scope.session, scope.tenant, execID, m.Frames)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		return connect.NewResponse(&v1.AppendAgentTraceFramesResponse{LatestStepIndex: latest}), nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	ex := st.agentExecs[execID]
	if ex.GetTenantId() != scope.tenant {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
	}
	last := st.appendAgentFramesLocked(ex, m.Frames...)
	return connect.NewResponse(&v1.AppendAgentTraceFramesResponse{LatestStepIndex: last}), nil
}

func (s *State) appendAgentFramesLocked(ex *v1.AgentExecution, frames ...*v1.AgentTraceFrame) int64 {
	existing := s.agentTraces[ex.Id]
	seen := s.traceFrameSeen[ex.Id]
	if seen == nil {
		seen = make(map[string]struct{})
		for _, prior := range existing {
			if fid := strings.TrimSpace(prior.GetFrameId()); fid != "" {
				seen[fid] = struct{}{}
			}
		}
		s.traceFrameSeen[ex.Id] = seen
	}
	var last int64
	if len(existing) > 0 {
		last = existing[len(existing)-1].StepIndex
	}
	start := last
	for _, f := range frames {
		if f == nil {
			continue
		}
		fid := strings.TrimSpace(f.FrameId)
		if fid != "" {
			if _, dup := seen[fid]; dup {
				continue
			}
			seen[fid] = struct{}{}
		}
		last++
		cf := proto.CloneOf(f)
		cf.FrameId = fid
		cf.StepIndex = last
		// Use receipt time in both stores. Worker timestamps are not a billing clock.
		cf.Timestamp = timestamppb.Now()
		existing = append(existing, cf)
		if ex.CompletedAt == nil {
			ex.Status = execution.AfterFrame(ex.Status, cf)
			if execution.IsTerminal(ex.Status) {
				ex.CompletedAt = timestamppb.Now()
				s.expireExecutionApprovalsLocked(ex)
			}
		}
	}
	if last > start {
		s.agentTraces[ex.Id] = existing
		s.notifyTraceUpdatedLocked(ex.Id)
	}
	return last
}

func (s *ControlPlaneServer) StreamAgentTrace(ctx context.Context, req *connect.Request[v1.StreamAgentTraceRequest], stream *connect.ServerStream[v1.StreamAgentTraceResponse]) error {
	st, m := s.State, req.Msg
	scope, err := st.tenantScope(ctx, req.Header(), m.TenantId, PermReadAgentExecution, false)
	if err != nil {
		return err
	}
	execID, err := requiredUUID(m.AgentExecutionId, "agent_execution_id")
	if err != nil {
		return err
	}
	if m.SinceStepIndex < 0 {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("since_step_index cannot be negative"))
	}
	once := strings.EqualFold(strings.TrimSpace(req.Header().Get("X-OpenMSP-Stream-Mode")), "catchup_once")
	recheck := func() error {
		caller, err := st.AuthenticateRequest(ctx, req.Header())
		if err != nil {
			return err
		}
		if caller != scope.caller {
			return connect.NewError(connect.CodePermissionDenied, errors.New("trace viewer identity changed"))
		}
		return st.CheckPermissionContext(ctx, caller, scope.tenant, PermReadAgentExecution, true)
	}

	// Stop at the last committed step seen in the first catch-up or terminal
	// snapshot. Late diagnostics are available on the next request.
	after, stopAt := m.SinceStepIndex, int64(-1)
	var wake <-chan struct{}
	listening, started := false, false
	const interval = 2 * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	checked := time.Now()
	for {
		if ctx.Err() != nil {
			return nil
		}
		if started || listening {
			if err := recheck(); err != nil {
				return err
			}
			checked = time.Now()
		}
		batch, changed, err := st.readTrace(ctx, scope, execID, after, !once)
		if err != nil {
			return mapStoreErrorToConnect(err)
		}
		if stopAt < 0 && (once || batch.Terminal) {
			stopAt = batch.LastStep
		}
		before := after
		for _, frame := range batch.Frames {
			if stopAt >= 0 && frame.StepIndex > stopAt {
				break
			}
			if time.Since(checked) >= interval {
				if err := recheck(); err != nil {
					return err
				}
				checked = time.Now()
			}
			if err := stream.Send(&v1.StreamAgentTraceResponse{Frame: frame}); err != nil {
				return err
			}
			after = frame.StepIndex
			started = true
		}
		if stopAt >= 0 && after >= stopAt {
			return nil
		}
		if after < batch.LastStep {
			if after == before {
				return connect.NewError(connect.CodeDataLoss, errors.New("missing committed trace steps"))
			}
			continue
		}
		if !listening && st.PGStore != nil && st.StreamBus != nil && st.StreamBus.Conn != nil {
			listening = true
			var release func()
			wake, release, err = st.StreamBus.WatchTrace(ctx, scope.tenant, execID)
			if err == nil {
				defer release()
				// Catch writes committed before the subscription was ready.
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			slog.Warn("polling agent trace without notifications", "error", err)
		}
		if !started {
			// Flush response headers even when the first step has not arrived.
			if err := stream.Send(nil); err != nil {
				return err
			}
			started = true
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		case <-wake:
		case <-ticker.C: // Recheck idle viewers and recover from missed notifications.
		}
	}
}

func (s *State) readTrace(ctx context.Context, scope tenantScope, execID string, after int64, follow bool) (execution.TraceBatch, <-chan struct{}, error) {
	if db := s.PGStore; db != nil {
		batch, err := db.ReadAgentTrace(ctx, scope.session, scope.tenant, execID, after)
		return batch, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ex := s.agentExecs[execID]
	if ex.GetTenantId() != scope.tenant {
		return execution.TraceBatch{}, nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
	}
	batch := execution.TraceBatch{Terminal: ex.CompletedAt != nil || execution.IsTerminal(ex.Status)}
	frames := s.agentTraces[execID]
	if n := len(frames); n != 0 {
		batch.LastStep = frames[n-1].StepIndex
		start := sort.Search(n, func(i int) bool { return frames[i].StepIndex > after })
		batch.Frames = CloneSlice(frames[start:min(n, start+execution.TraceBatchSize)])
	}
	if follow && !batch.Terminal && s.traceWaiters[execID] == nil {
		s.traceWaiters[execID] = make(chan struct{})
	}
	return batch, s.traceWaiters[execID], nil
}

func (s *State) notifyTraceUpdatedLocked(execID string) {
	if wake := s.traceWaiters[execID]; wake != nil {
		close(wake)
		delete(s.traceWaiters, execID)
	}
}
