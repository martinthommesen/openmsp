package server

import (
	"context"
	"errors"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	rpc "github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func requiredUUID(raw, field string) (string, error) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if !id.IsUUID(key) {
		return "", connect.NewError(connect.CodeInvalidArgument, errors.New(field+" must be a UUID"))
	}
	return key, nil
}

func executionTicket(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	return requiredUUID(raw, "work_item_id")
}

func (s *ControlPlaneServer) CreateAgentExecution(ctx context.Context, req *connect.Request[v1.CreateAgentExecutionRequest]) (*connect.Response[v1.CreateAgentExecutionResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.commandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey, PermAgentExecution)
	if err != nil {
		return nil, err
	}
	workID, err := executionTicket(m.WorkItemId)
	if err != nil {
		return nil, err
	}
	return runIdempotent(ctx, st, scope.caller, scope.tenant, rpc.IntelligenceServiceCreateAgentExecutionProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.CreateAgentExecutionResponse, error) {
		ex := &v1.AgentExecution{
			TenantId:              scope.tenant,
			WorkItemId:            workID,
			TemporalWorkflowId:    m.TemporalWorkflowId,
			TemporalRunId:         m.TemporalRunId,
			TaintedUntrustedInput: m.TaintedUntrustedInput,
			LlmProviderModel:      m.LlmProviderModel,
			Status:                "RUNNING",
		}
		if db := st.PGStore; db != nil {
			tenant, err := db.GetTenant(ctx, scope.session, scope.tenant)
			if err != nil {
				return nil, err
			}
			ex.EffectiveTier = tenant.DefaultAutonomyTier
			stored, err := db.CreateOrGetAgentExecution(ctx, scope.session, ex)
			if err != nil {
				return nil, err
			}
			return &v1.CreateAgentExecutionResponse{Execution: stored}, nil
		}
		execution.Prepare(ex)
		st.mu.Lock()
		defer st.mu.Unlock()
		tenant := st.tenants[scope.tenant]
		if tenant == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
		}
		for _, current := range st.agentExecs {
			if current.TenantId == scope.tenant && current.TemporalWorkflowId == ex.TemporalWorkflowId && current.TemporalRunId == ex.TemporalRunId {
				if err := execution.CheckRun(current, ex); err != nil {
					return nil, err
				}
				return &v1.CreateAgentExecutionResponse{Execution: proto.CloneOf(current)}, nil
			}
		}
		if workID != "" && st.workItems[workID].GetTenantId() != scope.tenant {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
		}
		ex.EffectiveTier = tenant.DefaultAutonomyTier
		ex.CreatedAt = timestamppb.Now()
		st.agentExecs[ex.Id] = ex
		return &v1.CreateAgentExecutionResponse{Execution: proto.CloneOf(ex)}, nil
	})
}

func (s *ControlPlaneServer) GetAgentExecution(ctx context.Context, req *connect.Request[v1.GetAgentExecutionRequest]) (*connect.Response[v1.GetAgentExecutionResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.tenantScope(ctx, req.Header(), m.TenantId, PermReadAgentExecution, false)
	if err != nil {
		return nil, err
	}
	execID, err := requiredUUID(m.AgentExecutionId, "agent_execution_id")
	if err != nil {
		return nil, err
	}
	var ex *v1.AgentExecution
	if db := st.PGStore; db != nil {
		ex, err = db.GetAgentExecution(ctx, scope.session, scope.tenant, execID)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		st.mu.RLock()
		defer st.mu.RUnlock()
		if current := st.agentExecs[execID]; current.GetTenantId() == scope.tenant {
			ex = proto.CloneOf(current)
		} else {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
		}
	}
	return connect.NewResponse(&v1.GetAgentExecutionResponse{Execution: ex}), nil
}

func (s *ControlPlaneServer) ListAgentExecutions(ctx context.Context, req *connect.Request[v1.ListAgentExecutionsRequest]) (*connect.Response[v1.ListAgentExecutionsResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.tenantScope(ctx, req.Header(), m.TenantId, PermReadAgentExecution, false)
	if err != nil {
		return nil, err
	}
	workID, err := executionTicket(m.WorkItemId)
	if err != nil {
		return nil, err
	}
	w, err := eventWindow(m.Page)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	var out []*v1.AgentExecution
	var total int64
	if db := st.PGStore; db != nil {
		out, total, err = db.ListAgentExecutions(ctx, scope.session, scope.tenant, workID, w)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		st.mu.RLock()
		for _, ex := range st.agentExecs {
			if ex.TenantId == scope.tenant && (workID == "" || ex.WorkItemId == workID) {
				out = append(out, ex)
			}
		}
		out, total = memoryEvents(out, w, (*v1.AgentExecution).GetCreatedAt)
		st.mu.RUnlock()
	}
	out, page := eventPage(out, w, total, (*v1.AgentExecution).GetCreatedAt)
	return connect.NewResponse(&v1.ListAgentExecutionsResponse{Executions: out, Page: page}), nil
}

func (s *ControlPlaneServer) CancelAgentExecution(ctx context.Context, req *connect.Request[v1.CancelAgentExecutionRequest]) (*connect.Response[v1.CancelAgentExecutionResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.commandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey, PermCancelAgentExecution)
	if err != nil {
		return nil, err
	}
	execID, err := requiredUUID(m.AgentExecutionId, "agent_execution_id")
	if err != nil {
		return nil, err
	}
	return runIdempotent(ctx, st, scope.caller, scope.tenant, rpc.IntelligenceServiceCancelAgentExecutionProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.CancelAgentExecutionResponse, error) {
		const action = "agent.execution_cancelled"
		uri := "openmsp://agent_exec/" + execID
		payload := map[string]any{"reason": m.Reason}
		if db := st.PGStore; db != nil {
			auditIn := st.BuildAuditInput(scope.tenant, scope.caller, action, uri, payload)
			ex, sealed, err := db.CancelAgentExecutionAtomic(ctx, scope.session, scope.tenant, execID, &auditIn)
			if err != nil {
				return nil, err
			}
			var seal *v1.AuditSeal
			if sealed != nil {
				seal = auditEntryToProto(*sealed)
			}
			return &v1.CancelAgentExecutionResponse{Execution: ex, AuditSeal: seal}, nil
		}
		st.mu.Lock()
		ex, err := st.runningExecutionLocked(scope.tenant, execID)
		if err != nil {
			st.mu.Unlock()
			return nil, err
		}
		seal, err := st.commandAudit(ctx, scope, action, uri, payload)
		if err != nil {
			st.mu.Unlock()
			return nil, err
		}
		ex.Status = "CANCELLED"
		ex.CompletedAt = timestamppb.Now()
		for _, et := range st.edgeTasks {
			if et.TenantID == scope.tenant && et.AgentExecutionID == ex.Id {
				et.cancel(ex.CompletedAt.AsTime())
			}
		}
		st.expireExecutionApprovalsLocked(ex)
		clonedEx := proto.CloneOf(ex)
		st.notifyTraceUpdatedLocked(ex.Id)
		st.mu.Unlock()
		if strings.TrimSpace(clonedEx.TemporalWorkflowId) != "" && st.Temporal != nil {
			_ = st.Temporal.DispatchNow(ctx, dispatch.Envelope{
				DispatchKind: "cancel_workflow",
				TenantID:     scope.tenant,
				WorkflowID:   clonedEx.TemporalWorkflowId,
				RunID:        strings.TrimSpace(clonedEx.TemporalRunId),
			})
		}
		return &v1.CancelAgentExecutionResponse{Execution: clonedEx, AuditSeal: seal}, nil
	})
}
