package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func (s *ControlPlaneServer) executionWorker(ctx context.Context, header http.Header, tenant string) (CallerPrincipal, postgres.SessionContext, error) {
	caller, err := s.State.AuthenticateRequest(ctx, header)
	if err != nil {
		return caller, postgres.SessionContext{}, err
	}
	if !caller.IsWorker() {
		return caller, postgres.SessionContext{}, connect.NewError(connect.CodePermissionDenied, errors.New("execution operations require a worker identity"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenant, PermAgentExecution, true); err != nil {
		return caller, postgres.SessionContext{}, err
	}
	sess, err := s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, tenant, true)
	return caller, sess, err
}

func (s *ControlPlaneServer) ReserveProviderOperation(ctx context.Context, req *connect.Request[v1.ReserveProviderOperationRequest]) (*connect.Response[v1.ReserveProviderOperationResponse], error) {
	m := req.Msg
	_, sess, err := s.executionWorker(ctx, req.Header(), m.TenantId)
	if err != nil {
		return nil, err
	}
	proposed, err := execution.NewProviderOperation(m)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if strings.TrimSpace(m.ApprovalRequestId) == "" && strings.TrimSpace(m.CapabilityTokenJti) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("provider operation requires a capability or approval ID"))
	}
	if pg := s.State.PGStore; pg != nil {
		cb, err := pg.GetConnectorBinding(ctx, sess, m.TenantId, m.ConnectorBindingId)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		if err := validateToolBinding(cb, m.OperationName, m.InputJson); err != nil {
			return nil, err
		}
		res, err := pg.ReserveProviderOperation(ctx, sess, m, proposed)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		return connect.NewResponse(res), nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	ex := s.State.agentExecs[m.AgentExecutionId]
	if ex == nil || ex.TenantId != m.TenantId {
		return nil, mapStoreErrorToConnect(pgx.ErrNoRows)
	}
	if ex.CompletedAt != nil || execution.IsTerminal(ex.Status) {
		return nil, mapStoreErrorToConnect(execution.ErrAlreadyFinished)
	}
	cb := s.State.connectors[m.ConnectorBindingId]
	if !strings.EqualFold(ex.WorkItemId, m.WorkItemId) || cb == nil || cb.TenantId != m.TenantId || cb.ExecutionPlane != "CONTROL_PLANE" || !cb.Enabled || cb.Version != m.ConnectorBindingVersion {
		return nil, mapStoreErrorToConnect(execution.ErrStaleOperation)
	}
	if err := validateToolBinding(cb, m.OperationName, m.InputJson); err != nil {
		return nil, err
	}
	op, exists := s.State.providerOperations[ex.Id]
	if !exists {
		op = proposed
		s.State.providerOperations[ex.Id] = op
	}
	res, err := op.Reservation(proposed)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	return connect.NewResponse(res), nil
}

func (s *ControlPlaneServer) RecordProviderOutcome(ctx context.Context, req *connect.Request[v1.RecordProviderOutcomeRequest]) (*connect.Response[v1.RecordProviderOutcomeResponse], error) {
	m := req.Msg
	_, sess, err := s.executionWorker(ctx, req.Header(), m.TenantId)
	if err != nil {
		return nil, err
	}
	if !id.IsUUID(m.AgentExecutionId) || !id.IsUUID(m.OperationId) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid provider operation or execution ID"))
	}
	output, err := execution.ProviderJSON(m.ProviderOutputJson)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if pg := s.State.PGStore; pg != nil {
		if err := pg.RecordProviderOutcome(ctx, sess, m.TenantId, m.AgentExecutionId, m.OperationId, output); err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		ex := s.State.agentExecs[m.AgentExecutionId]
		op, exists := s.State.providerOperations[m.AgentExecutionId]
		if ex == nil || ex.TenantId != m.TenantId || !exists {
			return nil, mapStoreErrorToConnect(pgx.ErrNoRows)
		}
		if err := op.Record(m.OperationId, output); err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		s.State.providerOperations[ex.Id] = op
	}
	return connect.NewResponse(&v1.RecordProviderOutcomeResponse{}), nil
}
