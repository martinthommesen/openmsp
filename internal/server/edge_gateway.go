package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const DefaultEdgeTaskLeaseDuration = 60 * time.Second

type spiffeCtxKey struct{}

type spiffePeerIdentity struct {
	TenantID string
	EdgeZone string
	AuthErr  error
}

// EdgeGatewayServer runs on a strictly isolated HTTP/2 SPIFFE-mTLS 1.3 listener (:8444)
// exposing ONLY `openmsp.v1.EdgeGatewayService`. Management RPCs (`PartyService`,
// `ConnectorService`, `IntelligenceService`, etc.) are never mounted here, and
// `X-OpenMSP-Spiffe-*` HTTP headers are completely ignored.
type EdgeGatewayServer struct {
	State *State
	cp    *ControlPlaneServer
}

func NewEdgeGatewayServer(state *State) *EdgeGatewayServer {
	return &EdgeGatewayServer{
		State: state,
		cp:    NewControlPlaneServer(state),
	}
}

func (g *EdgeGatewayServer) Handler() http.Handler {
	mux := http.NewServeMux()
	path, h := openmspv1connect.NewEdgeGatewayServiceHandler(
		g,
		connect.WithReadMaxBytes(1<<20),
	)
	mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tid, zone, err := crypto.ExtractSpiffeIdentityFromTLS(r.TLS, g.State.Config.Domain)
		ctx := context.WithValue(r.Context(), spiffeCtxKey{}, spiffePeerIdentity{
			TenantID: tid,
			EdgeZone: zone,
			AuthErr:  err,
		})
		h.ServeHTTP(w, r.WithContext(ctx))
	}))
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		writeTMFJSON(w, http.StatusOK, map[string]any{"status": "ready", "plane": "edge-gateway-spiffe-mtls13"})
	})
	return mux
}

func extractSpiffeFromContext(ctx context.Context) (string, string, error) {
	idPeer, ok := ctx.Value(spiffeCtxKey{}).(spiffePeerIdentity)
	if !ok {
		return "", "", connect.NewError(connect.CodeUnauthenticated, errors.New("missing mTLS peer context on EdgeGateway"))
	}
	if idPeer.AuthErr != nil || idPeer.TenantID == "" || idPeer.EdgeZone == "" {
		msg := "SPIFFE X.509 mTLS 1.3 client certificate required on EdgeGateway"
		if idPeer.AuthErr != nil {
			msg = idPeer.AuthErr.Error()
		}
		return "", "", connect.NewError(connect.CodeUnauthenticated, errors.New(msg))
	}
	return idPeer.TenantID, idPeer.EdgeZone, nil
}

func (g *EdgeGatewayServer) edgeSystemSession(tenantID string) postgres.SessionContext {
	provID, _ := g.State.ProviderIDs()
	return postgres.SessionContext{
		ScopeMode:           "system_projector",
		ProviderID:          provID,
		AuthorizedTenantIDs: []string{tenantID},
		WriteTenantID:       tenantID,
	}
}

func (g *EdgeGatewayServer) EnqueueEdgeTask(tenantID, edgeZone, agentExecID, rawTokenID string, env *v1.EdgeTaskEnvelope) error {
	return g.EnqueueEdgeTaskContext(context.Background(), tenantID, edgeZone, agentExecID, rawTokenID, env)
}

// EnqueueEdgeTaskContext verifies & atomically consumes the single-use JTI capability token
// across all pods (for all non-read_only tools), seals the Temporal task token with AES-256-GCM bound
// to `(tenant_id, edge_zone)`, and queues the task in PostgreSQL `public.edge_tasks` (or RAM in memory mode).
func (g *EdgeGatewayServer) EnqueueEdgeTaskContext(ctx context.Context, tenantID, edgeZone, agentExecID, rawTokenID string, env *v1.EdgeTaskEnvelope) error {
	if env == nil {
		return errors.New("edge task envelope is required")
	}
	now := time.Now().UTC()
	mutClass := ClassifyRegisteredMCPTool(env.McpToolName)
	if mutClass != "read_only" {
		if env.ActionCapabilityToken == "" {
			return errors.New("mutating edge task requires a single-use action_capability_token")
		}
		_, jcsSHA, err := audit.CanonicalizeJCS(json.RawMessage(env.ToolInputJson))
		if err != nil {
			return fmt.Errorf("canonicalize edge tool_input_json: %w", err)
		}
		if _, err := g.State.ConsumeCapabilitySingleUseContext(ctx, tenantID, env.ActionCapabilityToken, env.McpToolName, jcsSHA, now); err != nil {
			return fmt.Errorf("verify edge capability token: %w", err)
		}
	}

	sealed, err := g.State.EdgeSealer.SealAt(tenantID, edgeZone, []byte(rawTokenID), now)
	if err != nil {
		return err
	}
	cloned := proto.Clone(env).(*v1.EdgeTaskEnvelope)
	cloned.AeadSealedTaskToken = sealed
	if cloned.ExpireExecutionAt == nil {
		cloned.ExpireExecutionAt = timestamppb.New(now.Add(5 * time.Minute))
	}

	if g.State.PGStore != nil {
		return g.State.PGStore.EnqueueEdgeTask(ctx, g.edgeSystemSession(tenantID), tenantID, edgeZone, agentExecID, rawTokenID, cloned)
	}

	g.State.mu.Lock()
	defer g.State.mu.Unlock()
	cutoff := now.Add(-30 * time.Minute)
	for k, existing := range g.State.edgeTasks {
		if (existing.Completed || existing.Cancelled) && existing.LastBeat.Before(cutoff) {
			delete(g.State.edgeTasks, k)
		}
	}
	g.State.edgeTasks[rawTokenID] = &queuedEdgeTask{
		TenantID:         tenantID,
		EdgeZone:         edgeZone,
		AgentExecutionID: agentExecID,
		RawTokenID:       rawTokenID,
		Envelope:         cloned,
		LastBeat:         now,
	}
	return nil
}

func (g *EdgeGatewayServer) PollEdgeTask(ctx context.Context, _ *connect.Request[v1.PollEdgeTaskRequest]) (*connect.Response[v1.PollEdgeTaskResponse], error) {
	spiffeTenant, spiffeZone, err := extractSpiffeFromContext(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()

	if g.State.PGStore != nil {
		t, exists, _ := g.State.LookupTenantInternal(ctx, spiffeTenant)
		if !exists || t == nil || t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("edge tenant is inactive or shredded"))
		}
		env, hasTask, pErr := g.State.PGStore.PollNextEdgeTask(ctx, g.edgeSystemSession(spiffeTenant), spiffeTenant, spiffeZone, now, DefaultEdgeTaskLeaseDuration)
		if pErr != nil {
			return nil, connect.NewError(connect.CodeInternal, pErr)
		}
		if !hasTask {
			return connect.NewResponse(&v1.PollEdgeTaskResponse{HasTask: false}), nil
		}
		return connect.NewResponse(&v1.PollEdgeTaskResponse{
			HasTask: true,
			Task:    env,
		}), nil
	}

	g.State.mu.Lock()
	defer g.State.mu.Unlock()

	for _, task := range g.State.edgeTasks {
		if task.Completed || task.Cancelled {
			continue
		}
		if task.TenantID != spiffeTenant || task.EdgeZone != spiffeZone {
			continue
		}
		if task.Envelope.ExpireExecutionAt != nil && now.After(task.Envelope.ExpireExecutionAt.AsTime()) {
			task.Cancelled = true
			continue
		}
		if now.Before(task.LeasedUntil) {
			continue
		}
		task.LastBeat = now
		task.LeasedUntil = now.Add(DefaultEdgeTaskLeaseDuration)
		return connect.NewResponse(&v1.PollEdgeTaskResponse{
			HasTask: true,
			Task:    proto.Clone(task.Envelope).(*v1.EdgeTaskEnvelope),
		}), nil
	}
	return connect.NewResponse(&v1.PollEdgeTaskResponse{HasTask: false}), nil
}

func (g *EdgeGatewayServer) HeartbeatEdgeTask(ctx context.Context, req *connect.Request[v1.HeartbeatEdgeTaskRequest]) (*connect.Response[v1.HeartbeatEdgeTaskResponse], error) {
	spiffeTenant, spiffeZone, err := extractSpiffeFromContext(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	opened, err := g.State.EdgeSealer.OpenAt(spiffeTenant, spiffeZone, req.Msg.AeadSealedTaskToken, now, crypto.DefaultEdgeTokenMaxAge)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("edge task token rejected: %w", err))
	}

	if g.State.PGStore != nil {
		found, cancelled, hErr := g.State.PGStore.HeartbeatEdgeTask(ctx, g.edgeSystemSession(spiffeTenant), spiffeTenant, string(opened.RawTemporalToken), now, DefaultEdgeTaskLeaseDuration)
		if hErr != nil {
			return nil, connect.NewError(connect.CodeInternal, hErr)
		}
		if !found {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("edge task not found"))
		}
		return connect.NewResponse(&v1.HeartbeatEdgeTaskResponse{
			CancelRequested: cancelled,
		}), nil
	}

	g.State.mu.Lock()
	defer g.State.mu.Unlock()
	task, ok := g.State.edgeTasks[string(opened.RawTemporalToken)]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("edge task not found"))
	}
	if !task.Completed && !task.Cancelled {
		task.LastBeat = now
		task.LeasedUntil = now.Add(DefaultEdgeTaskLeaseDuration)
	}
	return connect.NewResponse(&v1.HeartbeatEdgeTaskResponse{
		CancelRequested: task.Cancelled,
	}), nil
}

func (g *EdgeGatewayServer) CompleteEdgeTask(ctx context.Context, req *connect.Request[v1.CompleteEdgeTaskRequest]) (*connect.Response[v1.CompleteEdgeTaskResponse], error) {
	spiffeTenant, spiffeZone, err := extractSpiffeFromContext(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	opened, err := g.State.EdgeSealer.OpenAt(spiffeTenant, spiffeZone, req.Msg.AeadSealedTaskToken, now, crypto.DefaultEdgeTokenMaxAge)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("edge task token rejected: %w", err))
	}
	rawTok := string(opened.RawTemporalToken)

	if g.State.PGStore != nil {
		edgeCaller := CallerPrincipal{
			SubjectID:     id.CanonicalOrV5("actor", "edge-"+spiffeZone),
			Role:          "agent_worker",
			BoundTenantID: spiffeTenant,
		}
		auditIn := g.State.BuildAuditInput(spiffeTenant, edgeCaller, "edge_task.completed", "openmsp://edge_task/"+rawTok, map[string]any{
			"edge_zone": spiffeZone,
			"status":    req.Msg.Status.String(),
		})
		succeeded := req.Msg.Status == v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_SUCCEEDED
		cErr := g.State.PGStore.CompleteEdgeTask(ctx, g.edgeSystemSession(spiffeTenant), spiffeTenant, spiffeZone, rawTok, succeeded, string(req.Msg.OutputSummary), req.Msg.ErrorMessage, now, &auditIn)
		if cErr != nil {
			var stateErr *postgres.EdgeTaskStateError
			if errors.As(cErr, &stateErr) {
				switch {
				case stateErr.NotFound:
					return nil, connect.NewError(connect.CodeNotFound, stateErr)
				case stateErr.AlreadyCompleted:
					return nil, connect.NewError(connect.CodeAlreadyExists, stateErr)
				default:
					return nil, connect.NewError(connect.CodeFailedPrecondition, stateErr)
				}
			}
			return nil, connect.NewError(connect.CodeInternal, cErr)
		}
		return connect.NewResponse(&v1.CompleteEdgeTaskResponse{}), nil
	}

	g.State.mu.Lock()
	defer g.State.mu.Unlock()
	task, ok := g.State.edgeTasks[rawTok]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("edge task not found"))
	}
	if task.Completed {
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("edge task already completed"))
	}
	if task.Cancelled || (task.Envelope.ExpireExecutionAt != nil && now.After(task.Envelope.ExpireExecutionAt.AsTime())) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("edge task was cancelled or expired"))
	}

	task.Completed = true
	task.LastBeat = now

	if task.AgentExecutionID != "" {
		if ex, ok := g.State.agentExecs[task.AgentExecutionID]; ok && ex.TenantId == spiffeTenant {
			tsNow := timestamppb.New(now)
			nextIdx := int64(len(g.State.agentTraces[ex.Id]) + 1)
			if req.Msg.Status == v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_SUCCEEDED {
				ex.Status = "COMPLETED_REMEDIATED"
				ex.CompletedAt = tsNow
				g.State.agentTraces[ex.Id] = append(g.State.agentTraces[ex.Id], &v1.AgentTraceFrame{
					StepIndex:           nextIdx,
					Phase:               v1.TracePhase_TRACE_PHASE_COMPLETE,
					Summary:             fmt.Sprintf("Edge Worker (`%s`) completed `%s`: %s", spiffeZone, task.Envelope.McpToolName, string(req.Msg.OutputSummary)),
					TokenizedDetailJson: `{"plane":"EDGE_MTLS","status":"SUCCEEDED"}`,
					Timestamp:           tsNow,
				})
			} else {
				ex.Status = "FAILED"
				ex.CompletedAt = tsNow
				g.State.agentTraces[ex.Id] = append(g.State.agentTraces[ex.Id], &v1.AgentTraceFrame{
					StepIndex:           nextIdx,
					Phase:               v1.TracePhase_TRACE_PHASE_ERROR,
					Summary:             fmt.Sprintf("Edge Worker (`%s`) reported `%s` failure: %s", spiffeZone, task.Envelope.McpToolName, req.Msg.ErrorMessage),
					TokenizedDetailJson: `{"plane":"EDGE_MTLS","status":"FAILED"}`,
					Timestamp:           tsNow,
				})
			}
		}
	}

	g.State.appendAuditLocked(spiffeTenant, CallerPrincipal{SubjectID: id.CanonicalOrV5("actor", "edge-"+spiffeZone), Role: "agent_worker", BoundTenantID: spiffeTenant}, "edge_task.completed", "openmsp://edge_task/"+task.RawTokenID, map[string]any{
		"status": task.Envelope.McpToolName + ":" + req.Msg.Status.String(),
	})
	return connect.NewResponse(&v1.CompleteEdgeTaskResponse{}), nil
}

func (g *EdgeGatewayServer) StreamEdgeAssertions(ctx context.Context, stream *connect.ClientStream[v1.StreamEdgeAssertionsRequest]) (*connect.Response[v1.StreamEdgeAssertionsResponse], error) {
	spiffeTenant, spiffeZone, err := extractSpiffeFromContext(ctx)
	if err != nil {
		return nil, err
	}

	totalAccepted := 0
	var lastChunk int32
	for stream.Receive() {
		chunk := stream.Msg()
		var cb *v1.ConnectorBinding
		if g.State.PGStore != nil {
			got, gErr := g.State.PGStore.GetConnectorBinding(ctx, g.edgeSystemSession(spiffeTenant), spiffeTenant, chunk.ConnectorBindingId)
			if gErr == nil {
				cb = got
			}
		} else {
			g.State.mu.RLock()
			cb = g.State.connectors[chunk.ConnectorBindingId]
			g.State.mu.RUnlock()
		}
		if cb == nil || !cb.Enabled || cb.TenantId != spiffeTenant || (cb.EdgeZone != "" && cb.EdgeZone != spiffeZone) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("connector_binding_id does not belong to caller SPIFFE (tenant_id, edge_zone)"))
		}
		accepted, applyErr := g.cp.applyProtoAssertionsContext(ctx, spiffeTenant, cb.ConnectorType, int(cb.MaxSourcePrio), false, chunk.Assertions)
		if applyErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, applyErr)
		}
		totalAccepted += accepted
		lastChunk = chunk.ChunkIndex
	}
	if err := stream.Err(); err != nil {
		return nil, err
	}
	seq := g.State.jetstreamSeq.Add(1)
	return connect.NewResponse(&v1.StreamEdgeAssertionsResponse{
		TotalAccepted:       int32(totalAccepted),
		LastAckedChunkIndex: lastChunk,
		LatestJetstreamSeq:  seq,
	}), nil
}
