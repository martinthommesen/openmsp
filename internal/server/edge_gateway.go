package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/telemetry"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	DefaultEdgeTaskLeaseDuration = 60 * time.Second
	DefaultEdgeTaskMaxTTL        = 10 * time.Minute
	MaxEdgeAssertionStreamChunks = 200
	MaxEdgeAssertionsPerStream   = 50_000
)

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
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if _, _, err := crypto.ExtractSpiffeIdentityFromTLS(r.TLS, g.State.Config.Domain); err != nil {
			writeTMFError(w, http.StatusUnauthorized, "401", "SPIFFE X.509 mTLS 1.3 client certificate required on EdgeGateway /readyz")
			return
		}
		writeTMFJSON(w, http.StatusOK, map[string]any{
			"status":                         "ready",
			"plane":                          "edge-gateway-spiffe-mtls13",
			"capability_ed25519_active_kid":  g.State.Capabilities.ActiveKID(),
			"capability_ed25519_public_key":  g.State.Capabilities.Ed25519PublicKeyBase64URL(),
			"capability_ed25519_public_keys": g.State.Capabilities.Ed25519PublicKeyRingBase64URL(),
		})
	})
	return telemetry.Default().WrapHTTPHandler("edge_gateway", mux)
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

func (g *EdgeGatewayServer) resolveActiveSpiffeTenant(ctx context.Context) (string, string, error) {
	spiffeTenant, spiffeZone, err := extractSpiffeFromContext(ctx)
	if err != nil {
		return "", "", err
	}
	t, exists, _ := g.State.LookupTenantInternal(ctx, spiffeTenant)
	if !exists || t == nil || t.Status != v1.TenantStatus_TENANT_STATUS_ACTIVE {
		return "", "", connect.NewError(connect.CodePermissionDenied, errors.New("edge tenant is inactive, suspended, or shredded"))
	}
	return t.Id, spiffeZone, nil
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

func (g *EdgeGatewayServer) lookupEdgeConnectorBinding(ctx context.Context, tenantID, connectorID string) (*v1.ConnectorBinding, error) {
	cid := strings.TrimSpace(connectorID)
	if cid == "" {
		return nil, errors.New("connector_binding_id is required for edge tasks")
	}
	if g.State.PGStore != nil {
		return g.State.PGStore.GetConnectorBinding(ctx, g.edgeSystemSession(tenantID), tenantID, cid)
	}
	g.State.mu.RLock()
	defer g.State.mu.RUnlock()
	cb := g.State.connectors[cid]
	if cb == nil || cb.TenantId != tenantID {
		return nil, errors.New("connector binding not found")
	}
	return proto.Clone(cb).(*v1.ConnectorBinding), nil
}

func ExtractConnectorBindingEndpointAndAuthMode(configJSON string) (endpointURL string, authMode string) {
	raw := strings.TrimSpace(configJSON)
	if raw == "" {
		return "", ""
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return "", ""
	}
	for _, key := range []string{"api_server_url", "endpoint_url", "server", "url", "otlp_endpoint"} {
		if v, ok := parsed[key].(string); ok && strings.TrimSpace(v) != "" {
			endpointURL = strings.TrimRight(strings.TrimSpace(v), "/")
			break
		}
	}
	if mode, ok := parsed["auth_mode"].(string); ok {
		trimmedMode := strings.TrimSpace(mode)
		if trimmedMode == "in_cluster_service_account" || trimmedMode == "kubeconfig_bearer_secret" {
			authMode = trimmedMode
		}
	}
	return endpointURL, authMode
}

func (g *EdgeGatewayServer) EnqueueEdgeTask(tenantID, edgeZone, agentExecID, rawTokenID string, env *v1.EdgeTaskEnvelope) error {
	return g.EnqueueEdgeTaskContext(context.Background(), tenantID, edgeZone, agentExecID, rawTokenID, env)
}

func (g *EdgeGatewayServer) EnqueueEdgeTaskContext(ctx context.Context, tenantID, edgeZone, agentExecID, rawTokenID string, env *v1.EdgeTaskEnvelope) error {
	_, err := g.EnqueueEdgeTaskIdempotentContext(ctx, tenantID, edgeZone, agentExecID, rawTokenID, env)
	return err
}

// EnqueueEdgeTaskIdempotentContext validates the target `ConnectorBinding` (`Enabled`, `EDGE_MTLS`,
// matching `EdgeZone`, and pinned `SecretRefUri`), verifies & idempotently consumes the capability
// token bound to `(tenant_id, jti, agent_execution_id)`, and deduplicates on `(tenant_id, idempotency_key)`.
func (g *EdgeGatewayServer) EnqueueEdgeTaskIdempotentContext(ctx context.Context, tenantID, edgeZone, agentExecID, rawTokenID string, env *v1.EdgeTaskEnvelope) (string, error) {
	if env == nil {
		return "", errors.New("edge task envelope is required")
	}
	tenantID = g.State.ResolveTenantIDContext(ctx, tenantID)
	if !id.IsUUID(tenantID) {
		return "", errors.New("canonical tenant_id UUID is required")
	}
	t, exists, _ := g.State.LookupTenantInternal(ctx, tenantID)
	if !exists || t == nil || t.Status != v1.TenantStatus_TENANT_STATUS_ACTIVE {
		return "", errors.New("cannot enqueue edge task for inactive, suspended, or shredded tenant")
	}

	cb, cbErr := g.lookupEdgeConnectorBinding(ctx, tenantID, env.ConnectorBindingId)
	if cbErr != nil || cb == nil {
		return "", errors.New("connector_binding_id does not exist for tenant")
	}
	if !cb.Enabled {
		return "", errors.New("connector binding is disabled")
	}
	if (strings.TrimSpace(cb.ConnectorType) == "cloud.kubernetes" || strings.HasPrefix(strings.TrimSpace(env.McpToolName), "k8s.")) && !g.State.Drivers.K8sConnectorEnabled {
		return "", errors.New("Kubernetes connector is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)")
	}
	if cb.ExecutionPlane != "EDGE_MTLS" {
		return "", fmt.Errorf("connector binding %q is on plane %q (expected EDGE_MTLS)", cb.Id, cb.ExecutionPlane)
	}
	if cb.EdgeZone != "" && cb.EdgeZone != edgeZone {
		return "", fmt.Errorf("connector binding edge_zone %q does not match requested edge_zone %q", cb.EdgeZone, edgeZone)
	}

	now := time.Now().UTC()
	mutClass := ClassifyRegisteredMCPTool(env.McpToolName)
	if mutClass != "read_only" {
		if env.ActionCapabilityToken == "" {
			return "", errors.New("mutating edge task requires a single-use action_capability_token")
		}
		_, jcsSHA, err := audit.CanonicalizeJCS(json.RawMessage(env.ToolInputJson))
		if err != nil {
			return "", fmt.Errorf("canonicalize edge tool_input_json: %w", err)
		}
		if _, err := g.State.ConsumeCapabilityIdempotentContext(ctx, tenantID, agentExecID, cb.Id, env.ActionCapabilityToken, env.McpToolName, jcsSHA, now); err != nil {
			return "", fmt.Errorf("verify edge capability token: %w", err)
		}
	}

	sealed, err := g.State.EdgeSealer.SealWithEpochAt(tenantID, edgeZone, []byte(rawTokenID), 0, now)
	if err != nil {
		return "", err
	}
	cfgEndpoint, cfgAuthMode := ExtractConnectorBindingEndpointAndAuthMode(cb.ConfigPayloadJson)
	cloned := proto.Clone(env).(*v1.EdgeTaskEnvelope)
	cloned.ConnectorBindingId = cb.Id
	cloned.SecretRefUri = cb.SecretRefUri
	cloned.ConfiguredEndpointUrl = cfgEndpoint
	cloned.AuthMode = cfgAuthMode
	cloned.AeadSealedTaskToken = sealed
	if cloned.ExpireExecutionAt == nil {
		cloned.ExpireExecutionAt = timestamppb.New(now.Add(DefaultEdgeTaskMaxTTL))
	}
	idemKey := strings.TrimSpace(cloned.IdempotencyKey)

	if g.State.PGStore != nil {
		return g.State.PGStore.EnqueueEdgeTaskIdempotent(ctx, g.edgeSystemSession(tenantID), tenantID, edgeZone, agentExecID, rawTokenID, mutClass, idemKey, cloned)
	}

	g.State.mu.Lock()
	defer g.State.mu.Unlock()
	cutoff := now.Add(-30 * time.Minute)
	for k, existing := range g.State.edgeTasks {
		if (existing.Completed || existing.Cancelled || existing.Failed) && existing.LastBeat.Before(cutoff) {
			if existing.IdempotencyKey != "" {
				delete(g.State.edgeTaskByIdem, existing.TenantID+"|"+existing.IdempotencyKey)
			}
			delete(g.State.edgeTasks, k)
		}
	}
	if idemKey != "" {
		if existingID, ok := g.State.edgeTaskByIdem[tenantID+"|"+idemKey]; ok {
			if _, stillExists := g.State.edgeTasks[existingID]; stillExists {
				return existingID, nil
			}
		}
	}
	g.State.edgeTasks[rawTokenID] = &queuedEdgeTask{
		TenantID:         tenantID,
		EdgeZone:         edgeZone,
		AgentExecutionID: agentExecID,
		RawTokenID:       rawTokenID,
		MutationClass:    mutClass,
		IdempotencyKey:   idemKey,
		LeaseEpoch:       0,
		Envelope:         cloned,
		LastBeat:         now,
	}
	if idemKey != "" {
		g.State.edgeTaskByIdem[tenantID+"|"+idemKey] = rawTokenID
	}
	return rawTokenID, nil
}

func (g *EdgeGatewayServer) PollEdgeTask(ctx context.Context, _ *connect.Request[v1.PollEdgeTaskRequest]) (*connect.Response[v1.PollEdgeTaskResponse], error) {
	tenantID, spiffeZone, err := g.resolveActiveSpiffeTenant(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()

	if g.State.PGStore != nil {
		env, lapsedSignals, hasTask, pErr := g.State.PGStore.PollNextEdgeTaskWithEpochSealer(
			ctx,
			g.edgeSystemSession(tenantID),
			tenantID,
			spiffeZone,
			now,
			DefaultEdgeTaskLeaseDuration,
			func(rawTokenID string, leaseEpoch uint64) ([]byte, error) {
				return g.State.EdgeSealer.SealWithEpochAt(tenantID, spiffeZone, []byte(rawTokenID), leaseEpoch, now)
			},
		)
		if g.State.Temporal != nil {
			for _, ls := range lapsedSignals {
				_ = g.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
					DispatchKind: "signal_edge",
					TenantID:     tenantID,
					WorkflowID:   ls.WorkflowID,
					RunID:        "",
					SignalName:   temporal.SignalEdgeTaskCompleted,
					EdgeSignal: &temporal.EdgeCompletionSignalPayload{
						TenantID:         tenantID,
						AgentExecutionID: ls.AgentExecutionID,
						EdgeZone:         spiffeZone,
						RawTaskTokenID:   ls.RawTaskTokenID,
						MCPToolName:      ls.MCPToolName,
						Succeeded:        false,
						Status:           "LEASE_EXPIRED_UNKNOWN_OUTCOME",
						ErrorMessage:     "mutating edge task heartbeat lease expired; halted without re-leasing to prevent duplicate execution",
					},
				})
			}
		}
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
	var lapsedDispatches []temporal.WALDispatchEnvelope
	var leasedCopy *v1.EdgeTaskEnvelope

	for _, task := range g.State.edgeTasks {
		if task.Completed || task.Cancelled || task.Failed {
			continue
		}
		if task.TenantID != tenantID || task.EdgeZone != spiffeZone {
			continue
		}
		if task.Envelope.ExpireExecutionAt != nil && now.After(task.Envelope.ExpireExecutionAt.AsTime()) {
			task.Cancelled = true
			continue
		}
		if !task.LeasedUntil.IsZero() && now.Before(task.LeasedUntil) {
			continue
		}
		// At-most-once mutating lease safety (`M3H-Q9`):
		if !task.LeasedUntil.IsZero() && now.After(task.LeasedUntil) && task.MutationClass != "read_only" {
			task.Failed = true
			task.LastBeat = now
			if task.AgentExecutionID != "" {
				if ex, ok := g.State.agentExecs[task.AgentExecutionID]; ok && ex.TenantId == tenantID {
					ex.Status = "FAILED"
					ex.CompletedAt = timestamppb.New(now)
					g.State.notifyTraceUpdatedLocked()
					if wfID := strings.TrimSpace(ex.TemporalWorkflowId); wfID != "" {
						lapsedDispatches = append(lapsedDispatches, temporal.WALDispatchEnvelope{
							DispatchKind: "signal_edge",
							TenantID:     tenantID,
							WorkflowID:   wfID,
							RunID:        "",
							SignalName:   temporal.SignalEdgeTaskCompleted,
							EdgeSignal: &temporal.EdgeCompletionSignalPayload{
								TenantID:         tenantID,
								AgentExecutionID: task.AgentExecutionID,
								EdgeZone:         spiffeZone,
								RawTaskTokenID:   task.RawTokenID,
								MCPToolName:      task.Envelope.McpToolName,
								Succeeded:        false,
								Status:           "LEASE_EXPIRED_UNKNOWN_OUTCOME",
								ErrorMessage:     "mutating edge task heartbeat lease expired; halted without re-leasing to prevent duplicate execution",
							},
						})
					}
				}
			}
			continue
		}
		if leasedCopy == nil {
			task.LeaseEpoch++
			sealed, sErr := g.State.EdgeSealer.SealWithEpochAt(tenantID, spiffeZone, []byte(task.RawTokenID), task.LeaseEpoch, now)
			if sErr != nil {
				g.State.mu.Unlock()
				return nil, connect.NewError(connect.CodeInternal, sErr)
			}
			task.Envelope.AeadSealedTaskToken = sealed
			task.LastBeat = now
			task.LeasedUntil = now.Add(DefaultEdgeTaskLeaseDuration)
			leasedCopy = proto.Clone(task.Envelope).(*v1.EdgeTaskEnvelope)
		}
	}
	g.State.mu.Unlock()

	if g.State.Temporal != nil {
		for _, env := range lapsedDispatches {
			_ = g.State.Temporal.DispatchNow(ctx, env)
		}
	}
	if leasedCopy != nil {
		return connect.NewResponse(&v1.PollEdgeTaskResponse{
			HasTask: true,
			Task:    leasedCopy,
		}), nil
	}
	return connect.NewResponse(&v1.PollEdgeTaskResponse{HasTask: false}), nil
}

func (g *EdgeGatewayServer) HeartbeatEdgeTask(ctx context.Context, req *connect.Request[v1.HeartbeatEdgeTaskRequest]) (*connect.Response[v1.HeartbeatEdgeTaskResponse], error) {
	tenantID, spiffeZone, err := g.resolveActiveSpiffeTenant(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	opened, err := g.State.EdgeSealer.OpenAt(tenantID, spiffeZone, req.Msg.AeadSealedTaskToken, now, crypto.DefaultEdgeTokenMaxAge)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("edge task token rejected: %w", err))
	}

	if g.State.PGStore != nil {
		found, cancelled, hErr := g.State.PGStore.HeartbeatEdgeTaskWithEpoch(ctx, g.edgeSystemSession(tenantID), tenantID, string(opened.RawTemporalToken), opened.LeaseEpoch, now, DefaultEdgeTaskLeaseDuration)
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
	staleEpoch := opened.LeaseEpoch > 0 && task.LeaseEpoch != opened.LeaseEpoch
	if !task.Completed && !task.Cancelled && !task.Failed && !staleEpoch {
		task.LastBeat = now
		task.LeasedUntil = now.Add(DefaultEdgeTaskLeaseDuration)
	}
	return connect.NewResponse(&v1.HeartbeatEdgeTaskResponse{
		CancelRequested: task.Cancelled || task.Failed || staleEpoch,
	}), nil
}

func normalizeEdgeResultStatusLabel(st v1.EdgeTaskResultStatus) (bool, string) {
	switch st {
	case v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_SUCCEEDED:
		return true, "SUCCEEDED"
	case v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_PRECONDITION_FAILED_STALE:
		return false, "PRECONDITION_FAILED_STALE"
	case v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_CANCELLED:
		return false, "CANCELLED"
	case v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_RETRYABLE_ERROR:
		return false, "RETRYABLE_ERROR"
	case v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_NON_RETRYABLE_ERROR:
		return false, "NON_RETRYABLE_ERROR"
	default:
		return false, "FAILED"
	}
}

func (g *EdgeGatewayServer) CompleteEdgeTask(ctx context.Context, req *connect.Request[v1.CompleteEdgeTaskRequest]) (*connect.Response[v1.CompleteEdgeTaskResponse], error) {
	tenantID, spiffeZone, err := g.resolveActiveSpiffeTenant(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	opened, err := g.State.EdgeSealer.OpenAt(tenantID, spiffeZone, req.Msg.AeadSealedTaskToken, now, crypto.DefaultEdgeTokenMaxAge)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("edge task token rejected: %w", err))
	}
	rawTok := string(opened.RawTemporalToken)
	succeeded, statusLabel := normalizeEdgeResultStatusLabel(req.Msg.Status)

	if g.State.PGStore != nil {
		edgeCaller := CallerPrincipal{
			SubjectID:     id.CanonicalOrV5("actor", "edge-"+spiffeZone),
			Role:          "agent_worker",
			BoundTenantID: tenantID,
		}
		auditIn := g.State.BuildAuditInput(tenantID, edgeCaller, "edge_task.completed", "openmsp://edge_task/"+rawTok, map[string]any{
			"edge_zone":   spiffeZone,
			"status":      statusLabel,
			"lease_epoch": opened.LeaseEpoch,
		})
		wfID, _, agentExecID, toolName, cErr := g.State.PGStore.CompleteEdgeTaskWithEpoch(
			ctx,
			g.edgeSystemSession(tenantID),
			tenantID,
			spiffeZone,
			rawTok,
			opened.LeaseEpoch,
			succeeded,
			statusLabel,
			string(req.Msg.OutputSummary),
			req.Msg.ErrorMessage,
			now,
			&auditIn,
		)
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
		if wfID != "" && g.State.Temporal != nil {
			_ = g.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
				DispatchKind: "signal_edge",
				TenantID:     tenantID,
				WorkflowID:   wfID,
				RunID:        "",
				SignalName:   temporal.SignalEdgeTaskCompleted,
				EdgeSignal: &temporal.EdgeCompletionSignalPayload{
					TenantID:         tenantID,
					AgentExecutionID: agentExecID,
					EdgeZone:         spiffeZone,
					RawTaskTokenID:   rawTok,
					MCPToolName:      toolName,
					Succeeded:        succeeded,
					Status:           statusLabel,
					OutputSummary:    string(req.Msg.OutputSummary),
					ErrorMessage:     req.Msg.ErrorMessage,
				},
			})
		}
		return connect.NewResponse(&v1.CompleteEdgeTaskResponse{}), nil
	}

	g.State.mu.Lock()
	task, ok := g.State.edgeTasks[rawTok]
	if !ok {
		g.State.mu.Unlock()
		return nil, connect.NewError(connect.CodeNotFound, errors.New("edge task not found"))
	}
	if task.Completed {
		g.State.mu.Unlock()
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("edge task already completed"))
	}
	if opened.LeaseEpoch > 0 && task.LeaseEpoch != opened.LeaseEpoch {
		g.State.mu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("edge task lease_epoch fenced (stale worker attempt)"))
	}
	if task.Cancelled || task.Failed || (task.Envelope.ExpireExecutionAt != nil && now.After(task.Envelope.ExpireExecutionAt.AsTime())) {
		g.State.mu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("edge task was cancelled or expired"))
	}

	task.Completed = true
	task.LastBeat = now

	var memWfID string
	if task.AgentExecutionID != "" {
		if ex, ok := g.State.agentExecs[task.AgentExecutionID]; ok && ex.TenantId == tenantID {
			memWfID = strings.TrimSpace(ex.TemporalWorkflowId)
			tsNow := timestamppb.New(now)
			nextIdx := int64(len(g.State.agentTraces[ex.Id]) + 1)
			detailBytes, _ := json.Marshal(map[string]string{"plane": "EDGE_MTLS", "status": statusLabel})
			if succeeded {
				ex.Status = "COMPLETED_REMEDIATED"
				ex.CompletedAt = tsNow
				g.State.agentTraces[ex.Id] = append(g.State.agentTraces[ex.Id], &v1.AgentTraceFrame{
					StepIndex:           nextIdx,
					Phase:               v1.TracePhase_TRACE_PHASE_COMPLETE,
					Summary:             fmt.Sprintf("Edge Worker (`%s`) completed `%s`: %s", spiffeZone, task.Envelope.McpToolName, string(req.Msg.OutputSummary)),
					TokenizedDetailJson: string(detailBytes),
					Timestamp:           tsNow,
				})
			} else {
				ex.Status = "FAILED"
				ex.CompletedAt = tsNow
				g.State.agentTraces[ex.Id] = append(g.State.agentTraces[ex.Id], &v1.AgentTraceFrame{
					StepIndex:           nextIdx,
					Phase:               v1.TracePhase_TRACE_PHASE_ERROR,
					Summary:             fmt.Sprintf("Edge Worker (`%s`) reported `%s` failure (%s): %s", spiffeZone, task.Envelope.McpToolName, statusLabel, req.Msg.ErrorMessage),
					TokenizedDetailJson: string(detailBytes),
					Timestamp:           tsNow,
				})
			}
			g.State.notifyTraceUpdatedLocked()
		}
	}

	g.State.appendAuditLocked(tenantID, CallerPrincipal{SubjectID: id.CanonicalOrV5("actor", "edge-"+spiffeZone), Role: "agent_worker", BoundTenantID: tenantID}, "edge_task.completed", "openmsp://edge_task/"+task.RawTokenID, map[string]any{
		"status":      task.Envelope.McpToolName + ":" + statusLabel,
		"lease_epoch": opened.LeaseEpoch,
	})
	toolName := task.Envelope.McpToolName
	execIDCopy := task.AgentExecutionID
	rawTokCopy := task.RawTokenID
	g.State.mu.Unlock()

	if memWfID != "" && g.State.Temporal != nil {
		_ = g.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
			DispatchKind: "signal_edge",
			TenantID:     tenantID,
			WorkflowID:   memWfID,
			RunID:        "",
			SignalName:   temporal.SignalEdgeTaskCompleted,
			EdgeSignal: &temporal.EdgeCompletionSignalPayload{
				TenantID:         tenantID,
				AgentExecutionID: execIDCopy,
				EdgeZone:         spiffeZone,
				RawTaskTokenID:   rawTokCopy,
				MCPToolName:      toolName,
				Succeeded:        succeeded,
				Status:           statusLabel,
				OutputSummary:    string(req.Msg.OutputSummary),
				ErrorMessage:     req.Msg.ErrorMessage,
			},
		})
	}
	return connect.NewResponse(&v1.CompleteEdgeTaskResponse{}), nil
}

func (g *EdgeGatewayServer) StreamEdgeAssertions(ctx context.Context, stream *connect.ClientStream[v1.StreamEdgeAssertionsRequest]) (*connect.Response[v1.StreamEdgeAssertionsResponse], error) {
	tenantID, spiffeZone, err := g.resolveActiveSpiffeTenant(ctx)
	if err != nil {
		return nil, err
	}
	edgeCaller := CallerPrincipal{
		SubjectID:     id.CanonicalOrV5("actor", "edge-"+spiffeZone),
		Role:          "agent_worker",
		BoundTenantID: tenantID,
	}

	totalAccepted := 0
	chunksReceived := 0
	var lastChunk int32
	for stream.Receive() {
		chunksReceived++
		if chunksReceived > MaxEdgeAssertionStreamChunks {
			return nil, connect.NewError(connect.CodeResourceExhausted, fmt.Errorf("StreamEdgeAssertions exceeded maximum chunk limit (%d)", MaxEdgeAssertionStreamChunks))
		}
		chunk := stream.Msg()
		if totalAccepted+len(chunk.Assertions) > MaxEdgeAssertionsPerStream {
			return nil, connect.NewError(connect.CodeResourceExhausted, fmt.Errorf("StreamEdgeAssertions exceeded maximum assertion count (%d)", MaxEdgeAssertionsPerStream))
		}
		cb, cbErr := g.lookupEdgeConnectorBinding(ctx, tenantID, chunk.ConnectorBindingId)
		if cbErr != nil || cb == nil || !cb.Enabled || cb.TenantId != tenantID || cb.ExecutionPlane != "EDGE_MTLS" || (cb.EdgeZone != "" && cb.EdgeZone != spiffeZone) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("connector_binding_id does not belong to caller SPIFFE (tenant_id, edge_zone)"))
		}
		if strings.TrimSpace(cb.ConnectorType) == "cloud.kubernetes" && !g.State.Drivers.K8sConnectorEnabled {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes connector is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)"))
		}
		resp, idErr := runIdempotent(ctx, g.State, edgeCaller, tenantID, "/openmsp.v1.EdgeGatewayService/StreamEdgeAssertions", chunk.IdempotencyKey, chunk, func(ctx context.Context) (*v1.StreamEdgeAssertionsResponse, error) {
			accepted, applyErr := g.cp.applyProtoAssertionsContext(ctx, tenantID, cb.ConnectorType, int(cb.MaxSourcePrio), false, chunk.Assertions)
			if applyErr != nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, applyErr)
			}
			return &v1.StreamEdgeAssertionsResponse{
				TotalAccepted:       int32(accepted),
				LastAckedChunkIndex: chunk.ChunkIndex,
			}, nil
		})
		if idErr != nil {
			return nil, idErr
		}
		totalAccepted += int(resp.Msg.TotalAccepted)
		lastChunk = chunk.ChunkIndex
	}
	if err := stream.Err(); err != nil {
		return nil, err
	}
	seq := g.State.jetstreamSeq.Load()
	return connect.NewResponse(&v1.StreamEdgeAssertionsResponse{
		TotalAccepted:       int32(totalAccepted),
		LastAckedChunkIndex: lastChunk,
		LatestJetstreamSeq:  seq,
	}), nil
}
