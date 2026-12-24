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
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/telemetry"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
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

func (g *EdgeGatewayServer) EnqueueEdgeTask(ctx context.Context, tenantID, edgeZone, agentExecID string, env *v1.EdgeTaskEnvelope) (string, error) {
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

	cb, cbErr := g.State.operationalBinding(ctx, tenantID, env.ConnectorBindingId)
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
	if cb.EdgeZone == "" || cb.EdgeZone != edgeZone {
		return "", fmt.Errorf("connector binding edge_zone %q does not match requested edge_zone %q", cb.EdgeZone, edgeZone)
	}

	cloned := proto.Clone(env).(*v1.EdgeTaskEnvelope)
	if err := bindEdgeTask(cloned, cb); err != nil {
		return "", err
	}
	now := time.Now().UTC()
	cloned.IdempotencyKey = strings.TrimSpace(cloned.IdempotencyKey)
	if cloned.ExpireExecutionAt == nil {
		cloned.ExpireExecutionAt = timestamppb.New(now.Add(execution.EdgeTaskTTL))
	}
	task := execution.EdgeTask{TenantID: tenantID, EdgeZone: edgeZone, AgentExecutionID: agentExecID, RawTokenID: id.NewV7(), MutationClass: ClassifyRegisteredMCPTool(env.McpToolName), Envelope: cloned}
	if err := task.Validate(now); err != nil {
		return "", err
	}
	if task.MutationClass != "read_only" {
		if env.ActionCapabilityToken == "" {
			return "", errors.New("mutating edge task requires a single-use action_capability_token")
		}
		_, jcsSHA, err := audit.CanonicalizeJCS(json.RawMessage(env.ToolInputJson))
		if err != nil {
			return "", fmt.Errorf("canonicalize edge tool_input_json: %w", err)
		}
		claims, err := g.State.ConsumeCapabilityIdempotentContext(ctx, tenantID, agentExecID, cb.Id, env.ActionCapabilityToken, env.McpToolName, jcsSHA, now)
		if err != nil {
			return "", fmt.Errorf("verify edge capability token: %w", err)
		}
		if claims.ConnectorBindingVersion != cb.Version {
			return "", execution.ErrStaleOperation
		}
		task.RawTokenID = grantedEdgeTaskID(tenantID, claims.JTI)
		if expires := time.Unix(claims.ExpiresAtUnix, 0); expires.Before(cloned.ExpireExecutionAt.AsTime()) {
			cloned.ExpireExecutionAt = timestamppb.New(expires)
		}
	}
	return g.State.enqueueEdgeTask(ctx, task, g.edgeSystemSession(tenantID))
}

func (g *EdgeGatewayServer) PollEdgeTask(ctx context.Context, _ *connect.Request[v1.PollEdgeTaskRequest]) (*connect.Response[v1.PollEdgeTaskResponse], error) {
	tenant, zone, err := g.resolveActiveSpiffeTenant(ctx)
	if err != nil {
		return nil, err
	}
	task, err := g.State.pollEdgeTask(ctx, tenant, zone, g.edgeSystemSession(tenant), func(rawID string, epoch uint64) ([]byte, error) {
		return g.State.EdgeSealer.SealWithEpochAt(tenant, zone, []byte(rawID), epoch, time.Now().UTC())
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.PollEdgeTaskResponse{HasTask: task != nil, Task: task}), nil
}

func (g *EdgeGatewayServer) openAttempt(ctx context.Context, token []byte) (crypto.SealedEdgeTaskPayload, error) {
	tenant, zone, err := g.resolveActiveSpiffeTenant(ctx)
	if err != nil {
		return crypto.SealedEdgeTaskPayload{}, err
	}
	opened, err := g.State.EdgeSealer.OpenAt(tenant, zone, token, time.Now().UTC(), crypto.DefaultEdgeTokenMaxAge)
	if err != nil {
		return crypto.SealedEdgeTaskPayload{}, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("edge task token rejected: %w", err))
	}
	return opened, nil
}

func edgeTaskError(err error) error {
	code := connect.CodeInternal
	switch {
	case errors.Is(err, execution.ErrEdgeNotFound):
		code = connect.CodeNotFound
	case errors.Is(err, execution.ErrEdgeCompleted):
		code = connect.CodeAlreadyExists
	case errors.Is(err, execution.ErrEdgeInactive):
		code = connect.CodeFailedPrecondition
	}
	return connect.NewError(code, err)
}

func (g *EdgeGatewayServer) HeartbeatEdgeTask(ctx context.Context, req *connect.Request[v1.HeartbeatEdgeTaskRequest]) (*connect.Response[v1.HeartbeatEdgeTaskResponse], error) {
	a, err := g.openAttempt(ctx, req.Msg.AeadSealedTaskToken)
	if err != nil {
		return nil, err
	}
	until, err := g.State.renewEdgeLease(ctx, g.edgeSystemSession(a.TenantID), a.TenantID, a.EdgeZone, string(a.RawTemporalToken), a.LeaseEpoch)
	if err != nil {
		return nil, edgeTaskError(err)
	}
	res := &v1.HeartbeatEdgeTaskResponse{CancelRequested: until.IsZero()}
	if !until.IsZero() {
		res.LeasedUntil = timestamppb.New(until)
	}
	return connect.NewResponse(res), nil
}

func (g *EdgeGatewayServer) CompleteEdgeTask(ctx context.Context, req *connect.Request[v1.CompleteEdgeTaskRequest]) (*connect.Response[v1.CompleteEdgeTaskResponse], error) {
	a, err := g.openAttempt(ctx, req.Msg.AeadSealedTaskToken)
	if err != nil {
		return nil, err
	}
	result, err := execution.ParseEdgeResult(req.Msg)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := g.State.completeEdgeTask(ctx, g.edgeSystemSession(a.TenantID), a.TenantID, a.EdgeZone, string(a.RawTemporalToken), a.LeaseEpoch, result); err != nil {
		return nil, edgeTaskError(err)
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
		cb, cbErr := g.State.operationalBinding(ctx, tenantID, chunk.ConnectorBindingId)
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
