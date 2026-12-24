package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/telemetry"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const approvalCapabilityAADPrefix = "approval:cap:v1|"

func approvalCapabilityAAD(tenantID, approvalID string) []byte {
	return []byte(approvalCapabilityAADPrefix + tenantID + "|" + approvalID)
}

// InternalWorkerServer runs on a dedicated east-west SPIFFE mTLS 1.3 listener (`:8443`)
// verifying `spiffe://<trust_domain>/ns/<namespace>/sa/openmsp-worker-ts` (`M3H-Q1`).
// In `production-ha`, `/internal/v1/*` is mounted ONLY on `:8443` and unmounted from `:8080`.
type InternalWorkerServer struct {
	State *State
	cp    *ControlPlaneServer
}

func NewInternalWorkerServer(state *State, cp *ControlPlaneServer) *InternalWorkerServer {
	if cp == nil {
		cp = NewControlPlaneServer(state)
	}
	return &InternalWorkerServer{State: state, cp: cp}
}

func (w *InternalWorkerServer) Handler() http.Handler {
	mux := http.NewServeMux()
	opts := []connect.HandlerOption{connect.WithReadMaxBytes(1 << 20)}
	mount := func(path string, h http.Handler) {
		mux.Handle(path, h)
	}
	mount(openmspv1connect.NewPartyServiceHandler(w.cp, opts...))
	mount(openmspv1connect.NewTopologyServiceHandler(w.cp, opts...))
	mount(openmspv1connect.NewOperationsServiceHandler(w.cp, opts...))
	mount(openmspv1connect.NewCatalogServiceHandler(w.cp, opts...))
	mount(openmspv1connect.NewIntelligenceServiceHandler(w.cp, opts...))
	mount(openmspv1connect.NewSyncServiceHandler(w.cp, opts...))
	mount(openmspv1connect.NewConnectorServiceHandler(w.cp, opts...))
	mount(openmspv1connect.NewEventHubServiceHandler(w.cp, opts...))
	mount(openmspv1connect.NewAuditServiceHandler(w.cp, opts...))

	w.cp.mountInternalWorkerEndpoints(mux)
	mux.HandleFunc("/readyz", func(rw http.ResponseWriter, _ *http.Request) {
		writeTMFJSON(rw, http.StatusOK, map[string]any{
			"status": "ready",
			"plane":  "internal-worker-spiffe-mtls13",
		})
	})

	return telemetry.Default().WrapHTTPHandler("internal_worker", http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		allowDevCN := w.State != nil && w.State.Config.Profile == "k3d-dev"
		if _, err := crypto.ExtractInternalWorkerSpiffeFromTLSWithProfile(r.TLS, w.State.Config.Domain, "openmsp-worker-ts", allowDevCN); err != nil {
			writeTMFError(rw, http.StatusUnauthorized, "401", "SPIFFE X.509 mTLS 1.3 worker SVID (sa/openmsp-worker-ts) required on :8443")
			return
		}
		ctx := WithInternalWorkerCaller(r.Context(), CallerPrincipal{
			SubjectID: id.DemoActorAgentID,
			Role:      "system_temporal_worker",
		})
		mux.ServeHTTP(rw, r.WithContext(ctx))
	}))
}

func (s *ControlPlaneServer) authenticateInternalWorker(r *http.Request, targetTenantID string) (CallerPrincipal, string, int, error) {
	caller, err := s.State.AuthenticateRequest(r.Context(), r.Header)
	if err != nil {
		return CallerPrincipal{}, "", http.StatusUnauthorized, errors.New("valid machine worker identity (SPIFFE mTLS or Bearer JWT) required")
	}
	// M3H-Q1: Ban ALL human roles (`msp_operator`, `msp_lead`, `client_*`, `compliance_auditor`) from `/internal/v1/*`!
	if !caller.IsWorker() {
		return CallerPrincipal{}, "", http.StatusForbidden, errors.New("human roles are forbidden on /internal/v1/*; machine worker identity (system_temporal_worker or agent_worker) required")
	}
	resolvedTenant := s.State.ResolveTenantIDContext(r.Context(), strings.TrimSpace(targetTenantID))
	if resolvedTenant == "" || !id.IsUUID(resolvedTenant) {
		return CallerPrincipal{}, "", http.StatusBadRequest, errors.New("valid tenant_id is required")
	}
	if caller.BoundTenantID != "" {
		boundResolved := s.State.ResolveTenantIDContext(r.Context(), caller.BoundTenantID)
		if boundResolved != resolvedTenant {
			return CallerPrincipal{}, "", http.StatusForbidden, errors.New("worker JWT is bound to a different tenant_id")
		}
	}
	tenant, exists, lErr := s.State.LookupTenantInternal(r.Context(), resolvedTenant)
	if lErr != nil {
		return CallerPrincipal{}, "", http.StatusInternalServerError, lErr
	}
	if !exists || tenant == nil {
		return CallerPrincipal{}, "", http.StatusNotFound, errors.New("tenant not found")
	}
	if tenant.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		return CallerPrincipal{}, "", http.StatusGone, kms.ErrKeyShredded
	}
	if tenant.Status == v1.TenantStatus_TENANT_STATUS_SUSPENDED {
		return CallerPrincipal{}, "", http.StatusForbidden, errors.New("tenant is suspended")
	}
	if authzErr := s.State.CheckPermissionContext(r.Context(), caller, tenant.Id, PermAgentExecution, false); authzErr != nil {
		if connect.CodeOf(authzErr) == connect.CodeUnavailable {
			return CallerPrincipal{}, "", http.StatusServiceUnavailable, authzErr
		}
		return CallerPrincipal{}, "", http.StatusForbidden, authzErr
	}
	return caller, tenant.Id, http.StatusOK, nil
}

func isTerminalAgentExecutionStatus(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "CANCELLED", "CANCELLED_BY_OPERATOR", "DENIED_BY_POLICY",
		"REJECTED_BY_QUORUM", "APPROVAL_REJECTED", "APPROVAL_EXPIRED",
		"OBSERVED_NO_ACTION", "COMPLETED", "FAILED", "REMEDIATED":
		return true
	default:
		return false
	}
}

func (s *ControlPlaneServer) verifyActiveWorkerExecution(ctx context.Context, tenantID, agentExecID string) error {
	execID := strings.TrimSpace(agentExecID)
	if execID == "" || !id.IsUUID(execID) {
		return errors.New("canonical agent_execution_id UUID is required")
	}
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		ex, err := s.State.PGStore.GetAgentExecution(ctx, postgres.SessionContext{
			ScopeMode:           "system_projector",
			ProviderID:          provID,
			AuthorizedTenantIDs: []string{tenantID},
			WriteTenantID:       tenantID,
		}, tenantID, execID)
		if err != nil || ex == nil || ex.TenantId != tenantID {
			return errors.New("agent_execution_id not found for tenant")
		}
		if isTerminalAgentExecutionStatus(ex.Status) {
			return fmt.Errorf("agent_execution_id %q is in terminal state %s", execID, ex.Status)
		}
		return nil
	}
	s.State.mu.RLock()
	ex, ok := s.State.agentExecs[execID]
	var status, exTenant string
	if ok && ex != nil {
		status = ex.Status
		exTenant = ex.TenantId
	}
	s.State.mu.RUnlock()
	if !ok || exTenant != tenantID {
		return errors.New("agent_execution_id not found for tenant")
	}
	if isTerminalAgentExecutionStatus(status) {
		return fmt.Errorf("agent_execution_id %q is in terminal state %s", execID, status)
	}
	return nil
}

func (s *ControlPlaneServer) lookupInternalConnectorBinding(ctx context.Context, tenantID, connectorID string) (*v1.ConnectorBinding, error) {
	cid := strings.TrimSpace(connectorID)
	if cid == "" || !id.IsUUID(cid) {
		return nil, errors.New("canonical connector_binding_id UUID is required")
	}
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		return s.State.PGStore.GetConnectorBinding(ctx, postgres.SessionContext{
			ScopeMode:           "system_projector",
			ProviderID:          provID,
			AuthorizedTenantIDs: []string{tenantID},
			WriteTenantID:       tenantID,
		}, tenantID, cid)
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	cb := s.State.connectors[cid]
	if cb == nil || cb.TenantId != tenantID {
		return nil, errors.New("connector binding not found")
	}
	return proto.Clone(cb).(*v1.ConnectorBinding), nil
}

func (s *ControlPlaneServer) mountTemporalAndCodecEndpoints(mux *http.ServeMux) {
	// Outside explicit `k3d-dev`, `/internal/v1/*` is served EXCLUSIVELY on `:8443` (`InternalWorkerServer`).
	if s.State.Config.Profile == "k3d-dev" {
		s.mountInternalWorkerEndpoints(mux)
	}
	s.mountRemoteCodecEndpoints(mux)
}

func (s *ControlPlaneServer) mountRemoteCodecEndpoints(mux *http.ServeMux) {
	mux.HandleFunc("/codec/decode", func(w http.ResponseWriter, r *http.Request) {
		s.handleTemporalRemoteCodec(w, r, false)
	})
	mux.HandleFunc("/codec/encode", func(w http.ResponseWriter, r *http.Request) {
		s.handleTemporalRemoteCodec(w, r, true)
	})
}

func (s *ControlPlaneServer) mountInternalWorkerEndpoints(mux *http.ServeMux) {
	// 1. Least-Privilege Domain-Separated 32-Byte Temporal DEK Wrap (`AAD = temporal:payload:v1|<tenant_id>`)
	mux.HandleFunc("/internal/v1/kms/temporal-dek/wrap", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<18)
		var req struct {
			TenantID  string `json:"tenant_id"`
			DEKBase64 string `json:"dek_base64"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeTMFError(w, http.StatusBadRequest, "400", "invalid JSON request")
			return
		}
		_, tenantID, code, authErr := s.authenticateInternalWorker(r, req.TenantID)
		if authErr != nil {
			writeTMFError(w, code, fmt.Sprintf("%d", code), authErr.Error())
			return
		}
		rawDEK, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(req.DEKBase64))
		if decErr != nil || len(rawDEK) != temporal.TemporalDEKSize {
			writeTMFError(w, http.StatusBadRequest, "400", "dek_base64 must decode to exactly 32 bytes")
			return
		}
		defer func() {
			for i := range rawDEK {
				rawDEK[i] = 0
			}
		}()

		wrapped, wErr := temporal.WrapTemporalDEK(r.Context(), s.State.KMS, tenantID, rawDEK)
		if wErr != nil {
			if errors.Is(wErr, kms.ErrKeyShredded) {
				writeTMFError(w, http.StatusGone, "410", wErr.Error())
				return
			}
			writeTMFError(w, http.StatusForbidden, "403", wErr.Error())
			return
		}
		writeTMFJSON(w, http.StatusOK, map[string]any{
			"tenant_id":   tenantID,
			"wrapped_dek": wrapped,
		})
	})

	// 2. Least-Privilege Domain-Separated 32-Byte Temporal DEK Unwrap (`AAD = temporal:payload:v1|<tenant_id>`)
	mux.HandleFunc("/internal/v1/kms/temporal-dek/unwrap", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<18)
		var req struct {
			TenantID   string `json:"tenant_id"`
			WrappedDEK string `json:"wrapped_dek"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeTMFError(w, http.StatusBadRequest, "400", "invalid JSON request")
			return
		}
		_, tenantID, code, authErr := s.authenticateInternalWorker(r, req.TenantID)
		if authErr != nil {
			writeTMFError(w, code, fmt.Sprintf("%d", code), authErr.Error())
			return
		}
		rawDEK, uErr := temporal.UnwrapTemporalDEK(r.Context(), s.State.KMS, tenantID, req.WrappedDEK)
		if uErr != nil {
			if errors.Is(uErr, kms.ErrKeyShredded) {
				writeTMFError(w, http.StatusGone, "410", uErr.Error())
				return
			}
			writeTMFError(w, http.StatusForbidden, "403", uErr.Error())
			return
		}
		b64 := base64.StdEncoding.EncodeToString(rawDEK)
		for i := range rawDEK {
			rawDEK[i] = 0
		}
		writeTMFJSON(w, http.StatusOK, map[string]any{
			"tenant_id":  tenantID,
			"dek_base64": b64,
		})
	})

	// 3. Authenticated Worker -> EdgeTask Queue Enqueue (for ALLOW_AUTO & read_only EDGE_MTLS connectors)
	mux.HandleFunc("/internal/v1/edge/enqueue", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var req struct {
			TenantID                      string `json:"tenant_id"`
			EdgeZone                      string `json:"edge_zone"`
			AgentExecutionID              string `json:"agent_execution_id"`
			IdempotencyKey                string `json:"idempotency_key"`
			ConnectorBindingID            string `json:"connector_binding_id"`
			MCPToolName                   string `json:"mcp_tool_name"`
			SecretRefURI                  string `json:"secret_ref_uri"`
			ToolInputJSON                 string `json:"tool_input_json"`
			ActionCapabilityToken         string `json:"action_capability_token"`
			ExpectedTargetPreconditionRev string `json:"expected_target_precondition_revision"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeTMFError(w, http.StatusBadRequest, "400", "invalid JSON request")
			return
		}
		_, tenantID, code, authErr := s.authenticateInternalWorker(r, req.TenantID)
		if authErr != nil {
			writeTMFError(w, code, fmt.Sprintf("%d", code), authErr.Error())
			return
		}
		edgeZone := strings.TrimSpace(req.EdgeZone)
		if edgeZone == "" {
			writeTMFError(w, http.StatusBadRequest, "400", "edge_zone is required")
			return
		}
		if err := s.verifyActiveWorkerExecution(r.Context(), tenantID, req.AgentExecutionID); err != nil {
			writeTMFError(w, http.StatusForbidden, "403", err.Error())
			return
		}
		rawTaskID := id.NewV7()
		effectiveTaskID, eErr := s.edgeDispatcher().EnqueueEdgeTaskIdempotentContext(r.Context(), tenantID, edgeZone, strings.TrimSpace(req.AgentExecutionID), rawTaskID, &v1.EdgeTaskEnvelope{
			IdempotencyKey:                     firstNonEmptyString(req.IdempotencyKey, "auto-edge-"+rawTaskID),
			ActionCapabilityToken:              strings.TrimSpace(req.ActionCapabilityToken),
			ConnectorBindingId:                 strings.TrimSpace(req.ConnectorBindingID),
			McpToolName:                        strings.TrimSpace(req.MCPToolName),
			ToolInputJson:                      req.ToolInputJSON,
			ExpectedTargetPreconditionRevision: strings.TrimSpace(req.ExpectedTargetPreconditionRev),
			ExpireExecutionAt:                  timestamppb.New(time.Now().UTC().Add(DefaultEdgeTaskMaxTTL)),
		})
		if eErr != nil {
			writeTMFError(w, http.StatusForbidden, "403", eErr.Error())
			return
		}
		writeTMFJSON(w, http.StatusOK, map[string]any{
			"tenant_id":    tenantID,
			"edge_zone":    edgeZone,
			"edge_task_id": effectiveTaskID,
		})
	})

	// 4. Least-Privilege Worker OpenBao KV v2 Tenant Secret Lease (`M3H-Q1`):
	// Requires `(tenant_id, connector_binding_id, agent_execution_id)`, loads `cb.SecretRefUri`
	// from DB/RAM (`Enabled && ExecutionPlane == "CONTROL_PLANE"`), and checks SpiceDB
	// `connector_binding#acquire_activity_lease` before reading OpenBao KV v2!
	mux.HandleFunc("/internal/v1/kms/openbao-secret/lease", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		var req struct {
			TenantID           string `json:"tenant_id"`
			ConnectorBindingID string `json:"connector_binding_id"`
			AgentExecutionID   string `json:"agent_execution_id"`
			SecretRefURI       string `json:"secret_ref_uri"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeTMFError(w, http.StatusBadRequest, "400", "invalid JSON request")
			return
		}
		caller, tenantID, code, authErr := s.authenticateInternalWorker(r, req.TenantID)
		if authErr != nil {
			writeTMFError(w, code, fmt.Sprintf("%d", code), authErr.Error())
			return
		}
		if strings.TrimSpace(req.ConnectorBindingID) == "" || strings.TrimSpace(req.AgentExecutionID) == "" {
			writeTMFError(w, http.StatusBadRequest, "400", "connector_binding_id and agent_execution_id are mandatory for OpenBao secret leases")
			return
		}
		if err := s.verifyActiveWorkerExecution(r.Context(), tenantID, req.AgentExecutionID); err != nil {
			writeTMFError(w, http.StatusForbidden, "403", err.Error())
			return
		}
		cb, cbErr := s.lookupInternalConnectorBinding(r.Context(), tenantID, req.ConnectorBindingID)
		if cbErr != nil || cb == nil {
			writeTMFError(w, http.StatusNotFound, "404", "connector binding not found for tenant")
			return
		}
		if !cb.Enabled || cb.ExecutionPlane != "CONTROL_PLANE" {
			writeTMFError(w, http.StatusForbidden, "403", "OpenBao control-plane secret lease requires an enabled CONTROL_PLANE connector binding")
			return
		}
		if strings.TrimSpace(cb.ConnectorType) == "cloud.kubernetes" && !s.State.Drivers.K8sConnectorEnabled {
			writeTMFError(w, http.StatusForbidden, "403", "Kubernetes connector is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)")
			return
		}
		if strings.TrimSpace(req.SecretRefURI) != "" && strings.TrimSpace(req.SecretRefURI) != strings.TrimSpace(cb.SecretRefUri) {
			writeTMFError(w, http.StatusForbidden, "403", "secret_ref_uri does not match connector_binding.secret_ref_uri")
			return
		}
		if s.State.Drivers.Authz == drivers.AuthzSpiceDB && s.State.Authz != nil {
			allowed, zed, spErr := s.State.Authz.CheckPermission(r.Context(), authz.CheckRequest{
				ResourceType: authz.TypeConnectorBinding,
				ResourceID:   cb.Id,
				Permission:   "acquire_activity_lease",
				SubjectType:  authz.TypeAgentPrincipal,
				SubjectID:    caller.SubjectID,
				Consistency:  authz.ConsistencyFullyConsistent,
				Now:          time.Now().UTC(),
			})
			if spErr != nil {
				writeTMFError(w, http.StatusServiceUnavailable, "503", spErr.Error())
				return
			}
			s.State.RecordZedToken(zed)
			if !allowed {
				writeTMFError(w, http.StatusForbidden, "403", "SpiceDB denied connector_binding#acquire_activity_lease")
				return
			}
		}

		data, rErr := s.State.KMS.ReadTenantKVSecret(r.Context(), s.State.Drivers.OpenBaoKVSecretMount, tenantID, cb.SecretRefUri)
		if rErr != nil {
			if errors.Is(rErr, kms.ErrKeyShredded) {
				writeTMFError(w, http.StatusGone, "410", rErr.Error())
				return
			}
			if errors.Is(rErr, kms.ErrKeyNotFound) {
				writeTMFError(w, http.StatusNotFound, "404", "secret not found in OpenBao KV v2")
				return
			}
			writeTMFError(w, http.StatusForbidden, "403", rErr.Error())
			return
		}

		// Record forensic audit seal for every OpenBao KV v2 connector secret lease (`M3H-Q1`)
		if s.State.PGStore != nil {
			provID, _ := s.State.ProviderIDs()
			_, _ = s.State.AppendAuditContext(r.Context(), postgres.SessionContext{
				ScopeMode:           "system_projector",
				ProviderID:          provID,
				ActorPseudonymID:    caller.SubjectID,
				AuthorizedTenantIDs: []string{tenantID},
				WriteTenantID:       tenantID,
			}, tenantID, caller, "kms.openbao_secret_leased", "openmsp://connector/"+cb.Id, map[string]any{
				"connector_binding_id": cb.Id,
				"agent_execution_id":   strings.TrimSpace(req.AgentExecutionID),
			})
		} else {
			s.State.mu.Lock()
			s.State.appendAuditLocked(tenantID, caller, "kms.openbao_secret_leased", "openmsp://connector/"+cb.Id, map[string]any{
				"connector_binding_id": cb.Id,
				"agent_execution_id":   strings.TrimSpace(req.AgentExecutionID),
			})
			s.State.mu.Unlock()
		}

		writeTMFJSON(w, http.StatusOK, map[string]any{
			"tenant_id":           tenantID,
			"secret_ref_uri":      cb.SecretRefUri,
			"data":                data,
			"lease_duration_secs": 60,
		})
	})

	// 5. Zero-Token WAL/NATS Bus Capability Redemption (`M3H-Q3`):
	// Approved capability tokens are KMS-sealed in `public.approval_requests.sealed_capability_token`
	// and redeemed directly by the authenticated Temporal worker bound to `(tenant_id, approval_request_id, agent_execution_id)`.
	mux.HandleFunc("/internal/v1/kms/capability/redeem", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		var req struct {
			TenantID          string `json:"tenant_id"`
			ApprovalRequestID string `json:"approval_request_id"`
			AgentExecutionID  string `json:"agent_execution_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeTMFError(w, http.StatusBadRequest, "400", "invalid JSON request")
			return
		}
		_, tenantID, code, authErr := s.authenticateInternalWorker(r, req.TenantID)
		if authErr != nil {
			writeTMFError(w, code, fmt.Sprintf("%d", code), authErr.Error())
			return
		}
		aprID := strings.TrimSpace(req.ApprovalRequestID)
		execID := strings.TrimSpace(req.AgentExecutionID)
		if aprID == "" || execID == "" {
			writeTMFError(w, http.StatusBadRequest, "400", "approval_request_id and agent_execution_id are required")
			return
		}

		var dbExecID, sealedCap, aprStatus string
		if s.State.PGStore != nil {
			if !id.IsUUID(aprID) {
				writeTMFError(w, http.StatusBadRequest, "400", "canonical approval_request_id UUID is required")
				return
			}
			provID, _ := s.State.ProviderIDs()
			var qErr error
			dbExecID, sealedCap, aprStatus, qErr = s.State.PGStore.GetSealedApprovalCapability(r.Context(), postgres.SessionContext{
				ScopeMode:           "system_projector",
				ProviderID:          provID,
				AuthorizedTenantIDs: []string{tenantID},
				WriteTenantID:       tenantID,
			}, tenantID, aprID)
			if qErr != nil {
				writeTMFError(w, http.StatusNotFound, "404", "approval request not found")
				return
			}
		} else {
			s.State.mu.RLock()
			apr := s.State.approvals[aprID]
			if apr != nil && apr.TenantId == tenantID {
				dbExecID = apr.AgentExecutionId
				aprStatus = strings.ToLower(apr.Status)
				sealedCap = s.State.sealedApprovalCaps[tenantID+"|"+aprID]
			}
			s.State.mu.RUnlock()
			if aprStatus == "" {
				writeTMFError(w, http.StatusNotFound, "404", "approval request not found")
				return
			}
		}

		if strings.ToLower(aprStatus) != "approved" {
			writeTMFError(w, http.StatusConflict, "409", fmt.Sprintf("approval request status is %s (expected approved)", aprStatus))
			return
		}
		if dbExecID != execID {
			writeTMFError(w, http.StatusForbidden, "403", "approval_request_id does not belong to agent_execution_id")
			return
		}
		if sealedCap == "" {
			writeTMFError(w, http.StatusConflict, "409", "approval request capability was dispatched directly to EDGE_MTLS or is unavailable")
			return
		}
		rawTok, oErr := s.State.KMS.OpenTenantEnvelope(r.Context(), tenantID, sealedCap, approvalCapabilityAAD(tenantID, aprID))
		if oErr != nil {
			if errors.Is(oErr, kms.ErrKeyShredded) {
				writeTMFError(w, http.StatusGone, "410", oErr.Error())
				return
			}
			writeTMFError(w, http.StatusForbidden, "403", oErr.Error())
			return
		}
		writeTMFJSON(w, http.StatusOK, map[string]any{
			"tenant_id":               tenantID,
			"approval_request_id":     aprID,
			"agent_execution_id":      execID,
			"action_capability_token": string(rawTok),
		})
	})

	// 6. Authenticated Temporal Worker -> Durable On-Call Escalation Step Advance (`v1.0.0` GA / `v1.0.1` K25–K27)
	mux.HandleFunc("/internal/v1/oncall/advance-step", s.handleInternalAdvanceOnCallStep)
	mux.HandleFunc("/internal/v1/oncall/pages/advance", s.handleInternalAdvanceOnCallStep)
}

func (s *ControlPlaneServer) handleTemporalRemoteCodec(w http.ResponseWriter, r *http.Request, isEncode bool) {
	if r.Method != http.MethodPost {
		writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
		return
	}
	caller, err := s.State.AuthenticateHeader(r.Header)
	if err != nil {
		writeTMFError(w, http.StatusUnauthorized, "401", "valid OIDC Bearer JWT required for Temporal Codec Server")
		return
	}
	// Block roles that NEVER hold `read_audit_ledger_full` BEFORE any tenant lookup (`403` before `404`/`410` prevents status enumeration!).
	if !caller.IsMSP() && caller.Role != "client_admin" {
		writeTMFError(w, http.StatusForbidden, "403", "SpiceDB read_audit_ledger_full is required to use the Temporal Codec Server")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeTMFError(w, http.StatusBadRequest, "400", "failed to read codec payload body")
		return
	}

	headerTenant := s.State.ResolveTenantIDContext(r.Context(), strings.TrimSpace(r.Header.Get("X-OpenMSP-Tenant-Id")))
	wrapper, rawTenants, pErr := temporal.ParseAndExtractCodecPayloadsWithMode(body, headerTenant, isEncode)
	if pErr != nil {
		if strings.Contains(pErr.Error(), "x-openmsp-tenant-id") {
			writeTMFError(w, http.StatusForbidden, "403", pErr.Error())
			return
		}
		writeTMFError(w, http.StatusBadRequest, "400", pErr.Error())
		return
	}
	if len(wrapper.Payloads) == 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"payloads":[]}`))
		return
	}
	if len(rawTenants) == 0 {
		writeTMFError(w, http.StatusForbidden, "403", "cannot encode/decode Temporal payloads without x-openmsp-tenant-id scope")
		return
	}

	minZed := ExtractMinZedToken(r.Header)
	resolvedDefault := ""
	canonicalByRaw := make(map[string]string, len(rawTenants))
	auditedTenants := make([]string, 0, len(rawTenants))

	for _, rawTID := range rawTenants {
		// Prevent cross-tenant client_admin enumeration BEFORE DB lookup!
		if caller.IsClientRole() {
			boundCanonical := s.State.ResolveTenantIDContext(r.Context(), caller.BoundTenantID)
			candCanonical := s.State.ResolveTenantIDContext(r.Context(), rawTID)
			if boundCanonical == "" || candCanonical != boundCanonical {
				writeTMFError(w, http.StatusForbidden, "403", "cross-tenant Temporal Codec access denied")
				return
			}
		}

		tid := s.State.ResolveTenantIDContext(r.Context(), rawTID)
		if !id.IsUUID(tid) {
			writeTMFError(w, http.StatusForbidden, "403", "SpiceDB read_audit_ledger_full is required to use the Temporal Codec Server")
			return
		}
		tenant, exists, canFull, _, authErr := s.canInspectAuditTenantContext(r.Context(), caller, tid, minZed)
		if authErr != nil {
			code := http.StatusForbidden
			if connect.CodeOf(authErr) == connect.CodeUnavailable {
				code = http.StatusServiceUnavailable
			}
			writeTMFError(w, code, fmt.Sprintf("%d", code), authErr.Error())
			return
		}
		if !exists || tenant == nil {
			writeTMFError(w, http.StatusForbidden, "403", "SpiceDB read_audit_ledger_full is required to use the Temporal Codec Server")
			return
		}
		if tenant.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
			writeTMFError(w, http.StatusGone, "410", kms.ErrKeyShredded.Error())
			return
		}
		if tenant.Status == v1.TenantStatus_TENANT_STATUS_SUSPENDED {
			writeTMFError(w, http.StatusForbidden, "403", "tenant is suspended")
			return
		}
		if !canFull {
			writeTMFError(w, http.StatusForbidden, "403", "SpiceDB read_audit_ledger_full (and active JIT elevation on restricted tenants) is required to use the Temporal Codec Server")
			return
		}
		canonicalByRaw[rawTID] = tenant.Id
		if resolvedDefault == "" {
			resolvedDefault = tenant.Id
		}
		auditedTenants = append(auditedTenants, tenant.Id)
	}

	// Normalize any slug `x-openmsp-tenant-id` metadata onto canonical UUIDs before KMS AAD wrap/unwrap!
	for _, p := range wrapper.Payloads {
		if p == nil {
			continue
		}
		if p.Metadata == nil {
			p.Metadata = make(map[string][]byte)
		}
		if rawMeta := strings.TrimSpace(string(p.Metadata[temporal.MetadataTenantIDKey])); rawMeta != "" {
			if canon, ok := canonicalByRaw[rawMeta]; ok {
				p.Metadata[temporal.MetadataTenantIDKey] = []byte(canon)
			}
		} else if isEncode && resolvedDefault != "" {
			p.Metadata[temporal.MetadataTenantIDKey] = []byte(resolvedDefault)
		}
	}

	codec := temporal.NewTenantPayloadCodec(s.State.KMS, resolvedDefault)
	var processedErr error
	outPayloads := wrapper.Payloads
	if isEncode {
		outPayloads, processedErr = codec.EncodeContext(r.Context(), wrapper.Payloads)
	} else {
		outPayloads, processedErr = codec.DecodeContext(r.Context(), wrapper.Payloads)
	}
	if processedErr != nil {
		if errors.Is(processedErr, kms.ErrKeyShredded) {
			writeTMFError(w, http.StatusGone, "410", processedErr.Error())
			return
		}
		writeTMFError(w, http.StatusForbidden, "403", processedErr.Error())
		return
	}

	// Append 60s-deduplicated forensic `AuditLedger` entry on `/codec/decode` (`M3H-Q2`).
	if !isEncode {
		s.recordCodecDecodeAudit(r.Context(), caller, auditedTenants, len(outPayloads))
	}

	wire, mErr := temporal.MarshalCodecPayloadsJSON(outPayloads)
	if mErr != nil {
		writeTMFError(w, http.StatusInternalServerError, "500", mErr.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(wire)
}

func (s *ControlPlaneServer) recordCodecDecodeAudit(ctx context.Context, caller CallerPrincipal, tenantIDs []string, payloadCount int) {
	now := time.Now().UTC()
	var toAudit []string
	s.State.mu.Lock()
	for k, ts := range s.State.codecAuditDedup {
		if now.Sub(ts) > 2*time.Minute {
			delete(s.State.codecAuditDedup, k)
		}
	}
	for _, tid := range tenantIDs {
		dk := caller.SubjectID + "|" + tid
		if last, ok := s.State.codecAuditDedup[dk]; ok && now.Sub(last) < 60*time.Second {
			continue
		}
		s.State.codecAuditDedup[dk] = now
		toAudit = append(toAudit, tid)
	}
	s.State.mu.Unlock()

	for _, tid := range toAudit {
		if s.State.PGStore != nil {
			provID, _ := s.State.ProviderIDs()
			_, _ = s.State.AppendAuditContext(ctx, postgres.SessionContext{
				ScopeMode:           "system_projector",
				ProviderID:          provID,
				ActorPseudonymID:    caller.SubjectID,
				AuthorizedTenantIDs: []string{tid},
				WriteTenantID:       tid,
			}, tid, caller, "temporal.codec.decode", "openmsp://temporal/codec/"+tid, map[string]any{
				"payload_count": payloadCount,
			})
		} else {
			s.State.mu.Lock()
			s.State.appendAuditLocked(tid, caller, "temporal.codec.decode", "openmsp://temporal/codec/"+tid, map[string]any{
				"payload_count": payloadCount,
			})
			s.State.mu.Unlock()
		}
	}
}

func (s *ControlPlaneServer) resolveExecutionWorkflowID(ctx context.Context, tenantID, agentExecID, fallbackWorkItemID string) (string, string) {
	if agentExecID != "" {
		if s.State.PGStore != nil {
			provID, _ := s.State.ProviderIDs()
			sysSess := postgres.SessionContext{
				ScopeMode:           "system_projector",
				ProviderID:          provID,
				AuthorizedTenantIDs: []string{tenantID},
				WriteTenantID:       tenantID,
			}
			if ex, err := s.State.PGStore.GetAgentExecution(ctx, sysSess, tenantID, agentExecID); err == nil && ex != nil && strings.TrimSpace(ex.TemporalWorkflowId) != "" {
				return strings.TrimSpace(ex.TemporalWorkflowId), strings.TrimSpace(ex.TemporalRunId)
			}
		} else {
			s.State.mu.RLock()
			if ex, ok := s.State.agentExecs[agentExecID]; ok && ex.TenantId == tenantID && strings.TrimSpace(ex.TemporalWorkflowId) != "" {
				wfID := strings.TrimSpace(ex.TemporalWorkflowId)
				runID := strings.TrimSpace(ex.TemporalRunId)
				s.State.mu.RUnlock()
				return wfID, runID
			}
			s.State.mu.RUnlock()
		}
	}
	if strings.TrimSpace(fallbackWorkItemID) != "" {
		return temporal.IncidentWorkflowID(tenantID, fallbackWorkItemID), ""
	}
	return "", ""
}
