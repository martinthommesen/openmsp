package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/storage"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/telemetry"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Allowed SpiceDB relations assignable via `PartyService.UpsertPartyRole`.
// Rejects `provider`, `provider_global_access_enabled`, and `jit_operator` so tenant
// admins can NEVER forge cross-tenant provider links or bypass JIT caveats.
var allowedPartyRoleRelations = map[string]bool{
	"client_admin":            true,
	"client_approver":         true,
	"client_operator":         true,
	"client_requester":        true,
	"client_lockbox_approver": true,
	"eligible_jit_operator":   true,
	"msp_jit_peer_approver":   true,
	"active_agent":            true,
}

// ControlPlaneServer implements all 9 authenticated ConnectRPC services plus
// the CTK-compliant TMF Open API v5 REST facade on port :8080.
// Note: EdgeGatewayService is intentionally NOT mounted on :8080 (ADR 0007).
type ControlPlaneServer struct {
	State  *State
	edgeGW *EdgeGatewayServer
}

func NewControlPlaneServer(state *State) *ControlPlaneServer {
	return &ControlPlaneServer{State: state}
}

func (s *ControlPlaneServer) edgeDispatcher() *EdgeGatewayServer {
	if s.edgeGW != nil {
		return s.edgeGW
	}
	return &EdgeGatewayServer{State: s.State, cp: s}
}

func (s *ControlPlaneServer) Handler() http.Handler {
	mux := http.NewServeMux()
	opts := []connect.HandlerOption{connect.WithReadMaxBytes(1 << 20)}

	mount := func(path string, h http.Handler) {
		mux.Handle(path, h)
	}
	mount(openmspv1connect.NewPartyServiceHandler(s, opts...))
	mount(openmspv1connect.NewTopologyServiceHandler(s, opts...))
	mount(openmspv1connect.NewOperationsServiceHandler(s, opts...))
	mount(openmspv1connect.NewCatalogServiceHandler(s, opts...))
	mount(openmspv1connect.NewIntelligenceServiceHandler(s, opts...))
	mount(openmspv1connect.NewSyncServiceHandler(s, opts...))
	mount(openmspv1connect.NewConnectorServiceHandler(s, opts...))
	mount(openmspv1connect.NewEventHubServiceHandler(s, opts...))
	mount(openmspv1connect.NewAuditServiceHandler(s, opts...))

	if s.State != nil && s.State.MemObjectStore != nil && s.State.Config.Profile != "production-ha" {
		mux.Handle("/dev-s3/", s.State.MemObjectStore.ServePresignedHTTP("/dev-s3"))
	}

	s.mountAuthEndpoints(mux)
	s.mountSCIMv2Endpoints(mux)
	s.mountTemporalAndCodecEndpoints(mux)
	s.mountTMFFacadeAndProbes(mux)
	return telemetry.Default().WrapHTTPHandler("control_plane", s.withCORS(mux))
}

func (s *ControlPlaneServer) mountAuthEndpoints(mux *http.ServeMux) {
	mux.HandleFunc("/auth/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		clientID := s.State.ResolveOIDCWebClientID(r.Context())
		payload := map[string]any{
			"profile":                        s.State.Config.Profile,
			"oidc_issuer":                    s.State.Config.OIDCIssuer,
			"oidc_audience":                  s.State.Config.OIDCAudience,
			"oidc_client_id":                 clientID,
			"dev_token_endpoint_enabled":     s.State.TokenAuth.CanMintDevTokens(),
			"operator_console_enabled":       s.State.Config.IsOperatorConsoleEnabled(),
			"client_portal_enabled":          s.State.Config.IsClientPortalEnabled(),
			"capability_ed25519_active_kid":  s.State.Capabilities.ActiveKID(),
			"capability_ed25519_public_key":  s.State.Capabilities.Ed25519PublicKeyBase64URL(),
			"capability_ed25519_public_keys": s.State.Capabilities.Ed25519PublicKeyRingBase64URL(),
		}
		if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
			if caller, authErr := s.State.AuthenticateRequest(r.Context(), r.Header); authErr == nil && caller.SubjectID != "" {
				payload["authenticated_subject_id"] = caller.SubjectID
				payload["authenticated_role"] = caller.Role
				if caller.BoundTenantID != "" {
					payload["authenticated_tenant_id"] = caller.BoundTenantID
				}
			}
		}
		writeTMFJSON(w, http.StatusOK, payload)
	})

	mux.HandleFunc("/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		caller, err := s.State.AuthenticateHeader(r.Header)
		if err != nil {
			writeTMFError(w, http.StatusUnauthorized, "401", "unauthenticated")
			return
		}
		s.State.RotateBrowserCacheNonce(r.Context(), caller.SubjectID)
		writeTMFJSON(w, http.StatusOK, map[string]any{
			"revoked": true,
		})
	})

	if s.State.TokenAuth.CanMintDevTokens() {
		mux.HandleFunc("/auth/dev/token", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			var req struct {
				ActorID       string `json:"actor_id"`
				Role          string `json:"role"`
				BoundTenantID string `json:"tenant_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeTMFError(w, http.StatusBadRequest, "400", "invalid JSON token request")
				return
			}
			roleTrimmed := strings.TrimSpace(req.Role)
			if roleTrimmed == "system_temporal_worker" || roleTrimmed == "agent_worker" {
				writeTMFError(w, http.StatusForbidden, "403", "service roles cannot be minted via /auth/dev/token")
				return
			}
			canonicalActor := id.CanonicalOrV5("actor", req.ActorID)
			jwt, err := s.State.TokenAuth.MintDevToken(canonicalActor, roleTrimmed, req.BoundTenantID, time.Hour, time.Now().UTC())
			if err != nil {
				writeTMFError(w, http.StatusBadRequest, "400", err.Error())
				return
			}
			writeTMFJSON(w, http.StatusOK, map[string]any{
				"access_token": jwt,
				"token_type":   "Bearer",
				"expires_in":   3600,
				"actor_id":     canonicalActor,
				"role":         roleTrimmed,
				"tenant_id":    req.BoundTenantID,
			})
		})
	}
}

func (s *ControlPlaneServer) withCORS(next http.Handler) http.Handler {
	allowed := make(map[string]bool, len(s.State.Config.CORSAllowedOrigins))
	for _, o := range s.State.Config.CORSAllowedOrigins {
		allowed[o] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		w.Header().Add("Vary", "Origin")
		if origin != "" && allowed[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Connect-Protocol-Version, Connect-Timeout-Ms, Authorization, X-OpenMSP-Stream-Mode, X-OpenMSP-Min-Zed-Token, X-OpenMSP-Tenant-Id, X-Namespace, Traceparent, Tracestate")
			w.Header().Set("Access-Control-Expose-Headers", "X-Total-Count, X-Result-Count, Connect-Protocol-Version, X-Trace-Id, Traceparent, X-OpenMSP-Statement-JCS-SHA256, X-OpenMSP-Transit-HMAC")
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !allowed[origin] {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// =============================================================================
// 1. PartyServiceHandler
// =============================================================================

func (s *ControlPlaneServer) GetProvider(ctx context.Context, req *connect.Request[v1.GetProviderRequest]) (*connect.Response[v1.GetProviderResponse], error) {
	if _, err := s.State.AuthenticateRequest(ctx, req.Header()); err != nil {
		return nil, err
	}
	if _, err := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency); err != nil {
		return nil, err
	}
	prov, err := s.State.ProviderMetadata(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.GetProviderResponse{
		Provider: prov,
	}), nil
}

func (s *ControlPlaneServer) UpdateProvider(ctx context.Context, req *connect.Request[v1.UpdateProviderRequest]) (*connect.Response[v1.UpdateProviderResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may update provider settings"))
	}
	provID, rootInfraID := s.State.ProviderIDs()
	if req.Msg.RootInfraTenantId != "" && req.Msg.RootInfraTenantId != rootInfraID {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("provider root_infra_tenant_id is immutable after bootstrap"))
	}
	if s.State.Drivers.Authz == drivers.AuthzSpiceDB && s.State.Authz != nil {
		allowed, zed, cErr := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeProviderOrg,
			ResourceID:   provID,
			Permission:   "administer_platform",
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  authz.ConsistencyFullyConsistent,
			Now:          time.Now().UTC(),
		})
		if cErr != nil {
			return nil, connect.NewError(connect.CodeUnavailable, cErr)
		}
		s.State.RecordZedToken(zed)
		if !allowed {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("provider_org#administer_platform permission required"))
		}
	}
	if s.State.PGStore != nil {
		sess := postgres.SessionContext{
			ScopeMode:           "platform_admin",
			ProviderID:          provID,
			ActorPseudonymID:    caller.SubjectID,
			AuthorizedTenantIDs: []string{rootInfraID},
		}
		updated, uErr := s.State.PGStore.UpdateProvider(ctx, sess, provID, req.Msg.DisplayName, "")
		if uErr != nil {
			return nil, connect.NewError(connect.CodeInternal, uErr)
		}
		s.State.mu.Lock()
		s.State.provider = updated
		s.State.mu.Unlock()
		return connect.NewResponse(&v1.UpdateProviderResponse{
			Provider: proto.Clone(updated).(*v1.Provider),
		}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if req.Msg.DisplayName != "" {
		s.State.provider.DisplayName = req.Msg.DisplayName
	}
	s.State.provider.UpdatedAt = timestamppb.Now()
	return connect.NewResponse(&v1.UpdateProviderResponse{
		Provider: proto.Clone(s.State.provider).(*v1.Provider),
	}), nil
}

func (s *ControlPlaneServer) GetTenant(ctx context.Context, req *connect.Request[v1.GetTenantRequest]) (*connect.Response[v1.GetTenantResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadPortal, false, minZed); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		t, gErr := s.State.PGStore.GetTenant(ctx, sess, tenantID)
		if gErr != nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
		}
		return connect.NewResponse(&v1.GetTenantResponse{
			Tenant:      t,
			Consistency: s.State.currentConsistency(),
		}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	return connect.NewResponse(&v1.GetTenantResponse{
		Tenant:      proto.Clone(s.State.tenants[tenantID]).(*v1.Tenant),
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) ListAuthorizedTenants(ctx context.Context, req *connect.Request[v1.ListAuthorizedTenantsRequest]) (*connect.Response[v1.ListAuthorizedTenantsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}

	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		allTenants, lErr := s.State.PGStore.ListTenants(ctx, postgres.SessionContext{
			ScopeMode:  "system_projector",
			ProviderID: provID,
		})
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		dirAllowed := make(map[string]bool)
		activeDataPlane, aErr := s.State.AuthorizedTenantMapContext(ctx, caller, PermReadPortal, false, minZed)
		if aErr != nil {
			return nil, aErr
		}
		if s.State.Drivers.Authz == drivers.AuthzSpiceDB && s.State.Authz != nil {
			mode := authz.ConsistencyAtLeastAsFresh
			tok := minZed
			if tok == "" {
				tok = s.State.CurrentZedToken()
			}
			if tok == "" {
				mode = authz.ConsistencyFullyConsistent
			}
			dirIDs, zed, dErr := s.State.Authz.LookupAuthorizedTenants(ctx, callerSubjectType(caller), caller.SubjectID, "view_tenant_directory_entry", mode, tok, time.Now().UTC())
			if dErr != nil {
				return nil, connect.NewError(connect.CodeUnavailable, dErr)
			}
			s.State.RecordZedToken(zed)
			for _, tid := range dirIDs {
				dirAllowed[tid] = true
			}
		} else {
			for _, t := range allTenants {
				dirAllowed[t.Id] = true
			}
		}

		var list []*v1.Tenant
		for _, t := range allTenants {
			if t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
				continue
			}
			if caller.IsClientRole() || caller.Role == "agent_worker" {
				if caller.BoundTenantID != t.Id || !activeDataPlane[t.Id] {
					continue
				}
			} else if caller.IsMSP() || caller.Role == "compliance_auditor" {
				if !dirAllowed[t.Id] && !activeDataPlane[t.Id] {
					continue
				}
			} else {
				continue
			}
			cloned := proto.Clone(t).(*v1.Tenant)
			if caller.IsMSP() && cloned.GetAutonomyGovernance().GetRequireJitForMsp() && activeDataPlane[cloned.Id] {
				cloned.AutonomyGovernance.RequireJitForMsp = false
			}
			list = append(list, cloned)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].IsProviderRootInfra != list[j].IsProviderRootInfra {
				return !list[i].IsProviderRootInfra
			}
			return list[i].DisplayName < list[j].DisplayName
		})
		paged, pageResp, pErr := paginateSlice(list, req.Msg.Page)
		if pErr != nil {
			return nil, pErr
		}
		return connect.NewResponse(&v1.ListAuthorizedTenantsResponse{
			Tenants:     paged,
			Page:        pageResp,
			Consistency: s.State.currentConsistency(),
		}), nil
	}

	s.State.mu.RLock()
	var list []*v1.Tenant
	for _, t := range s.State.tenants {
		if t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
			continue
		}
		if caller.IsClientRole() || caller.Role == "agent_worker" {
			if caller.BoundTenantID != t.Id {
				continue
			}
		} else if !caller.IsMSP() && caller.Role != "compliance_auditor" {
			continue
		}
		cloned := proto.Clone(t).(*v1.Tenant)
		if caller.IsMSP() && cloned.GetAutonomyGovernance().GetRequireJitForMsp() {
			if s.State.CanAccessTenantLocked(caller, cloned.Id) {
				cloned.AutonomyGovernance.RequireJitForMsp = false
			}
		}
		list = append(list, cloned)
	}
	cons := s.State.currentConsistency()
	s.State.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool {
		if list[i].IsProviderRootInfra != list[j].IsProviderRootInfra {
			return !list[i].IsProviderRootInfra
		}
		return list[i].DisplayName < list[j].DisplayName
	})
	paged, pageResp, pErr := paginateSlice(list, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListAuthorizedTenantsResponse{
		Tenants:     paged,
		Page:        pageResp,
		Consistency: cons,
	}), nil
}

func (s *ControlPlaneServer) CreateTenant(ctx context.Context, req *connect.Request[v1.CreateTenantRequest]) (*connect.Response[v1.CreateTenantResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may create tenants"))
	}
	slug := strings.ToLower(strings.TrimSpace(req.Msg.Slug))
	if slug == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("slug is required"))
	}
	provID, rootInfraID := s.State.ProviderIDs()
	if s.State.Drivers.Authz == drivers.AuthzSpiceDB && s.State.Authz != nil {
		allowed, zed, cErr := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeProviderOrg,
			ResourceID:   provID,
			Permission:   "global_triage",
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  authz.ConsistencyFullyConsistent,
			Now:          time.Now().UTC(),
		})
		if cErr != nil {
			return nil, connect.NewError(connect.CodeUnavailable, cErr)
		}
		s.State.RecordZedToken(zed)
		if !allowed {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("SpiceDB denied tenant creation on provider_org"))
		}
	}

	return runIdempotent(ctx, s.State, caller, rootInfraID, openmspv1connect.PartyServiceCreateTenantProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.CreateTenantResponse, error) {
		tenantID := id.NewV7()
		now := timestamppb.Now()
		gov := proto.Clone(req.Msg.AutonomyGovernance).(*v1.AutonomyGovernancePolicy)
		if gov == nil {
			gov = &v1.AutonomyGovernancePolicy{
				Tier2MaxImpactedCfs:        1,
				Tier3MaxImpactedCfsPerCall: 3,
				Tier3HourlyCfsBlastBudget:  5,
				MinAutoConfidence:          0.85,
				MinTier3Confidence:         0.92,
			}
		}
		tier := req.Msg.DefaultAutonomyTier
		if tier == v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
			tier = v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED
		}
		t := &v1.Tenant{
			Id:                    tenantID,
			ProviderId:            provID,
			Slug:                  slug,
			DisplayName:           req.Msg.DisplayName,
			IsProviderRootInfra:   false,
			Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
			ZitadelOrgId:          req.Msg.ZitadelOrgId,
			OpenbaoTransitKekName: "tenant-kek-" + tenantID,
			DefaultAutonomyTier:   tier,
			LlmRoutingPolicy:      proto.Clone(req.Msg.LlmRoutingPolicy).(*v1.LlmRoutingPolicy),
			AutonomyGovernance:    gov,
			WhiteLabelConfig:      proto.Clone(req.Msg.WhiteLabelConfig).(*v1.WhiteLabelConfig),
			Version:               1,
			CreatedAt:             now,
			UpdatedAt:             now,
		}

		if s.State.PGStore != nil {
			if _, exists, _ := s.State.LookupTenantInternal(ctx, slug); exists {
				return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("tenant slug %q already exists", slug))
			}
			adminSess := postgres.SessionContext{
				ScopeMode:           "platform_admin",
				ProviderID:          provID,
				ActorPseudonymID:    caller.SubjectID,
				AuthorizedTenantIDs: []string{tenantID},
				WriteTenantID:       tenantID,
			}
			if err := s.State.PGStore.UpsertTenant(ctx, adminSess, t); err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
			if s.State.Authz != nil {
				rels := []authz.Relationship{
					{ResourceType: authz.TypeTenantOrg, ResourceID: tenantID, Relation: "provider", SubjectType: authz.TypeProviderOrg, SubjectID: provID},
				}
				if !gov.GetRequireJitForMsp() {
					rels = append(rels,
						authz.Relationship{
							ResourceType: authz.TypeTenantOrg,
							ResourceID:   tenantID,
							Relation:     "provider_global_access_enabled",
							SubjectType:  authz.TypeProviderOrg,
							SubjectID:    provID,
						},
						authz.Relationship{
							ResourceType: authz.TypeTenantOrg,
							ResourceID:   tenantID,
							Relation:     "active_agent",
							SubjectType:  authz.TypeAgentPrincipal,
							SubjectID:    id.DemoActorAgentID,
						},
					)
				} else {
					rels = append(rels, authz.Relationship{
						ResourceType: authz.TypeTenantOrg,
						ResourceID:   tenantID,
						Relation:     "eligible_jit_operator",
						SubjectType:  authz.TypeUser,
						SubjectID:    caller.SubjectID,
					})
				}
				zed, rErr := s.State.Authz.UpsertRelationships(ctx, rels)
				if rErr != nil {
					return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("sync SpiceDB tenant relationships: %w", rErr))
				}
				s.State.RecordZedToken(zed)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, adminSess, tenantID, caller, "tenant.created", "openmsp://tenant/"+tenantID, map[string]any{"slug": t.Slug, "tier": t.DefaultAutonomyTier.String()})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.CreateTenantResponse{
				Tenant:      proto.Clone(t).(*v1.Tenant),
				Consistency: s.State.nextConsistency(),
				AuditSeal:   seal,
			}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		for _, existing := range s.State.tenants {
			if strings.EqualFold(existing.Slug, slug) {
				return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("tenant slug %q already exists", slug))
			}
		}
		s.State.tenants[tenantID] = t
		seal := s.State.appendAuditLocked(tenantID, caller, "tenant.created", "openmsp://tenant/"+tenantID, map[string]any{"slug": t.Slug, "tier": t.DefaultAutonomyTier.String()})
		return &v1.CreateTenantResponse{
			Tenant:      proto.Clone(t).(*v1.Tenant),
			Consistency: s.State.nextConsistency(),
			AuditSeal:   seal,
		}, nil
	})
}

func (s *ControlPlaneServer) UpdateTenant(ctx context.Context, req *connect.Request[v1.UpdateTenantRequest]) (*connect.Response[v1.UpdateTenantResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	if req.Msg.Status != nil && !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may change tenant lifecycle status"))
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceUpdateTenantProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpdateTenantResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			if caller.IsMSP() {
				sess.ScopeMode = "platform_admin"
			}
			var (
				t          *v1.Tenant
				prevReqJIT bool
			)
			// B02: Lock tenant row FOR UPDATE and validate `expected_version` atomically in SQL!
			txErr := s.State.PGStore.WithTx(ctx, sess, func(tx pgx.Tx) error {
				var curVer int64
				if qErr := tx.QueryRow(ctx, `SELECT version FROM public.tenants WHERE id = $1::UUID FOR UPDATE`, tenantID).Scan(&curVer); qErr != nil {
					return qErr
				}
				if req.Msg.ExpectedVersion > 0 && req.Msg.ExpectedVersion != curVer {
					return fmt.Errorf("%w: tenant %s has version %d, expected %d", postgres.ErrVersionConflict, tenantID, curVer, req.Msg.ExpectedVersion)
				}
				return nil
			})
			if txErr != nil {
				return nil, mapStoreErrorToConnect(txErr)
			}
			t, gErr := s.State.PGStore.GetTenant(ctx, sess, tenantID)
			if gErr != nil {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
			}
			if req.Msg.ExpectedVersion > 0 && req.Msg.ExpectedVersion != t.Version {
				return nil, connect.NewError(connect.CodeAborted, errors.New("optimistic concurrency version mismatch"))
			}
			prevReqJIT = t.GetAutonomyGovernance().GetRequireJitForMsp()
			expectedVer := t.Version
			if req.Msg.ExpectedVersion > 0 {
				expectedVer = req.Msg.ExpectedVersion
			}
			if req.Msg.DisplayName != nil {
				t.DisplayName = *req.Msg.DisplayName
			}
			if req.Msg.Status != nil {
				t.Status = *req.Msg.Status
			}
			if req.Msg.DefaultAutonomyTier != nil {
				t.DefaultAutonomyTier = *req.Msg.DefaultAutonomyTier
			}
			if req.Msg.LlmRoutingPolicy != nil {
				t.LlmRoutingPolicy = proto.Clone(req.Msg.LlmRoutingPolicy).(*v1.LlmRoutingPolicy)
			}
			if req.Msg.AutonomyGovernance != nil {
				t.AutonomyGovernance = proto.Clone(req.Msg.AutonomyGovernance).(*v1.AutonomyGovernancePolicy)
			}
			if req.Msg.WhiteLabelConfig != nil {
				t.WhiteLabelConfig = proto.Clone(req.Msg.WhiteLabelConfig).(*v1.WhiteLabelConfig)
			}
			t.Version = expectedVer + 1
			t.UpdatedAt = timestamppb.Now()

			marshalObjOrEmpty := func(v any) string {
				b, mErr := json.Marshal(v)
				if mErr != nil || len(b) == 0 || string(b) == "null" {
					return "{}"
				}
				return string(b)
			}
			llmJSON := marshalObjOrEmpty(t.LlmRoutingPolicy)
			govJSON := marshalObjOrEmpty(t.AutonomyGovernance)
			wlJSON := marshalObjOrEmpty(t.WhiteLabelConfig)
			casErr := s.State.PGStore.WithTx(ctx, sess, func(tx pgx.Tx) error {
				tag, uErr := tx.Exec(ctx, `
					UPDATE public.tenants
					   SET display_name = $2,
					       status = $3,
					       default_autonomy_tier = $4::autonomy_tier,
					       llm_routing_policy = $5::JSONB,
					       autonomy_governance = $6::JSONB,
					       white_label_config = $7::JSONB,
					       version = version + 1,
					       updated_at = now()
					 WHERE id = $1::UUID
					   AND version = $8
				`, t.Id, t.DisplayName, postgres.ToSQLTenantStatus(t.Status), postgres.ToSQLAutonomyTier(t.DefaultAutonomyTier),
					llmJSON, govJSON, wlJSON, expectedVer)
				if uErr != nil {
					return uErr
				}
				if tag.RowsAffected() == 0 {
					return fmt.Errorf("%w: tenant %s concurrent modification", postgres.ErrVersionConflict, t.Id)
				}
				return nil
			})
			if casErr != nil {
				return nil, mapStoreErrorToConnect(casErr)
			}
			nowReqJIT := t.GetAutonomyGovernance().GetRequireJitForMsp()
			if s.State.Authz != nil && prevReqJIT != nowReqJIT {
				provID, _ := s.State.ProviderIDs()
				toggleRels := []authz.Relationship{
					{
						ResourceType: authz.TypeTenantOrg,
						ResourceID:   t.Id,
						Relation:     "provider_global_access_enabled",
						SubjectType:  authz.TypeProviderOrg,
						SubjectID:    provID,
					},
					{
						ResourceType: authz.TypeTenantOrg,
						ResourceID:   t.Id,
						Relation:     "active_agent",
						SubjectType:  authz.TypeAgentPrincipal,
						SubjectID:    id.DemoActorAgentID,
					},
				}
				var zed string
				if nowReqJIT {
					zed, _ = s.State.Authz.DeleteRelationships(ctx, toggleRels)
				} else {
					zed, _ = s.State.Authz.UpsertRelationships(ctx, toggleRels)
				}
				s.State.RecordZedToken(zed)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, t.Id, caller, "tenant.updated", "openmsp://tenant/"+t.Id, map[string]any{"version": t.Version, "tier": t.DefaultAutonomyTier.String()})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpdateTenantResponse{
				Tenant:      t,
				Consistency: s.State.nextConsistency(),
				AuditSeal:   seal,
			}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		t := s.State.tenants[tenantID]
		if t == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
		}
		if req.Msg.ExpectedVersion > 0 && req.Msg.ExpectedVersion != t.Version {
			return nil, connect.NewError(connect.CodeAborted, errors.New("optimistic concurrency version mismatch"))
		}
		if req.Msg.DisplayName != nil {
			t.DisplayName = *req.Msg.DisplayName
		}
		if req.Msg.Status != nil {
			t.Status = *req.Msg.Status
		}
		if req.Msg.DefaultAutonomyTier != nil {
			t.DefaultAutonomyTier = *req.Msg.DefaultAutonomyTier
		}
		if req.Msg.LlmRoutingPolicy != nil {
			t.LlmRoutingPolicy = proto.Clone(req.Msg.LlmRoutingPolicy).(*v1.LlmRoutingPolicy)
		}
		if req.Msg.AutonomyGovernance != nil {
			t.AutonomyGovernance = proto.Clone(req.Msg.AutonomyGovernance).(*v1.AutonomyGovernancePolicy)
		}
		if req.Msg.WhiteLabelConfig != nil {
			t.WhiteLabelConfig = proto.Clone(req.Msg.WhiteLabelConfig).(*v1.WhiteLabelConfig)
		}
		t.Version++
		t.UpdatedAt = timestamppb.Now()
		seal := s.State.appendAuditLocked(t.Id, caller, "tenant.updated", "openmsp://tenant/"+t.Id, map[string]any{"version": t.Version, "tier": t.DefaultAutonomyTier.String()})
		return &v1.UpdateTenantResponse{
			Tenant:      proto.Clone(t).(*v1.Tenant),
			Consistency: s.State.nextConsistency(),
			AuditSeal:   seal,
		}, nil
	})
}

func (s *ControlPlaneServer) InitiateTenantOffboarding(ctx context.Context, req *connect.Request[v1.InitiateTenantOffboardingRequest]) (*connect.Response[v1.InitiateTenantOffboardingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role != "msp_lead" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("msp_lead role required for tenant offboarding"))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceInitiateTenantOffboardingProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.InitiateTenantOffboardingResponse, error) {
		if s.State.PGStore != nil {
			t, exists, _ := s.State.LookupTenantInternal(ctx, tenantID)
			if !exists || t == nil {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
			}
			if t.IsProviderRootInfra {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("provider root_infra tenant cannot be offboarded or shredded"))
			}
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, t.Id, true)
			if sErr != nil {
				return nil, sErr
			}
			wfID := "wf-offboard-" + t.Id
			seal, aErr := s.State.AppendAuditContext(ctx, sess, t.Id, caller, "tenant.offboarding_initiated", "openmsp://tenant/"+t.Id, map[string]any{"shred_kek": req.Msg.ShredOpenbaoTransitKek, "workflow_id": wfID})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			finalStatus := v1.TenantStatus_TENANT_STATUS_OFFBOARDING
			if req.Msg.ShredOpenbaoTransitKek {
				var tenantTeams []*v1.Team
				if s.State.Authz != nil {
					tenantTeams, _ = s.State.PGStore.ListTeamsByTenant(ctx, sess, t.Id)
				}
				if err := s.State.PurgeTenantS3Attachments(ctx, sess, t.Id); err != nil {
					return nil, connect.NewError(connect.CodeInternal, err)
				}
				if err := s.State.PGStore.ShredTenant(ctx, sess, t.Id); err != nil {
					return nil, connect.NewError(connect.CodeInternal, err)
				}
				if s.State.Authz != nil {
					if zed, rErr := s.State.Authz.RevokeAllTenantJITElevations(ctx, t.Id); rErr == nil {
						s.State.RecordZedToken(zed)
					}
					for _, tm := range tenantTeams {
						if zed, tErr := s.State.Authz.PurgeTeamRelationships(ctx, tm.Id); tErr == nil {
							s.State.RecordZedToken(zed)
						}
					}
					if zed, pErr := s.State.Authz.PurgeTenantRelationships(ctx, t.Id); pErr == nil {
						s.State.RecordZedToken(zed)
					}
				}
				if s.State.StreamBus != nil {
					_, _ = s.State.StreamBus.PublishScopeTombstone(ctx, "", t.Id, "tenant_shredded")
					_ = s.State.StreamBus.PurgeTenantSubjects(ctx, t.Id)
				}
				finalStatus = v1.TenantStatus_TENANT_STATUS_SHREDDED
			} else {
				t.Status = v1.TenantStatus_TENANT_STATUS_OFFBOARDING
				t.Version++
				if err := s.State.PGStore.UpsertTenant(ctx, sess, t); err != nil {
					return nil, connect.NewError(connect.CodeInternal, err)
				}
			}
			return &v1.InitiateTenantOffboardingResponse{
				Status:                        finalStatus,
				TemporalOffboardingWorkflowId: wfID,
				AuditSeal:                     seal,
			}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		t, ok := s.State.tenants[tenantID]
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
		}
		if t.IsProviderRootInfra {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("provider root_infra tenant cannot be offboarded or shredded"))
		}
		wfID := "wf-offboard-" + t.Id
		seal := s.State.appendAuditLocked(t.Id, caller, "tenant.offboarding_initiated", "openmsp://tenant/"+t.Id, map[string]any{"shred_kek": req.Msg.ShredOpenbaoTransitKek, "workflow_id": wfID})

		t.Status = v1.TenantStatus_TENANT_STATUS_OFFBOARDING
		if req.Msg.ShredOpenbaoTransitKek {
			if s.State.ObjectStore != nil {
				keySet := make(map[string]bool)
				listed, lErr := s.State.ObjectStore.ListObjects(ctx, s.State.ObjectStore.AttachmentsBucket(), fmt.Sprintf("tenants/%s/attachments/", t.Id))
				if lErr != nil {
					return nil, connect.NewError(connect.CodeInternal, lErr)
				}
				for _, item := range listed {
					if strings.TrimSpace(item.Key) != "" {
						keySet[item.Key] = true
					}
				}
				for attID, att := range s.State.attachments {
					if att != nil && att.TenantId == t.Id {
						if k := strings.TrimSpace(s.State.attachmentKeys[attID]); k != "" {
							keySet[k] = true
						}
					}
				}
				for k := range keySet {
					if dErr := s.State.ObjectStore.DeleteObject(ctx, s.State.ObjectStore.AttachmentsBucket(), k); dErr != nil {
						return nil, connect.NewError(connect.CodeInternal, dErr)
					}
				}
			}
			for attID, att := range s.State.attachments {
				if att != nil && att.TenantId == t.Id {
					delete(s.State.attachments, attID)
					delete(s.State.attachmentKeys, attID)
				}
			}
			if s.State.KMS != nil {
				if err := s.State.KMS.ShredTenantKEK(ctx, t.Id); err != nil {
					return nil, connect.NewError(connect.CodeInternal, err)
				}
			}
			if s.State.Authz != nil {
				if zed, rErr := s.State.Authz.RevokeAllTenantJITElevations(ctx, t.Id); rErr == nil {
					s.State.RecordZedToken(zed)
				}
				for _, tm := range s.State.teams[t.Id] {
					if tm != nil && tm.Id != "" {
						if zed, tErr := s.State.Authz.PurgeTeamRelationships(ctx, tm.Id); tErr == nil {
							s.State.RecordZedToken(zed)
						}
					}
				}
				if zed, pErr := s.State.Authz.PurgeTenantRelationships(ctx, t.Id); pErr == nil {
					s.State.RecordZedToken(zed)
				}
			}
			t.Status = v1.TenantStatus_TENANT_STATUS_SHREDDED
			s.State.emitDeltaLocked(t.Id, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, "*", 0, v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE, nil)
		}
		t.Version++
		return &v1.InitiateTenantOffboardingResponse{
			Status:                        t.Status,
			TemporalOffboardingWorkflowId: wfID,
			AuditSeal:                     seal,
		}, nil
	})
}

func (s *ControlPlaneServer) UpsertSubUnit(ctx context.Context, req *connect.Request[v1.UpsertSubUnitRequest]) (*connect.Response[v1.UpsertSubUnitResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceUpsertSubUnitProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpsertSubUnitResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			su, uErr := s.State.PGStore.UpsertSubUnit(ctx, sess, &v1.SubUnit{
				TenantId: tenantID,
				Slug:     req.Msg.Slug,
				Name:     req.Msg.Name,
				UnitKind: req.Msg.UnitKind,
			})
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			if s.State.Authz != nil {
				if zed, rErr := s.State.Authz.UpsertRelationships(ctx, []authz.Relationship{
					{ResourceType: authz.TypeSubUnit, ResourceID: su.Id, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tenantID},
				}); rErr == nil {
					s.State.RecordZedToken(zed)
				}
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "subunit.upserted", "openmsp://subunit/"+su.Id, map[string]any{"slug": su.Slug})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpsertSubUnitResponse{SubUnit: su, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		su := &v1.SubUnit{
			Id:        s.State.nextID("su"),
			TenantId:  tenantID,
			Slug:      req.Msg.Slug,
			Name:      req.Msg.Name,
			UnitKind:  req.Msg.UnitKind,
			CreatedAt: timestamppb.Now(),
		}
		s.State.subUnits[tenantID] = append(s.State.subUnits[tenantID], su)
		seal := s.State.appendAuditLocked(tenantID, caller, "subunit.upserted", "openmsp://subunit/"+su.Id, map[string]any{"slug": su.Slug})
		return &v1.UpsertSubUnitResponse{SubUnit: proto.Clone(su).(*v1.SubUnit), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListSubUnits(ctx context.Context, req *connect.Request[v1.ListSubUnitsRequest]) (*connect.Response[v1.ListSubUnitsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var items []*v1.SubUnit
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		items, lErr = s.State.PGStore.ListSubUnits(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		items = CloneSlice(s.State.subUnits[tenantID])
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(items, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListSubUnitsResponse{SubUnits: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) DeleteSubUnit(ctx context.Context, req *connect.Request[v1.DeleteSubUnitRequest]) (*connect.Response[v1.DeleteSubUnitResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		if dErr := s.State.PGStore.DeleteSubUnit(ctx, sess, tenantID, req.Msg.SubUnitId); dErr != nil {
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "subunit.deleted", "openmsp://subunit/"+req.Msg.SubUnitId, map[string]any{"deleted": req.Msg.SubUnitId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteSubUnitResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	var kept []*v1.SubUnit
	for _, su := range s.State.subUnits[tenantID] {
		if su.Id != req.Msg.SubUnitId {
			kept = append(kept, su)
		}
	}
	s.State.subUnits[tenantID] = kept
	seal := s.State.appendAuditLocked(tenantID, caller, "subunit.deleted", "openmsp://subunit/"+req.Msg.SubUnitId, map[string]any{"deleted": req.Msg.SubUnitId})
	return connect.NewResponse(&v1.DeleteSubUnitResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertTeam(ctx context.Context, req *connect.Request[v1.UpsertTeamRequest]) (*connect.Response[v1.UpsertTeamResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	slug := strings.TrimSpace(req.Msg.Slug)
	if slug == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("team slug is required"))
	}
	displayName := strings.TrimSpace(req.Msg.DisplayName)
	if displayName == "" {
		displayName = slug
	}
	webhookURL := strings.TrimSpace(req.Msg.PagingWebhook)
	if webhookURL != "" {
		requireHTTPS := s.State.Config.Profile == "production-ha"
		blockPrivate := !s.State.AllowLoopbackWebhooksForTest
		if vErr := ValidateHubCallbackURLAtRegistration(webhookURL, requireHTTPS, blockPrivate); vErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid paging_webhook: %w", vErr))
		}
	}
	secretRef := strings.TrimSpace(req.Msg.PagingWebhookSecretRefUri)
	if secretRef != "" {
		expectedPrefix := "openbao://tenants/" + tenantID + "/"
		if strings.Contains(secretRef, "..") || strings.Contains(secretRef, "\\") || strings.Contains(secretRef, "%") || !strings.HasPrefix(secretRef, expectedPrefix) || len(secretRef) <= len(expectedPrefix) {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("paging_webhook_secret_ref_uri must begin with %q without path traversal", expectedPrefix))
		}
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceUpsertTeamProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpsertTeamResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			tm := &v1.Team{
				TenantId:                  tenantID,
				Slug:                      slug,
				DisplayName:               displayName,
				PagingWebhook:             webhookURL,
				PagingWebhookSecretRefUri: secretRef,
			}
			if uErr := s.State.PGStore.UpsertTeam(ctx, sess, tm); uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "team.upserted", "openmsp://team/"+tm.Id, map[string]any{"slug": tm.Slug})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpsertTeamResponse{Team: tm, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		for idx, existing := range s.State.teams[tenantID] {
			if existing != nil && existing.Slug == slug {
				existing.DisplayName = displayName
				existing.PagingWebhook = webhookURL
				existing.PagingWebhookSecretRefUri = secretRef
				s.State.teams[tenantID][idx] = existing
				seal := s.State.appendAuditLocked(tenantID, caller, "team.upserted", "openmsp://team/"+existing.Id, map[string]any{"slug": existing.Slug})
				return &v1.UpsertTeamResponse{Team: proto.Clone(existing).(*v1.Team), AuditSeal: seal}, nil
			}
		}
		tm := &v1.Team{
			Id:                        s.State.nextID("team"),
			TenantId:                  tenantID,
			Slug:                      slug,
			DisplayName:               displayName,
			PagingWebhook:             webhookURL,
			PagingWebhookSecretRefUri: secretRef,
			CreatedAt:                 timestamppb.Now(),
		}
		s.State.teams[tenantID] = append(s.State.teams[tenantID], tm)
		seal := s.State.appendAuditLocked(tenantID, caller, "team.upserted", "openmsp://team/"+tm.Id, map[string]any{"slug": tm.Slug})
		return &v1.UpsertTeamResponse{Team: proto.Clone(tm).(*v1.Team), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListTeams(ctx context.Context, req *connect.Request[v1.ListTeamsRequest]) (*connect.Response[v1.ListTeamsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var items []*v1.Team
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		items, lErr = s.State.PGStore.ListTeamsByTenant(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		items = CloneSlice(s.State.teams[tenantID])
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(items, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListTeamsResponse{Teams: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) DeleteTeam(ctx context.Context, req *connect.Request[v1.DeleteTeamRequest]) (*connect.Response[v1.DeleteTeamResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		if dErr := s.State.PGStore.DeleteTeam(ctx, sess, tenantID, req.Msg.TeamId); dErr != nil {
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		if s.State.Authz != nil {
			if zed, pErr := s.State.Authz.PurgeTeamRelationships(ctx, req.Msg.TeamId); pErr == nil {
				s.State.RecordZedToken(zed)
			}
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "team.deleted", "openmsp://team/"+req.Msg.TeamId, map[string]any{"team_id": req.Msg.TeamId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteTeamResponse{AuditSeal: seal}), nil
	}
	if s.State.Authz != nil {
		if zed, pErr := s.State.Authz.PurgeTeamRelationships(ctx, req.Msg.TeamId); pErr == nil {
			s.State.RecordZedToken(zed)
		}
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	var kept []*v1.Team
	for _, tm := range s.State.teams[tenantID] {
		if tm.Id != req.Msg.TeamId {
			kept = append(kept, tm)
		}
	}
	s.State.teams[tenantID] = kept
	seal := s.State.appendAuditLocked(tenantID, caller, "team.deleted", "openmsp://team/"+req.Msg.TeamId, map[string]any{"team_id": req.Msg.TeamId})
	return connect.NewResponse(&v1.DeleteTeamResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) SetTeamMember(ctx context.Context, req *connect.Request[v1.SetTeamMemberRequest]) (*connect.Response[v1.SetTeamMemberResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	memberID := id.CanonicalOrV5("actor", req.Msg.SubjectPseudonymId)
	relName := "member"
	if req.Msg.IsLead {
		relName = "lead"
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceSetTeamMemberProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.SetTeamMemberResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			teamID := s.State.ResolveTeamIDContext(ctx, sess, tenantID, req.Msg.TeamId)
			if teamID == "" {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("team not found in tenant"))
			}
			if s.State.Authz != nil {
				tuple := authz.Relationship{
					ResourceType: authz.TypeTeam,
					ResourceID:   teamID,
					Relation:     relName,
					SubjectType:  authz.TypeUser,
					SubjectID:    memberID,
				}
				var zed string
				var rErr error
				if req.Msg.Remove {
					zed, rErr = s.State.Authz.DeleteRelationships(ctx, []authz.Relationship{tuple})
				} else {
					zed, rErr = s.State.Authz.UpsertRelationships(ctx, []authz.Relationship{tuple})
				}
				if rErr != nil {
					return nil, connect.NewError(connect.CodeInternal, rErr)
				}
				s.State.RecordZedToken(zed)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "team.member_updated", "openmsp://team/"+teamID, map[string]any{"subject": memberID, "relation": relName, "remove": req.Msg.Remove})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.SetTeamMemberResponse{Consistency: s.State.nextConsistency(), AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		if s.State.Authz != nil {
			tuple := authz.Relationship{
				ResourceType: authz.TypeTeam,
				ResourceID:   req.Msg.TeamId,
				Relation:     relName,
				SubjectType:  authz.TypeUser,
				SubjectID:    memberID,
			}
			if req.Msg.Remove {
				_, _ = s.State.Authz.DeleteRelationships(ctx, []authz.Relationship{tuple})
			} else {
				_, _ = s.State.Authz.UpsertRelationships(ctx, []authz.Relationship{tuple})
			}
		}
		seal := s.State.appendAuditLocked(tenantID, caller, "team.member_updated", "openmsp://team/"+req.Msg.TeamId, map[string]any{"subject": memberID, "remove": req.Msg.Remove})
		return &v1.SetTeamMemberResponse{Consistency: s.State.nextConsistency(), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) UpsertPartyRole(ctx context.Context, req *connect.Request[v1.UpsertPartyRoleRequest]) (*connect.Response[v1.UpsertPartyRoleResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	rel := strings.TrimSpace(req.Msg.SpicedbRelation)
	if rel == "" {
		rel = "client_requester"
	}
	if !allowedPartyRoleRelations[rel] {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("spicedb_relation %q is not an assignable tenant PartyRole relation", rel))
	}
	if (rel == "eligible_jit_operator" || rel == "msp_jit_peer_approver") && !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("only MSP operators may assign %q", rel))
	}
	if rel == "active_agent" && !caller.IsMSP() && caller.Role != "client_admin" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or tenant client_admin may assign active_agent"))
	}
	subID := id.CanonicalOrV5("actor", req.Msg.EngagedSubjectId)
	subType := authz.TypeUser
	if rel == "active_agent" {
		subType = authz.TypeAgentPrincipal
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceUpsertPartyRoleProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpsertPartyRoleResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			pr, uErr := s.State.PGStore.UpsertPartyRole(ctx, sess, &v1.PartyRole{
				TenantId:         tenantID,
				RoleName:         req.Msg.RoleName,
				EngagedSubjectId: subID,
				SpicedbRelation:  rel,
			})
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			if s.State.Authz != nil {
				zed, rErr := s.State.Authz.UpsertRelationships(ctx, []authz.Relationship{
					{ResourceType: authz.TypeTenantOrg, ResourceID: tenantID, Relation: rel, SubjectType: subType, SubjectID: subID},
				})
				if rErr != nil {
					return nil, connect.NewError(connect.CodeInternal, rErr)
				}
				s.State.RecordZedToken(zed)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "party_role.upserted", "openmsp://party_role/"+pr.Id, map[string]any{"role_name": pr.RoleName, "relation": pr.SpicedbRelation, "subject": subID})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpsertPartyRoleResponse{PartyRole: pr, Consistency: s.State.nextConsistency(), AuditSeal: seal}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		pr := &v1.PartyRole{
			Id:               s.State.nextID("pr"),
			TenantId:         tenantID,
			RoleName:         req.Msg.RoleName,
			EngagedSubjectId: subID,
			SpicedbRelation:  rel,
			Status:           "ACTIVE",
			CreatedAt:        timestamppb.Now(),
		}
		s.State.partyRoles[tenantID] = append(s.State.partyRoles[tenantID], pr)
		if s.State.Authz != nil {
			_, _ = s.State.Authz.UpsertRelationships(ctx, []authz.Relationship{
				{ResourceType: authz.TypeTenantOrg, ResourceID: tenantID, Relation: rel, SubjectType: subType, SubjectID: subID},
			})
		}
		seal := s.State.appendAuditLocked(tenantID, caller, "party_role.upserted", "openmsp://party_role/"+pr.Id, map[string]any{"role_name": pr.RoleName, "relation": pr.SpicedbRelation})
		return &v1.UpsertPartyRoleResponse{PartyRole: proto.Clone(pr).(*v1.PartyRole), Consistency: s.State.nextConsistency(), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListPartyRoles(ctx context.Context, req *connect.Request[v1.ListPartyRolesRequest]) (*connect.Response[v1.ListPartyRolesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var roles []*v1.PartyRole
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		roles, lErr = s.State.PGStore.ListPartyRoles(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		roles = CloneSlice(s.State.partyRoles[tenantID])
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(roles, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListPartyRolesResponse{PartyRoles: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) RevokePartyRole(ctx context.Context, req *connect.Request[v1.RevokePartyRoleRequest]) (*connect.Response[v1.RevokePartyRoleResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		pr, rErr := s.State.PGStore.RevokePartyRole(ctx, sess, tenantID, req.Msg.PartyRoleId)
		if rErr != nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("party role not found"))
		}
		if s.State.Authz != nil && allowedPartyRoleRelations[pr.SpicedbRelation] {
			subType := authz.TypeUser
			if pr.SpicedbRelation == "active_agent" {
				subType = authz.TypeAgentPrincipal
			}
			if zed, dErr := s.State.Authz.DeleteRelationships(ctx, []authz.Relationship{
				{ResourceType: authz.TypeTenantOrg, ResourceID: tenantID, Relation: pr.SpicedbRelation, SubjectType: subType, SubjectID: pr.EngagedSubjectId},
			}); dErr == nil {
				s.State.RecordZedToken(zed)
			}
		}
		if s.State.StreamBus != nil {
			_, _ = s.State.StreamBus.PublishScopeTombstone(ctx, "", tenantID, "party_role_revoked")
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "party_role.revoked", "openmsp://party_role/"+req.Msg.PartyRoleId, map[string]any{"party_role_id": req.Msg.PartyRoleId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.RevokePartyRoleResponse{Consistency: s.State.nextConsistency(), AuditSeal: seal}), nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	found := false
	for _, r := range s.State.partyRoles[tenantID] {
		if r.Id == req.Msg.PartyRoleId {
			r.Status = "REVOKED"
			found = true
			if s.State.Authz != nil && allowedPartyRoleRelations[r.SpicedbRelation] {
				subType := authz.TypeUser
				if r.SpicedbRelation == "active_agent" {
					subType = authz.TypeAgentPrincipal
				}
				_, _ = s.State.Authz.DeleteRelationships(ctx, []authz.Relationship{
					{ResourceType: authz.TypeTenantOrg, ResourceID: tenantID, Relation: r.SpicedbRelation, SubjectType: subType, SubjectID: r.EngagedSubjectId},
				})
			}
		}
	}
	if !found {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("party role not found"))
	}
	seal := s.State.appendAuditLocked(tenantID, caller, "party_role.revoked", "openmsp://party_role/"+req.Msg.PartyRoleId, map[string]any{"party_role_id": req.Msg.PartyRoleId})
	return connect.NewResponse(&v1.RevokePartyRoleResponse{Consistency: s.State.nextConsistency(), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertSubject(ctx context.Context, req *connect.Request[v1.UpsertSubjectRequest]) (*connect.Response[v1.UpsertSubjectResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceUpsertSubjectProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpsertSubjectResponse, error) {
		var hold *time.Time
		if req.Msg.IsPrivilegedNis2Role {
			exp := time.Now().UTC().Add(180 * 24 * time.Hour)
			hold = &exp
		}
		emailHMAC := ""
		if strings.TrimSpace(req.Msg.Email) != "" {
			emailHMAC = crypto.BlindEmailHMAC(s.State.emailPepper, tenantID, req.Msg.Email)
		}
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			subID := ""
			if strings.TrimSpace(req.Msg.ExternalIdpSubject) != "" {
				subID = id.CanonicalOrV5("actor", req.Msg.ExternalIdpSubject)
			}
			resolved, rErr := s.State.PGStore.RegisterSubjectWithFlags(
				ctx, sess, tenantID, subID, req.Msg.ExternalIdpSubject, emailHMAC,
				req.Msg.DisplayName, req.Msg.Email, req.Msg.IsExternalGuest, hold,
			)
			if rErr != nil {
				return nil, connect.NewError(connect.CodeInternal, rErr)
			}
			return &v1.UpsertSubjectResponse{Subject: resolved}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		if s.State.subjects[tenantID] == nil {
			s.State.subjects[tenantID] = make(map[string]*subjectVaultEntry)
		}
		pid := s.State.nextID("sub")
		dekHex, _ := crypto.RandomHexID(16)
		resolved := &v1.ResolvedSubject{
			SubjectPseudonymId: pid,
			DisplayName:        req.Msg.DisplayName,
			Email:              req.Msg.Email,
			IsExternalGuest:    req.Msg.IsExternalGuest,
		}
		s.State.subjects[tenantID][pid] = &subjectVaultEntry{
			Resolved:   resolved,
			EmailHMAC:  emailHMAC,
			DEK:        []byte(dekHex),
			NIS2HoldAt: hold,
		}
		return &v1.UpsertSubjectResponse{Subject: proto.Clone(resolved).(*v1.ResolvedSubject)}, nil
	})
}

func (s *ControlPlaneServer) BatchResolveSubjects(ctx context.Context, req *connect.Request[v1.BatchResolveSubjectsRequest]) (*connect.Response[v1.BatchResolveSubjectsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var out []*v1.ResolvedSubject
		seen := make(map[string]bool)
		for _, pid := range req.Msg.SubjectPseudonymIds {
			canon := id.CanonicalOrV5("actor", pid)
			if seen[canon] {
				continue
			}
			if sub, rErr := s.State.PGStore.ResolveSubject(ctx, sess, tenantID, canon); rErr == nil && sub != nil {
				seen[sub.SubjectPseudonymId] = true
				out = append(out, sub)
			}
		}
		if strings.TrimSpace(req.Msg.LookupByEmail) != "" {
			blind := crypto.BlindEmailHMAC(s.State.emailPepper, tenantID, req.Msg.LookupByEmail)
			if sub, rErr := s.State.PGStore.ResolveSubjectByEmailHMAC(ctx, sess, tenantID, blind); rErr == nil && sub != nil && !seen[sub.SubjectPseudonymId] {
				out = append(out, sub)
			}
		}
		return connect.NewResponse(&v1.BatchResolveSubjectsResponse{Subjects: out}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	vault := s.State.subjects[tenantID]
	var out []*v1.ResolvedSubject
	for _, pid := range req.Msg.SubjectPseudonymIds {
		if entry, ok := vault[pid]; ok {
			out = append(out, proto.Clone(entry.Resolved).(*v1.ResolvedSubject))
		}
	}
	if req.Msg.LookupByEmail != "" {
		blind := crypto.BlindEmailHMAC(s.State.emailPepper, tenantID, req.Msg.LookupByEmail)
		for _, entry := range vault {
			if entry.EmailHMAC == blind {
				out = append(out, proto.Clone(entry.Resolved).(*v1.ResolvedSubject))
			}
		}
	}
	return connect.NewResponse(&v1.BatchResolveSubjectsResponse{Subjects: out}), nil
}

func (s *ControlPlaneServer) EraseSubjectPii(ctx context.Context, req *connect.Request[v1.EraseSubjectPiiRequest]) (*connect.Response[v1.EraseSubjectPiiResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Msg.GdprRequestReference) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("gdpr_request_reference is required"))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceEraseSubjectPiiProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.EraseSubjectPiiResponse, error) {
		now := time.Now().UTC()

		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			subID := id.CanonicalOrV5("actor", req.Msg.SubjectPseudonymId)
			eErr := s.State.PGStore.EraseSubjectPersonalData(ctx, sess, tenantID, subID, now)
			if eErr != nil {
				var holdErr *postgres.NIS2ForensicHoldError
				if errors.As(eErr, &holdErr) {
					seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "subject.pii_erasure_deferred_nis2", "openmsp://subject/"+subID, map[string]any{"gdpr_ref": req.Msg.GdprRequestReference})
					if aErr != nil {
						return nil, connect.NewError(connect.CodeInternal, aErr)
					}
					return &v1.EraseSubjectPiiResponse{
						DekShredded:                false,
						DeferredByNis2ForensicHold: true,
						HoldExpiresAt:              timestamppb.New(holdErr.HoldExpiresAt),
						AuditSeal:                  seal,
					}, nil
				}
				return nil, connect.NewError(connect.CodeNotFound, eErr)
			}
			if rErr := s.State.ReembedKnowledgeForErasedSubjectContext(ctx, sess, tenantID, subID); rErr != nil {
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("gdpr knowledge vector scrub failed: %w", rErr))
			}
			provID, _ := s.State.ProviderIDs()
			purgeSess := postgres.SessionContext{
				ScopeMode:           "system_projector",
				ProviderID:          provID,
				AuthorizedTenantIDs: []string{tenantID},
				WriteTenantID:       tenantID,
			}
			subjAtts, lErr := s.State.PGStore.ListSubjectAttachmentObjectKeys(ctx, purgeSess, tenantID, subID)
			if lErr != nil {
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("gdpr list subject attachments failed: %w", lErr))
			}
			for _, item := range subjAtts {
				if s.State.ObjectStore != nil && strings.TrimSpace(item.ObjectStoreKey) != "" {
					if dErr := s.State.ObjectStore.DeleteObject(ctx, s.State.ObjectStore.AttachmentsBucket(), item.ObjectStoreKey); dErr != nil {
						return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("gdpr delete subject S3 attachment %s failed: %w", item.ID, dErr))
					}
				}
				if dErr := s.State.PGStore.DeleteAttachment(ctx, purgeSess, tenantID, item.ID); dErr != nil && !errors.Is(dErr, pgx.ErrNoRows) {
					return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("gdpr delete subject attachment row %s failed: %w", item.ID, dErr))
				}
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "subject.pii_dek_shredded", "openmsp://subject/"+subID, map[string]any{"gdpr_ref": req.Msg.GdprRequestReference})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.EraseSubjectPiiResponse{
				DekShredded: true,
				AuditSeal:   seal,
			}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		canonSubID := id.CanonicalOrV5("actor", req.Msg.SubjectPseudonymId)
		entry, ok := s.State.subjects[tenantID][req.Msg.SubjectPseudonymId]
		lookupKey := req.Msg.SubjectPseudonymId
		if !ok {
			entry, ok = s.State.subjects[tenantID][canonSubID]
			lookupKey = canonSubID
		}
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("subject not found"))
		}
		if entry.NIS2HoldAt != nil && now.Before(*entry.NIS2HoldAt) {
			seal := s.State.appendAuditLocked(tenantID, caller, "subject.pii_erasure_deferred_nis2", "openmsp://subject/"+lookupKey, map[string]any{"gdpr_ref": req.Msg.GdprRequestReference})
			return &v1.EraseSubjectPiiResponse{
				DekShredded:                false,
				DeferredByNis2ForensicHold: true,
				HoldExpiresAt:              timestamppb.New(*entry.NIS2HoldAt),
				AuditSeal:                  seal,
			}, nil
		}
		for attID, att := range s.State.attachments {
			if att != nil && att.TenantId == tenantID && id.CanonicalOrV5("actor", att.UploadedByPseudonymId) == canonSubID {
				if k := strings.TrimSpace(s.State.attachmentKeys[attID]); s.State.ObjectStore != nil && k != "" {
					if dErr := s.State.ObjectStore.DeleteObject(ctx, s.State.ObjectStore.AttachmentsBucket(), k); dErr != nil {
						return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("gdpr delete subject S3 attachment %s failed: %w", attID, dErr))
					}
				}
				delete(s.State.attachments, attID)
				delete(s.State.attachmentKeys, attID)
			}
		}
		entry.DEK = nil
		entry.EmailHMAC = ""
		entry.Resolved.DisplayName = "[GDPR-SHREDDED]"
		entry.Resolved.Email = ""
		entry.Resolved.IsShredded = true
		if rErr := s.State.ReembedKnowledgeForErasedSubjectContext(ctx, postgres.SessionContext{}, tenantID, lookupKey); rErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("gdpr knowledge vector scrub failed: %w", rErr))
		}
		seal := s.State.appendAuditLocked(tenantID, caller, "subject.pii_dek_shredded", "openmsp://subject/"+lookupKey, map[string]any{"gdpr_ref": req.Msg.GdprRequestReference})
		return &v1.EraseSubjectPiiResponse{
			DekShredded: true,
			AuditSeal:   seal,
		}, nil
	})
}

func (s *ControlPlaneServer) hasActiveTenantTicketOrAlarmLocked(tenantID, ticketOrAlarmRef string) (string, bool) {
	ref := strings.TrimSpace(ticketOrAlarmRef)
	if ref == "" {
		return "", false
	}
	if wi := s.findWorkItemLocked(tenantID, ref); wi != nil {
		if !isTerminalWorkItemState(wi.LifecycleState) {
			return wi.Id, true
		}
	}
	if al, ok := s.State.alarms[ref]; ok && al.TenantId == tenantID {
		if al.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED {
			return al.WorkItemId, true
		}
	}
	return "", false
}

func (s *ControlPlaneServer) verifyActiveTicketForJITPostgres(ctx context.Context, tenantID, ticketRef string) (string, bool, error) {
	provID, _ := s.State.ProviderIDs()
	sysSess := postgres.SessionContext{
		ScopeMode:           "system_projector",
		ProviderID:          provID,
		AuthorizedTenantIDs: []string{tenantID},
	}
	candidateWIID := strings.TrimSpace(ticketRef)
	if !id.IsUUID(candidateWIID) {
		if wi, err := s.State.PGStore.GetWorkItem(ctx, sysSess, tenantID, candidateWIID); err == nil && wi != nil {
			candidateWIID = wi.Id
		}
	}
	if id.IsUUID(candidateWIID) {
		if ok, err := s.State.PGStore.VerifyOpenWorkItemForJIT(ctx, sysSess, provID, tenantID, candidateWIID); err == nil && ok {
			return candidateWIID, true, nil
		}
		if al, err := s.State.PGStore.GetAlarm(ctx, sysSess, tenantID, candidateWIID); err == nil && al != nil && al.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED {
			if al.WorkItemId != "" {
				return al.WorkItemId, true, nil
			}
			return al.Id, true, nil
		}
	}
	return "", false, nil
}

func (s *ControlPlaneServer) RequestJitElevation(ctx context.Context, req *connect.Request[v1.RequestJitElevationRequest]) (*connect.Response[v1.RequestJitElevationResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may request JIT elevation"))
	}
	ticketRef := strings.TrimSpace(req.Msg.VerifiedWorkItemId)
	just := strings.TrimSpace(req.Msg.Justification)
	if ticketRef == "" || just == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("verified_work_item_id and justification are required"))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	t, exists, _ := s.State.LookupTenantInternal(ctx, tenantID)
	if !exists || t == nil || t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}

	if s.State.Drivers.Authz == drivers.AuthzSpiceDB && s.State.Authz != nil {
		allowed, zed, cErr := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeTenantOrg,
			ResourceID:   t.Id,
			Permission:   "request_jit_elevation",
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  authz.ConsistencyFullyConsistent,
			Now:          time.Now().UTC(),
		})
		if cErr != nil {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("SpiceDB request_jit_elevation check failed closed: %w", cErr))
		}
		s.State.RecordZedToken(zed)
		if !allowed {
			return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("actor is not an eligible_jit_operator on tenant %q", t.Id))
		}
	}

	return runIdempotent(ctx, s.State, caller, t.Id, openmspv1connect.PartyServiceRequestJitElevationProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.RequestJitElevationResponse, error) {
		dur := int(req.Msg.DurationSeconds)
		if dur <= 0 {
			dur = 1800
		}
		if maxDur := int(t.GetAutonomyGovernance().GetMaxJitDurationSecs()); maxDur > 0 && dur > maxDur {
			dur = maxDur
		}
		maxCeilingSecs := int(t.GetAutonomyGovernance().GetMaxJitDurationSecs())
		if maxCeilingSecs <= 0 {
			maxCeilingSecs = max(dur, 3600)
		}
		now := time.Now().UTC()
		exp := now.Add(time.Duration(dur) * time.Second)
		maxAllowedAt := now.Add(time.Duration(maxCeilingSecs) * time.Second)
		mode := t.GetAutonomyGovernance().GetJitApprovalMode()

		if s.State.PGStore != nil {
			matchedWIID, activeMatch, _ := s.verifyActiveTicketForJITPostgres(ctx, t.Id, ticketRef)
			if !activeMatch {
				return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("verified_work_item_id %q does not match an active open WorkItem or Alarm in tenant %q", ticketRef, t.Id))
			}
			provID, _ := s.State.ProviderIDs()
			jitReqSess := postgres.SessionContext{
				ScopeMode:           postgres.MapRoleToScopeMode(caller.Role),
				ProviderID:          provID,
				ActorPseudonymID:    caller.SubjectID,
				AuthorizedTenantIDs: []string{t.Id},
				WriteTenantID:       t.Id,
			}

			state := v1.JitGrantState_JIT_GRANT_STATE_ACTIVE
			pendingAprID := ""
			var requireClientCosign bool

			switch mode {
			case v1.JitApprovalMode_JIT_APPROVAL_MODE_SELF_SERVICE_TICKET_VERIFIED:
				state = v1.JitGrantState_JIT_GRANT_STATE_ACTIVE
			case v1.JitApprovalMode_JIT_APPROVAL_MODE_MSP_PEER_DUAL_CONTROL:
				state = v1.JitGrantState_JIT_GRANT_STATE_PENDING_MSP_PEER_APPROVAL
				requireClientCosign = false
			default:
				state = v1.JitGrantState_JIT_GRANT_STATE_PENDING_CUSTOMER_LOCKBOX
				requireClientCosign = true
			}

			var seal *v1.AuditSeal
			if state == v1.JitGrantState_JIT_GRANT_STATE_ACTIVE {
				if s.State.Authz != nil {
					zed, gErr := s.State.Authz.GrantJITElevation(ctx, t.Id, caller.SubjectID, matchedWIID, exp, maxAllowedAt)
					if gErr != nil {
						return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("SpiceDB JIT grant failed: %w", gErr))
					}
					s.State.RecordZedToken(zed)
				}
				var aErr error
				seal, aErr = s.State.AppendAuditContext(ctx, jitReqSess, t.Id, caller, "jit.elevation_requested", "openmsp://tenant/"+t.Id, map[string]any{
					"verified_work_item_id": matchedWIID,
					"justification":         just,
					"state":                 state.String(),
					"duration_seconds":      dur,
				})
				if aErr != nil {
					return nil, connect.NewError(connect.CodeInternal, aErr)
				}
			} else {
				pendingAprID = id.NewV7()
				payloadMap := map[string]any{
					"requester_subject_id":    caller.SubjectID,
					"tenant_id":               t.Id,
					"verified_work_item_id":   matchedWIID,
					"verified_ticket_ref":     ticketRef,
					"duration_seconds":        dur,
					"max_allowed_ceiling_sec": maxCeilingSecs,
					"justification":           just,
				}
				canonicalBytes, jcsSHA, _ := audit.CanonicalizeJCS(payloadMap)
				fallbackRel := "tenant_org#approve_jit_msp_peer"
				if requireClientCosign {
					fallbackRel = "tenant_org#approve_jit_customer_lockbox"
				}
				apr := &v1.ApprovalRequestSummary{
					Id:                      pendingAprID,
					TenantId:                t.Id,
					SubjectKind:             "JIT_BREAK_GLASS",
					WorkItemId:              matchedWIID,
					RequesterPseudonymId:    caller.SubjectID,
					McpToolName:             "jit.elevateMspAccess",
					CurrentPayloadJson:      string(canonicalBytes),
					CurrentPayloadJcsSha256: jcsSHA,
					Quorum: &v1.RequiredApprovalQuorum{
						RequireClientProdCosign: requireClientCosign,
						FallbackSpicedbRelation: fallbackRel,
						EnforceFourEyes:         true,
					},
					Status:    "PENDING",
					ExpiresAt: timestamppb.New(now.Add(30 * time.Minute)),
					CreatedAt: timestamppb.New(now),
				}
				auditIn := s.State.BuildAuditInput(t.Id, caller, "jit.elevation_requested", "openmsp://tenant/"+t.Id, map[string]any{
					"verified_work_item_id": matchedWIID,
					"justification":         just,
					"state":                 state.String(),
					"approval_request_id":   pendingAprID,
				})
				sqlSubjectKind := "jit_msp_peer"
				if requireClientCosign {
					sqlSubjectKind = "jit_customer_lockbox"
				}
				if cErr := s.State.PGStore.CreateApprovalRequestWithAudit(ctx, jitReqSess, apr, sqlSubjectKind, "jit-"+pendingAprID, true, &auditIn); cErr != nil {
					return nil, connect.NewError(connect.CodeInternal, cErr)
				}
				seal = &v1.AuditSeal{
					TenantId:         t.Id,
					ActorPseudonymId: caller.SubjectID,
					ActorKind:        postgres.ToSQLAuditActorKind(caller.Role),
					Action:           "jit.elevation_requested",
					TargetUri:        "openmsp://tenant/" + t.Id,
					JcsPayloadSha256: jcsSHA,
					TraceId:          auditIn.TraceID,
				}
			}

			return &v1.RequestJitElevationResponse{
				TenantId:                 t.Id,
				State:                    state,
				PendingApprovalRequestId: pendingAprID,
				ExpiresAt:                timestamppb.New(exp),
				Consistency:              s.State.nextConsistency(),
				AuditSeal:                seal,
			}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		matchedWIID, activeMatch := s.hasActiveTenantTicketOrAlarmLocked(t.Id, ticketRef)
		if !activeMatch {
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("verified_work_item_id %q does not match an active open WorkItem or Alarm in tenant %q", ticketRef, t.Id))
		}

		state := v1.JitGrantState_JIT_GRANT_STATE_ACTIVE
		pendingAprID := ""
		switch mode {
		case v1.JitApprovalMode_JIT_APPROVAL_MODE_SELF_SERVICE_TICKET_VERIFIED:
			state = v1.JitGrantState_JIT_GRANT_STATE_ACTIVE
		case v1.JitApprovalMode_JIT_APPROVAL_MODE_MSP_PEER_DUAL_CONTROL:
			state = v1.JitGrantState_JIT_GRANT_STATE_PENDING_MSP_PEER_APPROVAL
			pendingAprID = s.createJitBreakGlassApprovalLocked(t.Id, matchedWIID, caller.SubjectID, ticketRef, just, dur, false, now)
		default:
			state = v1.JitGrantState_JIT_GRANT_STATE_PENDING_CUSTOMER_LOCKBOX
			pendingAprID = s.createJitBreakGlassApprovalLocked(t.Id, matchedWIID, caller.SubjectID, ticketRef, just, dur, true, now)
		}

		gk := t.Id + "|" + caller.SubjectID
		if existing, has := s.State.jitGrants[gk]; !has || existing.State != v1.JitGrantState_JIT_GRANT_STATE_ACTIVE || now.After(existing.ExpiresAt) || state == v1.JitGrantState_JIT_GRANT_STATE_ACTIVE {
			s.State.jitGrants[gk] = &jitElevationGrant{
				TenantID:          t.Id,
				SubjectID:         caller.SubjectID,
				ApprovalRequestID: pendingAprID,
				DurationSeconds:   dur,
				State:             state,
				ExpiresAt:         exp,
			}
		}

		seal := s.State.appendAuditLocked(t.Id, caller, "jit.elevation_requested", "openmsp://tenant/"+t.Id, map[string]any{
			"verified_work_item_id": req.Msg.VerifiedWorkItemId,
			"justification":         just,
			"state":                 state.String(),
			"approval_request_id":   pendingAprID,
		})
		return &v1.RequestJitElevationResponse{
			TenantId:                 t.Id,
			State:                    state,
			PendingApprovalRequestId: pendingAprID,
			ExpiresAt:                timestamppb.New(exp),
			Consistency:              s.State.nextConsistency(),
			AuditSeal:                seal,
		}, nil
	})
}

func (s *ControlPlaneServer) createJitBreakGlassApprovalLocked(tenantID, workItemID, requesterSub, ticketRef, justification string, durSecs int, requireClientCosign bool, now time.Time) string {
	aprID := s.State.nextID("apr-lockbox")
	payloadMap := map[string]any{
		"requester_subject_id":  requesterSub,
		"tenant_id":             tenantID,
		"verified_work_item_id": workItemID,
		"verified_ticket_ref":   ticketRef,
		"duration_seconds":      durSecs,
		"justification":         justification,
	}
	canonicalBytes, jcsSHA, _ := audit.CanonicalizeJCS(payloadMap)
	apr := &v1.ApprovalRequestSummary{
		Id:                      aprID,
		TenantId:                tenantID,
		SubjectKind:             "JIT_BREAK_GLASS",
		WorkItemId:              workItemID,
		RequesterPseudonymId:    requesterSub,
		McpToolName:             "jit.elevateMspAccess",
		CurrentPayloadJson:      string(canonicalBytes),
		CurrentPayloadJcsSha256: jcsSHA,
		Quorum: &v1.RequiredApprovalQuorum{
			RequireClientProdCosign: requireClientCosign,
			EnforceFourEyes:         true,
		},
		Status:    "PENDING",
		ExpiresAt: timestamppb.New(now.Add(30 * time.Minute)),
		CreatedAt: timestamppb.New(now),
	}
	s.State.approvals[aprID] = apr
	s.State.emitDeltaLocked(tenantID, v1.SyncCollection_SYNC_COLLECTION_APPROVALS, apr.Id, 1, v1.DeltaKind_DELTA_KIND_UPSERT, apr)
	return aprID
}

func (s *ControlPlaneServer) RevokeJitElevation(ctx context.Context, req *connect.Request[v1.RevokeJitElevationRequest]) (*connect.Response[v1.RevokeJitElevationResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	isOwnClientAdmin := caller.Role == "client_admin" && caller.BoundTenantID == tenantID
	if !caller.IsMSP() && !isOwnClientAdmin {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("not authorized to revoke JIT elevation"))
	}
	if isOwnClientAdmin {
		if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
			return nil, err
		}
	}

	if s.State.PGStore != nil {
		t, exists, _ := s.State.LookupTenantInternal(ctx, tenantID)
		if !exists || t == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
		}
		if s.State.Authz != nil {
			var zed string
			var rErr error
			if isOwnClientAdmin {
				zed, rErr = s.State.Authz.RevokeAllTenantJITElevations(ctx, t.Id)
			} else {
				zed, rErr = s.State.Authz.RevokeJITElevation(ctx, t.Id, caller.SubjectID)
			}
			if rErr != nil {
				return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("SpiceDB JIT revocation failed: %w", rErr))
			}
			s.State.RecordZedToken(zed)
		}
		if s.State.StreamBus != nil {
			if _, pErr := s.State.StreamBus.PublishScopeTombstone(ctx, "", t.Id, "jit_revoked"); pErr != nil {
				return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("publish JIT revocation: %w", pErr))
			}
		}
		provID, _ := s.State.ProviderIDs()
		revSess := postgres.SessionContext{
			ScopeMode:           postgres.MapRoleToScopeMode(caller.Role),
			ActorRole:           caller.Role,
			ProviderID:          provID,
			ActorPseudonymID:    caller.SubjectID,
			AuthorizedTenantIDs: []string{t.Id},
			WriteTenantID:       t.Id,
		}
		seal, aErr := s.State.AppendAuditContext(ctx, revSess, t.Id, caller, "jit.elevation_revoked", "openmsp://tenant/"+t.Id, map[string]any{"revoked_by": caller.SubjectID, "revoked_all_tenant_jit": isOwnClientAdmin})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.RevokeJitElevationResponse{
			Consistency: s.State.nextConsistency(),
			AuditSeal:   seal,
		}), nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if caller.IsMSP() {
		delete(s.State.jitGrants, tenantID+"|"+caller.SubjectID)
		if s.State.Authz != nil {
			if zed, rErr := s.State.Authz.RevokeJITElevation(ctx, tenantID, caller.SubjectID); rErr == nil {
				s.State.RecordZedToken(zed)
			}
		}
	} else {
		for k, g := range s.State.jitGrants {
			if g.TenantID == tenantID {
				delete(s.State.jitGrants, k)
			}
		}
		if s.State.Authz != nil {
			if zed, rErr := s.State.Authz.RevokeAllTenantJITElevations(ctx, tenantID); rErr == nil {
				s.State.RecordZedToken(zed)
			}
		}
	}
	s.State.emitDeltaLocked(tenantID, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, "*", 0, v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE, nil)
	seal := s.State.appendAuditLocked(tenantID, caller, "jit.elevation_revoked", "openmsp://tenant/"+tenantID, map[string]any{"revoked_by": caller.SubjectID})
	return connect.NewResponse(&v1.RevokeJitElevationResponse{
		Consistency: s.State.nextConsistency(),
		AuditSeal:   seal,
	}), nil
}

// =============================================================================
// 2. TopologyServiceHandler
// =============================================================================

func sidLayerToString(l v1.SidEntityLayer) string {
	switch l {
	case v1.SidEntityLayer_SID_ENTITY_LAYER_PARTY:
		return "party"
	case v1.SidEntityLayer_SID_ENTITY_LAYER_AGREEMENT:
		return "agreement"
	case v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE:
		return "customer_facing_service"
	case v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE_FACING_SERVICE:
		return "resource_facing_service"
	case v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE:
		return "resource"
	case v1.SidEntityLayer_SID_ENTITY_LAYER_IDENTITY:
		return "identity"
	case v1.SidEntityLayer_SID_ENTITY_LAYER_CHANGE_EVENT:
		return "change_event"
	case v1.SidEntityLayer_SID_ENTITY_LAYER_ALARM:
		return "alarm"
	default:
		return ""
	}
}

func stringToSidLayer(l string) v1.SidEntityLayer {
	switch l {
	case "party":
		return v1.SidEntityLayer_SID_ENTITY_LAYER_PARTY
	case "agreement":
		return v1.SidEntityLayer_SID_ENTITY_LAYER_AGREEMENT
	case "customer_facing_service":
		return v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE
	case "resource_facing_service":
		return v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE_FACING_SERVICE
	case "resource":
		return v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE
	case "identity":
		return v1.SidEntityLayer_SID_ENTITY_LAYER_IDENTITY
	case "change_event":
		return v1.SidEntityLayer_SID_ENTITY_LAYER_CHANGE_EVENT
	case "alarm":
		return v1.SidEntityLayer_SID_ENTITY_LAYER_ALARM
	default:
		return v1.SidEntityLayer_SID_ENTITY_LAYER_UNSPECIFIED
	}
}

func nodeSnapToProto(n graph.NodeSnapshot, now time.Time) *v1.SidGraphNode {
	propsRaw, _ := json.Marshal(n.MergedProperties)
	srcRaw, _ := json.Marshal(n.ActiveSources)
	fp := v1.FreshnessPolicy_FRESHNESS_POLICY_CONNECTOR_HEARTBEAT_TTL
	if n.FreshnessPolicy == "human_attested" {
		fp = v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED
	}
	return &v1.SidGraphNode{
		TenantId:                n.TenantID,
		SidUri:                  n.SidURI,
		SidLayer:                stringToSidLayer(n.SidLayer),
		Subtype:                 n.Subtype,
		DisplayName:             n.DisplayName,
		PropertiesJson:          string(propsRaw),
		ActiveSourcesJson:       string(srcRaw),
		FreshnessPolicy:         fp,
		RequireClientProdCosign: n.RequireClientProdCosign,
		IsStale:                 n.StaleAfterEpochMS <= now.UnixMilli(),
		UpdatedAt:               timestamppb.New(n.UpdatedAt),
	}
}

func edgeSnapToProto(e graph.EdgeSnapshot) *v1.SidGraphEdge {
	return &v1.SidGraphEdge{
		SubjectTenantId:        e.SubjectTenantID,
		SourceUri:              e.SubjectURI,
		Predicate:              e.Predicate,
		ObjectTenantId:         e.ObjectTenantID,
		TargetUri:              e.ObjectURI,
		HighestSourceConnector: e.HighestSource,
	}
}

func (s *ControlPlaneServer) UpsertEntityAliases(ctx context.Context, req *connect.Request[v1.UpsertEntityAliasesRequest]) (*connect.Response[v1.UpsertEntityAliasesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.TopologyServiceUpsertEntityAliasesProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpsertEntityAliasesResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			cnt, uErr := s.State.PGStore.UpsertEntityAliases(ctx, sess, tenantID, req.Msg.Aliases)
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			return &v1.UpsertEntityAliasesResponse{UpsertedCount: cnt}, nil
		}
		for _, al := range req.Msg.Aliases {
			s.State.Graph.UpsertAlias(tenantID, al.AliasUri, al.CanonicalSidUri)
		}
		return &v1.UpsertEntityAliasesResponse{UpsertedCount: int32(len(req.Msg.Aliases))}, nil
	})
}

func (s *ControlPlaneServer) ListEntityAliases(ctx context.Context, req *connect.Request[v1.ListEntityAliasesRequest]) (*connect.Response[v1.ListEntityAliasesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var out []*v1.EntityAlias
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		out, lErr = s.State.PGStore.ListEntityAliases(ctx, sess, tenantID, req.Msg.CanonicalSidUri)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		m := s.State.Graph.ListAliases(tenantID, req.Msg.CanonicalSidUri)
		for alias, canonical := range m {
			out = append(out, &v1.EntityAlias{AliasUri: alias, CanonicalSidUri: canonical, UpdatedAt: timestamppb.Now()})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].AliasUri < out[j].AliasUri })
	}
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListEntityAliasesResponse{Aliases: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) DeleteEntityAlias(ctx context.Context, req *connect.Request[v1.DeleteEntityAliasRequest]) (*connect.Response[v1.DeleteEntityAliasResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		if dErr := s.State.PGStore.DeleteEntityAlias(ctx, sess, tenantID, req.Msg.AliasUri); dErr != nil {
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "topology.alias_deleted", req.Msg.AliasUri, map[string]any{"alias_uri": req.Msg.AliasUri})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteEntityAliasResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	s.State.Graph.DeleteAlias(tenantID, req.Msg.AliasUri)
	seal := s.State.appendAuditLocked(tenantID, caller, "topology.alias_deleted", req.Msg.AliasUri, map[string]any{"alias_uri": req.Msg.AliasUri})
	return connect.NewResponse(&v1.DeleteEntityAliasResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) IngestAssertions(ctx context.Context, req *connect.Request[v1.IngestAssertionsRequest]) (*connect.Response[v1.IngestAssertionsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.TopologyServiceIngestAssertionsProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.IngestAssertionsResponse, error) {
		sourceConn := "api-direct"
		maxPrio := 80
		if caller.IsMSP() && req.Msg.ConnectorBindingId == "" {
			sourceConn = "human-attestation"
			maxPrio = 100
		}
		if strings.TrimSpace(req.Msg.ConnectorBindingId) != "" {
			if s.State.PGStore != nil {
				sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, "", true)
				if sErr != nil {
					return nil, sErr
				}
				if cb, gErr := s.State.PGStore.GetConnectorBinding(ctx, sess, tenantID, req.Msg.ConnectorBindingId); gErr == nil && cb != nil {
					sourceConn = cb.ConnectorType
					maxPrio = int(cb.MaxSourcePrio)
				}
			} else {
				s.State.mu.RLock()
				if cb, ok := s.State.connectors[req.Msg.ConnectorBindingId]; ok && cb.TenantId == tenantID {
					sourceConn = cb.ConnectorType
					maxPrio = int(cb.MaxSourcePrio)
				}
				s.State.mu.RUnlock()
			}
		}

		accepted, applyErr := s.applyProtoAssertionsContext(ctx, tenantID, sourceConn, maxPrio, caller.IsMSP(), req.Msg.Assertions)
		if applyErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, applyErr)
		}
		seq := s.State.jetstreamSeq.Load()
		return &v1.IngestAssertionsResponse{
			AcceptedCount:      int32(accepted),
			LatestJetstreamSeq: seq,
		}, nil
	})
}

func (s *ControlPlaneServer) applyProtoAssertions(tenantID, sourceConn string, sourcePrio int, callerIsMSP bool, inputs []*v1.GraphAssertionInput) (int, error) {
	return s.applyProtoAssertionsContext(context.Background(), tenantID, sourceConn, sourcePrio, callerIsMSP, inputs)
}

func (s *ControlPlaneServer) applyProtoAssertionsContext(ctx context.Context, tenantID, sourceConn string, sourcePrio int, callerIsMSP bool, inputs []*v1.GraphAssertionInput) (int, error) {
	if len(inputs) == 0 {
		return 0, nil
	}
	now := time.Now().UTC()
	provID, rootInfraID := s.State.ProviderIDs()

	// B16: Pre-validate EVERY assertion in the batch before committing ANY row so malformed
	// items never leave partial prefixes committed in PostgreSQL or memory!
	batch := make([]graph.Assertion, 0, len(inputs))
	authSet := map[string]bool{tenantID: true}
	if callerIsMSP && rootInfraID != "" {
		authSet[rootInfraID] = true
	}

	for idx, in := range inputs {
		if in == nil {
			return 0, fmt.Errorf("assertion[%d]: nil assertion input", idx)
		}
		kind := "node_upsert"
		switch in.AssertionKind {
		case v1.AssertionKind_ASSERTION_KIND_UNSPECIFIED, v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT:
			kind = "node_upsert"
		case v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE:
			kind = "node_retire"
		case v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT:
			kind = "edge_upsert"
		case v1.AssertionKind_ASSERTION_KIND_EDGE_RETIRE:
			kind = "edge_retire"
		default:
			return 0, fmt.Errorf("assertion[%d]: unsupported assertion_kind %v", idx, in.AssertionKind)
		}
		subjURI := strings.TrimSpace(in.SubjectUri)
		if subjURI == "" {
			return 0, fmt.Errorf("assertion[%d]: subject_uri is required", idx)
		}
		if kind == "edge_upsert" || kind == "edge_retire" {
			if strings.TrimSpace(in.Predicate) == "" {
				return 0, fmt.Errorf("assertion[%d]: predicate is required for edge assertions", idx)
			}
			if strings.TrimSpace(in.ObjectUri) == "" {
				return 0, fmt.Errorf("assertion[%d]: object_uri is required for edge assertions", idx)
			}
		}
		attrs := map[string]any{}
		if strings.TrimSpace(in.AttributesJson) != "" {
			if err := json.Unmarshal([]byte(in.AttributesJson), &attrs); err != nil {
				return 0, fmt.Errorf("assertion[%d]: invalid attributes_json: %w", idx, err)
			}
		}
		objTID := strings.TrimSpace(in.ObjectTenantId)
		if objTID != "" && objTID != tenantID {
			if !callerIsMSP {
				return 0, fmt.Errorf("assertion[%d]: only MSP operators may assert cross-tenant shared-infrastructure edges", idx)
			}
			if tenantID != rootInfraID && objTID != rootInfraID {
				return 0, fmt.Errorf("assertion[%d]: cross-tenant graph edges are restricted strictly to provider root_infra_tenant_id", idx)
			}
			authSet[objTID] = true
		}
		fp := "connector_heartbeat_ttl"
		if in.FreshnessPolicy == v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED {
			fp = "human_attested"
		}
		batch = append(batch, graph.Assertion{
			TenantID:        tenantID,
			Kind:            kind,
			SubjectLayer:    sidLayerToString(in.SubjectLayer),
			SubjectURI:      subjURI,
			SubjectSubtype:  strings.TrimSpace(in.SubjectSubtype),
			Predicate:       strings.TrimSpace(in.Predicate),
			ObjectTenantID:  objTID,
			ObjectLayer:     sidLayerToString(in.ObjectLayer),
			ObjectURI:       strings.TrimSpace(in.ObjectUri),
			Attributes:      attrs,
			SourceConnector: sourceConn,
			SourcePriority:  sourcePrio,
			FreshnessPolicy: fp,
			TTLSeconds:      int(in.TtlSeconds),
			CallerIsMSP:     callerIsMSP,
			Now:             now,
		})
	}

	if s.State.PGStore != nil {
		scope := "client_it"
		if callerIsMSP {
			scope = "platform_admin"
		}
		authIDs := make([]string, 0, len(authSet))
		for tid := range authSet {
			authIDs = append(authIDs, tid)
		}
		sort.Strings(authIDs)
		accepted, err := s.State.PGStore.AssertTopologyBatch(ctx, postgres.SessionContext{
			ProviderID:          provID,
			ScopeMode:           scope,
			AuthorizedTenantIDs: authIDs,
			WriteTenantID:       tenantID,
		}, batch)
		if err != nil {
			return 0, err
		}
		// Synchronize CFS SpiceDB anchors after atomic SQL batch commit
		if s.State.Authz != nil {
			var cfsRels []authz.Relationship
			for _, ga := range batch {
				if ga.Kind == "node_upsert" && ga.SubjectLayer == "customer_facing_service" {
					cfsObj := authz.SafeObjectID("cfs:"+tenantID, ga.SubjectURI)
					cfsRels = append(cfsRels, authz.Relationship{
						ResourceType: authz.TypeCustomerFacingService,
						ResourceID:   cfsObj,
						Relation:     "tenant",
						SubjectType:  authz.TypeTenantOrg,
						SubjectID:    tenantID,
					})
				}
			}
			if len(cfsRels) > 0 {
				if zed, rErr := s.State.Authz.UpsertRelationships(ctx, cfsRels); rErr == nil {
					s.State.RecordZedToken(zed)
				}
			}
		}
		return accepted, nil
	}

	// Memory mode: apply pre-validated batch atomically under state lock, updating temporal
	// resource presence intervals (`B24`) and emitting TMF638/TMF639 webhook triggers (`B21`).
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	for idx, ga := range batch {
		in := inputs[idx]
		if err := s.State.Graph.ApplyAssertion(ga); err != nil {
			return idx, err
		}
		if ga.Kind == "node_upsert" {
			s.State.recordMemoryResourcePresenceLocked(tenantID, ga.SubjectURI, ga.SubjectLayer, now, false)
		} else if ga.Kind == "node_retire" {
			s.State.recordMemoryResourcePresenceLocked(tenantID, ga.SubjectURI, ga.SubjectLayer, now, true)
		}
		pk := tenantID + "|" + ga.SubjectURI
		existing := s.State.provenanceLog[pk]
		if len(existing) >= 256 {
			existing = append([]*v1.AssertionProvenanceRecord(nil), existing[len(existing)-255:]...)
		}
		s.State.provenanceLog[pk] = append(existing, &v1.AssertionProvenanceRecord{
			AssertionId:     int64(len(existing) + 1),
			AssertionKind:   in.AssertionKind,
			SourceConnector: sourceConn,
			SourcePriority:  int32(sourcePrio),
			FreshnessPolicy: in.FreshnessPolicy,
			TtlSeconds:      in.TtlSeconds,
			AttributesJson:  in.AttributesJson,
			RecordedAt:      timestamppb.New(now),
		})
	}
	return len(batch), nil
}

func (s *ControlPlaneServer) ListNodeAssertions(ctx context.Context, req *connect.Request[v1.ListNodeAssertionsRequest]) (*connect.Response[v1.ListNodeAssertionsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var recs []*v1.AssertionProvenanceRecord
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		recs, lErr = s.State.PGStore.ListNodeAssertions(ctx, sess, tenantID, req.Msg.SubjectUri)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		recs = CloneSlice(s.State.provenanceLog[tenantID+"|"+req.Msg.SubjectUri])
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(recs, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListNodeAssertionsResponse{Assertions: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) GetNode(ctx context.Context, req *connect.Request[v1.GetNodeRequest]) (*connect.Response[v1.GetNodeResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, minZed); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	_, rootInfraID := s.State.ProviderIDs()

	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		snap, ok, gErr := s.State.PGStore.GetGraphNode(ctx, sess, rootInfraID, tenantID, req.Msg.SidUri, now)
		if gErr != nil {
			return nil, connect.NewError(connect.CodeInternal, gErr)
		}
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("SID node %q not found", req.Msg.SidUri))
		}
		return connect.NewResponse(&v1.GetNodeResponse{
			Node:        nodeSnapToProto(snap, now),
			Consistency: s.State.currentConsistency(),
		}), nil
	}

	snap, ok := s.State.Graph.GetNode(tenantID, req.Msg.SidUri)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("SID node %q not found", req.Msg.SidUri))
	}
	return connect.NewResponse(&v1.GetNodeResponse{
		Node:        nodeSnapToProto(snap, now),
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) ListNodes(ctx context.Context, req *connect.Request[v1.ListNodesRequest]) (*connect.Response[v1.ListNodesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, minZed); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	_, rootInfraID := s.State.ProviderIDs()

	var snaps []graph.NodeSnapshot
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		snaps, lErr = s.State.PGStore.ListGraphNodes(ctx, sess, rootInfraID, tenantID, sidLayerToString(req.Msg.SidLayer), req.Msg.Subtype, now)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		snaps = s.State.Graph.ListNodes(tenantID, sidLayerToString(req.Msg.SidLayer), req.Msg.Subtype)
	}

	out := make([]*v1.SidGraphNode, 0, len(snaps))
	for _, n := range snaps {
		out = append(out, nodeSnapToProto(n, now))
	}
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListNodesResponse{
		Nodes:       paged,
		Page:        pageResp,
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) GetBlastRadius(ctx context.Context, req *connect.Request[v1.GetBlastRadiusRequest]) (*connect.Response[v1.GetBlastRadiusResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	targetTenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TargetTenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, targetTenantID, PermReadOperational, false, minZed); err != nil {
		return nil, err
	}
	authTenants, err := s.State.AuthorizedTenantMapContext(ctx, caller, PermReadOperational, false, minZed)
	if err != nil {
		return nil, err
	}
	_, rootInfraID := s.State.ProviderIDs()

	now := time.Now().UTC()
	report := s.State.ComputeBlastRadiusContext(ctx, caller, rootInfraID, targetTenantID, req.Msg.TargetSidUris, authTenants, now)
	subNodes, subEdges := s.State.SubgraphForURIsContext(ctx, caller, rootInfraID, authTenants, report.VisitedSubgraphURIs, now)

	var protoImpacted []*v1.ImpactedCustomerService
	for _, svc := range report.AuthorizedImpacted {
		protoImpacted = append(protoImpacted, &v1.ImpactedCustomerService{
			TenantId:                svc.TenantID,
			CfsUri:                  svc.CFSURI,
			CfsName:                 svc.CFSName,
			Environment:             svc.Environment,
			BusinessCriticality:     svc.BusinessCriticality,
			SlaTier:                 svc.SLATier,
			VipSubscriber:           svc.VIPSubscriber,
			RequireClientProdCosign: svc.RequireClientProdCosign,
			MinHopDistance:          int32(svc.MinHopDistance),
			HasStaleTopologyHop:     svc.HasStaleTopologyHop,
		})
	}
	var pNodes []*v1.SidGraphNode
	for _, n := range subNodes {
		pNodes = append(pNodes, nodeSnapToProto(n, now))
	}
	var pEdges []*v1.SidGraphEdge
	for _, e := range subEdges {
		pEdges = append(pEdges, edgeSnapToProto(e))
	}

	return connect.NewResponse(&v1.GetBlastRadiusResponse{
		AuthorizedImpactedServices: protoImpacted,
		RedactedSummary: &v1.AnonymizedBlastRadiusSummary{
			RedactedTenantCount:          int32(report.RedactedSummary.RedactedTenantCount),
			RedactedTotalCfsCount:        int32(report.RedactedSummary.RedactedTotalCFSCount),
			RedactedProductionCfsCount:   int32(report.RedactedSummary.RedactedProductionCFSCount),
			RedactedPlatinumGoldCfsCount: int32(report.RedactedSummary.RedactedPlatinumGoldCount),
			RedactedVipCfsCount:          int32(report.RedactedSummary.RedactedVIPCFSCount),
			UnresolvedTargetCount:        int32(report.RedactedSummary.UnresolvedTargetCount),
		},
		SubgraphNodes: pNodes,
		SubgraphEdges: pEdges,
		Consistency:   s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) CorrelateRecentChanges(ctx context.Context, req *connect.Request[v1.CorrelateRecentChangesRequest]) (*connect.Response[v1.CorrelateRecentChangesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, minZed); err != nil {
		return nil, err
	}
	authTenants, err := s.State.AuthorizedTenantMapContext(ctx, caller, PermReadOperational, false, minZed)
	if err != nil {
		return nil, err
	}
	_, rootInfraID := s.State.ProviderIDs()
	lookback := time.Duration(req.Msg.LookbackSeconds) * time.Second
	if lookback <= 0 || lookback > 7*24*time.Hour {
		lookback = 2 * time.Hour
	}
	changes := s.State.CorrelateRecentChangesContext(ctx, caller, rootInfraID, tenantID, req.Msg.OriginSidUri, authTenants, lookback, int(req.Msg.MaxHops), time.Now().UTC())
	var out []*v1.CorrelatedChangeEvent
	for _, c := range changes {
		out = append(out, &v1.CorrelatedChangeEvent{
			ChangeTenantId:           c.ChangeTenantID,
			ChangeUri:                c.ChangeURI,
			ChangeKind:               c.ChangeKind,
			CommitOrRunId:            c.CommitOrRunID,
			RepoUrl:                  c.RepoURL,
			RollbackTarget:           c.RollbackTarget,
			ModifiedNodeUris:         c.ModifiedNodeURIs,
			AnyModifiedNodeStale:     c.AnyModifiedStale,
			DependencyHopsFromOrigin: int32(c.MinDependencyHops),
			AuthorIdentityUri:        c.AuthorIdentityURI,
			OccurredAt:               timestamppb.New(c.OccurredAt),
		})
	}
	return connect.NewResponse(&v1.CorrelateRecentChangesResponse{Changes: out}), nil
}

func (s *ControlPlaneServer) GetServiceSubgraph(ctx context.Context, req *connect.Request[v1.GetServiceSubgraphRequest]) (*connect.Response[v1.GetServiceSubgraphResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, minZed); err != nil {
		return nil, err
	}
	authTenants, err := s.State.AuthorizedTenantMapContext(ctx, caller, PermReadOperational, false, minZed)
	if err != nil {
		return nil, err
	}
	_, rootInfraID := s.State.ProviderIDs()
	now := time.Now().UTC()
	nodes, edges := s.State.SubgraphFromRootContext(ctx, caller, rootInfraID, tenantID, req.Msg.RootSidUri, authTenants, int(req.Msg.MaxDepth), now)
	var pNodes []*v1.SidGraphNode
	for _, n := range nodes {
		pNodes = append(pNodes, nodeSnapToProto(n, now))
	}
	var pEdges []*v1.SidGraphEdge
	for _, e := range edges {
		pEdges = append(pEdges, edgeSnapToProto(e))
	}
	return connect.NewResponse(&v1.GetServiceSubgraphResponse{
		Nodes:       pNodes,
		Edges:       pEdges,
		Consistency: s.State.currentConsistency(),
	}), nil
}

// =============================================================================
// 3. OperationsServiceHandler
// =============================================================================

func (s *ControlPlaneServer) IngestAlarm(ctx context.Context, req *connect.Request[v1.IngestAlarmRequest]) (*connect.Response[v1.IngestAlarmResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.OperationsServiceIngestAlarmProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.IngestAlarmResponse, error) {
		msgCopy := proto.Clone(req.Msg).(*v1.IngestAlarmRequest)
		msgCopy.TenantId = tenantID
		resp, ingErr := s.ingestAlarmContext(ctx, caller, msgCopy)
		if ingErr != nil {
			return nil, ingErr
		}
		if resp != nil && resp.Msg != nil && !resp.Msg.Deduplicated && !resp.Msg.SuppressedByMaintenance {
			s.autoTriggerOnCallForAlarm(ctx, caller, resp.Msg.Alarm)
		}
		return resp.Msg, nil
	})
}

func (s *ControlPlaneServer) ingestAlarmContext(ctx context.Context, caller CallerPrincipal, msg *v1.IngestAlarmRequest) (*connect.Response[v1.IngestAlarmResponse], error) {
	if s.State.PGStore == nil {
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		return s.ingestAlarmLocked(caller, msg)
	}

	now := time.Now().UTC()
	tsNow := timestamppb.New(now)
	sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, msg.TenantId, true)
	if sErr != nil {
		return nil, sErr
	}

	suppressedMaintID := ""
	if mws, mErr := s.State.PGStore.ListMaintenanceWindows(ctx, sess, msg.TenantId); mErr == nil {
		for _, mw := range mws {
			if mw.StartsAt != nil && mw.EndsAt != nil && now.After(mw.StartsAt.AsTime()) && now.Before(mw.EndsAt.AsTime()) {
				for _, u := range mw.AffectedSidUris {
					if u == msg.AffectedResourceUri {
						suppressedMaintID = mw.Id
						break
					}
				}
			}
		}
	}

	state := msg.AlarmState
	if state == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UNSPECIFIED {
		state = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED
	}
	al := &v1.Alarm{
		Id:                  id.NewV7(),
		TenantId:            msg.TenantId,
		ConnectorBindingId:  msg.ConnectorBindingId,
		ExternalAlarmId:     msg.ExternalAlarmId,
		DedupFingerprint:    msg.DedupFingerprint,
		AlarmType:           msg.AlarmType,
		PerceivedSeverity:   msg.PerceivedSeverity,
		AlarmState:          state,
		AckState:            v1.AlarmAckState_ALARM_ACK_STATE_UNACKNOWLEDGED,
		ProbableCause:       msg.ProbableCause,
		SpecificProblem:     msg.SpecificProblem,
		IsRootCause:         true,
		AffectedResourceUri: msg.AffectedResourceUri,
		SuppressedByMaintId: suppressedMaintID,
		RaisedAt:            tsNow,
		UpdatedAt:           tsNow,
	}

	// B03: Deduplicate / reserve the alarm fingerprint FIRST (serialized via advisory lock
	// inside `UpsertAlarmWithDedup`) BEFORE searching or creating any Trouble Ticket!
	stored, deduped, uErr := s.State.PGStore.UpsertAlarmWithDedup(ctx, sess, al, nil, true)
	if uErr != nil {
		return nil, connect.NewError(connect.CodeInternal, uErr)
	}

	if !deduped && suppressedMaintID == "" && stored.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED && strings.TrimSpace(stored.WorkItemId) == "" {
		correlatedWI := ""
		if eligible, fErr := s.State.PGStore.FindEligibleActiveIncidentForAlarm(ctx, sess, msg.TenantId, msg.AffectedResourceUri); fErr == nil && eligible != nil {
			correlatedWI = eligible.Id
		}
		if correlatedWI == "" {
			newWI, _, cErr := s.createWorkItemContext(ctx, caller, &v1.CreateWorkItemRequest{
				TenantId:           msg.TenantId,
				Kind:               v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
				Title:              fmt.Sprintf("[%s] %s", msg.ProbableCause, msg.SpecificProblem),
				DescriptionMd:      fmt.Sprintf("Auto-opened from TMF642 alarm `%s` on `%s`.", msg.ExternalAlarmId, msg.AffectedResourceUri),
				Severity:           msg.PerceivedSeverity,
				Priority:           1,
				Visibility:         v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
				PrimaryResourceUri: msg.AffectedResourceUri,
			}, false)
			if cErr != nil {
				return nil, cErr
			}
			correlatedWI = newWI.Id
		}
		if correlatedWI != "" {
			stored.WorkItemId = correlatedWI
			if lErr := s.State.PGStore.WithTx(ctx, sess, func(tx pgx.Tx) error {
				_, execErr := tx.Exec(ctx, `
					UPDATE public.signals_alarms
					   SET work_item_id = COALESCE(work_item_id, $3::UUID),
					       updated_at = now()
					 WHERE tenant_id = $1::UUID AND id = $2::UUID
				`, stored.TenantId, stored.Id, correlatedWI)
				return execErr
			}); lErr != nil {
				return nil, connect.NewError(connect.CodeInternal, lErr)
			}
		}
	}

	if !deduped && suppressedMaintID == "" && stored.WorkItemId != "" && stored.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED && s.State.Temporal != nil {
		_ = s.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
			DispatchKind: "incident_triage",
			TenantID:     stored.TenantId,
			WorkflowID:   temporal.IncidentWorkflowID(stored.TenantId, stored.WorkItemId),
			TaskQueue:    temporal.TaskQueueTriage,
			WorkflowName: temporal.WorkflowIncidentTriage,
			IncidentInput: &temporal.IncidentTriageWorkflowInput{
				TenantID:            stored.TenantId,
				WorkItemID:          stored.WorkItemId,
				AlarmID:             stored.Id,
				ConnectorBindingID:  stored.ConnectorBindingId,
				AffectedResourceURI: stored.AffectedResourceUri,
				ProbableCause:       stored.ProbableCause,
				SpecificProblem:     stored.SpecificProblem,
				Severity:            postgres.ToSQLSeverity(stored.PerceivedSeverity),
				TaintedUntrusted:    true,
			},
		})
	}
	return connect.NewResponse(&v1.IngestAlarmResponse{
		Alarm:                   stored,
		CorrelatedWorkItemId:    stored.WorkItemId,
		Deduplicated:            deduped,
		SuppressedByMaintenance: suppressedMaintID != "",
		Consistency:             s.State.nextConsistency(),
	}), nil
}

func (s *ControlPlaneServer) ingestAlarmLocked(caller CallerPrincipal, msg *v1.IngestAlarmRequest) (*connect.Response[v1.IngestAlarmResponse], error) {
	now := time.Now().UTC()
	tsNow := timestamppb.New(now)

	suppressedMaintID := ""
	for _, mw := range s.State.maintWindows[msg.TenantId] {
		if mw.StartsAt != nil && mw.EndsAt != nil && now.After(mw.StartsAt.AsTime()) && now.Before(mw.EndsAt.AsTime()) {
			for _, u := range mw.AffectedSidUris {
				if u == msg.AffectedResourceUri {
					suppressedMaintID = mw.Id
					break
				}
			}
		}
	}

	dedupKey := msg.TenantId + "|" + msg.DedupFingerprint
	if existingID, ok := s.State.alarmDedup[dedupKey]; ok && msg.DedupFingerprint != "" {
		existing := s.State.alarms[existingID]
		if existing != nil && !(existing.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED && msg.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED) {
			if msg.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
				existing.AlarmState = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
				existing.ClearedAt = tsNow
			} else {
				existing.AlarmState = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UPDATED
			}
			existing.PerceivedSeverity = msg.PerceivedSeverity
			existing.SpecificProblem = msg.SpecificProblem
			existing.UpdatedAt = tsNow
			s.State.emitDeltaLocked(existing.TenantId, v1.SyncCollection_SYNC_COLLECTION_ALARMS, existing.Id, 2, v1.DeltaKind_DELTA_KIND_UPSERT, existing)
			return connect.NewResponse(&v1.IngestAlarmResponse{
				Alarm:                   proto.Clone(existing).(*v1.Alarm),
				CorrelatedWorkItemId:    existing.WorkItemId,
				Deduplicated:            true,
				SuppressedByMaintenance: suppressedMaintID != "",
				Consistency:             s.State.nextConsistency(),
			}), nil
		}
	}

	// B03: Correlate strictly against active `WORK_ITEM_KIND_TROUBLE_TICKET` rows ordered
	// deterministically by `(Priority ASC, CreatedAt ASC, Id ASC)` — NEVER completed orders/changes!
	correlatedWI := ""
	if suppressedMaintID == "" && msg.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
		var candidates []*v1.WorkItem
		for _, wi := range s.State.workItems {
			if wi == nil {
				continue
			}
			if wi.TenantId == msg.TenantId &&
				wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET &&
				wi.PrimaryResourceUri == msg.AffectedResourceUri &&
				!isTerminalWorkItemState(wi.LifecycleState) {
				candidates = append(candidates, wi)
			}
		}
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].Priority != candidates[j].Priority {
				return candidates[i].Priority < candidates[j].Priority
			}
			ti := candidates[i].GetCreatedAt().AsTime()
			tj := candidates[j].GetCreatedAt().AsTime()
			if !ti.Equal(tj) {
				return ti.Before(tj)
			}
			return candidates[i].Id < candidates[j].Id
		})
		if len(candidates) > 0 {
			correlatedWI = candidates[0].Id
		}
		if correlatedWI == "" {
			newWI := s.createWorkItemLocked(caller, &v1.CreateWorkItemRequest{
				TenantId:           msg.TenantId,
				Kind:               v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
				Title:              fmt.Sprintf("[%s] %s", msg.ProbableCause, msg.SpecificProblem),
				DescriptionMd:      fmt.Sprintf("Auto-opened from TMF642 alarm `%s` on `%s`.", msg.ExternalAlarmId, msg.AffectedResourceUri),
				Severity:           msg.PerceivedSeverity,
				Priority:           1,
				Visibility:         v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
				PrimaryResourceUri: msg.AffectedResourceUri,
			})
			correlatedWI = newWI.Id
		}
	}

	state := msg.AlarmState
	if state == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UNSPECIFIED {
		state = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED
	}
	al := &v1.Alarm{
		Id:                  s.State.nextID("alm"),
		TenantId:            msg.TenantId,
		ConnectorBindingId:  msg.ConnectorBindingId,
		ExternalAlarmId:     msg.ExternalAlarmId,
		DedupFingerprint:    msg.DedupFingerprint,
		AlarmType:           msg.AlarmType,
		PerceivedSeverity:   msg.PerceivedSeverity,
		AlarmState:          state,
		AckState:            v1.AlarmAckState_ALARM_ACK_STATE_UNACKNOWLEDGED,
		ProbableCause:       msg.ProbableCause,
		SpecificProblem:     msg.SpecificProblem,
		IsRootCause:         true,
		AffectedResourceUri: msg.AffectedResourceUri,
		SuppressedByMaintId: suppressedMaintID,
		WorkItemId:          correlatedWI,
		RaisedAt:            tsNow,
		UpdatedAt:           tsNow,
	}
	s.State.alarms[al.Id] = al
	if msg.DedupFingerprint != "" {
		s.State.alarmDedup[dedupKey] = al.Id
	}
	s.State.emitDeltaLocked(al.TenantId, v1.SyncCollection_SYNC_COLLECTION_ALARMS, al.Id, 1, v1.DeltaKind_DELTA_KIND_UPSERT, al)
	if suppressedMaintID == "" && correlatedWI != "" && state != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED && s.State.Temporal != nil {
		_ = s.State.Temporal.DispatchNow(context.Background(), temporal.WALDispatchEnvelope{
			DispatchKind: "incident_triage",
			TenantID:     al.TenantId,
			WorkflowID:   temporal.IncidentWorkflowID(al.TenantId, correlatedWI),
			TaskQueue:    temporal.TaskQueueTriage,
			WorkflowName: temporal.WorkflowIncidentTriage,
			IncidentInput: &temporal.IncidentTriageWorkflowInput{
				TenantID:            al.TenantId,
				WorkItemID:          correlatedWI,
				AlarmID:             al.Id,
				ConnectorBindingID:  al.ConnectorBindingId,
				AffectedResourceURI: al.AffectedResourceUri,
				ProbableCause:       al.ProbableCause,
				SpecificProblem:     al.SpecificProblem,
				Severity:            postgres.ToSQLSeverity(al.PerceivedSeverity),
				TaintedUntrusted:    true,
			},
		})
	}
	return connect.NewResponse(&v1.IngestAlarmResponse{
		Alarm:                   proto.Clone(al).(*v1.Alarm),
		CorrelatedWorkItemId:    correlatedWI,
		Deduplicated:            false,
		SuppressedByMaintenance: suppressedMaintID != "",
		Consistency:             s.State.nextConsistency(),
	}), nil
}

func (s *ControlPlaneServer) GetAlarm(ctx context.Context, req *connect.Request[v1.GetAlarmRequest]) (*connect.Response[v1.GetAlarmResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, minZed); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		al, gErr := s.State.PGStore.GetAlarm(ctx, sess, tenantID, req.Msg.AlarmId)
		if gErr != nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("alarm not found"))
		}
		return connect.NewResponse(&v1.GetAlarmResponse{
			Alarm:       al,
			Consistency: s.State.currentConsistency(),
		}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	al, ok := s.State.alarms[req.Msg.AlarmId]
	if !ok || al.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("alarm not found"))
	}
	return connect.NewResponse(&v1.GetAlarmResponse{
		Alarm:       proto.Clone(al).(*v1.Alarm),
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) ListAlarms(ctx context.Context, req *connect.Request[v1.ListAlarmsRequest]) (*connect.Response[v1.ListAlarmsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("role cannot access operational TMF642 alarms"))
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	filterT := make(map[string]bool, len(req.Msg.TenantIds))
	for _, tid := range req.Msg.TenantIds {
		if resolved := s.State.ResolveTenantIDContext(ctx, tid); resolved != "" {
			filterT[resolved] = true
		}
	}

	var out []*v1.Alarm
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		if len(sess.AuthorizedTenantIDs) > 0 {
			alarms, lErr := s.State.PGStore.ListAlarms(ctx, sess)
			if lErr != nil {
				return nil, connect.NewError(connect.CodeInternal, lErr)
			}
			for _, al := range alarms {
				if len(filterT) > 0 && !filterT[al.TenantId] {
					continue
				}
				if req.Msg.WorkItemId != "" && al.WorkItemId != req.Msg.WorkItemId {
					continue
				}
				if req.Msg.AffectedResourceUri != "" && al.AffectedResourceUri != req.Msg.AffectedResourceUri {
					continue
				}
				out = append(out, al)
			}
		}
	} else {
		s.State.mu.RLock()
		for _, al := range s.State.alarms {
			if len(filterT) > 0 && !filterT[al.TenantId] {
				continue
			}
			if !s.State.CanAccessTenantLocked(caller, al.TenantId) {
				continue
			}
			if req.Msg.WorkItemId != "" && al.WorkItemId != req.Msg.WorkItemId {
				continue
			}
			if req.Msg.AffectedResourceUri != "" && al.AffectedResourceUri != req.Msg.AffectedResourceUri {
				continue
			}
			out = append(out, proto.Clone(al).(*v1.Alarm))
		}
		s.State.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	}

	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListAlarmsResponse{
		Alarms:      paged,
		Page:        pageResp,
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) AcknowledgeAlarm(ctx context.Context, req *connect.Request[v1.AcknowledgeAlarmRequest]) (*connect.Response[v1.AcknowledgeAlarmResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.OperationsServiceAcknowledgeAlarmProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.AcknowledgeAlarmResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			ack := req.Msg.Acknowledged
			auditIn := s.State.BuildAuditInput(tenantID, caller, "alarm.acknowledged", "openmsp://alarm/"+req.Msg.AlarmId, map[string]any{"acknowledged": ack})
			al, sealed, uErr := s.State.PGStore.UpdateAlarmState(ctx, sess, tenantID, req.Msg.AlarmId, &ack, caller.SubjectID, false, &auditIn)
			if uErr != nil {
				return nil, connect.NewError(connect.CodeNotFound, uErr)
			}
			var seal *v1.AuditSeal
			if sealed != nil {
				seal = auditEntryToProto(*sealed)
			}
			return &v1.AcknowledgeAlarmResponse{Alarm: al, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		al, ok := s.State.alarms[req.Msg.AlarmId]
		if !ok || al.TenantId != tenantID {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("alarm not found"))
		}
		if req.Msg.Acknowledged {
			al.AckState = v1.AlarmAckState_ALARM_ACK_STATE_ACKNOWLEDGED
			al.AckActorPseudonymId = caller.SubjectID
			al.AckAt = timestamppb.Now()
		} else {
			al.AckState = v1.AlarmAckState_ALARM_ACK_STATE_UNACKNOWLEDGED
		}
		al.UpdatedAt = timestamppb.Now()
		s.State.emitDeltaLocked(al.TenantId, v1.SyncCollection_SYNC_COLLECTION_ALARMS, al.Id, 2, v1.DeltaKind_DELTA_KIND_UPSERT, al)
		seal := s.State.appendAuditLocked(al.TenantId, caller, "alarm.acknowledged", "openmsp://alarm/"+al.Id, map[string]any{"acknowledged": req.Msg.Acknowledged})
		return &v1.AcknowledgeAlarmResponse{Alarm: proto.Clone(al).(*v1.Alarm), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ClearAlarm(ctx context.Context, req *connect.Request[v1.ClearAlarmRequest]) (*connect.Response[v1.ClearAlarmResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.OperationsServiceClearAlarmProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.ClearAlarmResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			auditIn := s.State.BuildAuditInput(tenantID, caller, "alarm.cleared", "openmsp://alarm/"+req.Msg.AlarmId, map[string]any{"reason": req.Msg.ClearReason})
			al, sealed, uErr := s.State.PGStore.UpdateAlarmState(ctx, sess, tenantID, req.Msg.AlarmId, nil, caller.SubjectID, true, &auditIn)
			if uErr != nil {
				return nil, connect.NewError(connect.CodeNotFound, uErr)
			}
			var seal *v1.AuditSeal
			if sealed != nil {
				seal = auditEntryToProto(*sealed)
			}
			s.autoResolveOnCallForTarget(ctx, caller, tenantID, "", al.Id, "alarm_cleared")
			return &v1.ClearAlarmResponse{Alarm: al, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		al, ok := s.State.alarms[req.Msg.AlarmId]
		if !ok || al.TenantId != tenantID {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("alarm not found"))
		}
		now := timestamppb.Now()
		al.AlarmState = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
		al.PerceivedSeverity = v1.SeverityLevel_SEVERITY_LEVEL_CLEARED
		al.ClearedAt = now
		al.UpdatedAt = now
		s.State.emitDeltaLocked(al.TenantId, v1.SyncCollection_SYNC_COLLECTION_ALARMS, al.Id, 3, v1.DeltaKind_DELTA_KIND_UPSERT, al)
		seal := s.State.appendAuditLocked(al.TenantId, caller, "alarm.cleared", "openmsp://alarm/"+al.Id, map[string]any{"reason": req.Msg.ClearReason})
		clonedAlarm := proto.Clone(al).(*v1.Alarm)
		s.State.mu.Unlock()
		s.autoResolveOnCallForTarget(ctx, caller, tenantID, "", clonedAlarm.Id, "alarm_cleared")
		return &v1.ClearAlarmResponse{Alarm: clonedAlarm, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) createWorkItemContext(ctx context.Context, caller CallerPrincipal, msg *v1.CreateWorkItemRequest, recordAudit bool) (*v1.WorkItem, *v1.AuditSeal, error) {
	wi, seal, _, err := s.createWorkItemContextEx(ctx, caller, msg, recordAudit)
	return wi, seal, err
}

func (s *ControlPlaneServer) createWorkItemContextEx(ctx context.Context, caller CallerPrincipal, msg *v1.CreateWorkItemRequest, recordAudit bool) (*v1.WorkItem, *v1.AuditSeal, bool, error) {
	if s.State.PGStore == nil {
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		wi, lErr := s.createWorkItemLockedWithValidation(ctx, caller, msg)
		if lErr != nil {
			return nil, nil, false, lErr
		}
		var seal *v1.AuditSeal
		if recordAudit {
			seal = s.State.appendAuditLocked(wi.TenantId, caller, "work_item.created", "openmsp://work_item/"+wi.DisplayKey, map[string]any{
				"id":          wi.Id,
				"display_key": wi.DisplayKey,
				"kind":        wi.Kind.String(),
			})
		}
		s.State.SyncWorkItemAuthzTuples(ctx, wi)
		s.dispatchServiceOrderIfApplicable(ctx, wi)
		return proto.Clone(wi).(*v1.WorkItem), seal, false, nil
	}

	sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermCreateTicketOrOrder, msg.TenantId, true)
	if sErr != nil {
		return nil, nil, false, sErr
	}
	now := timestamppb.Now()
	wiID := id.NewV7()
	explicitPrio := msg.Priority >= 1 && msg.Priority <= 5
	prio := msg.Priority
	if prio <= 0 || prio > 5 {
		prio = 2
	}
	calcPrio, routedTeamRef, pinnedOvID, pinnedOvVer, bpErr := s.validateAndEvaluateWorkItemBlueprints(ctx, sess, msg, prio, explicitPrio)
	if bpErr != nil {
		return nil, nil, false, bpErr
	}
	prio = calcPrio

	// B07: Capture immutable blueprint + override schema snapshot at ticket creation!
	var pinnedSchema *postgres.WorkItemPinnedSchema
	if strings.TrimSpace(msg.BlueprintId) != "" {
		if bp, ov, rErr := s.resolveBlueprintAndOverride(ctx, sess, msg.TenantId, msg.BlueprintId); rErr == nil && bp != nil {
			pinnedSchema = buildWorkItemPinnedSchema(bp, ov)
		}
	}

	vis := msg.Visibility
	if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED || !CanWriteVisibility(caller, vis) {
		vis = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
	}
	reqID := caller.SubjectID
	if msg.RequesterPseudonymId != nil && *msg.RequesterPseudonymId != "" && caller.IsMSP() {
		reqID = id.CanonicalOrV5("actor", *msg.RequesterPseudonymId)
	}
	assigneeID := ""
	if caller.IsMSP() || caller.Role == "client_admin" || caller.Role == "client_it_staff" {
		assigneeID = strings.TrimSpace(msg.AssigneePseudonymId)
	}

	teamID := s.State.ResolveTeamIDContext(ctx, sess, msg.TenantId, msg.AssignedTeamId)
	if teamID == "" && routedTeamRef != "" {
		teamID = s.State.ResolveTeamIDContext(ctx, sess, msg.TenantId, routedTeamRef)
	}

	impacted := msg.ImpactedCfsUris
	if len(impacted) == 0 && msg.PrimaryResourceUri != "" && caller.Role != "client_requester" {
		_, rootInfraID := s.State.ProviderIDs()
		br := s.State.ComputeBlastRadiusContext(ctx, caller, rootInfraID, msg.TenantId, []string{msg.PrimaryResourceUri}, map[string]bool{msg.TenantId: true}, time.Now().UTC())
		for _, svc := range br.AuthorizedImpacted {
			impacted = append(impacted, svc.CFSURI)
		}
	}

	var orderItems []*v1.ServiceOrderItem
	for idx, item := range msg.OrderItems {
		cloned := proto.Clone(item).(*v1.ServiceOrderItem)
		if cloned.Id == "" || !id.IsUUID(cloned.Id) {
			cloned.Id = id.NewV7()
		}
		if cloned.ItemCode == "" {
			cloned.ItemCode = fmt.Sprintf("item-%d", idx+1)
		}
		if cloned.ItemState == "" || caller.Role == "client_requester" || caller.Role == "client_approver" {
			cloned.ItemState = "ACKNOWLEDGED"
		}
		cloned.CreatedAt = now
		cloned.UpdatedAt = now
		orderItems = append(orderItems, cloned)
	}

	var matchedPol *v1.SlaPolicy
	if pols, pErr := s.State.PGStore.ListSlaPolicies(ctx, sess, msg.TenantId); pErr == nil {
		for _, sp := range pols {
			if msg.SlaPolicyId != "" && sp.Id == msg.SlaPolicyId {
				matchedPol = sp
				break
			}
		}
		if matchedPol == nil && msg.SlaPolicyId == "" && len(pols) > 0 {
			matchedPol = pols[0]
		}
	}
	effPolicyID := msg.SlaPolicyId
	if effPolicyID == "" && matchedPol != nil {
		effPolicyID = matchedPol.Id
	}

	initialState := "OPEN"
	if msg.Kind == v1.WorkItemKind_WORK_ITEM_KIND_CHANGE {
		initialState = "SCHEDULED"
	}

	wi := &v1.WorkItem{
		Id:                     wiID,
		TenantId:               msg.TenantId,
		SubUnitId:              msg.SubUnitId,
		Kind:                   msg.Kind,
		Title:                  msg.Title,
		DescriptionTokenizedMd: s.State.TokenizeTextContext(ctx, sess, msg.TenantId, msg.DescriptionMd),
		LifecycleState:         initialState,
		Severity:               msg.Severity,
		Priority:               prio,
		Visibility:             vis,
		RequesterPseudonymId:   reqID,
		AssignedTeamId:         teamID,
		AssigneePseudonymId:    assigneeID,
		PrimaryResourceUri:     msg.PrimaryResourceUri,
		ImpactedCfsUris:        impacted,
		BlueprintId:            msg.BlueprintId,
		PinnedOverrideId:       pinnedOvID,
		PinnedOverrideVersion:  pinnedOvVer,
		CustomFieldsJson:       msg.CustomFieldsJson,
		SlaPolicyId:            effPolicyID,
		OrderItems:             orderItems,
		SlaTimers:              DeriveInitialSLATimers(matchedPol, msg.Kind, prio, now),
		PlannedStartAt:         msg.PlannedStartAt,
		PlannedEndAt:           msg.PlannedEndAt,
		ChangeType:             msg.ChangeType,
		RiskLevel:              msg.RiskLevel,
		Version:                1,
		CreatedAt:              now,
		UpdatedAt:              now,
	}

	var auditPtr *postgres.AuditAppendInput
	if recordAudit {
		ai := s.State.BuildAuditInput(wi.TenantId, caller, "work_item.created", "openmsp://work_item/"+wi.Id, map[string]any{
			"id":   wi.Id,
			"kind": wi.Kind.String(),
		})
		auditPtr = &ai
	}
	storedWI, sealed, replayed, dbErr := s.State.PGStore.CreateWorkItemAtomic(ctx, sess, postgres.CreateWorkItemAtomicInput{
		WorkItem:       wi,
		PinnedSchema:   pinnedSchema,
		IdempotencyKey: msg.IdempotencyKey,
		ActorID:        caller.SubjectID,
		RPCMethod:      openmspv1connect.OperationsServiceCreateWorkItemProcedure,
		RequestSHA256:  canonicalRequestSHA256(msg),
		EmitWAL:        true,
		AuditIn:        auditPtr,
	})
	if dbErr != nil {
		return nil, nil, false, mapStoreErrorToConnect(dbErr)
	}
	if !replayed {
		s.State.SyncWorkItemAuthzTuples(ctx, storedWI)
		s.dispatchServiceOrderIfApplicable(ctx, storedWI)
	}

	var seal *v1.AuditSeal
	if sealed != nil {
		seal = auditEntryToProto(*sealed)
	}
	return storedWI, seal, replayed, nil
}

func (s *ControlPlaneServer) dispatchServiceOrderIfApplicable(ctx context.Context, wi *v1.WorkItem) {
	if wi == nil || wi.Kind != v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER || s.State.Temporal == nil {
		return
	}
	wfID := wi.TemporalWorkflowId
	if strings.TrimSpace(wfID) == "" {
		wfID = temporal.ServiceOrderWorkflowID(wi.TenantId, wi.Id)
		wi.TemporalWorkflowId = wfID
	}
	items := make([]temporal.ServiceOrderItemSpec, 0, len(wi.OrderItems))
	for _, item := range wi.OrderItems {
		act := "add"
		switch item.OrderAction {
		case v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY:
			act = "modify"
		case v1.OrderItemAction_ORDER_ITEM_ACTION_DELETE:
			act = "delete"
		case v1.OrderItemAction_ORDER_ITEM_ACTION_NO_CHANGE:
			act = "noChange"
		}
		items = append(items, temporal.ServiceOrderItemSpec{
			ItemCode:                 item.ItemCode,
			OrderAction:              act,
			BlueprintID:              item.BlueprintId,
			TargetCFSURI:             item.TargetCfsUri,
			ServiceCharacteristicsJS: item.ServiceCharacteristicsJson,
			ReliesOnItemCodes:        item.ReliesOnItemCodes,
		})
	}
	_ = s.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
		DispatchKind: "service_order",
		TenantID:     wi.TenantId,
		WorkflowID:   wfID,
		TaskQueue:    temporal.TaskQueueCatalog,
		WorkflowName: temporal.WorkflowServiceOrderFulfillment,
		ServiceOrderInput: &temporal.ServiceOrderWorkflowInput{
			TenantID:    wi.TenantId,
			WorkItemID:  wi.Id,
			Title:       wi.Title,
			BlueprintID: wi.BlueprintId,
			TargetURI:   wi.PrimaryResourceUri,
			Items:       items,
		},
	})
}

func (s *ControlPlaneServer) createWorkItemLocked(caller CallerPrincipal, msg *v1.CreateWorkItemRequest) *v1.WorkItem {
	wi, _ := s.createWorkItemLockedWithValidation(context.Background(), caller, msg)
	return wi
}

func (s *ControlPlaneServer) createWorkItemLockedWithValidation(ctx context.Context, caller CallerPrincipal, msg *v1.CreateWorkItemRequest) (*v1.WorkItem, error) {
	now := timestamppb.Now()
	explicitPrio := msg.Priority >= 1 && msg.Priority <= 5
	prio := msg.Priority
	if prio <= 0 || prio > 5 {
		prio = 2
	}
	calcPrio, routedTeamRef, pinnedOvID, pinnedOvVer, bpErr := s.validateAndEvaluateWorkItemBlueprints(ctx, postgres.SessionContext{}, msg, prio, explicitPrio)
	if bpErr != nil {
		return nil, bpErr
	}
	prio = calcPrio

	var pinnedSchema *postgres.WorkItemPinnedSchema
	if strings.TrimSpace(msg.BlueprintId) != "" {
		if bp, ov, rErr := s.resolveBlueprintAndOverride(ctx, postgres.SessionContext{}, msg.TenantId, msg.BlueprintId); rErr == nil && bp != nil {
			pinnedSchema = buildWorkItemPinnedSchema(bp, ov)
		}
	}

	wiID := s.State.nextID("wi")
	prefix := "INC"
	initialState := "OPEN"
	switch msg.Kind {
	case v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER:
		prefix = "ORD"
	case v1.WorkItemKind_WORK_ITEM_KIND_CHANGE:
		prefix = "CHG"
		initialState = "SCHEDULED"
	case v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM:
		prefix = "PRB"
	}
	vis := msg.Visibility
	if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		vis = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
	}
	if !CanWriteVisibility(caller, vis) {
		vis = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
	}
	reqID := caller.SubjectID
	if msg.RequesterPseudonymId != nil && *msg.RequesterPseudonymId != "" && caller.IsMSP() {
		reqID = id.CanonicalOrV5("actor", *msg.RequesterPseudonymId)
	}

	teamID := s.State.ResolveTeamIDLocked(msg.TenantId, msg.AssignedTeamId)
	if teamID == "" && routedTeamRef != "" {
		teamID = s.State.ResolveTeamIDLocked(msg.TenantId, routedTeamRef)
	}

	impacted := msg.ImpactedCfsUris
	if len(impacted) == 0 && msg.PrimaryResourceUri != "" {
		authMap := map[string]bool{msg.TenantId: true}
		_, rootInfraID := s.State.ProviderIDs()
		br := s.State.ComputeBlastRadiusContext(context.Background(), caller, rootInfraID, msg.TenantId, []string{msg.PrimaryResourceUri}, authMap, time.Now().UTC())
		for _, svc := range br.AuthorizedImpacted {
			impacted = append(impacted, svc.CFSURI)
		}
	}

	var orderItems []*v1.ServiceOrderItem
	for idx, item := range msg.OrderItems {
		cloned := proto.Clone(item).(*v1.ServiceOrderItem)
		if cloned.Id == "" || !id.IsUUID(cloned.Id) {
			cloned.Id = id.NewV7()
		}
		if cloned.ItemCode == "" {
			cloned.ItemCode = fmt.Sprintf("item-%d", idx+1)
		}
		if cloned.ItemState == "" {
			cloned.ItemState = "ACKNOWLEDGED"
		}
		cloned.CreatedAt = now
		cloned.UpdatedAt = now
		orderItems = append(orderItems, cloned)
	}

	var matchedPol *v1.SlaPolicy
	for _, sp := range s.State.slaPolicies[msg.TenantId] {
		if msg.SlaPolicyId != "" && sp.Id == msg.SlaPolicyId {
			matchedPol = sp
			break
		}
	}
	if matchedPol == nil && msg.SlaPolicyId == "" && len(s.State.slaPolicies[msg.TenantId]) > 0 {
		matchedPol = s.State.slaPolicies[msg.TenantId][0]
	}
	effPolicyID := msg.SlaPolicyId
	if effPolicyID == "" && matchedPol != nil {
		effPolicyID = matchedPol.Id
	}

	wi := &v1.WorkItem{
		Id:                     wiID,
		TenantId:               msg.TenantId,
		SubUnitId:              msg.SubUnitId,
		Kind:                   msg.Kind,
		DisplayKey:             fmt.Sprintf("%s-%d", prefix, s.State.idCounter.Load()),
		Title:                  msg.Title,
		DescriptionTokenizedMd: s.State.tokenizeTextLocked(msg.TenantId, msg.DescriptionMd),
		LifecycleState:         initialState,
		Severity:               msg.Severity,
		Priority:               prio,
		Visibility:             vis,
		RequesterPseudonymId:   reqID,
		AssignedTeamId:         teamID,
		AssigneePseudonymId:    msg.AssigneePseudonymId,
		PrimaryResourceUri:     msg.PrimaryResourceUri,
		ImpactedCfsUris:        impacted,
		BlueprintId:            msg.BlueprintId,
		PinnedOverrideId:       pinnedOvID,
		PinnedOverrideVersion:  pinnedOvVer,
		CustomFieldsJson:       msg.CustomFieldsJson,
		SlaPolicyId:            effPolicyID,
		OrderItems:             orderItems,
		SlaTimers:              DeriveInitialSLATimers(matchedPol, msg.Kind, prio, now),
		PlannedStartAt:         msg.PlannedStartAt,
		PlannedEndAt:           msg.PlannedEndAt,
		ChangeType:             msg.ChangeType,
		RiskLevel:              msg.RiskLevel,
		Version:                1,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	s.State.workItems[wi.Id] = wi
	if pinnedSchema != nil {
		if s.State.workItemPinnedSchemas == nil {
			s.State.workItemPinnedSchemas = make(map[string]*postgres.WorkItemPinnedSchema)
		}
		s.State.workItemPinnedSchemas[wi.Id] = pinnedSchema
	}
	s.State.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi)
	return wi, nil
}

func (s *ControlPlaneServer) CreateWorkItem(ctx context.Context, req *connect.Request[v1.CreateWorkItemRequest]) (*connect.Response[v1.CreateWorkItemResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if req.Msg.Visibility != v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED && !CanWriteVisibility(caller, req.Msg.Visibility) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller cannot create work items at requested visibility tier"))
	}
	if caller.Role == "client_requester" &&
		(req.Msg.Kind == v1.WorkItemKind_WORK_ITEM_KIND_CHANGE || req.Msg.Kind == v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("client_requester may only submit Trouble Tickets or Service Orders"))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermCreateTicketOrOrder, true); err != nil {
		return nil, err
	}
	msgCopy := proto.Clone(req.Msg).(*v1.CreateWorkItemRequest)
	msgCopy.TenantId = tenantID
	if msgCopy.Kind == v1.WorkItemKind_WORK_ITEM_KIND_UNSPECIFIED {
		msgCopy.Kind = v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET
	}

	// PostgreSQL executes idempotency reservation + insert + pinned schema + WAL + audit in ONE ACID transaction (`CreateWorkItemAtomic`).
	if s.State.PGStore != nil {
		wi, seal, replayed, cErr := s.createWorkItemContextEx(ctx, caller, msgCopy, true)
		if cErr != nil {
			return nil, cErr
		}
		if !replayed {
			s.autoTriggerOnCallForWorkItem(ctx, caller, wi)
		}
		cons := s.State.nextConsistency()
		if replayed {
			cons = s.State.currentConsistency()
		}
		return connect.NewResponse(&v1.CreateWorkItemResponse{
			WorkItem:    wi,
			Consistency: cons,
			AuditSeal:   seal,
		}), nil
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.OperationsServiceCreateWorkItemProcedure, msgCopy.IdempotencyKey, msgCopy, func() (*v1.CreateWorkItemResponse, error) {
		wi, seal, _, cErr := s.createWorkItemContextEx(ctx, caller, msgCopy, true)
		if cErr != nil {
			return nil, cErr
		}
		s.autoTriggerOnCallForWorkItem(ctx, caller, wi)
		return &v1.CreateWorkItemResponse{
			WorkItem:    wi,
			Consistency: s.State.nextConsistency(),
			AuditSeal:   seal,
		}, nil
	})
}

func (s *ControlPlaneServer) findWorkItemLocked(tenantID, idOrKey string) *v1.WorkItem {
	if wi, ok := s.State.workItems[idOrKey]; ok && (tenantID == "" || wi.TenantId == tenantID) {
		return wi
	}
	for _, wi := range s.State.workItems {
		if (tenantID == "" || wi.TenantId == tenantID) && wi.DisplayKey == idOrKey {
			return wi
		}
	}
	return nil
}

func (s *ControlPlaneServer) loadAuthorizedWorkItemContext(ctx context.Context, caller CallerPrincipal, tenantID, idOrKey string, perm Permission, fullyConsistent bool, minZed string) (*v1.WorkItem, postgres.SessionContext, error) {
	if tenantID != "" {
		if err := s.State.CheckPermissionContext(ctx, caller, tenantID, perm, fullyConsistent, minZed); err != nil {
			return nil, postgres.SessionContext{}, err
		}
	}
	if s.State.PGStore != nil {
		writeTID := ""
		if fullyConsistent {
			writeTID = tenantID
		}
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, perm, writeTID, fullyConsistent, minZed)
		if sErr != nil {
			return nil, postgres.SessionContext{}, sErr
		}
		wi, gErr := s.State.PGStore.GetWorkItem(ctx, sess, tenantID, idOrKey)
		if gErr != nil {
			if errors.Is(gErr, pgx.ErrNoRows) {
				return nil, sess, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
			}
			return nil, sess, connect.NewError(connect.CodeInternal, gErr)
		}
		if wi == nil || !s.State.CanCallerViewWorkItem(ctx, caller, wi) {
			return nil, sess, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
		}
		return wi, sess, nil
	}
	s.State.mu.RLock()
	wi := s.findWorkItemLocked(tenantID, idOrKey)
	var cloned *v1.WorkItem
	if wi != nil && s.State.CanAccessTenantLocked(caller, wi.TenantId) && s.State.CanCallerViewWorkItem(ctx, caller, wi) {
		cloned = proto.Clone(wi).(*v1.WorkItem)
	}
	s.State.mu.RUnlock()
	if cloned == nil {
		return nil, postgres.SessionContext{}, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
	}
	return cloned, postgres.SessionContext{}, nil
}

func (s *ControlPlaneServer) GetWorkItem(ctx context.Context, req *connect.Request[v1.GetWorkItemRequest]) (*connect.Response[v1.GetWorkItemResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	wi, _, err := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.IdOrDisplayKey, PermReadPortal, false, minZed)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.GetWorkItemResponse{
		WorkItem:    wi,
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) loadWorkItemPinnedSchemaBlob(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem) (pinnedEffectiveSchemaBlob, bool) {
	if wi == nil {
		return pinnedEffectiveSchemaBlob{}, false
	}
	if s.State.PGStore != nil {
		if ps, err := s.State.PGStore.GetWorkItemPinnedSchema(ctx, sess, wi.TenantId, wi.Id); err == nil {
			return decodeWorkItemPinnedSchema(ps.PinnedEffectiveSchemaJSON)
		}
		return pinnedEffectiveSchemaBlob{}, false
	}
	// Memory mode: caller holds `s.State.mu.Lock()`.
	if ps := s.State.workItemPinnedSchemas[wi.Id]; ps != nil {
		return decodeWorkItemPinnedSchema(ps.PinnedEffectiveSchemaJSON)
	}
	return pinnedEffectiveSchemaBlob{}, false
}

func (s *ControlPlaneServer) validateUpdatedWorkItemCustomFields(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem, rawCustomJSON string) (string, error) {
	if wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER {
		return "", connect.NewError(connect.CodeFailedPrecondition, errors.New("custom_fields_json cannot be mutated on dispatched SERVICE_ORDER work items"))
	}
	trimmed := strings.TrimSpace(rawCustomJSON)
	if trimmed == "" {
		trimmed = "{}"
	}
	// B07: Validate strictly against the ticket's PINNED blueprint + override schema snapshot
	// captured at creation so newer minor blueprint releases never break existing tickets!
	if blob, hasPin := s.loadWorkItemPinnedSchemaBlob(ctx, sess, wi); hasPin {
		if _, vErr := blueprint.ValidatePayloadAgainstBlueprint(blob.JsonSchema, blob.OverridePatchJson, trimmed); vErr != nil {
			label := blob.BlueprintKey
			if label == "" {
				label = wi.BlueprintId
			}
			return "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("pinned blueprint %s: %w", label, vErr))
		}
		return trimmed, nil
	}
	if strings.TrimSpace(wi.BlueprintId) == "" {
		if _, err := blueprint.DecodeNormalizedFields(trimmed); err != nil {
			return "", connect.NewError(connect.CodeInvalidArgument, err)
		}
		return trimmed, nil
	}
	bp, ov, rErr := s.resolveBlueprintAndOverride(ctx, sess, wi.TenantId, wi.BlueprintId)
	if rErr != nil {
		return "", connect.NewError(connect.CodeInternal, rErr)
	}
	if bp == nil {
		if _, err := blueprint.DecodeNormalizedFields(trimmed); err != nil {
			return "", connect.NewError(connect.CodeInvalidArgument, err)
		}
		return trimmed, nil
	}
	if _, vErr := blueprint.ValidatePayloadAgainstBlueprint(bp.JsonSchema, ov.GetSchemaSubtypePatchJson(), trimmed); vErr != nil {
		return "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("blueprint %s: %w", bp.Key, vErr))
	}
	return trimmed, nil
}

func (s *ControlPlaneServer) UpdateWorkItem(ctx context.Context, req *connect.Request[v1.UpdateWorkItemRequest]) (*connect.Response[v1.UpdateWorkItemResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if req.Msg.Visibility != nil && !CanWriteVisibility(caller, *req.Msg.Visibility) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller cannot assign requested visibility tier"))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.OperationsServiceUpdateWorkItemProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpdateWorkItemResponse, error) {
		shouldCheckAutoPage := req.Msg.Priority != nil || req.Msg.AssignedTeamId != nil || req.Msg.Severity != nil

		if s.State.PGStore != nil {
			wi, sess, lErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.WorkItemId, PermManageWorkItemOps, true, "")
			if lErr != nil {
				return nil, lErr
			}
			expectedVer := wi.Version
			if req.Msg.ExpectedVersion > 0 {
				if req.Msg.ExpectedVersion != wi.Version {
					return nil, connect.NewError(connect.CodeAborted, errors.New("work item version conflict"))
				}
				expectedVer = req.Msg.ExpectedVersion
			}
			if req.Msg.CustomFieldsJson != nil {
				validatedJSON, cErr := s.validateUpdatedWorkItemCustomFields(ctx, sess, wi, *req.Msg.CustomFieldsJson)
				if cErr != nil {
					return nil, cErr
				}
				wi.CustomFieldsJson = validatedJSON
			}
			oldVis := wi.Visibility
			if req.Msg.SubUnitId != nil {
				wi.SubUnitId = strings.TrimSpace(*req.Msg.SubUnitId)
			}
			if req.Msg.Title != nil {
				wi.Title = *req.Msg.Title
			}
			if req.Msg.DescriptionMd != nil {
				wi.DescriptionTokenizedMd = s.State.TokenizeTextContext(ctx, sess, wi.TenantId, *req.Msg.DescriptionMd)
			}
			if req.Msg.Severity != nil {
				wi.Severity = *req.Msg.Severity
			}
			if req.Msg.Priority != nil {
				wi.Priority = *req.Msg.Priority
			}
			if req.Msg.Visibility != nil {
				wi.Visibility = *req.Msg.Visibility
			}
			if req.Msg.AssignedTeamId != nil {
				wi.AssignedTeamId = s.State.ResolveTeamIDContext(ctx, sess, wi.TenantId, *req.Msg.AssignedTeamId)
			}
			if req.Msg.AssigneePseudonymId != nil {
				if strings.TrimSpace(*req.Msg.AssigneePseudonymId) == "" {
					wi.AssigneePseudonymId = ""
				} else {
					wi.AssigneePseudonymId = id.CanonicalOrV5("actor", *req.Msg.AssigneePseudonymId)
				}
			}
			if req.Msg.PrimaryResourceUri != nil {
				wi.PrimaryResourceUri = strings.TrimSpace(*req.Msg.PrimaryResourceUri)
			}
			if req.Msg.SlaPolicyId != nil {
				wi.SlaPolicyId = strings.TrimSpace(*req.Msg.SlaPolicyId)
			}
			if req.Msg.PlannedStartAt != nil {
				wi.PlannedStartAt = req.Msg.PlannedStartAt
			}
			if req.Msg.PlannedEndAt != nil {
				wi.PlannedEndAt = req.Msg.PlannedEndAt
			}
			if req.Msg.ActualStartAt != nil {
				wi.ActualStartAt = req.Msg.ActualStartAt
			}
			if req.Msg.ActualEndAt != nil {
				wi.ActualEndAt = req.Msg.ActualEndAt
			}
			if req.Msg.ChangeType != nil {
				wi.ChangeType = strings.TrimSpace(*req.Msg.ChangeType)
			}
			if req.Msg.RiskLevel != nil {
				wi.RiskLevel = strings.TrimSpace(*req.Msg.RiskLevel)
			}
			if req.Msg.UpdateImpactedCfsUris {
				wi.ImpactedCfsUris = append([]string(nil), req.Msg.ReplaceImpactedCfsUris...)
			}
			wi.UpdatedAt = timestamppb.Now()

			auditIn := s.State.BuildAuditInput(wi.TenantId, caller, "work_item.updated", "openmsp://work_item/"+wi.DisplayKey, map[string]any{"version": expectedVer + 1})
			updatedWI, _, sealed, uErr := s.State.PGStore.UpdateWorkItemCAS(ctx, sess, postgres.UpdateWorkItemCASInput{
				WorkItem:        wi,
				ExpectedVersion: expectedVer,
				PrevVisibility:  &oldVis,
				EmitWAL:         true,
				AuditIn:         &auditIn,
			})
			if uErr != nil {
				return nil, mapStoreErrorToConnect(uErr)
			}
			s.State.SyncWorkItemAuthzTuples(ctx, updatedWI)
			if shouldCheckAutoPage && !isTerminalWorkItemState(updatedWI.LifecycleState) {
				s.autoTriggerOnCallForWorkItem(ctx, caller, updatedWI)
			}
			var seal *v1.AuditSeal
			if sealed != nil {
				seal = auditEntryToProto(*sealed)
			}
			return &v1.UpdateWorkItemResponse{
				WorkItem:    updatedWI,
				Consistency: s.State.nextConsistency(),
				AuditSeal:   seal,
			}, nil
		}

		s.State.mu.Lock()
		if err := s.State.CheckPermissionLocked(caller, tenantID, PermManageWorkItemOps); err != nil {
			s.State.mu.Unlock()
			return nil, err
		}
		wi := s.findWorkItemLocked(tenantID, req.Msg.WorkItemId)
		if wi == nil || !CanViewVisibility(caller, wi.Visibility) {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
		}
		if req.Msg.ExpectedVersion > 0 && req.Msg.ExpectedVersion != wi.Version {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeAborted, errors.New("work item version conflict"))
		}
		if req.Msg.CustomFieldsJson != nil {
			validatedJSON, cErr := s.validateUpdatedWorkItemCustomFields(ctx, postgres.SessionContext{}, wi, *req.Msg.CustomFieldsJson)
			if cErr != nil {
				s.State.mu.Unlock()
				return nil, cErr
			}
			wi.CustomFieldsJson = validatedJSON
		}
		oldVis := wi.Visibility
		if req.Msg.SubUnitId != nil {
			wi.SubUnitId = strings.TrimSpace(*req.Msg.SubUnitId)
		}
		if req.Msg.Title != nil {
			wi.Title = *req.Msg.Title
		}
		if req.Msg.DescriptionMd != nil {
			wi.DescriptionTokenizedMd = s.State.tokenizeTextLocked(wi.TenantId, *req.Msg.DescriptionMd)
		}
		if req.Msg.Severity != nil {
			wi.Severity = *req.Msg.Severity
		}
		if req.Msg.Priority != nil {
			wi.Priority = *req.Msg.Priority
		}
		if req.Msg.Visibility != nil {
			wi.Visibility = *req.Msg.Visibility
		}
		if req.Msg.AssignedTeamId != nil {
			wi.AssignedTeamId = s.State.ResolveTeamIDLocked(wi.TenantId, *req.Msg.AssignedTeamId)
		}
		if req.Msg.AssigneePseudonymId != nil {
			wi.AssigneePseudonymId = *req.Msg.AssigneePseudonymId
		}
		if req.Msg.PrimaryResourceUri != nil {
			wi.PrimaryResourceUri = strings.TrimSpace(*req.Msg.PrimaryResourceUri)
		}
		if req.Msg.SlaPolicyId != nil {
			wi.SlaPolicyId = strings.TrimSpace(*req.Msg.SlaPolicyId)
		}
		if req.Msg.PlannedStartAt != nil {
			wi.PlannedStartAt = req.Msg.PlannedStartAt
		}
		if req.Msg.PlannedEndAt != nil {
			wi.PlannedEndAt = req.Msg.PlannedEndAt
		}
		if req.Msg.ActualStartAt != nil {
			wi.ActualStartAt = req.Msg.ActualStartAt
		}
		if req.Msg.ActualEndAt != nil {
			wi.ActualEndAt = req.Msg.ActualEndAt
		}
		if req.Msg.ChangeType != nil {
			wi.ChangeType = strings.TrimSpace(*req.Msg.ChangeType)
		}
		if req.Msg.RiskLevel != nil {
			wi.RiskLevel = strings.TrimSpace(*req.Msg.RiskLevel)
		}
		if req.Msg.UpdateImpactedCfsUris {
			wi.ImpactedCfsUris = append([]string(nil), req.Msg.ReplaceImpactedCfsUris...)
		}
		wi.Version++
		wi.UpdatedAt = timestamppb.Now()

		deltaKind := v1.DeltaKind_DELTA_KIND_UPSERT
		if oldVis != v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL && wi.Visibility == v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL {
			deltaKind = v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE
		}
		s.State.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, deltaKind, wi)
		s.State.SyncWorkItemAuthzTuples(ctx, wi)
		seal := s.State.appendAuditLocked(wi.TenantId, caller, "work_item.updated", "openmsp://work_item/"+wi.DisplayKey, map[string]any{"version": wi.Version})
		clonedWI := proto.Clone(wi).(*v1.WorkItem)
		cons := s.State.nextConsistency()
		s.State.mu.Unlock()

		// B25: Trigger on-call escalation when priority promotion or team reassignment qualifies!
		if shouldCheckAutoPage && !isTerminalWorkItemState(clonedWI.LifecycleState) {
			s.autoTriggerOnCallForWorkItem(ctx, caller, clonedWI)
		}
		return &v1.UpdateWorkItemResponse{
			WorkItem:    clonedWI,
			Consistency: cons,
			AuditSeal:   seal,
		}, nil
	})
}

func canonicalizeTargetLifecycleState(kind v1.WorkItemKind, rawState string) (string, error) {
	canonical, _, err := validateWorkItemLifecycleState(kind, rawState)
	return canonical, err
}

func (s *ControlPlaneServer) evaluateWorkItemTransitionGuard(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem, targetState string) error {
	if s.State.CEL == nil {
		return nil
	}
	var baseGuard, extGuard string
	if blob, hasPin := s.loadWorkItemPinnedSchemaBlob(ctx, sess, wi); hasPin {
		baseGuard = blob.BaseTransitionGuard
		extGuard = blob.ExtTransitionGuard
	} else {
		if strings.TrimSpace(wi.BlueprintId) == "" {
			return nil
		}
		bp, ov, rErr := s.resolveBlueprintAndOverride(ctx, sess, wi.TenantId, wi.BlueprintId)
		if rErr != nil {
			return connect.NewError(connect.CodeInternal, rErr)
		}
		if bp == nil {
			return nil
		}
		baseGuard = strings.TrimSpace(bp.GetCelRules().GetTransitionGuardExpr())
		extGuard = strings.TrimSpace(ov.GetCelGuardExtensions().GetTransitionGuardExpr())
	}
	if baseGuard == "" && extGuard == "" {
		return nil
	}

	fields, _ := blueprint.DecodeNormalizedFields(wi.CustomFieldsJson)
	if fields == nil {
		fields = map[string]any{}
	}
	envStr, _ := fields["environment"].(string)
	fromCanon := postgres.FromSQLLifecycleState(postgres.ToSQLLifecycleState(wi.Kind, wi.LifecycleState))
	evalCtx := blueprint.EvalContext{
		Kind:        wi.Kind.String(),
		Severity:    wi.Severity.String(),
		Priority:    int64(wi.Priority),
		FromState:   fromCanon,
		ToState:     targetState,
		Environment: envStr,
		Fields:      fields,
	}
	if baseGuard != "" {
		allowed, gErr := s.State.CEL.EvalGuard(baseGuard, evalCtx)
		if gErr != nil || !allowed {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint Layer-1 CEL transition guard rejected %s -> %s", fromCanon, targetState))
		}
	}
	if extGuard != "" {
		allowed, gErr := s.State.CEL.EvalGuard(extGuard, evalCtx)
		if gErr != nil || !allowed {
			return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint Layer-2 CEL transition guard rejected %s -> %s", fromCanon, targetState))
		}
	}
	return nil
}

func applyWorkItemStateTransitionTimers(
	wi *v1.WorkItem,
	targetState, reason string,
	assignee *string,
	now *timestamppb.Timestamp,
	calTZ, calWin string,
	calHolidays, pauseStates []string,
) string {
	fromState := wi.LifecycleState
	wi.LifecycleState = targetState
	wi.StatusChangeReason = reason
	if assignee != nil {
		if strings.TrimSpace(*assignee) == "" {
			wi.AssigneePseudonymId = ""
		} else {
			wi.AssigneePseudonymId = id.CanonicalOrV5("actor", *assignee)
		}
	}
	if strings.EqualFold(wi.LifecycleState, "RESOLVED") {
		wi.ResolvedAt = now
	}
	if strings.EqualFold(wi.LifecycleState, "CLOSED") {
		wi.ClosedAt = now
	}
	nowWhole := now.AsTime().UTC().Truncate(time.Second)
	isPaused := postgres.IsPausedSLAState(wi.LifecycleState, pauseStates)

	for _, timer := range wi.SlaTimers {
		if timer == nil || timer.CompletedAt != nil {
			continue
		}
		metricLower := strings.ToLower(strings.TrimSpace(timer.MetricKind))
		timer.MetricKind = metricLower
		isTerm := postgres.IsTerminalSLAState(wi.LifecycleState, metricLower)

		syntheticClock := false
		if timer.LastResumedAt != nil {
			resumedWhole := timer.LastResumedAt.AsTime().UTC().Truncate(time.Second)
			if nowWhole.Sub(resumedWhole) > 7*24*time.Hour || resumedWhole.Sub(nowWhole) > time.Hour {
				syntheticClock = true
			} else if timer.ClockRunning && nowWhole.After(resumedWhole) {
				timer.AccumulatedActiveSecs += CalculateActiveBusinessSeconds(calTZ, calWin, calHolidays, resumedWhole, nowWhole)
				timer.LastResumedAt = timestamppb.New(nowWhole)
			}
		} else if timer.PausedAt != nil {
			pausedTime := timer.PausedAt.AsTime().UTC()
			if nowWhole.Sub(pausedTime) > 7*24*time.Hour || pausedTime.Sub(nowWhole) > time.Hour {
				syntheticClock = true
			}
		}

		if isTerm {
			timer.ClockRunning = false
			timer.CompletedAt = now
		} else if isPaused && timer.ClockRunning {
			if !syntheticClock {
				timer.ClockRunning = false
				timer.PausedAt = now
			}
		} else if !isPaused && !timer.ClockRunning {
			if !syntheticClock {
				timer.ClockRunning = true
				timer.LastResumedAt = timestamppb.New(nowWhole)
				timer.PausedAt = nil
			}
		}
		if timer.ClockRunning && !syntheticClock && timer.TargetDurationSecs > 0 {
			rem := timer.TargetDurationSecs - timer.AccumulatedActiveSecs
			if rem <= 0 {
				timer.ProjectedBreachAt = timestamppb.New(nowWhole)
			} else {
				timer.ProjectedBreachAt = timestamppb.New(
					postgres.ProjectDeadlineWithCalculator(calTZ, calWin, calHolidays, nowWhole, rem, CalculateActiveBusinessSeconds),
				)
			}
		}
	}
	wi.Version++
	wi.UpdatedAt = now
	return fromState
}

func (s *ControlPlaneServer) resolveWorkItemSLACalendarPostgres(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem) (calTZ, calWin string, calHolidays, pauseStates []string) {
	pauseStates = []string{"held", "pending"}
	if s.State.PGStore == nil || wi == nil {
		return "", "", nil, pauseStates
	}
	var calID string
	if wi.SlaPolicyId != "" {
		if pols, err := s.State.PGStore.ListSlaPolicies(ctx, sess, wi.TenantId); err == nil {
			for _, sp := range pols {
				if sp.Id == wi.SlaPolicyId {
					if len(sp.PauseOnStates) > 0 {
						pauseStates = sp.PauseOnStates
					}
					calID = sp.CalendarId
					break
				}
			}
		}
	}
	if cals, err := s.State.PGStore.ListBusinessCalendars(ctx, sess, wi.TenantId); err == nil && len(cals) > 0 {
		chosen := cals[0]
		if calID != "" {
			for _, bc := range cals {
				if bc.Id == calID {
					chosen = bc
					break
				}
			}
		}
		calTZ = chosen.IanaTimezone
		calWin = chosen.WeeklyWindowsJson
		calHolidays = chosen.HolidayIsoDates
	}
	return calTZ, calWin, calHolidays, pauseStates
}

func (s *ControlPlaneServer) TransitionWorkItem(ctx context.Context, req *connect.Request[v1.TransitionWorkItemRequest]) (*connect.Response[v1.TransitionWorkItemResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.OperationsServiceTransitionWorkItemProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.TransitionWorkItemResponse, error) {
		if s.State.PGStore != nil {
			wi, sess, lErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.WorkItemId, PermManageWorkItemOps, true, "")
			if lErr != nil {
				return nil, lErr
			}
			expectedVer := wi.Version
			if req.Msg.ExpectedVersion > 0 {
				if req.Msg.ExpectedVersion != wi.Version {
					return nil, connect.NewError(connect.CodeAborted, errors.New("work item version conflict"))
				}
				expectedVer = req.Msg.ExpectedVersion
			}
			canonicalTarget, cErr := canonicalizeTargetLifecycleState(wi.Kind, req.Msg.TargetLifecycleState)
			if cErr != nil {
				return nil, cErr
			}
			if gErr := s.evaluateWorkItemTransitionGuard(ctx, sess, wi, canonicalTarget); gErr != nil {
				return nil, gErr
			}
			now := timestamppb.Now()
			calTZ, calWin, calHolidays, pauseStates := s.resolveWorkItemSLACalendarPostgres(ctx, sess, wi)
			wasTerminal := isTerminalWorkItemState(wi.LifecycleState)
			fromState := applyWorkItemStateTransitionTimers(wi, canonicalTarget, req.Msg.StatusChangeReason, req.Msg.AssigneePseudonymId, now, calTZ, calWin, calHolidays, pauseStates)
			wi.Version = expectedVer // UpdateWorkItemCAS checks expectedVer and sets version = expectedVer + 1
			vis := req.Msg.CommentVisibility
			if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED || !CanWriteVisibility(caller, vis) {
				vis = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
			}
			auditIn := s.State.BuildAuditInput(wi.TenantId, caller, "work_item.transitioned", "openmsp://work_item/"+wi.DisplayKey, map[string]any{
				"from":   fromState,
				"to":     wi.LifecycleState,
				"reason": req.Msg.StatusChangeReason,
			})
			tle := &v1.TimelineEntry{
				TenantId:           wi.TenantId,
				WorkItemId:         wi.Id,
				EntryType:          "state_transition",
				Visibility:         vis,
				AuthorPseudonymId:  caller.SubjectID,
				AuthorKind:         caller.Role,
				FromLifecycleState: fromState,
				ToLifecycleState:   wi.LifecycleState,
				StatusChangeReason: req.Msg.StatusChangeReason,
				BodyTokenizedMd:    s.State.TokenizeTextContext(ctx, sess, wi.TenantId, req.Msg.CommentMd),
			}
			casIn := postgres.UpdateWorkItemCASInput{
				WorkItem:        wi,
				ExpectedVersion: expectedVer,
				TimelineEntry:   tle,
				EmitWAL:         true,
				AuditIn:         &auditIn,
			}
			if isAutoResolveOnCallLifecycleState(wi.LifecycleState) {
				casIn.AutoResolvePagesActorID = caller.SubjectID
				casIn.BuildPageSignalJSON = buildOnCallResolveSignalJSON(wi.TenantId, caller.SubjectID, "work_item_"+strings.ToLower(wi.LifecycleState))
			}
			updatedWI, _, sealed, uErr := s.State.PGStore.UpdateWorkItemCAS(ctx, sess, casIn)
			if uErr != nil {
				return nil, mapStoreErrorToConnect(uErr)
			}
			s.State.SyncWorkItemAuthzTuples(ctx, updatedWI)
			if wasTerminal && !isTerminalWorkItemState(updatedWI.LifecycleState) {
				s.autoTriggerOnCallForWorkItem(ctx, caller, updatedWI)
			}

			var seal *v1.AuditSeal
			if sealed != nil {
				seal = auditEntryToProto(*sealed)
			}
			return &v1.TransitionWorkItemResponse{
				WorkItem:    updatedWI,
				Consistency: s.State.nextConsistency(),
				AuditSeal:   seal,
			}, nil
		}

		s.State.mu.Lock()
		if err := s.State.CheckPermissionLocked(caller, tenantID, PermManageWorkItemOps); err != nil {
			s.State.mu.Unlock()
			return nil, err
		}
		wi := s.findWorkItemLocked(tenantID, req.Msg.WorkItemId)
		if wi == nil || !CanViewVisibility(caller, wi.Visibility) {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
		}
		if req.Msg.ExpectedVersion > 0 && req.Msg.ExpectedVersion != wi.Version {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeAborted, errors.New("work item version conflict"))
		}
		canonicalTarget, cErr := canonicalizeTargetLifecycleState(wi.Kind, req.Msg.TargetLifecycleState)
		if cErr != nil {
			s.State.mu.Unlock()
			return nil, cErr
		}
		if gErr := s.evaluateWorkItemTransitionGuard(ctx, postgres.SessionContext{}, wi, canonicalTarget); gErr != nil {
			s.State.mu.Unlock()
			return nil, gErr
		}
		wasTerminal := isTerminalWorkItemState(wi.LifecycleState)
		now := timestamppb.Now()
		calTZ, calWin, calHolidays, pauseStates := s.State.resolveWorkItemSLACalendarLocked(wi)
		fromState := applyWorkItemStateTransitionTimers(wi, canonicalTarget, req.Msg.StatusChangeReason, req.Msg.AssigneePseudonymId, now, calTZ, calWin, calHolidays, pauseStates)
		vis := req.Msg.CommentVisibility
		if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED || !CanWriteVisibility(caller, vis) {
			vis = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
		}
		s.State.timelines[wi.Id] = append(s.State.timelines[wi.Id], &v1.TimelineEntry{
			Id:                 s.State.nextID("tle"),
			TenantId:           wi.TenantId,
			WorkItemId:         wi.Id,
			EntryType:          "STATE_TRANSITION",
			Visibility:         vis,
			AuthorPseudonymId:  caller.SubjectID,
			AuthorKind:         caller.Role,
			FromLifecycleState: fromState,
			ToLifecycleState:   wi.LifecycleState,
			StatusChangeReason: req.Msg.StatusChangeReason,
			BodyTokenizedMd:    s.State.tokenizeTextLocked(wi.TenantId, req.Msg.CommentMd),
			CreatedAt:          now,
		})
		s.State.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi)
		s.State.SyncWorkItemAuthzTuples(ctx, wi)
		seal := s.State.appendAuditLocked(wi.TenantId, caller, "work_item.transitioned", "openmsp://work_item/"+wi.DisplayKey, map[string]any{
			"from":   fromState,
			"to":     wi.LifecycleState,
			"reason": req.Msg.StatusChangeReason,
		})
		clonedWI := proto.Clone(wi).(*v1.WorkItem)
		cons := s.State.nextConsistency()
		s.State.mu.Unlock()
		if isAutoResolveOnCallLifecycleState(clonedWI.LifecycleState) {
			s.autoResolveOnCallForTarget(ctx, caller, clonedWI.TenantId, clonedWI.Id, "", "work_item_"+strings.ToLower(clonedWI.LifecycleState))
		} else if wasTerminal && !isTerminalWorkItemState(clonedWI.LifecycleState) {
			s.autoTriggerOnCallForWorkItem(ctx, caller, clonedWI)
		}
		return &v1.TransitionWorkItemResponse{
			WorkItem:    clonedWI,
			Consistency: cons,
			AuditSeal:   seal,
		}, nil
	})
}

func isAutoResolveOnCallLifecycleState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "RESOLVED", "CLOSED", "COMPLETED", "CANCELLED", "REJECTED":
		return true
	default:
		return false
	}
}

func reconcileServiceOrderParentState(items []*v1.ServiceOrderItem) (string, string) {
	if len(items) == 0 {
		return "IN_PROGRESS", ""
	}
	allDone := true
	allCancelled := true
	anyFailed := false
	anyCompFailed := false
	for _, item := range items {
		if item == nil {
			continue
		}
		st := strings.ToUpper(strings.TrimSpace(item.ItemState))
		if st != "COMPLETED" {
			allDone = false
		}
		if st != "CANCELLED" {
			allCancelled = false
		}
		if st == "COMPENSATION_FAILED" {
			anyCompFailed = true
		}
		if st == "FAILED" {
			anyFailed = true
		}
	}
	if anyCompFailed {
		return "COMPENSATION_FAILED", "One or more service order items failed rollback compensation"
	}
	if allDone {
		return "COMPLETED", ""
	}
	if allCancelled {
		return "CANCELLED", ""
	}
	if anyFailed {
		return "FAILED", "One or more service order items failed"
	}
	return "IN_PROGRESS", ""
}

func (s *ControlPlaneServer) TransitionServiceOrderItem(ctx context.Context, req *connect.Request[v1.TransitionServiceOrderItemRequest]) (*connect.Response[v1.TransitionServiceOrderItemResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	canonicalItemState, cErr := canonicalizeTargetLifecycleState(v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, req.Msg.TargetItemState)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.OperationsServiceTransitionServiceOrderItemProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.TransitionServiceOrderItemResponse, error) {
		if s.State.PGStore != nil {
			wi, sess, lErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.OrderWorkItemId, PermManageWorkItemOps, true, "")
			if lErr != nil {
				return nil, lErr
			}
			targetCFS := ""
			if req.Msg.ProvisionedTargetCfsUri != nil {
				targetCFS = strings.TrimSpace(*req.Msg.ProvisionedTargetCfsUri)
			}
			auditIn := s.State.BuildAuditInput(wi.TenantId, caller, "service_order_item.transitioned", "openmsp://work_item/"+wi.DisplayKey, map[string]any{"item_code": req.Msg.ItemCode, "state": canonicalItemState})
			updatedWI, sealed, uErr := s.State.PGStore.TransitionServiceOrderItemCAS(
				ctx, sess, wi.TenantId, wi.Id, req.Msg.ItemCode, canonicalItemState, targetCFS, "", 0,
				func(parent *v1.WorkItem) (string, string) {
					return reconcileServiceOrderParentState(parent.OrderItems)
				},
				&auditIn,
			)
			if uErr != nil {
				return nil, mapStoreErrorToConnect(uErr)
			}
			var target *v1.ServiceOrderItem
			for _, item := range updatedWI.OrderItems {
				if item.ItemCode == req.Msg.ItemCode {
					target = item
					break
				}
			}
			if target == nil {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("order item_code not found"))
			}
			var seal *v1.AuditSeal
			if sealed != nil {
				seal = auditEntryToProto(*sealed)
			}
			return &v1.TransitionServiceOrderItemResponse{
				OrderItem:                 proto.Clone(target).(*v1.ServiceOrderItem),
				ParentOrderLifecycleState: updatedWI.LifecycleState,
				Consistency:               s.State.nextConsistency(),
				AuditSeal:                 seal,
			}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		if err := s.State.CheckPermissionLocked(caller, tenantID, PermManageWorkItemOps); err != nil {
			return nil, err
		}
		wi := s.findWorkItemLocked(tenantID, req.Msg.OrderWorkItemId)
		if wi == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("service order not found"))
		}
		var target *v1.ServiceOrderItem
		for _, item := range wi.OrderItems {
			if item.ItemCode == req.Msg.ItemCode {
				item.ItemState = canonicalItemState
				if req.Msg.ProvisionedTargetCfsUri != nil {
					item.TargetCfsUri = *req.Msg.ProvisionedTargetCfsUri
				}
				item.UpdatedAt = timestamppb.Now()
				target = item
			}
		}
		if target == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("order item_code not found"))
		}
		parentState, parentReason := reconcileServiceOrderParentState(wi.OrderItems)
		wi.LifecycleState = parentState
		if parentReason != "" {
			wi.StatusChangeReason = parentReason
		}
		wi.Version++
		wi.UpdatedAt = timestamppb.Now()
		s.State.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi)
		seal := s.State.appendAuditLocked(wi.TenantId, caller, "service_order_item.transitioned", "openmsp://work_item/"+wi.DisplayKey, map[string]any{"item_code": target.ItemCode, "state": target.ItemState})
		return &v1.TransitionServiceOrderItemResponse{
			OrderItem:                 proto.Clone(target).(*v1.ServiceOrderItem),
			ParentOrderLifecycleState: wi.LifecycleState,
			Consistency:               s.State.nextConsistency(),
			AuditSeal:                 seal,
		}, nil
	})
}

func workItemMatchesBreachedFilter(wi *v1.WorkItem) bool {
	if wi == nil {
		return false
	}
	for _, tm := range wi.SlaTimers {
		if tm != nil && tm.Breached {
			return true
		}
	}
	return false
}

func (s *ControlPlaneServer) ListWorkItems(ctx context.Context, req *connect.Request[v1.ListWorkItemsRequest]) (*connect.Response[v1.ListWorkItemsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	offset, pageSize, hasLimit, pErr := parsePageRequest(req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}

	kindSet := make(map[v1.WorkItemKind]bool, len(req.Msg.Kinds))
	var singleKind v1.WorkItemKind
	for _, k := range req.Msg.Kinds {
		if k != v1.WorkItemKind_WORK_ITEM_KIND_UNSPECIFIED {
			kindSet[k] = true
			singleKind = k
		}
	}
	stateSet := make(map[string]bool, len(req.Msg.LifecycleStates))
	var stateList []string
	for _, st := range req.Msg.LifecycleStates {
		trimmed := strings.TrimSpace(st)
		if trimmed != "" {
			stateSet[strings.ToUpper(trimmed)] = true
			stateList = append(stateList, trimmed)
		}
	}
	assigneeFilter := strings.TrimSpace(req.Msg.AssigneePseudonymId)
	assigneeCanon := ""
	if assigneeFilter != "" {
		assigneeCanon = id.CanonicalOrV5("actor", assigneeFilter)
	}
	requesterFilter := strings.TrimSpace(req.Msg.RequesterPseudonymId)
	requesterCanon := ""
	if requesterFilter != "" {
		requesterCanon = id.CanonicalOrV5("actor", requesterFilter)
	}
	assignedTeamFilter := strings.TrimSpace(req.Msg.AssignedTeamId)
	impactedCFSFilter := strings.TrimSpace(req.Msg.ImpactedCfsUri)
	q := strings.ToLower(strings.TrimSpace(req.Msg.SearchQuery))

	// B15: PostgreSQL SQL push-down via `ListWorkItemsFiltered` BEFORE child hydration!
	if s.State.PGStore != nil {
		perm := PermReadOperational
		if caller.Role == "client_requester" {
			perm = PermReadPortal
		}
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, perm, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		if len(req.Msg.TenantIds) > 0 {
			want := make(map[string]bool, len(req.Msg.TenantIds))
			for _, tid := range req.Msg.TenantIds {
				if resolved := s.State.ResolveTenantIDContext(ctx, tid); resolved != "" {
					want[resolved] = true
				}
			}
			var intersected []string
			for _, authTID := range sess.AuthorizedTenantIDs {
				if want[authTID] {
					intersected = append(intersected, authTID)
				}
			}
			sess.AuthorizedTenantIDs = intersected
		}
		if len(sess.AuthorizedTenantIDs) == 0 {
			return connect.NewResponse(&v1.ListWorkItemsResponse{
				Items:       nil,
				Page:        &v1.PageResponse{TotalCount: 0},
				Consistency: s.State.currentConsistency(),
			}), nil
		}

		reqFilter := postgres.WorkItemListFilter{
			LifecycleStates:      stateList,
			OnlySLABreached:      req.Msg.OnlySlaBreached,
			AssigneePseudonymID:  assigneeCanon,
			RequesterPseudonymID: requesterCanon,
			AssignedTeamID:       assignedTeamFilter,
			SearchQuery:          strings.TrimSpace(req.Msg.SearchQuery),
		}
		if len(sess.AuthorizedTenantIDs) == 1 {
			reqFilter.TenantID = sess.AuthorizedTenantIDs[0]
		}
		if len(kindSet) == 1 {
			reqFilter.Kind = singleKind
		}
		if caller.Role == "client_requester" && reqFilter.RequesterPseudonymID == "" {
			reqFilter.RequesterPseudonymID = id.CanonicalOrV5("actor", caller.SubjectID)
		}

		// Direct SQL pagination when no multi-kind / CFS-array post-filter is needed
		canDirectSQLPage := len(kindSet) <= 1 && impactedCFSFilter == "" && caller.Role != "client_requester"
		if canDirectSQLPage && hasLimit {
			reqFilter.PageSize = pageSize
			reqFilter.Offset = offset
		}
		items, totalCount, hasMore, lErr := s.State.PGStore.ListWorkItemsFiltered(ctx, sess, reqFilter)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		var visible []*v1.WorkItem
		for _, wi := range items {
			if !s.State.CanCallerViewWorkItem(ctx, caller, wi) {
				continue
			}
			if len(kindSet) > 1 && !kindSet[wi.Kind] {
				continue
			}
			if impactedCFSFilter != "" {
				matched := false
				for _, u := range wi.ImpactedCfsUris {
					if u == impactedCFSFilter {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
			visible = append(visible, wi)
		}
		if canDirectSQLPage && hasLimit {
			var nextTok string
			if hasMore || offset+len(items) < int(totalCount) {
				nextTok = encodePageToken(offset + pageSize)
			}
			return connect.NewResponse(&v1.ListWorkItemsResponse{
				Items:       visible,
				Page:        &v1.PageResponse{NextPageToken: nextTok, TotalCount: totalCount},
				Consistency: s.State.currentConsistency(),
			}), nil
		}
		paged, pageResp, pgErr := paginateSlice(visible, req.Msg.Page)
		if pgErr != nil {
			return nil, pgErr
		}
		return connect.NewResponse(&v1.ListWorkItemsResponse{
			Items:       paged,
			Page:        pageResp,
			Consistency: s.State.currentConsistency(),
		}), nil
	}

	all, err := s.State.SortedWorkItemsContext(ctx, caller, req.Msg.TenantIds, minZed)
	if err != nil {
		return nil, err
	}

	var filtered []*v1.WorkItem
	for _, wi := range all {
		if len(kindSet) > 0 && !kindSet[wi.Kind] {
			continue
		}
		if len(stateSet) > 0 {
			wiUpper := strings.ToUpper(strings.TrimSpace(wi.LifecycleState))
			wiCanon := strings.ToUpper(postgres.FromSQLLifecycleState(postgres.ToSQLLifecycleState(wi.Kind, wi.LifecycleState)))
			if !stateSet[wiUpper] && !stateSet[wiCanon] {
				continue
			}
		}
		if assignedTeamFilter != "" && wi.AssignedTeamId != assignedTeamFilter {
			continue
		}
		if assigneeFilter != "" {
			wiAssignee := strings.TrimSpace(wi.AssigneePseudonymId)
			if wiAssignee == "" || (wiAssignee != assigneeFilter && id.CanonicalOrV5("actor", wiAssignee) != assigneeCanon) {
				continue
			}
		}
		if requesterFilter != "" {
			wiReq := strings.TrimSpace(wi.RequesterPseudonymId)
			if wiReq == "" || (wiReq != requesterFilter && id.CanonicalOrV5("actor", wiReq) != requesterCanon) {
				continue
			}
		}
		if req.Msg.OnlySlaBreached && !workItemMatchesBreachedFilter(wi) {
			continue
		}
		if impactedCFSFilter != "" {
			matched := false
			for _, u := range wi.ImpactedCfsUris {
				if u == impactedCFSFilter {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if q != "" && !strings.Contains(strings.ToLower(wi.Title+" "+wi.DisplayKey+" "+wi.DescriptionTokenizedMd), q) {
			continue
		}
		filtered = append(filtered, wi)
	}
	paged, pageResp, pgErr := paginateSlice(filtered, req.Msg.Page)
	if pgErr != nil {
		return nil, pgErr
	}
	return connect.NewResponse(&v1.ListWorkItemsResponse{
		Items:       paged,
		Page:        pageResp,
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) AppendTimelineEntry(ctx context.Context, req *connect.Request[v1.AppendTimelineEntryRequest]) (*connect.Response[v1.AppendTimelineEntryResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	vis := req.Msg.Visibility
	if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		vis = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
	}
	if !CanWriteVisibility(caller, vis) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller role cannot write timeline entries at requested visibility tier"))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.OperationsServiceAppendTimelineEntryProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.AppendTimelineEntryResponse, error) {
		if s.State.PGStore != nil {
			wi, sess, lErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.WorkItemId, PermCreateTicketOrOrder, true, "")
			if lErr != nil {
				return nil, lErr
			}
			sess.WriteTenantID = wi.TenantId
			entryType := req.Msg.EntryType
			if caller.Role == "client_requester" {
				entryType = "comment"
			}
			entry := &v1.TimelineEntry{
				TenantId:             wi.TenantId,
				WorkItemId:           wi.Id,
				EntryType:            entryType,
				Visibility:           vis,
				AuthorPseudonymId:    caller.SubjectID,
				AuthorKind:           caller.Role,
				BodyTokenizedMd:      s.State.TokenizeTextContext(ctx, sess, wi.TenantId, req.Msg.BodyMd),
				EmailMessageId:       req.Msg.EmailMessageId,
				EmailInReplyTo:       req.Msg.EmailInReplyTo,
				ExternalChatThreadId: req.Msg.ExternalChatThreadId,
			}
			auditIn := s.State.BuildAuditInput(wi.TenantId, caller, "timeline.appended", "openmsp://work_item/"+wi.DisplayKey, map[string]any{"visibility": vis.String()})
			stored, sealed, aErr := s.State.PGStore.AppendTimelineEntry(ctx, sess, entry, &auditIn)
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			var seal *v1.AuditSeal
			if sealed != nil {
				seal = auditEntryToProto(*sealed)
			}
			return &v1.AppendTimelineEntryResponse{
				Entry:       stored,
				Consistency: s.State.nextConsistency(),
				AuditSeal:   seal,
			}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		if err := s.State.CheckPermissionLocked(caller, tenantID, PermCreateTicketOrOrder); err != nil {
			return nil, err
		}
		wi := s.findWorkItemLocked(tenantID, req.Msg.WorkItemId)
		if wi == nil || !s.State.CanCallerViewWorkItem(ctx, caller, wi) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
		}
		entry := &v1.TimelineEntry{
			Id:                   s.State.nextID("tle"),
			TenantId:             wi.TenantId,
			WorkItemId:           wi.Id,
			EntryType:            req.Msg.EntryType,
			Visibility:           vis,
			AuthorPseudonymId:    caller.SubjectID,
			AuthorKind:           caller.Role,
			BodyTokenizedMd:      s.State.tokenizeTextLocked(wi.TenantId, req.Msg.BodyMd),
			EmailMessageId:       req.Msg.EmailMessageId,
			EmailInReplyTo:       req.Msg.EmailInReplyTo,
			ExternalChatThreadId: req.Msg.ExternalChatThreadId,
			CreatedAt:            timestamppb.Now(),
		}
		s.State.timelines[wi.Id] = append(s.State.timelines[wi.Id], entry)
		seal := s.State.appendAuditLocked(wi.TenantId, caller, "timeline.appended", "openmsp://work_item/"+wi.DisplayKey, map[string]any{"entry_id": entry.Id, "visibility": vis.String()})
		return &v1.AppendTimelineEntryResponse{
			Entry:       proto.Clone(entry).(*v1.TimelineEntry),
			Consistency: s.State.nextConsistency(),
			AuditSeal:   seal,
		}, nil
	})
}

func (s *ControlPlaneServer) ListTimelineEntries(ctx context.Context, req *connect.Request[v1.ListTimelineEntriesRequest]) (*connect.Response[v1.ListTimelineEntriesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	wi, sess, lErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.WorkItemId, PermReadPortal, false, minZed)
	if lErr != nil {
		return nil, lErr
	}
	var out []*v1.TimelineEntry
	if s.State.PGStore != nil {
		entries, eErr := s.State.PGStore.ListTimelineEntries(ctx, sess, wi.TenantId, wi.Id)
		if eErr != nil {
			return nil, connect.NewError(connect.CodeInternal, eErr)
		}
		for _, e := range entries {
			if CanViewVisibility(caller, e.Visibility) {
				out = append(out, e)
			}
		}
	} else {
		s.State.mu.RLock()
		for _, e := range s.State.timelines[wi.Id] {
			if !CanViewVisibility(caller, e.Visibility) {
				continue
			}
			out = append(out, proto.Clone(e).(*v1.TimelineEntry))
		}
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListTimelineEntriesResponse{
		Entries: paged,
		Page:    pageResp,
	}), nil
}

func (s *ControlPlaneServer) CreateAttachmentUploadUrl(ctx context.Context, req *connect.Request[v1.CreateAttachmentUploadUrlRequest]) (*connect.Response[v1.CreateAttachmentUploadUrlResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	vis := req.Msg.Visibility
	if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		vis = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
	}
	if !CanWriteVisibility(caller, vis) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller cannot upload attachments at requested visibility tier"))
	}

	safeName := storage.SanitizeAttachmentFilename(req.Msg.Filename)
	if strings.TrimSpace(req.Msg.Filename) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("filename is required"))
	}
	maxBytes := storage.DefaultMaxAttachmentBytes
	if s.State.ObjectStore != nil && s.State.ObjectStore.MaxAttachmentBytes() > 0 {
		maxBytes = s.State.ObjectStore.MaxAttachmentBytes()
	}
	if req.Msg.ByteSize <= 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("byte_size must be > 0"))
	}
	if req.Msg.ByteSize > maxBytes {
		return nil, connect.NewError(connect.CodeOutOfRange, fmt.Errorf("byte_size %d exceeds maximum attachment limit (%d bytes)", req.Msg.ByteSize, maxBytes))
	}
	if !storage.IsValidSHA256Hex(req.Msg.Sha256Digest) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("sha256_digest must be a 64-character hexadecimal SHA-256 hash"))
	}
	if storage.IsPredeclaredMIMEDisallowed(req.Msg.ContentType, req.Msg.Filename) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("disallowed active or executable attachment MIME/extension"))
	}
	normalizedSHA := strings.ToLower(strings.TrimSpace(req.Msg.Sha256Digest))
	declaredCT := strings.TrimSpace(req.Msg.ContentType)
	if declaredCT == "" {
		declaredCT = "application/octet-stream"
	}

	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)

	const (
		maxPendingUploadsPerActor  = 16
		maxPendingUploadsPerTenant = 128
	)

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.OperationsServiceCreateAttachmentUploadUrlProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.CreateAttachmentUploadUrlResponse, error) {
		if s.State.PGStore != nil {
			wi, sess, lErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.WorkItemId, PermCreateTicketOrOrder, true, "")
			if lErr != nil {
				return nil, lErr
			}
			sess.WriteTenantID = wi.TenantId
			actorPending, tenantPending, cErr := s.State.PGStore.CountPendingAttachments(ctx, sess, wi.TenantId, caller.SubjectID)
			if cErr != nil {
				return nil, connect.NewError(connect.CodeInternal, cErr)
			}
			if actorPending >= maxPendingUploadsPerActor || tenantPending >= maxPendingUploadsPerTenant {
				return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many unconfirmed pending attachment uploads; confirm or delete existing pending uploads first"))
			}
			attID := id.NewV7()
			objectKey := fmt.Sprintf("tenants/%s/attachments/%s/%s", wi.TenantId, attID, safeName)
			att, _, uErr := s.State.PGStore.UpsertAttachment(ctx, sess, &v1.Attachment{
				Id:                    attID,
				TenantId:              wi.TenantId,
				WorkItemId:            wi.Id,
				Visibility:            vis,
				UploadStatus:          "pending_upload",
				Filename:              safeName,
				ContentType:           declaredCT,
				ByteSize:              req.Msg.ByteSize,
				Sha256Digest:          normalizedSHA,
				UploadedByPseudonymId: caller.SubjectID,
			}, objectKey, nil)
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			putURL, pErr := s.State.ObjectStore.PresignPutURL(
				s.State.ObjectStore.AttachmentsBucket(),
				objectKey,
				15*time.Minute,
				req.Msg.ByteSize,
				normalizedSHA,
				declaredCT,
			)
			if pErr != nil {
				return nil, connect.NewError(connect.CodeInternal, pErr)
			}
			return &v1.CreateAttachmentUploadUrlResponse{
				AttachmentId:    att.Id,
				PresignedPutUrl: putURL,
			}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		if err := s.State.CheckPermissionLocked(caller, tenantID, PermCreateTicketOrOrder); err != nil {
			return nil, err
		}
		wi := s.findWorkItemLocked(tenantID, req.Msg.WorkItemId)
		if wi == nil || !s.State.CanCallerViewWorkItem(ctx, caller, wi) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
		}
		canonCaller := id.CanonicalOrV5("actor", caller.SubjectID)
		var actorPending, tenantPending int64
		for _, existing := range s.State.attachments {
			if existing != nil && existing.TenantId == tenantID && strings.EqualFold(existing.UploadStatus, "PENDING_UPLOAD") {
				tenantPending++
				if id.CanonicalOrV5("actor", existing.UploadedByPseudonymId) == canonCaller {
					actorPending++
				}
			}
		}
		if actorPending >= maxPendingUploadsPerActor || tenantPending >= maxPendingUploadsPerTenant {
			return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many unconfirmed pending attachment uploads; confirm or delete existing pending uploads first"))
		}
		attID := id.NewV7()
		objectKey := fmt.Sprintf("tenants/%s/attachments/%s/%s", tenantID, attID, safeName)
		s.State.attachments[attID] = &v1.Attachment{
			Id:                    attID,
			TenantId:              tenantID,
			WorkItemId:            wi.Id,
			Visibility:            vis,
			UploadStatus:          "PENDING_UPLOAD",
			Filename:              safeName,
			ContentType:           declaredCT,
			ByteSize:              req.Msg.ByteSize,
			Sha256Digest:          normalizedSHA,
			UploadedByPseudonymId: caller.SubjectID,
			CreatedAt:             timestamppb.Now(),
		}
		s.State.attachmentKeys[attID] = objectKey
		putURL, pErr := s.State.ObjectStore.PresignPutURL(
			s.State.ObjectStore.AttachmentsBucket(),
			objectKey,
			15*time.Minute,
			req.Msg.ByteSize,
			normalizedSHA,
			declaredCT,
		)
		if pErr != nil {
			return nil, connect.NewError(connect.CodeInternal, pErr)
		}
		return &v1.CreateAttachmentUploadUrlResponse{
			AttachmentId:    attID,
			PresignedPutUrl: putURL,
		}, nil
	})
}

func (s *ControlPlaneServer) ConfirmAttachmentUpload(ctx context.Context, req *connect.Request[v1.ConfirmAttachmentUploadRequest]) (*connect.Response[v1.ConfirmAttachmentUploadResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermCreateTicketOrOrder, true); err != nil {
		return nil, err
	}

	maxBytes := storage.DefaultMaxAttachmentBytes
	if s.State.ObjectStore != nil && s.State.ObjectStore.MaxAttachmentBytes() > 0 {
		maxBytes = s.State.ObjectStore.MaxAttachmentBytes()
	}

	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermCreateTicketOrOrder, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		att, objectKey, gErr := s.State.PGStore.GetAttachmentWithObjectKey(ctx, sess, tenantID, req.Msg.AttachmentId)
		if gErr != nil || att == nil || !CanViewVisibility(caller, att.Visibility) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
		}
		if _, _, wErr := s.loadAuthorizedWorkItemContext(ctx, caller, att.TenantId, att.WorkItemId, PermReadPortal, false, minZed); wErr != nil {
			return nil, wErr
		}
		if !caller.IsMSP() && id.CanonicalOrV5("actor", att.UploadedByPseudonymId) != id.CanonicalOrV5("actor", caller.SubjectID) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only the original uploader or an MSP operator may confirm an attachment upload"))
		}
		if att.UploadStatus == "CLEAN_VERIFIED" || att.UploadStatus == "VERIFIED" {
			return connect.NewResponse(&v1.ConfirmAttachmentUploadResponse{Attachment: att}), nil
		}
		if strings.EqualFold(att.UploadStatus, "QUARANTINED") {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("attachment upload was quarantined or expired"))
		}

		quarantineAndPurge := func(reason error) error {
			_ = s.State.PGStore.QuarantineAttachment(ctx, sess, tenantID, att.Id, reason.Error())
			if dErr := s.State.ObjectStore.DeleteObject(ctx, s.State.ObjectStore.AttachmentsBucket(), objectKey); dErr == nil {
				_ = s.State.PGStore.DeleteQuarantinedAttachment(ctx, sess, tenantID, att.Id)
			}
			_, _ = s.State.AppendAuditContext(ctx, sess, tenantID, caller, "attachment.quarantined_deleted", "openmsp://attachment/"+att.Id, map[string]any{
				"filename": att.Filename,
				"reason":   reason.Error(),
			})
			return connect.NewError(connect.CodeFailedPrecondition, reason)
		}

		meta, hErr := s.State.ObjectStore.HeadObject(ctx, s.State.ObjectStore.AttachmentsBucket(), objectKey)
		if hErr != nil {
			if errors.Is(hErr, storage.ErrObjectNotFound) {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("attachment bytes have not been uploaded to object storage"))
			}
			return nil, connect.NewError(connect.CodeInternal, hErr)
		}
		if meta.ContentLength > maxBytes || (att.ByteSize > 0 && meta.ContentLength > 0 && meta.ContentLength != att.ByteSize) {
			return nil, quarantineAndPurge(fmt.Errorf("uploaded S3 object Content-Length (%d bytes) does not match declared byte_size (%d bytes)", meta.ContentLength, att.ByteSize))
		}

		rc, _, oErr := s.State.ObjectStore.OpenObject(ctx, s.State.ObjectStore.AttachmentsBucket(), objectKey)
		if oErr != nil {
			if errors.Is(oErr, storage.ErrObjectNotFound) {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("attachment bytes have not been uploaded to object storage"))
			}
			return nil, connect.NewError(connect.CodeInternal, oErr)
		}
		verified, vErr := storage.VerifyUploadedAttachmentStream(rc, att.ByteSize, maxBytes, att.Sha256Digest, att.ContentType, att.Filename)
		_ = rc.Close()
		if vErr != nil {
			return nil, quarantineAndPurge(vErr)
		}

		auditIn := s.State.BuildAuditInput(tenantID, caller, "attachment.confirmed", "openmsp://attachment/"+att.Id, map[string]any{
			"sha256":       verified.SHA256Digest,
			"byte_size":    verified.ByteSize,
			"content_type": verified.VerifiedContentType,
		})
		updated, sealed, uErr := s.State.PGStore.MarkAttachmentVerified(ctx, sess, tenantID, att.Id, verified.VerifiedContentType, verified.ByteSize, &auditIn)
		if uErr != nil {
			if errors.Is(uErr, pgx.ErrNoRows) {
				if latest, lErr := s.State.PGStore.GetAttachment(ctx, sess, tenantID, att.Id); lErr == nil && latest != nil && (latest.UploadStatus == "CLEAN_VERIFIED" || latest.UploadStatus == "VERIFIED") {
					return connect.NewResponse(&v1.ConfirmAttachmentUploadResponse{Attachment: latest}), nil
				}
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("attachment upload was concurrently quarantined, reaped, or deleted"))
			}
			return nil, connect.NewError(connect.CodeInternal, uErr)
		}
		var seal *v1.AuditSeal
		if sealed != nil {
			seal = auditEntryToProto(*sealed)
		}
		return connect.NewResponse(&v1.ConfirmAttachmentUploadResponse{Attachment: updated, AuditSeal: seal}), nil
	}

	s.State.mu.RLock()
	att, ok := s.State.attachments[req.Msg.AttachmentId]
	objectKey := s.State.attachmentKeys[req.Msg.AttachmentId]
	var clonedAtt *v1.Attachment
	var parentWorkItemVisible bool
	if ok && att != nil {
		clonedAtt = proto.Clone(att).(*v1.Attachment)
		if wi := s.findWorkItemLocked(tenantID, att.WorkItemId); wi != nil && s.State.CanCallerViewWorkItem(ctx, caller, wi) {
			parentWorkItemVisible = true
		}
	}
	s.State.mu.RUnlock()

	if clonedAtt == nil || clonedAtt.TenantId != tenantID || !CanViewVisibility(caller, clonedAtt.Visibility) || !parentWorkItemVisible {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
	}
	if !caller.IsMSP() && id.CanonicalOrV5("actor", clonedAtt.UploadedByPseudonymId) != id.CanonicalOrV5("actor", caller.SubjectID) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only the original uploader or an MSP operator may confirm an attachment upload"))
	}
	if clonedAtt.UploadStatus == "CLEAN_VERIFIED" || clonedAtt.UploadStatus == "VERIFIED" {
		return connect.NewResponse(&v1.ConfirmAttachmentUploadResponse{Attachment: clonedAtt}), nil
	}
	if strings.EqualFold(clonedAtt.UploadStatus, "QUARANTINED") {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("attachment upload was quarantined or expired"))
	}

	var verified storage.VerifiedObjectResult
	var vErr error
	meta, hErr := s.State.ObjectStore.HeadObject(ctx, s.State.ObjectStore.AttachmentsBucket(), objectKey)
	if hErr != nil {
		if errors.Is(hErr, storage.ErrObjectNotFound) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("attachment bytes have not been uploaded to object storage"))
		}
		return nil, connect.NewError(connect.CodeInternal, hErr)
	}
	if meta.ContentLength > maxBytes || (clonedAtt.ByteSize > 0 && meta.ContentLength > 0 && meta.ContentLength != clonedAtt.ByteSize) {
		vErr = fmt.Errorf("uploaded S3 object Content-Length (%d bytes) does not match declared byte_size (%d bytes)", meta.ContentLength, clonedAtt.ByteSize)
	} else {
		rc, _, oErr := s.State.ObjectStore.OpenObject(ctx, s.State.ObjectStore.AttachmentsBucket(), objectKey)
		if oErr != nil {
			if errors.Is(oErr, storage.ErrObjectNotFound) {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("attachment bytes have not been uploaded to object storage"))
			}
			return nil, connect.NewError(connect.CodeInternal, oErr)
		}
		verified, vErr = storage.VerifyUploadedAttachmentStream(rc, clonedAtt.ByteSize, maxBytes, clonedAtt.Sha256Digest, clonedAtt.ContentType, clonedAtt.Filename)
		_ = rc.Close()
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	cur, stillExists := s.State.attachments[req.Msg.AttachmentId]
	if !stillExists || cur == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
	}
	if cur.UploadStatus == "CLEAN_VERIFIED" || cur.UploadStatus == "VERIFIED" {
		return connect.NewResponse(&v1.ConfirmAttachmentUploadResponse{Attachment: proto.Clone(cur).(*v1.Attachment)}), nil
	}
	if strings.EqualFold(cur.UploadStatus, "QUARANTINED") {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("attachment upload was concurrently quarantined or reaped"))
	}
	if vErr != nil {
		cur.UploadStatus = "QUARANTINED"
		if dErr := s.State.ObjectStore.DeleteObject(ctx, s.State.ObjectStore.AttachmentsBucket(), objectKey); dErr == nil {
			delete(s.State.attachments, req.Msg.AttachmentId)
			delete(s.State.attachmentKeys, req.Msg.AttachmentId)
		}
		_ = s.State.appendAuditLocked(tenantID, caller, "attachment.quarantined_deleted", "openmsp://attachment/"+req.Msg.AttachmentId, map[string]any{
			"filename": cur.Filename,
			"reason":   vErr.Error(),
		})
		return nil, connect.NewError(connect.CodeFailedPrecondition, vErr)
	}
	cur.UploadStatus = "CLEAN_VERIFIED"
	cur.ContentType = verified.VerifiedContentType
	cur.ByteSize = verified.ByteSize
	seal := s.State.appendAuditLocked(tenantID, caller, "attachment.confirmed", "openmsp://attachment/"+cur.Id, map[string]any{
		"sha256":       verified.SHA256Digest,
		"byte_size":    verified.ByteSize,
		"content_type": verified.VerifiedContentType,
	})
	return connect.NewResponse(&v1.ConfirmAttachmentUploadResponse{Attachment: proto.Clone(cur).(*v1.Attachment), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) CreateAttachmentDownloadUrl(ctx context.Context, req *connect.Request[v1.CreateAttachmentDownloadUrlRequest]) (*connect.Response[v1.CreateAttachmentDownloadUrlResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadPortal, false, minZed); err != nil {
		return nil, err
	}

	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		att, objectKey, gErr := s.State.PGStore.GetAttachmentWithObjectKey(ctx, sess, tenantID, req.Msg.AttachmentId)
		if gErr != nil || att == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
		}
		if !CanViewVisibility(caller, att.Visibility) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("attachment visibility tier denied"))
		}
		if _, _, wErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, att.WorkItemId, PermReadPortal, false, minZed); wErr != nil {
			return nil, wErr
		}
		if att.UploadStatus != "CLEAN_VERIFIED" && att.UploadStatus != "VERIFIED" {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("attachment has not completed magic-byte and SHA-256 verification"))
		}
		getURL, pErr := s.State.ObjectStore.PresignGetURL(s.State.ObjectStore.AttachmentsBucket(), objectKey, 5*time.Minute, att.Filename, att.ContentType)
		if pErr != nil {
			return nil, connect.NewError(connect.CodeInternal, pErr)
		}
		return connect.NewResponse(&v1.CreateAttachmentDownloadUrlResponse{
			Attachment:      att,
			PresignedGetUrl: getURL,
		}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	att, ok := s.State.attachments[req.Msg.AttachmentId]
	if !ok || att.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
	}
	if !CanViewVisibility(caller, att.Visibility) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("attachment visibility tier denied"))
	}
	if wi := s.findWorkItemLocked(tenantID, att.WorkItemId); wi == nil || !s.State.CanCallerViewWorkItem(ctx, caller, wi) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
	}
	if att.UploadStatus != "CLEAN_VERIFIED" && att.UploadStatus != "VERIFIED" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("attachment has not completed magic-byte and SHA-256 verification"))
	}
	objectKey := s.State.attachmentKeys[att.Id]
	if objectKey == "" {
		objectKey = fmt.Sprintf("tenants/%s/attachments/%s/%s", tenantID, att.Id, storage.SanitizeAttachmentFilename(att.Filename))
	}
	getURL, pErr := s.State.ObjectStore.PresignGetURL(s.State.ObjectStore.AttachmentsBucket(), objectKey, 5*time.Minute, att.Filename, att.ContentType)
	if pErr != nil {
		return nil, connect.NewError(connect.CodeInternal, pErr)
	}
	return connect.NewResponse(&v1.CreateAttachmentDownloadUrlResponse{
		Attachment:      proto.Clone(att).(*v1.Attachment),
		PresignedGetUrl: getURL,
	}), nil
}

func (s *ControlPlaneServer) ListAttachments(ctx context.Context, req *connect.Request[v1.ListAttachmentsRequest]) (*connect.Response[v1.ListAttachmentsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	wi, sess, lErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.WorkItemId, PermReadPortal, false, minZed)
	if lErr != nil {
		return nil, lErr
	}
	if s.State.PGStore != nil {
		items, aErr := s.State.PGStore.ListAttachments(ctx, sess, wi.TenantId, wi.Id)
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		var out []*v1.Attachment
		for _, att := range items {
			if CanViewVisibility(caller, att.Visibility) {
				out = append(out, att)
			}
		}
		return connect.NewResponse(&v1.ListAttachmentsResponse{Attachments: out}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.Attachment
	for _, att := range s.State.attachments {
		isVerified := att.UploadStatus == "CLEAN_VERIFIED" || att.UploadStatus == "VERIFIED" || att.UploadStatus == "verified"
		if att.TenantId == wi.TenantId && att.WorkItemId == wi.Id && isVerified && CanViewVisibility(caller, att.Visibility) {
			out = append(out, proto.Clone(att).(*v1.Attachment))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListAttachmentsResponse{Attachments: out}), nil
}

func (s *ControlPlaneServer) DeleteAttachment(ctx context.Context, req *connect.Request[v1.DeleteAttachmentRequest]) (*connect.Response[v1.DeleteAttachmentResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	reqPerm := PermManageWorkItemOps
	if pErr := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); pErr != nil {
		if cErr := s.State.CheckPermissionContext(ctx, caller, tenantID, PermCreateTicketOrOrder, true); cErr != nil {
			return nil, pErr
		}
		reqPerm = PermCreateTicketOrOrder
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, reqPerm, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		att, objectKey, gErr := s.State.PGStore.GetAttachmentWithObjectKey(ctx, sess, tenantID, req.Msg.AttachmentId)
		if gErr != nil || att == nil || !CanViewVisibility(caller, att.Visibility) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
		}
		if _, _, wErr := s.loadAuthorizedWorkItemContext(ctx, caller, att.TenantId, att.WorkItemId, PermReadPortal, false, minZed); wErr != nil {
			return nil, wErr
		}
		if reqPerm == PermCreateTicketOrOrder && id.CanonicalOrV5("actor", att.UploadedByPseudonymId) != id.CanonicalOrV5("actor", caller.SubjectID) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only operators or the original uploader may delete this attachment"))
		}
		dErr := s.State.PGStore.DeleteAttachmentWithHook(ctx, sess, tenantID, req.Msg.AttachmentId, func() error {
			if s.State.ObjectStore != nil && objectKey != "" {
				return s.State.ObjectStore.DeleteObject(ctx, s.State.ObjectStore.AttachmentsBucket(), objectKey)
			}
			return nil
		})
		if dErr != nil {
			if errors.Is(dErr, pgx.ErrNoRows) {
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("attachment deletion denied or attachment no longer exists"))
			}
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "attachment.deleted", "openmsp://attachment/"+req.Msg.AttachmentId, map[string]any{"id": req.Msg.AttachmentId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteAttachmentResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	att, ok := s.State.attachments[req.Msg.AttachmentId]
	if !ok || att.TenantId != tenantID || !CanViewVisibility(caller, att.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
	}
	if wi := s.findWorkItemLocked(tenantID, att.WorkItemId); wi == nil || !s.State.CanCallerViewWorkItem(ctx, caller, wi) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
	}
	if reqPerm == PermCreateTicketOrOrder && id.CanonicalOrV5("actor", att.UploadedByPseudonymId) != id.CanonicalOrV5("actor", caller.SubjectID) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only operators or the original uploader may delete this attachment"))
	}
	if objectKey := s.State.attachmentKeys[req.Msg.AttachmentId]; s.State.ObjectStore != nil && objectKey != "" {
		if oErr := s.State.ObjectStore.DeleteObject(ctx, s.State.ObjectStore.AttachmentsBucket(), objectKey); oErr != nil {
			return nil, connect.NewError(connect.CodeInternal, oErr)
		}
	}
	delete(s.State.attachments, req.Msg.AttachmentId)
	delete(s.State.attachmentKeys, req.Msg.AttachmentId)
	seal := s.State.appendAuditLocked(tenantID, caller, "attachment.deleted", "openmsp://attachment/"+req.Msg.AttachmentId, map[string]any{"id": req.Msg.AttachmentId})
	return connect.NewResponse(&v1.DeleteAttachmentResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) LinkWorkItems(ctx context.Context, req *connect.Request[v1.LinkWorkItemsRequest]) (*connect.Response[v1.LinkWorkItemsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.OperationsServiceLinkWorkItemsProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.LinkWorkItemsResponse, error) {
		if s.State.PGStore != nil {
			src, sess, sErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.SourceWorkItemId, PermManageWorkItemOps, true, "")
			if sErr != nil {
				return nil, sErr
			}
			dst, _, dErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.TargetWorkItemId, PermManageWorkItemOps, true, "")
			if dErr != nil {
				return nil, dErr
			}
			lnk, uErr := s.State.PGStore.UpsertWorkItemLink(ctx, sess, tenantID, &v1.WorkItemLink{
				SourceWorkItemId: src.Id,
				LinkKind:         req.Msg.LinkKind,
				TargetWorkItemId: dst.Id,
			})
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "work_item.linked", "openmsp://work_item/"+src.Id, map[string]any{"target": dst.Id, "kind": lnk.LinkKind})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.LinkWorkItemsResponse{Link: lnk, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		src := s.findWorkItemLocked(tenantID, req.Msg.SourceWorkItemId)
		dst := s.findWorkItemLocked(tenantID, req.Msg.TargetWorkItemId)
		if src == nil || dst == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("source or target work item not found in tenant"))
		}
		lnk := &v1.WorkItemLink{
			SourceWorkItemId: src.Id,
			LinkKind:         req.Msg.LinkKind,
			TargetWorkItemId: dst.Id,
			CreatedAt:        timestamppb.Now(),
		}
		s.State.links[src.Id] = append(s.State.links[src.Id], &workItemLinkRecord{
			TenantID: tenantID,
			Link:     lnk,
		})
		seal := s.State.appendAuditLocked(tenantID, caller, "work_item.linked", "openmsp://work_item/"+src.Id, map[string]any{"target": dst.Id, "kind": req.Msg.LinkKind})
		return &v1.LinkWorkItemsResponse{Link: proto.Clone(lnk).(*v1.WorkItemLink), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) UnlinkWorkItems(ctx context.Context, req *connect.Request[v1.UnlinkWorkItemsRequest]) (*connect.Response[v1.UnlinkWorkItemsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		src, sess, sErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.SourceWorkItemId, PermManageWorkItemOps, true, "")
		if sErr != nil {
			return nil, sErr
		}
		dst, _, dErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.TargetWorkItemId, PermManageWorkItemOps, true, "")
		if dErr != nil {
			return nil, dErr
		}
		if err := s.State.PGStore.DeleteWorkItemLink(ctx, sess, tenantID, src.Id, req.Msg.LinkKind, dst.Id); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "work_item.unlinked", "openmsp://work_item/"+src.Id, map[string]any{"target": dst.Id})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.UnlinkWorkItemsResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	src := s.findWorkItemLocked(tenantID, req.Msg.SourceWorkItemId)
	if src == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("source work item not found in tenant"))
	}
	var kept []*workItemLinkRecord
	for _, rec := range s.State.links[src.Id] {
		if rec.TenantID != tenantID || !(rec.Link.LinkKind == req.Msg.LinkKind && rec.Link.TargetWorkItemId == req.Msg.TargetWorkItemId) {
			kept = append(kept, rec)
		}
	}
	s.State.links[src.Id] = kept
	seal := s.State.appendAuditLocked(tenantID, caller, "work_item.unlinked", "openmsp://work_item/"+src.Id, map[string]any{"target": req.Msg.TargetWorkItemId})
	return connect.NewResponse(&v1.UnlinkWorkItemsResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ListWorkItemLinks(ctx context.Context, req *connect.Request[v1.ListWorkItemLinksRequest]) (*connect.Response[v1.ListWorkItemLinksResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	src, sess, lErr := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, req.Msg.WorkItemId, PermReadOperational, false, minZed)
	if lErr != nil {
		return nil, lErr
	}
	if s.State.PGStore != nil {
		links, gErr := s.State.PGStore.ListWorkItemLinks(ctx, sess, tenantID, src.Id)
		if gErr != nil {
			return nil, connect.NewError(connect.CodeInternal, gErr)
		}
		return connect.NewResponse(&v1.ListWorkItemLinksResponse{Links: links}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.WorkItemLink
	for _, rec := range s.State.links[src.Id] {
		if rec.TenantID == tenantID {
			out = append(out, proto.Clone(rec.Link).(*v1.WorkItemLink))
		}
	}
	return connect.NewResponse(&v1.ListWorkItemLinksResponse{Links: out}), nil
}

func (s *ControlPlaneServer) AttachToMajorIncidentSwarm(ctx context.Context, req *connect.Request[v1.AttachToMajorIncidentSwarmRequest]) (*connect.Response[v1.AttachToMajorIncidentSwarmResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may link cross-tenant major incident swarms"))
	}
	masterTenant := s.State.ResolveTenantIDContext(ctx, req.Msg.MasterTenantId)
	childTenant := s.State.ResolveTenantIDContext(ctx, req.Msg.ChildTenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, masterTenant, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	if err := s.State.CheckPermissionContext(ctx, caller, childTenant, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, masterTenant, openmspv1connect.OperationsServiceAttachToMajorIncidentSwarmProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.AttachToMajorIncidentSwarmResponse, error) {
		if s.State.PGStore != nil {
			master, sess, mErr := s.loadAuthorizedWorkItemContext(ctx, caller, masterTenant, req.Msg.MasterWorkItemId, PermManageWorkItemOps, true, "")
			if mErr != nil {
				return nil, mErr
			}
			child, _, cErr := s.loadAuthorizedWorkItemContext(ctx, caller, childTenant, req.Msg.ChildWorkItemId, PermManageWorkItemOps, true, "")
			if cErr != nil {
				return nil, cErr
			}
			provID, _ := s.State.ProviderIDs()
			sess.ScopeMode = "platform_admin"
			if err := s.State.PGStore.AttachToIncidentSwarm(ctx, sess, provID, master.TenantId, master.Id, child.TenantId, child.Id, req.Msg.PropagateSanitizedUpdates); err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, master.TenantId, caller, "swarm.child_attached", "openmsp://swarm/"+master.Id, map[string]any{"child_work_item_id": child.Id, "child_tenant_id": child.TenantId})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.AttachToMajorIncidentSwarmResponse{AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		master := s.findWorkItemLocked(masterTenant, req.Msg.MasterWorkItemId)
		if master == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("master work item not found in master_tenant_id"))
		}
		child := s.findWorkItemLocked(childTenant, req.Msg.ChildWorkItemId)
		if child == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("child work item not found in child_tenant_id"))
		}
		s.State.swarmMasters[master.Id] = master.TenantId
		s.State.swarmChildren[master.Id] = append(s.State.swarmChildren[master.Id], &v1.SwarmChildSummary{
			ChildTenantId:             child.TenantId,
			ChildWorkItemId:           child.Id,
			ChildDisplayKey:           child.DisplayKey,
			LifecycleState:            child.LifecycleState,
			PropagateSanitizedUpdates: req.Msg.PropagateSanitizedUpdates,
		})
		seal := s.State.appendAuditLocked(master.TenantId, caller, "swarm.child_attached", "openmsp://swarm/"+master.Id, map[string]any{"child_work_item_id": child.Id, "child_tenant_id": child.TenantId})
		return &v1.AttachToMajorIncidentSwarmResponse{AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) DetachFromMajorIncidentSwarm(ctx context.Context, req *connect.Request[v1.DetachFromMajorIncidentSwarmRequest]) (*connect.Response[v1.DetachFromMajorIncidentSwarmResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("MSP role required"))
	}
	masterTenant := s.State.ResolveTenantIDContext(ctx, req.Msg.MasterTenantId)
	childTenant := s.State.ResolveTenantIDContext(ctx, req.Msg.ChildTenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, masterTenant, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	if err := s.State.CheckPermissionContext(ctx, caller, childTenant, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		master, sess, mErr := s.loadAuthorizedWorkItemContext(ctx, caller, masterTenant, req.Msg.MasterWorkItemId, PermManageWorkItemOps, true, "")
		if mErr != nil {
			return nil, mErr
		}
		child, _, cErr := s.loadAuthorizedWorkItemContext(ctx, caller, childTenant, req.Msg.ChildWorkItemId, PermManageWorkItemOps, true, "")
		if cErr != nil {
			return nil, cErr
		}
		provID, _ := s.State.ProviderIDs()
		sess.ScopeMode = "platform_admin"
		if err := s.State.PGStore.DetachFromIncidentSwarm(ctx, sess, provID, master.Id, child.Id); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, master.TenantId, caller, "swarm.child_detached", "openmsp://swarm/"+master.Id, map[string]any{"child": child.Id})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DetachFromMajorIncidentSwarmResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	var kept []*v1.SwarmChildSummary
	for _, c := range s.State.swarmChildren[req.Msg.MasterWorkItemId] {
		if !(c.ChildWorkItemId == req.Msg.ChildWorkItemId && c.ChildTenantId == childTenant) {
			kept = append(kept, c)
		}
	}
	s.State.swarmChildren[req.Msg.MasterWorkItemId] = kept
	seal := s.State.appendAuditLocked(masterTenant, caller, "swarm.child_detached", "openmsp://swarm/"+req.Msg.MasterWorkItemId, map[string]any{"child": req.Msg.ChildWorkItemId})
	return connect.NewResponse(&v1.DetachFromMajorIncidentSwarmResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ListSwarmChildren(ctx context.Context, req *connect.Request[v1.ListSwarmChildrenRequest]) (*connect.Response[v1.ListSwarmChildrenResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("MSP role required"))
	}
	minZed := ExtractMinZedToken(req.Header())
	masterTenant := s.State.ResolveTenantIDContext(ctx, req.Msg.MasterTenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, masterTenant, PermReadOperational, false, minZed); err != nil {
		return nil, err
	}
	var out []*v1.SwarmChildSummary
	if s.State.PGStore != nil {
		master, sess, mErr := s.loadAuthorizedWorkItemContext(ctx, caller, masterTenant, req.Msg.MasterWorkItemId, PermReadOperational, false, minZed)
		if mErr != nil {
			return nil, mErr
		}
		provID, _ := s.State.ProviderIDs()
		sess.ScopeMode = "platform_admin"
		var lErr error
		out, lErr = s.State.PGStore.ListIncidentSwarmChildren(ctx, sess, provID, master.TenantId, master.Id)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		if owner, has := s.State.swarmMasters[req.Msg.MasterWorkItemId]; has && owner != masterTenant {
			s.State.mu.RUnlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("swarm master not found"))
		}
		for _, c := range s.State.swarmChildren[req.Msg.MasterWorkItemId] {
			if s.State.CanAccessTenantLocked(caller, c.ChildTenantId) {
				out = append(out, proto.Clone(c).(*v1.SwarmChildSummary))
			}
		}
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListSwarmChildrenResponse{Children: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) BroadcastSwarmUpdate(ctx context.Context, req *connect.Request[v1.BroadcastSwarmUpdateRequest]) (*connect.Response[v1.BroadcastSwarmUpdateResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("MSP role required"))
	}
	masterTenant := s.State.ResolveTenantIDContext(ctx, req.Msg.MasterTenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, masterTenant, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, masterTenant, openmspv1connect.OperationsServiceBroadcastSwarmUpdateProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.BroadcastSwarmUpdateResponse, error) {
		if s.State.PGStore != nil {
			master, sess, mErr := s.loadAuthorizedWorkItemContext(ctx, caller, masterTenant, req.Msg.MasterWorkItemId, PermManageWorkItemOps, true, "")
			if mErr != nil {
				return nil, mErr
			}
			provID, _ := s.State.ProviderIDs()
			sess.ScopeMode = "platform_admin"
			children, lErr := s.State.PGStore.ListIncidentSwarmChildren(ctx, sess, provID, master.TenantId, master.Id)
			if lErr != nil {
				return nil, connect.NewError(connect.CodeInternal, lErr)
			}
			count := int32(0)
			now := timestamppb.Now()
			var childErrs []string
			for _, c := range children {
				if !c.PropagateSanitizedUpdates {
					continue
				}
				childSess := sess
				childSess.AuthorizedTenantIDs = []string{c.ChildTenantId}
				childSess.WriteTenantID = c.ChildTenantId
				tle := &v1.TimelineEntry{
					TenantId:          c.ChildTenantId,
					WorkItemId:        c.ChildWorkItemId,
					EntryType:         "swarm_broadcast",
					Visibility:        v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
					AuthorPseudonymId: caller.SubjectID,
					AuthorKind:        caller.Role,
					BodyTokenizedMd:   s.State.TokenizeTextContext(ctx, childSess, c.ChildTenantId, req.Msg.SanitizedPublicMessageMd),
				}
				if req.Msg.ResolveAllChildren {
					childWI, gErr := s.State.PGStore.GetWorkItem(ctx, childSess, c.ChildTenantId, c.ChildWorkItemId)
					if gErr != nil || childWI == nil {
						childErrs = append(childErrs, fmt.Sprintf("%s: load failed (%v)", c.ChildWorkItemId, gErr))
						continue
					}
					if childWI.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER {
						childErrs = append(childErrs, fmt.Sprintf("%s: cannot resolve SERVICE_ORDER via incident swarm broadcast", childWI.Id))
						continue
					}
					targetState, sErr := canonicalizeTargetLifecycleState(childWI.Kind, "RESOLVED")
					if sErr != nil {
						childErrs = append(childErrs, fmt.Sprintf("%s: invalid resolve state (%v)", childWI.Id, sErr))
						continue
					}
					prevVer := childWI.Version
					calTZ, calWin, calHolidays, pauseStates := s.resolveWorkItemSLACalendarPostgres(ctx, childSess, childWI)
					fromState := applyWorkItemStateTransitionTimers(childWI, targetState, "Resolved via Major Incident Swarm broadcast", nil, now, calTZ, calWin, calHolidays, pauseStates)
					childWI.Version = prevVer
					tle.FromLifecycleState = fromState
					tle.ToLifecycleState = childWI.LifecycleState
					tle.StatusChangeReason = "Resolved via Major Incident Swarm broadcast"
					// B04 & B33: Atomically commit child transition + comment + incident page auto-resolve in ONE CAS tx!
					// Never auto-resolve pages or increment count if the child write fails!
					if _, _, _, uErr := s.State.PGStore.UpdateWorkItemCAS(ctx, childSess, postgres.UpdateWorkItemCASInput{
						WorkItem:                childWI,
						ExpectedVersion:         prevVer,
						TimelineEntry:           tle,
						EmitWAL:                 true,
						AutoResolvePagesActorID: caller.SubjectID,
						BuildPageSignalJSON:     buildOnCallResolveSignalJSON(childWI.TenantId, caller.SubjectID, "swarm_resolved"),
					}); uErr != nil {
						childErrs = append(childErrs, fmt.Sprintf("%s: %v", childWI.Id, uErr))
						continue
					}
					count++
				} else {
					if _, _, tErr := s.State.PGStore.AppendTimelineEntry(ctx, childSess, tle, nil); tErr != nil {
						childErrs = append(childErrs, fmt.Sprintf("%s: %v", c.ChildWorkItemId, tErr))
						continue
					}
					count++
				}
			}
			if len(childErrs) > 0 {
				return nil, connect.NewError(connect.CodeAborted, fmt.Errorf("swarm broadcast failed on %d child ticket(s) (updated %d): %s", len(childErrs), count, strings.Join(childErrs, "; ")))
			}
			sess.WriteTenantID = master.TenantId
			seal, aErr := s.State.AppendAuditContext(ctx, sess, master.TenantId, caller, "swarm.broadcast", "openmsp://swarm/"+master.Id, map[string]any{"updated_count": count, "resolve_all": req.Msg.ResolveAllChildren})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.BroadcastSwarmUpdateResponse{UpdatedChildTicketCount: count, AuditSeal: seal}, nil
		}

		type resolvedChildTarget struct {
			tenantID   string
			workItemID string
		}
		var resolvedChildren []resolvedChildTarget

		s.State.mu.Lock()
		if owner, has := s.State.swarmMasters[req.Msg.MasterWorkItemId]; has && owner != masterTenant {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("swarm master not found"))
		}
		count := int32(0)
		var childErrs []string
		now := timestamppb.Now()
		for _, c := range s.State.swarmChildren[req.Msg.MasterWorkItemId] {
			if !c.PropagateSanitizedUpdates || !s.State.CanAccessTenantLocked(caller, c.ChildTenantId) {
				continue
			}
			childWI, ok := s.State.workItems[c.ChildWorkItemId]
			if !ok || childWI == nil || childWI.TenantId != c.ChildTenantId {
				childErrs = append(childErrs, fmt.Sprintf("child %s: work item not found", c.ChildWorkItemId))
				continue
			}
			var targetState string
			if req.Msg.ResolveAllChildren {
				if childWI.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER {
					childErrs = append(childErrs, fmt.Sprintf("child %s: cannot resolve SERVICE_ORDER via incident swarm broadcast", c.ChildWorkItemId))
					continue
				}
				var sErr error
				targetState, sErr = canonicalizeTargetLifecycleState(childWI.Kind, "RESOLVED")
				if sErr != nil {
					childErrs = append(childErrs, fmt.Sprintf("child %s: %v", c.ChildWorkItemId, sErr))
					continue
				}
			}
			s.State.timelines[childWI.Id] = append(s.State.timelines[childWI.Id], &v1.TimelineEntry{
				Id:                s.State.nextID("tle"),
				TenantId:          childWI.TenantId,
				WorkItemId:        childWI.Id,
				EntryType:         "SWARM_PUBLIC_ADVISORY",
				Visibility:        v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
				AuthorPseudonymId: caller.SubjectID,
				AuthorKind:        caller.Role,
				BodyTokenizedMd:   s.State.tokenizeTextLocked(childWI.TenantId, req.Msg.SanitizedPublicMessageMd),
				CreatedAt:         now,
			})
			if req.Msg.ResolveAllChildren {
				calTZ, calWin, calHolidays, pauseStates := s.State.resolveWorkItemSLACalendarLocked(childWI)
				applyWorkItemStateTransitionTimers(childWI, targetState, "Resolved via Major Incident Swarm broadcast", nil, now, calTZ, calWin, calHolidays, pauseStates)
				c.LifecycleState = childWI.LifecycleState
				s.State.emitDeltaLocked(childWI.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, childWI.Id, childWI.Version, v1.DeltaKind_DELTA_KIND_UPSERT, childWI)
				resolvedChildren = append(resolvedChildren, resolvedChildTarget{tenantID: childWI.TenantId, workItemID: childWI.Id})
			}
			count++
		}
		var seal *v1.AuditSeal
		if len(childErrs) == 0 {
			seal = s.State.appendAuditLocked(masterTenant, caller, "swarm.broadcast", "openmsp://swarm/"+req.Msg.MasterWorkItemId, map[string]any{"updated_count": count, "resolve_all": req.Msg.ResolveAllChildren})
		}
		s.State.mu.Unlock()
		for _, rc := range resolvedChildren {
			s.autoResolveOnCallForTarget(ctx, caller, rc.tenantID, rc.workItemID, "", "swarm_resolved")
		}
		if len(childErrs) > 0 {
			return nil, connect.NewError(connect.CodeAborted, fmt.Errorf("swarm broadcast failed on %d child ticket(s) (updated %d): %s", len(childErrs), count, strings.Join(childErrs, "; ")))
		}
		return &v1.BroadcastSwarmUpdateResponse{UpdatedChildTicketCount: count, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListPortalServices(ctx context.Context, req *connect.Request[v1.ListPortalServicesRequest]) (*connect.Response[v1.ListPortalServicesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, err := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if err != nil {
		return nil, err
	}
	tid := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tid, PermReadPortal, false, minZed); err != nil {
		return nil, err
	}
	var services []graph.PortalService
	if s.State.PGStore != nil {
		provider, _ := s.State.ProviderIDs()
		sess := sessionFromAuthMap(caller, map[string]bool{tid: true}, provider, "")
		services, err = s.State.PGStore.PortalServices(ctx, sess, tid)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	} else {
		services = s.State.Graph.PortalServices(tid)
	}
	response := &v1.ListPortalServicesResponse{Consistency: s.State.currentConsistency()}
	for _, svc := range services {
		response.Services = append(response.Services, &v1.PortalService{SidUri: svc.URI, DisplayName: svc.DisplayName})
	}
	return connect.NewResponse(response), nil
}
