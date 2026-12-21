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
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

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

	s.mountAuthEndpoints(mux)
	s.mountTMFFacadeAndProbes(mux)
	return s.withCORS(mux)
}

func (s *ControlPlaneServer) mountAuthEndpoints(mux *http.ServeMux) {
	mux.HandleFunc("/auth/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
			return
		}
		writeTMFJSON(w, http.StatusOK, map[string]any{
			"profile":                    s.State.Config.Profile,
			"oidc_issuer":                s.State.Config.OIDCIssuer,
			"oidc_audience":              s.State.Config.OIDCAudience,
			"dev_token_endpoint_enabled": s.State.TokenAuth.CanMintDevTokens(),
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
			jwt, err := s.State.TokenAuth.MintDevToken(req.ActorID, req.Role, req.BoundTenantID, time.Hour, time.Now().UTC())
			if err != nil {
				writeTMFError(w, http.StatusBadRequest, "400", err.Error())
				return
			}
			writeTMFJSON(w, http.StatusOK, map[string]any{
				"access_token": jwt,
				"token_type":   "Bearer",
				"expires_in":   3600,
				"actor_id":     req.ActorID,
				"role":         req.Role,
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
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Connect-Protocol-Version, Connect-Timeout-Ms, Authorization, X-OpenMSP-Stream-Mode")
			w.Header().Set("Access-Control-Expose-Headers", "X-Total-Count, X-Result-Count, Connect-Protocol-Version")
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

func (s *ControlPlaneServer) GetProvider(_ context.Context, req *connect.Request[v1.GetProviderRequest]) (*connect.Response[v1.GetProviderResponse], error) {
	if _, err := s.State.AuthenticateHeader(req.Header()); err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	return connect.NewResponse(&v1.GetProviderResponse{
		Provider: proto.Clone(s.State.provider).(*v1.Provider),
	}), nil
}

func (s *ControlPlaneServer) UpdateProvider(_ context.Context, req *connect.Request[v1.UpdateProviderRequest]) (*connect.Response[v1.UpdateProviderResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may update provider settings"))
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if req.Msg.RootInfraTenantId != "" && req.Msg.RootInfraTenantId != s.State.provider.RootInfraTenantId {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("provider root_infra_tenant_id is immutable after bootstrap"))
	}
	if req.Msg.DisplayName != "" {
		s.State.provider.DisplayName = req.Msg.DisplayName
	}
	s.State.provider.UpdatedAt = timestamppb.Now()
	return connect.NewResponse(&v1.UpdateProviderResponse{
		Provider: proto.Clone(s.State.provider).(*v1.Provider),
	}), nil
}

func (s *ControlPlaneServer) GetTenant(_ context.Context, req *connect.Request[v1.GetTenantRequest]) (*connect.Response[v1.GetTenantResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	tenantID := s.State.ResolveTenantIDLocked(req.Msg.TenantId)
	if err := s.State.CheckPermissionLocked(caller, tenantID, PermReadOperational); err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.GetTenantResponse{
		Tenant:      proto.Clone(s.State.tenants[tenantID]).(*v1.Tenant),
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) ListAuthorizedTenants(_ context.Context, req *connect.Request[v1.ListAuthorizedTenantsRequest]) (*connect.Response[v1.ListAuthorizedTenantsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()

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
		// MSP operators hold `view_tenant_directory_entry` so JIT-locked tenants appear
		// in the Tenant Switcher with their Lockbox indicator (reflecting live active JIT state!).
		cloned := proto.Clone(t).(*v1.Tenant)
		if caller.IsMSP() && cloned.GetAutonomyGovernance().GetRequireJitForMsp() {
			if s.State.CanAccessTenantLocked(caller, cloned.Id) {
				cloned.AutonomyGovernance.RequireJitForMsp = false
			}
		}
		list = append(list, cloned)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].IsProviderRootInfra != list[j].IsProviderRootInfra {
			return !list[i].IsProviderRootInfra
		}
		return list[i].DisplayName < list[j].DisplayName
	})
	return connect.NewResponse(&v1.ListAuthorizedTenantsResponse{
		Tenants:     list,
		Page:        &v1.PageResponse{TotalCount: int64(len(list))},
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) CreateTenant(_ context.Context, req *connect.Request[v1.CreateTenantRequest]) (*connect.Response[v1.CreateTenantResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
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

	s.State.mu.Lock()
	defer s.State.mu.Unlock()

	for _, existing := range s.State.tenants {
		if strings.EqualFold(existing.Slug, slug) {
			return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("tenant slug %q already exists", slug))
		}
	}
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
		ProviderId:            s.State.provider.Id,
		Slug:                  slug,
		DisplayName:           req.Msg.DisplayName,
		IsProviderRootInfra:   false, // Only bootstrap creates the provider root_infra_tenant_id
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
	s.State.tenants[tenantID] = t
	seal := s.State.appendAuditLocked(tenantID, caller, "tenant.created", "openmsp://tenant/"+tenantID, map[string]any{"slug": t.Slug, "tier": t.DefaultAutonomyTier.String()})
	return connect.NewResponse(&v1.CreateTenantResponse{
		Tenant:      proto.Clone(t).(*v1.Tenant),
		Consistency: s.State.nextConsistency(),
		AuditSeal:   seal,
	}), nil
}

func (s *ControlPlaneServer) UpdateTenant(_ context.Context, req *connect.Request[v1.UpdateTenantRequest]) (*connect.Response[v1.UpdateTenantResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	t := s.State.tenants[req.Msg.TenantId]
	if req.Msg.ExpectedVersion > 0 && req.Msg.ExpectedVersion != t.Version {
		return nil, connect.NewError(connect.CodeAborted, errors.New("optimistic concurrency version mismatch"))
	}
	if req.Msg.Status != nil && !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may change tenant lifecycle status"))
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
	return connect.NewResponse(&v1.UpdateTenantResponse{
		Tenant:      proto.Clone(t).(*v1.Tenant),
		Consistency: s.State.nextConsistency(),
		AuditSeal:   seal,
	}), nil
}

func (s *ControlPlaneServer) InitiateTenantOffboarding(ctx context.Context, req *connect.Request[v1.InitiateTenantOffboardingRequest]) (*connect.Response[v1.InitiateTenantOffboardingResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role != "msp_lead" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("msp_lead role required for tenant offboarding"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, req.Msg.TenantId, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	t, ok := s.State.tenants[req.Msg.TenantId]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	wfID := "wf-offboard-" + t.Id
	// Seal the final NIS2/DORA offboarding audit entry BEFORE destroying the tenant KEK!
	seal := s.State.appendAuditLocked(t.Id, caller, "tenant.offboarding_initiated", "openmsp://tenant/"+t.Id, map[string]any{"shred_kek": req.Msg.ShredOpenbaoTransitKek, "workflow_id": wfID})

	t.Status = v1.TenantStatus_TENANT_STATUS_OFFBOARDING
	if req.Msg.ShredOpenbaoTransitKek {
		if s.State.PGStore != nil {
			sess := s.State.SessionForCallerLocked(caller, t.Id)
			if err := s.State.PGStore.ShredTenant(ctx, sess, t.Id); err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
		} else if s.State.KMS != nil {
			if err := s.State.KMS.ShredTenantKEK(ctx, t.Id); err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
		}
		t.Status = v1.TenantStatus_TENANT_STATUS_SHREDDED
	}
	t.Version++
	return connect.NewResponse(&v1.InitiateTenantOffboardingResponse{
		Status:                        t.Status,
		TemporalOffboardingWorkflowId: wfID,
		AuditSeal:                     seal,
	}), nil
}

func (s *ControlPlaneServer) UpsertSubUnit(_ context.Context, req *connect.Request[v1.UpsertSubUnitRequest]) (*connect.Response[v1.UpsertSubUnitResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	su := &v1.SubUnit{
		Id:        s.State.nextID("su"),
		TenantId:  req.Msg.TenantId,
		Slug:      req.Msg.Slug,
		Name:      req.Msg.Name,
		UnitKind:  req.Msg.UnitKind,
		CreatedAt: timestamppb.Now(),
	}
	s.State.subUnits[req.Msg.TenantId] = append(s.State.subUnits[req.Msg.TenantId], su)
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "subunit.upserted", "openmsp://subunit/"+su.Id, map[string]any{"slug": su.Slug})
	return connect.NewResponse(&v1.UpsertSubUnitResponse{SubUnit: proto.Clone(su).(*v1.SubUnit), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ListSubUnits(_ context.Context, req *connect.Request[v1.ListSubUnitsRequest]) (*connect.Response[v1.ListSubUnitsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	items := CloneSlice(s.State.subUnits[req.Msg.TenantId])
	return connect.NewResponse(&v1.ListSubUnitsResponse{SubUnits: items, Page: &v1.PageResponse{TotalCount: int64(len(items))}}), nil
}

func (s *ControlPlaneServer) DeleteSubUnit(_ context.Context, req *connect.Request[v1.DeleteSubUnitRequest]) (*connect.Response[v1.DeleteSubUnitResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	var kept []*v1.SubUnit
	for _, su := range s.State.subUnits[req.Msg.TenantId] {
		if su.Id != req.Msg.SubUnitId {
			kept = append(kept, su)
		}
	}
	s.State.subUnits[req.Msg.TenantId] = kept
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "subunit.deleted", "openmsp://subunit/"+req.Msg.SubUnitId, map[string]any{"deleted": req.Msg.SubUnitId})
	return connect.NewResponse(&v1.DeleteSubUnitResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertTeam(_ context.Context, req *connect.Request[v1.UpsertTeamRequest]) (*connect.Response[v1.UpsertTeamResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	tm := &v1.Team{
		Id:            s.State.nextID("team"),
		TenantId:      req.Msg.TenantId,
		Slug:          req.Msg.Slug,
		DisplayName:   req.Msg.DisplayName,
		PagingWebhook: req.Msg.PagingWebhook,
		CreatedAt:     timestamppb.Now(),
	}
	s.State.teams[req.Msg.TenantId] = append(s.State.teams[req.Msg.TenantId], tm)
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "team.upserted", "openmsp://team/"+tm.Id, map[string]any{"slug": tm.Slug})
	return connect.NewResponse(&v1.UpsertTeamResponse{Team: proto.Clone(tm).(*v1.Team), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ListTeams(_ context.Context, req *connect.Request[v1.ListTeamsRequest]) (*connect.Response[v1.ListTeamsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	items := CloneSlice(s.State.teams[req.Msg.TenantId])
	return connect.NewResponse(&v1.ListTeamsResponse{Teams: items, Page: &v1.PageResponse{TotalCount: int64(len(items))}}), nil
}

func (s *ControlPlaneServer) DeleteTeam(_ context.Context, req *connect.Request[v1.DeleteTeamRequest]) (*connect.Response[v1.DeleteTeamResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	var kept []*v1.Team
	for _, tm := range s.State.teams[req.Msg.TenantId] {
		if tm.Id != req.Msg.TeamId {
			kept = append(kept, tm)
		}
	}
	s.State.teams[req.Msg.TenantId] = kept
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "team.deleted", "openmsp://team/"+req.Msg.TeamId, map[string]any{"team_id": req.Msg.TeamId})
	return connect.NewResponse(&v1.DeleteTeamResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) SetTeamMember(_ context.Context, req *connect.Request[v1.SetTeamMemberRequest]) (*connect.Response[v1.SetTeamMemberResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "team.member_updated", "openmsp://team/"+req.Msg.TeamId, map[string]any{"subject": req.Msg.SubjectPseudonymId, "remove": req.Msg.Remove})
	return connect.NewResponse(&v1.SetTeamMemberResponse{Consistency: s.State.nextConsistency(), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertPartyRole(_ context.Context, req *connect.Request[v1.UpsertPartyRoleRequest]) (*connect.Response[v1.UpsertPartyRoleResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	pr := &v1.PartyRole{
		Id:               s.State.nextID("pr"),
		TenantId:         req.Msg.TenantId,
		RoleName:         req.Msg.RoleName,
		EngagedSubjectId: req.Msg.EngagedSubjectId,
		SpicedbRelation:  req.Msg.SpicedbRelation,
		Status:           "ACTIVE",
		CreatedAt:        timestamppb.Now(),
	}
	s.State.partyRoles[req.Msg.TenantId] = append(s.State.partyRoles[req.Msg.TenantId], pr)
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "party_role.upserted", "openmsp://party_role/"+pr.Id, map[string]any{"role_name": pr.RoleName, "relation": pr.SpicedbRelation})
	return connect.NewResponse(&v1.UpsertPartyRoleResponse{PartyRole: proto.Clone(pr).(*v1.PartyRole), Consistency: s.State.nextConsistency(), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ListPartyRoles(_ context.Context, req *connect.Request[v1.ListPartyRolesRequest]) (*connect.Response[v1.ListPartyRolesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	roles := CloneSlice(s.State.partyRoles[req.Msg.TenantId])
	return connect.NewResponse(&v1.ListPartyRolesResponse{PartyRoles: roles, Page: &v1.PageResponse{TotalCount: int64(len(roles))}}), nil
}

func (s *ControlPlaneServer) RevokePartyRole(_ context.Context, req *connect.Request[v1.RevokePartyRoleRequest]) (*connect.Response[v1.RevokePartyRoleResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	found := false
	for _, r := range s.State.partyRoles[req.Msg.TenantId] {
		if r.Id == req.Msg.PartyRoleId {
			r.Status = "REVOKED"
			found = true
		}
	}
	if !found {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("party role not found"))
	}
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "party_role.revoked", "openmsp://party_role/"+req.Msg.PartyRoleId, map[string]any{"party_role_id": req.Msg.PartyRoleId})
	return connect.NewResponse(&v1.RevokePartyRoleResponse{Consistency: s.State.nextConsistency(), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertSubject(_ context.Context, req *connect.Request[v1.UpsertSubjectRequest]) (*connect.Response[v1.UpsertSubjectResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	if s.State.subjects[req.Msg.TenantId] == nil {
		s.State.subjects[req.Msg.TenantId] = make(map[string]*subjectVaultEntry)
	}
	pid := s.State.nextID("sub")
	dekHex, _ := crypto.RandomHexID(16)
	var hold *time.Time
	if req.Msg.IsPrivilegedNis2Role {
		exp := time.Now().UTC().Add(180 * 24 * time.Hour)
		hold = &exp
	}
	resolved := &v1.ResolvedSubject{
		SubjectPseudonymId: pid,
		DisplayName:        req.Msg.DisplayName,
		Email:              req.Msg.Email,
		IsExternalGuest:    req.Msg.IsExternalGuest,
	}
	s.State.subjects[req.Msg.TenantId][pid] = &subjectVaultEntry{
		Resolved:   resolved,
		EmailHMAC:  crypto.BlindEmailHMAC(s.State.emailPepper, req.Msg.TenantId, req.Msg.Email),
		DEK:        []byte(dekHex),
		NIS2HoldAt: hold,
	}
	return connect.NewResponse(&v1.UpsertSubjectResponse{Subject: proto.Clone(resolved).(*v1.ResolvedSubject)}), nil
}

func (s *ControlPlaneServer) BatchResolveSubjects(_ context.Context, req *connect.Request[v1.BatchResolveSubjectsRequest]) (*connect.Response[v1.BatchResolveSubjectsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	vault := s.State.subjects[req.Msg.TenantId]
	var out []*v1.ResolvedSubject
	for _, pid := range req.Msg.SubjectPseudonymIds {
		if entry, ok := vault[pid]; ok {
			out = append(out, proto.Clone(entry.Resolved).(*v1.ResolvedSubject))
		}
	}
	if req.Msg.LookupByEmail != "" {
		blind := crypto.BlindEmailHMAC(s.State.emailPepper, req.Msg.TenantId, req.Msg.LookupByEmail)
		for _, entry := range vault {
			if entry.EmailHMAC == blind {
				out = append(out, proto.Clone(entry.Resolved).(*v1.ResolvedSubject))
			}
		}
	}
	return connect.NewResponse(&v1.BatchResolveSubjectsResponse{Subjects: out}), nil
}

func (s *ControlPlaneServer) EraseSubjectPii(_ context.Context, req *connect.Request[v1.EraseSubjectPiiRequest]) (*connect.Response[v1.EraseSubjectPiiResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	entry, ok := s.State.subjects[req.Msg.TenantId][req.Msg.SubjectPseudonymId]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("subject not found"))
	}
	if entry.NIS2HoldAt != nil && time.Now().UTC().Before(*entry.NIS2HoldAt) {
		seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "subject.pii_erasure_deferred_nis2", "openmsp://subject/"+req.Msg.SubjectPseudonymId, map[string]any{"gdpr_ref": req.Msg.GdprRequestReference})
		return connect.NewResponse(&v1.EraseSubjectPiiResponse{
			DekShredded:                false,
			DeferredByNis2ForensicHold: true,
			HoldExpiresAt:              timestamppb.New(*entry.NIS2HoldAt),
			AuditSeal:                  seal,
		}), nil
	}
	entry.DEK = nil
	entry.EmailHMAC = ""
	entry.Resolved.DisplayName = "[GDPR-SHREDDED]"
	entry.Resolved.Email = ""
	entry.Resolved.IsShredded = true
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "subject.pii_dek_shredded", "openmsp://subject/"+req.Msg.SubjectPseudonymId, map[string]any{"gdpr_ref": req.Msg.GdprRequestReference})
	return connect.NewResponse(&v1.EraseSubjectPiiResponse{
		DekShredded: true,
		AuditSeal:   seal,
	}), nil
}

func (s *ControlPlaneServer) hasActiveTenantTicketOrAlarmLocked(tenantID, ticketOrAlarmRef string) (string, bool) {
	ref := strings.TrimSpace(ticketOrAlarmRef)
	if ref == "" {
		return "", false
	}
	if wi := s.findWorkItemLocked(tenantID, ref); wi != nil {
		if wi.LifecycleState != "RESOLVED" && wi.LifecycleState != "CLOSED" {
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

func (s *ControlPlaneServer) RequestJitElevation(ctx context.Context, req *connect.Request[v1.RequestJitElevationRequest]) (*connect.Response[v1.RequestJitElevationResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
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

	s.State.mu.Lock()
	defer s.State.mu.Unlock()

	t, ok := s.State.tenants[req.Msg.TenantId]
	if !ok || t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	matchedWIID, activeMatch := s.hasActiveTenantTicketOrAlarmLocked(req.Msg.TenantId, ticketRef)
	if !activeMatch && s.State.PGStore != nil && id.IsUUID(ticketRef) {
		sess := s.State.SessionForCallerLocked(caller, "")
		provID := id.DemoProviderNordicCloudID
		if s.State.provider != nil && s.State.provider.Id != "" {
			provID = s.State.provider.Id
		}
		if verified, vErr := s.State.PGStore.VerifyOpenWorkItemForJIT(ctx, sess, provID, req.Msg.TenantId, ticketRef); vErr == nil && verified {
			matchedWIID = ticketRef
			activeMatch = true
		}
	}
	if !activeMatch {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("verified_work_item_id %q does not match an active open WorkItem or Alarm in tenant %q", ticketRef, req.Msg.TenantId))
	}

	dur := int(req.Msg.DurationSeconds)
	if dur <= 0 {
		dur = 1800
	}
	if maxDur := int(t.GetAutonomyGovernance().GetMaxJitDurationSecs()); maxDur > 0 && dur > maxDur {
		dur = maxDur
	}

	now := time.Now().UTC()
	exp := now.Add(time.Duration(dur) * time.Second)
	mode := t.GetAutonomyGovernance().GetJitApprovalMode()

	state := v1.JitGrantState_JIT_GRANT_STATE_ACTIVE
	pendingAprID := ""

	switch mode {
	case v1.JitApprovalMode_JIT_APPROVAL_MODE_SELF_SERVICE_TICKET_VERIFIED:
		state = v1.JitGrantState_JIT_GRANT_STATE_ACTIVE
	case v1.JitApprovalMode_JIT_APPROVAL_MODE_MSP_PEER_DUAL_CONTROL:
		state = v1.JitGrantState_JIT_GRANT_STATE_PENDING_MSP_PEER_APPROVAL
		pendingAprID = s.createJitBreakGlassApprovalLocked(req.Msg.TenantId, matchedWIID, caller.SubjectID, ticketRef, just, dur, false, now)
	default:
		// CLIENT_CUSTOMER_LOCKBOX (and fail-closed UNSPECIFIED default when JIT is enabled!)
		state = v1.JitGrantState_JIT_GRANT_STATE_PENDING_CUSTOMER_LOCKBOX
		pendingAprID = s.createJitBreakGlassApprovalLocked(req.Msg.TenantId, matchedWIID, caller.SubjectID, ticketRef, just, dur, true, now)
	}

	if state == v1.JitGrantState_JIT_GRANT_STATE_ACTIVE && s.State.Authz != nil && s.State.Drivers.Authz == drivers.AuthzSpiceDB {
		maxCeilingSecs := int(t.GetAutonomyGovernance().GetMaxJitDurationSecs())
		if maxCeilingSecs <= 0 {
			maxCeilingSecs = max(dur, 3600)
		}
		maxAllowedAt := now.Add(time.Duration(maxCeilingSecs) * time.Second)
		zed, gErr := s.State.Authz.GrantJITElevation(ctx, req.Msg.TenantId, id.CanonicalOrV5("actor", caller.SubjectID), matchedWIID, exp, maxAllowedAt)
		if gErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("SpiceDB JIT grant failed: %w", gErr))
		}
		s.State.RecordZedToken(zed)
	}

	gk := req.Msg.TenantId + "|" + caller.SubjectID
	// Do not clobber an already active, unexpired grant with a pending state
	if existing, has := s.State.jitGrants[gk]; !has || existing.State != v1.JitGrantState_JIT_GRANT_STATE_ACTIVE || now.After(existing.ExpiresAt) || state == v1.JitGrantState_JIT_GRANT_STATE_ACTIVE {
		s.State.jitGrants[gk] = &jitElevationGrant{
			TenantID:          req.Msg.TenantId,
			SubjectID:         caller.SubjectID,
			ApprovalRequestID: pendingAprID,
			DurationSeconds:   dur,
			State:             state,
			ExpiresAt:         exp,
		}
	}

	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "jit.elevation_requested", "openmsp://tenant/"+req.Msg.TenantId, map[string]any{
		"verified_work_item_id": req.Msg.VerifiedWorkItemId,
		"justification":         just,
		"state":                 state.String(),
		"approval_request_id":   pendingAprID,
	})
	return connect.NewResponse(&v1.RequestJitElevationResponse{
		TenantId:                 req.Msg.TenantId,
		State:                    state,
		PendingApprovalRequestId: pendingAprID,
		ExpiresAt:                timestamppb.New(exp),
		Consistency:              s.State.nextConsistency(),
		AuditSeal:                seal,
	}), nil
}

func (s *ControlPlaneServer) createJitBreakGlassApprovalLocked(tenantID, workItemID, requesterSub, ticketRef, justification string, durSecs int, requireClientCosign bool, now time.Time) string {
	aprID := s.State.nextID("apr-lockbox")
	payloadMap := map[string]any{
		"requester_subject_id":  requesterSub,
		"tenant_id":             tenantID,
		"verified_work_item_id": ticketRef,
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
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() && !(caller.Role == "client_admin" && caller.BoundTenantID == req.Msg.TenantId) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("not authorized to revoke JIT elevation"))
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if caller.IsMSP() {
		delete(s.State.jitGrants, req.Msg.TenantId+"|"+caller.SubjectID)
		if s.State.Authz != nil && s.State.Drivers.Authz == drivers.AuthzSpiceDB {
			if zed, rErr := s.State.Authz.RevokeJITElevation(ctx, req.Msg.TenantId, id.CanonicalOrV5("actor", caller.SubjectID)); rErr == nil {
				s.State.RecordZedToken(zed)
			}
		}
	} else {
		for k, g := range s.State.jitGrants {
			if g.TenantID == req.Msg.TenantId {
				delete(s.State.jitGrants, k)
				if s.State.Authz != nil && s.State.Drivers.Authz == drivers.AuthzSpiceDB {
					if zed, rErr := s.State.Authz.RevokeJITElevation(ctx, req.Msg.TenantId, id.CanonicalOrV5("actor", g.SubjectID)); rErr == nil {
						s.State.RecordZedToken(zed)
					}
				}
			}
		}
	}
	// Emit TOMBSTONE_SCOPE so active browser streams immediately purge volatile JIT rows
	s.State.emitDeltaLocked(req.Msg.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, "*", 0, v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE, nil)
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "jit.elevation_revoked", "openmsp://tenant/"+req.Msg.TenantId, map[string]any{"revoked_by": caller.SubjectID})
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

func (s *ControlPlaneServer) UpsertEntityAliases(_ context.Context, req *connect.Request[v1.UpsertEntityAliasesRequest]) (*connect.Response[v1.UpsertEntityAliasesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	err = s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps)
	s.State.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	for _, al := range req.Msg.Aliases {
		s.State.Graph.UpsertAlias(req.Msg.TenantId, al.AliasUri, al.CanonicalSidUri)
	}
	return connect.NewResponse(&v1.UpsertEntityAliasesResponse{UpsertedCount: int32(len(req.Msg.Aliases))}), nil
}

func (s *ControlPlaneServer) ListEntityAliases(_ context.Context, req *connect.Request[v1.ListEntityAliasesRequest]) (*connect.Response[v1.ListEntityAliasesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	err = s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational)
	s.State.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	m := s.State.Graph.ListAliases(req.Msg.TenantId, req.Msg.CanonicalSidUri)
	var out []*v1.EntityAlias
	for alias, canonical := range m {
		out = append(out, &v1.EntityAlias{AliasUri: alias, CanonicalSidUri: canonical, UpdatedAt: timestamppb.Now()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AliasUri < out[j].AliasUri })
	return connect.NewResponse(&v1.ListEntityAliasesResponse{Aliases: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
}

func (s *ControlPlaneServer) DeleteEntityAlias(_ context.Context, req *connect.Request[v1.DeleteEntityAliasRequest]) (*connect.Response[v1.DeleteEntityAliasResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	s.State.Graph.DeleteAlias(req.Msg.TenantId, req.Msg.AliasUri)
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "topology.alias_deleted", req.Msg.AliasUri, map[string]any{"alias_uri": req.Msg.AliasUri})
	return connect.NewResponse(&v1.DeleteEntityAliasResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) IngestAssertions(ctx context.Context, req *connect.Request[v1.IngestAssertionsRequest]) (*connect.Response[v1.IngestAssertionsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if err := s.State.CheckPermissionContext(ctx, caller, req.Msg.TenantId, PermManageWorkItemOps, false); err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	sourceConn := "api-direct"
	maxPrio := 80
	if cb, ok := s.State.connectors[req.Msg.ConnectorBindingId]; ok && cb.TenantId == req.Msg.TenantId {
		sourceConn = cb.ConnectorType
		maxPrio = int(cb.MaxSourcePrio)
	}
	s.State.mu.RUnlock()

	accepted, err := s.applyProtoAssertions(req.Msg.TenantId, sourceConn, maxPrio, caller.IsMSP(), req.Msg.Assertions)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	seq := s.State.jetstreamSeq.Add(1)
	return connect.NewResponse(&v1.IngestAssertionsResponse{
		AcceptedCount:      int32(accepted),
		LatestJetstreamSeq: seq,
	}), nil
}

func (s *ControlPlaneServer) applyProtoAssertions(tenantID, sourceConn string, sourcePrio int, callerIsMSP bool, inputs []*v1.GraphAssertionInput) (int, error) {
	now := time.Now().UTC()
	count := 0
	for _, in := range inputs {
		kind := "node_upsert"
		switch in.AssertionKind {
		case v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE:
			kind = "node_retire"
		case v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT:
			kind = "edge_upsert"
		case v1.AssertionKind_ASSERTION_KIND_EDGE_RETIRE:
			kind = "edge_retire"
		}
		attrs := map[string]any{}
		if in.AttributesJson != "" {
			if err := json.Unmarshal([]byte(in.AttributesJson), &attrs); err != nil {
				return count, fmt.Errorf("invalid attributes_json: %w", err)
			}
		}
		fp := "connector_heartbeat_ttl"
		if in.FreshnessPolicy == v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED {
			fp = "human_attested"
		}
		ga := graph.Assertion{
			TenantID:        tenantID,
			Kind:            kind,
			SubjectLayer:    sidLayerToString(in.SubjectLayer),
			SubjectURI:      in.SubjectUri,
			SubjectSubtype:  in.SubjectSubtype,
			Predicate:       in.Predicate,
			ObjectTenantID:  in.ObjectTenantId,
			ObjectLayer:     sidLayerToString(in.ObjectLayer),
			ObjectURI:       in.ObjectUri,
			Attributes:      attrs,
			SourceConnector: sourceConn,
			SourcePriority:  sourcePrio,
			FreshnessPolicy: fp,
			TTLSeconds:      int(in.TtlSeconds),
			CallerIsMSP:     callerIsMSP,
			Now:             now,
		}
		if s.State.PGStore != nil {
			scope := "client_it"
			authIDs := []string{tenantID}
			if callerIsMSP {
				scope = "platform_admin"
				s.State.mu.RLock()
				if s.State.provider != nil && s.State.provider.RootInfraTenantId != "" && s.State.provider.RootInfraTenantId != tenantID {
					authIDs = append(authIDs, s.State.provider.RootInfraTenantId)
				}
				if in.ObjectTenantId != "" && in.ObjectTenantId != tenantID {
					authIDs = append(authIDs, in.ObjectTenantId)
				}
				s.State.mu.RUnlock()
			}
			if err := s.State.PGStore.UpsertGraphAssertion(context.Background(), postgres.SessionContext{
				ScopeMode:           scope,
				AuthorizedTenantIDs: authIDs,
				WriteTenantID:       tenantID,
			}, ga); err != nil {
				return count, err
			}
		}
		if err := s.State.Graph.ApplyAssertion(ga); err != nil {
			return count, err
		}
		s.State.mu.Lock()
		pk := tenantID + "|" + in.SubjectUri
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
		s.State.mu.Unlock()
		count++
	}
	return count, nil
}

func (s *ControlPlaneServer) ListNodeAssertions(ctx context.Context, req *connect.Request[v1.ListNodeAssertionsRequest]) (*connect.Response[v1.ListNodeAssertionsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if err := s.State.CheckPermissionContext(ctx, caller, req.Msg.TenantId, PermReadOperational, false); err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	recs := CloneSlice(s.State.provenanceLog[req.Msg.TenantId+"|"+req.Msg.SubjectUri])
	return connect.NewResponse(&v1.ListNodeAssertionsResponse{Assertions: recs, Page: &v1.PageResponse{TotalCount: int64(len(recs))}}), nil
}

func (s *ControlPlaneServer) GetNode(ctx context.Context, req *connect.Request[v1.GetNodeRequest]) (*connect.Response[v1.GetNodeResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if err := s.State.CheckPermissionContext(ctx, caller, req.Msg.TenantId, PermReadOperational, false); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	s.State.mu.RLock()
	cons := s.State.currentConsistency()
	sess := s.State.SessionForCallerLocked(caller, "")
	rootInfraID := id.DemoTenantSharedInfraID
	if s.State.provider != nil && s.State.provider.RootInfraTenantId != "" {
		rootInfraID = s.State.provider.RootInfraTenantId
	}
	s.State.mu.RUnlock()

	if s.State.PGStore != nil {
		snap, ok, gErr := s.State.PGStore.GetGraphNode(ctx, sess, rootInfraID, req.Msg.TenantId, req.Msg.SidUri, now)
		if gErr != nil {
			return nil, connect.NewError(connect.CodeInternal, gErr)
		}
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("SID node %q not found", req.Msg.SidUri))
		}
		return connect.NewResponse(&v1.GetNodeResponse{
			Node:        nodeSnapToProto(snap, now),
			Consistency: cons,
		}), nil
	}

	snap, ok := s.State.Graph.GetNode(req.Msg.TenantId, req.Msg.SidUri)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("SID node %q not found", req.Msg.SidUri))
	}
	return connect.NewResponse(&v1.GetNodeResponse{
		Node:        nodeSnapToProto(snap, now),
		Consistency: cons,
	}), nil
}

func (s *ControlPlaneServer) ListNodes(ctx context.Context, req *connect.Request[v1.ListNodesRequest]) (*connect.Response[v1.ListNodesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if err := s.State.CheckPermissionContext(ctx, caller, req.Msg.TenantId, PermReadOperational, false); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	s.State.mu.RLock()
	cons := s.State.currentConsistency()
	sess := s.State.SessionForCallerLocked(caller, "")
	rootInfraID := id.DemoTenantSharedInfraID
	if s.State.provider != nil && s.State.provider.RootInfraTenantId != "" {
		rootInfraID = s.State.provider.RootInfraTenantId
	}
	s.State.mu.RUnlock()

	var snaps []graph.NodeSnapshot
	if s.State.PGStore != nil {
		var lErr error
		snaps, lErr = s.State.PGStore.ListGraphNodes(ctx, sess, rootInfraID, req.Msg.TenantId, sidLayerToString(req.Msg.SidLayer), req.Msg.Subtype, now)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		snaps = s.State.Graph.ListNodes(req.Msg.TenantId, sidLayerToString(req.Msg.SidLayer), req.Msg.Subtype)
	}

	out := make([]*v1.SidGraphNode, 0, len(snaps))
	for _, n := range snaps {
		out = append(out, nodeSnapToProto(n, now))
	}
	return connect.NewResponse(&v1.ListNodesResponse{
		Nodes:       out,
		Page:        &v1.PageResponse{TotalCount: int64(len(out))},
		Consistency: cons,
	}), nil
}

func (s *ControlPlaneServer) GetBlastRadius(ctx context.Context, req *connect.Request[v1.GetBlastRadiusRequest]) (*connect.Response[v1.GetBlastRadiusResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if err := s.State.CheckPermissionContext(ctx, caller, req.Msg.TargetTenantId, PermReadOperational, false); err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	authTenants := s.State.authorizedTenantMapLocked(caller)
	cons := s.State.currentConsistency()
	rootInfraID := id.DemoTenantSharedInfraID
	if s.State.provider != nil && s.State.provider.RootInfraTenantId != "" {
		rootInfraID = s.State.provider.RootInfraTenantId
	}
	s.State.mu.RUnlock()

	now := time.Now().UTC()
	report := s.State.ComputeBlastRadiusContext(ctx, caller, rootInfraID, req.Msg.TargetTenantId, req.Msg.TargetSidUris, authTenants, now)
	subNodes, subEdges := s.State.Graph.SubgraphForURIs(authTenants, report.VisitedSubgraphURIs)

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
		Consistency:   cons,
	}), nil
}

func (s *ControlPlaneServer) CorrelateRecentChanges(ctx context.Context, req *connect.Request[v1.CorrelateRecentChangesRequest]) (*connect.Response[v1.CorrelateRecentChangesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if err := s.State.CheckPermissionContext(ctx, caller, req.Msg.TenantId, PermReadOperational, false); err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	authTenants := s.State.authorizedTenantMapLocked(caller)
	rootInfraID := id.DemoTenantSharedInfraID
	if s.State.provider != nil && s.State.provider.RootInfraTenantId != "" {
		rootInfraID = s.State.provider.RootInfraTenantId
	}
	s.State.mu.RUnlock()
	lookback := time.Duration(req.Msg.LookbackSeconds) * time.Second
	if lookback <= 0 || lookback > 7*24*time.Hour {
		lookback = 2 * time.Hour
	}
	changes := s.State.CorrelateRecentChangesContext(ctx, caller, rootInfraID, req.Msg.TenantId, req.Msg.OriginSidUri, authTenants, lookback, int(req.Msg.MaxHops), time.Now().UTC())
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

func (s *ControlPlaneServer) GetServiceSubgraph(_ context.Context, req *connect.Request[v1.GetServiceSubgraphRequest]) (*connect.Response[v1.GetServiceSubgraphResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	err = s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational)
	authTenants := s.State.authorizedTenantMapLocked(caller)
	cons := s.State.currentConsistency()
	s.State.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	nodes, edges := s.State.Graph.SubgraphFromRoot(req.Msg.TenantId, req.Msg.RootSidUri, authTenants, int(req.Msg.MaxDepth))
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
		Consistency: cons,
	}), nil
}

// =============================================================================
// 3. OperationsServiceHandler
// =============================================================================

func (s *ControlPlaneServer) IngestAlarm(_ context.Context, req *connect.Request[v1.IngestAlarmRequest]) (*connect.Response[v1.IngestAlarmResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	return s.ingestAlarmLocked(caller, req.Msg)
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
		// Only deduplicate onto an active RAISED alarm; if the prior alarm episode was CLEARED
		// and a new RAISED event arrives, open a fresh alarm episode!
		if !(existing.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED && msg.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED) {
			existing.AlarmState = msg.AlarmState
			existing.PerceivedSeverity = msg.PerceivedSeverity
			existing.SpecificProblem = msg.SpecificProblem
			existing.UpdatedAt = tsNow
			if msg.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
				existing.ClearedAt = tsNow
			}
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

	correlatedWI := ""
	if suppressedMaintID == "" && msg.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
		for _, wi := range s.State.workItems {
			if wi.TenantId == msg.TenantId && wi.PrimaryResourceUri == msg.AffectedResourceUri && wi.LifecycleState != "RESOLVED" && wi.LifecycleState != "CLOSED" {
				correlatedWI = wi.Id
				break
			}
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
	return connect.NewResponse(&v1.IngestAlarmResponse{
		Alarm:                   proto.Clone(al).(*v1.Alarm),
		CorrelatedWorkItemId:    correlatedWI,
		Deduplicated:            false,
		SuppressedByMaintenance: suppressedMaintID != "",
		Consistency:             s.State.nextConsistency(),
	}), nil
}

func (s *ControlPlaneServer) GetAlarm(_ context.Context, req *connect.Request[v1.GetAlarmRequest]) (*connect.Response[v1.GetAlarmResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	al, ok := s.State.alarms[req.Msg.AlarmId]
	if !ok || al.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("alarm not found"))
	}
	return connect.NewResponse(&v1.GetAlarmResponse{
		Alarm:       proto.Clone(al).(*v1.Alarm),
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) ListAlarms(_ context.Context, req *connect.Request[v1.ListAlarmsRequest]) (*connect.Response[v1.ListAlarmsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()

	filterT := make(map[string]bool, len(req.Msg.TenantIds))
	for _, tid := range req.Msg.TenantIds {
		if tid != "" {
			filterT[tid] = true
		}
	}
	var out []*v1.Alarm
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
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListAlarmsResponse{
		Alarms:      out,
		Page:        &v1.PageResponse{TotalCount: int64(len(out))},
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) AcknowledgeAlarm(_ context.Context, req *connect.Request[v1.AcknowledgeAlarmRequest]) (*connect.Response[v1.AcknowledgeAlarmResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	al, ok := s.State.alarms[req.Msg.AlarmId]
	if !ok || al.TenantId != req.Msg.TenantId {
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
	return connect.NewResponse(&v1.AcknowledgeAlarmResponse{Alarm: proto.Clone(al).(*v1.Alarm), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ClearAlarm(_ context.Context, req *connect.Request[v1.ClearAlarmRequest]) (*connect.Response[v1.ClearAlarmResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	al, ok := s.State.alarms[req.Msg.AlarmId]
	if !ok || al.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("alarm not found"))
	}
	now := timestamppb.Now()
	al.AlarmState = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
	al.PerceivedSeverity = v1.SeverityLevel_SEVERITY_LEVEL_CLEARED
	al.ClearedAt = now
	al.UpdatedAt = now
	s.State.emitDeltaLocked(al.TenantId, v1.SyncCollection_SYNC_COLLECTION_ALARMS, al.Id, 3, v1.DeltaKind_DELTA_KIND_UPSERT, al)
	seal := s.State.appendAuditLocked(al.TenantId, caller, "alarm.cleared", "openmsp://alarm/"+al.Id, map[string]any{"reason": req.Msg.ClearReason})
	return connect.NewResponse(&v1.ClearAlarmResponse{Alarm: proto.Clone(al).(*v1.Alarm), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) createWorkItemLocked(caller CallerPrincipal, msg *v1.CreateWorkItemRequest) *v1.WorkItem {
	now := timestamppb.Now()
	wiID := s.State.nextID("wi")
	prefix := "INC"
	switch msg.Kind {
	case v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER:
		prefix = "ORD"
	case v1.WorkItemKind_WORK_ITEM_KIND_CHANGE:
		prefix = "CHG"
	case v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM:
		prefix = "PRB"
	}
	prio := msg.Priority
	if prio <= 0 {
		prio = 2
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
		reqID = *msg.RequesterPseudonymId
	}

	teamID := s.State.ResolveTeamIDLocked(msg.TenantId, msg.AssignedTeamId)
	if teamID == "" && msg.BlueprintId != "" {
		if bp, ok := s.State.blueprints[msg.BlueprintId]; ok && bp.GetCelRules().GetTeamRoutingExpr() != "" {
			fields := map[string]any{}
			if msg.CustomFieldsJson != "" {
				_ = json.Unmarshal([]byte(msg.CustomFieldsJson), &fields)
			}
			envStr, _ := fields["environment"].(string)
			if routed, err := s.State.CEL.EvalTeamRoute(bp.CelRules.TeamRoutingExpr, blueprint.EvalContext{
				Kind:        msg.Kind.String(),
				Severity:    msg.Severity.String(),
				Priority:    int64(prio),
				Environment: envStr,
				Fields:      fields,
			}); err == nil && routed != "" {
				teamID = s.State.ResolveTeamIDLocked(msg.TenantId, routed)
			}
		}
	}

	impacted := msg.ImpactedCfsUris
	if len(impacted) == 0 && msg.PrimaryResourceUri != "" {
		authMap := map[string]bool{msg.TenantId: true}
		rootInfraID := id.DemoTenantSharedInfraID
		if s.State.provider != nil && s.State.provider.RootInfraTenantId != "" {
			rootInfraID = s.State.provider.RootInfraTenantId
		}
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

	wi := &v1.WorkItem{
		Id:                     wiID,
		TenantId:               msg.TenantId,
		SubUnitId:              msg.SubUnitId,
		Kind:                   msg.Kind,
		DisplayKey:             fmt.Sprintf("%s-%d", prefix, s.State.idCounter.Load()),
		Title:                  msg.Title,
		DescriptionTokenizedMd: s.State.tokenizeTextLocked(msg.TenantId, msg.DescriptionMd),
		LifecycleState:         "OPEN",
		Severity:               msg.Severity,
		Priority:               prio,
		Visibility:             vis,
		RequesterPseudonymId:   id.CanonicalOrV5("actor", reqID),
		AssignedTeamId:         teamID,
		AssigneePseudonymId:    msg.AssigneePseudonymId,
		PrimaryResourceUri:     msg.PrimaryResourceUri,
		ImpactedCfsUris:        impacted,
		BlueprintId:            msg.BlueprintId,
		CustomFieldsJson:       msg.CustomFieldsJson,
		SlaPolicyId:            msg.SlaPolicyId,
		OrderItems:             orderItems,
		SlaTimers: []*v1.SlaTimerSnapshot{
			{
				MetricKind:            "RESOLUTION",
				TargetDurationSecs:    3600,
				AccumulatedActiveSecs: 0,
				ClockRunning:          true,
				LastResumedAt:         now,
				ProjectedBreachAt:     timestamppb.New(time.Now().UTC().Add(time.Hour)),
			},
		},
		PlannedStartAt: msg.PlannedStartAt,
		PlannedEndAt:   msg.PlannedEndAt,
		ChangeType:     msg.ChangeType,
		RiskLevel:      msg.RiskLevel,
		Version:        1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if s.State.PGStore != nil {
		sess := s.State.SessionForCallerLocked(caller, wi.TenantId)
		wiForDB := proto.Clone(wi).(*v1.WorkItem)
		// Let Postgres `app.allocate_display_key` allocate canonical tenant-prefixed key (`FB-INC-...`)!
		wiForDB.DisplayKey = ""
		if _, dbErr := s.State.PGStore.CreateOrUpsertWorkItem(context.Background(), sess, wiForDB, true, nil); dbErr == nil && wiForDB.DisplayKey != "" {
			wi.DisplayKey = wiForDB.DisplayKey
		}
	}
	s.State.workItems[wi.Id] = wi
	s.State.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi)
	return wi
}

func (s *ControlPlaneServer) CreateWorkItem(ctx context.Context, req *connect.Request[v1.CreateWorkItemRequest]) (*connect.Response[v1.CreateWorkItemResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if req.Msg.Visibility != v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED && !CanWriteVisibility(caller, req.Msg.Visibility) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller cannot create work items at requested visibility tier"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, req.Msg.TenantId, PermCreateTicketOrOrder, false); err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	wi := s.createWorkItemLocked(caller, req.Msg)
	seal := s.State.appendAuditLocked(wi.TenantId, caller, "work_item.created", "openmsp://work_item/"+wi.DisplayKey, map[string]any{
		"id":          wi.Id,
		"display_key": wi.DisplayKey,
		"kind":        wi.Kind.String(),
	})
	return connect.NewResponse(&v1.CreateWorkItemResponse{
		WorkItem:    proto.Clone(wi).(*v1.WorkItem),
		Consistency: s.State.nextConsistency(),
		AuditSeal:   seal,
	}), nil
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

func (s *ControlPlaneServer) GetWorkItem(_ context.Context, req *connect.Request[v1.GetWorkItemRequest]) (*connect.Response[v1.GetWorkItemResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	wi := s.findWorkItemLocked(req.Msg.TenantId, req.Msg.IdOrDisplayKey)
	if wi == nil || !CanViewVisibility(caller, wi.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
	}
	return connect.NewResponse(&v1.GetWorkItemResponse{
		WorkItem:    proto.Clone(wi).(*v1.WorkItem),
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) UpdateWorkItem(_ context.Context, req *connect.Request[v1.UpdateWorkItemRequest]) (*connect.Response[v1.UpdateWorkItemResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	wi := s.findWorkItemLocked(req.Msg.TenantId, req.Msg.WorkItemId)
	if wi == nil || !CanViewVisibility(caller, wi.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
	}
	if req.Msg.Visibility != nil && !CanWriteVisibility(caller, *req.Msg.Visibility) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller cannot assign requested visibility tier"))
	}
	if req.Msg.ExpectedVersion > 0 && req.Msg.ExpectedVersion != wi.Version {
		return nil, connect.NewError(connect.CodeAborted, errors.New("work item version conflict"))
	}
	oldVis := wi.Visibility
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
		wi.AssignedTeamId = *req.Msg.AssignedTeamId
	}
	if req.Msg.AssigneePseudonymId != nil {
		wi.AssigneePseudonymId = *req.Msg.AssigneePseudonymId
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
	seal := s.State.appendAuditLocked(wi.TenantId, caller, "work_item.updated", "openmsp://work_item/"+wi.DisplayKey, map[string]any{"version": wi.Version})
	return connect.NewResponse(&v1.UpdateWorkItemResponse{
		WorkItem:    proto.Clone(wi).(*v1.WorkItem),
		Consistency: s.State.nextConsistency(),
		AuditSeal:   seal,
	}), nil
}

func (s *ControlPlaneServer) TransitionWorkItem(_ context.Context, req *connect.Request[v1.TransitionWorkItemRequest]) (*connect.Response[v1.TransitionWorkItemResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	wi := s.findWorkItemLocked(req.Msg.TenantId, req.Msg.WorkItemId)
	if wi == nil || !CanViewVisibility(caller, wi.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
	}
	if req.Msg.ExpectedVersion > 0 && req.Msg.ExpectedVersion != wi.Version {
		return nil, connect.NewError(connect.CodeAborted, errors.New("work item version conflict"))
	}

	// Enforce both Layer-1 Blueprint CEL `transition_guard_expr` and Layer-2 `TenantBlueprintOverride.cel_guard_extensions`!
	if wi.BlueprintId != "" {
		if bp, ok := s.State.blueprints[wi.BlueprintId]; ok {
			fields := map[string]any{}
			if wi.CustomFieldsJson != "" {
				_ = json.Unmarshal([]byte(wi.CustomFieldsJson), &fields)
			}
			envStr, _ := fields["environment"].(string)
			evalCtx := blueprint.EvalContext{
				Kind:        wi.Kind.String(),
				Severity:    wi.Severity.String(),
				Priority:    int64(wi.Priority),
				FromState:   wi.LifecycleState,
				ToState:     req.Msg.TargetLifecycleState,
				Environment: envStr,
				Fields:      fields,
			}
			var combinedGuard string
			baseGuard := strings.TrimSpace(bp.GetCelRules().GetTransitionGuardExpr())
			var extGuard string
			if ov, hasOv := s.State.overrides[overrideKey(wi.TenantId, bp.Key, bp.MajorVersion)]; hasOv && ov.Enabled {
				extGuard = strings.TrimSpace(ov.GetCelGuardExtensions().GetTransitionGuardExpr())
			}
			switch {
			case baseGuard != "" && extGuard != "":
				// Parenthesize both expressions so `||` in Layer-2 can never weaken Layer-1!
				combinedGuard = fmt.Sprintf("(%s) && (%s)", baseGuard, extGuard)
			case baseGuard != "":
				combinedGuard = baseGuard
			case extGuard != "":
				combinedGuard = extGuard
			}
			if combinedGuard != "" {
				allowed, gErr := s.State.CEL.EvalGuard(combinedGuard, evalCtx)
				if gErr != nil || !allowed {
					return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint CEL transition guard rejected %s -> %s", wi.LifecycleState, req.Msg.TargetLifecycleState))
				}
			}
		}
	}

	fromState := wi.LifecycleState
	wi.LifecycleState = req.Msg.TargetLifecycleState
	wi.StatusChangeReason = req.Msg.StatusChangeReason
	if req.Msg.AssigneePseudonymId != nil {
		wi.AssigneePseudonymId = *req.Msg.AssigneePseudonymId
	}
	now := timestamppb.Now()
	if wi.LifecycleState == "RESOLVED" {
		wi.ResolvedAt = now
	}
	if wi.LifecycleState == "CLOSED" {
		wi.ClosedAt = now
	}

	pauseState := strings.HasPrefix(wi.LifecycleState, "AWAITING_")
	completedState := wi.LifecycleState == "RESOLVED" || wi.LifecycleState == "CLOSED"
	for _, timer := range wi.SlaTimers {
		if timer.CompletedAt != nil {
			continue
		}
		if completedState {
			timer.ClockRunning = false
			timer.CompletedAt = now
		} else if pauseState && timer.ClockRunning {
			timer.ClockRunning = false
			timer.PausedAt = now
		} else if !pauseState && !timer.ClockRunning {
			timer.ClockRunning = true
			timer.LastResumedAt = now
		}
	}

	wi.Version++
	wi.UpdatedAt = now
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
	seal := s.State.appendAuditLocked(wi.TenantId, caller, "work_item.transitioned", "openmsp://work_item/"+wi.DisplayKey, map[string]any{
		"from":   fromState,
		"to":     wi.LifecycleState,
		"reason": req.Msg.StatusChangeReason,
	})
	return connect.NewResponse(&v1.TransitionWorkItemResponse{
		WorkItem:    proto.Clone(wi).(*v1.WorkItem),
		Consistency: s.State.nextConsistency(),
		AuditSeal:   seal,
	}), nil
}

func (s *ControlPlaneServer) TransitionServiceOrderItem(_ context.Context, req *connect.Request[v1.TransitionServiceOrderItemRequest]) (*connect.Response[v1.TransitionServiceOrderItemResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	wi := s.findWorkItemLocked(req.Msg.TenantId, req.Msg.OrderWorkItemId)
	if wi == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("service order not found"))
	}
	var target *v1.ServiceOrderItem
	allDone := true
	anyFailed := false
	for _, item := range wi.OrderItems {
		if item.ItemCode == req.Msg.ItemCode {
			item.ItemState = req.Msg.TargetItemState
			if req.Msg.ProvisionedTargetCfsUri != nil {
				item.TargetCfsUri = *req.Msg.ProvisionedTargetCfsUri
			}
			item.UpdatedAt = timestamppb.Now()
			target = item
		}
		if item.ItemState != "COMPLETED" {
			allDone = false
		}
		if item.ItemState == "FAILED" {
			anyFailed = true
		}
	}
	if target == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("order item_code not found"))
	}
	if allDone {
		wi.LifecycleState = "COMPLETED"
	} else if anyFailed {
		wi.LifecycleState = "PARTIAL_FAILURE"
	} else {
		wi.LifecycleState = "IN_PROGRESS"
	}
	wi.Version++
	wi.UpdatedAt = timestamppb.Now()
	s.State.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi)
	seal := s.State.appendAuditLocked(wi.TenantId, caller, "service_order_item.transitioned", "openmsp://work_item/"+wi.DisplayKey, map[string]any{"item_code": target.ItemCode, "state": target.ItemState})
	return connect.NewResponse(&v1.TransitionServiceOrderItemResponse{
		OrderItem:                 proto.Clone(target).(*v1.ServiceOrderItem),
		ParentOrderLifecycleState: wi.LifecycleState,
		Consistency:               s.State.nextConsistency(),
		AuditSeal:                 seal,
	}), nil
}

func (s *ControlPlaneServer) ListWorkItems(_ context.Context, req *connect.Request[v1.ListWorkItemsRequest]) (*connect.Response[v1.ListWorkItemsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()

	all := s.State.SortedWorkItemsLocked(caller, req.Msg.TenantIds)
	kindSet := make(map[v1.WorkItemKind]bool, len(req.Msg.Kinds))
	for _, k := range req.Msg.Kinds {
		if k != v1.WorkItemKind_WORK_ITEM_KIND_UNSPECIFIED {
			kindSet[k] = true
		}
	}
	stateSet := make(map[string]bool, len(req.Msg.LifecycleStates))
	for _, st := range req.Msg.LifecycleStates {
		if st != "" {
			stateSet[st] = true
		}
	}
	q := strings.ToLower(strings.TrimSpace(req.Msg.SearchQuery))

	var filtered []*v1.WorkItem
	for _, wi := range all {
		if len(kindSet) > 0 && !kindSet[wi.Kind] {
			continue
		}
		if len(stateSet) > 0 && !stateSet[wi.LifecycleState] {
			continue
		}
		if req.Msg.AssignedTeamId != "" && wi.AssignedTeamId != req.Msg.AssignedTeamId {
			continue
		}
		if req.Msg.ImpactedCfsUri != "" {
			matched := false
			for _, u := range wi.ImpactedCfsUris {
				if u == req.Msg.ImpactedCfsUri {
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
	return connect.NewResponse(&v1.ListWorkItemsResponse{
		Items:       filtered,
		Page:        &v1.PageResponse{TotalCount: int64(len(filtered))},
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) AppendTimelineEntry(_ context.Context, req *connect.Request[v1.AppendTimelineEntryRequest]) (*connect.Response[v1.AppendTimelineEntryResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermCreateTicketOrOrder); err != nil {
		return nil, err
	}
	wi := s.findWorkItemLocked(req.Msg.TenantId, req.Msg.WorkItemId)
	if wi == nil || !CanViewVisibility(caller, wi.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
	}
	vis := req.Msg.Visibility
	if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		vis = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
	}
	if !CanWriteVisibility(caller, vis) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller role cannot write timeline entries at requested visibility tier"))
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
	return connect.NewResponse(&v1.AppendTimelineEntryResponse{
		Entry:       proto.Clone(entry).(*v1.TimelineEntry),
		Consistency: s.State.nextConsistency(),
		AuditSeal:   seal,
	}), nil
}

func (s *ControlPlaneServer) ListTimelineEntries(_ context.Context, req *connect.Request[v1.ListTimelineEntriesRequest]) (*connect.Response[v1.ListTimelineEntriesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	wi := s.findWorkItemLocked(req.Msg.TenantId, req.Msg.WorkItemId)
	if wi == nil || !CanViewVisibility(caller, wi.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
	}
	var out []*v1.TimelineEntry
	for _, e := range s.State.timelines[wi.Id] {
		if !CanViewVisibility(caller, e.Visibility) {
			continue
		}
		out = append(out, proto.Clone(e).(*v1.TimelineEntry))
	}
	return connect.NewResponse(&v1.ListTimelineEntriesResponse{
		Entries: out,
		Page:    &v1.PageResponse{TotalCount: int64(len(out))},
	}), nil
}

func (s *ControlPlaneServer) CreateAttachmentUploadUrl(_ context.Context, req *connect.Request[v1.CreateAttachmentUploadUrlRequest]) (*connect.Response[v1.CreateAttachmentUploadUrlResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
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
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermCreateTicketOrOrder); err != nil {
		return nil, err
	}
	wi := s.findWorkItemLocked(req.Msg.TenantId, req.Msg.WorkItemId)
	if wi == nil || !CanViewVisibility(caller, wi.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
	}
	attID := s.State.nextID("att")
	s.State.attachments[attID] = &v1.Attachment{
		Id:                    attID,
		TenantId:              req.Msg.TenantId,
		WorkItemId:            wi.Id,
		Visibility:            vis,
		UploadStatus:          "PENDING_UPLOAD",
		Filename:              req.Msg.Filename,
		ContentType:           req.Msg.ContentType,
		ByteSize:              req.Msg.ByteSize,
		Sha256Digest:          req.Msg.Sha256Digest,
		UploadedByPseudonymId: caller.SubjectID,
		CreatedAt:             timestamppb.Now(),
	}
	return connect.NewResponse(&v1.CreateAttachmentUploadUrlResponse{
		AttachmentId:    attID,
		PresignedPutUrl: fmt.Sprintf("https://s3.%s/uploads/%s/%s", s.State.Config.Domain, req.Msg.TenantId, attID),
	}), nil
}

func (s *ControlPlaneServer) ConfirmAttachmentUpload(_ context.Context, req *connect.Request[v1.ConfirmAttachmentUploadRequest]) (*connect.Response[v1.ConfirmAttachmentUploadResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermCreateTicketOrOrder); err != nil {
		return nil, err
	}
	att, ok := s.State.attachments[req.Msg.AttachmentId]
	if !ok || att.TenantId != req.Msg.TenantId || !CanViewVisibility(caller, att.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
	}
	att.UploadStatus = "CLEAN_VERIFIED"
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "attachment.confirmed", "openmsp://attachment/"+att.Id, map[string]any{"sha256": att.Sha256Digest})
	return connect.NewResponse(&v1.ConfirmAttachmentUploadResponse{Attachment: proto.Clone(att).(*v1.Attachment), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) CreateAttachmentDownloadUrl(_ context.Context, req *connect.Request[v1.CreateAttachmentDownloadUrlRequest]) (*connect.Response[v1.CreateAttachmentDownloadUrlResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	att, ok := s.State.attachments[req.Msg.AttachmentId]
	if !ok || att.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
	}
	if !CanViewVisibility(caller, att.Visibility) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("attachment visibility tier denied"))
	}
	return connect.NewResponse(&v1.CreateAttachmentDownloadUrlResponse{
		Attachment:      proto.Clone(att).(*v1.Attachment),
		PresignedGetUrl: fmt.Sprintf("https://s3.%s/downloads/%s/%s", s.State.Config.Domain, req.Msg.TenantId, att.Id),
	}), nil
}

func (s *ControlPlaneServer) ListAttachments(_ context.Context, req *connect.Request[v1.ListAttachmentsRequest]) (*connect.Response[v1.ListAttachmentsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	var out []*v1.Attachment
	for _, att := range s.State.attachments {
		if att.TenantId == req.Msg.TenantId && att.WorkItemId == req.Msg.WorkItemId && CanViewVisibility(caller, att.Visibility) {
			out = append(out, proto.Clone(att).(*v1.Attachment))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListAttachmentsResponse{Attachments: out}), nil
}

func (s *ControlPlaneServer) DeleteAttachment(_ context.Context, req *connect.Request[v1.DeleteAttachmentRequest]) (*connect.Response[v1.DeleteAttachmentResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	att, ok := s.State.attachments[req.Msg.AttachmentId]
	if !ok || att.TenantId != req.Msg.TenantId || !CanViewVisibility(caller, att.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("attachment not found"))
	}
	delete(s.State.attachments, req.Msg.AttachmentId)
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "attachment.deleted", "openmsp://attachment/"+req.Msg.AttachmentId, map[string]any{"id": req.Msg.AttachmentId})
	return connect.NewResponse(&v1.DeleteAttachmentResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) LinkWorkItems(_ context.Context, req *connect.Request[v1.LinkWorkItemsRequest]) (*connect.Response[v1.LinkWorkItemsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	src := s.findWorkItemLocked(req.Msg.TenantId, req.Msg.SourceWorkItemId)
	dst := s.findWorkItemLocked(req.Msg.TenantId, req.Msg.TargetWorkItemId)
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
		TenantID: req.Msg.TenantId,
		Link:     lnk,
	})
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "work_item.linked", "openmsp://work_item/"+src.Id, map[string]any{"target": dst.Id, "kind": req.Msg.LinkKind})
	return connect.NewResponse(&v1.LinkWorkItemsResponse{Link: proto.Clone(lnk).(*v1.WorkItemLink), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UnlinkWorkItems(_ context.Context, req *connect.Request[v1.UnlinkWorkItemsRequest]) (*connect.Response[v1.UnlinkWorkItemsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	src := s.findWorkItemLocked(req.Msg.TenantId, req.Msg.SourceWorkItemId)
	if src == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("source work item not found in tenant"))
	}
	var kept []*workItemLinkRecord
	for _, rec := range s.State.links[src.Id] {
		if rec.TenantID != req.Msg.TenantId || !(rec.Link.LinkKind == req.Msg.LinkKind && rec.Link.TargetWorkItemId == req.Msg.TargetWorkItemId) {
			kept = append(kept, rec)
		}
	}
	s.State.links[src.Id] = kept
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "work_item.unlinked", "openmsp://work_item/"+src.Id, map[string]any{"target": req.Msg.TargetWorkItemId})
	return connect.NewResponse(&v1.UnlinkWorkItemsResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ListWorkItemLinks(_ context.Context, req *connect.Request[v1.ListWorkItemLinksRequest]) (*connect.Response[v1.ListWorkItemLinksResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	src := s.findWorkItemLocked(req.Msg.TenantId, req.Msg.WorkItemId)
	if src == nil || !CanViewVisibility(caller, src.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
	}
	var out []*v1.WorkItemLink
	for _, rec := range s.State.links[src.Id] {
		if rec.TenantID == req.Msg.TenantId {
			out = append(out, proto.Clone(rec.Link).(*v1.WorkItemLink))
		}
	}
	return connect.NewResponse(&v1.ListWorkItemLinksResponse{Links: out}), nil
}

func (s *ControlPlaneServer) AttachToMajorIncidentSwarm(_ context.Context, req *connect.Request[v1.AttachToMajorIncidentSwarmRequest]) (*connect.Response[v1.AttachToMajorIncidentSwarmResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may link cross-tenant major incident swarms"))
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	// Enforce active JIT Lockbox permissions on BOTH MasterTenantId and ChildTenantId!
	if err := s.State.CheckPermissionLocked(caller, req.Msg.MasterTenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	if err := s.State.CheckPermissionLocked(caller, req.Msg.ChildTenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	master := s.findWorkItemLocked(req.Msg.MasterTenantId, req.Msg.MasterWorkItemId)
	if master == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("master work item not found in master_tenant_id"))
	}
	child := s.findWorkItemLocked(req.Msg.ChildTenantId, req.Msg.ChildWorkItemId)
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
	return connect.NewResponse(&v1.AttachToMajorIncidentSwarmResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) DetachFromMajorIncidentSwarm(_ context.Context, req *connect.Request[v1.DetachFromMajorIncidentSwarmRequest]) (*connect.Response[v1.DetachFromMajorIncidentSwarmResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("MSP role required"))
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.MasterTenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	if err := s.State.CheckPermissionLocked(caller, req.Msg.ChildTenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	var kept []*v1.SwarmChildSummary
	for _, c := range s.State.swarmChildren[req.Msg.MasterWorkItemId] {
		if !(c.ChildWorkItemId == req.Msg.ChildWorkItemId && c.ChildTenantId == req.Msg.ChildTenantId) {
			kept = append(kept, c)
		}
	}
	s.State.swarmChildren[req.Msg.MasterWorkItemId] = kept
	seal := s.State.appendAuditLocked(req.Msg.MasterTenantId, caller, "swarm.child_detached", "openmsp://swarm/"+req.Msg.MasterWorkItemId, map[string]any{"child": req.Msg.ChildWorkItemId})
	return connect.NewResponse(&v1.DetachFromMajorIncidentSwarmResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ListSwarmChildren(_ context.Context, req *connect.Request[v1.ListSwarmChildrenRequest]) (*connect.Response[v1.ListSwarmChildrenResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("MSP role required"))
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.MasterTenantId, PermReadOperational); err != nil {
		return nil, err
	}
	if owner, has := s.State.swarmMasters[req.Msg.MasterWorkItemId]; has && owner != req.Msg.MasterTenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("swarm master not found"))
	}
	var out []*v1.SwarmChildSummary
	for _, c := range s.State.swarmChildren[req.Msg.MasterWorkItemId] {
		// Redact/omit JIT-locked child tenants if caller's JIT elevation has expired!
		if s.State.CanAccessTenantLocked(caller, c.ChildTenantId) {
			out = append(out, proto.Clone(c).(*v1.SwarmChildSummary))
		}
	}
	return connect.NewResponse(&v1.ListSwarmChildrenResponse{Children: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
}

func (s *ControlPlaneServer) BroadcastSwarmUpdate(_ context.Context, req *connect.Request[v1.BroadcastSwarmUpdateRequest]) (*connect.Response[v1.BroadcastSwarmUpdateResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("MSP role required"))
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.MasterTenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	if owner, has := s.State.swarmMasters[req.Msg.MasterWorkItemId]; has && owner != req.Msg.MasterTenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("swarm master not found"))
	}
	count := int32(0)
	now := timestamppb.Now()
	for _, c := range s.State.swarmChildren[req.Msg.MasterWorkItemId] {
		if !c.PropagateSanitizedUpdates || !s.State.CanAccessTenantLocked(caller, c.ChildTenantId) {
			continue
		}
		if childWI, ok := s.State.workItems[c.ChildWorkItemId]; ok && childWI.TenantId == c.ChildTenantId {
			s.State.timelines[childWI.Id] = append(s.State.timelines[childWI.Id], &v1.TimelineEntry{
				Id:                s.State.nextID("tle"),
				TenantId:          childWI.TenantId,
				WorkItemId:        childWI.Id,
				EntryType:         "SWARM_PUBLIC_ADVISORY",
				Visibility:        v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
				AuthorPseudonymId: caller.SubjectID,
				AuthorKind:        caller.Role,
				BodyTokenizedMd:   req.Msg.SanitizedPublicMessageMd,
				CreatedAt:         now,
			})
			if req.Msg.ResolveAllChildren {
				childWI.LifecycleState = "RESOLVED"
				childWI.ResolvedAt = now
				childWI.Version++
				c.LifecycleState = "RESOLVED"
				s.State.emitDeltaLocked(childWI.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, childWI.Id, childWI.Version, v1.DeltaKind_DELTA_KIND_UPSERT, childWI)
			}
			count++
		}
	}
	seal := s.State.appendAuditLocked(req.Msg.MasterTenantId, caller, "swarm.broadcast", "openmsp://swarm/"+req.Msg.MasterWorkItemId, map[string]any{"updated_count": count, "resolve_all": req.Msg.ResolveAllChildren})
	return connect.NewResponse(&v1.BroadcastSwarmUpdateResponse{UpdatedChildTicketCount: count, AuditSeal: seal}), nil
}
