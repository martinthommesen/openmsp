package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/tenancy"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func validateTenantSettings(name *string, tier *v1.AutonomyTier, gov *v1.AutonomyGovernancePolicy) error {
	if name != nil && strings.TrimSpace(*name) == "" {
		return errors.New("display_name is required")
	}
	if tier != nil {
		if _, ok := v1.AutonomyTier_name[int32(*tier)]; !ok || *tier == v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
			return errors.New("select a valid autonomy tier")
		}
	}
	if gov != nil {
		return tenancy.ValidateGovernance(gov)
	}
	return nil
}

func globalTenantAccess(t *v1.Tenant) []authz.Relationship {
	return []authz.Relationship{
		{ResourceType: authz.TypeTenantOrg, ResourceID: t.Id, Relation: "provider_global_access_enabled", SubjectType: authz.TypeProviderOrg, SubjectID: t.ProviderId},
		{ResourceType: authz.TypeTenantOrg, ResourceID: t.Id, Relation: "active_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.DemoActorAgentID},
	}
}

func (s *State) checkTenantIdentityLocked(t *v1.Tenant) error {
	for _, other := range s.tenants {
		if t.Id == other.Id {
			continue
		}
		if strings.EqualFold(t.Slug, other.Slug) || t.ZitadelOrgId != "" && other.ZitadelOrgId == t.ZitadelOrgId {
			return postgres.ErrTenantExists
		}
	}
	return nil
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
			return nil, mapStoreErrorToConnect(gErr)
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

func (s *ControlPlaneServer) CreateTenant(ctx context.Context, req *connect.Request[v1.CreateTenantRequest]) (*connect.Response[v1.CreateTenantResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may create tenants"))
	}
	slug := strings.ToLower(strings.TrimSpace(req.Msg.Slug))
	if slug == "" || id.IsUUID(slug) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("supply a nonempty tenant slug distinct from a UUID"))
	}
	provID, rootInfraID := s.State.ProviderIDs()
	if req.Msg.IsProviderRootInfra || (req.Msg.ProviderId != "" && req.Msg.ProviderId != provID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("only customer tenants of this provider can be created"))
	}
	tier := req.Msg.DefaultAutonomyTier
	if tier == v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
		tier = v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED
	}
	if err := validateTenantSettings(&req.Msg.DisplayName, &tier, req.Msg.AutonomyGovernance); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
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

	return runIdempotent(ctx, s.State, caller, rootInfraID, openmspv1connect.PartyServiceCreateTenantProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.CreateTenantResponse, error) {
		tenantID := id.NewV7()
		now := timestamppb.Now()
		gov := proto.CloneOf(req.Msg.AutonomyGovernance)
		if gov == nil {
			gov = tenancy.DefaultGovernance()
		}
		t := &v1.Tenant{
			Id:                    tenantID,
			ProviderId:            provID,
			Slug:                  slug,
			DisplayName:           strings.TrimSpace(req.Msg.DisplayName),
			IsProviderRootInfra:   false,
			Status:                v1.TenantStatus_TENANT_STATUS_ACTIVE,
			ZitadelOrgId:          strings.TrimSpace(req.Msg.ZitadelOrgId),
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
			adminSess := postgres.SessionContext{
				ScopeMode:           "platform_admin",
				ProviderID:          provID,
				ActorPseudonymID:    caller.SubjectID,
				AuthorizedTenantIDs: []string{tenantID},
				WriteTenantID:       tenantID,
			}
			if err := s.State.PGStore.CreateTenant(ctx, adminSess, t); err != nil {
				return nil, err
			}
			if s.State.Authz != nil {
				rels := []authz.Relationship{{ResourceType: authz.TypeTenantOrg, ResourceID: t.Id, Relation: "provider", SubjectType: authz.TypeProviderOrg, SubjectID: t.ProviderId}}
				if gov.RequireJitForMsp {
					rels = append(rels, authz.Relationship{ResourceType: authz.TypeTenantOrg, ResourceID: t.Id, Relation: "eligible_jit_operator", SubjectType: authz.TypeUser, SubjectID: caller.SubjectID})
				} else {
					rels = append(rels, globalTenantAccess(t)...)
				}
				if err := s.State.updateRelationships(ctx, t.Id, rels, false); err != nil {
					return nil, err
				}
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
		if err := s.State.checkTenantIdentityLocked(t); err != nil {
			return nil, err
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
	change := req.Msg
	if (change.Status != nil || change.ZitadelOrgId != nil) && !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may change tenant status or identity organization"))
	}
	if change.ExpectedVersion <= 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("expected_version must match the latest tenant version"))
	}
	if change.Status != nil && change.GetStatus() != v1.TenantStatus_TENANT_STATUS_ACTIVE && change.GetStatus() != v1.TenantStatus_TENANT_STATUS_SUSPENDED {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("select active or suspended, or use InitiateTenantOffboarding to retire a tenant"))
	}
	if err := validateTenantSettings(change.DisplayName, change.DefaultAutonomyTier, change.AutonomyGovernance); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceUpdateTenantProcedure, change.IdempotencyKey, change, func(ctx context.Context) (*v1.UpdateTenantResponse, error) {
		db := s.State.PGStore
		var sess postgres.SessionContext
		var current *v1.Tenant
		if db != nil {
			var err error
			sess, err = s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if err != nil {
				return nil, err
			}
			if !slices.Contains(sess.AuthorizedTenantIDs, tenantID) {
				return nil, tenantAccessDenied(tenantID)
			}
			if caller.IsMSP() {
				sess.ScopeMode = "platform_admin"
			}
			current, err = db.GetTenant(ctx, sess, tenantID)
			if err != nil {
				return nil, err
			}
		} else {
			s.State.mu.Lock()
			defer s.State.mu.Unlock()
			if err := s.State.CheckPermissionLocked(caller, tenantID, PermManageTenantAdmin); err != nil {
				return nil, err
			}
			current = s.State.tenants[tenantID]
		}
		if current.Status != v1.TenantStatus_TENANT_STATUS_ACTIVE && current.Status != v1.TenantStatus_TENANT_STATUS_SUSPENDED {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("tenant settings are locked during offboarding"))
		}
		if current.Version != change.ExpectedVersion {
			return nil, postgres.ErrVersionConflict
		}
		t := updatedTenant(current, change)
		audit := map[string]any{"version": t.Version, "tier": t.DefaultAutonomyTier.String(), "status": t.Status.String(), "identity_changed": t.ZitadelOrgId != current.ZitadelOrgId}
		target := "openmsp://tenant/" + t.Id
		var seal *v1.AuditSeal
		if db != nil {
			if err := db.UpdateTenant(ctx, sess, t, current.Version); err != nil {
				return nil, err
			}
			restricted := t.GetAutonomyGovernance().GetRequireJitForMsp()
			if s.State.Authz != nil && restricted != current.GetAutonomyGovernance().GetRequireJitForMsp() {
				if err := s.State.updateRelationships(ctx, t.Id, globalTenantAccess(t), restricted); err != nil {
					return nil, err
				}
			}
			var err error
			seal, err = s.State.AppendAuditContext(ctx, sess, t.Id, caller, "tenant.updated", target, audit)
			if err != nil {
				return nil, err
			}
		} else {
			if err := s.State.checkTenantIdentityLocked(t); err != nil {
				return nil, err
			}
			s.State.tenants[t.Id] = t
			seal = s.State.appendAuditLocked(t.Id, caller, "tenant.updated", target, audit)
		}
		return &v1.UpdateTenantResponse{Tenant: proto.CloneOf(t), Consistency: s.State.nextConsistency(), AuditSeal: seal}, nil
	})
}

func updatedTenant(current *v1.Tenant, change *v1.UpdateTenantRequest) *v1.Tenant {
	t := proto.CloneOf(current)
	if change.DisplayName != nil {
		t.DisplayName = strings.TrimSpace(*change.DisplayName)
	}
	if change.Status != nil {
		t.Status = *change.Status
	}
	if change.ZitadelOrgId != nil {
		t.ZitadelOrgId = strings.TrimSpace(*change.ZitadelOrgId)
	}
	if change.DefaultAutonomyTier != nil {
		t.DefaultAutonomyTier = *change.DefaultAutonomyTier
	}
	if change.LlmRoutingPolicy != nil {
		t.LlmRoutingPolicy = proto.CloneOf(change.LlmRoutingPolicy)
	}
	if change.AutonomyGovernance != nil {
		t.AutonomyGovernance = proto.CloneOf(change.AutonomyGovernance)
	}
	if change.WhiteLabelConfig != nil {
		t.WhiteLabelConfig = proto.CloneOf(change.WhiteLabelConfig)
	}
	t.Version++
	t.UpdatedAt = timestamppb.Now()
	return t
}
