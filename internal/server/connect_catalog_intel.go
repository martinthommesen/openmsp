package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/rag"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// =============================================================================
// 4. CatalogServiceHandler
// =============================================================================

func (s *ControlPlaneServer) validateBlueprintCEL(rules *v1.BlueprintCelRules) error {
	if rules == nil {
		return nil
	}
	if err := s.State.CEL.ValidateGuardExpr(rules.UiVisibilityExpr); err != nil {
		return fmt.Errorf("invalid ui_visibility_expr: %w", err)
	}
	if err := s.State.CEL.ValidateGuardExpr(rules.TransitionGuardExpr); err != nil {
		return fmt.Errorf("invalid transition_guard_expr: %w", err)
	}
	if err := s.State.CEL.ValidateRouteExpr(rules.TeamRoutingExpr); err != nil {
		return fmt.Errorf("invalid team_routing_expr: %w", err)
	}
	if err := s.State.CEL.ValidatePriorityExpr(rules.PriorityCalcExpr); err != nil {
		return fmt.Errorf("invalid priority_calc_expr: %w", err)
	}
	return nil
}

func (s *ControlPlaneServer) checkPublishProviderBlueprints(ctx context.Context, caller CallerPrincipal, provID string) error {
	if !caller.IsMSP() {
		return connect.NewError(connect.CodePermissionDenied, errors.New("MSP role required"))
	}
	if s.State.Drivers.Authz == drivers.AuthzSpiceDB && s.State.Authz != nil {
		allowed, zed, cErr := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeProviderOrg,
			ResourceID:   provID,
			Permission:   "publish_provider_blueprints",
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  authz.ConsistencyFullyConsistent,
			Now:          time.Now().UTC(),
		})
		if cErr != nil {
			return connect.NewError(connect.CodeUnavailable, cErr)
		}
		s.State.RecordZedToken(zed)
		if !allowed {
			return connect.NewError(connect.CodePermissionDenied, errors.New("provider_org#publish_provider_blueprints (msp_lead) required"))
		}
		return nil
	}
	if caller.Role != "msp_lead" {
		return connect.NewError(connect.CodePermissionDenied, errors.New("msp_lead role (provider_org#publish_provider_blueprints) required"))
	}
	return nil
}

func (s *ControlPlaneServer) ApplyBlueprint(ctx context.Context, req *connect.Request[v1.ApplyBlueprintRequest]) (*connect.Response[v1.ApplyBlueprintResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may publish Layer-1 blueprints; tenant admins use ApplyTenantBlueprintOverride"))
	}
	ownerTenant := ""
	if strings.TrimSpace(req.Msg.OwnerTenantId) != "" {
		ownerTenant = s.State.ResolveTenantIDContext(ctx, req.Msg.OwnerTenantId)
	}
	key := strings.TrimSpace(req.Msg.Key)
	if key == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("blueprint key is required"))
	}
	if _, sErr := blueprint.ParseAndValidateSchemaSpec(req.Msg.JsonSchema); sErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, sErr)
	}
	if _, uErr := blueprint.CanonicalUIFormLayoutJCS(req.Msg.UiFormLayoutJson); uErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, uErr)
	}
	if err := s.validateBlueprintCEL(req.Msg.CelRules); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	provID, rootInfraID := s.State.ProviderIDs()
	verifiedPlatformLead := false
	if ownerTenant != "" {
		if err := s.State.CheckPermissionContext(ctx, caller, ownerTenant, PermAgentExecution, true); err != nil {
			return nil, err
		}
		if req.Msg.BreakGitopsLock {
			if err := s.checkPublishProviderBlueprints(ctx, caller, provID); err != nil {
				return nil, err
			}
			verifiedPlatformLead = true
		}
	} else {
		if err := s.checkPublishProviderBlueprints(ctx, caller, provID); err != nil {
			return nil, err
		}
		verifiedPlatformLead = true
	}

	auditTenant := ownerTenant
	if auditTenant == "" {
		auditTenant = rootInfraID
	}

	return runIdempotent(ctx, s.State, caller, auditTenant, openmspv1connect.CatalogServiceApplyBlueprintProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.ApplyBlueprintResponse, error) {
		gitopsManaged := req.Msg.GitopsManaged
		gitopsSHA256 := strings.ToLower(strings.TrimSpace(req.Msg.GitopsManifestSha256))
		if !req.Msg.GitopsManaged || req.Msg.BreakGitopsLock {
			gitopsManaged = false
			gitopsSHA256 = ""
		}

		bp := &v1.Blueprint{
			ProviderId:              provID,
			OwnerTenantId:           ownerTenant,
			Key:                     key,
			MajorVersion:            req.Msg.MajorVersion,
			MinorVersion:            req.Msg.MinorVersion,
			Kind:                    req.Msg.Kind,
			Status:                  req.Msg.Status,
			Title:                   req.Msg.Title,
			Description:             req.Msg.Description,
			JsonSchema:              req.Msg.JsonSchema,
			UiFormLayoutJson:        req.Msg.UiFormLayoutJson,
			CelRules:                proto.Clone(req.Msg.CelRules).(*v1.BlueprintCelRules),
			FulfillmentWorkflowName: req.Msg.FulfillmentWorkflowName,
			MaxAutonomyTier:         req.Msg.MaxAutonomyTier,
			GitopsSourceRef:         req.Msg.GitopsSourceRef,
			GitopsManaged:           gitopsManaged,
			GitopsManifestSha256:    gitopsSHA256,
			CreatedAt:               timestamppb.Now(),
		}

		blueprint.ApplyDefaults(bp)
		major, minor := bp.MajorVersion, bp.MinorVersion
		bp.Id = blueprint.RevisionID(ownerTenant, key, major, minor)
		computedManifestSHA, hErr := blueprint.ComputeBlueprintProtoManifestSHA256(bp)
		if hErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("canonicalize blueprint manifest: %w", hErr))
		}
		if gitopsManaged {
			if gitopsSHA256 == "" || !strings.EqualFold(gitopsSHA256, computedManifestSHA) {
				return nil, connect.NewError(
					connect.CodeInvalidArgument,
					fmt.Errorf("gitops_manifest_sha256 mismatch: server computed %s, client supplied %q", computedManifestSHA, req.Msg.GitopsManifestSha256),
				)
			}
			bp.GitopsManifestSha256 = computedManifestSHA
		}

		evaluateDriftLock := func(existingVersions []*v1.Blueprint) (bool, error) {
			anyLocked := false
			sameMajorLocked := false
			var maxLockedMajor int32
			for _, ex := range existingVersions {
				if ex == nil {
					continue
				}
				if !ex.GitopsManaged {
					continue
				}
				anyLocked = true
				if ex.MajorVersion > maxLockedMajor {
					maxLockedMajor = ex.MajorVersion
				}
				if ex.MajorVersion == major {
					sameMajorLocked = true
				}
			}
			if !anyLocked {
				return false, nil
			}
			if !req.Msg.GitopsManaged && !req.Msg.BreakGitopsLock {
				return false, connect.NewError(
					connect.CodeFailedPrecondition,
					fmt.Errorf("blueprint %q has an active GitOps drift lock (v%d); apply via 'openmsp blueprint apply' or pass break_gitops_lock = true as msp_lead", key, maxLockedMajor),
				)
			}
			if req.Msg.BreakGitopsLock {
				if !verifiedPlatformLead {
					if pErr := s.checkPublishProviderBlueprints(ctx, caller, provID); pErr != nil {
						return false, pErr
					}
					verifiedPlatformLead = true
				}
				// W30: Only report lock broken for the requested target major_version!
				return sameMajorLocked, nil
			}
			if !sameMajorLocked && major > maxLockedMajor && !verifiedPlatformLead {
				if pErr := s.checkPublishProviderBlueprints(ctx, caller, provID); pErr != nil {
					return false, pErr
				}
				verifiedPlatformLead = true
			}
			return false, nil
		}

		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, auditTenant, true)
			if sErr != nil {
				return nil, sErr
			}
			if ownerTenant == "" && verifiedPlatformLead {
				sess.ScopeMode = "platform_admin"
				sess.AuthorizedTenantIDs = append(sess.AuthorizedTenantIDs, rootInfraID)
			}
			auditAction := "blueprint.applied"
			if req.Msg.BreakGitopsLock {
				auditAction = "blueprint.gitops_lock_broken"
			}
			auditIn := s.State.BuildAuditInput(auditTenant, caller, auditAction, "openmsp://blueprint/"+bp.Key, map[string]any{
				"id":                     bp.Id,
				"key":                    bp.Key,
				"major":                  bp.MajorVersion,
				"minor":                  bp.MinorVersion,
				"gitops_managed":         bp.GitopsManaged,
				"gitops_manifest_sha256": bp.GitopsManifestSha256,
			})
			_, sealed, uErr := s.State.PGStore.ApplyBlueprintAtomicWithAudit(ctx, sess, bp, evaluateDriftLock, &auditIn)
			if uErr != nil {
				if connect.CodeOf(uErr) != connect.CodeUnknown {
					return nil, uErr
				}
				return nil, mapStoreErrorToConnect(uErr)
			}
			var seal *v1.AuditSeal
			if sealed != nil {
				seal = auditEntryToProto(*sealed)
			}
			return &v1.ApplyBlueprintResponse{Blueprint: bp, AuditSeal: seal}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		var existingVersions []*v1.Blueprint
		for _, ex := range s.State.blueprints {
			if ex != nil && ex.ProviderId == provID && ex.OwnerTenantId == ownerTenant && ex.Key == key {
				existingVersions = append(existingVersions, ex)
			}
		}
		brokeLock, lErr := evaluateDriftLock(existingVersions)
		if lErr != nil {
			return nil, lErr
		}
		if err := blueprint.PreparePublication(existingVersions, bp); err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		if brokeLock {
			// Scope break_gitops_lock strictly to matching target major_version!
			for _, ex := range existingVersions {
				if ex.MajorVersion == major {
					ex.GitopsManaged = false
					ex.GitopsManifestSha256 = ""
				}
			}
		}
		s.State.blueprints[bp.Id] = bp
		auditAction := "blueprint.applied"
		if brokeLock {
			auditAction = "blueprint.gitops_lock_broken"
		}
		seal := s.State.appendAuditLocked(auditTenant, caller, auditAction, "openmsp://blueprint/"+bp.Key, map[string]any{
			"id":                     bp.Id,
			"key":                    bp.Key,
			"major":                  bp.MajorVersion,
			"minor":                  bp.MinorVersion,
			"gitops_managed":         bp.GitopsManaged,
			"gitops_manifest_sha256": bp.GitopsManifestSha256,
		})
		return &v1.ApplyBlueprintResponse{Blueprint: proto.Clone(bp).(*v1.Blueprint), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) GetBlueprint(ctx context.Context, req *connect.Request[v1.GetBlueprintRequest]) (*connect.Response[v1.GetBlueprintResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor cannot access service catalog"))
	}
	minZed := ExtractMinZedToken(req.Header())

	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		bp, gErr := s.State.PGStore.GetBlueprint(ctx, sess, req.Msg.BlueprintId)
		if gErr != nil || bp == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("blueprint not found"))
		}
		if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED && !caller.IsMSP() && !(caller.Role == "client_admin" && bp.OwnerTenantId == caller.BoundTenantID) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("blueprint not found"))
		}
		return connect.NewResponse(&v1.GetBlueprintResponse{Blueprint: bp}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	bp, ok := s.State.blueprints[req.Msg.BlueprintId]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("blueprint not found"))
	}
	if bp.OwnerTenantId != "" && !s.State.CanAccessTenantLocked(caller, bp.OwnerTenantId) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("blueprint not found"))
	}
	if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED && !caller.IsMSP() && !(caller.Role == "client_admin" && bp.OwnerTenantId == caller.BoundTenantID) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("blueprint not found"))
	}
	return connect.NewResponse(&v1.GetBlueprintResponse{Blueprint: proto.Clone(bp).(*v1.Blueprint)}), nil
}

func (s *ControlPlaneServer) ListBlueprints(ctx context.Context, req *connect.Request[v1.ListBlueprintsRequest]) (*connect.Response[v1.ListBlueprintsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor cannot access service catalog"))
	}
	minZed := ExtractMinZedToken(req.Header())
	filterTenant := ""
	if strings.TrimSpace(req.Msg.TenantId) != "" {
		filterTenant = s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
		if err := s.State.CheckPermissionContext(ctx, caller, filterTenant, PermReadPortal, false, minZed); err != nil {
			return nil, err
		}
	}

	var out []*v1.Blueprint
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		bps, lErr := s.State.PGStore.ListBlueprints(ctx, sess)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		for _, bp := range bps {
			if req.Msg.Kind != v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED && bp.Kind != req.Msg.Kind {
				continue
			}
			if bp.OwnerTenantId != "" && filterTenant != "" && bp.OwnerTenantId != filterTenant {
				continue
			}
			if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED && !caller.IsMSP() && !(caller.Role == "client_admin" && bp.OwnerTenantId == caller.BoundTenantID) {
				continue
			}
			out = append(out, bp)
		}
	} else {
		s.State.mu.RLock()
		for _, bp := range s.State.blueprints {
			if req.Msg.Kind != v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED && bp.Kind != req.Msg.Kind {
				continue
			}
			if bp.OwnerTenantId != "" {
				if filterTenant != "" && bp.OwnerTenantId != filterTenant {
					continue
				}
				if !s.State.CanAccessTenantLocked(caller, bp.OwnerTenantId) {
					continue
				}
			}
			if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED && !caller.IsMSP() && !(caller.Role == "client_admin" && bp.OwnerTenantId == caller.BoundTenantID) {
				continue
			}
			out = append(out, proto.Clone(bp).(*v1.Blueprint))
		}
		s.State.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	}

	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListBlueprintsResponse{Blueprints: paged, Page: pageResp}), nil
}

func overrideKey(tenantID, bpKey string, major int32) string {
	return fmt.Sprintf("%s|%s|%d", tenantID, bpKey, major)
}

func (s *ControlPlaneServer) findBaseBlueprintLocked(tenantID, bpKey string, major int32) *v1.Blueprint {
	for _, bp := range s.State.blueprints {
		if bp.Key == bpKey && bp.MajorVersion == major && (bp.OwnerTenantId == "" || bp.OwnerTenantId == tenantID) {
			return bp
		}
	}
	return nil
}

func overlayEffectiveBlueprintCEL(base *v1.BlueprintCelRules, ext *v1.BlueprintCelRules) *v1.BlueprintCelRules {
	if ext == nil {
		return base
	}
	var out *v1.BlueprintCelRules
	if base != nil {
		out = proto.Clone(base).(*v1.BlueprintCelRules)
	} else {
		out = &v1.BlueprintCelRules{}
	}
	if p := strings.TrimSpace(ext.PriorityCalcExpr); p != "" {
		out.PriorityCalcExpr = p
	}
	if r := strings.TrimSpace(ext.TeamRoutingExpr); r != "" {
		out.TeamRoutingExpr = r
	}
	if g := strings.TrimSpace(ext.TransitionGuardExpr); g != "" {
		out.TransitionGuardExpr = g
	}
	return out
}

func (s *ControlPlaneServer) ApplyTenantBlueprintOverride(ctx context.Context, req *connect.Request[v1.ApplyTenantBlueprintOverrideRequest]) (*connect.Response[v1.ApplyTenantBlueprintOverrideResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if err := s.validateBlueprintCEL(req.Msg.CelGuardExtensions); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if _, sErr := blueprint.MergeLayer2Schema("", req.Msg.SchemaSubtypePatchJson); sErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, sErr)
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	provID, _ := s.State.ProviderIDs()

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.CatalogServiceApplyTenantBlueprintOverrideProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.ApplyTenantBlueprintOverrideResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			if bps, lErr := s.State.PGStore.ListBlueprints(ctx, sess); lErr == nil {
				var matchedBase *v1.Blueprint
				for _, bp := range bps {
					if bp.Key == req.Msg.BlueprintKey && bp.MajorVersion == req.Msg.CompatibleMajorVersion && (bp.OwnerTenantId == "" || bp.OwnerTenantId == tenantID) {
						if isBetterBlueprintVersion(bp, matchedBase) {
							matchedBase = bp
						}
					}
				}
				if matchedBase != nil {
					if req.Msg.AutonomyCap != nil && *req.Msg.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED && *req.Msg.AutonomyCap > matchedBase.MaxAutonomyTier {
						return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("Layer-2 autonomy_cap cannot exceed Layer-1 max_autonomy_tier"))
					}
					if _, mErr := blueprint.MergeLayer2Schema(matchedBase.JsonSchema, req.Msg.SchemaSubtypePatchJson); mErr != nil {
						return nil, connect.NewError(connect.CodeInvalidArgument, mErr)
					}
				}
			}
			capTier := v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED
			if req.Msg.AutonomyCap != nil {
				capTier = *req.Msg.AutonomyCap
			}
			ov, uErr := s.State.PGStore.UpsertTenantBlueprintOverride(ctx, sess, &v1.TenantBlueprintOverride{
				TenantId:               tenantID,
				ProviderId:             provID,
				BlueprintKey:           req.Msg.BlueprintKey,
				CompatibleMajorVersion: req.Msg.CompatibleMajorVersion,
				SchemaSubtypePatchJson: req.Msg.SchemaSubtypePatchJson,
				CelGuardExtensions:     proto.Clone(req.Msg.CelGuardExtensions).(*v1.BlueprintCelRules),
				AutonomyCap:            capTier,
				Enabled:                req.Msg.Enabled,
			})
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "blueprint.override_applied", "openmsp://blueprint_override/"+ov.Id, map[string]any{"blueprint_key": ov.BlueprintKey, "version": ov.OverrideVersion})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.ApplyTenantBlueprintOverrideResponse{Override: ov, AuditSeal: seal}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		baseBP := s.findBaseBlueprintLocked(tenantID, req.Msg.BlueprintKey, req.Msg.CompatibleMajorVersion)
		if baseBP != nil {
			if req.Msg.AutonomyCap != nil && *req.Msg.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED && *req.Msg.AutonomyCap > baseBP.MaxAutonomyTier {
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("Layer-2 autonomy_cap cannot exceed Layer-1 max_autonomy_tier"))
			}
			if _, mErr := blueprint.MergeLayer2Schema(baseBP.JsonSchema, req.Msg.SchemaSubtypePatchJson); mErr != nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, mErr)
			}
		}
		k := overrideKey(tenantID, req.Msg.BlueprintKey, req.Msg.CompatibleMajorVersion)
		ver := int32(1)
		if existing, ok := s.State.overrides[k]; ok {
			ver = existing.OverrideVersion + 1
		}
		capTier := v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED
		if req.Msg.AutonomyCap != nil {
			capTier = *req.Msg.AutonomyCap
		}
		ov := &v1.TenantBlueprintOverride{
			Id:                     s.State.nextID("bpo"),
			TenantId:               tenantID,
			ProviderId:             provID,
			BlueprintKey:           req.Msg.BlueprintKey,
			CompatibleMajorVersion: req.Msg.CompatibleMajorVersion,
			OverrideVersion:        ver,
			SchemaSubtypePatchJson: req.Msg.SchemaSubtypePatchJson,
			CelGuardExtensions:     proto.Clone(req.Msg.CelGuardExtensions).(*v1.BlueprintCelRules),
			AutonomyCap:            capTier,
			Enabled:                req.Msg.Enabled,
			UpdatedAt:              timestamppb.Now(),
		}
		s.State.overrides[k] = ov
		seal := s.State.appendAuditLocked(tenantID, caller, "blueprint.override_applied", "openmsp://blueprint_override/"+ov.Id, map[string]any{"blueprint_key": ov.BlueprintKey, "version": ov.OverrideVersion})
		return &v1.ApplyTenantBlueprintOverrideResponse{Override: proto.Clone(ov).(*v1.TenantBlueprintOverride), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) GetTenantBlueprintOverride(ctx context.Context, req *connect.Request[v1.GetTenantBlueprintOverrideRequest]) (*connect.Response[v1.GetTenantBlueprintOverrideResponse], error) {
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
		ovs, lErr := s.State.PGStore.ListTenantBlueprintOverrides(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		for _, ov := range ovs {
			if ov.BlueprintKey == req.Msg.BlueprintKey && ov.CompatibleMajorVersion == req.Msg.CompatibleMajorVersion {
				return connect.NewResponse(&v1.GetTenantBlueprintOverrideResponse{Override: ov}), nil
			}
		}
		return nil, connect.NewError(connect.CodeNotFound, errors.New("override not found"))
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	ov, ok := s.State.overrides[overrideKey(tenantID, req.Msg.BlueprintKey, req.Msg.CompatibleMajorVersion)]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("override not found"))
	}
	return connect.NewResponse(&v1.GetTenantBlueprintOverrideResponse{Override: proto.Clone(ov).(*v1.TenantBlueprintOverride)}), nil
}

func (s *ControlPlaneServer) ListTenantBlueprintOverrides(ctx context.Context, req *connect.Request[v1.ListTenantBlueprintOverridesRequest]) (*connect.Response[v1.ListTenantBlueprintOverridesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var out []*v1.TenantBlueprintOverride
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		out, lErr = s.State.PGStore.ListTenantBlueprintOverrides(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		for _, ov := range s.State.overrides {
			if ov.TenantId == tenantID {
				out = append(out, proto.Clone(ov).(*v1.TenantBlueprintOverride))
			}
		}
		s.State.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	}
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListTenantBlueprintOverridesResponse{Overrides: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) DeleteTenantBlueprintOverride(ctx context.Context, req *connect.Request[v1.DeleteTenantBlueprintOverrideRequest]) (*connect.Response[v1.DeleteTenantBlueprintOverrideResponse], error) {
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
		if dErr := s.State.PGStore.DeleteTenantBlueprintOverride(ctx, sess, tenantID, req.Msg.BlueprintKey, req.Msg.CompatibleMajorVersion); dErr != nil {
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "blueprint.override_deleted", "openmsp://blueprint_override/"+req.Msg.BlueprintKey, map[string]any{"key": req.Msg.BlueprintKey})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteTenantBlueprintOverrideResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	delete(s.State.overrides, overrideKey(tenantID, req.Msg.BlueprintKey, req.Msg.CompatibleMajorVersion))
	seal := s.State.appendAuditLocked(tenantID, caller, "blueprint.override_deleted", "openmsp://blueprint_override/"+req.Msg.BlueprintKey, map[string]any{"key": req.Msg.BlueprintKey})
	return connect.NewResponse(&v1.DeleteTenantBlueprintOverrideResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ResolveEffectiveCatalog(ctx context.Context, req *connect.Request[v1.ResolveEffectiveCatalogRequest]) (*connect.Response[v1.ResolveEffectiveCatalogResponse], error) {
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

	var sess postgres.SessionContext
	if s.State.PGStore != nil {
		sess, err = s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed)
		if err != nil {
			return nil, err
		}
	} else {
		s.State.mu.RLock()
		defer s.State.mu.RUnlock()
	}
	catalog, err := s.creationCatalog(ctx, sess, tenantID)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	bindings, err := s.orderBindings(ctx, sess, tenantID)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	out := make([]*v1.Blueprint, 0, len(catalog.byID))
	for _, bp := range catalog.byID {
		if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED {
			continue
		}
		eff := proto.Clone(bp).(*v1.Blueprint)
		if ov := catalog.overrides[overrideKey(tenantID, bp.Key, bp.MajorVersion)]; ov != nil {
			if ov.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED && ov.AutonomyCap < eff.MaxAutonomyTier {
				eff.MaxAutonomyTier = ov.AutonomyCap
			}
			merged, err := blueprint.MergeLayer2SchemaJSON(eff.JsonSchema, ov.SchemaSubtypePatchJson)
			if err != nil {
				return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("invalid catalog override for %s: %w", bp.Key, err))
			}
			eff.JsonSchema = merged
			eff.CelRules = overlayEffectiveBlueprintCEL(eff.CelRules, ov.CelGuardExtensions)
		}
		if bp.Kind == v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC {
			if _, planErr := planOrder(tenantID, bp, bindings, s.State.Drivers.K8sConnectorEnabled); planErr != nil {
				eff.OrderUnavailableReason = planErr.Error()
			}
		}
		out = append(out, eff)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key == out[j].Key {
			return isBetterBlueprintVersion(out[i], out[j])
		}
		return out[i].Key < out[j].Key
	})
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ResolveEffectiveCatalogResponse{
		EffectiveCatalogSpecs: paged,
		Page:                  pageResp,
		Consistency:           s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) UpsertBusinessCalendar(ctx context.Context, req *connect.Request[v1.UpsertBusinessCalendarRequest]) (*connect.Response[v1.UpsertBusinessCalendarResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	if _, vErr := sla.ParseCalendar(req.Msg.IanaTimezone, req.Msg.WeeklyWindowsJson, req.Msg.HolidayIsoDates); vErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, vErr)
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.CatalogServiceUpsertBusinessCalendarProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.UpsertBusinessCalendarResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			cal, uErr := s.State.PGStore.UpsertBusinessCalendar(ctx, sess, &v1.BusinessCalendar{
				TenantId:          tenantID,
				Name:              req.Msg.Name,
				IanaTimezone:      req.Msg.IanaTimezone,
				WeeklyWindowsJson: req.Msg.WeeklyWindowsJson,
				HolidayIsoDates:   append([]string(nil), req.Msg.HolidayIsoDates...),
			})
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "calendar.upserted", "openmsp://calendar/"+cal.Id, map[string]any{"name": cal.Name})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpsertBusinessCalendarResponse{Calendar: cal, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		cal := &v1.BusinessCalendar{
			Id:                s.State.nextID("cal"),
			TenantId:          tenantID,
			Name:              req.Msg.Name,
			IanaTimezone:      req.Msg.IanaTimezone,
			WeeklyWindowsJson: req.Msg.WeeklyWindowsJson,
			HolidayIsoDates:   append([]string(nil), req.Msg.HolidayIsoDates...),
		}
		s.State.calendars[tenantID] = append(s.State.calendars[tenantID], cal)
		seal := s.State.appendAuditLocked(tenantID, caller, "calendar.upserted", "openmsp://calendar/"+cal.Id, map[string]any{"name": cal.Name})
		return &v1.UpsertBusinessCalendarResponse{Calendar: proto.Clone(cal).(*v1.BusinessCalendar), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListBusinessCalendars(ctx context.Context, req *connect.Request[v1.ListBusinessCalendarsRequest]) (*connect.Response[v1.ListBusinessCalendarsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var cals []*v1.BusinessCalendar
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		cals, lErr = s.State.PGStore.ListBusinessCalendars(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		cals = CloneSlice(s.State.calendars[tenantID])
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(cals, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListBusinessCalendarsResponse{Calendars: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) DeleteBusinessCalendar(ctx context.Context, req *connect.Request[v1.DeleteBusinessCalendarRequest]) (*connect.Response[v1.DeleteBusinessCalendarResponse], error) {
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
		if dErr := s.State.PGStore.DeleteBusinessCalendar(ctx, sess, tenantID, req.Msg.CalendarId); dErr != nil {
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "calendar.deleted", "openmsp://calendar/"+req.Msg.CalendarId, map[string]any{"id": req.Msg.CalendarId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteBusinessCalendarResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	var kept []*v1.BusinessCalendar
	for _, c := range s.State.calendars[tenantID] {
		if c.Id != req.Msg.CalendarId {
			kept = append(kept, c)
		}
	}
	s.State.calendars[tenantID] = kept
	seal := s.State.appendAuditLocked(tenantID, caller, "calendar.deleted", "openmsp://calendar/"+req.Msg.CalendarId, map[string]any{"id": req.Msg.CalendarId})
	return connect.NewResponse(&v1.DeleteBusinessCalendarResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertSlaPolicy(ctx context.Context, req *connect.Request[v1.UpsertSlaPolicyRequest]) (*connect.Response[v1.UpsertSlaPolicyResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.CatalogServiceUpsertSlaPolicyProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.UpsertSlaPolicyResponse, error) {
		pol := &v1.SlaPolicy{
			Id:                    id.NewV7(),
			TenantId:              tenantID,
			CalendarId:            req.Msg.CalendarId,
			Name:                  req.Msg.Name,
			TierCode:              req.Msg.TierCode,
			ValidFrom:             req.Msg.ValidFrom,
			ValidUntil:            req.Msg.ValidUntil,
			TargetRules:           CloneSlice(req.Msg.TargetRules),
			PauseOnStates:         append([]string(nil), req.Msg.PauseOnStates...),
			BreachRoutingSpecJson: req.Msg.BreachRoutingSpecJson,
			Version:               1,
		}
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			if uErr := s.State.PGStore.UpsertSlaPolicy(ctx, sess, pol); uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "sla_policy.upserted", "openmsp://sla/"+pol.Id, map[string]any{"tier": pol.TierCode})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpsertSlaPolicyResponse{SlaPolicy: pol, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		s.State.slaPolicies[tenantID] = append(s.State.slaPolicies[tenantID], pol)
		seal := s.State.appendAuditLocked(tenantID, caller, "sla_policy.upserted", "openmsp://sla/"+pol.Id, map[string]any{"tier": pol.TierCode})
		return &v1.UpsertSlaPolicyResponse{SlaPolicy: proto.Clone(pol).(*v1.SlaPolicy), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) GetSlaPolicy(ctx context.Context, req *connect.Request[v1.GetSlaPolicyRequest]) (*connect.Response[v1.GetSlaPolicyResponse], error) {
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
		pols, lErr := s.State.PGStore.ListSlaPolicies(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		for _, p := range pols {
			if p.Id == req.Msg.SlaPolicyId {
				return connect.NewResponse(&v1.GetSlaPolicyResponse{SlaPolicy: p}), nil
			}
		}
		return nil, connect.NewError(connect.CodeNotFound, errors.New("sla policy not found"))
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	for _, p := range s.State.slaPolicies[tenantID] {
		if p.Id == req.Msg.SlaPolicyId {
			return connect.NewResponse(&v1.GetSlaPolicyResponse{SlaPolicy: proto.Clone(p).(*v1.SlaPolicy)}), nil
		}
	}
	return nil, connect.NewError(connect.CodeNotFound, errors.New("sla policy not found"))
}

func (s *ControlPlaneServer) ListSlaPolicies(ctx context.Context, req *connect.Request[v1.ListSlaPoliciesRequest]) (*connect.Response[v1.ListSlaPoliciesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var pols []*v1.SlaPolicy
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		pols, lErr = s.State.PGStore.ListSlaPolicies(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		pols = CloneSlice(s.State.slaPolicies[tenantID])
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(pols, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListSlaPoliciesResponse{SlaPolicies: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) DeleteSlaPolicy(ctx context.Context, req *connect.Request[v1.DeleteSlaPolicyRequest]) (*connect.Response[v1.DeleteSlaPolicyResponse], error) {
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
		if dErr := s.State.PGStore.DeleteSlaPolicy(ctx, sess, tenantID, req.Msg.SlaPolicyId); dErr != nil {
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "sla_policy.deleted", "openmsp://sla/"+req.Msg.SlaPolicyId, map[string]any{"id": req.Msg.SlaPolicyId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteSlaPolicyResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	var kept []*v1.SlaPolicy
	for _, p := range s.State.slaPolicies[tenantID] {
		if p.Id != req.Msg.SlaPolicyId {
			kept = append(kept, p)
		}
	}
	s.State.slaPolicies[tenantID] = kept
	seal := s.State.appendAuditLocked(tenantID, caller, "sla_policy.deleted", "openmsp://sla/"+req.Msg.SlaPolicyId, map[string]any{"id": req.Msg.SlaPolicyId})
	return connect.NewResponse(&v1.DeleteSlaPolicyResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertMaintenanceWindow(ctx context.Context, req *connect.Request[v1.UpsertMaintenanceWindowRequest]) (*connect.Response[v1.UpsertMaintenanceWindowResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.CatalogServiceUpsertMaintenanceWindowProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.UpsertMaintenanceWindowResponse, error) {
		mwID := id.NewV7()
		if req.Msg.MaintenanceWindowId != nil && *req.Msg.MaintenanceWindowId != "" {
			mwID = *req.Msg.MaintenanceWindowId
		}
		mw := &v1.MaintenanceWindow{
			Id:                   mwID,
			TenantId:             tenantID,
			Title:                req.Msg.Title,
			WindowKind:           req.Msg.WindowKind,
			AffectedSidUris:      append([]string(nil), req.Msg.AffectedSidUris...),
			StartsAt:             req.Msg.StartsAt,
			EndsAt:               req.Msg.EndsAt,
			IcalRrule:            req.Msg.IcalRrule,
			CreatedByPseudonymId: caller.SubjectID,
		}
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			stored, uErr := s.State.PGStore.UpsertMaintenanceWindow(ctx, sess, mw)
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "maintenance_window.upserted", "openmsp://maint/"+stored.Id, map[string]any{"kind": stored.WindowKind})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpsertMaintenanceWindowResponse{MaintenanceWindow: stored, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		list := s.State.maintWindows[tenantID]
		replaced := false
		for i, existing := range list {
			if existing.Id == mwID {
				list[i] = mw
				replaced = true
				break
			}
		}
		if !replaced {
			list = append(list, mw)
		}
		s.State.maintWindows[tenantID] = list
		seal := s.State.appendAuditLocked(tenantID, caller, "maintenance_window.upserted", "openmsp://maint/"+mw.Id, map[string]any{"kind": mw.WindowKind})
		return &v1.UpsertMaintenanceWindowResponse{MaintenanceWindow: proto.Clone(mw).(*v1.MaintenanceWindow), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListMaintenanceWindows(ctx context.Context, req *connect.Request[v1.ListMaintenanceWindowsRequest]) (*connect.Response[v1.ListMaintenanceWindowsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var wins []*v1.MaintenanceWindow
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		wins, lErr = s.State.PGStore.ListMaintenanceWindows(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		wins = CloneSlice(s.State.maintWindows[tenantID])
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(wins, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListMaintenanceWindowsResponse{Windows: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) DeleteMaintenanceWindow(ctx context.Context, req *connect.Request[v1.DeleteMaintenanceWindowRequest]) (*connect.Response[v1.DeleteMaintenanceWindowResponse], error) {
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
		if dErr := s.State.PGStore.DeleteMaintenanceWindow(ctx, sess, tenantID, req.Msg.MaintenanceWindowId); dErr != nil {
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "maintenance_window.deleted", "openmsp://maint/"+req.Msg.MaintenanceWindowId, map[string]any{"id": req.Msg.MaintenanceWindowId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteMaintenanceWindowResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	var kept []*v1.MaintenanceWindow
	for _, w := range s.State.maintWindows[tenantID] {
		if w.Id != req.Msg.MaintenanceWindowId {
			kept = append(kept, w)
		}
	}
	s.State.maintWindows[tenantID] = kept
	seal := s.State.appendAuditLocked(tenantID, caller, "maintenance_window.deleted", "openmsp://maint/"+req.Msg.MaintenanceWindowId, map[string]any{"id": req.Msg.MaintenanceWindowId})
	return connect.NewResponse(&v1.DeleteMaintenanceWindowResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertKnowledgeEntry(ctx context.Context, req *connect.Request[v1.UpsertKnowledgeEntryRequest]) (*connect.Response[v1.UpsertKnowledgeEntryResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	vis := req.Msg.Visibility
	if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		vis = v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
	}
	if !CanWriteVisibility(caller, vis) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller cannot write knowledge entries at requested visibility tier"))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	provID, _ := s.State.ProviderIDs()

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.CatalogServiceUpsertKnowledgeEntryProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.UpsertKnowledgeEntryResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			keID := id.NewV7()
			ver := int64(1)
			if req.Msg.KnowledgeEntryId != nil && *req.Msg.KnowledgeEntryId != "" {
				targetID := *req.Msg.KnowledgeEntryId
				if existing, gErr := s.State.PGStore.GetKnowledgeEntry(ctx, sess, targetID); gErr == nil && existing != nil {
					if existing.TenantId != tenantID || !CanViewVisibility(caller, existing.Visibility) {
						return nil, connect.NewError(connect.CodeNotFound, errors.New("knowledge entry not found"))
					}
					if !CanWriteVisibility(caller, existing.Visibility) {
						return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller cannot overwrite knowledge entry at its existing visibility tier"))
					}
					if req.Msg.ExpectedVersion != nil && *req.Msg.ExpectedVersion > 0 && *req.Msg.ExpectedVersion != existing.Version {
						return nil, connect.NewError(connect.CodeAborted, fmt.Errorf("knowledge entry version conflict (current=%d expected=%d)", existing.Version, *req.Msg.ExpectedVersion))
					}
					ver = existing.Version + 1
				}
				keID = targetID
			}
			tokenizedTitle := s.State.TokenizeTextContext(ctx, sess, tenantID, req.Msg.Title)
			tokenizedBody := s.State.TokenizeTextContext(ctx, sess, tenantID, req.Msg.BodyMarkdown)
			var vecLit string
			refSubjects := rag.ExtractReferencedSubjects(tokenizedTitle + "\n" + tokenizedBody)
			if s.State.Embedder != nil {
				if vec, refs, embErr := s.State.Embedder.EmbedSanitized(ctx, tokenizedTitle, tokenizedBody); embErr == nil && len(vec) == rag.EmbeddingDimensions {
					refSubjects = refs
					vecLit, _ = rag.FormatPgVectorLiteral(vec)
				}
			}
			stored, uErr := s.State.PGStore.UpsertKnowledgeEntryWithEmbedding(ctx, sess, &v1.KnowledgeEntry{
				Id:                    keID,
				ProviderId:            provID,
				TenantId:              tenantID,
				EntryKind:             req.Msg.EntryKind,
				Visibility:            vis,
				Title:                 tokenizedTitle,
				BodyTokenizedMarkdown: tokenizedBody,
				SourceWorkItemId:      req.Msg.SourceWorkItemId,
				RelatedCfsUris:        append([]string(nil), req.Msg.RelatedCfsUris...),
				Version:               ver,
			}, vecLit, refSubjects)
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "knowledge.upserted", "openmsp://kb/"+stored.Id, map[string]any{"title": stored.Title, "version": stored.Version})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpsertKnowledgeEntryResponse{Entry: stored, AuditSeal: seal}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		keID := s.State.nextID("kb")
		ver := int64(1)
		if req.Msg.KnowledgeEntryId != nil && *req.Msg.KnowledgeEntryId != "" {
			targetID := *req.Msg.KnowledgeEntryId
			if existing, exists := s.State.knowledge[targetID]; exists {
				if existing.TenantId != tenantID || !CanViewVisibility(caller, existing.Visibility) {
					return nil, connect.NewError(connect.CodeNotFound, errors.New("knowledge entry not found"))
				}
				if !CanWriteVisibility(caller, existing.Visibility) {
					return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller cannot overwrite knowledge entry at its existing visibility tier"))
				}
				if req.Msg.ExpectedVersion != nil && *req.Msg.ExpectedVersion > 0 && *req.Msg.ExpectedVersion != existing.Version {
					return nil, connect.NewError(connect.CodeAborted, fmt.Errorf("knowledge entry version conflict (current=%d expected=%d)", existing.Version, *req.Msg.ExpectedVersion))
				}
				ver = existing.Version + 1
			}
			keID = targetID
		}
		tokenizedTitle := s.State.tokenizeTextLocked(tenantID, req.Msg.Title)
		tokenizedBody := s.State.tokenizeTextLocked(tenantID, req.Msg.BodyMarkdown)
		ke := &v1.KnowledgeEntry{
			Id:                    keID,
			ProviderId:            provID,
			TenantId:              tenantID,
			EntryKind:             postgres.NormalizeKnowledgeEntryKind(req.Msg.EntryKind),
			Visibility:            vis,
			Title:                 tokenizedTitle,
			BodyTokenizedMarkdown: tokenizedBody,
			SourceWorkItemId:      req.Msg.SourceWorkItemId,
			RelatedCfsUris:        append([]string(nil), req.Msg.RelatedCfsUris...),
			Version:               ver,
			UpdatedAt:             timestamppb.Now(),
		}
		s.State.knowledge[keID] = ke
		delete(s.State.knowledgeEmbeddings, keID)
		if s.State.Embedder != nil {
			if vec, _, embErr := s.State.Embedder.EmbedSanitized(ctx, ke.Title, ke.BodyTokenizedMarkdown); embErr == nil && len(vec) == rag.EmbeddingDimensions {
				s.State.knowledgeEmbeddings[keID] = vec
			}
		}
		seal := s.State.appendAuditLocked(tenantID, caller, "knowledge.upserted", "openmsp://kb/"+ke.Id, map[string]any{"title": ke.Title, "version": ver})
		return &v1.UpsertKnowledgeEntryResponse{Entry: proto.Clone(ke).(*v1.KnowledgeEntry), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) GetKnowledgeEntry(ctx context.Context, req *connect.Request[v1.GetKnowledgeEntryRequest]) (*connect.Response[v1.GetKnowledgeEntryResponse], error) {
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
		ke, gErr := s.State.PGStore.GetKnowledgeEntry(ctx, sess, req.Msg.KnowledgeEntryId)
		if gErr != nil || ke == nil || (ke.TenantId != "" && ke.TenantId != tenantID) || !CanViewVisibility(caller, ke.Visibility) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("knowledge entry not found"))
		}
		return connect.NewResponse(&v1.GetKnowledgeEntryResponse{Entry: ke}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	ke, ok := s.State.knowledge[req.Msg.KnowledgeEntryId]
	if !ok || (ke.TenantId != "" && ke.TenantId != tenantID) || !CanViewVisibility(caller, ke.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("knowledge entry not found"))
	}
	return connect.NewResponse(&v1.GetKnowledgeEntryResponse{Entry: proto.Clone(ke).(*v1.KnowledgeEntry)}), nil
}

func (s *ControlPlaneServer) PromoteKnowledgeEntry(ctx context.Context, req *connect.Request[v1.PromoteKnowledgeEntryRequest]) (*connect.Response[v1.PromoteKnowledgeEntryResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may promote shared runbooks"))
	}
	if strings.TrimSpace(req.Msg.SanitizedBodyMarkdown) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("sanitized_body_markdown is required when promoting a shared runbook"))
	}
	provID, rootInfraID := s.State.ProviderIDs()
	idemTenant := rootInfraID
	if strings.TrimSpace(req.Msg.SourceTenantId) != "" {
		idemTenant = s.State.ResolveTenantIDContext(ctx, req.Msg.SourceTenantId)
	}

	return runIdempotent(ctx, s.State, caller, idemTenant, openmspv1connect.CatalogServicePromoteKnowledgeEntryProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.PromoteKnowledgeEntryResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", true)
			if sErr != nil {
				return nil, sErr
			}
			src, gErr := s.State.PGStore.GetKnowledgeEntry(ctx, sess, req.Msg.KnowledgeEntryId)
			if gErr != nil || src == nil || (req.Msg.SourceTenantId != "" && src.TenantId != s.State.ResolveTenantIDContext(ctx, req.Msg.SourceTenantId)) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("source entry not found"))
			}
			if src.TenantId != "" {
				if err := s.State.CheckPermissionContext(ctx, caller, src.TenantId, PermReadOperational, true); err != nil {
					return nil, err
				}
			}
			if req.Msg.ExpectedSourceVersion != nil && *req.Msg.ExpectedSourceVersion > 0 && *req.Msg.ExpectedSourceVersion != src.Version {
				return nil, connect.NewError(connect.CodeAborted, fmt.Errorf("source knowledge entry version conflict (current=%d expected=%d)", src.Version, *req.Msg.ExpectedSourceVersion))
			}
			auditTenant := src.TenantId
			if auditTenant == "" {
				auditTenant = rootInfraID
			}
			writeSess := sess
			writeSess.ScopeMode = "platform_admin"
			writeSess.WriteTenantID = auditTenant
			writeSess.AuthorizedTenantIDs = append(writeSess.AuthorizedTenantIDs, auditTenant)

			cleanTitle := ScrubAllPIITokensForSharedPromotion(s.State.TokenizeTextContext(ctx, writeSess, auditTenant, src.Title))
			cleanBody := ScrubAllPIITokensForSharedPromotion(s.State.TokenizeTextContext(ctx, writeSess, auditTenant, req.Msg.SanitizedBodyMarkdown))

			var vecLit string
			if s.State.Embedder != nil {
				if vec, _, embErr := s.State.Embedder.EmbedSanitized(ctx, cleanTitle, cleanBody); embErr == nil && len(vec) == rag.EmbeddingDimensions {
					vecLit, _ = rag.FormatPgVectorLiteral(vec)
				}
			}
			shared, uErr := s.State.PGStore.UpsertKnowledgeEntryWithEmbedding(ctx, writeSess, &v1.KnowledgeEntry{
				Id:                    id.NewV7(),
				ProviderId:            provID,
				TenantId:              "",
				EntryKind:             "provider_shared_runbook",
				Visibility:            v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
				Title:                 cleanTitle,
				BodyTokenizedMarkdown: cleanBody,
				Version:               1,
			}, vecLit, []string{})
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, writeSess, auditTenant, caller, "knowledge.promoted", "openmsp://kb/"+shared.Id, map[string]any{"from_id": src.Id, "source_version": src.Version})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.PromoteKnowledgeEntryResponse{ProviderEntry: shared, AuditSeal: seal}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		src, ok := s.State.knowledge[req.Msg.KnowledgeEntryId]
		if !ok || (req.Msg.SourceTenantId != "" && src.TenantId != s.State.ResolveTenantIDContext(ctx, req.Msg.SourceTenantId)) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("source entry not found"))
		}
		if src.TenantId != "" {
			if err := s.State.CheckPermissionLocked(caller, src.TenantId, PermReadOperational); err != nil {
				return nil, err
			}
		}
		if req.Msg.ExpectedSourceVersion != nil && *req.Msg.ExpectedSourceVersion > 0 && *req.Msg.ExpectedSourceVersion != src.Version {
			return nil, connect.NewError(connect.CodeAborted, fmt.Errorf("source knowledge entry version conflict (current=%d expected=%d)", src.Version, *req.Msg.ExpectedSourceVersion))
		}
		auditTenant := src.TenantId
		if auditTenant == "" {
			auditTenant = rootInfraID
		}
		cleanTitle := ScrubAllPIITokensForSharedPromotion(s.State.tokenizeTextLocked(auditTenant, src.Title))
		cleanBody := ScrubAllPIITokensForSharedPromotion(s.State.tokenizeTextLocked(auditTenant, req.Msg.SanitizedBodyMarkdown))
		newID := s.State.nextID("kb-shared")
		shared := &v1.KnowledgeEntry{
			Id:                    newID,
			ProviderId:            provID,
			TenantId:              "",
			EntryKind:             "provider_shared_runbook",
			Visibility:            v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
			Title:                 cleanTitle,
			BodyTokenizedMarkdown: cleanBody,
			Version:               1,
			UpdatedAt:             timestamppb.Now(),
		}
		s.State.knowledge[newID] = shared
		if s.State.Embedder != nil {
			if vec, _, embErr := s.State.Embedder.EmbedSanitized(ctx, shared.Title, shared.BodyTokenizedMarkdown); embErr == nil && len(vec) == rag.EmbeddingDimensions {
				s.State.knowledgeEmbeddings[newID] = vec
			}
		}
		seal := s.State.appendAuditLocked(auditTenant, caller, "knowledge.promoted", "openmsp://kb/"+newID, map[string]any{"from_id": src.Id, "source_version": src.Version})
		return &v1.PromoteKnowledgeEntryResponse{ProviderEntry: proto.Clone(shared).(*v1.KnowledgeEntry), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) DeleteKnowledgeEntry(ctx context.Context, req *connect.Request[v1.DeleteKnowledgeEntryRequest]) (*connect.Response[v1.DeleteKnowledgeEntryResponse], error) {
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
		ke, gErr := s.State.PGStore.GetKnowledgeEntry(ctx, sess, req.Msg.KnowledgeEntryId)
		if gErr != nil || ke == nil || ke.TenantId != tenantID || !CanViewVisibility(caller, ke.Visibility) {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("knowledge entry not found"))
		}
		if !CanWriteVisibility(caller, ke.Visibility) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller cannot delete knowledge entry at its visibility tier"))
		}
		delSess := sess
		if caller.Role == "client_admin" {
			delSess.ScopeMode = "triage_operator"
		}
		if dErr := s.State.PGStore.DeleteKnowledgeEntry(ctx, delSess, tenantID, req.Msg.KnowledgeEntryId); dErr != nil {
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "knowledge.deleted", "openmsp://kb/"+req.Msg.KnowledgeEntryId, map[string]any{"id": req.Msg.KnowledgeEntryId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteKnowledgeEntryResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	ke, ok := s.State.knowledge[req.Msg.KnowledgeEntryId]
	if !ok || ke.TenantId != tenantID || !CanViewVisibility(caller, ke.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("knowledge entry not found"))
	}
	if !CanWriteVisibility(caller, ke.Visibility) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller cannot delete knowledge entry at its visibility tier"))
	}
	delete(s.State.knowledge, req.Msg.KnowledgeEntryId)
	delete(s.State.knowledgeEmbeddings, req.Msg.KnowledgeEntryId)
	seal := s.State.appendAuditLocked(tenantID, caller, "knowledge.deleted", "openmsp://kb/"+req.Msg.KnowledgeEntryId, map[string]any{"id": req.Msg.KnowledgeEntryId})
	return connect.NewResponse(&v1.DeleteKnowledgeEntryResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) SearchKnowledgeEntries(ctx context.Context, req *connect.Request[v1.SearchKnowledgeEntriesRequest]) (*connect.Response[v1.SearchKnowledgeEntriesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadPortal, false, minZed); err != nil {
		return nil, err
	}
	rawQuery := strings.TrimSpace(req.Msg.QueryText)
	limit := int(req.Msg.TopK)
	if limit <= 0 || limit > 50 {
		limit = 20
	}

	var queryVec []float32
	var queryVecLit string
	if rawQuery != "" && s.State.Embedder != nil {
		if vec, embErr := s.State.Embedder.EmbedQuery(ctx, rawQuery); embErr == nil && len(vec) == rag.EmbeddingDimensions {
			queryVec = vec
			queryVecLit, _ = rag.FormatPgVectorLiteral(vec)
		}
	}

	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		results, lErr := s.State.PGStore.SearchKnowledgeEntriesHybridRRF(ctx, sess, tenantID, rawQuery, queryVecLit, AllowedSQLVisibilities(caller), limit)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		var filtered []*v1.KnowledgeEntrySummary
		for _, r := range results {
			if CanViewVisibility(caller, r.Visibility) {
				filtered = append(filtered, r)
			}
		}
		return connect.NewResponse(&v1.SearchKnowledgeEntriesResponse{Results: filtered}), nil
	}

	s.State.mu.RLock()
	entries := make([]*v1.KnowledgeEntry, 0, len(s.State.knowledge))
	embCopy := make(map[string][]float32, len(s.State.knowledgeEmbeddings))
	for _, ke := range s.State.knowledge {
		entries = append(entries, proto.Clone(ke).(*v1.KnowledgeEntry))
	}
	for k, v := range s.State.knowledgeEmbeddings {
		embCopy[k] = v
	}
	s.State.mu.RUnlock()

	ranked := rankMemoryKnowledgeEntriesHybridRRF(entries, embCopy, caller, tenantID, rawQuery, queryVec)
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	return connect.NewResponse(&v1.SearchKnowledgeEntriesResponse{Results: ranked}), nil
}

func (s *ControlPlaneServer) resolvePublishedTenantBlueprints(ctx context.Context, caller CallerPrincipal, tenantID, minZed string) ([]*v1.Blueprint, error) {
	var all []*v1.Blueprint
	disabledKeys := make(map[string]bool)
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		bps, lErr := s.State.PGStore.ListBlueprints(ctx, sess)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		if ovs, oErr := s.State.PGStore.ListTenantBlueprintOverrides(ctx, sess, tenantID); oErr == nil {
			for _, ov := range ovs {
				if ov != nil && !ov.Enabled {
					disabledKeys[fmt.Sprintf("%s|%d", ov.BlueprintKey, ov.CompatibleMajorVersion)] = true
				}
			}
		}
		all = bps
	} else {
		s.State.mu.RLock()
		for _, bp := range s.State.blueprints {
			if bp != nil {
				all = append(all, proto.Clone(bp).(*v1.Blueprint))
			}
		}
		for _, ov := range s.State.overrides {
			if ov != nil && ov.TenantId == tenantID && !ov.Enabled {
				disabledKeys[fmt.Sprintf("%s|%d", ov.BlueprintKey, ov.CompatibleMajorVersion)] = true
			}
		}
		s.State.mu.RUnlock()
	}

	// Keep strictly PUBLISHED blueprints scoped to this tenant (or provider-global), preferring
	// tenant-owned specs and highest (MajorVersion, MinorVersion) per key, excluding disabled overrides.
	bestByKey := make(map[string]*v1.Blueprint)
	for _, bp := range all {
		if bp == nil || bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED {
			continue
		}
		if bp.OwnerTenantId != "" && bp.OwnerTenantId != tenantID {
			continue
		}
		if disabledKeys[fmt.Sprintf("%s|%d", bp.Key, bp.MajorVersion)] {
			continue
		}
		cur := bestByKey[bp.Key]
		if cur == nil ||
			(bp.OwnerTenantId == tenantID && cur.OwnerTenantId != tenantID) ||
			(bp.OwnerTenantId == cur.OwnerTenantId && isBetterBlueprintVersion(bp, cur)) {
			bestByKey[bp.Key] = bp
		}
	}
	out := make([]*v1.Blueprint, 0, len(bestByKey))
	for _, bp := range bestByKey {
		out = append(out, bp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func matchPublishedBlueprintByKeyOrTerms(published []*v1.Blueprint, preferredKey string, terms []string, kindFilter v1.BlueprintKind) *v1.Blueprint {
	for _, bp := range published {
		if bp.Key == preferredKey && (kindFilter == v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED || bp.Kind == kindFilter) {
			return bp
		}
	}
	for _, bp := range published {
		if kindFilter != v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED && bp.Kind != kindFilter {
			continue
		}
		hay := strings.ToLower(bp.Key + " " + bp.Title + " " + bp.Description)
		for _, term := range terms {
			if strings.Contains(hay, term) {
				return bp
			}
		}
	}
	return nil
}

func (s *ControlPlaneServer) RouteConversationalIntent(ctx context.Context, req *connect.Request[v1.RouteConversationalIntentRequest]) (*connect.Response[v1.RouteConversationalIntentResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadPortal, false, minZed); err != nil {
		return nil, err
	}
	published, pErr := s.resolvePublishedTenantBlueprints(ctx, caller, tenantID, minZed)
	if pErr != nil {
		return nil, pErr
	}

	utterance := strings.ToLower(strings.TrimSpace(req.Msg.UserUtterance))
	if strings.Contains(utterance, "namespace") || strings.Contains(utterance, "k8s") || strings.Contains(utterance, "kubernetes") {
		bp := matchPublishedBlueprintByKeyOrTerms(published, "k8s.namespace.provision", []string{"namespace", "kubernetes", "k8s"}, v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC)
		if bp != nil {
			prefill := map[string]any{}
			if strings.Contains(utterance, "prod") {
				prefill["environment"] = "production"
			} else if strings.Contains(utterance, "stag") {
				prefill["environment"] = "staging"
			}
			prefillRaw, _ := json.Marshal(prefill)
			return connect.NewResponse(&v1.RouteConversationalIntentResponse{
				RecommendedBlueprintId:  bp.Id,
				RecommendedWorkItemKind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
				PrefilledFieldsJson:     string(prefillRaw),
				AssistantReplyMd:        fmt.Sprintf("Matched **%s** (`%s@v%d.%d`) from your published catalog.", bp.Title, bp.Key, bp.MajorVersion, bp.MinorVersion),
			}), nil
		}
		return connect.NewResponse(&v1.RouteConversationalIntentResponse{
			RecommendedBlueprintId:  "",
			RecommendedWorkItemKind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
			PrefilledFieldsJson:     "{}",
			AssistantReplyMd:        "No published Kubernetes namespace catalog specification is currently active for this tenant; routing as a standard Trouble Ticket.",
		}), nil
	}

	if strings.Contains(utterance, "role") || strings.Contains(utterance, "access") || strings.Contains(utterance, "permission") {
		bp := matchPublishedBlueprintByKeyOrTerms(published, "iam.zitadel.jit-group", []string{"zitadel", "jit", "role", "access"}, v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC)
		if bp != nil {
			return connect.NewResponse(&v1.RouteConversationalIntentResponse{
				RecommendedBlueprintId:  bp.Id,
				RecommendedWorkItemKind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
				PrefilledFieldsJson:     "{}",
				AssistantReplyMd:        fmt.Sprintf("Matched **%s** (`%s@v%d.%d`) from your published catalog.", bp.Title, bp.Key, bp.MajorVersion, bp.MinorVersion),
			}), nil
		}
		return connect.NewResponse(&v1.RouteConversationalIntentResponse{
			RecommendedBlueprintId:  "",
			RecommendedWorkItemKind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
			PrefilledFieldsJson:     "{}",
			AssistantReplyMd:        "No published role-access catalog specification is currently active for this tenant; routing as a standard Trouble Ticket.",
		}), nil
	}

	var cited []*v1.KnowledgeEntrySummary
	if utterance != "" {
		searchReq := connect.NewRequest(&v1.SearchKnowledgeEntriesRequest{
			TenantId:  tenantID,
			QueryText: req.Msg.UserUtterance,
			TopK:      3,
		})
		for k, vals := range req.Header() {
			for _, v := range vals {
				searchReq.Header().Add(k, v)
			}
		}
		if sRes, sErr := s.SearchKnowledgeEntries(ctx, searchReq); sErr == nil && sRes != nil && sRes.Msg != nil {
			cited = sRes.Msg.Results
		}
	}

	recBPID := ""
	if strings.Contains(utterance, "rollback") || strings.Contains(utterance, "argocd") {
		if bp := matchPublishedBlueprintByKeyOrTerms(published, "argocd.app.rollback", []string{"rollback", "argocd"}, v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED); bp != nil {
			recBPID = bp.Id
		}
	}

	return connect.NewResponse(&v1.RouteConversationalIntentResponse{
		RecommendedBlueprintId:  recBPID,
		RecommendedWorkItemKind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		PrefilledFieldsJson:     "{}",
		CitedKnowledge:          cited,
		AssistantReplyMd:        "Classified as an operational Trouble Ticket (`TMF621`) with matching published catalog and knowledge references.",
	}), nil
}

// =============================================================================
// 5. IntelligenceServiceHandler
// =============================================================================

func autonomyTierToRegoString(t v1.AutonomyTier) string {
	switch t {
	case v1.AutonomyTier_AUTONOMY_TIER_0_OBSERVE:
		return "tier_0_observe"
	case v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED:
		return "tier_1_supervised"
	case v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT:
		return "tier_2_catalog_autopilot"
	case v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS:
		return "tier_3_autonomous"
	default:
		return "disabled"
	}
}

func regoStringToAutonomyTier(s string) v1.AutonomyTier {
	switch s {
	case "tier_0_observe":
		return v1.AutonomyTier_AUTONOMY_TIER_0_OBSERVE
	case "tier_1_supervised":
		return v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED
	case "tier_2_catalog_autopilot":
		return v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT
	case "tier_3_autonomous":
		return v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS
	default:
		return v1.AutonomyTier_AUTONOMY_TIER_DISABLED
	}
}

func extractServerSideToolTargets(defaultTenantID, inputJSON string) []struct{ TenantID, URI string } {
	var parsed map[string]any
	if err := json.Unmarshal([]byte(inputJSON), &parsed); err != nil {
		return nil
	}
	targetTenant := defaultTenantID
	if tt, ok := parsed["target_tenant_id"].(string); ok && strings.TrimSpace(tt) != "" {
		targetTenant = strings.TrimSpace(tt)
	}
	var out []struct{ TenantID, URI string }
	for _, key := range []string{"target_sid_uri", "target_resource_uri", "affected_resource_uri", "sid_uri"} {
		if u, ok := parsed[key].(string); ok && strings.TrimSpace(u) != "" {
			out = append(out, struct{ TenantID, URI string }{TenantID: targetTenant, URI: strings.TrimSpace(u)})
		}
	}
	if arr, ok := parsed["target_uris"].([]any); ok {
		for _, item := range arr {
			if u, ok := item.(string); ok && strings.TrimSpace(u) != "" {
				out = append(out, struct{ TenantID, URI string }{TenantID: targetTenant, URI: strings.TrimSpace(u)})
			}
		}
	}
	return out
}

func (s *ControlPlaneServer) CreateAgentExecution(ctx context.Context, req *connect.Request[v1.CreateAgentExecutionRequest]) (*connect.Response[v1.CreateAgentExecutionResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermAgentExecution, true); err != nil {
		return nil, err
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.IntelligenceServiceCreateAgentExecutionProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.CreateAgentExecutionResponse, error) {
		ex := &v1.AgentExecution{
			TenantId:              tenantID,
			WorkItemId:            req.Msg.WorkItemId,
			TemporalWorkflowId:    req.Msg.TemporalWorkflowId,
			TemporalRunId:         req.Msg.TemporalRunId,
			TaintedUntrustedInput: req.Msg.TaintedUntrustedInput,
			LlmProviderModel:      req.Msg.LlmProviderModel,
			Status:                "RUNNING",
		}
		if s.State.PGStore != nil {
			sess, err := s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, tenantID, true)
			if err != nil {
				return nil, err
			}
			tenant, err := s.State.PGStore.GetTenantByIDOrSlug(ctx, sess, tenantID)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
			}
			if err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
			ex.EffectiveTier = tenant.DefaultAutonomyTier
			stored, err := s.State.PGStore.CreateOrGetAgentExecution(ctx, sess, ex)
			if errors.Is(err, execution.ErrRunConflict) {
				return nil, connect.NewError(connect.CodeAlreadyExists, err)
			}
			if err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
			return &v1.CreateAgentExecutionResponse{Execution: stored}, nil
		}
		execution.Prepare(ex)
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		tenant := s.State.tenants[tenantID]
		if tenant == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
		}
		for _, current := range s.State.agentExecs {
			if current.TenantId == tenantID && current.TemporalWorkflowId == ex.TemporalWorkflowId && current.TemporalRunId == ex.TemporalRunId {
				if err := execution.CheckRun(current, ex); err != nil {
					return nil, connect.NewError(connect.CodeAlreadyExists, err)
				}
				return &v1.CreateAgentExecutionResponse{Execution: proto.Clone(current).(*v1.AgentExecution)}, nil
			}
		}
		ex.EffectiveTier = tenant.DefaultAutonomyTier
		ex.CreatedAt = timestamppb.Now()
		s.State.agentExecs[ex.Id] = ex
		return &v1.CreateAgentExecutionResponse{Execution: proto.Clone(ex).(*v1.AgentExecution)}, nil
	})
}

func (s *ControlPlaneServer) GetAgentExecution(ctx context.Context, req *connect.Request[v1.GetAgentExecutionRequest]) (*connect.Response[v1.GetAgentExecutionResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() && !caller.IsWorker() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("agent executions are msp_internal and restricted to MSP operators and machine workers"))
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, minZed); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		ex, gErr := s.State.PGStore.GetAgentExecution(ctx, sess, tenantID, req.Msg.AgentExecutionId)
		if gErr != nil || ex == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
		}
		return connect.NewResponse(&v1.GetAgentExecutionResponse{Execution: ex}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	ex, ok := s.State.agentExecs[req.Msg.AgentExecutionId]
	if !ok || ex.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
	}
	return connect.NewResponse(&v1.GetAgentExecutionResponse{Execution: proto.Clone(ex).(*v1.AgentExecution)}), nil
}

func (s *ControlPlaneServer) ListAgentExecutions(ctx context.Context, req *connect.Request[v1.ListAgentExecutionsRequest]) (*connect.Response[v1.ListAgentExecutionsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() && !caller.IsWorker() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("agent executions are msp_internal and restricted to MSP operators and machine workers"))
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, minZed); err != nil {
		return nil, err
	}
	var out []*v1.AgentExecution
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		out, lErr = s.State.PGStore.ListAgentExecutions(ctx, sess, tenantID, req.Msg.WorkItemId)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		for _, ex := range s.State.agentExecs {
			if ex.TenantId == tenantID && (req.Msg.WorkItemId == "" || ex.WorkItemId == req.Msg.WorkItemId) {
				out = append(out, proto.Clone(ex).(*v1.AgentExecution))
			}
		}
		s.State.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool {
			if cmp := out[i].CreatedAt.AsTime().Compare(out[j].CreatedAt.AsTime()); cmp != 0 {
				return cmp > 0
			}
			return out[i].Id > out[j].Id
		})
	}
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListAgentExecutionsResponse{Executions: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) CancelAgentExecution(ctx context.Context, req *connect.Request[v1.CancelAgentExecutionRequest]) (*connect.Response[v1.CancelAgentExecutionResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() && !caller.IsWorker() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or machine workers may cancel active agent executions"))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.IntelligenceServiceCancelAgentExecutionProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.CancelAgentExecutionResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			auditIn := s.State.BuildAuditInput(tenantID, caller, "agent.execution_cancelled", "openmsp://agent_exec/"+req.Msg.AgentExecutionId, map[string]any{"reason": req.Msg.Reason})
			ex, sealed, uErr := s.State.PGStore.CancelAgentExecutionAtomic(ctx, sess, tenantID, req.Msg.AgentExecutionId, &auditIn)
			if uErr != nil {
				return nil, uErr
			}
			var seal *v1.AuditSeal
			if sealed != nil {
				seal = auditEntryToProto(*sealed)
			}
			return &v1.CancelAgentExecutionResponse{Execution: ex, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		ex, ok := s.State.agentExecs[req.Msg.AgentExecutionId]
		if !ok || ex.TenantId != tenantID {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
		}
		if ex.CompletedAt != nil || execution.IsTerminal(ex.Status) {
			s.State.mu.Unlock()
			return nil, execution.ErrAlreadyFinished
		}
		ex.Status = "CANCELLED"
		ex.CompletedAt = timestamppb.Now()
		for _, et := range s.State.edgeTasks {
			if et.TenantID == tenantID && et.AgentExecutionID == ex.Id && !et.Completed {
				et.Cancelled = true
			}
		}
		s.State.expireExecutionApprovalsLocked(ex)
		clonedEx := proto.Clone(ex).(*v1.AgentExecution)
		seal := s.State.appendAuditLocked(tenantID, caller, "agent.execution_cancelled", "openmsp://agent_exec/"+ex.Id, map[string]any{"reason": req.Msg.Reason})
		s.State.notifyTraceUpdatedLocked()
		s.State.mu.Unlock()
		if strings.TrimSpace(clonedEx.TemporalWorkflowId) != "" && s.State.Temporal != nil {
			_ = s.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
				DispatchKind: "cancel_workflow",
				TenantID:     tenantID,
				WorkflowID:   clonedEx.TemporalWorkflowId,
				RunID:        strings.TrimSpace(clonedEx.TemporalRunId),
			})
		}
		return &v1.CancelAgentExecutionResponse{Execution: clonedEx, AuditSeal: seal}, nil
	})
}

// ConsumeActionCapability atomically verifies and consumes an execution-bound JTI Action
// Capability Token across all control-plane replicas (`consumed_capability_tokens`), validating
// `agent_execution_id` BEFORE burning the JTI and permitting same-execution Temporal retries (`M3H-Q9`).
func (s *ControlPlaneServer) ConsumeActionCapability(ctx context.Context, req *connect.Request[v1.ConsumeActionCapabilityRequest]) (*connect.Response[v1.ConsumeActionCapabilityResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	_, jcsSHA, err := audit.CanonicalizeJCS(json.RawMessage(req.Msg.ToolInputJson))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid tool_input_json: %w", err))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermAgentExecution, true); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	idemKey := strings.TrimSpace(req.Header().Get("X-OpenMSP-Idempotency-Key"))

	preClaims, vErr := s.State.Capabilities.VerifySignatureAndExecutionClaims(
		req.Msg.ActionCapabilityToken,
		tenantID,
		req.Msg.AgentExecutionId,
		req.Msg.ConnectorBindingId,
		req.Msg.McpToolName,
		jcsSHA,
		now,
	)
	if vErr != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, vErr)
	}
	if preClaims.ConnectorBindingID != "" && preClaims.ConnectorBindingID != req.Msg.ConnectorBindingId {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("capability requires its original connector binding"))
	}
	if preClaims.AgentExecutionID != "" && strings.TrimSpace(req.Msg.AgentExecutionId) == "" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("agent_execution_id is required when consuming an execution-bound capability token"))
	}

	scopedIdemKey := ""
	if idemKey != "" && strings.TrimSpace(req.Msg.AgentExecutionId) != "" {
		scopedIdemKey = preClaims.JTI + "|" + strings.TrimSpace(req.Msg.AgentExecutionId) + "|" + idemKey
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.IntelligenceServiceConsumeActionCapabilityProcedure, scopedIdemKey, req.Msg, func(ctx context.Context) (*v1.ConsumeActionCapabilityResponse, error) {
		sess, err := s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, tenantID, true)
		if err != nil {
			return nil, err
		}
		claims, err := s.State.consumeCapabilityContextInternal(ctx, tenantID, req.Msg.AgentExecutionId, req.Msg.ConnectorBindingId, req.Msg.ActionCapabilityToken, req.Msg.McpToolName, jcsSHA, now, false)
		if err != nil {
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
		seal, err := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "capability.consumed", "openmsp://mcp/"+req.Msg.McpToolName, map[string]any{
			"jti": claims.JTI, "agent_exec_id": claims.AgentExecutionID, "input_jcs_sha256": jcsSHA,
		})
		if err != nil {
			return nil, err
		}
		return &v1.ConsumeActionCapabilityResponse{
			Consumed: true, CapabilityTokenJti: claims.JTI, VerifiedInputJcsSha256: jcsSHA, AuditSeal: seal,
		}, nil
	})
}

func (s *ControlPlaneServer) AppendAgentTraceFrames(ctx context.Context, req *connect.Request[v1.AppendAgentTraceFramesRequest]) (*connect.Response[v1.AppendAgentTraceFramesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermAgentExecution, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		latest, err := s.State.PGStore.AppendAgentTraceFramesAtomic(ctx, sess, tenantID, req.Msg.AgentExecutionId, req.Msg.Frames)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		return connect.NewResponse(&v1.AppendAgentTraceFramesResponse{LatestStepIndex: latest}), nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	ex, ok := s.State.agentExecs[req.Msg.AgentExecutionId]
	if !ok || ex.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
	}
	last := s.State.appendAgentFramesLocked(ex, req.Msg.Frames...)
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
		cf := proto.Clone(f).(*v1.AgentTraceFrame)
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
		s.notifyTraceUpdatedLocked()
	}
	return last
}

func (s *ControlPlaneServer) StreamAgentTrace(ctx context.Context, req *connect.Request[v1.StreamAgentTraceRequest], stream *connect.ServerStream[v1.StreamAgentTraceResponse]) error {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return err
	}
	if !caller.IsMSP() && !caller.IsWorker() {
		return connect.NewError(connect.CodePermissionDenied, errors.New("agent execution traces are msp_internal and restricted to MSP operators and machine workers"))
	}
	minZed := ExtractMinZedToken(req.Header())
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, minZed); err != nil {
		return err
	}
	var sess postgres.SessionContext
	if s.State.PGStore != nil {
		var sErr error
		sess, sErr = s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, minZed)
		if sErr != nil {
			return sErr
		}
	}
	catchupOnce := strings.EqualFold(strings.TrimSpace(req.Header().Get("X-OpenMSP-Stream-Mode")), "catchup_once")
	return s.streamLiveAgentTrace(ctx, caller, sess, tenantID, req.Msg.AgentExecutionId, req.Msg.SinceStepIndex, catchupOnce, stream)
}

// =============================================================================
// 6. SyncServiceHandler (RAM-only AES-256-GCM key + Pod-Shared JetStream Fan-Out)
// =============================================================================

func (s *ControlPlaneServer) IssueBrowserCacheSessionKey(ctx context.Context, req *connect.Request[v1.IssueBrowserCacheSessionKeyRequest]) (*connect.Response[v1.IssueBrowserCacheSessionKeyResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor does not subscribe to operational sync caches"))
	}
	perm := PermReadOperational
	if caller.Role == "client_requester" {
		perm = PermReadPortal
	}
	auth, err := s.State.AuthorizedTenantMapContext(ctx, caller, perm, false, ExtractMinZedToken(req.Header()))
	if err != nil {
		return nil, err
	}
	ephemeral, err := s.resolveEphemeralTenantMap(ctx, auth)
	if err != nil {
		return nil, err
	}
	scopes := make([]*v1.SyncTenantScope, 0, len(ephemeral))
	for tid, ramOnly := range ephemeral {
		if auth[tid] {
			scopes = append(scopes, &v1.SyncTenantScope{TenantId: tid, EphemeralRamOnly: ramOnly})
		}
	}
	sort.Slice(scopes, func(i, j int) bool { return scopes[i].TenantId < scopes[j].TenantId })
	key, err := s.State.DeriveBrowserCacheKey(ctx, caller.SubjectID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.IssueBrowserCacheSessionKeyResponse{
		Aes256GcmKeyMaterial: key,
		TenantScopes:         scopes,
		LeaseExpiresAt:       timestamppb.New(time.Now().UTC().Add(15 * time.Minute)),
		StoreEpochId:         s.State.storeEpochID,
	}), nil
}

func (s *ControlPlaneServer) BootstrapSyncSnapshot(ctx context.Context, req *connect.Request[v1.BootstrapSyncSnapshotRequest]) (*connect.Response[v1.BootstrapSyncSnapshotResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor does not subscribe to operational sync snapshots"))
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	activeEpoch := s.State.StoreEpochID()
	if exp := strings.TrimSpace(req.Msg.ExpectedStoreEpochId); exp != "" && exp != activeEpoch {
		return nil, connect.NewError(
			connect.CodeFailedPrecondition,
			fmt.Errorf("sync snapshot store_epoch_id mismatch: requested %q, active %q", exp, activeEpoch),
		)
	}

	perm := PermReadOperational
	if caller.Role == "client_requester" {
		perm = PermReadPortal
	}
	currentAuth, authErr := s.State.AuthorizedTenantMapContext(ctx, caller, perm, false, minZed)
	if authErr != nil {
		return nil, authErr
	}

	requestedTenants := make(map[string]bool)
	if len(req.Msg.TenantIds) > 0 {
		for _, rawTID := range req.Msg.TenantIds {
			if resolved := s.State.ResolveTenantIDContext(ctx, rawTID); resolved != "" && currentAuth[resolved] {
				requestedTenants[resolved] = true
			}
		}
	} else {
		for tid, ok := range currentAuth {
			if ok {
				requestedTenants[tid] = true
			}
		}
	}

	tenantList := make([]string, 0, len(requestedTenants))
	for tid := range requestedTenants {
		tenantList = append(tenantList, tid)
	}
	sort.Strings(tenantList)

	ephemeral, policyErr := s.resolveEphemeralTenantMap(ctx, requestedTenants)
	if policyErr != nil {
		return nil, policyErr
	}
	colList, wantCol := syncCollections(req.Msg.SubscribedCollections)
	if caller.Role == "client_requester" {
		wantCol = map[v1.SyncCollection]bool{v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS: true}
		colList = []v1.SyncCollection{v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS}
	}

	// Capture watermark BEFORE reading working-set rows so any concurrent write committed
	// after snapshot start has `seq > watermarkSeq` and is delivered without gaps by StreamDeltas (`W03`).
	watermarkSeq := s.State.jetstreamSeq.Load()

	var (
		workItems []*v1.WorkItem
		alarms    []*v1.Alarm
		approvals []*v1.ApprovalRequestSummary
		cfsHealth []*v1.CfsHealthSummary
	)

	if len(tenantList) > 0 {
		if wantCol[v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS] {
			items, wErr := s.State.SortedWorkItemsContext(ctx, caller, tenantList, minZed)
			if wErr != nil {
				return nil, wErr
			}
			workItems = items
		}

		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, perm, "", false, minZed)
			if sErr != nil {
				return nil, sErr
			}
			sess.AuthorizedTenantIDs = tenantList
			if wantCol[v1.SyncCollection_SYNC_COLLECTION_ALARMS] {
				rawAlarms, aErr := s.State.PGStore.ListAlarms(ctx, sess)
				if aErr != nil {
					return nil, connect.NewError(connect.CodeInternal, aErr)
				}
				for _, al := range rawAlarms {
					if al != nil && requestedTenants[al.TenantId] {
						alarms = append(alarms, al)
					}
				}
			}
			if wantCol[v1.SyncCollection_SYNC_COLLECTION_APPROVALS] {
				rawApprovals, _, apErr := s.State.PGStore.ListApprovalRequests(ctx, sess, postgres.ApprovalList{Operational: tenantList})
				if apErr != nil {
					return nil, connect.NewError(connect.CodeInternal, apErr)
				}
				for _, apr := range rawApprovals {
					if apr != nil && requestedTenants[apr.TenantId] {
						approvals = append(approvals, apr)
					}
				}
			}
			if wantCol[v1.SyncCollection_SYNC_COLLECTION_CFS_HEALTH] {
				now := time.Now().UTC()
				for _, tid := range tenantList {
					nodes, nErr := s.State.PGStore.ListGraphNodes(ctx, sess, "", tid, "customer_facing_service", "", now)
					if nErr != nil {
						continue
					}
					for _, nd := range nodes {
						name := nd.DisplayName
						if name == "" {
							name = nd.SidURI
						}
						cfsHealth = append(cfsHealth, &v1.CfsHealthSummary{
							TenantId:    tid,
							CfsUri:      nd.SidURI,
							CfsName:     name,
							HealthState: "HEALTHY",
						})
					}
				}
			}
		} else {
			s.State.mu.RLock()
			if wantCol[v1.SyncCollection_SYNC_COLLECTION_ALARMS] {
				for _, al := range s.State.alarms {
					if al != nil && requestedTenants[al.TenantId] {
						alarms = append(alarms, proto.Clone(al).(*v1.Alarm))
					}
				}
				sort.Slice(alarms, func(i, j int) bool { return alarms[i].Id < alarms[j].Id })
			}
			if wantCol[v1.SyncCollection_SYNC_COLLECTION_APPROVALS] {
				for _, apr := range s.State.approvals {
					if apr != nil && requestedTenants[apr.TenantId] {
						approvals = append(approvals, proto.Clone(apr).(*v1.ApprovalRequestSummary))
					}
				}
				sort.Slice(approvals, func(i, j int) bool { return approvals[i].Id < approvals[j].Id })
			}
			if wantCol[v1.SyncCollection_SYNC_COLLECTION_CFS_HEALTH] {
				for _, tid := range tenantList {
					for _, nd := range s.State.Graph.ListNodes(tid, "customer_facing_service", "") {
						name := nd.DisplayName
						if name == "" {
							name = nd.SidURI
						}
						cfsHealth = append(cfsHealth, &v1.CfsHealthSummary{
							TenantId:    tid,
							CfsUri:      nd.SidURI,
							CfsName:     name,
							HealthState: "HEALTHY",
						})
					}
				}
			}
			s.State.mu.RUnlock()
		}
	}

	// Enrich CFS health with active alarm counts & SLA risk from the snapshot
	if len(cfsHealth) > 0 {
		degradedByURI := make(map[string]int32)
		slaRiskByURI := make(map[string]bool)
		wiByID := make(map[string]*v1.WorkItem, len(workItems))
		for _, wi := range workItems {
			if wi != nil {
				wiByID[wi.Id] = wi
			}
		}
		for _, al := range alarms {
			if al != nil && al.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
				if al.AffectedResourceUri != "" {
					degradedByURI[al.TenantId+"|"+al.AffectedResourceUri]++
				}
				if wi := wiByID[al.WorkItemId]; wi != nil {
					for _, uri := range wi.ImpactedCfsUris {
						degradedByURI[al.TenantId+"|"+uri]++
					}
				}
			}
		}
		for _, wi := range workItems {
			if wi == nil || sla.IsTerminal(wi.LifecycleState) {
				continue
			}
			atRisk := false
			for _, tm := range wi.SlaTimers {
				if tm != nil && (tm.Breached || tm.Warned_75Pct || tm.Warned_90Pct) {
					atRisk = true
					break
				}
			}
			for _, uri := range wi.ImpactedCfsUris {
				if atRisk {
					slaRiskByURI[wi.TenantId+"|"+uri] = true
				}
			}
		}
		for _, cfs := range cfsHealth {
			k := cfs.TenantId + "|" + cfs.CfsUri
			cfs.ActiveAlarmCount = degradedByURI[k]
			cfs.SlaAtRisk = slaRiskByURI[k]
			if cfs.ActiveAlarmCount > 0 || cfs.SlaAtRisk {
				cfs.HealthState = "DEGRADED"
			}
		}
	}

	cursors := make([]*v1.ScopeCollectionCursor, 0, len(tenantList)*len(colList))
	for _, tid := range tenantList {
		for _, col := range colList {
			cursors = append(cursors, &v1.ScopeCollectionCursor{
				TenantId:         tid,
				Collection:       col,
				LastJetstreamSeq: watermarkSeq, EphemeralRamOnly: ephemeral[tid],
			})
		}
	}
	cons := s.State.currentConsistency()
	cons.JetstreamSeq = watermarkSeq

	return connect.NewResponse(&v1.BootstrapSyncSnapshotResponse{
		StoreEpochId: activeEpoch,
		Cursors:      cursors,
		WorkItems:    workItems,
		Alarms:       alarms,
		Approvals:    approvals,
		CfsHealth:    cfsHealth,
		Consistency:  cons,
	}), nil
}

// =============================================================================
// 7. AuditServiceHandler
// =============================================================================

func (s *ControlPlaneServer) resolveAuditTargetTenantFenced(ctx context.Context, caller CallerPrincipal, requestedTenantID string) (string, error) {
	if caller.Role == "client_requester" || caller.Role == "agent_worker" {
		return "", connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q is not authorized to access AuditService", caller.Role))
	}
	raw := strings.TrimSpace(requestedTenantID)
	if caller.IsClientRole() {
		bound := strings.TrimSpace(caller.BoundTenantID)
		if bound == "" {
			return "", connect.NewError(connect.CodePermissionDenied, errors.New("client JWT missing bound tenant_id"))
		}
		if raw == "" {
			return bound, nil
		}
		resolved := s.State.ResolveTenantIDContext(ctx, raw)
		if resolved != bound {
			return "", connect.NewError(connect.CodePermissionDenied, errors.New("cross-tenant audit access denied"))
		}
		return bound, nil
	}
	return s.State.ResolveTenantIDContext(ctx, raw), nil
}

func (s *ControlPlaneServer) canInspectAuditTenantContext(ctx context.Context, caller CallerPrincipal, tenantID string, minZed string) (tenant *v1.Tenant, exists bool, canFull bool, canMeta bool, err error) {
	if s.State.PGStore == nil && s.State.Drivers.Authz != drivers.AuthzSpiceDB {
		s.State.mu.RLock()
		t, ex := s.State.tenants[tenantID]
		if ex {
			tenant = proto.Clone(t).(*v1.Tenant)
		}
		_, full, metaOnly := s.canInspectAuditTenantLocked(caller, tenantID)
		s.State.mu.RUnlock()
		return tenant, ex, full, full || metaOnly, nil
	}

	t, ex, readErr := s.State.LookupTenantInternal(ctx, tenantID)
	if readErr != nil {
		return nil, false, false, false, mapStoreErrorToConnect(readErr)
	}
	if !ex || t == nil {
		return nil, false, false, false, nil
	}
	tenant = t
	if caller.IsClientRole() && caller.BoundTenantID != t.Id {
		return tenant, true, false, false, nil
	}

	if s.State.Drivers.Authz == drivers.AuthzSpiceDB && s.State.Authz == nil {
		return tenant, true, false, false, connect.NewError(connect.CodeUnavailable, errors.New("authorization service unavailable"))
	}
	if t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		// Offboarding deletes all tenant relationships. Authorize retained
		// metadata directly against the provider that owns this ledger.
		if caller.Role != "compliance_auditor" || t.ProviderId == "" {
			return tenant, true, false, false, nil
		}
		if s.State.Drivers.Authz != drivers.AuthzSpiceDB {
			return tenant, true, false, true, nil
		}
		ok, zed, err := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeProviderOrg, ResourceID: t.ProviderId, Permission: "audit_hash_chain_metadata",
			SubjectType: authz.TypeUser, SubjectID: caller.SubjectID, Consistency: authz.ConsistencyFullyConsistent, Now: time.Now().UTC(),
		})
		if err != nil {
			return tenant, true, false, false, connect.NewError(connect.CodeUnavailable, err)
		}
		s.State.RecordZedToken(zed)
		return tenant, true, false, ok, nil
	}

	if s.State.Drivers.Authz == drivers.AuthzSpiceDB {
		mode := authz.ConsistencyAtLeastAsFresh
		tok := strings.TrimSpace(minZed)
		if tok == "" {
			tok = s.State.CurrentZedToken()
		}
		if tok == "" {
			mode = authz.ConsistencyFullyConsistent
		}
		now := time.Now().UTC()
		if caller.Role != "compliance_auditor" {
			fullOK, zed, fErr := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
				ResourceType: authz.TypeTenantOrg,
				ResourceID:   t.Id,
				Permission:   "read_audit_ledger_full",
				SubjectType:  authz.TypeUser,
				SubjectID:    caller.SubjectID,
				Consistency:  mode,
				MinZedToken:  tok,
				Now:          now,
			})
			if fErr != nil {
				return tenant, true, false, false, connect.NewError(connect.CodeUnavailable, fErr)
			}
			s.State.RecordZedToken(zed)
			if fullOK {
				return tenant, true, true, true, nil
			}
		}
		metaOK, zed, mErr := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeTenantOrg,
			ResourceID:   t.Id,
			Permission:   "read_audit_chain_metadata",
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  mode,
			MinZedToken:  tok,
			Now:          now,
		})
		if mErr != nil {
			return tenant, true, false, false, connect.NewError(connect.CodeUnavailable, mErr)
		}
		s.State.RecordZedToken(zed)
		return tenant, true, false, metaOK, nil
	}

	if caller.Role == "compliance_auditor" {
		return tenant, true, false, true, nil
	}
	if caller.IsMSP() || (caller.Role == "client_admin" && caller.BoundTenantID == t.Id) {
		return tenant, true, true, true, nil
	}
	if (caller.Role == "client_it_staff" || caller.Role == "client_approver") && caller.BoundTenantID == t.Id {
		return tenant, true, false, true, nil
	}
	return tenant, true, false, false, nil
}

func (s *ControlPlaneServer) canInspectAuditTenantLocked(caller CallerPrincipal, tenantID string) (exists bool, canFull bool, canMetaOnly bool) {
	_, exists = s.State.tenants[tenantID]
	if !exists {
		return false, false, false
	}
	if caller.Role == "compliance_auditor" {
		return true, false, true
	}
	if (caller.IsMSP() || caller.Role == "client_admin") && s.State.CanAccessTenantLocked(caller, tenantID) {
		return true, true, false
	}
	if (caller.Role == "client_it_staff" || caller.Role == "client_approver") && s.State.CanAccessTenantLocked(caller, tenantID) {
		return true, false, true
	}
	return true, false, false
}

func (s *ControlPlaneServer) ListAuditEntries(ctx context.Context, req *connect.Request[v1.ListAuditEntriesRequest]) (*connect.Response[v1.ListAuditEntriesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID, fErr := s.resolveAuditTargetTenantFenced(ctx, caller, req.Msg.TenantId)
	if fErr != nil {
		return nil, fErr
	}
	minZed := ExtractMinZedToken(req.Header())
	tenant, exists, canFull, canMeta, authErr := s.canInspectAuditTenantContext(ctx, caller, tenantID, minZed)
	if authErr != nil {
		return nil, authErr
	}
	if !exists || tenant == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	if !canFull && !canMeta {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("not authorized to inspect tenant audit ledger"))
	}
	includePayload := canFull

	offset, size, _, pageErr := parsePageRequest(req.Msg.Page)
	if pageErr != nil {
		return nil, pageErr
	}
	if req.Msg.FromSeq < 0 || req.Msg.ToSeq < 0 || (req.Msg.ToSeq > 0 && req.Msg.FromSeq > req.Msg.ToSeq) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid audit sequence range"))
	}
	window := audit.Page{FromSeq: req.Msg.FromSeq, ToSeq: req.Msg.ToSeq, Offset: int64(offset), Limit: size, Descending: req.Msg.Descending}
	var head int64
	var out []*v1.AuditEntryView
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		scope := postgres.MapRoleToScopeMode(caller.Role)
		if canMeta && scope == "client_approver" {
			scope = "compliance_auditor"
		}
		sess := postgres.SessionContext{
			ScopeMode:           scope,
			ProviderID:          provID,
			ActorPseudonymID:    caller.SubjectID,
			AuthorizedTenantIDs: []string{tenant.Id},
		}
		var lErr error
		out, head, lErr = s.State.PGStore.ListAuditEntriesPaged(ctx, sess, tenant.Id, window, includePayload)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		raw, seq := s.State.AuditLedger.ListPage(tenant.Id, window)
		head = seq
		for _, e := range raw {
			view := &v1.AuditEntryView{
				Seal:            auditEntryToProto(e),
				SpicedbZedToken: e.SpiceDBZedToken,
				OpaDecisionId:   e.OPADecisionID,
			}
			if includePayload {
				view.DecryptedForensicPayloadJson = e.TenantKEKForensicEnvelope
			}
			out = append(out, view)
		}
	}
	_, _, total := window.Bounds(head)
	page := &v1.PageResponse{TotalCount: total}
	if len(out) > 0 && int64(offset+len(out)) < total {
		page.NextPageToken = encodePageToken(offset + len(out))
	}
	return connect.NewResponse(&v1.ListAuditEntriesResponse{Entries: out, Page: page, HeadSeq: head}), nil
}

func (s *ControlPlaneServer) VerifyAuditChain(ctx context.Context, req *connect.Request[v1.VerifyAuditChainRequest]) (*connect.Response[v1.VerifyAuditChainResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID, fErr := s.resolveAuditTargetTenantFenced(ctx, caller, req.Msg.TenantId)
	if fErr != nil {
		return nil, fErr
	}
	minZed := ExtractMinZedToken(req.Header())
	tenant, exists, canFull, canMeta, authErr := s.canInspectAuditTenantContext(ctx, caller, tenantID, minZed)
	if authErr != nil {
		return nil, authErr
	}
	if !exists || tenant == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	if !canFull && !canMeta {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("audit verification denied"))
	}

	var sess postgres.SessionContext
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		scope := postgres.MapRoleToScopeMode(caller.Role)
		if canMeta && scope == "client_approver" {
			scope = "compliance_auditor"
		}
		sess = postgres.SessionContext{ScopeMode: scope, ProviderID: provID, ActorPseudonymID: caller.SubjectID, AuthorizedTenantIDs: []string{tenant.Id}}
	}
	result, err := s.State.verifyTenantAudit(ctx, tenant.Id, func() (*postgres.AuditVerificationSnapshot, error) {
		return s.State.readAuditSnapshot(ctx, sess, tenant.Id)
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(result), nil
}

func (s *ControlPlaneServer) ListMerkleAnchors(ctx context.Context, req *connect.Request[v1.ListMerkleAnchorsRequest]) (*connect.Response[v1.ListMerkleAnchorsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID, fErr := s.resolveAuditTargetTenantFenced(ctx, caller, req.Msg.TenantId)
	if fErr != nil {
		return nil, fErr
	}
	minZed := ExtractMinZedToken(req.Header())
	tenant, exists, canFull, canMeta, authErr := s.canInspectAuditTenantContext(ctx, caller, tenantID, minZed)
	if authErr != nil {
		return nil, authErr
	}
	if !exists || tenant == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	if !canFull && !canMeta {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("merkle anchor access denied"))
	}
	var anchors []*v1.MerkleAnchorView
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		scope := postgres.MapRoleToScopeMode(caller.Role)
		if canMeta && scope == "client_approver" {
			scope = "compliance_auditor"
		}
		sess := postgres.SessionContext{
			ScopeMode:           scope,
			ProviderID:          provID,
			ActorPseudonymID:    caller.SubjectID,
			AuthorizedTenantIDs: []string{tenant.Id},
		}
		var lErr error
		anchors, lErr = s.State.PGStore.ListMerkleAnchors(ctx, sess, tenant.Id)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		anchors = CloneSlice(s.State.merkleAnchors[tenant.Id])
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(anchors, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListMerkleAnchorsResponse{
		Anchors: paged,
		Page:    pageResp,
	}), nil
}
