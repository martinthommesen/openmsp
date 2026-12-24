package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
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
	"github.com/martinthommesen/openmsp/internal/policy"
	"github.com/martinthommesen/openmsp/internal/rag"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/streaming"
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

	return runIdempotent(ctx, s.State, caller, auditTenant, openmspv1connect.CatalogServiceApplyBlueprintProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.ApplyBlueprintResponse, error) {
		major := req.Msg.MajorVersion
		if major <= 0 {
			major = 1
		}
		minor := req.Msg.MinorVersion
		if minor < 0 {
			minor = 0
		}
		var seedKey string
		if minor == 0 {
			if ownerTenant != "" {
				seedKey = fmt.Sprintf("blueprint:%s:%s@v%d", ownerTenant, key, major)
			} else {
				seedKey = fmt.Sprintf("blueprint:%s@v%d", key, major)
			}
		} else {
			if ownerTenant != "" {
				seedKey = fmt.Sprintf("blueprint:%s:%s@v%d.%d", ownerTenant, key, major, minor)
			} else {
				seedKey = fmt.Sprintf("blueprint:%s@v%d.%d", key, major, minor)
			}
		}
		bpID := id.DeterministicV5(seedKey)
		status := req.Msg.Status
		if status == v1.BlueprintStatus_BLUEPRINT_STATUS_UNSPECIFIED {
			status = v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED
		}
		kind := req.Msg.Kind
		if kind == v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED {
			kind = v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC
		}
		tier := req.Msg.MaxAutonomyTier
		if tier == v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
			tier = v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT
		}
		gitopsManaged := req.Msg.GitopsManaged
		gitopsSHA256 := strings.ToLower(strings.TrimSpace(req.Msg.GitopsManifestSha256))
		if req.Msg.BreakGitopsLock {
			gitopsManaged = false
			gitopsSHA256 = ""
		}

		bp := &v1.Blueprint{
			Id:                      bpID,
			ProviderId:              provID,
			OwnerTenantId:           ownerTenant,
			Key:                     key,
			MajorVersion:            major,
			MinorVersion:            minor,
			Kind:                    kind,
			Status:                  status,
			Title:                   req.Msg.Title,
			Description:             req.Msg.Description,
			JsonSchema:              req.Msg.JsonSchema,
			UiFormLayoutJson:        req.Msg.UiFormLayoutJson,
			CelRules:                proto.Clone(req.Msg.CelRules).(*v1.BlueprintCelRules),
			FulfillmentWorkflowName: req.Msg.FulfillmentWorkflowName,
			MaxAutonomyTier:         tier,
			GitopsSourceRef:         req.Msg.GitopsSourceRef,
			GitopsManaged:           gitopsManaged,
			GitopsManifestSha256:    gitopsSHA256,
			CreatedAt:               timestamppb.Now(),
		}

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
				// B28: Under serialized advisory lock on `(provider, owner, key)`, reject conflicting
				// concurrent publications targeting the exact same `(major, minor)` revision with
				// different manifest content while allowing idempotent identical retries and minor bumps!
				if ex.MajorVersion == major && ex.MinorVersion == minor && !req.Msg.BreakGitopsLock {
					exSHA := strings.ToLower(strings.TrimSpace(ex.GitopsManifestSha256))
					if exSHA == "" {
						exSHA, _ = blueprint.ComputeBlueprintProtoManifestSHA256(ex)
					}
					if ex.GitopsManaged && req.Msg.GitopsManaged && exSHA != "" && !strings.EqualFold(exSHA, computedManifestSHA) {
						return false, connect.NewError(
							connect.CodeAlreadyExists,
							fmt.Errorf("conflicting GitOps publication for blueprint %q v%d.%d (existing manifest digest %s != %s); increment minor_version or retry identically", key, major, minor, exSHA, computedManifestSHA),
						)
					}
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
		if brokeLock {
			// W30: Scope break_gitops_lock strictly to matching target major_version!
			for _, ex := range existingVersions {
				if ex.MajorVersion == major {
					ex.GitopsManaged = false
					ex.GitopsManifestSha256 = ""
				}
			}
		}
		s.State.blueprints[bpID] = bp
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

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.CatalogServiceApplyTenantBlueprintOverrideProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.ApplyTenantBlueprintOverrideResponse, error) {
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
		ovs, _ := s.State.PGStore.ListTenantBlueprintOverrides(ctx, sess, tenantID)
		ovMap := make(map[string]*v1.TenantBlueprintOverride, len(ovs))
		for _, ov := range ovs {
			ovMap[overrideKey(tenantID, ov.BlueprintKey, ov.CompatibleMajorVersion)] = ov
		}
		for _, bp := range bps {
			if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED {
				continue
			}
			if bp.OwnerTenantId != "" && bp.OwnerTenantId != tenantID {
				continue
			}
			eff := proto.Clone(bp).(*v1.Blueprint)
			if ov, ok := ovMap[overrideKey(tenantID, bp.Key, bp.MajorVersion)]; ok && ov.Enabled {
				if ov.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED && ov.AutonomyCap < eff.MaxAutonomyTier {
					eff.MaxAutonomyTier = ov.AutonomyCap
				}
				if mergedJSON, mErr := blueprint.MergeLayer2SchemaJSON(eff.JsonSchema, ov.SchemaSubtypePatchJson); mErr == nil && mergedJSON != "" {
					eff.JsonSchema = mergedJSON
				}
				eff.CelRules = overlayEffectiveBlueprintCEL(eff.CelRules, ov.CelGuardExtensions)
			}
			out = append(out, eff)
		}
	} else {
		s.State.mu.RLock()
		for _, bp := range s.State.blueprints {
			if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED {
				continue
			}
			if bp.OwnerTenantId != "" && bp.OwnerTenantId != tenantID {
				continue
			}
			eff := proto.Clone(bp).(*v1.Blueprint)
			if ov, ok := s.State.overrides[overrideKey(tenantID, bp.Key, bp.MajorVersion)]; ok && ov.Enabled {
				if ov.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED && ov.AutonomyCap < eff.MaxAutonomyTier {
					eff.MaxAutonomyTier = ov.AutonomyCap
				}
				if mergedJSON, mErr := blueprint.MergeLayer2SchemaJSON(eff.JsonSchema, ov.SchemaSubtypePatchJson); mErr == nil && mergedJSON != "" {
					eff.JsonSchema = mergedJSON
				}
				eff.CelRules = overlayEffectiveBlueprintCEL(eff.CelRules, ov.CelGuardExtensions)
			}
			out = append(out, eff)
		}
		s.State.mu.RUnlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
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
	if vErr := ValidateBusinessCalendarSpec(req.Msg.IanaTimezone, req.Msg.WeeklyWindowsJson, req.Msg.HolidayIsoDates); vErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, vErr)
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.CatalogServiceUpsertBusinessCalendarProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpsertBusinessCalendarResponse, error) {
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
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.CatalogServiceUpsertSlaPolicyProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpsertSlaPolicyResponse, error) {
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
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.CatalogServiceUpsertMaintenanceWindowProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpsertMaintenanceWindowResponse, error) {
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

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.CatalogServiceUpsertKnowledgeEntryProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpsertKnowledgeEntryResponse, error) {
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

	return runIdempotent(ctx, s.State, caller, idemTenant, openmspv1connect.CatalogServicePromoteKnowledgeEntryProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.PromoteKnowledgeEntryResponse, error) {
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

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.IntelligenceServiceCreateAgentExecutionProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.CreateAgentExecutionResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			t, exists, _ := s.State.LookupTenantInternal(ctx, tenantID)
			if !exists || t == nil {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
			}
			exec := &v1.AgentExecution{
				Id:                    id.NewV7(),
				TenantId:              tenantID,
				WorkItemId:            req.Msg.WorkItemId,
				TemporalWorkflowId:    req.Msg.TemporalWorkflowId,
				TemporalRunId:         req.Msg.TemporalRunId,
				EffectiveTier:         t.DefaultAutonomyTier,
				TaintedUntrustedInput: req.Msg.TaintedUntrustedInput,
				LlmProviderModel:      req.Msg.LlmProviderModel,
				Status:                "RUNNING",
				CreatedAt:             timestamppb.Now(),
			}
			stored, cErr := s.State.PGStore.CreateOrGetAgentExecution(ctx, sess, exec, nil)
			if cErr != nil {
				return nil, connect.NewError(connect.CodeInternal, cErr)
			}
			return &v1.CreateAgentExecutionResponse{Execution: stored}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		t := s.State.tenants[tenantID]
		if t == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
		}
		exec := &v1.AgentExecution{
			Id:                    s.State.nextID("agt-exec"),
			TenantId:              tenantID,
			WorkItemId:            req.Msg.WorkItemId,
			TemporalWorkflowId:    req.Msg.TemporalWorkflowId,
			TemporalRunId:         req.Msg.TemporalRunId,
			EffectiveTier:         t.DefaultAutonomyTier,
			TaintedUntrustedInput: req.Msg.TaintedUntrustedInput,
			LlmProviderModel:      req.Msg.LlmProviderModel,
			Status:                "RUNNING",
			CreatedAt:             timestamppb.Now(),
		}
		s.State.agentExecs[exec.Id] = exec
		return &v1.CreateAgentExecutionResponse{Execution: proto.Clone(exec).(*v1.AgentExecution)}, nil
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
		sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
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
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.IntelligenceServiceCancelAgentExecutionProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.CancelAgentExecutionResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			auditIn := s.State.BuildAuditInput(tenantID, caller, "agent.execution_cancelled", "openmsp://agent_exec/"+req.Msg.AgentExecutionId, map[string]any{"reason": req.Msg.Reason})
			ex, sealed, uErr := s.State.PGStore.CancelAgentExecutionAtomic(ctx, sess, tenantID, req.Msg.AgentExecutionId, &auditIn)
			if uErr != nil {
				return nil, connect.NewError(connect.CodeNotFound, uErr)
			}
			if strings.TrimSpace(ex.TemporalWorkflowId) != "" && s.State.Temporal != nil {
				// K07: Always pass the execution's recorded `TemporalRunId` so cancellation targets ONLY this run!
				_ = s.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
					DispatchKind: "cancel_workflow",
					TenantID:     tenantID,
					WorkflowID:   ex.TemporalWorkflowId,
					RunID:        strings.TrimSpace(ex.TemporalRunId),
				})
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
		ex.Status = "CANCELLED_BY_OPERATOR"
		ex.CompletedAt = timestamppb.Now()
		for _, et := range s.State.edgeTasks {
			if et.TenantID == tenantID && et.AgentExecutionID == ex.Id && !et.Completed {
				et.Cancelled = true
			}
		}
		for _, apr := range s.State.approvals {
			if apr.TenantId == tenantID && apr.AgentExecutionId == ex.Id && apr.Status == "PENDING" {
				apr.Status = "EXPIRED"
				apr.ResolvedAt = ex.CompletedAt
			}
		}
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

func (s *ControlPlaneServer) buildOPAEvaluationInput(
	ctx context.Context,
	tenant *v1.Tenant,
	boundTenantID string,
	confidence float64,
	tainted bool,
	bpInput *policy.BlueprintInput,
	ovInput *policy.OverrideInput,
	toolName string,
	inputJSON string,
	changeFreezeActive bool,
	hourlyUsed int,
	rootInfraID string,
	now time.Time,
) (policy.EvaluationInput, []string, []*v1.ImpactedCustomerService, graph.BlastRadiusReport) {
	rawTargets := extractServerSideToolTargets(tenant.Id, inputJSON)
	var opaTargets []policy.TargetInput
	var targetURIs []string
	for _, rt := range rawTargets {
		opaTargets = append(opaTargets, policy.TargetInput{
			TenantID:             rt.TenantID,
			SidURI:               rt.URI,
			IsProviderRootInfra:  rt.TenantID == rootInfraID,
			InChangeFreezeWindow: changeFreezeActive,
		})
		if rt.TenantID == tenant.Id {
			targetURIs = append(targetURIs, rt.URI)
		}
	}

	brReport := s.State.ComputeBlastRadiusContext(
		ctx,
		CallerPrincipal{SubjectID: id.DemoActorAgentID, Role: "msp_operator"},
		rootInfraID,
		tenant.Id,
		targetURIs,
		map[string]bool{tenant.Id: true},
		now,
	)

	var svcInputs []policy.ServiceImpactInput
	var protoImpacted []*v1.ImpactedCustomerService
	for _, svc := range brReport.AuthorizedImpacted {
		svcInputs = append(svcInputs, policy.ServiceImpactInput{
			CFSURI:                  svc.CFSURI,
			Environment:             svc.Environment,
			SLATier:                 svc.SLATier,
			VIPSubscriber:           svc.VIPSubscriber,
			RequireClientProdCosign: svc.RequireClientProdCosign,
			HasStaleTopologyHop:     svc.HasStaleTopologyHop,
		})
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

	tenantStatus := "active"
	if tenant.Status != v1.TenantStatus_TENANT_STATUS_ACTIVE {
		tenantStatus = "suspended"
	}
	gov := tenant.GetAutonomyGovernance()
	evalIn := policy.EvaluationInput{
		Tenant: policy.TenantInput{
			ID:                 tenant.Id,
			Status:             tenantStatus,
			AutonomyTier:       autonomyTierToRegoString(tenant.DefaultAutonomyTier),
			ChangeFreezeActive: changeFreezeActive,
			AutonomyGovernance: policy.GovernanceConfig{
				DeniedMCPTools:                 gov.GetDeniedMcpTools(),
				ProtectedResourceURIs:          gov.GetProtectedResourceUris(),
				Tier2MaxImpactedCFS:            int(gov.GetTier2MaxImpactedCfs()),
				Tier3MaxImpactedCFSPerCall:     int(gov.GetTier3MaxImpactedCfsPerCall()),
				Tier3HourlyCFSBlastBudget:      int(gov.GetTier3HourlyCfsBlastBudget()),
				MinAutoConfidence:              gov.GetMinAutoConfidence(),
				MinTier3Confidence:             gov.GetMinTier3Confidence(),
				RequireClientProductionSignoff: gov.GetRequireClientProductionSignoff(),
			},
		},
		Agent: policy.AgentInput{
			BoundTenantID:         boundTenantID,
			Confidence:            confidence,
			TaintedUntrustedInput: tainted,
		},
		Blueprint:      bpInput,
		TenantOverride: ovInput,
		Tool: policy.ToolInput{
			Name:          toolName,
			MutationClass: ClassifyRegisteredMCPTool(toolName),
		},
		Targets: opaTargets,
		BlastRadius: policy.BlastRadiusInput{
			UnresolvedTargetCount:      brReport.RedactedSummary.UnresolvedTargetCount,
			TargetIsStale:              brReport.TargetIsStale,
			Tier3HourlyUnitsUsed:       hourlyUsed,
			AuthorizedImpactedServices: svcInputs,
			RedactedSummary: policy.RedactedSummaryInput{
				RedactedTotalCFSCount:        brReport.RedactedSummary.RedactedTotalCFSCount,
				RedactedProductionCFSCount:   brReport.RedactedSummary.RedactedProductionCFSCount,
				RedactedPlatinumGoldCFSCount: brReport.RedactedSummary.RedactedPlatinumGoldCount,
				RedactedVIPCFSCount:          brReport.RedactedSummary.RedactedVIPCFSCount,
			},
		},
	}
	return evalIn, targetURIs, protoImpacted, brReport
}

func (s *ControlPlaneServer) resolveBlueprintAndOverrideLocked(tenantID, workItemID string) (*policy.BlueprintInput, *policy.OverrideInput) {
	wi := s.findWorkItemLocked(tenantID, workItemID)
	if wi == nil || wi.BlueprintId == "" {
		return nil, nil
	}
	bp, ok := s.State.blueprints[wi.BlueprintId]
	if !ok {
		return nil, nil
	}
	bpIn := &policy.BlueprintInput{MaxAutonomyTier: autonomyTierToRegoString(bp.MaxAutonomyTier)}
	var ovIn *policy.OverrideInput
	if ov, hasOv := s.State.overrides[overrideKey(tenantID, bp.Key, bp.MajorVersion)]; hasOv && ov.Enabled && ov.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
		ovIn = &policy.OverrideInput{AutonomyCap: autonomyTierToRegoString(ov.AutonomyCap)}
	}
	return bpIn, ovIn
}

func (s *ControlPlaneServer) resolveBlueprintAndOverridePostgres(ctx context.Context, sess postgres.SessionContext, tenantID, workItemID string) (*policy.BlueprintInput, *policy.OverrideInput) {
	if strings.TrimSpace(workItemID) == "" {
		return nil, nil
	}
	wi, err := s.State.PGStore.GetWorkItem(ctx, sess, tenantID, workItemID)
	if err != nil || wi == nil || wi.BlueprintId == "" {
		return nil, nil
	}
	bp, err := s.State.PGStore.GetBlueprint(ctx, sess, wi.BlueprintId)
	if err != nil || bp == nil {
		return nil, nil
	}
	bpIn := &policy.BlueprintInput{MaxAutonomyTier: autonomyTierToRegoString(bp.MaxAutonomyTier)}
	var ovIn *policy.OverrideInput
	if ovs, oErr := s.State.PGStore.ListTenantBlueprintOverrides(ctx, sess, tenantID); oErr == nil {
		for _, ov := range ovs {
			if ov.BlueprintKey == bp.Key && ov.CompatibleMajorVersion == bp.MajorVersion && ov.Enabled && ov.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
				ovIn = &policy.OverrideInput{AutonomyCap: autonomyTierToRegoString(ov.AutonomyCap)}
				break
			}
		}
	}
	return bpIn, ovIn
}

func (s *ControlPlaneServer) isChangeFreezeActiveLocked(tenantID string, now time.Time) bool {
	for _, mw := range s.State.maintWindows[tenantID] {
		if mw.WindowKind == "CHANGE_FREEZE" && mw.StartsAt != nil && mw.EndsAt != nil && now.After(mw.StartsAt.AsTime()) && now.Before(mw.EndsAt.AsTime()) {
			return true
		}
	}
	return false
}

func (s *ControlPlaneServer) isChangeFreezeActivePostgres(ctx context.Context, sess postgres.SessionContext, tenantID string, now time.Time) bool {
	mws, err := s.State.PGStore.ListMaintenanceWindows(ctx, sess, tenantID)
	if err != nil {
		return false
	}
	for _, mw := range mws {
		if strings.EqualFold(mw.WindowKind, "CHANGE_FREEZE") && mw.StartsAt != nil && mw.EndsAt != nil && now.After(mw.StartsAt.AsTime()) && now.Before(mw.EndsAt.AsTime()) {
			return true
		}
	}
	return false
}

func extractToolPreconditionRevision(canonicalJSON, explicitRev string) string {
	if trimmed := strings.TrimSpace(explicitRev); trimmed != "" {
		return trimmed
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(canonicalJSON), &parsed); err != nil {
		return ""
	}
	if rv, ok := parsed["expected_resource_version"].(string); ok && strings.TrimSpace(rv) != "" {
		return strings.TrimSpace(rv)
	}
	if rev, ok := parsed["expected_current_revision"].(string); ok && strings.TrimSpace(rev) != "" {
		return strings.TrimSpace(rev)
	}
	return ""
}

func (s *ControlPlaneServer) EvaluateAgentAction(ctx context.Context, req *connect.Request[v1.EvaluateAgentActionRequest]) (*connect.Response[v1.EvaluateAgentActionResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	canonicalInput, payloadJCSHash, err := audit.CanonicalizeJCS(json.RawMessage(req.Msg.ProposedToolInputJson))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid proposed_tool_input_json: %w", err))
	}
	precondRev := extractToolPreconditionRevision(string(canonicalInput), req.Msg.ExpectedTargetPreconditionRevision)
	explicitCBID := strings.TrimSpace(req.Msg.ConnectorBindingId)
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermAgentExecution, true); err != nil {
		return nil, err
	}

	// D18: Reject Kubernetes MCP actions fail-closed when the Kubernetes connector feature gate is disabled.
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(req.Msg.McpToolName)), "k8s.") && !s.State.Drivers.K8sConnectorEnabled {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes remediation tools are disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)"))
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.IntelligenceServiceEvaluateAgentActionProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.EvaluateAgentActionResponse, error) {
		now := time.Now().UTC()

		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			agentExec, gErr := s.State.PGStore.GetAgentExecution(ctx, sess, tenantID, req.Msg.AgentExecutionId)
			if gErr != nil || agentExec == nil || agentExec.TenantId != tenantID {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("valid same-tenant agent_execution_id is required"))
			}
			if isTerminalAgentExecutionStatus(agentExec.Status) {
				return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("agent execution is %s", agentExec.Status))
			}
			tenant, exists, _ := s.State.LookupTenantInternal(ctx, tenantID)
			if !exists || tenant == nil {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
			}
			provID, rootInfraID := s.State.ProviderIDs()
			sysReadSess := postgres.SessionContext{
				ScopeMode:           "system_projector",
				ProviderID:          provID,
				AuthorizedTenantIDs: []string{tenantID},
				WriteTenantID:       tenantID,
			}
			var resolvedCB *v1.ConnectorBinding
			if explicitCBID != "" {
				if !id.IsUUID(explicitCBID) {
					return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("connector_binding_id must be a canonical UUID"))
				}
				cb, cbErr := s.State.PGStore.GetConnectorBinding(ctx, sysReadSess, tenantID, explicitCBID)
				if cbErr != nil || cb == nil || cb.TenantId != tenantID || !cb.Enabled {
					return nil, connect.NewError(connect.CodeNotFound, errors.New("connector_binding_id not found or disabled for tenant"))
				}
				if mErr := validateConnectorTypeForTool(cb, req.Msg.McpToolName); mErr != nil {
					return nil, mErr
				}
				resolvedCB = cb
			} else {
				var fErr error
				resolvedCB, fErr = s.findConnectorForToolPostgres(ctx, sysReadSess, tenantID, req.Msg.McpToolName)
				if fErr != nil {
					return nil, fErr
				}
			}
			if resolvedCB != nil && resolvedCB.ConnectorType == "cloud.kubernetes" && !s.State.Drivers.K8sConnectorEnabled {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes connector binding is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)"))
			}
			resolvedCBID := ""
			if resolvedCB != nil {
				resolvedCBID = resolvedCB.Id
			}

			bpInput, ovInput := s.resolveBlueprintAndOverridePostgres(ctx, sysReadSess, tenantID, req.Msg.WorkItemId)
			changeFreeze := s.isChangeFreezeActivePostgres(ctx, sysReadSess, tenantID, now)
			hourlyUsed, uErr := s.State.PGStore.GetSlidingHourBlastUnitsUsed(ctx, sysReadSess, tenantID, now.Add(-1*time.Hour))
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}

			evalIn, targetURIs, protoImpacted, brReport := s.buildOPAEvaluationInput(
				ctx, tenant, agentExec.TenantId, req.Msg.ModelReportedConfidence, agentExec.TaintedUntrustedInput,
				bpInput, ovInput, req.Msg.McpToolName, string(canonicalInput), changeFreeze, int(hourlyUsed), rootInfraID, now,
			)
			dec, oErr := s.State.OPA.Evaluate(ctx, evalIn)
			if oErr != nil {
				return nil, connect.NewError(connect.CodeInternal, oErr)
			}

			resp := &v1.EvaluateAgentActionResponse{
				EffectiveTier:         regoStringToAutonomyTier(dec.EffectiveTier),
				AuthorizedBlastRadius: protoImpacted,
				RedactedBlastSummary: &v1.AnonymizedBlastRadiusSummary{
					RedactedTenantCount:          int32(brReport.RedactedSummary.RedactedTenantCount),
					RedactedTotalCfsCount:        int32(brReport.RedactedSummary.RedactedTotalCFSCount),
					RedactedProductionCfsCount:   int32(brReport.RedactedSummary.RedactedProductionCFSCount),
					RedactedPlatinumGoldCfsCount: int32(brReport.RedactedSummary.RedactedPlatinumGoldCount),
					RedactedVipCfsCount:          int32(brReport.RedactedSummary.RedactedVIPCFSCount),
					UnresolvedTargetCount:        int32(brReport.RedactedSummary.UnresolvedTargetCount),
				},
				RequiredQuorum: &v1.RequiredApprovalQuorum{
					AllProductionCfsUris:    dec.RequiredQuorum.AllProductionCFSURIs,
					RequireClientProdCosign: dec.RequiredQuorum.RequireClientProdCosign,
					FallbackSpicedbRelation: dec.RequiredQuorum.FallbackSpiceDBRelation,
					EnforceFourEyes:         dec.RequiredQuorum.EnforceFourEyes,
				},
				DenyReasons: dec.DenyReasons,
			}

			// Atomically reserve Tier-3 hourly blast budget under a per-tenant PostgreSQL advisory
			// lock so concurrent evaluations can NEVER exceed `tier3_hourly_cfs_blast_budget`.
			if dec.Outcome == "ALLOW_AUTO" && dec.BlastUnitsToCharge > 0 {
				targetChargeURI := "openmsp://mcp/" + req.Msg.McpToolName
				if len(targetURIs) > 0 {
					targetChargeURI = targetURIs[0]
				}
				budgetCap := tenant.GetAutonomyGovernance().GetTier3HourlyCfsBlastBudget()
				budgetExceeded := false
				if budgetCap > 0 {
					rErr := s.State.PGStore.WithTx(ctx, sess, func(tx pgx.Tx) error {
						if _, lErr := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "tier3_blast:"+tenantID); lErr != nil {
							return lErr
						}
						var used int32
						if qErr := tx.QueryRow(ctx, `
							SELECT COALESCE(SUM(blast_units_charged), 0)::INT
							  FROM public.tier3_blast_budget_ledger
							 WHERE tenant_id = $1::UUID
							   AND executed_at >= $2
						`, tenantID, now.Add(-1*time.Hour)).Scan(&used); qErr != nil {
							return qErr
						}
						if used+int32(dec.BlastUnitsToCharge) > budgetCap {
							budgetExceeded = true
							return nil
						}
						_, iErr := tx.Exec(ctx, `
							INSERT INTO public.tier3_blast_budget_ledger (
								tenant_id, agent_execution_id, target_or_cfs_uri, blast_units_charged, executed_at
							) VALUES ($1::UUID, $2::UUID, $3, $4, $5)
						`, tenantID, req.Msg.AgentExecutionId, targetChargeURI, int32(dec.BlastUnitsToCharge), now)
						return iErr
					})
					if rErr != nil {
						return nil, connect.NewError(connect.CodeInternal, rErr)
					}
					if budgetExceeded {
						dec.Outcome = "REQUIRE_HUMAN_APPROVAL"
						dec.DenyReasons = append(dec.DenyReasons, "tier3_hourly_cfs_blast_budget_exceeded")
						resp.DenyReasons = dec.DenyReasons
					}
				} else {
					if cErr := s.State.PGStore.ChargeBlastBudgetUnits(ctx, sess, tenantID, req.Msg.AgentExecutionId, targetChargeURI, int32(dec.BlastUnitsToCharge)); cErr != nil {
						return nil, connect.NewError(connect.CodeInternal, cErr)
					}
				}
			}

			auditPayload := map[string]any{
				"outcome":              dec.Outcome,
				"effective_tier":       dec.EffectiveTier,
				"payload_jcs":          payloadJCSHash,
				"connector_binding_id": resolvedCBID,
				"deny_reasons":         dec.DenyReasons,
			}

			switch dec.Outcome {
			case "ALLOW_AUTO":
				resp.Outcome = v1.PolicyOutcome_POLICY_OUTCOME_ALLOW_AUTO
				jti := id.NewV7()
				tok, mErr := s.State.Capabilities.Mint(crypto.CapabilityClaims{
					JTI:                 jti,
					TenantID:            tenantID,
					AgentExecutionID:    req.Msg.AgentExecutionId,
					ConnectorBindingID:  resolvedCBID,
					MCPToolName:         req.Msg.McpToolName,
					ApprovedInputSHA256: payloadJCSHash,
					ExpiresAtUnix:       now.Add(10 * time.Minute).Unix(),
				})
				if mErr != nil {
					return nil, connect.NewError(connect.CodeInternal, mErr)
				}
				resp.ActionCapabilityToken = tok
				resp.CapabilityTokenJti = jti
				seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "agent.action_evaluated", "openmsp://mcp/"+req.Msg.McpToolName, auditPayload)
				if aErr != nil {
					return nil, connect.NewError(connect.CodeInternal, aErr)
				}
				resp.AuditSeal = seal

			case "REQUIRE_HUMAN_APPROVAL":
				resp.Outcome = v1.PolicyOutcome_POLICY_OUTCOME_REQUIRE_HUMAN_APPROVAL
				aprID := id.NewV7()
				brBytes, _ := json.Marshal(protoImpacted)
				opaBytes, _ := json.Marshal(dec)
				apr := &v1.ApprovalRequestSummary{
					Id:                                 aprID,
					TenantId:                           tenantID,
					SubjectKind:                        "AGENT_MCP_ACTION",
					WorkItemId:                         req.Msg.WorkItemId,
					AgentExecutionId:                   req.Msg.AgentExecutionId,
					RequesterPseudonymId:               caller.SubjectID,
					McpToolName:                        req.Msg.McpToolName,
					ConnectorBindingId:                 resolvedCBID,
					ExpectedTargetPreconditionRevision: precondRev,
					CurrentPayloadJson:                 string(canonicalInput),
					CurrentPayloadJcsSha256:            payloadJCSHash,
					TargetResourceUris:                 targetURIs,
					BlastRadiusReportJson:              string(brBytes),
					OpaDecisionTraceJson:               string(opaBytes),
					Quorum:                             proto.Clone(resp.RequiredQuorum).(*v1.RequiredApprovalQuorum),
					Status:                             "PENDING",
					ExpiresAt:                          timestamppb.New(now.Add(45 * time.Minute)),
					CreatedAt:                          timestamppb.New(now),
				}
				auditIn := s.State.BuildAuditInput(tenantID, caller, "agent.action_evaluated", "openmsp://mcp/"+req.Msg.McpToolName, auditPayload)
				if cErr := s.State.PGStore.CreateApprovalRequestWithAudit(ctx, sess, apr, "", req.Msg.IdempotencyKey, true, &auditIn); cErr != nil {
					return nil, connect.NewError(connect.CodeInternal, cErr)
				}
				_, _, _ = s.State.PGStore.UpdateAgentExecutionStatus(ctx, sess, tenantID, req.Msg.AgentExecutionId, "AWAITING_HUMAN_QUORUM", false, nil, nil)
				resp.ApprovalRequestId = aprID
				resp.TemporalApprovalSignalName = temporal.SignalApprovalDecided
				resp.AuditSeal = &v1.AuditSeal{
					TenantId:         tenantID,
					ActorPseudonymId: caller.SubjectID,
					ActorKind:        postgres.ToSQLAuditActorKind(caller.Role),
					Action:           "agent.action_evaluated",
					TargetUri:        "openmsp://mcp/" + req.Msg.McpToolName,
					JcsPayloadSha256: payloadJCSHash,
					TraceId:          auditIn.TraceID,
				}

			default:
				resp.Outcome = v1.PolicyOutcome_POLICY_OUTCOME_DENY
				seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "agent.action_evaluated", "openmsp://mcp/"+req.Msg.McpToolName, auditPayload)
				if aErr != nil {
					return nil, connect.NewError(connect.CodeInternal, aErr)
				}
				resp.AuditSeal = seal
			}

			return resp, nil
		}

		// Memory mode
		s.State.mu.Lock()
		agentExec, exists := s.State.agentExecs[req.Msg.AgentExecutionId]
		if !exists || agentExec.TenantId != tenantID {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("valid same-tenant agent_execution_id is required"))
		}
		if isTerminalAgentExecutionStatus(agentExec.Status) {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("agent execution is %s", agentExec.Status))
		}
		var resolvedCB *v1.ConnectorBinding
		if explicitCBID != "" {
			cb, hasCB := s.State.connectors[explicitCBID]
			if !hasCB || cb == nil || cb.TenantId != tenantID || !cb.Enabled {
				s.State.mu.Unlock()
				return nil, connect.NewError(connect.CodeNotFound, errors.New("connector_binding_id not found or disabled for tenant"))
			}
			if mErr := validateConnectorTypeForTool(cb, req.Msg.McpToolName); mErr != nil {
				s.State.mu.Unlock()
				return nil, mErr
			}
			resolvedCB = cb
		} else {
			var fErr error
			resolvedCB, fErr = s.findConnectorForToolLocked(tenantID, req.Msg.McpToolName)
			if fErr != nil {
				s.State.mu.Unlock()
				return nil, fErr
			}
		}
		if resolvedCB != nil && resolvedCB.ConnectorType == "cloud.kubernetes" && !s.State.Drivers.K8sConnectorEnabled {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes connector binding is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)"))
		}
		resolvedCBID := ""
		if resolvedCB != nil {
			resolvedCBID = resolvedCB.Id
		}

		tenant := proto.Clone(s.State.tenants[tenantID]).(*v1.Tenant)
		boundTenantID := agentExec.TenantId
		tainted := agentExec.TaintedUntrustedInput
		bpInput, ovInput := s.resolveBlueprintAndOverrideLocked(tenantID, req.Msg.WorkItemId)
		changeFreezeActive := s.isChangeFreezeActiveLocked(tenantID, now)
		hourlyUsed := s.State.hourlyBlastUnitsUsedLocked(tenantID, now)
		_, rootInfraID := s.State.ProviderIDs()
		s.State.mu.Unlock()

		evalIn, targetURIs, protoImpacted, brReport := s.buildOPAEvaluationInput(
			ctx, tenant, boundTenantID, req.Msg.ModelReportedConfidence, tainted,
			bpInput, ovInput, req.Msg.McpToolName, string(canonicalInput), changeFreezeActive, hourlyUsed, rootInfraID, now,
		)

		dec, oErr := s.State.OPA.Evaluate(ctx, evalIn)
		if oErr != nil {
			return nil, connect.NewError(connect.CodeInternal, oErr)
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()

		resp := &v1.EvaluateAgentActionResponse{
			EffectiveTier:         regoStringToAutonomyTier(dec.EffectiveTier),
			AuthorizedBlastRadius: protoImpacted,
			RedactedBlastSummary: &v1.AnonymizedBlastRadiusSummary{
				RedactedTenantCount:          int32(brReport.RedactedSummary.RedactedTenantCount),
				RedactedTotalCfsCount:        int32(brReport.RedactedSummary.RedactedTotalCFSCount),
				RedactedProductionCfsCount:   int32(brReport.RedactedSummary.RedactedProductionCFSCount),
				RedactedPlatinumGoldCfsCount: int32(brReport.RedactedSummary.RedactedPlatinumGoldCount),
				RedactedVipCfsCount:          int32(brReport.RedactedSummary.RedactedVIPCFSCount),
				UnresolvedTargetCount:        int32(brReport.RedactedSummary.UnresolvedTargetCount),
			},
			RequiredQuorum: &v1.RequiredApprovalQuorum{
				AllProductionCfsUris:    dec.RequiredQuorum.AllProductionCFSURIs,
				RequireClientProdCosign: dec.RequiredQuorum.RequireClientProdCosign,
				FallbackSpicedbRelation: dec.RequiredQuorum.FallbackSpiceDBRelation,
				EnforceFourEyes:         dec.RequiredQuorum.EnforceFourEyes,
			},
			DenyReasons: dec.DenyReasons,
		}

		// Atomic re-check under mutex before charging Tier-3 blast budget in memory mode!
		if dec.Outcome == "ALLOW_AUTO" && dec.BlastUnitsToCharge > 0 {
			budgetCap := int(tenant.GetAutonomyGovernance().GetTier3HourlyCfsBlastBudget())
			curUsed := s.State.hourlyBlastUnitsUsedLocked(tenantID, now)
			if budgetCap > 0 && curUsed+dec.BlastUnitsToCharge > budgetCap {
				dec.Outcome = "REQUIRE_HUMAN_APPROVAL"
				dec.DenyReasons = append(dec.DenyReasons, "tier3_hourly_cfs_blast_budget_exceeded")
				resp.DenyReasons = dec.DenyReasons
			}
		}

		switch dec.Outcome {
		case "ALLOW_AUTO":
			resp.Outcome = v1.PolicyOutcome_POLICY_OUTCOME_ALLOW_AUTO
			s.State.recordBlastChargeLocked(tenantID, dec.BlastUnitsToCharge, now)
			jti := id.NewV7()
			tok, mErr := s.State.Capabilities.Mint(crypto.CapabilityClaims{
				JTI:                 jti,
				TenantID:            tenantID,
				AgentExecutionID:    req.Msg.AgentExecutionId,
				ConnectorBindingID:  resolvedCBID,
				MCPToolName:         req.Msg.McpToolName,
				ApprovedInputSHA256: payloadJCSHash,
				ExpiresAtUnix:       now.Add(10 * time.Minute).Unix(),
			})
			if mErr != nil {
				return nil, connect.NewError(connect.CodeInternal, mErr)
			}
			resp.ActionCapabilityToken = tok
			resp.CapabilityTokenJti = jti

		case "REQUIRE_HUMAN_APPROVAL":
			resp.Outcome = v1.PolicyOutcome_POLICY_OUTCOME_REQUIRE_HUMAN_APPROVAL
			aprID := s.State.nextID("apr")
			brBytes, _ := json.Marshal(protoImpacted)
			opaBytes, _ := json.Marshal(dec)
			apr := &v1.ApprovalRequestSummary{
				Id:                                 aprID,
				TenantId:                           tenantID,
				SubjectKind:                        "AGENT_MCP_ACTION",
				WorkItemId:                         req.Msg.WorkItemId,
				AgentExecutionId:                   req.Msg.AgentExecutionId,
				RequesterPseudonymId:               caller.SubjectID,
				McpToolName:                        req.Msg.McpToolName,
				ConnectorBindingId:                 resolvedCBID,
				ExpectedTargetPreconditionRevision: precondRev,
				CurrentPayloadJson:                 string(canonicalInput),
				CurrentPayloadJcsSha256:            payloadJCSHash,
				TargetResourceUris:                 targetURIs,
				BlastRadiusReportJson:              string(brBytes),
				OpaDecisionTraceJson:               string(opaBytes),
				Quorum:                             proto.Clone(resp.RequiredQuorum).(*v1.RequiredApprovalQuorum),
				Status:                             "PENDING",
				ExpiresAt:                          timestamppb.New(now.Add(45 * time.Minute)),
				CreatedAt:                          timestamppb.New(now),
			}
			s.State.approvals[aprID] = apr
			if ex, ok := s.State.agentExecs[req.Msg.AgentExecutionId]; ok {
				ex.Status = "AWAITING_HUMAN_QUORUM"
			}
			resp.ApprovalRequestId = aprID
			resp.TemporalApprovalSignalName = temporal.SignalApprovalDecided
			s.State.emitDeltaLocked(apr.TenantId, v1.SyncCollection_SYNC_COLLECTION_APPROVALS, apr.Id, 1, v1.DeltaKind_DELTA_KIND_UPSERT, apr)

		default:
			resp.Outcome = v1.PolicyOutcome_POLICY_OUTCOME_DENY
		}

		resp.AuditSeal = s.State.appendAuditLocked(tenantID, caller, "agent.action_evaluated", "openmsp://mcp/"+req.Msg.McpToolName, map[string]any{
			"outcome":              dec.Outcome,
			"effective_tier":       dec.EffectiveTier,
			"payload_jcs":          payloadJCSHash,
			"connector_binding_id": resolvedCBID,
			"deny_reasons":         dec.DenyReasons,
		})
		return resp, nil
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
		"",
		req.Msg.McpToolName,
		jcsSHA,
		now,
	)
	if vErr != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, vErr)
	}
	if preClaims.AgentExecutionID != "" && strings.TrimSpace(req.Msg.AgentExecutionId) == "" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("agent_execution_id is required when consuming an execution-bound capability token"))
	}

	scopedIdemKey := ""
	if idemKey != "" && strings.TrimSpace(req.Msg.AgentExecutionId) != "" {
		scopedIdemKey = preClaims.JTI + "|" + strings.TrimSpace(req.Msg.AgentExecutionId) + "|" + idemKey
	}

	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		if scopedIdemKey != "" {
			var cached v1.ConsumeActionCapabilityResponse
			if hit, _ := s.State.PGStore.LookupIdempotencyResponse(ctx, sess, tenantID, caller.SubjectID, "ConsumeActionCapability", scopedIdemKey, &cached); hit {
				return connect.NewResponse(&cached), nil
			}
		}
		claims, cErr := s.State.consumeCapabilityContextInternal(ctx, tenantID, req.Msg.AgentExecutionId, "", req.Msg.ActionCapabilityToken, req.Msg.McpToolName, jcsSHA, now, false)
		if cErr != nil {
			return nil, connect.NewError(connect.CodePermissionDenied, cErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "capability.consumed", "openmsp://mcp/"+req.Msg.McpToolName, map[string]any{
			"jti":              claims.JTI,
			"agent_exec_id":    claims.AgentExecutionID,
			"input_jcs_sha256": jcsSHA,
		})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		resp := &v1.ConsumeActionCapabilityResponse{
			Consumed:               true,
			CapabilityTokenJti:     claims.JTI,
			VerifiedInputJcsSha256: jcsSHA,
			AuditSeal:              seal,
		}
		if scopedIdemKey != "" {
			_ = s.State.PGStore.SaveIdempotencyResponse(ctx, sess, tenantID, caller.SubjectID, "ConsumeActionCapability", scopedIdemKey, claims.JTI, resp)
		}
		return connect.NewResponse(resp), nil
	}

	if scopedIdemKey != "" {
		s.State.mu.RLock()
		if cachedResp := s.State.capConsumeByIdem[tenantID+"|"+scopedIdemKey]; cachedResp != nil {
			cloned := proto.Clone(cachedResp).(*v1.ConsumeActionCapabilityResponse)
			s.State.mu.RUnlock()
			return connect.NewResponse(cloned), nil
		}
		s.State.mu.RUnlock()
	}

	claims, cErr := s.State.consumeCapabilityContextInternal(ctx, tenantID, req.Msg.AgentExecutionId, "", req.Msg.ActionCapabilityToken, req.Msg.McpToolName, jcsSHA, now, false)
	if cErr != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, cErr)
	}
	s.State.mu.Lock()
	seal := s.State.appendAuditLocked(tenantID, caller, "capability.consumed", "openmsp://mcp/"+req.Msg.McpToolName, map[string]any{
		"jti":              claims.JTI,
		"agent_exec_id":    claims.AgentExecutionID,
		"input_jcs_sha256": jcsSHA,
	})
	resp := &v1.ConsumeActionCapabilityResponse{
		Consumed:               true,
		CapabilityTokenJti:     claims.JTI,
		VerifiedInputJcsSha256: jcsSHA,
		AuditSeal:              seal,
	}
	if scopedIdemKey != "" {
		if s.State.capConsumeByIdem == nil {
			s.State.capConsumeByIdem = make(map[string]*v1.ConsumeActionCapabilityResponse)
		}
		s.State.capConsumeByIdem[tenantID+"|"+scopedIdemKey] = proto.Clone(resp).(*v1.ConsumeActionCapabilityResponse)
	}
	s.State.mu.Unlock()
	return connect.NewResponse(resp), nil
}

func (s *ControlPlaneServer) ListApprovalRequests(ctx context.Context, req *connect.Request[v1.ListApprovalRequestsRequest]) (*connect.Response[v1.ListApprovalRequestsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("role cannot inspect approval queues"))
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

	var out []*v1.ApprovalRequestSummary
	if s.State.PGStore != nil {
		authMap, aErr := s.State.AuthorizedTenantMapContext(ctx, caller, PermReadOperational, false, minZed)
		if aErr != nil {
			return nil, aErr
		}
		peerJITMap := make(map[string]bool)
		if caller.IsMSP() && s.State.Drivers.Authz == drivers.AuthzSpiceDB && s.State.Authz != nil {
			if peerIDs, zed, pErr := s.State.Authz.LookupAuthorizedTenants(ctx, authz.TypeUser, caller.SubjectID, "approve_jit_msp_peer", authz.ConsistencyAtLeastAsFresh, s.State.CurrentZedToken(), time.Now().UTC()); pErr == nil {
				s.State.RecordZedToken(zed)
				for _, tid := range peerIDs {
					peerJITMap[tid] = true
				}
			}
		}
		combinedMap := make(map[string]bool, len(authMap)+len(peerJITMap))
		for k, v := range authMap {
			if v {
				combinedMap[k] = true
			}
		}
		for k, v := range peerJITMap {
			if v {
				combinedMap[k] = true
			}
		}
		if len(combinedMap) > 0 {
			provID, _ := s.State.ProviderIDs()
			sess := sessionFromAuthMap(caller, combinedMap, provID, "")
			items, lErr := s.State.PGStore.ListApprovalRequests(ctx, sess, req.Msg.Status)
			if lErr != nil {
				return nil, connect.NewError(connect.CodeInternal, lErr)
			}
			for _, apr := range items {
				if len(filterT) > 0 && !filterT[apr.TenantId] {
					continue
				}
				canSee := authMap[apr.TenantId] || (caller.IsMSP() && apr.SubjectKind == "JIT_BREAK_GLASS" && !apr.GetQuorum().GetRequireClientProdCosign() && peerJITMap[apr.TenantId])
				if canSee {
					out = append(out, apr)
				}
			}
		}
	} else {
		s.State.mu.RLock()
		for _, apr := range s.State.approvals {
			if len(filterT) > 0 && !filterT[apr.TenantId] {
				continue
			}
			canSee := s.State.CanAccessTenantLocked(caller, apr.TenantId) ||
				(caller.IsMSP() && apr.SubjectKind == "JIT_BREAK_GLASS" && !apr.GetQuorum().GetRequireClientProdCosign())
			if !canSee {
				continue
			}
			if req.Msg.Status != "" && apr.Status != req.Msg.Status {
				continue
			}
			out = append(out, proto.Clone(apr).(*v1.ApprovalRequestSummary))
		}
		s.State.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	}

	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListApprovalRequestsResponse{
		Items:       paged,
		Page:        pageResp,
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *ControlPlaneServer) GetApprovalRequest(ctx context.Context, req *connect.Request[v1.GetApprovalRequestRequest]) (*connect.Response[v1.GetApprovalRequestResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("role cannot inspect approval requests"))
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)

	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		apr, _, _, gErr := s.State.PGStore.GetApprovalRequestWithMeta(ctx, postgres.SessionContext{
			ScopeMode:           "system_projector",
			ProviderID:          provID,
			AuthorizedTenantIDs: []string{tenantID},
		}, tenantID, req.Msg.ApprovalRequestId)
		if gErr != nil || apr == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("approval request not found"))
		}
		allowPeer := false
		if caller.IsMSP() && apr.SubjectKind == "JIT_BREAK_GLASS" && !apr.GetQuorum().GetRequireClientProdCosign() {
			if s.State.Drivers.Authz == drivers.AuthzSpiceDB && s.State.Authz != nil {
				ok, zed, _ := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
					ResourceType: authz.TypeTenantOrg,
					ResourceID:   tenantID,
					Permission:   "approve_jit_msp_peer",
					SubjectType:  authz.TypeUser,
					SubjectID:    caller.SubjectID,
					Consistency:  authz.ConsistencyAtLeastAsFresh,
					MinZedToken:  minZed,
					Now:          time.Now().UTC(),
				})
				s.State.RecordZedToken(zed)
				allowPeer = ok
			} else {
				allowPeer = true
			}
		}
		if !allowPeer {
			if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, minZed); err != nil {
				return nil, err
			}
		}
		return connect.NewResponse(&v1.GetApprovalRequestResponse{Approval: apr}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	apr, ok := s.State.approvals[req.Msg.ApprovalRequestId]
	if !ok || apr.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("approval request not found"))
	}
	canSee := s.State.CanAccessTenantLocked(caller, apr.TenantId) ||
		(caller.IsMSP() && apr.SubjectKind == "JIT_BREAK_GLASS" && !apr.GetQuorum().GetRequireClientProdCosign())
	if !canSee {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("not authorized to inspect approval request"))
	}
	return connect.NewResponse(&v1.GetApprovalRequestResponse{Approval: proto.Clone(apr).(*v1.ApprovalRequestSummary)}), nil
}

func toolMatchesConnectorType(connectorType, toolName string) bool {
	prefix := strings.ToLower(strings.TrimSpace(strings.Split(toolName, ".")[0]))
	ct := strings.ToLower(strings.TrimSpace(connectorType))
	if prefix == "" || ct == "" {
		return false
	}
	switch prefix {
	case "k8s":
		return ct == "cloud.kubernetes" || strings.Contains(ct, "kubernetes") || strings.Contains(ct, "k8s")
	case "catalog":
		return strings.HasPrefix(ct, "gitops.")
	default:
		return strings.Contains(ct, prefix)
	}
}

func validateConnectorTypeForTool(cb *v1.ConnectorBinding, toolName string) error {
	if cb == nil {
		return nil
	}
	if !toolMatchesConnectorType(cb.ConnectorType, toolName) {
		return connect.NewError(
			connect.CodeFailedPrecondition,
			fmt.Errorf("tool_connector_type_mismatch: connector_binding %q (%s) is incompatible with MCP tool %q", cb.Id, cb.ConnectorType, toolName),
		)
	}
	return nil
}

func (s *ControlPlaneServer) findConnectorForToolLocked(tenantID, toolName string) (*v1.ConnectorBinding, error) {
	var matches []*v1.ConnectorBinding
	for _, cb := range s.State.connectors {
		if cb == nil || cb.TenantId != tenantID || !cb.Enabled {
			continue
		}
		if toolMatchesConnectorType(cb.ConnectorType, toolName) {
			matches = append(matches, cb)
		}
	}
	if len(matches) == 0 {
		return nil, nil
	}
	if len(matches) > 1 {
		return nil, connect.NewError(
			connect.CodeFailedPrecondition,
			fmt.Errorf("ambiguous connector bindings: %d enabled bindings match MCP tool %q for tenant %q; specify explicit connector_binding_id", len(matches), toolName, tenantID),
		)
	}
	return matches[0], nil
}

func (s *ControlPlaneServer) findConnectorForToolPostgres(ctx context.Context, sess postgres.SessionContext, tenantID, toolName string) (*v1.ConnectorBinding, error) {
	cbs, err := s.State.PGStore.ListConnectorBindings(ctx, sess, tenantID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	var matches []*v1.ConnectorBinding
	for _, cb := range cbs {
		if cb != nil && cb.Enabled && toolMatchesConnectorType(cb.ConnectorType, toolName) {
			matches = append(matches, cb)
		}
	}
	if len(matches) == 0 {
		return nil, nil
	}
	if len(matches) > 1 {
		return nil, connect.NewError(
			connect.CodeFailedPrecondition,
			fmt.Errorf("ambiguous connector bindings: %d enabled bindings match MCP tool %q for tenant %q; specify explicit connector_binding_id", len(matches), toolName, tenantID),
		)
	}
	return matches[0], nil
}

func (s *ControlPlaneServer) authorizeSpiceDBApprovalVote(
	ctx context.Context,
	caller CallerPrincipal,
	tenantID string,
	apr *v1.ApprovalRequestSummary,
	sharedInfraEscalation bool,
	isEligibleClient bool,
	now time.Time,
) ([]string, error) {
	if s.State.Drivers.Authz != drivers.AuthzSpiceDB || s.State.Authz == nil {
		return append([]string(nil), apr.GetQuorum().GetAllProductionCfsUris()...), nil
	}
	provID, _ := s.State.ProviderIDs()

	if apr.SubjectKind == "JIT_BREAK_GLASS" {
		perm := "approve_jit_msp_peer"
		if apr.GetQuorum().GetRequireClientProdCosign() {
			perm = "approve_jit_customer_lockbox"
		}
		allowed, zed, err := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeTenantOrg,
			ResourceID:   tenantID,
			Permission:   perm,
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  authz.ConsistencyFullyConsistent,
			Now:          now,
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, err)
		}
		s.State.RecordZedToken(zed)
		if !allowed {
			return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("SpiceDB denied %s on tenant %q", perm, tenantID))
		}
		return nil, nil
	}

	if sharedInfraEscalation && !isEligibleClient {
		allowed, zed, err := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeProviderOrg,
			ResourceID:   provID,
			Permission:   "approve_shared_infra_escalation",
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  authz.ConsistencyFullyConsistent,
			Now:          now,
		})
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, err)
		}
		s.State.RecordZedToken(zed)
		if !allowed {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("SpiceDB denied provider_org#approve_shared_infra_escalation"))
		}
	}

	tenantPerm := "approve_tier2_remediation"
	cfsPerm := "approve_production_mutation"
	if isEligibleClient {
		tenantPerm = "approve_client_only_remediation"
		cfsPerm = "approve_client_production_signoff"
	}

	var satisfied []string
	allProd := apr.GetQuorum().GetAllProductionCfsUris()
	if len(allProd) > 0 {
		for _, cfsURI := range allProd {
			cfsObj := authz.SafeObjectID("cfs:"+tenantID, cfsURI)
			okCFS, zed, cErr := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
				ResourceType: authz.TypeCustomerFacingService,
				ResourceID:   cfsObj,
				Permission:   cfsPerm,
				SubjectType:  authz.TypeUser,
				SubjectID:    caller.SubjectID,
				Consistency:  authz.ConsistencyFullyConsistent,
				Now:          now,
			})
			if cErr != nil {
				return nil, connect.NewError(connect.CodeUnavailable, cErr)
			}
			s.State.RecordZedToken(zed)
			if okCFS {
				satisfied = append(satisfied, cfsURI)
			}
		}
	}

	if len(satisfied) == 0 {
		allowed, zed, tErr := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeTenantOrg,
			ResourceID:   tenantID,
			Permission:   tenantPerm,
			SubjectType:  authz.TypeUser,
			SubjectID:    caller.SubjectID,
			Consistency:  authz.ConsistencyFullyConsistent,
			Now:          now,
		})
		if tErr != nil {
			return nil, connect.NewError(connect.CodeUnavailable, tErr)
		}
		s.State.RecordZedToken(zed)
		if !allowed {
			return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("SpiceDB denied %s on tenant %q", tenantPerm, tenantID))
		}
		satisfied = append([]string(nil), allProd...)
	}
	return satisfied, nil
}

func evaluateQuorumCompletion(apr *v1.ApprovalRequestSummary) bool {
	mspApproveCount := 0
	clientApproveCount := 0
	satisfiedSet := make(map[string]bool)
	for _, d := range apr.Decisions {
		if d.Approved && d.ApprovedPayloadJcsSha256 == apr.CurrentPayloadJcsSha256 {
			if d.ApproverIsClientRole {
				clientApproveCount++
			} else {
				mspApproveCount++
			}
			for _, u := range d.SatisfiedCfsUris {
				satisfiedSet[u] = true
			}
		}
	}
	if apr.SubjectKind == "JIT_BREAK_GLASS" {
		if apr.GetQuorum().GetRequireClientProdCosign() {
			return clientApproveCount >= 1
		}
		return mspApproveCount >= 1
	}
	for _, reqCFS := range apr.GetQuorum().GetAllProductionCfsUris() {
		if !satisfiedSet[reqCFS] {
			return false
		}
	}
	if apr.GetQuorum().GetRequireClientProdCosign() {
		return mspApproveCount >= 1 && clientApproveCount >= 1
	}
	return (mspApproveCount + clientApproveCount) >= 1
}

// parseApprovalAmendment enforces W01: amend requests (`amend_only=true` or non-nil
// `modified_payload_json`) MUST carry a non-blank, valid JSON payload whose canonical JCS
// digest differs from the current revision and MUST NEVER fall through to record a vote.
func parseApprovalAmendment(msg *v1.DecideApprovalRequestRequest, currentJCS string) (isAmend bool, canonicalNew []byte, newJCS string, err error) {
	if !msg.AmendOnly && msg.ModifiedPayloadJson == nil {
		return false, nil, "", nil
	}
	if msg.ModifiedPayloadJson == nil || strings.TrimSpace(*msg.ModifiedPayloadJson) == "" {
		return true, nil, "", connect.NewError(connect.CodeInvalidArgument, errors.New("modified_payload_json cannot be empty or whitespace when amending an approval payload"))
	}
	canonicalNew, newJCS, jcsErr := audit.CanonicalizeJCS(json.RawMessage(strings.TrimSpace(*msg.ModifiedPayloadJson)))
	if jcsErr != nil {
		return true, nil, "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid modified_payload_json: %w", jcsErr))
	}
	if newJCS == currentJCS {
		return true, nil, "", connect.NewError(connect.CodeInvalidArgument, errors.New("modified_payload_json does not change the canonical payload"))
	}
	return true, canonicalNew, newJCS, nil
}

func (s *ControlPlaneServer) DecideApprovalRequest(ctx context.Context, req *connect.Request[v1.DecideApprovalRequestRequest]) (*connect.Response[v1.DecideApprovalRequestResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.IntelligenceServiceDecideApprovalRequestProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.DecideApprovalRequestResponse, error) {
		nowTime := time.Now().UTC()
		if s.State.PGStore != nil {
			res, pErr := s.decideApprovalRequestPostgres(ctx, caller, tenantID, req.Msg, nowTime)
			if pErr != nil {
				return nil, pErr
			}
			return res.Msg, nil
		}

		s.State.mu.Lock()
		apr, ok := s.State.approvals[req.Msg.ApprovalRequestId]
		if !ok || apr.TenantId != tenantID {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("approval request not found"))
		}

		allowPeerJitApprove := caller.IsMSP() && apr.SubjectKind == "JIT_BREAK_GLASS" && !apr.GetQuorum().GetRequireClientProdCosign()
		if !allowPeerJitApprove {
			if err := s.State.CheckPermissionLocked(caller, tenantID, PermReadOperational); err != nil {
				s.State.mu.Unlock()
				return nil, err
			}
		}

		if apr.Status != "PENDING" {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("approval request is already %s", apr.Status))
		}
		if apr.ExpiresAt != nil && nowTime.After(apr.ExpiresAt.AsTime()) {
			apr.Status = "EXPIRED"
			apr.ResolvedAt = timestamppb.New(nowTime)
			s.State.emitDeltaLocked(apr.TenantId, v1.SyncCollection_SYNC_COLLECTION_APPROVALS, apr.Id, int64(len(apr.Decisions)+1), v1.DeltaKind_DELTA_KIND_UPSERT, apr)
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("approval request has expired"))
		}

		sharedInfraEscalation := apr.GetQuorum().GetFallbackSpicedbRelation() == "provider_org#approve_shared_infra_escalation"
		isEligibleMSP := caller.CanApproveMSPQuorum(sharedInfraEscalation)
		isEligibleClient := caller.CanApproveClientQuorum() && caller.BoundTenantID == apr.TenantId
		if !isEligibleMSP && !isEligibleClient {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q is not eligible to approve this quorum (shared_infra_escalation=%v)", caller.Role, sharedInfraEscalation))
		}

		if req.Msg.ExpectedPayloadJcsSha256 != "" && req.Msg.ExpectedPayloadJcsSha256 != apr.CurrentPayloadJcsSha256 {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("payload JCS SHA-256 mismatch (payload was modified since inspection)"))
		}

		isAmend, canonicalNew, newJCS, amendErr := parseApprovalAmendment(req.Msg, apr.CurrentPayloadJcsSha256)
		if amendErr != nil {
			s.State.mu.Unlock()
			return nil, amendErr
		}
		if isAmend {
			if apr.SubjectKind == "JIT_BREAK_GLASS" {
				s.State.mu.Unlock()
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("JIT break-glass approval payloads cannot be modified"))
			}
			if !caller.IsMSP() && caller.Role != "client_admin" {
				s.State.mu.Unlock()
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or client_admin may modify proposed MCP payloads"))
			}

			expectedBeforeAmend := apr.CurrentPayloadJcsSha256
			tenantCopy := proto.Clone(s.State.tenants[apr.TenantId]).(*v1.Tenant)
			tainted := true
			if ex, hasEx := s.State.agentExecs[apr.AgentExecutionId]; hasEx {
				tainted = ex.TaintedUntrustedInput
			}
			bpInput, ovInput := s.resolveBlueprintAndOverrideLocked(apr.TenantId, apr.WorkItemId)
			changeFreeze := s.isChangeFreezeActiveLocked(apr.TenantId, nowTime)
			hourlyUsed := s.State.hourlyBlastUnitsUsedLocked(apr.TenantId, nowTime)
			_, rootInfraID := s.State.ProviderIDs()
			toolName := apr.McpToolName
			s.State.mu.Unlock()

			evalIn, newTargets, newImpacted, _ := s.buildOPAEvaluationInput(
				ctx, tenantCopy, tenantCopy.Id, 0.95, tainted,
				bpInput, ovInput, toolName, string(canonicalNew), changeFreeze, hourlyUsed, rootInfraID, nowTime,
			)
			dec, evalErr := s.State.OPA.Evaluate(ctx, evalIn)
			if evalErr != nil {
				return nil, connect.NewError(connect.CodeInternal, evalErr)
			}
			if dec.Outcome == "DENY" {
				return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("modified payload rejected by OPA policy: %s", strings.Join(dec.DenyReasons, ", ")))
			}

			s.State.mu.Lock()
			defer s.State.mu.Unlock()
			if apr.Status != "PENDING" || apr.CurrentPayloadJcsSha256 != expectedBeforeAmend {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("approval status or payload changed concurrently"))
			}
			brBytes, _ := json.Marshal(newImpacted)
			opaBytes, _ := json.Marshal(dec)
			apr.CurrentPayloadJson = string(canonicalNew)
			apr.CurrentPayloadJcsSha256 = newJCS
			apr.ExpectedTargetPreconditionRevision = extractToolPreconditionRevision(string(canonicalNew), "")
			apr.TargetResourceUris = newTargets
			apr.BlastRadiusReportJson = string(brBytes)
			apr.OpaDecisionTraceJson = string(opaBytes)
			apr.Quorum = &v1.RequiredApprovalQuorum{
				AllProductionCfsUris:    dec.RequiredQuorum.AllProductionCFSURIs,
				RequireClientProdCosign: apr.GetQuorum().GetRequireClientProdCosign() || dec.RequiredQuorum.RequireClientProdCosign,
				FallbackSpicedbRelation: dec.RequiredQuorum.FallbackSpiceDBRelation,
				EnforceFourEyes:         true,
			}
			apr.Decisions = nil
			apr.LastModifierPseudonymId = caller.SubjectID

			s.State.emitDeltaLocked(apr.TenantId, v1.SyncCollection_SYNC_COLLECTION_APPROVALS, apr.Id, 2, v1.DeltaKind_DELTA_KIND_UPSERT, apr)
			seal := s.State.appendAuditLocked(apr.TenantId, caller, "approval.payload_modified", "openmsp://approval/"+apr.Id, map[string]any{
				"new_jcs_sha256": newJCS,
				"modifier":       caller.SubjectID,
			})
			return &v1.DecideApprovalRequestResponse{
				Approval:             proto.Clone(apr).(*v1.ApprovalRequestSummary),
				QuorumFullySatisfied: false,
				Consistency:          s.State.nextConsistency(),
				AuditSeal:            seal,
			}, nil
		}

		if apr.GetQuorum().GetEnforceFourEyes() {
			if caller.SubjectID == id.CanonicalOrV5("actor", apr.RequesterPseudonymId) {
				s.State.mu.Unlock()
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("four-eyes violation: requester cannot self-approve"))
			}
			if apr.LastModifierPseudonymId != "" && caller.SubjectID == id.CanonicalOrV5("actor", apr.LastModifierPseudonymId) {
				s.State.mu.Unlock()
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("four-eyes violation: payload modifier cannot approve their own edit"))
			}
		}

		for _, existingDec := range apr.Decisions {
			if id.CanonicalOrV5("actor", existingDec.ApproverPseudonymId) == caller.SubjectID && existingDec.ApprovedPayloadJcsSha256 == apr.CurrentPayloadJcsSha256 {
				s.State.mu.Unlock()
				return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("approver has already voted on this payload revision"))
			}
		}

		var preResolvedCB *v1.ConnectorBinding
		if req.Msg.Approved && apr.SubjectKind != "JIT_BREAK_GLASS" {
			if pinnedID := strings.TrimSpace(apr.ConnectorBindingId); pinnedID != "" {
				pinnedCB, hasPinned := s.State.connectors[pinnedID]
				if !hasPinned || pinnedCB == nil || pinnedCB.TenantId != apr.TenantId || !pinnedCB.Enabled {
					s.State.mu.Unlock()
					return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("pinned connector_binding_id is missing or disabled"))
				}
				if mErr := validateConnectorTypeForTool(pinnedCB, apr.McpToolName); mErr != nil {
					s.State.mu.Unlock()
					return nil, mErr
				}
				preResolvedCB = pinnedCB
			} else {
				var fErr error
				preResolvedCB, fErr = s.findConnectorForToolLocked(apr.TenantId, apr.McpToolName)
				if fErr != nil {
					s.State.mu.Unlock()
					return nil, fErr
				}
			}
		}

		now := timestamppb.New(nowTime)
		decRec := &v1.ApprovalDecisionRecord{
			Id:                       s.State.nextID("adec"),
			ApproverPseudonymId:      caller.SubjectID,
			ApprovedPayloadJcsSha256: apr.CurrentPayloadJcsSha256,
			ApproverIsClientRole:     isEligibleClient,
			SatisfiedCfsUris:         append([]string(nil), apr.GetQuorum().GetAllProductionCfsUris()...),
			Approved:                 req.Msg.Approved,
			DecisionReason:           req.Msg.DecisionReason,
			DecidedAt:                now,
		}
		apr.Decisions = append(apr.Decisions, decRec)

		var (
			quorumSatisfied bool
			mintedJTI       string
			queuedEdgeID    string
			pendingEdgeCall func() error
		)

		if !req.Msg.Approved {
			apr.Status = "REJECTED"
			apr.ResolvedAt = now
			if ex, hasEx := s.State.agentExecs[apr.AgentExecutionId]; hasEx {
				ex.Status = "APPROVAL_REJECTED"
				ex.CompletedAt = now
				s.State.notifyTraceUpdatedLocked()
			}
			if apr.SubjectKind == "JIT_BREAK_GLASS" {
				delete(s.State.jitGrants, apr.TenantId+"|"+apr.RequesterPseudonymId)
			}
		} else {
			quorumSatisfied = evaluateQuorumCompletion(apr)
			if quorumSatisfied {
				apr.Status = "APPROVED"
				apr.ResolvedAt = now
				apr.Quorum.SatisfiedCfsUris = append([]string(nil), apr.Quorum.AllProductionCfsUris...)

				if apr.SubjectKind == "JIT_BREAK_GLASS" {
					gk := apr.TenantId + "|" + apr.RequesterPseudonymId
					dur := 1800
					if g, hasG := s.State.jitGrants[gk]; hasG && g.DurationSeconds > 0 {
						dur = g.DurationSeconds
					}
					s.State.jitGrants[gk] = &jitElevationGrant{
						TenantID:          apr.TenantId,
						SubjectID:         apr.RequesterPseudonymId,
						ApprovalRequestID: apr.Id,
						DurationSeconds:   dur,
						State:             v1.JitGrantState_JIT_GRANT_STATE_ACTIVE,
						ExpiresAt:         nowTime.Add(time.Duration(dur) * time.Second),
					}
				} else {
					cb := preResolvedCB
					cbID := ""
					if cb != nil {
						cbID = cb.Id
					}
					isEdge := cb != nil && cb.ExecutionPlane == "EDGE_MTLS" && cb.EdgeZone != ""

					mintedJTI = id.NewV7()
					tok, mErr := s.State.Capabilities.Mint(crypto.CapabilityClaims{
						JTI:                 mintedJTI,
						TenantID:            apr.TenantId,
						AgentExecutionID:    apr.AgentExecutionId,
						ConnectorBindingID:  cbID,
						MCPToolName:         apr.McpToolName,
						ApprovedInputSHA256: apr.CurrentPayloadJcsSha256,
						ExpiresAtUnix:       nowTime.Add(10 * time.Minute).Unix(),
					})
					if mErr != nil {
						s.State.mu.Unlock()
						return nil, connect.NewError(connect.CodeInternal, mErr)
					}

					if isEdge {
						edgeRawID := s.State.nextID("edge-task")
						queuedEdgeID = edgeRawID
						tenantIDCopy := apr.TenantId
						edgeZoneCopy := cb.EdgeZone
						execIDCopy := apr.AgentExecutionId
						cbIDCopy := cb.Id
						secretRefCopy := cb.SecretRefUri
						cfgEndpointCopy, cfgAuthModeCopy := ExtractConnectorBindingEndpointAndAuthMode(cb.ConfigPayloadJson)
						precondCopy := extractToolPreconditionRevision(apr.CurrentPayloadJson, apr.ExpectedTargetPreconditionRevision)
						toolCopy := apr.McpToolName
						payloadCopy := apr.CurrentPayloadJson
						aprIDCopy := apr.Id
						pendingEdgeCall = func() error {
							return s.edgeDispatcher().EnqueueEdgeTaskContext(ctx, tenantIDCopy, edgeZoneCopy, execIDCopy, edgeRawID, &v1.EdgeTaskEnvelope{
								IdempotencyKey:                     "quorum-" + aprIDCopy,
								ConnectorBindingId:                 cbIDCopy,
								McpToolName:                        toolCopy,
								ToolInputJson:                      payloadCopy,
								ActionCapabilityToken:              tok,
								SecretRefUri:                       secretRefCopy,
								ConfiguredEndpointUrl:              cfgEndpointCopy,
								AuthMode:                           cfgAuthModeCopy,
								ExpectedTargetPreconditionRevision: precondCopy,
								ExpireExecutionAt:                  timestamppb.New(nowTime.Add(DefaultEdgeTaskMaxTTL)),
							})
						}
					} else {
						sealedCap, sErr := s.State.KMS.SealTenantEnvelope(ctx, apr.TenantId, []byte(tok), approvalCapabilityAAD(apr.TenantId, apr.Id))
						if sErr != nil {
							s.State.mu.Unlock()
							return nil, connect.NewError(connect.CodeInternal, sErr)
						}
						s.State.sealedApprovalCaps[apr.TenantId+"|"+apr.Id] = sealedCap
					}

					if ex, hasEx := s.State.agentExecs[apr.AgentExecutionId]; hasEx {
						nextIdx := int64(len(s.State.agentTraces[ex.Id]) + 1)
						if isEdge {
							ex.Status = "DISPATCHED_TO_EDGE"
							s.State.agentTraces[ex.Id] = append(s.State.agentTraces[ex.Id], &v1.AgentTraceFrame{
								StepIndex:           nextIdx,
								Phase:               v1.TracePhase_TRACE_PHASE_ACT_MCP,
								Summary:             fmt.Sprintf("Quorum satisfied (`%s`). Minted single-use JTI `%s` and queued AEAD-sealed EdgeTask `%s` for zone `%s`.", apr.Id, mintedJTI, queuedEdgeID, cb.EdgeZone),
								TokenizedDetailJson: apr.CurrentPayloadJson,
								Timestamp:           now,
							})
						} else {
							ex.Status = "APPROVED_READY_FOR_WORKER"
							s.State.agentTraces[ex.Id] = append(s.State.agentTraces[ex.Id], &v1.AgentTraceFrame{
								StepIndex:           nextIdx,
								Phase:               v1.TracePhase_TRACE_PHASE_OPA_GATE,
								Summary:             fmt.Sprintf("Quorum satisfied (`%s`). Sealed single-use JTI `%s` under Tenant KEK for worker redemption.", apr.Id, mintedJTI),
								TokenizedDetailJson: apr.CurrentPayloadJson,
								Timestamp:           now,
							})
						}
						s.State.notifyTraceUpdatedLocked()
					}
					if wi, hasWI := s.State.workItems[apr.WorkItemId]; hasWI {
						s.State.timelines[wi.Id] = append(s.State.timelines[wi.Id], &v1.TimelineEntry{
							Id:                s.State.nextID("tle"),
							TenantId:          wi.TenantId,
							WorkItemId:        wi.Id,
							EntryType:         "QUORUM_APPROVED",
							Visibility:        v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
							AuthorPseudonymId: caller.SubjectID,
							AuthorKind:        caller.Role,
							BodyTokenizedMd:   fmt.Sprintf("Four-eyes quorum satisfied for `%s` (JCS `%s`, JTI `%s`). Dispatched authorized remediation.", apr.McpToolName, apr.CurrentPayloadJcsSha256[:12], mintedJTI[:12]),
							CreatedAt:         now,
						})
						s.State.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi)
					}
				}
			}
		}

		s.State.emitDeltaLocked(apr.TenantId, v1.SyncCollection_SYNC_COLLECTION_APPROVALS, apr.Id, int64(len(apr.Decisions)+2), v1.DeltaKind_DELTA_KIND_UPSERT, apr)
		seal := s.State.appendAuditLocked(apr.TenantId, caller, "approval.decided", "openmsp://approval/"+apr.Id, map[string]any{
			"approved":         req.Msg.Approved,
			"jcs_sha256":       apr.CurrentPayloadJcsSha256,
			"quorum_satisfied": quorumSatisfied,
			"jti":              mintedJTI,
		})
		aprSnapshot := proto.Clone(apr).(*v1.ApprovalRequestSummary)
		resp := &v1.DecideApprovalRequestResponse{
			Approval:             aprSnapshot,
			QuorumFullySatisfied: quorumSatisfied,
			Consistency:          s.State.nextConsistency(),
			AuditSeal:            seal,
			CapabilityTokenJti:   mintedJTI,
			QueuedEdgeTaskId:     queuedEdgeID,
		}
		s.State.mu.Unlock()

		if pendingEdgeCall != nil {
			if err := pendingEdgeCall(); err != nil {
				return nil, connect.NewError(connect.CodeInternal, err)
			}
		}
		if (quorumSatisfied || !req.Msg.Approved) && aprSnapshot.SubjectKind != "JIT_BREAK_GLASS" && s.State.Temporal != nil {
			wfID, runID := s.resolveExecutionWorkflowID(ctx, tenantID, aprSnapshot.AgentExecutionId, aprSnapshot.WorkItemId)
			if wfID != "" {
				_ = s.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
					DispatchKind: "signal_approval",
					TenantID:     tenantID,
					WorkflowID:   wfID,
					RunID:        runID,
					SignalName:   temporal.SignalApprovalDecided,
					ApprovalSignal: &temporal.ApprovalDecisionSignalPayload{
						TenantID:              tenantID,
						ApprovalRequestID:     aprSnapshot.Id,
						AgentExecutionID:      aprSnapshot.AgentExecutionId,
						WorkItemID:            aprSnapshot.WorkItemId,
						Approved:              quorumSatisfied && req.Msg.Approved,
						ApprovedPayloadJSON:   aprSnapshot.CurrentPayloadJson,
						ApprovedPayloadSHA256: aprSnapshot.CurrentPayloadJcsSha256,
						CapabilityTokenJTI:    mintedJTI,
						DispatchedEdgeTaskID:  queuedEdgeID,
						DecisionReason:        req.Msg.DecisionReason,
					},
				})
			}
		}
		return resp, nil
	})
}

func (s *ControlPlaneServer) decideApprovalRequestPostgres(
	ctx context.Context,
	caller CallerPrincipal,
	tenantID string,
	msg *v1.DecideApprovalRequestRequest,
	nowTime time.Time,
) (*connect.Response[v1.DecideApprovalRequestResponse], error) {
	provID, rootInfraID := s.State.ProviderIDs()
	sysSess := postgres.SessionContext{
		ScopeMode:           "system_projector",
		ProviderID:          provID,
		AuthorizedTenantIDs: []string{tenantID},
		WriteTenantID:       tenantID,
	}

	apr, _, modifierIDs, gErr := s.State.PGStore.GetApprovalRequestWithMeta(ctx, sysSess, tenantID, msg.ApprovalRequestId)
	if gErr != nil || apr == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("approval request not found"))
	}

	sharedInfraEscalation := apr.GetQuorum().GetFallbackSpicedbRelation() == "provider_org#approve_shared_infra_escalation"
	isEligibleMSP := caller.CanApproveMSPQuorum(sharedInfraEscalation)
	isEligibleClient := caller.CanApproveClientQuorum() && caller.BoundTenantID == tenantID
	if !isEligibleMSP && !isEligibleClient {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("role %q is not eligible to approve this quorum", caller.Role))
	}

	allowPeerJitApprove := caller.IsMSP() && apr.SubjectKind == "JIT_BREAK_GLASS" && !apr.GetQuorum().GetRequireClientProdCosign()
	if !allowPeerJitApprove {
		if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, true); err != nil {
			return nil, err
		}
	}

	satisfiedCFS, spErr := s.authorizeSpiceDBApprovalVote(ctx, caller, tenantID, apr, sharedInfraEscalation, isEligibleClient, nowTime)
	if spErr != nil {
		return nil, spErr
	}

	if apr.Status != "PENDING" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("approval request is already %s", apr.Status))
	}
	if apr.ExpiresAt != nil && nowTime.After(apr.ExpiresAt.AsTime()) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("approval request has expired"))
	}
	if msg.ExpectedPayloadJcsSha256 != "" && msg.ExpectedPayloadJcsSha256 != apr.CurrentPayloadJcsSha256 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("payload JCS SHA-256 mismatch (payload was modified since inspection)"))
	}

	decisionSess := postgres.SessionContext{
		ScopeMode:           postgres.MapRoleToScopeMode(caller.Role),
		ProviderID:          provID,
		ActorPseudonymID:    caller.SubjectID,
		AuthorizedTenantIDs: []string{tenantID},
		WriteTenantID:       tenantID,
	}

	isAmend, canonicalNew, newJCS, amendErr := parseApprovalAmendment(msg, apr.CurrentPayloadJcsSha256)
	if amendErr != nil {
		return nil, amendErr
	}
	if isAmend {
		if apr.SubjectKind == "JIT_BREAK_GLASS" {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("JIT break-glass approval payloads cannot be modified"))
		}
		if !caller.IsMSP() && caller.Role != "client_admin" {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or client_admin may modify proposed MCP payloads"))
		}
		tenant, exists, _ := s.State.LookupTenantInternal(ctx, tenantID)
		if !exists || tenant == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
		}
		tainted := true
		if apr.AgentExecutionId != "" {
			if ex, eErr := s.State.PGStore.GetAgentExecution(ctx, sysSess, tenantID, apr.AgentExecutionId); eErr == nil && ex != nil {
				tainted = ex.TaintedUntrustedInput
			}
		}
		bpInput, ovInput := s.resolveBlueprintAndOverridePostgres(ctx, sysSess, tenantID, apr.WorkItemId)
		changeFreeze := s.isChangeFreezeActivePostgres(ctx, sysSess, tenantID, nowTime)
		hourlyUsed, _ := s.State.PGStore.GetSlidingHourBlastUnitsUsed(ctx, sysSess, tenantID, nowTime.Add(-1*time.Hour))

		evalIn, _, _, _ := s.buildOPAEvaluationInput(
			ctx, tenant, tenant.Id, 0.95, tainted,
			bpInput, ovInput, apr.McpToolName, string(canonicalNew), changeFreeze, int(hourlyUsed), rootInfraID, nowTime,
		)
		dec, evalErr := s.State.OPA.Evaluate(ctx, evalIn)
		if evalErr != nil {
			return nil, connect.NewError(connect.CodeInternal, evalErr)
		}
		if dec.Outcome == "DENY" {
			return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("modified payload rejected by OPA policy: %s", strings.Join(dec.DenyReasons, ", ")))
		}

		auditIn := s.State.BuildAuditInput(tenantID, caller, "approval.payload_modified", "openmsp://approval/"+apr.Id, map[string]any{
			"new_jcs_sha256": newJCS,
			"modifier":       caller.SubjectID,
		})
		updatedApr, sealed, mErr := s.State.PGStore.ModifyApprovalPayloadWithAudit(ctx, decisionSess, tenantID, apr.Id, caller.SubjectID, string(canonicalNew), newJCS, true, &auditIn)
		if mErr != nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, mErr)
		}
		var seal *v1.AuditSeal
		if sealed != nil {
			seal = auditEntryToProto(*sealed)
		}
		return connect.NewResponse(&v1.DecideApprovalRequestResponse{
			Approval:             updatedApr,
			QuorumFullySatisfied: false,
			Consistency:          s.State.nextConsistency(),
			AuditSeal:            seal,
		}), nil
	}

	if apr.GetQuorum().GetEnforceFourEyes() {
		if caller.SubjectID == id.CanonicalOrV5("actor", apr.RequesterPseudonymId) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("four-eyes violation: requester cannot self-approve"))
		}
		for _, modID := range modifierIDs {
			if caller.SubjectID == id.CanonicalOrV5("actor", modID) {
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("four-eyes violation: payload modifier cannot approve their own edit"))
			}
		}
	}
	for _, existingDec := range apr.Decisions {
		if id.CanonicalOrV5("actor", existingDec.ApproverPseudonymId) == caller.SubjectID && existingDec.ApprovedPayloadJcsSha256 == apr.CurrentPayloadJcsSha256 {
			return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("approver has already voted on this payload revision"))
		}
	}

	var cb *v1.ConnectorBinding
	if msg.Approved && apr.SubjectKind != "JIT_BREAK_GLASS" {
		if pinnedID := strings.TrimSpace(apr.ConnectorBindingId); pinnedID != "" {
			pinnedCB, cbErr := s.State.PGStore.GetConnectorBinding(ctx, sysSess, tenantID, pinnedID)
			if cbErr != nil || pinnedCB == nil || pinnedCB.TenantId != tenantID || !pinnedCB.Enabled {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("pinned connector_binding_id is missing or disabled"))
			}
			if mErr := validateConnectorTypeForTool(pinnedCB, apr.McpToolName); mErr != nil {
				return nil, mErr
			}
			cb = pinnedCB
		} else {
			var fErr error
			cb, fErr = s.findConnectorForToolPostgres(ctx, sysSess, tenantID, apr.McpToolName)
			if fErr != nil {
				return nil, fErr
			}
		}
	}
	wfID, runID := s.resolveExecutionWorkflowID(ctx, tenantID, apr.AgentExecutionId, apr.WorkItemId)

	var (
		mintedJTI        string
		queuedEdgeID     string
		dispatchedSignal *temporal.WALDispatchEnvelope
	)

	auditIn := s.State.BuildAuditInput(tenantID, caller, "approval.decided", "openmsp://approval/"+apr.Id, map[string]any{
		"approved":   msg.Approved,
		"jcs_sha256": apr.CurrentPayloadJcsSha256,
	})
	updatedApr, quorumSatisfied, sealed, cErr := s.State.PGStore.CastApprovalDecisionAtomic(
		ctx,
		decisionSess,
		tenantID,
		apr.Id,
		caller.SubjectID,
		apr.RequesterPseudonymId,
		apr.CurrentPayloadJcsSha256,
		isEligibleClient,
		msg.Approved,
		satisfiedCFS,
		msg.DecisionReason,
		func(cur *v1.ApprovalRequestSummary, _ string) string {
			if evaluateQuorumCompletion(cur) {
				return "approved"
			}
			return "pending"
		},
		true,
		&auditIn,
		func(tx pgx.Tx, resolvedApr *v1.ApprovalRequestSummary, newSQLStatus string) error {
			if resolvedApr.SubjectKind == "JIT_BREAK_GLASS" {
				return nil
			}
			if newSQLStatus == "rejected" {
				if resolvedApr.AgentExecutionId != "" {
					if uErr := postgres.UpdateAgentExecutionStatusTx(ctx, tx, tenantID, resolvedApr.AgentExecutionId, "APPROVAL_REJECTED", true, nil); uErr != nil {
						return uErr
					}
				}
			} else if newSQLStatus == "approved" {
				cbID := ""
				if cb != nil {
					cbID = cb.Id
				}
				isEdge := cb != nil && cb.Enabled && cb.ExecutionPlane == "EDGE_MTLS" && cb.EdgeZone != ""
				mintedJTI = id.NewV7()
				expiresAt := nowTime.Add(10 * time.Minute)
				tok, mErr := s.State.Capabilities.Mint(crypto.CapabilityClaims{
					JTI:                 mintedJTI,
					TenantID:            tenantID,
					AgentExecutionID:    resolvedApr.AgentExecutionId,
					ConnectorBindingID:  cbID,
					MCPToolName:         resolvedApr.McpToolName,
					ApprovedInputSHA256: resolvedApr.CurrentPayloadJcsSha256,
					ExpiresAtUnix:       expiresAt.Unix(),
				})
				if mErr != nil {
					return mErr
				}
				if isEdge {
					consumed, jErr := postgres.ConsumeCapabilityJTIIdempotentTx(ctx, tx, tenantID, mintedJTI, resolvedApr.AgentExecutionId, expiresAt, true)
					if jErr != nil {
						return jErr
					}
					if !consumed {
						return errors.New("capability JTI collision during atomic quorum commit")
					}
					candEdgeID := id.NewV7()
					sealedEdgeTok, sErr := s.State.EdgeSealer.SealWithEpochAt(tenantID, cb.EdgeZone, []byte(candEdgeID), 0, nowTime)
					if sErr != nil {
						return sErr
					}
					cfgEndpoint, cfgAuthMode := ExtractConnectorBindingEndpointAndAuthMode(cb.ConfigPayloadJson)
					precondRev := extractToolPreconditionRevision(resolvedApr.CurrentPayloadJson, resolvedApr.ExpectedTargetPreconditionRevision)
					mutClass := ClassifyRegisteredMCPTool(resolvedApr.McpToolName)
					effEdgeID, eErr := postgres.EnqueueEdgeTaskTx(ctx, tx, tenantID, cb.EdgeZone, resolvedApr.AgentExecutionId, candEdgeID, mutClass, "quorum-"+resolvedApr.Id, &v1.EdgeTaskEnvelope{
						IdempotencyKey:                     "quorum-" + resolvedApr.Id,
						AeadSealedTaskToken:                sealedEdgeTok,
						ConnectorBindingId:                 cb.Id,
						McpToolName:                        resolvedApr.McpToolName,
						ToolInputJson:                      resolvedApr.CurrentPayloadJson,
						ActionCapabilityToken:              tok,
						SecretRefUri:                       cb.SecretRefUri,
						ConfiguredEndpointUrl:              cfgEndpoint,
						AuthMode:                           cfgAuthMode,
						ExpectedTargetPreconditionRevision: precondRev,
						ExpireExecutionAt:                  timestamppb.New(nowTime.Add(DefaultEdgeTaskMaxTTL)),
					})
					if eErr != nil {
						return eErr
					}
					queuedEdgeID = effEdgeID
					if sErr := postgres.StoreApprovalSealedCapabilityTx(ctx, tx, tenantID, resolvedApr.Id, "", queuedEdgeID); sErr != nil {
						return sErr
					}
					if resolvedApr.AgentExecutionId != "" {
						if uErr := postgres.UpdateAgentExecutionStatusTx(ctx, tx, tenantID, resolvedApr.AgentExecutionId, "DISPATCHED_TO_EDGE", false, []*v1.AgentTraceFrame{
							{
								Phase:               v1.TracePhase_TRACE_PHASE_ACT_MCP,
								Summary:             fmt.Sprintf("Quorum satisfied (`%s`). Minted single-use JTI `%s` and queued AEAD-sealed EdgeTask `%s` for zone `%s`.", resolvedApr.Id, mintedJTI, queuedEdgeID, cb.EdgeZone),
								TokenizedDetailJson: resolvedApr.CurrentPayloadJson,
								Timestamp:           timestamppb.New(nowTime),
							},
						}); uErr != nil {
							return uErr
						}
					}
				} else {
					sealedCap, sErr := s.State.KMS.SealTenantEnvelope(ctx, tenantID, []byte(tok), approvalCapabilityAAD(tenantID, resolvedApr.Id))
					if sErr != nil {
						return sErr
					}
					if sErr := postgres.StoreApprovalSealedCapabilityTx(ctx, tx, tenantID, resolvedApr.Id, sealedCap, ""); sErr != nil {
						return sErr
					}
					if resolvedApr.AgentExecutionId != "" {
						if uErr := postgres.UpdateAgentExecutionStatusTx(ctx, tx, tenantID, resolvedApr.AgentExecutionId, "APPROVED_READY_FOR_WORKER", false, []*v1.AgentTraceFrame{
							{
								Phase:               v1.TracePhase_TRACE_PHASE_OPA_GATE,
								Summary:             fmt.Sprintf("Quorum satisfied (`%s`). Sealed single-use JTI `%s` under Tenant KEK for worker redemption.", resolvedApr.Id, mintedJTI),
								TokenizedDetailJson: resolvedApr.CurrentPayloadJson,
								Timestamp:           timestamppb.New(nowTime),
							},
						}); uErr != nil {
							return uErr
						}
					}
				}
				if resolvedApr.WorkItemId != "" {
					if tErr := postgres.AppendTimelineEntryTx(ctx, tx, &v1.TimelineEntry{
						TenantId:          tenantID,
						WorkItemId:        resolvedApr.WorkItemId,
						EntryType:         "approval_event",
						Visibility:        v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
						AuthorPseudonymId: caller.SubjectID,
						AuthorKind:        caller.Role,
						BodyTokenizedMd:   fmt.Sprintf("Four-eyes quorum satisfied for `%s` (JCS `%s`, JTI `%s`). Dispatched authorized remediation.", resolvedApr.McpToolName, resolvedApr.CurrentPayloadJcsSha256[:12], mintedJTI[:12]),
					}); tErr != nil {
						return tErr
					}
				}
			}

			if wfID != "" {
				sigEnv := temporal.WALDispatchEnvelope{
					DispatchKind: "signal_approval",
					TenantID:     tenantID,
					WorkflowID:   wfID,
					RunID:        runID,
					SignalName:   temporal.SignalApprovalDecided,
					ApprovalSignal: &temporal.ApprovalDecisionSignalPayload{
						TenantID:              tenantID,
						ApprovalRequestID:     resolvedApr.Id,
						AgentExecutionID:      resolvedApr.AgentExecutionId,
						WorkItemID:            resolvedApr.WorkItemId,
						Approved:              newSQLStatus == "approved",
						ApprovedPayloadJSON:   resolvedApr.CurrentPayloadJson,
						ApprovedPayloadSHA256: resolvedApr.CurrentPayloadJcsSha256,
						CapabilityTokenJTI:    mintedJTI,
						DispatchedEdgeTaskID:  queuedEdgeID,
						DecisionReason:        msg.DecisionReason,
					},
				}
				rawSig, mErr := json.Marshal(sigEnv)
				if mErr != nil {
					return mErr
				}
				if _, wErr := postgres.EmitWALRelayEventTx(ctx, tx, postgres.WALEventInput{
					TenantID:      tenantID,
					NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", tenantID),
					Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
					EntityType:    "temporal_dispatch",
					EntityID:      wfID,
					EntityVersion: 1,
					Operation:     "signal_workflow",
					PayloadJSON:   rawSig,
					CEType:        "io.openmsp.v1.temporal.signal_workflow",
				}); wErr != nil {
					return wErr
				}
				dispatchedSignal = &sigEnv
			}
			return nil
		},
	)
	if cErr != nil {
		errText := strings.ToLower(cErr.Error())
		if strings.Contains(errText, "four-eyes") {
			return nil, connect.NewError(connect.CodePermissionDenied, cErr)
		}
		if strings.Contains(errText, "duplicate key") || strings.Contains(errText, "unique") {
			return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("approver has already voted on this payload revision"))
		}
		return nil, connect.NewError(connect.CodeFailedPrecondition, cErr)
	}

	if quorumSatisfied {
		if updatedApr.Quorum != nil {
			updatedApr.Quorum.SatisfiedCfsUris = append([]string(nil), updatedApr.Quorum.AllProductionCfsUris...)
		}
		if updatedApr.SubjectKind == "JIT_BREAK_GLASS" {
			var parsed struct {
				RequesterSubjectID   string `json:"requester_subject_id"`
				VerifiedWorkItemID   string `json:"verified_work_item_id"`
				DurationSeconds      int    `json:"duration_seconds"`
				MaxAllowedCeilingSec int    `json:"max_allowed_ceiling_sec"`
			}
			_ = json.Unmarshal([]byte(updatedApr.CurrentPayloadJson), &parsed)
			reqSub := id.CanonicalOrV5("actor", firstNonEmptyString(parsed.RequesterSubjectID, updatedApr.RequesterPseudonymId))
			verifiedWI := firstNonEmptyString(parsed.VerifiedWorkItemID, updatedApr.WorkItemId)
			dur := parsed.DurationSeconds
			if dur <= 0 {
				dur = 1800
			}
			maxCeiling := parsed.MaxAllowedCeilingSec
			if maxCeiling < dur {
				maxCeiling = max(dur, 3600)
			}
			if s.State.Authz != nil {
				zed, zErr := s.State.Authz.GrantJITElevation(
					ctx,
					tenantID,
					reqSub,
					verifiedWI,
					nowTime.Add(time.Duration(dur)*time.Second),
					nowTime.Add(time.Duration(maxCeiling)*time.Second),
				)
				if zErr != nil {
					return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("grant SpiceDB JIT elevation after lockbox approval: %w", zErr))
				}
				s.State.RecordZedToken(zed)
			}
		}
	}

	if dispatchedSignal != nil && s.State.Temporal != nil {
		_ = s.State.Temporal.DispatchNow(ctx, *dispatchedSignal)
	}

	var seal *v1.AuditSeal
	if sealed != nil {
		seal = auditEntryToProto(*sealed)
	}
	return connect.NewResponse(&v1.DecideApprovalRequestResponse{
		Approval:             updatedApr,
		QuorumFullySatisfied: quorumSatisfied,
		Consistency:          s.State.nextConsistency(),
		AuditSeal:            seal,
		CapabilityTokenJti:   mintedJTI,
		QueuedEdgeTaskId:     queuedEdgeID,
	}), nil
}

func extractExplicitExecutionStatusFromFrames(currentStatus string, frames []*v1.AgentTraceFrame) (string, bool) {
	nextStatus := ""
	markCompleted := false
	for _, f := range frames {
		if f == nil {
			continue
		}
		if detail := strings.TrimSpace(f.TokenizedDetailJson); detail != "" && strings.HasPrefix(detail, "{") {
			var payload map[string]any
			if json.Unmarshal([]byte(detail), &payload) == nil {
				for _, key := range []string{"executionStatus", "execution_status", "finalStatus", "final_status"} {
					if raw, ok := payload[key].(string); ok && strings.TrimSpace(raw) != "" {
						cand := strings.ToUpper(strings.TrimSpace(raw))
						switch cand {
						case "OBSERVED_NO_ACTION", "DENIED_BY_POLICY", "APPROVAL_REJECTED",
							"APPROVAL_EXPIRED", "CANCELLED", "CANCELLED_BY_OPERATOR",
							"FAILED", "COMPLETED", "REMEDIATION_FAILED":
							nextStatus = cand
							markCompleted = true
						case "WAITING_CHANGE", "AWAITING_HUMAN_QUORUM", "DISPATCHED_TO_EDGE",
							"APPROVED_READY_FOR_WORKER", "RUNNING":
							nextStatus = cand
							markCompleted = false
						}
					}
				}
			}
		}
		if nextStatus == "" {
			if f.Phase == v1.TracePhase_TRACE_PHASE_ERROR {
				nextStatus = "FAILED"
				markCompleted = true
			} else if f.Phase == v1.TracePhase_TRACE_PHASE_COMPLETE && !isTerminalAgentExecutionStatus(currentStatus) {
				nextStatus = "COMPLETED"
				markCompleted = true
			}
		}
	}
	return nextStatus, markCompleted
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
		ex, gErr := s.State.PGStore.GetAgentExecution(ctx, sess, tenantID, req.Msg.AgentExecutionId)
		if gErr != nil || ex == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
		}
		nextStatus, markCompleted := extractExplicitExecutionStatusFromFrames(ex.Status, req.Msg.Frames)
		latest, _, uErr := s.State.PGStore.AppendAgentTraceFramesAtomic(ctx, sess, tenantID, ex.Id, nextStatus, markCompleted, req.Msg.Frames, nil)
		if uErr != nil {
			return nil, connect.NewError(connect.CodeInternal, uErr)
		}
		return connect.NewResponse(&v1.AppendAgentTraceFramesResponse{LatestStepIndex: latest}), nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	ex, ok := s.State.agentExecs[req.Msg.AgentExecutionId]
	if !ok || ex.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
	}
	existing := s.State.agentTraces[ex.Id]
	if s.State.traceFrameSeen == nil {
		s.State.traceFrameSeen = make(map[string]map[string]int64)
	}
	seen := s.State.traceFrameSeen[ex.Id]
	if seen == nil {
		seen = make(map[string]int64)
		for _, prev := range existing {
			if prev != nil && strings.TrimSpace(prev.FrameId) != "" {
				seen[strings.TrimSpace(prev.FrameId)] = prev.StepIndex
			}
		}
		s.State.traceFrameSeen[ex.Id] = seen
	}

	latest := int64(len(existing))
	if len(existing) > 0 && existing[len(existing)-1].StepIndex > latest {
		latest = existing[len(existing)-1].StepIndex
	}
	for _, f := range req.Msg.Frames {
		if f == nil {
			continue
		}
		fid := strings.TrimSpace(f.FrameId)
		if fid != "" {
			if prevStep, dup := seen[fid]; dup {
				if prevStep > latest {
					latest = prevStep
				}
				continue
			}
		}
		cf := proto.Clone(f).(*v1.AgentTraceFrame)
		cf.FrameId = fid
		cf.StepIndex = int64(len(existing) + 1)
		if cf.Timestamp == nil {
			cf.Timestamp = timestamppb.Now()
		}
		existing = append(existing, cf)
		if fid != "" {
			seen[fid] = cf.StepIndex
		}
		latest = cf.StepIndex
	}
	if nextStatus, markCompleted := extractExplicitExecutionStatusFromFrames(ex.Status, req.Msg.Frames); nextStatus != "" {
		ex.Status = nextStatus
		if markCompleted && ex.CompletedAt == nil {
			ex.CompletedAt = timestamppb.Now()
		}
	}
	s.State.agentTraces[ex.Id] = existing
	s.State.notifyTraceUpdatedLocked()
	return connect.NewResponse(&v1.AppendAgentTraceFramesResponse{LatestStepIndex: latest}), nil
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
	key, err := s.State.DeriveBrowserCacheKey(ctx, caller.SubjectID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.IssueBrowserCacheSessionKeyResponse{
		Aes256GcmKeyMaterial: key,
		LeaseExpiresAt:       timestamppb.New(time.Now().UTC().Add(15 * time.Minute)),
		StoreEpochId:         s.State.storeEpochID,
	}), nil
}

func (s *ControlPlaneServer) resolveEphemeralTenantMap(ctx context.Context, currentAuth map[string]bool) map[string]bool {
	ephemeral := make(map[string]bool)
	if len(currentAuth) == 0 {
		return ephemeral
	}
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		if tenants, err := s.State.PGStore.ListTenants(ctx, postgres.SessionContext{
			ScopeMode:  "system_projector",
			ProviderID: provID,
		}); err == nil {
			for _, t := range tenants {
				if currentAuth[t.Id] && t.GetAutonomyGovernance().GetRequireJitForMsp() {
					ephemeral[t.Id] = true
				}
			}
		}
		return ephemeral
	}
	s.State.mu.RLock()
	for tid := range currentAuth {
		if t := s.State.tenants[tid]; t != nil && t.GetAutonomyGovernance().GetRequireJitForMsp() {
			ephemeral[tid] = true
		}
	}
	s.State.mu.RUnlock()
	return ephemeral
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

	wantCol := make(map[v1.SyncCollection]bool)
	var colList []v1.SyncCollection
	if len(req.Msg.SubscribedCollections) > 0 {
		for _, col := range req.Msg.SubscribedCollections {
			if col != v1.SyncCollection_SYNC_COLLECTION_UNSPECIFIED && !wantCol[col] {
				wantCol[col] = true
				colList = append(colList, col)
			}
		}
	}
	if len(colList) == 0 {
		colList = []v1.SyncCollection{
			v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS,
			v1.SyncCollection_SYNC_COLLECTION_ALARMS,
			v1.SyncCollection_SYNC_COLLECTION_APPROVALS,
			v1.SyncCollection_SYNC_COLLECTION_CFS_HEALTH,
		}
		for _, col := range colList {
			wantCol[col] = true
		}
	}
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
				rawApprovals, apErr := s.State.PGStore.ListApprovalRequests(ctx, sess, "")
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
			if wi == nil || isTerminalWorkItemState(wi.LifecycleState) {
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
				LastJetstreamSeq: watermarkSeq,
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

func (s *ControlPlaneServer) StreamDeltas(ctx context.Context, req *connect.Request[v1.StreamDeltasRequest], stream *connect.ServerStream[v1.StreamDeltasResponse]) error {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return err
	}
	// Hardening-Q6: `client_requester` and `compliance_auditor` are blocked from SyncService delta streams!
	if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
		return connect.NewError(connect.CodePermissionDenied, errors.New("role uses unary RPCs rather than SyncService delta streams"))
	}

	activeEpoch := s.State.StoreEpochID()
	if req.Msg.ExpectedStoreEpochId != "" && req.Msg.ExpectedStoreEpochId != activeEpoch {
		return stream.Send(&v1.StreamDeltasResponse{
			Deltas: []*v1.EntityDelta{
				{
					JetstreamSeq: s.State.jetstreamSeq.Load(),
					Kind:         v1.DeltaKind_DELTA_KIND_RESET_REQUIRED,
					EmittedAt:    timestamppb.Now(),
				},
			},
			Consistency: s.State.currentConsistency(),
		})
	}

	subCols := make(map[v1.SyncCollection]bool)
	var activeColList []v1.SyncCollection
	for _, c := range req.Msg.SubscribedCollections {
		if c != v1.SyncCollection_SYNC_COLLECTION_UNSPECIFIED && !subCols[c] {
			subCols[c] = true
			activeColList = append(activeColList, c)
		}
	}
	if len(activeColList) == 0 {
		activeColList = []v1.SyncCollection{
			v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS,
			v1.SyncCollection_SYNC_COLLECTION_ALARMS,
			v1.SyncCollection_SYNC_COLLECTION_APPROVALS,
			v1.SyncCollection_SYNC_COLLECTION_CFS_HEALTH,
		}
	}

	cursorMap := make(map[string]uint64)
	hasExplicitZeroCursor := false
	for _, c := range req.Msg.Cursors {
		tid := strings.TrimSpace(c.TenantId)
		if resolved := s.State.ResolveTenantIDContext(ctx, tid); resolved != "" {
			tid = resolved
		}
		ck := fmt.Sprintf("%s|%d", tid, c.Collection)
		cursorMap[ck] = c.LastJetstreamSeq
		if c.LastJetstreamSeq == 0 && (len(subCols) == 0 || subCols[c.Collection]) {
			hasExplicitZeroCursor = true
		}
	}

	// B11: Compute scan floor across ALL requested `(tenant, collection)` pairs independently.
	// If ANY requested `(tenant, collection)` has cursor `0` (explicitly or omitted), we MUST
	// scan from `0` so newly subscribed collections never miss older retained events while
	// already-caught-up collections filter out `seq <= cursorMap[ck]` per collection!
	computeScanFloor := func(currentAuth map[string]bool) uint64 {
		if len(currentAuth) == 0 {
			return 0
		}
		var floor uint64
		first := true
		for tid, ok := range currentAuth {
			if !ok {
				continue
			}
			for _, col := range activeColList {
				ck := fmt.Sprintf("%s|%d", tid, col)
				seq := cursorMap[ck]
				if seq == 0 {
					return 0
				}
				if first || seq < floor {
					floor = seq
					first = false
				}
			}
		}
		if first {
			return 0
		}
		return floor
	}

	prevAuthorizedTenants := make(map[string]bool)
	initialScanCursor := uint64(0)
	if !hasExplicitZeroCursor && len(req.Msg.Cursors) > 0 {
		// Recomputed authoritatively against `currentAuth` inside `sendPending`, but initialize conservatively.
		for _, c := range req.Msg.Cursors {
			if len(subCols) > 0 && !subCols[c.Collection] {
				continue
			}
			if c.LastJetstreamSeq == 0 {
				initialScanCursor = 0
				break
			}
			if initialScanCursor == 0 || c.LastJetstreamSeq < initialScanCursor {
				initialScanCursor = c.LastJetstreamSeq
			}
		}
	}
	natsCursor := initialScanCursor
	initialNatsScan := true
	needsDirectJetStreamCatchup := s.State.StreamBus != nil

	var payloadResolver func(context.Context, string, time.Time) ([]byte, error)
	if s.State.PGStore != nil {
		payloadResolver = s.State.PGStore.FetchWALRelayEventPayload
	}

	sendPending := func() (<-chan struct{}, error) {
		currentAuth, authErr := s.State.AuthorizedTenantMapContext(ctx, caller, PermReadOperational, false, "")
		if authErr != nil {
			return nil, authErr
		}
		ephemeralTenants := s.resolveEphemeralTenantMap(ctx, currentAuth)
		effectiveFloor := computeScanFloor(currentAuth)

		var batch []*v1.EntityDelta
		// Detect mid-stream JIT revocation/expiry across any pod and emit TOMBSTONE_SCOPE across all sync collections!
		for prevTID := range prevAuthorizedTenants {
			if !currentAuth[prevTID] {
				for _, col := range []v1.SyncCollection{
					v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS,
					v1.SyncCollection_SYNC_COLLECTION_ALARMS,
					v1.SyncCollection_SYNC_COLLECTION_APPROVALS,
				} {
					if len(subCols) > 0 && !subCols[col] {
						continue
					}
					batch = append(batch, &v1.EntityDelta{
						JetstreamSeq:     s.State.jetstreamSeq.Load(),
						TenantId:         prevTID,
						Collection:       col,
						EntityId:         "*",
						Kind:             v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE,
						EphemeralRamOnly: true,
						EmittedAt:        timestamppb.Now(),
					})
				}
			}
		}
		prevAuthorizedTenants = currentAuth
		updatedKeys := make(map[string]*v1.ScopeCollectionCursor)

		s.State.mu.Lock()
		waitCh := s.State.subscribeDeltaWaitLocked()

		if s.State.StreamBus == nil {
			if effectiveFloor > 0 && s.State.minRetainedSeq > 1 && effectiveFloor+1 < s.State.minRetainedSeq {
				cons := s.State.currentConsistency()
				seq := s.State.jetstreamSeq.Load()
				s.State.mu.Unlock()
				for k := range cursorMap {
					cursorMap[k] = 0
				}
				return waitCh, stream.Send(&v1.StreamDeltasResponse{
					Deltas: []*v1.EntityDelta{
						{
							JetstreamSeq: seq,
							Kind:         v1.DeltaKind_DELTA_KIND_RESET_REQUIRED,
							EmittedAt:    timestamppb.Now(),
						},
					},
					Consistency: cons,
				})
			}

			rawItems := s.State.readDeltasSinceLocked(effectiveFloor)
			cons := s.State.currentConsistency()
			s.State.mu.Unlock()

			for _, raw := range rawItems {
				if raw == nil {
					continue
				}
				if len(subCols) > 0 && !subCols[raw.Collection] {
					continue
				}
				if raw.Kind != v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE && !currentAuth[raw.TenantId] {
					continue
				}
				ck := fmt.Sprintf("%s|%d", raw.TenantId, raw.Collection)
				if raw.JetstreamSeq <= cursorMap[ck] {
					continue
				}
				d := proto.Clone(raw).(*v1.EntityDelta)
				if wi := d.GetWorkItem(); wi != nil && !CanViewVisibility(caller, wi.Visibility) {
					if d.Kind == v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE {
						d.Kind = v1.DeltaKind_DELTA_KIND_DELETE
						d.Payload = nil
						d.SlaTimers = nil
					} else {
						cursorMap[ck] = d.JetstreamSeq
						continue
					}
				}
				cursorMap[ck] = d.JetstreamSeq
				updatedKeys[ck] = &v1.ScopeCollectionCursor{
					TenantId:         d.TenantId,
					Collection:       d.Collection,
					LastJetstreamSeq: d.JetstreamSeq,
				}
				batch = append(batch, d)
			}
			if len(batch) > 0 {
				var cursors []*v1.ScopeCollectionCursor
				for _, v := range updatedKeys {
					cursors = append(cursors, v)
				}
				sort.Slice(cursors, func(i, j int) bool {
					if cursors[i].TenantId != cursors[j].TenantId {
						return cursors[i].TenantId < cursors[j].TenantId
					}
					return cursors[i].Collection < cursors[j].Collection
				})
				return waitCh, stream.Send(&v1.StreamDeltasResponse{
					Deltas:         batch,
					UpdatedCursors: cursors,
					Consistency:    cons,
				})
			}
			return waitCh, nil
		}

		// NATS JetStream path: ensure `natsCursor` never exceeds the lowest subscribed collection floor (`B11`).
		if initialNatsScan {
			natsCursor = effectiveFloor
			initialNatsScan = false
			needsDirectJetStreamCatchup = true
		} else if effectiveFloor < natsCursor {
			natsCursor = effectiveFloor
			needsDirectJetStreamCatchup = true
		}

		// Check whether the pod-shared circular `relayedLog` covers `natsCursor + 1`; if not
		// (initial connect, zero-cursor collection, or slow subscriber), run JetStream catch-up.
		if !s.State.hasRelayedEntriesLocked() || (s.State.minRelayedSeq > 1 && natsCursor+1 < s.State.minRelayedSeq) {
			needsDirectJetStreamCatchup = true
		}

		var relayedItems []relayedRingItem
		if !needsDirectJetStreamCatchup {
			relayedItems = s.State.readRelayedSinceLocked(natsCursor)
		}
		cons := s.State.currentConsistency()
		s.State.mu.Unlock()

		// Decode ring items OUTSIDE `s.State.mu` so `RECORD_POINTER` DB lookups never block writers (`B12`/`B14`).
		for _, item := range relayedItems {
			if item.Seq > natsCursor {
				natsCursor = item.Seq
			}
			isScopeTombstone := item.Event.EntityType == "tenant_scope" && item.Event.Operation == "delete"
			if !isScopeTombstone && !currentAuth[item.Event.TenantID] {
				continue
			}
			rawDeltas := streaming.WALEventToEntityDeltasWithResolver(
				ctx,
				item.Seq,
				item.Event,
				ephemeralTenants[item.Event.TenantID] || isScopeTombstone,
				payloadResolver,
			)
			for _, rawD := range rawDeltas {
				d := streaming.FilterDeltaForVisibility(rawD, item.Event, func(vis v1.VisibilityTier) bool {
					return CanViewVisibility(caller, vis)
				})
				if d == nil {
					continue
				}
				if len(subCols) > 0 && !subCols[d.Collection] {
					continue
				}
				ck := fmt.Sprintf("%s|%d", d.TenantId, d.Collection)
				if d.JetstreamSeq <= cursorMap[ck] {
					continue
				}
				cursorMap[ck] = d.JetstreamSeq
				updatedKeys[ck] = &v1.ScopeCollectionCursor{
					TenantId:         d.TenantId,
					Collection:       d.Collection,
					LastJetstreamSeq: d.JetstreamSeq,
				}
				batch = append(batch, d)
			}
		}

		if needsDirectJetStreamCatchup {
			catchupTenants := make(map[string]bool, len(currentAuth)+len(req.Msg.Cursors))
			for k, v := range currentAuth {
				if v {
					catchupTenants[k] = true
				}
			}
			for _, c := range req.Msg.Cursors {
				tid := strings.TrimSpace(c.TenantId)
				if resolved := s.State.ResolveTenantIDContext(ctx, tid); resolved != "" {
					tid = resolved
				}
				if tid != "" && !currentAuth[tid] {
					for _, col := range []v1.SyncCollection{
						v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS,
						v1.SyncCollection_SYNC_COLLECTION_ALARMS,
						v1.SyncCollection_SYNC_COLLECTION_APPROVALS,
					} {
						if len(subCols) > 0 && !subCols[col] {
							continue
						}
						batch = append(batch, &v1.EntityDelta{
							JetstreamSeq:     s.State.jetstreamSeq.Load(),
							TenantId:         tid,
							Collection:       col,
							EntityId:         "*",
							Kind:             v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE,
							EphemeralRamOnly: true,
							EmittedAt:        timestamppb.Now(),
						})
					}
				}
			}

			natsDeltas, highSeq, fErr := s.State.StreamBus.FetchAuthorizedDeltas(
				ctx,
				natsCursor,
				256,
				catchupTenants,
				func(tid string) bool { return ephemeralTenants[tid] },
				func(vis v1.VisibilityTier) bool { return CanViewVisibility(caller, vis) },
			)
			if errors.Is(fErr, streaming.ErrCursorOutOfRange) {
				natsCursor = highSeq
				needsDirectJetStreamCatchup = false
				cons.JetstreamSeq = highSeq
				return waitCh, stream.Send(&v1.StreamDeltasResponse{
					Deltas: []*v1.EntityDelta{
						{
							JetstreamSeq: highSeq,
							Kind:         v1.DeltaKind_DELTA_KIND_RESET_REQUIRED,
							EmittedAt:    timestamppb.Now(),
						},
					},
					Consistency: cons,
				})
			}
			if fErr != nil {
				return waitCh, connect.NewError(connect.CodeUnavailable, fErr)
			}
			if highSeq > natsCursor {
				natsCursor = highSeq
			}
			needsDirectJetStreamCatchup = false
			for _, d := range natsDeltas {
				if len(subCols) > 0 && !subCols[d.Collection] {
					continue
				}
				ck := fmt.Sprintf("%s|%d", d.TenantId, d.Collection)
				if d.JetstreamSeq <= cursorMap[ck] {
					continue
				}
				cursorMap[ck] = d.JetstreamSeq
				updatedKeys[ck] = &v1.ScopeCollectionCursor{
					TenantId:         d.TenantId,
					Collection:       d.Collection,
					LastJetstreamSeq: d.JetstreamSeq,
				}
				batch = append(batch, d)
			}
			// Advance unseen zero cursors to `highSeq` after a clean catch-up scan so steady-state
			// ticks do not repeatedly re-scan JetStream from seq 0 once empty collections caught up.
			if highSeq > 0 {
				for tid, ok := range currentAuth {
					if !ok {
						continue
					}
					for _, col := range activeColList {
						ck := fmt.Sprintf("%s|%d", tid, col)
						if cursorMap[ck] == 0 {
							cursorMap[ck] = highSeq
							updatedKeys[ck] = &v1.ScopeCollectionCursor{
								TenantId:         tid,
								Collection:       col,
								LastJetstreamSeq: highSeq,
							}
						}
					}
				}
			}
			cons.JetstreamSeq = natsCursor
		} else {
			cons.JetstreamSeq = max(cons.JetstreamSeq, natsCursor)
		}

		if len(batch) > 0 {
			var cursors []*v1.ScopeCollectionCursor
			for _, v := range updatedKeys {
				cursors = append(cursors, v)
			}
			sort.Slice(cursors, func(i, j int) bool {
				if cursors[i].TenantId != cursors[j].TenantId {
					return cursors[i].TenantId < cursors[j].TenantId
				}
				return cursors[i].Collection < cursors[j].Collection
			})
			return waitCh, stream.Send(&v1.StreamDeltasResponse{
				Deltas:         batch,
				UpdatedCursors: cursors,
				Consistency:    cons,
			})
		}
		return waitCh, nil
	}

	waitCh, err := sendPending()
	if err != nil {
		return err
	}
	if req.Header().Get("X-OpenMSP-Stream-Mode") == "catchup_once" {
		return nil
	}

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-waitCh:
			var sendErr error
			waitCh, sendErr = sendPending()
			if sendErr != nil {
				return sendErr
			}
		case <-heartbeat.C:
			var sendErr error
			waitCh, sendErr = sendPending()
			if sendErr != nil {
				return sendErr
			}
			if err := stream.Send(&v1.StreamDeltasResponse{
				Deltas: []*v1.EntityDelta{
					{
						JetstreamSeq: max(s.State.jetstreamSeq.Load(), natsCursor),
						Kind:         v1.DeltaKind_DELTA_KIND_HEARTBEAT,
						EmittedAt:    timestamppb.Now(),
					},
				},
				Consistency: s.State.currentConsistency(),
			}); err != nil {
				return err
			}
		}
	}
}

// =============================================================================
// 7. ConnectorServiceHandler, EventHubServiceHandler & AuditServiceHandler
// =============================================================================

func defaultConnectorMaxSourcePriority(connectorType string) int32 {
	ct := strings.ToLower(strings.TrimSpace(connectorType))
	switch {
	case strings.Contains(ct, "argocd") || strings.Contains(ct, "terraform") || strings.Contains(ct, "gitops"):
		return 95
	case strings.Contains(ct, "otel") || strings.Contains(ct, "trace") || strings.Contains(ct, "discovery"):
		return 40
	case strings.Contains(ct, "prometheus") || strings.Contains(ct, "cloudevents") || strings.Contains(ct, "observability"):
		return 80
	default:
		return 85
	}
}

var singleSegmentEdgeSecretPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

func validateScopedEdgeSecretURI(tenantID, secretURI, scheme string) error {
	prefix := scheme + "://"
	rest := strings.TrimPrefix(secretURI, prefix)
	if rest == "" || strings.Contains(rest, "//") {
		return fmt.Errorf("malformed %s secret_ref_uri", prefix)
	}
	segments := strings.Split(rest, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || !singleSegmentEdgeSecretPattern.MatchString(seg) {
			return fmt.Errorf("invalid path segment in %s secret_ref_uri", prefix)
		}
	}
	hasNsPrefix := scheme == "edge-openbao" && (segments[0] == "kv" || segments[0] == "tenants")
	minSegs := 2
	tenantIdx := 0
	if hasNsPrefix {
		minSegs = 3
		tenantIdx = 1
	}
	if len(segments) < minSegs {
		return fmt.Errorf("%s secret_ref_uri must include tenant scope and secret key", prefix)
	}
	shortSlug := strings.TrimPrefix(tenantID, "tenant-")
	if segments[tenantIdx] != tenantID && segments[tenantIdx] != shortSlug {
		return fmt.Errorf("cross-tenant secret_ref_uri denied: segment %q does not match tenant %q", segments[tenantIdx], tenantID)
	}
	return nil
}

func validateConnectorBindingConfig(tenantID string, cb *v1.ConnectorBinding) error {
	plane := strings.TrimSpace(cb.ExecutionPlane)
	if plane != "CONTROL_PLANE" && plane != "EDGE_MTLS" {
		return fmt.Errorf("execution_plane must be CONTROL_PLANE or EDGE_MTLS, got %q", cb.ExecutionPlane)
	}
	if plane == "EDGE_MTLS" && strings.TrimSpace(cb.EdgeZone) == "" {
		return errors.New("edge_zone is mandatory for EDGE_MTLS connector bindings")
	}

	var parsedCfg map[string]any
	if cfgRaw := strings.TrimSpace(cb.ConfigPayloadJson); cfgRaw != "" {
		dec := json.NewDecoder(strings.NewReader(cfgRaw))
		if err := dec.Decode(&parsedCfg); err != nil || parsedCfg == nil {
			return fmt.Errorf("config_payload_json must be a valid JSON object: %v", err)
		}
		var trailing any
		if dec.Decode(&trailing) == nil {
			return errors.New("config_payload_json must contain a single JSON object without trailing tokens")
		}
		if _, hasTokFile := parsedCfg["service_account_token_file"]; hasTokFile {
			return errors.New("service_account_token_file is forbidden in ConnectorBinding config_payload_json")
		}
		if _, hasCaFile := parsedCfg["service_account_ca_file"]; hasCaFile {
			return errors.New("service_account_ca_file is forbidden in ConnectorBinding config_payload_json")
		}
		for _, urlKey := range []string{"api_server_url", "endpoint_url", "server", "url", "otlp_endpoint"} {
			if rawVal, exists := parsedCfg[urlKey]; exists && rawVal != nil {
				strVal, isStr := rawVal.(string)
				if !isStr {
					return fmt.Errorf("config_payload_json.%s must be a string", urlKey)
				}
				trimmedURL := strings.TrimSpace(strVal)
				if trimmedURL != "" {
					u, uErr := url.Parse(trimmedURL)
					if uErr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
						return fmt.Errorf("config_payload_json.%s must be a valid http(s) URL", urlKey)
					}
					if u.RawQuery != "" || u.Fragment != "" || strings.Contains(trimmedURL, "?") || strings.Contains(trimmedURL, "#") || u.User != nil {
						return fmt.Errorf("config_payload_json.%s must not contain query parameters, URL fragments, or userinfo", urlKey)
					}
				}
			}
		}
	}

	authMode := ""
	apiServerURL := ""
	if parsedCfg != nil {
		if m, ok := parsedCfg["auth_mode"].(string); ok {
			authMode = strings.TrimSpace(m)
		}
		if u, ok := parsedCfg["api_server_url"].(string); ok {
			apiServerURL = strings.TrimSpace(u)
		}
	}
	isK8sConnector := strings.TrimSpace(cb.ConnectorType) == "cloud.kubernetes"
	if authMode != "" && authMode != "in_cluster_service_account" && authMode != "kubeconfig_bearer_secret" {
		return fmt.Errorf("unsupported auth_mode %q", authMode)
	}
	if isK8sConnector && plane == "CONTROL_PLANE" && authMode == "in_cluster_service_account" {
		return errors.New("in_cluster_service_account auth_mode is restricted strictly to EDGE_MTLS connector bindings")
	}

	openbaoPrefix := "openbao://tenants/" + tenantID + "/"
	sec := strings.TrimSpace(cb.SecretRefUri)
	if sec != "" {
		if strings.Contains(sec, "..") || strings.Contains(sec, "\\") || strings.Contains(sec, "%") {
			return errors.New("secret_ref_uri contains forbidden path traversal or escape characters")
		}
		if plane == "CONTROL_PLANE" {
			if !strings.HasPrefix(sec, openbaoPrefix) || len(sec) <= len(openbaoPrefix) {
				return fmt.Errorf("CONTROL_PLANE secret_ref_uri must begin with %q", openbaoPrefix)
			}
		} else {
			switch {
			case strings.HasPrefix(sec, "edge-secret://"):
				rest := strings.TrimPrefix(sec, "edge-secret://")
				if !singleSegmentEdgeSecretPattern.MatchString(rest) {
					return errors.New("edge-secret:// URI must be a single-segment local secret name")
				}
			case strings.HasPrefix(sec, "k8s-secret://"):
				if err := validateScopedEdgeSecretURI(tenantID, sec, "k8s-secret"); err != nil {
					return err
				}
			case strings.HasPrefix(sec, "edge-openbao://"):
				if err := validateScopedEdgeSecretURI(tenantID, sec, "edge-openbao"); err != nil {
					return err
				}
			case strings.HasPrefix(sec, openbaoPrefix) && len(sec) > len(openbaoPrefix):
				// Valid tenant-scoped OpenBao KV v2 path
			default:
				return fmt.Errorf("EDGE_MTLS secret_ref_uri must begin with \"edge-secret://\", \"k8s-secret://\", \"edge-openbao://\", or %q", openbaoPrefix)
			}
		}
	} else if isK8sConnector {
		if plane == "CONTROL_PLANE" {
			return fmt.Errorf("CONTROL_PLANE cloud.kubernetes bindings require a secret_ref_uri under %q", openbaoPrefix)
		}
		if authMode != "in_cluster_service_account" {
			return errors.New("EDGE_MTLS cloud.kubernetes bindings without secret_ref_uri must explicitly set auth_mode = \"in_cluster_service_account\"")
		}
		if apiServerURL != "" {
			return errors.New("in_cluster_service_account bindings are locked to the local cluster API server and cannot set an external api_server_url")
		}
	} else if isK8sConnector && authMode == "in_cluster_service_account" && apiServerURL != "" {
		return errors.New("in_cluster_service_account bindings are locked to the local cluster API server and cannot set an external api_server_url")
	}
	if isK8sConnector && authMode == "in_cluster_service_account" && apiServerURL != "" {
		return errors.New("in_cluster_service_account bindings are locked to the local cluster API server and cannot set an external api_server_url")
	}

	if hmacRef := strings.TrimSpace(cb.InboundHmacRef); hmacRef != "" {
		if strings.Contains(hmacRef, "..") || strings.Contains(hmacRef, "\\") || strings.Contains(hmacRef, "%") || !strings.HasPrefix(hmacRef, openbaoPrefix) || len(hmacRef) <= len(openbaoPrefix) {
			return fmt.Errorf("inbound_hmac_ref must begin with %q without path traversal", openbaoPrefix)
		}
	}
	return nil
}

func isSupportedHubTMFAPICode(code string) bool {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "TMF621", "TMF632", "TMF633", "TMF635", "TMF638", "TMF639", "TMF641", "TMF642", "TMF655", "TMF656", "TMF669":
		return true
	default:
		return false
	}
}

func (s *ControlPlaneServer) RegisterConnectorBinding(ctx context.Context, req *connect.Request[v1.RegisterConnectorBindingRequest]) (*connect.Response[v1.RegisterConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageConnectors, true); err != nil {
		return nil, err
	}
	// D18: Enforce OPENMSP_K8S_CONNECTOR_ENABLED fail-closed before registering Kubernetes bindings.
	if strings.EqualFold(strings.TrimSpace(req.Msg.ConnectorType), "cloud.kubernetes") && !s.State.Drivers.K8sConnectorEnabled {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes connector binding is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)"))
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.ConnectorServiceRegisterConnectorBindingProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.RegisterConnectorBindingResponse, error) {
		now := timestamppb.Now()
		cb := &v1.ConnectorBinding{
			Id:                id.NewV7(),
			TenantId:          tenantID,
			ConnectorType:     req.Msg.ConnectorType,
			Name:              req.Msg.Name,
			MaxSourcePrio:     defaultConnectorMaxSourcePriority(req.Msg.ConnectorType),
			ExecutionPlane:    req.Msg.ExecutionPlane,
			EdgeZone:          req.Msg.EdgeZone,
			SecretRefUri:      req.Msg.SecretRefUri,
			InboundHmacRef:    req.Msg.InboundHmacRef,
			ConfigPayloadJson: req.Msg.ConfigPayloadJson,
			Enabled:           true,
			Version:           1,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if vErr := validateConnectorBindingConfig(tenantID, cb); vErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, vErr)
		}
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageConnectors, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			if uErr := s.State.PGStore.UpsertConnectorBinding(ctx, sess, cb); uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			if s.State.Authz != nil {
				if zed, rErr := s.State.Authz.UpsertRelationships(ctx, []authz.Relationship{
					{ResourceType: authz.TypeConnectorBinding, ResourceID: cb.Id, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tenantID},
					{ResourceType: authz.TypeConnectorBinding, ResourceID: cb.Id, Relation: "authorized_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.DemoActorAgentID},
				}); rErr == nil {
					s.State.RecordZedToken(zed)
				}
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "connector.registered", "openmsp://connector/"+cb.Id, map[string]any{"type": cb.ConnectorType, "plane": cb.ExecutionPlane})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			if cb.Enabled && strings.TrimSpace(cb.ConfigPayloadJson) != "" && (strings.HasPrefix(cb.ConnectorType, "gitops.") || strings.HasPrefix(cb.ConnectorType, "cloud.")) {
				wfID := temporal.ConnectorDiscoveryWorkflowID(tenantID, cb.Id)
				discEnv := temporal.WALDispatchEnvelope{
					DispatchKind: "connector_discovery",
					TenantID:     tenantID,
					WorkflowID:   wfID,
					TaskQueue:    temporal.TaskQueueDiscovery,
					WorkflowName: temporal.WorkflowConnectorDiscoverySync,
					DiscoveryInput: &temporal.ConnectorDiscoverySyncInput{
						TenantID:           tenantID,
						ConnectorBindingID: cb.Id,
						ConnectorType:      cb.ConnectorType,
						ExecutionPlane:     cb.ExecutionPlane,
						EdgeZone:           cb.EdgeZone,
						SecretRefURI:       cb.SecretRefUri,
						ConfigPayloadJSON:  cb.ConfigPayloadJson,
					},
				}
				if raw, mErr := json.Marshal(discEnv); mErr == nil {
					_ = s.State.PGStore.EmitTemporalDispatchEvent(ctx, sess, tenantID, wfID, "start_workflow", "io.openmsp.v1.temporal.start_workflow", raw)
				}
				if s.State.Temporal != nil {
					_ = s.State.Temporal.DispatchNow(ctx, discEnv)
				}
			}
			return &v1.RegisterConnectorBindingResponse{Binding: cb, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		s.State.connectors[cb.Id] = cb
		seal := s.State.appendAuditLocked(cb.TenantId, caller, "connector.registered", "openmsp://connector/"+cb.Id, map[string]any{"type": cb.ConnectorType, "plane": cb.ExecutionPlane})
		clonedCB := proto.Clone(cb).(*v1.ConnectorBinding)
		s.State.mu.Unlock()
		if clonedCB.Enabled && strings.TrimSpace(clonedCB.ConfigPayloadJson) != "" && (strings.HasPrefix(clonedCB.ConnectorType, "gitops.") || strings.HasPrefix(clonedCB.ConnectorType, "cloud.")) && s.State.Temporal != nil {
			_ = s.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
				DispatchKind: "connector_discovery",
				TenantID:     tenantID,
				WorkflowID:   temporal.ConnectorDiscoveryWorkflowID(tenantID, clonedCB.Id),
				TaskQueue:    temporal.TaskQueueDiscovery,
				WorkflowName: temporal.WorkflowConnectorDiscoverySync,
				DiscoveryInput: &temporal.ConnectorDiscoverySyncInput{
					TenantID:           tenantID,
					ConnectorBindingID: clonedCB.Id,
					ConnectorType:      clonedCB.ConnectorType,
					ExecutionPlane:     clonedCB.ExecutionPlane,
					EdgeZone:           clonedCB.EdgeZone,
					SecretRefURI:       clonedCB.SecretRefUri,
					ConfigPayloadJSON:  clonedCB.ConfigPayloadJson,
				},
			})
		}
		return &v1.RegisterConnectorBindingResponse{Binding: clonedCB, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) UpdateConnectorBinding(ctx context.Context, req *connect.Request[v1.UpdateConnectorBindingRequest]) (*connect.Response[v1.UpdateConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageConnectors, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.ConnectorServiceUpdateConnectorBindingProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.UpdateConnectorBindingResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageConnectors, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			cb, gErr := s.State.PGStore.GetConnectorBinding(ctx, sess, tenantID, req.Msg.ConnectorBindingId)
			if gErr != nil || cb == nil {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
			}
			if req.Msg.SecretRefUri != nil {
				cb.SecretRefUri = *req.Msg.SecretRefUri
			}
			if req.Msg.InboundHmacRef != nil {
				cb.InboundHmacRef = *req.Msg.InboundHmacRef
			}
			if req.Msg.ConfigPayloadJson != nil {
				cb.ConfigPayloadJson = *req.Msg.ConfigPayloadJson
			}
			if req.Msg.Enabled != nil {
				cb.Enabled = *req.Msg.Enabled
			}
			if strings.EqualFold(strings.TrimSpace(cb.ConnectorType), "cloud.kubernetes") && cb.Enabled && !s.State.Drivers.K8sConnectorEnabled {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes connector binding is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)"))
			}
			if vErr := validateConnectorBindingConfig(tenantID, cb); vErr != nil {
				return nil, connect.NewError(connect.CodeInvalidArgument, vErr)
			}
			cb.Version++
			if uErr := s.State.PGStore.UpsertConnectorBinding(ctx, sess, cb); uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			if s.State.Authz != nil {
				agentRel := []authz.Relationship{
					{ResourceType: authz.TypeConnectorBinding, ResourceID: cb.Id, Relation: "authorized_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.DemoActorAgentID},
				}
				var zed string
				if cb.Enabled {
					zed, _ = s.State.Authz.UpsertRelationships(ctx, agentRel)
				} else {
					zed, _ = s.State.Authz.DeleteRelationships(ctx, agentRel)
				}
				s.State.RecordZedToken(zed)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "connector.updated", "openmsp://connector/"+cb.Id, map[string]any{"version": cb.Version, "enabled": cb.Enabled})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpdateConnectorBindingResponse{Binding: cb, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		cb, ok := s.State.connectors[req.Msg.ConnectorBindingId]
		if !ok || cb.TenantId != tenantID {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
		}
		candidate := proto.Clone(cb).(*v1.ConnectorBinding)
		if req.Msg.SecretRefUri != nil {
			candidate.SecretRefUri = *req.Msg.SecretRefUri
		}
		if req.Msg.InboundHmacRef != nil {
			candidate.InboundHmacRef = *req.Msg.InboundHmacRef
		}
		if req.Msg.ConfigPayloadJson != nil {
			candidate.ConfigPayloadJson = *req.Msg.ConfigPayloadJson
		}
		if req.Msg.Enabled != nil {
			candidate.Enabled = *req.Msg.Enabled
		}
		if strings.EqualFold(strings.TrimSpace(candidate.ConnectorType), "cloud.kubernetes") && candidate.Enabled && !s.State.Drivers.K8sConnectorEnabled {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("Kubernetes connector binding is disabled (OPENMSP_K8S_CONNECTOR_ENABLED=false)"))
		}
		if vErr := validateConnectorBindingConfig(tenantID, candidate); vErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, vErr)
		}
		candidate.Version++
		candidate.UpdatedAt = timestamppb.Now()
		s.State.connectors[candidate.Id] = candidate
		seal := s.State.appendAuditLocked(candidate.TenantId, caller, "connector.updated", "openmsp://connector/"+candidate.Id, map[string]any{"version": candidate.Version, "enabled": candidate.Enabled})
		return &v1.UpdateConnectorBindingResponse{Binding: proto.Clone(candidate).(*v1.ConnectorBinding), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) GetConnectorBinding(ctx context.Context, req *connect.Request[v1.GetConnectorBindingRequest]) (*connect.Response[v1.GetConnectorBindingResponse], error) {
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
		cb, gErr := s.State.PGStore.GetConnectorBinding(ctx, sess, tenantID, req.Msg.ConnectorBindingId)
		if gErr != nil || cb == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
		}
		return connect.NewResponse(&v1.GetConnectorBindingResponse{Binding: cb}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	cb, ok := s.State.connectors[req.Msg.ConnectorBindingId]
	if !ok || cb.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
	}
	return connect.NewResponse(&v1.GetConnectorBindingResponse{Binding: proto.Clone(cb).(*v1.ConnectorBinding)}), nil
}

func (s *ControlPlaneServer) ListConnectorBindings(ctx context.Context, req *connect.Request[v1.ListConnectorBindingsRequest]) (*connect.Response[v1.ListConnectorBindingsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var out []*v1.ConnectorBinding
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		out, lErr = s.State.PGStore.ListConnectorBindings(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		for _, cb := range s.State.connectors {
			if cb.TenantId == tenantID {
				out = append(out, proto.Clone(cb).(*v1.ConnectorBinding))
			}
		}
		s.State.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	}
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListConnectorBindingsResponse{Bindings: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) DeleteConnectorBinding(ctx context.Context, req *connect.Request[v1.DeleteConnectorBindingRequest]) (*connect.Response[v1.DeleteConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageConnectors, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageConnectors, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		if _, gErr := s.State.PGStore.GetConnectorBinding(ctx, sess, tenantID, req.Msg.ConnectorBindingId); gErr != nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
		}
		delSess := sess
		if caller.IsMSP() || caller.Role == "client_admin" {
			delSess.ScopeMode = "platform_admin"
		}
		if dErr := s.State.PGStore.DeleteConnectorBinding(ctx, delSess, tenantID, req.Msg.ConnectorBindingId); dErr != nil {
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		if s.State.Authz != nil {
			if zed, rErr := s.State.Authz.DeleteRelationships(ctx, []authz.Relationship{
				{ResourceType: authz.TypeConnectorBinding, ResourceID: req.Msg.ConnectorBindingId, Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tenantID},
				{ResourceType: authz.TypeConnectorBinding, ResourceID: req.Msg.ConnectorBindingId, Relation: "authorized_agent", SubjectType: authz.TypeAgentPrincipal, SubjectID: id.DemoActorAgentID},
			}); rErr == nil {
				s.State.RecordZedToken(zed)
			}
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "connector.deleted", "openmsp://connector/"+req.Msg.ConnectorBindingId, map[string]any{"id": req.Msg.ConnectorBindingId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteConnectorBindingResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	cb, ok := s.State.connectors[req.Msg.ConnectorBindingId]
	if !ok || cb.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
	}
	delete(s.State.connectors, req.Msg.ConnectorBindingId)
	seal := s.State.appendAuditLocked(tenantID, caller, "connector.deleted", "openmsp://connector/"+req.Msg.ConnectorBindingId, map[string]any{"id": req.Msg.ConnectorBindingId})
	return connect.NewResponse(&v1.DeleteConnectorBindingResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) RegisterHubSubscription(ctx context.Context, req *connect.Request[v1.RegisterHubSubscriptionRequest]) (*connect.Response[v1.RegisterHubSubscriptionResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	tmfCode := strings.ToUpper(strings.TrimSpace(req.Msg.TmfApiCode))
	if !isSupportedHubTMFAPICode(tmfCode) {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unsupported tmf_api_code %q; supported TMF v5 APIs are TMF621, TMF632, TMF633, TMF635, TMF638, TMF639, TMF641, TMF642, TMF655, TMF656, TMF669", req.Msg.TmfApiCode))
	}
	isProd := s.State.Config.Profile == "production-ha"
	if vErr := ValidateHubCallbackURLAtRegistration(req.Msg.CallbackUrl, isProd && !s.State.AllowLoopbackWebhooksForTest, !s.State.AllowLoopbackWebhooksForTest); vErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, vErr)
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.EventHubServiceRegisterHubSubscriptionProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.RegisterHubSubscriptionResponse, error) {
		createdSeq, seqErr := s.State.webhookStartSequence(ctx)
		if seqErr != nil {
			return nil, connect.NewError(connect.CodeUnavailable, seqErr)
		}
		sub := &v1.HubSubscription{
			Id:          id.NewV7(),
			TenantId:    tenantID,
			TmfApiCode:  tmfCode,
			CallbackUrl: strings.TrimSpace(req.Msg.CallbackUrl),
			QueryFilter: req.Msg.QueryFilter,
			Active:      true,
			CreatedAt:   timestamppb.Now(),
		}
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			stored, uErr := s.State.PGStore.UpsertHubSubscription(ctx, sess, sub, req.Msg.HmacSecretRefUri, createdSeq)
			if uErr != nil {
				return nil, connect.NewError(connect.CodeInternal, uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "hub.subscribed", "openmsp://hub/"+stored.Id, map[string]any{"tmf_api": stored.TmfApiCode, "callback": stored.CallbackUrl})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.RegisterHubSubscriptionResponse{Subscription: stored, AuditSeal: seal}, nil
		}
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		s.State.hubSubscriptions[sub.Id] = sub
		if s.State.hubSubCreatedSeq == nil {
			s.State.hubSubCreatedSeq = make(map[string]uint64)
		}
		if s.State.hubSubLastDispatchedSeq == nil {
			s.State.hubSubLastDispatchedSeq = make(map[string]uint64)
		}
		s.State.hubSubCreatedSeq[sub.Id] = createdSeq
		s.State.hubSubLastDispatchedSeq[sub.Id] = createdSeq
		if strings.TrimSpace(req.Msg.HmacSecretRefUri) != "" {
			s.State.hubSecretRefs[sub.Id] = strings.TrimSpace(req.Msg.HmacSecretRefUri)
		}
		seal := s.State.appendAuditLocked(sub.TenantId, caller, "hub.subscribed", "openmsp://hub/"+sub.Id, map[string]any{"tmf_api": sub.TmfApiCode, "callback": sub.CallbackUrl})
		return &v1.RegisterHubSubscriptionResponse{Subscription: proto.Clone(sub).(*v1.HubSubscription), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) GetHubSubscription(ctx context.Context, req *connect.Request[v1.GetHubSubscriptionRequest]) (*connect.Response[v1.GetHubSubscriptionResponse], error) {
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
		sub, gErr := s.State.PGStore.GetHubSubscription(ctx, sess, tenantID, req.Msg.SubscriptionId)
		if gErr != nil || sub == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		return connect.NewResponse(&v1.GetHubSubscriptionResponse{Subscription: sub}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	sub, ok := s.State.hubSubscriptions[req.Msg.SubscriptionId]
	if !ok || sub.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
	}
	return connect.NewResponse(&v1.GetHubSubscriptionResponse{Subscription: proto.Clone(sub).(*v1.HubSubscription)}), nil
}

func (s *ControlPlaneServer) UnregisterHubSubscription(ctx context.Context, req *connect.Request[v1.UnregisterHubSubscriptionRequest]) (*connect.Response[v1.UnregisterHubSubscriptionResponse], error) {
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
		if _, gErr := s.State.PGStore.GetHubSubscription(ctx, sess, tenantID, req.Msg.SubscriptionId); gErr != nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		if dErr := s.State.PGStore.DeleteHubSubscription(ctx, sess, tenantID, req.Msg.SubscriptionId); dErr != nil {
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "hub.unsubscribed", "openmsp://hub/"+req.Msg.SubscriptionId, map[string]any{"id": req.Msg.SubscriptionId})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.UnregisterHubSubscriptionResponse{AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	sub, ok := s.State.hubSubscriptions[req.Msg.SubscriptionId]
	if !ok || sub.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
	}
	delete(s.State.hubSubscriptions, req.Msg.SubscriptionId)
	delete(s.State.hubSubCreatedSeq, req.Msg.SubscriptionId)
	delete(s.State.hubSubLastDispatchedSeq, req.Msg.SubscriptionId)
	seal := s.State.appendAuditLocked(tenantID, caller, "hub.unsubscribed", "openmsp://hub/"+req.Msg.SubscriptionId, map[string]any{"id": req.Msg.SubscriptionId})
	return connect.NewResponse(&v1.UnregisterHubSubscriptionResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ListHubSubscriptions(ctx context.Context, req *connect.Request[v1.ListHubSubscriptionsRequest]) (*connect.Response[v1.ListHubSubscriptionsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var out []*v1.HubSubscription
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		out, lErr = s.State.PGStore.ListHubSubscriptions(ctx, sess, tenantID, req.Msg.TmfApiCode)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		for _, sub := range s.State.hubSubscriptions {
			if sub.TenantId == tenantID && (req.Msg.TmfApiCode == "" || strings.EqualFold(sub.TmfApiCode, req.Msg.TmfApiCode)) {
				out = append(out, proto.Clone(sub).(*v1.HubSubscription))
			}
		}
		s.State.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	}
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListHubSubscriptionsResponse{Subscriptions: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) ListWebhookDeliveries(ctx context.Context, req *connect.Request[v1.ListWebhookDeliveriesRequest]) (*connect.Response[v1.ListWebhookDeliveriesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var recs []*v1.WebhookDeliveryRecord
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		if _, gErr := s.State.PGStore.GetHubSubscription(ctx, sess, tenantID, req.Msg.SubscriptionId); gErr != nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		var lErr error
		recs, lErr = s.State.PGStore.ListWebhookDeliveries(ctx, sess, tenantID, req.Msg.SubscriptionId, req.Msg.Status)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		sub, ok := s.State.hubSubscriptions[req.Msg.SubscriptionId]
		if !ok || sub.TenantId != tenantID {
			s.State.mu.RUnlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		statusFilter := strings.TrimSpace(req.Msg.Status)
		for _, r := range s.State.webhookDeliveries[req.Msg.SubscriptionId] {
			if r == nil {
				continue
			}
			if statusFilter != "" && !strings.EqualFold(r.Status, statusFilter) {
				continue
			}
			recs = append(recs, proto.Clone(r).(*v1.WebhookDeliveryRecord))
		}
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(recs, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListWebhookDeliveriesResponse{Deliveries: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) ReplayDeadLetterDeliveries(ctx context.Context, req *connect.Request[v1.ReplayDeadLetterDeliveriesRequest]) (*connect.Response[v1.ReplayDeadLetterDeliveriesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.EventHubServiceReplayDeadLetterDeliveriesProcedure, req.Msg.IdempotencyKey, req.Msg, func() (*v1.ReplayDeadLetterDeliveriesResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			if _, gErr := s.State.PGStore.GetHubSubscription(ctx, sess, tenantID, req.Msg.SubscriptionId); gErr != nil {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
			}
			cnt, rErr := s.State.PGStore.ReplayDeadLetterDeliveries(ctx, sess, tenantID, req.Msg.SubscriptionId)
			if rErr != nil {
				return nil, connect.NewError(connect.CodeInternal, rErr)
			}
			if cnt > 0 {
				_, _, _ = s.State.ProcessTenantPendingWebhooksAt(ctx, tenantID, time.Now().UTC())
			}
			return &v1.ReplayDeadLetterDeliveriesResponse{RequeuedCount: cnt}, nil
		}
		s.State.mu.Lock()
		sub, ok := s.State.hubSubscriptions[req.Msg.SubscriptionId]
		if !ok || sub.TenantId != tenantID {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		count := int32(0)
		for _, rec := range s.State.webhookDeliveries[req.Msg.SubscriptionId] {
			if strings.EqualFold(rec.Status, "dead_letter") {
				rec.Status = "pending"
				rec.AttemptCount = 0
				rec.NextAttemptAt = timestamppb.Now()
				count++
			}
		}
		s.State.mu.Unlock()
		if count > 0 {
			_, _, _ = s.State.ProcessTenantPendingWebhooksAt(ctx, tenantID, time.Now().UTC())
		}
		return &v1.ReplayDeadLetterDeliveriesResponse{RequeuedCount: count}, nil
	})
}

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

	t, ex, _ := s.State.LookupTenantInternal(ctx, tenantID)
	if !ex || t == nil {
		return nil, false, false, false, nil
	}
	tenant = t
	if caller.IsClientRole() && caller.BoundTenantID != t.Id {
		return tenant, true, false, false, nil
	}

	if s.State.Drivers.Authz == drivers.AuthzSpiceDB && s.State.Authz != nil {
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
	jitRestricted := tenant.GetAutonomyGovernance().GetRequireJitForMsp()
	includePayload := canFull
	if !canFull && caller.Role == "compliance_auditor" && !jitRestricted {
		includePayload = true
	}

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
		out, lErr = s.State.PGStore.ListAuditEntries(ctx, sess, tenant.Id, req.Msg.FromSeq, req.Msg.ToSeq, includePayload)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		raw := s.State.AuditLedger.List(tenant.Id, req.Msg.FromSeq, req.Msg.ToSeq)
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
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListAuditEntriesResponse{
		Entries: paged,
		Page:    pageResp,
	}), nil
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

	mapWORMVerifyError := func(wErr error) error {
		if errors.Is(wErr, ErrWORMStorageUnavailable) || errors.Is(wErr, context.DeadlineExceeded) || errors.Is(wErr, context.Canceled) {
			return connect.NewError(connect.CodeUnavailable, wErr)
		}
		return connect.NewError(connect.CodeInternal, wErr)
	}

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
		snap, vErr := s.State.PGStore.VerifyAuditChainAndAnchorsSnapshot(ctx, sess, tenant.Id)
		if vErr != nil {
			return nil, connect.NewError(connect.CodeInternal, vErr)
		}
		wormOK, wormCount, badAnchorID, wErr := s.State.VerifyTenantWORMAnchorsWithConsistentSnapshotContext(ctx, sess, tenant.Id, snap.EntryHashes, snap.SealedAnchors)
		if wErr != nil {
			return nil, mapWORMVerifyError(wErr)
		}
		return connect.NewResponse(&v1.VerifyAuditChainResponse{
			ChainIntact:          snap.ChainIntact,
			OpenbaoHmacsVerified: snap.HMACsVerified,
			VerifiedEntryCount:   snap.Count,
			FirstCorruptedSeq:    snap.FirstCorruptedSeq,
			WormAnchorsVerified:  wormOK,
			VerifiedAnchorCount:  wormCount,
			CorruptedAnchorId:    badAnchorID,
		}), nil
	}
	intact, hmacOK, count, firstBad := s.State.AuditLedger.VerifyChain(tenant.Id)
	wormOK, wormCount, badAnchorID, wErr := s.State.VerifyTenantWORMAnchorsContext(ctx, postgres.SessionContext{}, tenant.Id)
	if wErr != nil {
		return nil, mapWORMVerifyError(wErr)
	}
	return connect.NewResponse(&v1.VerifyAuditChainResponse{
		ChainIntact:          intact,
		OpenbaoHmacsVerified: hmacOK,
		VerifiedEntryCount:   count,
		FirstCorruptedSeq:    firstBad,
		WormAnchorsVerified:  wormOK,
		VerifiedAnchorCount:  wormCount,
		CorruptedAnchorId:    badAnchorID,
	}), nil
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
