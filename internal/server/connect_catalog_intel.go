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
	// M5-P1-12: Layer-1 Blueprints are strictly MSP-authored; tenant admins customize Layer-2 via ApplyTenantBlueprintOverride.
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

	major := req.Msg.MajorVersion
	if major <= 0 {
		major = 1
	}
	minor := req.Msg.MinorVersion
	if minor < 0 {
		minor = 0
	}
	seedKey := fmt.Sprintf("blueprint:%s@v%d", key, major)
	if ownerTenant != "" {
		seedKey = fmt.Sprintf("blueprint:%s:%s@v%d", ownerTenant, key, major)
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

	// M5-P0-12: Recompute and verify canonical JCS manifest SHA-256 server-side whenever gitops_managed = true!
	if gitopsManaged {
		computedSHA, hErr := blueprint.ComputeBlueprintProtoManifestSHA256(bp)
		if hErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("canonicalize blueprint manifest: %w", hErr))
		}
		if gitopsSHA256 == "" || !strings.EqualFold(gitopsSHA256, computedSHA) {
			return nil, connect.NewError(
				connect.CodeInvalidArgument,
				fmt.Errorf("gitops_manifest_sha256 mismatch: server computed %s, client supplied %q", computedSHA, req.Msg.GitopsManifestSha256),
			)
		}
		bp.GitopsManifestSha256 = computedSHA
	}

	evaluateDriftLock := func(existingVersions []*v1.Blueprint) (bool, error) {
		anyLocked := false
		sameMajorLocked := false
		var maxLockedMajor int32
		for _, ex := range existingVersions {
			if ex == nil || !ex.GitopsManaged {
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
			return sameMajorLocked || anyLocked, nil
		}
		// Publishing a new higher major_version over a GitOps-locked key requires msp_lead (`publish_provider_blueprints`).
		if !sameMajorLocked && major > maxLockedMajor && !verifiedPlatformLead {
			if pErr := s.checkPublishProviderBlueprints(ctx, caller, provID); pErr != nil {
				return false, pErr
			}
			verifiedPlatformLead = true
		}
		return false, nil
	}

	auditTenant := ownerTenant
	if auditTenant == "" {
		auditTenant = rootInfraID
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
		brokeLock, uErr := s.State.PGStore.ApplyBlueprintAtomic(ctx, sess, bp, evaluateDriftLock)
		if uErr != nil {
			if connect.CodeOf(uErr) != connect.CodeUnknown {
				return nil, uErr
			}
			return nil, connect.NewError(connect.CodeInternal, uErr)
		}
		auditAction := "blueprint.applied"
		if brokeLock {
			auditAction = "blueprint.gitops_lock_broken"
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, auditTenant, caller, auditAction, "openmsp://blueprint/"+bp.Key, map[string]any{
			"id":                     bp.Id,
			"key":                    bp.Key,
			"major":                  bp.MajorVersion,
			"minor":                  bp.MinorVersion,
			"gitops_managed":         bp.GitopsManaged,
			"gitops_manifest_sha256": bp.GitopsManifestSha256,
		})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.ApplyBlueprintResponse{Blueprint: bp, AuditSeal: seal}), nil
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
		for _, ex := range existingVersions {
			ex.GitopsManaged = false
			ex.GitopsManifestSha256 = ""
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
	return connect.NewResponse(&v1.ApplyBlueprintResponse{Blueprint: proto.Clone(bp).(*v1.Blueprint), AuditSeal: seal}), nil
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

	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		bps, lErr := s.State.PGStore.ListBlueprints(ctx, sess)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		var out []*v1.Blueprint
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
		return connect.NewResponse(&v1.ListBlueprintsResponse{Blueprints: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.Blueprint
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
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListBlueprintsResponse{Blueprints: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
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
		return connect.NewResponse(&v1.ApplyTenantBlueprintOverrideResponse{Override: ov, AuditSeal: seal}), nil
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
	return connect.NewResponse(&v1.ApplyTenantBlueprintOverrideResponse{Override: proto.Clone(ov).(*v1.TenantBlueprintOverride), AuditSeal: seal}), nil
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
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		out, lErr := s.State.PGStore.ListTenantBlueprintOverrides(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListTenantBlueprintOverridesResponse{Overrides: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.TenantBlueprintOverride
	for _, ov := range s.State.overrides {
		if ov.TenantId == tenantID {
			out = append(out, proto.Clone(ov).(*v1.TenantBlueprintOverride))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListTenantBlueprintOverridesResponse{Overrides: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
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
		bps, lErr := s.State.PGStore.ListBlueprints(ctx, sess)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		ovs, _ := s.State.PGStore.ListTenantBlueprintOverrides(ctx, sess, tenantID)
		ovMap := make(map[string]*v1.TenantBlueprintOverride, len(ovs))
		for _, ov := range ovs {
			ovMap[overrideKey(tenantID, ov.BlueprintKey, ov.CompatibleMajorVersion)] = ov
		}
		var out []*v1.Blueprint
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
		sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
		return connect.NewResponse(&v1.ResolveEffectiveCatalogResponse{
			EffectiveCatalogSpecs: out,
			Page:                  &v1.PageResponse{TotalCount: int64(len(out))},
			Consistency:           s.State.currentConsistency(),
		}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.Blueprint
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
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return connect.NewResponse(&v1.ResolveEffectiveCatalogResponse{
		EffectiveCatalogSpecs: out,
		Page:                  &v1.PageResponse{TotalCount: int64(len(out))},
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
		return connect.NewResponse(&v1.UpsertBusinessCalendarResponse{Calendar: cal, AuditSeal: seal}), nil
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
	return connect.NewResponse(&v1.UpsertBusinessCalendarResponse{Calendar: proto.Clone(cal).(*v1.BusinessCalendar), AuditSeal: seal}), nil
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
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		cals, lErr := s.State.PGStore.ListBusinessCalendars(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListBusinessCalendarsResponse{Calendars: cals, Page: &v1.PageResponse{TotalCount: int64(len(cals))}}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	cals := CloneSlice(s.State.calendars[tenantID])
	return connect.NewResponse(&v1.ListBusinessCalendarsResponse{Calendars: cals, Page: &v1.PageResponse{TotalCount: int64(len(cals))}}), nil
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
		return connect.NewResponse(&v1.UpsertSlaPolicyResponse{SlaPolicy: pol, AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	s.State.slaPolicies[tenantID] = append(s.State.slaPolicies[tenantID], pol)
	seal := s.State.appendAuditLocked(tenantID, caller, "sla_policy.upserted", "openmsp://sla/"+pol.Id, map[string]any{"tier": pol.TierCode})
	return connect.NewResponse(&v1.UpsertSlaPolicyResponse{SlaPolicy: proto.Clone(pol).(*v1.SlaPolicy), AuditSeal: seal}), nil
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
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		pols, lErr := s.State.PGStore.ListSlaPolicies(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListSlaPoliciesResponse{SlaPolicies: pols, Page: &v1.PageResponse{TotalCount: int64(len(pols))}}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	pols := CloneSlice(s.State.slaPolicies[tenantID])
	return connect.NewResponse(&v1.ListSlaPoliciesResponse{SlaPolicies: pols, Page: &v1.PageResponse{TotalCount: int64(len(pols))}}), nil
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
		return connect.NewResponse(&v1.UpsertMaintenanceWindowResponse{MaintenanceWindow: stored, AuditSeal: seal}), nil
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
	return connect.NewResponse(&v1.UpsertMaintenanceWindowResponse{MaintenanceWindow: proto.Clone(mw).(*v1.MaintenanceWindow), AuditSeal: seal}), nil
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
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		wins, lErr := s.State.PGStore.ListMaintenanceWindows(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListMaintenanceWindowsResponse{Windows: wins, Page: &v1.PageResponse{TotalCount: int64(len(wins))}}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	wins := CloneSlice(s.State.maintWindows[tenantID])
	return connect.NewResponse(&v1.ListMaintenanceWindowsResponse{Windows: wins, Page: &v1.PageResponse{TotalCount: int64(len(wins))}}), nil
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
		return connect.NewResponse(&v1.UpsertKnowledgeEntryResponse{Entry: stored, AuditSeal: seal}), nil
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
	return connect.NewResponse(&v1.UpsertKnowledgeEntryResponse{Entry: proto.Clone(ke).(*v1.KnowledgeEntry), AuditSeal: seal}), nil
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
	provID, rootInfraID := s.State.ProviderIDs()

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
		auditTenant := src.TenantId
		if auditTenant == "" {
			auditTenant = rootInfraID
		}
		writeSess := sess
		writeSess.ScopeMode = "platform_admin"
		writeSess.WriteTenantID = auditTenant
		writeSess.AuthorizedTenantIDs = append(writeSess.AuthorizedTenantIDs, auditTenant)

		// Strip any residual tenant subject/PII tokens before promoting into provider-wide `tenant_id IS NULL` knowledge (`M3H-Q5`).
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
		seal, aErr := s.State.AppendAuditContext(ctx, writeSess, auditTenant, caller, "knowledge.promoted", "openmsp://kb/"+shared.Id, map[string]any{"from_id": src.Id})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.PromoteKnowledgeEntryResponse{ProviderEntry: shared, AuditSeal: seal}), nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	src, ok := s.State.knowledge[req.Msg.KnowledgeEntryId]
	if !ok || (req.Msg.SourceTenantId != "" && src.TenantId != req.Msg.SourceTenantId) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("source entry not found"))
	}
	if src.TenantId != "" {
		if err := s.State.CheckPermissionLocked(caller, src.TenantId, PermReadOperational); err != nil {
			return nil, err
		}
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
	seal := s.State.appendAuditLocked(auditTenant, caller, "knowledge.promoted", "openmsp://kb/"+newID, map[string]any{"from_id": src.Id})
	return connect.NewResponse(&v1.PromoteKnowledgeEntryResponse{ProviderEntry: proto.Clone(shared).(*v1.KnowledgeEntry), AuditSeal: seal}), nil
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
	utterance := strings.ToLower(req.Msg.UserUtterance)
	if strings.Contains(utterance, "namespace") || strings.Contains(utterance, "k8s") || strings.Contains(utterance, "kubernetes") {
		env := "staging"
		if strings.Contains(utterance, "prod") {
			env = "production"
		}
		return connect.NewResponse(&v1.RouteConversationalIntentResponse{
			RecommendedBlueprintId:  id.DemoBlueprintK8sNamespaceID,
			RecommendedWorkItemKind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
			PrefilledFieldsJson:     fmt.Sprintf(`{"namespace_slug":"analytics-%s","environment":%q,"cpu_quota_cores":8,"cost_center":"CC-9010"}`, env, env),
			AssistantReplyMd:        "Matched **Provision Isolated Kubernetes Namespace** (`k8s.namespace.provision@v1.2`). Pre-filled quota and isolation parameters.",
		}), nil
	}
	if strings.Contains(utterance, "role") || strings.Contains(utterance, "access") || strings.Contains(utterance, "permission") {
		return connect.NewResponse(&v1.RouteConversationalIntentResponse{
			RecommendedBlueprintId:  id.DemoBlueprintJitRoleAccessID,
			RecommendedWorkItemKind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
			PrefilledFieldsJson:     `{"role_slug":"logs-investigator","duration_hours":8,"business_reason":"Incident diagnostic investigation"}`,
			AssistantReplyMd:        "Matched **Time-Boxed Zitadel OIDC Role Grant** (`iam.zitadel.jit-group@v1.1`).",
		}), nil
	}

	var cited []*v1.KnowledgeEntrySummary
	kbPoolID := id.DeterministicV5("kb:pg-pool-exhaustion")
	if s.State.PGStore != nil {
		if sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed); sErr == nil {
			if kb, gErr := s.State.PGStore.GetKnowledgeEntry(ctx, sess, kbPoolID); gErr == nil && kb != nil && (kb.TenantId == "" || kb.TenantId == tenantID) && CanViewVisibility(caller, kb.Visibility) {
				cited = append(cited, &v1.KnowledgeEntrySummary{
					Id:              kb.Id,
					EntryKind:       kb.EntryKind,
					Visibility:      kb.Visibility,
					Title:           kb.Title,
					SnippetMd:       kb.BodyTokenizedMarkdown,
					SimilarityScore: 0.94,
				})
			}
		}
	} else {
		s.State.mu.RLock()
		if kb, ok := s.State.knowledge[kbPoolID]; ok && (kb.TenantId == "" || kb.TenantId == tenantID) && CanViewVisibility(caller, kb.Visibility) {
			cited = append(cited, &v1.KnowledgeEntrySummary{
				Id:              kb.Id,
				EntryKind:       kb.EntryKind,
				Visibility:      kb.Visibility,
				Title:           kb.Title,
				SnippetMd:       kb.BodyTokenizedMarkdown,
				SimilarityScore: 0.94,
			})
		}
		s.State.mu.RUnlock()
	}

	return connect.NewResponse(&v1.RouteConversationalIntentResponse{
		RecommendedBlueprintId:  id.DemoBlueprintArgoCdRollbackID,
		RecommendedWorkItemKind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		PrefilledFieldsJson:     `{"severity":"MAJOR","priority":2}`,
		CitedKnowledge:          cited,
		AssistantReplyMd:        "Classified as an operational Trouble Ticket (`TMF621`) and linked matching runbook diagnostics.",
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

	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		if req.Msg.IdempotencyKey != "" {
			var cached v1.CreateAgentExecutionResponse
			if hit, _ := s.State.PGStore.LookupIdempotencyResponse(ctx, sess, tenantID, caller.SubjectID, "CreateAgentExecution", req.Msg.IdempotencyKey, &cached); hit {
				return connect.NewResponse(&cached), nil
			}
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
		resp := &v1.CreateAgentExecutionResponse{Execution: stored}
		if req.Msg.IdempotencyKey != "" {
			_ = s.State.PGStore.SaveIdempotencyResponse(ctx, sess, tenantID, caller.SubjectID, "CreateAgentExecution", req.Msg.IdempotencyKey, stored.Id, resp)
		}
		return connect.NewResponse(resp), nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if req.Msg.IdempotencyKey != "" {
		if existingID, ok := s.State.execByIdemKey[tenantID+"|"+req.Msg.IdempotencyKey]; ok {
			if existing, has := s.State.agentExecs[existingID]; has {
				return connect.NewResponse(&v1.CreateAgentExecutionResponse{Execution: proto.Clone(existing).(*v1.AgentExecution)}), nil
			}
		}
	}
	t := s.State.tenants[tenantID]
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
	if req.Msg.IdempotencyKey != "" {
		s.State.execByIdemKey[tenantID+"|"+req.Msg.IdempotencyKey] = exec.Id
	}
	return connect.NewResponse(&v1.CreateAgentExecutionResponse{Execution: proto.Clone(exec).(*v1.AgentExecution)}), nil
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
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		out, lErr := s.State.PGStore.ListAgentExecutions(ctx, sess, tenantID, req.Msg.WorkItemId)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListAgentExecutionsResponse{Executions: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.AgentExecution
	for _, ex := range s.State.agentExecs {
		if ex.TenantId == tenantID && (req.Msg.WorkItemId == "" || ex.WorkItemId == req.Msg.WorkItemId) {
			out = append(out, proto.Clone(ex).(*v1.AgentExecution))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListAgentExecutionsResponse{Executions: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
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
			_ = s.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
				DispatchKind: "cancel_workflow",
				TenantID:     tenantID,
				WorkflowID:   ex.TemporalWorkflowId,
				RunID:        "",
			})
		}
		var seal *v1.AuditSeal
		if sealed != nil {
			seal = auditEntryToProto(*sealed)
		}
		return connect.NewResponse(&v1.CancelAgentExecutionResponse{Execution: ex, AuditSeal: seal}), nil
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
			RunID:        "",
		})
	}
	return connect.NewResponse(&v1.CancelAgentExecutionResponse{Execution: clonedEx, AuditSeal: seal}), nil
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
	now := time.Now().UTC()
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermAgentExecution, true); err != nil {
		return nil, err
	}

	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		if req.Msg.IdempotencyKey != "" {
			var cached v1.EvaluateAgentActionResponse
			if hit, _ := s.State.PGStore.LookupIdempotencyResponse(ctx, sess, tenantID, caller.SubjectID, "EvaluateAgentAction", req.Msg.IdempotencyKey, &cached); hit {
				return connect.NewResponse(&cached), nil
			}
		}
		agentExec, gErr := s.State.PGStore.GetAgentExecution(ctx, sess, tenantID, req.Msg.AgentExecutionId)
		if gErr != nil || agentExec == nil || agentExec.TenantId != tenantID {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("valid same-tenant agent_execution_id is required"))
		}
		if agentExec.Status == "CANCELLED_BY_OPERATOR" || agentExec.Status == "REJECTED_BY_QUORUM" {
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
			resolvedCB = cb
		} else {
			resolvedCB = s.findConnectorForToolPostgres(ctx, sysReadSess, tenantID, req.Msg.McpToolName)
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
			targetChargeURI := "openmsp://mcp/" + req.Msg.McpToolName
			if len(targetURIs) > 0 {
				targetChargeURI = targetURIs[0]
			}
			if dec.BlastUnitsToCharge > 0 {
				if cErr := s.State.PGStore.ChargeBlastBudgetUnits(ctx, sess, tenantID, req.Msg.AgentExecutionId, targetChargeURI, int32(dec.BlastUnitsToCharge)); cErr != nil {
					return nil, connect.NewError(connect.CodeInternal, cErr)
				}
			}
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

		if req.Msg.IdempotencyKey != "" {
			_ = s.State.PGStore.SaveIdempotencyResponse(ctx, sess, tenantID, caller.SubjectID, "EvaluateAgentAction", req.Msg.IdempotencyKey, payloadJCSHash, resp)
		}
		return connect.NewResponse(resp), nil
	}

	// Memory mode
	s.State.mu.Lock()
	if req.Msg.IdempotencyKey != "" {
		if cached, ok := s.State.evalByIdemKey[tenantID+"|"+req.Msg.IdempotencyKey]; ok {
			cloned := proto.Clone(cached).(*v1.EvaluateAgentActionResponse)
			s.State.mu.Unlock()
			return connect.NewResponse(cloned), nil
		}
	}
	agentExec, exists := s.State.agentExecs[req.Msg.AgentExecutionId]
	if !exists || agentExec.TenantId != tenantID {
		s.State.mu.Unlock()
		return nil, connect.NewError(connect.CodeNotFound, errors.New("valid same-tenant agent_execution_id is required"))
	}
	if agentExec.Status == "CANCELLED_BY_OPERATOR" || agentExec.Status == "REJECTED_BY_QUORUM" {
		s.State.mu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("agent execution is %s", agentExec.Status))
	}
	var resolvedCBID string
	if explicitCBID != "" {
		cb, hasCB := s.State.connectors[explicitCBID]
		if !hasCB || cb == nil || cb.TenantId != tenantID || !cb.Enabled {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeNotFound, errors.New("connector_binding_id not found or disabled for tenant"))
		}
		resolvedCBID = cb.Id
	} else if cb := s.findConnectorForToolLocked(tenantID, req.Msg.McpToolName); cb != nil {
		resolvedCBID = cb.Id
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

	dec, err := s.State.OPA.Evaluate(ctx, evalIn)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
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
	if req.Msg.IdempotencyKey != "" {
		s.State.evalByIdemKey[tenantID+"|"+req.Msg.IdempotencyKey] = proto.Clone(resp).(*v1.EvaluateAgentActionResponse)
	}
	return connect.NewResponse(resp), nil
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

	// Validate signature, tool/JCS SHA-256, and `agent_execution_id` BEFORE touching JTI state (`C-08`).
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
	minZed := ExtractMinZedToken(req.Header())
	filterT := make(map[string]bool, len(req.Msg.TenantIds))
	for _, tid := range req.Msg.TenantIds {
		if resolved := s.State.ResolveTenantIDContext(ctx, tid); resolved != "" {
			filterT[resolved] = true
		}
	}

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
		var out []*v1.ApprovalRequestSummary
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
		return connect.NewResponse(&v1.ListApprovalRequestsResponse{
			Items:       out,
			Page:        &v1.PageResponse{TotalCount: int64(len(out))},
			Consistency: s.State.currentConsistency(),
		}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.ApprovalRequestSummary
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
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListApprovalRequestsResponse{
		Items:       out,
		Page:        &v1.PageResponse{TotalCount: int64(len(out))},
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
	minZed := ExtractMinZedToken(req.Header())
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

func (s *ControlPlaneServer) findConnectorForToolLocked(tenantID, toolName string) *v1.ConnectorBinding {
	for _, cb := range s.State.connectors {
		if cb.TenantId != tenantID || !cb.Enabled {
			continue
		}
		if toolMatchesConnectorType(cb.ConnectorType, toolName) {
			return cb
		}
	}
	return nil
}

func (s *ControlPlaneServer) findConnectorForToolPostgres(ctx context.Context, sess postgres.SessionContext, tenantID, toolName string) *v1.ConnectorBinding {
	cbs, err := s.State.PGStore.ListConnectorBindings(ctx, sess, tenantID)
	if err != nil {
		return nil
	}
	for _, cb := range cbs {
		if cb.Enabled && toolMatchesConnectorType(cb.ConnectorType, toolName) {
			return cb
		}
	}
	return nil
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
		if !satisfiedSet[reqCFS] && (mspApproveCount+clientApproveCount) == 0 {
			return false
		}
	}
	if apr.GetQuorum().GetRequireClientProdCosign() {
		return mspApproveCount >= 1 && clientApproveCount >= 1
	}
	return (mspApproveCount + clientApproveCount) >= 1
}

func (s *ControlPlaneServer) DecideApprovalRequest(ctx context.Context, req *connect.Request[v1.DecideApprovalRequestRequest]) (*connect.Response[v1.DecideApprovalRequestResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	nowTime := time.Now().UTC()
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)

	if s.State.PGStore != nil {
		return s.decideApprovalRequestPostgres(ctx, caller, tenantID, req.Msg, nowTime)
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

	if req.Msg.ModifiedPayloadJson != nil && strings.TrimSpace(*req.Msg.ModifiedPayloadJson) != "" {
		if apr.SubjectKind == "JIT_BREAK_GLASS" {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("JIT break-glass approval payloads cannot be modified"))
		}
		if !caller.IsMSP() && caller.Role != "client_admin" {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or client_admin may modify proposed MCP payloads"))
		}
		canonicalNew, newJCS, jcsErr := audit.CanonicalizeJCS(json.RawMessage(strings.TrimSpace(*req.Msg.ModifiedPayloadJson)))
		if jcsErr != nil {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid modified_payload_json: %w", jcsErr))
		}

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
		if apr.Status != "PENDING" {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("approval status changed concurrently"))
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
		return connect.NewResponse(&v1.DecideApprovalRequestResponse{
			Approval:             proto.Clone(apr).(*v1.ApprovalRequestSummary),
			QuorumFullySatisfied: false,
			Consistency:          s.State.nextConsistency(),
			AuditSeal:            seal,
		}), nil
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
			ex.Status = "REJECTED_BY_QUORUM"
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
				var cb *v1.ConnectorBinding
				if pinnedID := strings.TrimSpace(apr.ConnectorBindingId); pinnedID != "" {
					pinnedCB, hasPinned := s.State.connectors[pinnedID]
					if !hasPinned || pinnedCB == nil || pinnedCB.TenantId != apr.TenantId || !pinnedCB.Enabled {
						s.State.mu.Unlock()
						return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("pinned connector_binding_id is missing or disabled"))
					}
					cb = pinnedCB
				} else {
					cb = s.findConnectorForToolLocked(apr.TenantId, apr.McpToolName)
				}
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
		wfID, _ := s.resolveExecutionWorkflowID(ctx, tenantID, aprSnapshot.AgentExecutionId, aprSnapshot.WorkItemId)
		if wfID != "" {
			_ = s.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
				DispatchKind: "signal_approval",
				TenantID:     tenantID,
				WorkflowID:   wfID,
				RunID:        "",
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
	return connect.NewResponse(resp), nil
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

	if msg.ModifiedPayloadJson != nil && strings.TrimSpace(*msg.ModifiedPayloadJson) != "" {
		if apr.SubjectKind == "JIT_BREAK_GLASS" {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("JIT break-glass approval payloads cannot be modified"))
		}
		if !caller.IsMSP() && caller.Role != "client_admin" {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators or client_admin may modify proposed MCP payloads"))
		}
		canonicalNew, newJCS, jcsErr := audit.CanonicalizeJCS(json.RawMessage(strings.TrimSpace(*msg.ModifiedPayloadJson)))
		if jcsErr != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid modified_payload_json: %w", jcsErr))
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
	if apr.SubjectKind != "JIT_BREAK_GLASS" {
		if pinnedID := strings.TrimSpace(apr.ConnectorBindingId); pinnedID != "" {
			pinnedCB, cbErr := s.State.PGStore.GetConnectorBinding(ctx, sysSess, tenantID, pinnedID)
			if cbErr != nil || pinnedCB == nil || pinnedCB.TenantId != tenantID || !pinnedCB.Enabled {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("pinned connector_binding_id is missing or disabled"))
			}
			cb = pinnedCB
		} else {
			cb = s.findConnectorForToolPostgres(ctx, sysSess, tenantID, apr.McpToolName)
		}
	}
	wfID, _ := s.resolveExecutionWorkflowID(ctx, tenantID, apr.AgentExecutionId, apr.WorkItemId)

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
					if uErr := postgres.UpdateAgentExecutionStatusTx(ctx, tx, tenantID, resolvedApr.AgentExecutionId, "REJECTED_BY_QUORUM", true, nil); uErr != nil {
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
					// Seal capability token under Tenant KEK (`AAD = approval:cap:v1|<tenant_id>|<approval_id>`) — ZERO bearer token on WAL/NATS!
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
					RunID:        "",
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
		nextStatus := ""
		markCompleted := false
		for _, f := range req.Msg.Frames {
			if f.Phase == v1.TracePhase_TRACE_PHASE_ERROR {
				nextStatus = "FAILED"
				markCompleted = true
			} else if f.Phase == v1.TracePhase_TRACE_PHASE_COMPLETE && ex.Status == "RUNNING" && nextStatus == "" {
				nextStatus = "COMPLETED"
				markCompleted = true
			}
		}
		if _, _, uErr := s.State.PGStore.UpdateAgentExecutionStatus(ctx, sess, tenantID, ex.Id, nextStatus, markCompleted, req.Msg.Frames, nil); uErr != nil {
			return nil, connect.NewError(connect.CodeInternal, uErr)
		}
		frames, _ := s.State.PGStore.ListAgentTraceFrames(ctx, sess, tenantID, ex.Id, 0)
		var latest int64
		if len(frames) > 0 {
			latest = frames[len(frames)-1].StepIndex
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
	var latest int64
	for _, f := range req.Msg.Frames {
		cf := proto.Clone(f).(*v1.AgentTraceFrame)
		if cf.StepIndex == 0 {
			cf.StepIndex = int64(len(existing) + 1)
		}
		if cf.Timestamp == nil {
			cf.Timestamp = timestamppb.Now()
		}
		if cf.Phase == v1.TracePhase_TRACE_PHASE_ERROR {
			ex.Status = "FAILED"
			ex.CompletedAt = cf.Timestamp
		} else if cf.Phase == v1.TracePhase_TRACE_PHASE_COMPLETE && ex.Status == "RUNNING" {
			ex.Status = "COMPLETED"
			ex.CompletedAt = cf.Timestamp
		}
		existing = append(existing, cf)
		latest = cf.StepIndex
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

func (s *ControlPlaneServer) StreamDeltas(ctx context.Context, req *connect.Request[v1.StreamDeltasRequest], stream *connect.ServerStream[v1.StreamDeltasResponse]) error {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return err
	}
	// Hardening-Q6: `client_requester` and `compliance_auditor` are blocked from SyncService delta streams!
	if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
		return connect.NewError(connect.CodePermissionDenied, errors.New("role uses unary RPCs rather than SyncService delta streams"))
	}

	if req.Msg.ExpectedStoreEpochId != "" && req.Msg.ExpectedStoreEpochId != s.State.storeEpochID {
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
	for _, c := range req.Msg.SubscribedCollections {
		if c != v1.SyncCollection_SYNC_COLLECTION_UNSPECIFIED {
			subCols[c] = true
		}
	}
	cursorMap := make(map[string]uint64)
	var minCursor uint64
	for _, c := range req.Msg.Cursors {
		cursorMap[fmt.Sprintf("%s|%d", c.TenantId, c.Collection)] = c.LastJetstreamSeq
		if c.LastJetstreamSeq > 0 && (minCursor == 0 || c.LastJetstreamSeq < minCursor) {
			minCursor = c.LastJetstreamSeq
		}
	}

	prevAuthorizedTenants := make(map[string]bool)
	natsCursor := minCursor
	needsDirectJetStreamCatchup := s.State.StreamBus != nil

	sendPending := func() (<-chan struct{}, error) {
		currentAuth, authErr := s.State.AuthorizedTenantMapContext(ctx, caller, PermReadOperational, false, "")
		if authErr != nil {
			return nil, authErr
		}
		ephemeralTenants := s.resolveEphemeralTenantMap(ctx, currentAuth)

		s.State.mu.RLock()
		waitCh := s.State.deltaWaitCh

		if s.State.StreamBus == nil && minCursor > 0 && s.State.minRetainedSeq > 1 && minCursor+1 < s.State.minRetainedSeq {
			cons := s.State.currentConsistency()
			seq := s.State.jetstreamSeq.Load()
			s.State.mu.RUnlock()
			minCursor = 0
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

		var batch []*v1.EntityDelta
		// Detect mid-stream JIT revocation/expiry across any pod and emit TOMBSTONE_SCOPE across all 3 sync collections!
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

		if s.State.StreamBus == nil {
			startIdx := 0
			if minCursor > 0 && len(s.State.deltaLog) > 0 {
				startIdx = sort.Search(len(s.State.deltaLog), func(i int) bool {
					return s.State.deltaLog[i].JetstreamSeq > minCursor
				})
			}

			for i := startIdx; i < len(s.State.deltaLog); i++ {
				raw := s.State.deltaLog[i]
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
			var nextMin uint64
			for _, seq := range cursorMap {
				if seq > 0 && (nextMin == 0 || seq < nextMin) {
					nextMin = seq
				}
			}
			minCursor = nextMin
		} else {
			// Check whether the pod-shared `relayedLog` covers `natsCursor + 1`; if not (initial connect
			// or slow subscriber that fell behind `minRelayedSeq`), trigger paginated JetStream catch-up.
			if len(s.State.relayedLog) == 0 || (s.State.minRelayedSeq > 1 && natsCursor+1 < s.State.minRelayedSeq) {
				needsDirectJetStreamCatchup = true
			}
			if !needsDirectJetStreamCatchup {
				startIdx := sort.Search(len(s.State.relayedLog), func(i int) bool {
					return s.State.relayedLog[i].Seq > natsCursor
				})
				for i := startIdx; i < len(s.State.relayedLog); i++ {
					item := s.State.relayedLog[i]
					if item.Seq > natsCursor {
						natsCursor = item.Seq
					}
					isScopeTombstone := item.Event.EntityType == "tenant_scope" && item.Event.Operation == "delete"
					if !isScopeTombstone && !currentAuth[item.Event.TenantID] {
						continue
					}
					rawDeltas := streaming.WALEventToEntityDeltas(item.Seq, item.Event, ephemeralTenants[item.Event.TenantID] || isScopeTombstone)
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
			}
		}

		cons := s.State.currentConsistency()
		s.State.mu.RUnlock()

		if s.State.StreamBus != nil && needsDirectJetStreamCatchup {
			// Also allow scope tombstones on previously-authorized tenants during catch-up!
			catchupTenants := make(map[string]bool, len(currentAuth)+len(req.Msg.Cursors))
			for k, v := range currentAuth {
				if v {
					catchupTenants[k] = true
				}
			}
			for _, c := range req.Msg.Cursors {
				if c.TenantId != "" && !currentAuth[c.TenantId] {
					// If caller previously held a cursor for a now-revoked JIT tenant, emit scope tombstone immediately!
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
							TenantId:         c.TenantId,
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
			cons.JetstreamSeq = natsCursor
		} else if s.State.StreamBus != nil {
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

func (s *ControlPlaneServer) RegisterConnectorBinding(ctx context.Context, req *connect.Request[v1.RegisterConnectorBindingRequest]) (*connect.Response[v1.RegisterConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageConnectors, true); err != nil {
		return nil, err
	}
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
		return connect.NewResponse(&v1.RegisterConnectorBindingResponse{Binding: cb, AuditSeal: seal}), nil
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
	return connect.NewResponse(&v1.RegisterConnectorBindingResponse{Binding: clonedCB, AuditSeal: seal}), nil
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
		return connect.NewResponse(&v1.UpdateConnectorBindingResponse{Binding: cb, AuditSeal: seal}), nil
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
	if vErr := validateConnectorBindingConfig(tenantID, candidate); vErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, vErr)
	}
	candidate.Version++
	candidate.UpdatedAt = timestamppb.Now()
	s.State.connectors[candidate.Id] = candidate
	seal := s.State.appendAuditLocked(candidate.TenantId, caller, "connector.updated", "openmsp://connector/"+candidate.Id, map[string]any{"version": candidate.Version, "enabled": candidate.Enabled})
	return connect.NewResponse(&v1.UpdateConnectorBindingResponse{Binding: proto.Clone(candidate).(*v1.ConnectorBinding), AuditSeal: seal}), nil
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
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		out, lErr := s.State.PGStore.ListConnectorBindings(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListConnectorBindingsResponse{Bindings: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.ConnectorBinding
	for _, cb := range s.State.connectors {
		if cb.TenantId == tenantID {
			out = append(out, proto.Clone(cb).(*v1.ConnectorBinding))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListConnectorBindingsResponse{Bindings: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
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
	isProd := s.State.Config.Profile == "production-ha"
	if vErr := ValidateHubCallbackURLAtRegistration(req.Msg.CallbackUrl, isProd && !s.State.AllowLoopbackWebhooksForTest, !s.State.AllowLoopbackWebhooksForTest); vErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, vErr)
	}
	sub := &v1.HubSubscription{
		Id:          id.NewV7(),
		TenantId:    tenantID,
		TmfApiCode:  req.Msg.TmfApiCode,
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
		stored, uErr := s.State.PGStore.UpsertHubSubscription(ctx, sess, sub, req.Msg.HmacSecretRefUri)
		if uErr != nil {
			return nil, connect.NewError(connect.CodeInternal, uErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "hub.subscribed", "openmsp://hub/"+stored.Id, map[string]any{"tmf_api": stored.TmfApiCode, "callback": stored.CallbackUrl})
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.RegisterHubSubscriptionResponse{Subscription: stored, AuditSeal: seal}), nil
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	s.State.hubSubscriptions[sub.Id] = sub
	if strings.TrimSpace(req.Msg.HmacSecretRefUri) != "" {
		s.State.hubSecretRefs[sub.Id] = strings.TrimSpace(req.Msg.HmacSecretRefUri)
	}
	seal := s.State.appendAuditLocked(sub.TenantId, caller, "hub.subscribed", "openmsp://hub/"+sub.Id, map[string]any{"tmf_api": sub.TmfApiCode, "callback": sub.CallbackUrl})
	return connect.NewResponse(&v1.RegisterHubSubscriptionResponse{Subscription: proto.Clone(sub).(*v1.HubSubscription), AuditSeal: seal}), nil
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
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		out, lErr := s.State.PGStore.ListHubSubscriptions(ctx, sess, tenantID, req.Msg.TmfApiCode)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListHubSubscriptionsResponse{Subscriptions: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.HubSubscription
	for _, sub := range s.State.hubSubscriptions {
		if sub.TenantId == tenantID && (req.Msg.TmfApiCode == "" || sub.TmfApiCode == req.Msg.TmfApiCode) {
			out = append(out, proto.Clone(sub).(*v1.HubSubscription))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListHubSubscriptionsResponse{Subscriptions: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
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
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		if _, gErr := s.State.PGStore.GetHubSubscription(ctx, sess, tenantID, req.Msg.SubscriptionId); gErr != nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
		}
		recs, lErr := s.State.PGStore.ListWebhookDeliveries(ctx, sess, tenantID, req.Msg.SubscriptionId, req.Msg.Status)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListWebhookDeliveriesResponse{Deliveries: recs, Page: &v1.PageResponse{TotalCount: int64(len(recs))}}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	sub, ok := s.State.hubSubscriptions[req.Msg.SubscriptionId]
	if !ok || sub.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
	}
	statusFilter := strings.TrimSpace(req.Msg.Status)
	var recs []*v1.WebhookDeliveryRecord
	for _, r := range s.State.webhookDeliveries[req.Msg.SubscriptionId] {
		if r == nil {
			continue
		}
		if statusFilter != "" && !strings.EqualFold(r.Status, statusFilter) {
			continue
		}
		recs = append(recs, proto.Clone(r).(*v1.WebhookDeliveryRecord))
	}
	return connect.NewResponse(&v1.ListWebhookDeliveriesResponse{Deliveries: recs, Page: &v1.PageResponse{TotalCount: int64(len(recs))}}), nil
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
		return connect.NewResponse(&v1.ReplayDeadLetterDeliveriesResponse{RequeuedCount: cnt}), nil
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
	return connect.NewResponse(&v1.ReplayDeadLetterDeliveriesResponse{RequeuedCount: count}), nil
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
		out, lErr := s.State.PGStore.ListAuditEntries(ctx, sess, tenant.Id, req.Msg.FromSeq, req.Msg.ToSeq, includePayload)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListAuditEntriesResponse{
			Entries: out,
			Page:    &v1.PageResponse{TotalCount: int64(len(out))},
		}), nil
	}

	raw := s.State.AuditLedger.List(tenant.Id, req.Msg.FromSeq, req.Msg.ToSeq)
	var out []*v1.AuditEntryView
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
	return connect.NewResponse(&v1.ListAuditEntriesResponse{
		Entries: out,
		Page:    &v1.PageResponse{TotalCount: int64(len(out))},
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
		intact, hmacOK, count, firstBad, snapshotHashes, vErr := s.State.PGStore.VerifyAuditChainWithSnapshot(ctx, sess, tenant.Id)
		if vErr != nil {
			return nil, connect.NewError(connect.CodeInternal, vErr)
		}
		wormOK, wormCount, badAnchorID, wErr := s.State.VerifyTenantWORMAnchorsWithSnapshotContext(ctx, sess, tenant.Id, snapshotHashes)
		if wErr != nil {
			return nil, connect.NewError(connect.CodeInternal, wErr)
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
	intact, hmacOK, count, firstBad := s.State.AuditLedger.VerifyChain(tenant.Id)
	wormOK, wormCount, badAnchorID, wErr := s.State.VerifyTenantWORMAnchorsContext(ctx, postgres.SessionContext{}, tenant.Id)
	if wErr != nil {
		return nil, connect.NewError(connect.CodeInternal, wErr)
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
		anchors, lErr := s.State.PGStore.ListMerkleAnchors(ctx, sess, tenant.Id)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListMerkleAnchorsResponse{
			Anchors: anchors,
			Page:    &v1.PageResponse{TotalCount: int64(len(anchors))},
		}), nil
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	anchors := CloneSlice(s.State.merkleAnchors[tenant.Id])
	return connect.NewResponse(&v1.ListMerkleAnchorsResponse{
		Anchors: anchors,
		Page:    &v1.PageResponse{TotalCount: int64(len(anchors))},
	}), nil
}
