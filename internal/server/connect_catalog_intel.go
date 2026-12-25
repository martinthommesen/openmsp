package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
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
	if !blueprint.ValidKey(key) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("blueprint key must start with a lowercase letter and use 3 to 64 lowercase letters, numbers, periods, underscores or hyphens"))
	}
	if req.Msg.MajorVersion < 0 || req.Msg.MinorVersion < 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("negative blueprint version"))
	}
	if _, ok := v1.BlueprintKind_name[int32(req.Msg.Kind)]; !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid blueprint kind"))
	}
	if _, ok := v1.BlueprintStatus_name[int32(req.Msg.Status)]; !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid blueprint status"))
	}
	if _, ok := v1.AutonomyTier_name[int32(req.Msg.MaxAutonomyTier)]; !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid blueprint autonomy tier"))
	}
	if req.Msg.GitopsManaged && len(req.Msg.ReleaseGitopsLocks) > 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("cannot set and release a GitOps lock together"))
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
	if req.Msg.ProviderId != "" && req.Msg.ProviderId != provID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("provider not found"))
	}
	if ownerTenant != "" {
		if err := s.State.CheckPermissionContext(ctx, caller, ownerTenant, PermAgentExecution, true); err != nil {
			return nil, err
		}
	}
	requiresLead := ownerTenant == "" || len(req.Msg.ReleaseGitopsLocks) > 0
	if requiresLead {
		if err := s.State.checkProviderPermission(ctx, caller, "publish_provider_blueprints"); err != nil {
			return nil, err
		}
	}
	auditTenant := ownerTenant
	if auditTenant == "" {
		auditTenant = rootInfraID
	}

	return runIdempotent(ctx, s.State, caller, auditTenant, openmspv1connect.CatalogServiceApplyBlueprintProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.ApplyBlueprintResponse, error) {
		gitopsManaged := req.Msg.GitopsManaged
		gitopsSHA256 := strings.ToLower(strings.TrimSpace(req.Msg.GitopsManifestSha256))
		if !gitopsManaged {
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
		bp.Id = blueprint.RevisionID(provID, ownerTenant, key, major, minor)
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
			locks := make(map[string]string)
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
					locks[ex.Id] = ex.GitopsManifestSha256
				}
			}
			if len(req.Msg.ReleaseGitopsLocks) > 0 {
				if len(locks) == 0 {
					return false, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint %q v%d has no GitOps lock to release, refresh its revisions", key, major))
				}
				if !maps.Equal(req.Msg.ReleaseGitopsLocks, locks) {
					return false, connect.NewError(connect.CodeAborted, errors.New("GitOps protection changed, review the current revisions and try again"))
				}
				return true, nil
			}
			if !anyLocked {
				return false, nil
			}
			if !req.Msg.GitopsManaged {
				return false, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint %q has a GitOps lock on v%d, apply through GitOps or ask an MSP lead to release the lock", key, maxLockedMajor))
			}
			if len(locks) == 0 && major > maxLockedMajor && !requiresLead {
				if pErr := s.State.checkProviderPermission(ctx, caller, "publish_provider_blueprints"); pErr != nil {
					return false, pErr
				}
			}
			return false, nil
		}

		var existing []*v1.Blueprint
		var sess postgres.SessionContext
		var brokeLock bool
		var writeErr error
		db := s.State.PGStore
		if db != nil {
			var sErr error
			sess, sErr = s.State.SessionForCallerContext(ctx, caller, PermAgentExecution, auditTenant, true)
			if sErr != nil {
				return nil, sErr
			}
			if ownerTenant == "" {
				sess.ScopeMode = "platform_admin"
				sess.AuthorizedTenantIDs = append(sess.AuthorizedTenantIDs, rootInfraID)
			}
			brokeLock, writeErr = db.ApplyBlueprintAtomic(ctx, sess, bp, evaluateDriftLock)
		} else {
			s.State.mu.Lock()
			defer s.State.mu.Unlock()
			for _, ex := range s.State.blueprints {
				if ex != nil && ex.ProviderId == provID && ex.OwnerTenantId == ownerTenant && ex.Key == key {
					existing = append(existing, ex)
				}
			}
			brokeLock, writeErr = evaluateDriftLock(existing)
			if writeErr == nil {
				writeErr = blueprint.PreparePublication(existing, bp)
			}
		}
		if writeErr != nil {
			return nil, writeErr
		}
		// Seal the stored revision ID. PostgreSQL joins the command transaction
		// and the memory projection becomes visible only after a successful seal.
		auditAction := "blueprint.applied"
		if brokeLock {
			auditAction = "blueprint.gitops_lock_broken"
		}
		seal, err := s.State.AppendAuditContext(ctx, sess, auditTenant, caller, auditAction, "openmsp://blueprint/"+bp.Key, map[string]any{
			"id":                     bp.Id,
			"key":                    bp.Key,
			"major":                  bp.MajorVersion,
			"minor":                  bp.MinorVersion,
			"gitops_managed":         bp.GitopsManaged,
			"released_gitops_locks":  req.Msg.ReleaseGitopsLocks,
			"gitops_manifest_sha256": bp.GitopsManifestSha256,
		})
		if err != nil {
			return nil, err
		}
		if db == nil {
			if brokeLock {
				for _, ex := range existing {
					if ex.MajorVersion == major {
						ex.GitopsManaged = false
						ex.GitopsManifestSha256 = ""
					}
				}
			}
			s.State.blueprints[bp.Id] = proto.Clone(bp).(*v1.Blueprint)
		}
		return &v1.ApplyBlueprintResponse{Blueprint: bp, AuditSeal: seal}, nil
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
	provider, _ := s.State.ProviderIDs()
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadPortal, "", false, minZed)
		if sErr != nil {
			return nil, sErr
		}
		bp, gErr := s.State.PGStore.GetBlueprint(ctx, sess, req.Msg.BlueprintId)
		if gErr != nil && !errors.Is(gErr, pgx.ErrNoRows) {
			return nil, mapStoreErrorToConnect(gErr)
		}
		if bp == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("blueprint not found"))
		}
		if !canReadRevision(bp, caller, provider) {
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
	if !canReadRevision(bp, caller, provider) {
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

	provider, _ := s.State.ProviderIDs()
	if req.Msg.ProviderId != "" && req.Msg.ProviderId != provider {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("provider not found"))
	}
	revisions, err := s.rawRevisions(ctx, caller, filterTenant, minZed)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	out := make([]*v1.Blueprint, 0, len(revisions))
	for _, bp := range revisions {
		if !canReadRevision(bp, caller, provider) {
			continue
		}
		if req.Msg.Kind != v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED && bp.Kind != req.Msg.Kind {
			continue
		}
		if bp.OwnerTenantId != "" && filterTenant != "" && bp.OwnerTenantId != filterTenant {
			continue
		}
		out = append(out, bp)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		if a.OwnerTenantId != b.OwnerTenantId {
			return a.OwnerTenantId < b.OwnerTenantId
		}
		return preferredEdition(a, b)
	})
	paged, pageResp, pErr := paginateSlice(out, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListBlueprintsResponse{Blueprints: paged, Page: pageResp}), nil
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
	out := make([]*v1.Blueprint, 0, len(catalog.byMajor))
	for _, bp := range catalog.byMajor {
		eff, err := catalog.effective(bp)
		if err != nil {
			// Keep the edition addressable so the tenant administrator can
			// repair the patch. Never serve a wider replacement schema.
			out = append(out, &v1.Blueprint{
				Id: bp.Id, ProviderId: bp.ProviderId, OwnerTenantId: bp.OwnerTenantId, Key: bp.Key,
				MajorVersion: bp.MajorVersion, MinorVersion: bp.MinorVersion,
				Kind: bp.Kind, Status: bp.Status, Title: bp.Title, Description: bp.Description,
				OrderUnavailableReason: "The tenant override no longer fits this revision. Update or remove the override.",
			})
			continue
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
			return out[i].MajorVersion > out[j].MajorVersion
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

func (s *ControlPlaneServer) resolvePublishedTenantBlueprints(ctx context.Context, caller CallerPrincipal, tenantID, minZed string) ([]*v1.Blueprint, error) {
	var sess postgres.SessionContext
	if s.State.PGStore != nil {
		var err error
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
	out := make([]*v1.Blueprint, 0, len(catalog.byKey))
	for _, bp := range catalog.byKey {
		if eff, err := catalog.effective(bp); err == nil {
			out = append(out, eff)
		}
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
