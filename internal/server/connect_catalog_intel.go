package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/policy"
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
	return nil
}

func (s *ControlPlaneServer) ApplyBlueprint(_ context.Context, req *connect.Request[v1.ApplyBlueprintRequest]) (*connect.Response[v1.ApplyBlueprintResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	ownerTenant := strings.TrimSpace(req.Msg.OwnerTenantId)
	if ownerTenant == "" && !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may publish provider-global blueprints"))
	}
	if strings.TrimSpace(req.Msg.Key) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("blueprint key is required"))
	}
	if err := s.validateBlueprintCEL(req.Msg.CelRules); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if ownerTenant != "" {
		if err := s.State.CheckPermissionLocked(caller, ownerTenant, PermManageTenantAdmin); err != nil {
			return nil, err
		}
	}

	// Namespace tenant-owned blueprints separately so tenants can NEVER overwrite provider-global keys!
	major := req.Msg.MajorVersion
	if major <= 0 {
		major = 1
	}
	seedKey := fmt.Sprintf("blueprint:%s@v%d", req.Msg.Key, major)
	if ownerTenant != "" {
		seedKey = fmt.Sprintf("blueprint:%s:%s@v%d", ownerTenant, req.Msg.Key, major)
	}
	bpID := id.DeterministicV5(seedKey)
	bp := &v1.Blueprint{
		Id:                      bpID,
		ProviderId:              s.State.provider.Id,
		OwnerTenantId:           ownerTenant,
		Key:                     req.Msg.Key,
		MajorVersion:            major,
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
		CreatedAt:               timestamppb.Now(),
	}
	s.State.blueprints[bpID] = bp
	auditTenant := ownerTenant
	if auditTenant == "" {
		auditTenant = s.State.provider.RootInfraTenantId
	}
	seal := s.State.appendAuditLocked(auditTenant, caller, "blueprint.applied", "openmsp://blueprint/"+bp.Key, map[string]any{"id": bp.Id, "key": bp.Key, "major": bp.MajorVersion, "minor": bp.MinorVersion})
	return connect.NewResponse(&v1.ApplyBlueprintResponse{Blueprint: proto.Clone(bp).(*v1.Blueprint), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) GetBlueprint(_ context.Context, req *connect.Request[v1.GetBlueprintRequest]) (*connect.Response[v1.GetBlueprintResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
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
	return connect.NewResponse(&v1.GetBlueprintResponse{Blueprint: proto.Clone(bp).(*v1.Blueprint)}), nil
}

func (s *ControlPlaneServer) ListBlueprints(_ context.Context, req *connect.Request[v1.ListBlueprintsRequest]) (*connect.Response[v1.ListBlueprintsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if req.Msg.TenantId != "" {
		if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
			return nil, err
		}
	}
	var out []*v1.Blueprint
	for _, bp := range s.State.blueprints {
		if req.Msg.Kind != v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED && bp.Kind != req.Msg.Kind {
			continue
		}
		if bp.OwnerTenantId != "" {
			if req.Msg.TenantId != "" && bp.OwnerTenantId != req.Msg.TenantId {
				continue
			}
			if !s.State.CanAccessTenantLocked(caller, bp.OwnerTenantId) {
				continue
			}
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

func (s *ControlPlaneServer) ApplyTenantBlueprintOverride(_ context.Context, req *connect.Request[v1.ApplyTenantBlueprintOverrideRequest]) (*connect.Response[v1.ApplyTenantBlueprintOverrideResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if err := s.validateBlueprintCEL(req.Msg.CelGuardExtensions); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	baseBP := s.findBaseBlueprintLocked(req.Msg.TenantId, req.Msg.BlueprintKey, req.Msg.CompatibleMajorVersion)
	if baseBP != nil && req.Msg.AutonomyCap != nil && *req.Msg.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
		if *req.Msg.AutonomyCap > baseBP.MaxAutonomyTier {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("Layer-2 autonomy_cap cannot exceed Layer-1 max_autonomy_tier"))
		}
	}

	k := overrideKey(req.Msg.TenantId, req.Msg.BlueprintKey, req.Msg.CompatibleMajorVersion)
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
		TenantId:               req.Msg.TenantId,
		ProviderId:             s.State.provider.Id,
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
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "blueprint.override_applied", "openmsp://blueprint_override/"+ov.Id, map[string]any{"blueprint_key": ov.BlueprintKey, "version": ov.OverrideVersion})
	return connect.NewResponse(&v1.ApplyTenantBlueprintOverrideResponse{Override: proto.Clone(ov).(*v1.TenantBlueprintOverride), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) GetTenantBlueprintOverride(_ context.Context, req *connect.Request[v1.GetTenantBlueprintOverrideRequest]) (*connect.Response[v1.GetTenantBlueprintOverrideResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	ov, ok := s.State.overrides[overrideKey(req.Msg.TenantId, req.Msg.BlueprintKey, req.Msg.CompatibleMajorVersion)]
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("override not found"))
	}
	return connect.NewResponse(&v1.GetTenantBlueprintOverrideResponse{Override: proto.Clone(ov).(*v1.TenantBlueprintOverride)}), nil
}

func (s *ControlPlaneServer) ListTenantBlueprintOverrides(_ context.Context, req *connect.Request[v1.ListTenantBlueprintOverridesRequest]) (*connect.Response[v1.ListTenantBlueprintOverridesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	var out []*v1.TenantBlueprintOverride
	for _, ov := range s.State.overrides {
		if ov.TenantId == req.Msg.TenantId {
			out = append(out, proto.Clone(ov).(*v1.TenantBlueprintOverride))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListTenantBlueprintOverridesResponse{Overrides: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
}

func (s *ControlPlaneServer) DeleteTenantBlueprintOverride(_ context.Context, req *connect.Request[v1.DeleteTenantBlueprintOverrideRequest]) (*connect.Response[v1.DeleteTenantBlueprintOverrideResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	delete(s.State.overrides, overrideKey(req.Msg.TenantId, req.Msg.BlueprintKey, req.Msg.CompatibleMajorVersion))
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "blueprint.override_deleted", "openmsp://blueprint_override/"+req.Msg.BlueprintKey, map[string]any{"key": req.Msg.BlueprintKey})
	return connect.NewResponse(&v1.DeleteTenantBlueprintOverrideResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ResolveEffectiveCatalog(_ context.Context, req *connect.Request[v1.ResolveEffectiveCatalogRequest]) (*connect.Response[v1.ResolveEffectiveCatalogResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	var out []*v1.Blueprint
	for _, bp := range s.State.blueprints {
		if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED {
			continue
		}
		if bp.OwnerTenantId != "" && bp.OwnerTenantId != req.Msg.TenantId {
			continue
		}
		eff := proto.Clone(bp).(*v1.Blueprint)
		if ov, ok := s.State.overrides[overrideKey(req.Msg.TenantId, bp.Key, bp.MajorVersion)]; ok && ov.Enabled {
			if ov.AutonomyCap != v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED && ov.AutonomyCap < eff.MaxAutonomyTier {
				eff.MaxAutonomyTier = ov.AutonomyCap
			}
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

func (s *ControlPlaneServer) UpsertBusinessCalendar(_ context.Context, req *connect.Request[v1.UpsertBusinessCalendarRequest]) (*connect.Response[v1.UpsertBusinessCalendarResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	cal := &v1.BusinessCalendar{
		Id:                s.State.nextID("cal"),
		TenantId:          req.Msg.TenantId,
		Name:              req.Msg.Name,
		IanaTimezone:      req.Msg.IanaTimezone,
		WeeklyWindowsJson: req.Msg.WeeklyWindowsJson,
		HolidayIsoDates:   append([]string(nil), req.Msg.HolidayIsoDates...),
	}
	s.State.calendars[req.Msg.TenantId] = append(s.State.calendars[req.Msg.TenantId], cal)
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "calendar.upserted", "openmsp://calendar/"+cal.Id, map[string]any{"name": cal.Name})
	return connect.NewResponse(&v1.UpsertBusinessCalendarResponse{Calendar: proto.Clone(cal).(*v1.BusinessCalendar), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ListBusinessCalendars(_ context.Context, req *connect.Request[v1.ListBusinessCalendarsRequest]) (*connect.Response[v1.ListBusinessCalendarsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	cals := CloneSlice(s.State.calendars[req.Msg.TenantId])
	return connect.NewResponse(&v1.ListBusinessCalendarsResponse{Calendars: cals, Page: &v1.PageResponse{TotalCount: int64(len(cals))}}), nil
}

func (s *ControlPlaneServer) DeleteBusinessCalendar(_ context.Context, req *connect.Request[v1.DeleteBusinessCalendarRequest]) (*connect.Response[v1.DeleteBusinessCalendarResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	var kept []*v1.BusinessCalendar
	for _, c := range s.State.calendars[req.Msg.TenantId] {
		if c.Id != req.Msg.CalendarId {
			kept = append(kept, c)
		}
	}
	s.State.calendars[req.Msg.TenantId] = kept
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "calendar.deleted", "openmsp://calendar/"+req.Msg.CalendarId, map[string]any{"id": req.Msg.CalendarId})
	return connect.NewResponse(&v1.DeleteBusinessCalendarResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertSlaPolicy(_ context.Context, req *connect.Request[v1.UpsertSlaPolicyRequest]) (*connect.Response[v1.UpsertSlaPolicyResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	pol := &v1.SlaPolicy{
		Id:                    s.State.nextID("sla"),
		TenantId:              req.Msg.TenantId,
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
	s.State.slaPolicies[req.Msg.TenantId] = append(s.State.slaPolicies[req.Msg.TenantId], pol)
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "sla_policy.upserted", "openmsp://sla/"+pol.Id, map[string]any{"tier": pol.TierCode})
	return connect.NewResponse(&v1.UpsertSlaPolicyResponse{SlaPolicy: proto.Clone(pol).(*v1.SlaPolicy), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) GetSlaPolicy(_ context.Context, req *connect.Request[v1.GetSlaPolicyRequest]) (*connect.Response[v1.GetSlaPolicyResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	for _, p := range s.State.slaPolicies[req.Msg.TenantId] {
		if p.Id == req.Msg.SlaPolicyId {
			return connect.NewResponse(&v1.GetSlaPolicyResponse{SlaPolicy: proto.Clone(p).(*v1.SlaPolicy)}), nil
		}
	}
	return nil, connect.NewError(connect.CodeNotFound, errors.New("sla policy not found"))
}

func (s *ControlPlaneServer) ListSlaPolicies(_ context.Context, req *connect.Request[v1.ListSlaPoliciesRequest]) (*connect.Response[v1.ListSlaPoliciesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	pols := CloneSlice(s.State.slaPolicies[req.Msg.TenantId])
	return connect.NewResponse(&v1.ListSlaPoliciesResponse{SlaPolicies: pols, Page: &v1.PageResponse{TotalCount: int64(len(pols))}}), nil
}

func (s *ControlPlaneServer) DeleteSlaPolicy(_ context.Context, req *connect.Request[v1.DeleteSlaPolicyRequest]) (*connect.Response[v1.DeleteSlaPolicyResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	var kept []*v1.SlaPolicy
	for _, p := range s.State.slaPolicies[req.Msg.TenantId] {
		if p.Id != req.Msg.SlaPolicyId {
			kept = append(kept, p)
		}
	}
	s.State.slaPolicies[req.Msg.TenantId] = kept
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "sla_policy.deleted", "openmsp://sla/"+req.Msg.SlaPolicyId, map[string]any{"id": req.Msg.SlaPolicyId})
	return connect.NewResponse(&v1.DeleteSlaPolicyResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertMaintenanceWindow(_ context.Context, req *connect.Request[v1.UpsertMaintenanceWindowRequest]) (*connect.Response[v1.UpsertMaintenanceWindowResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	id := s.State.nextID("mw")
	if req.Msg.MaintenanceWindowId != nil && *req.Msg.MaintenanceWindowId != "" {
		id = *req.Msg.MaintenanceWindowId
	}
	mw := &v1.MaintenanceWindow{
		Id:                   id,
		TenantId:             req.Msg.TenantId,
		Title:                req.Msg.Title,
		WindowKind:           req.Msg.WindowKind,
		AffectedSidUris:      append([]string(nil), req.Msg.AffectedSidUris...),
		StartsAt:             req.Msg.StartsAt,
		EndsAt:               req.Msg.EndsAt,
		IcalRrule:            req.Msg.IcalRrule,
		CreatedByPseudonymId: caller.SubjectID,
	}
	// Replace existing same-tenant ID or append
	list := s.State.maintWindows[req.Msg.TenantId]
	replaced := false
	for i, existing := range list {
		if existing.Id == id {
			list[i] = mw
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, mw)
	}
	s.State.maintWindows[req.Msg.TenantId] = list
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "maintenance_window.upserted", "openmsp://maint/"+mw.Id, map[string]any{"kind": mw.WindowKind})
	return connect.NewResponse(&v1.UpsertMaintenanceWindowResponse{MaintenanceWindow: proto.Clone(mw).(*v1.MaintenanceWindow), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ListMaintenanceWindows(_ context.Context, req *connect.Request[v1.ListMaintenanceWindowsRequest]) (*connect.Response[v1.ListMaintenanceWindowsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	wins := CloneSlice(s.State.maintWindows[req.Msg.TenantId])
	return connect.NewResponse(&v1.ListMaintenanceWindowsResponse{Windows: wins, Page: &v1.PageResponse{TotalCount: int64(len(wins))}}), nil
}

func (s *ControlPlaneServer) DeleteMaintenanceWindow(_ context.Context, req *connect.Request[v1.DeleteMaintenanceWindowRequest]) (*connect.Response[v1.DeleteMaintenanceWindowResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	var kept []*v1.MaintenanceWindow
	for _, w := range s.State.maintWindows[req.Msg.TenantId] {
		if w.Id != req.Msg.MaintenanceWindowId {
			kept = append(kept, w)
		}
	}
	s.State.maintWindows[req.Msg.TenantId] = kept
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "maintenance_window.deleted", "openmsp://maint/"+req.Msg.MaintenanceWindowId, map[string]any{"id": req.Msg.MaintenanceWindowId})
	return connect.NewResponse(&v1.DeleteMaintenanceWindowResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpsertKnowledgeEntry(_ context.Context, req *connect.Request[v1.UpsertKnowledgeEntryRequest]) (*connect.Response[v1.UpsertKnowledgeEntryResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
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
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	id := s.State.nextID("kb")
	ver := int64(1)
	if req.Msg.KnowledgeEntryId != nil && *req.Msg.KnowledgeEntryId != "" {
		targetID := *req.Msg.KnowledgeEntryId
		if existing, exists := s.State.knowledge[targetID]; exists {
			// Prevent cross-tenant or provider-global overwrite!
			if existing.TenantId != req.Msg.TenantId {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("knowledge entry not found"))
			}
			ver = existing.Version + 1
		}
		id = targetID
	}
	ke := &v1.KnowledgeEntry{
		Id:                    id,
		ProviderId:            s.State.provider.Id,
		TenantId:              req.Msg.TenantId,
		EntryKind:             req.Msg.EntryKind,
		Visibility:            vis,
		Title:                 req.Msg.Title,
		BodyTokenizedMarkdown: s.State.tokenizeTextLocked(req.Msg.TenantId, req.Msg.BodyMarkdown),
		SourceWorkItemId:      req.Msg.SourceWorkItemId,
		RelatedCfsUris:        append([]string(nil), req.Msg.RelatedCfsUris...),
		Version:               ver,
		UpdatedAt:             timestamppb.Now(),
	}
	s.State.knowledge[id] = ke
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "knowledge.upserted", "openmsp://kb/"+ke.Id, map[string]any{"title": ke.Title, "version": ver})
	return connect.NewResponse(&v1.UpsertKnowledgeEntryResponse{Entry: proto.Clone(ke).(*v1.KnowledgeEntry), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) GetKnowledgeEntry(_ context.Context, req *connect.Request[v1.GetKnowledgeEntryRequest]) (*connect.Response[v1.GetKnowledgeEntryResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	ke, ok := s.State.knowledge[req.Msg.KnowledgeEntryId]
	if !ok || (ke.TenantId != "" && ke.TenantId != req.Msg.TenantId) || !CanViewVisibility(caller, ke.Visibility) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("knowledge entry not found"))
	}
	return connect.NewResponse(&v1.GetKnowledgeEntryResponse{Entry: proto.Clone(ke).(*v1.KnowledgeEntry)}), nil
}

func (s *ControlPlaneServer) PromoteKnowledgeEntry(_ context.Context, req *connect.Request[v1.PromoteKnowledgeEntryRequest]) (*connect.Response[v1.PromoteKnowledgeEntryResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may promote shared runbooks"))
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	src, ok := s.State.knowledge[req.Msg.KnowledgeEntryId]
	if !ok || (req.Msg.SourceTenantId != "" && src.TenantId != req.Msg.SourceTenantId) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("source entry not found"))
	}
	if src.TenantId != "" {
		// Enforce active JIT Lockbox access before reading/promoting a tenant runbook!
		if err := s.State.CheckPermissionLocked(caller, src.TenantId, PermReadOperational); err != nil {
			return nil, err
		}
	}
	id := s.State.nextID("kb-shared")
	shared := &v1.KnowledgeEntry{
		Id:                    id,
		ProviderId:            s.State.provider.Id,
		TenantId:              "",
		EntryKind:             "PROVIDER_SHARED_RUNBOOK",
		Visibility:            v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		Title:                 src.Title,
		BodyTokenizedMarkdown: req.Msg.SanitizedBodyMarkdown,
		Version:               1,
		UpdatedAt:             timestamppb.Now(),
	}
	s.State.knowledge[id] = shared
	auditTenant := src.TenantId
	if auditTenant == "" {
		auditTenant = s.State.provider.RootInfraTenantId
	}
	seal := s.State.appendAuditLocked(auditTenant, caller, "knowledge.promoted", "openmsp://kb/"+id, map[string]any{"from_id": src.Id})
	return connect.NewResponse(&v1.PromoteKnowledgeEntryResponse{ProviderEntry: proto.Clone(shared).(*v1.KnowledgeEntry), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) DeleteKnowledgeEntry(_ context.Context, req *connect.Request[v1.DeleteKnowledgeEntryRequest]) (*connect.Response[v1.DeleteKnowledgeEntryResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	ke, ok := s.State.knowledge[req.Msg.KnowledgeEntryId]
	if !ok || ke.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("knowledge entry not found"))
	}
	delete(s.State.knowledge, req.Msg.KnowledgeEntryId)
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "knowledge.deleted", "openmsp://kb/"+req.Msg.KnowledgeEntryId, map[string]any{"id": req.Msg.KnowledgeEntryId})
	return connect.NewResponse(&v1.DeleteKnowledgeEntryResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) SearchKnowledgeEntries(_ context.Context, req *connect.Request[v1.SearchKnowledgeEntriesRequest]) (*connect.Response[v1.SearchKnowledgeEntriesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	q := strings.ToLower(strings.TrimSpace(req.Msg.QueryText))
	var out []*v1.KnowledgeEntrySummary
	for _, ke := range s.State.knowledge {
		if ke.TenantId != "" && ke.TenantId != req.Msg.TenantId {
			continue
		}
		if !CanViewVisibility(caller, ke.Visibility) {
			continue
		}
		score := 0.82
		if q != "" && strings.Contains(strings.ToLower(ke.Title+" "+ke.BodyTokenizedMarkdown), q) {
			score = 0.96
		}
		out = append(out, &v1.KnowledgeEntrySummary{
			Id:              ke.Id,
			EntryKind:       ke.EntryKind,
			Visibility:      ke.Visibility,
			Title:           ke.Title,
			SnippetMd:       ke.BodyTokenizedMarkdown,
			SimilarityScore: score,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.SearchKnowledgeEntriesResponse{Results: out}), nil
}

func (s *ControlPlaneServer) RouteConversationalIntent(_ context.Context, req *connect.Request[v1.RouteConversationalIntentRequest]) (*connect.Response[v1.RouteConversationalIntentResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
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
	if kb, ok := s.State.knowledge[kbPoolID]; ok && (kb.TenantId == "" || kb.TenantId == req.Msg.TenantId) && CanViewVisibility(caller, kb.Visibility) {
		cited = append(cited, &v1.KnowledgeEntrySummary{
			Id:              kb.Id,
			EntryKind:       kb.EntryKind,
			Visibility:      kb.Visibility,
			Title:           kb.Title,
			SnippetMd:       kb.BodyTokenizedMarkdown,
			SimilarityScore: 0.94,
		})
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

func (s *ControlPlaneServer) CreateAgentExecution(_ context.Context, req *connect.Request[v1.CreateAgentExecutionRequest]) (*connect.Response[v1.CreateAgentExecutionResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermAgentExecution); err != nil {
		return nil, err
	}
	if req.Msg.IdempotencyKey != "" {
		if existingID, ok := s.State.execByIdemKey[req.Msg.TenantId+"|"+req.Msg.IdempotencyKey]; ok {
			if existing, has := s.State.agentExecs[existingID]; has {
				return connect.NewResponse(&v1.CreateAgentExecutionResponse{Execution: proto.Clone(existing).(*v1.AgentExecution)}), nil
			}
		}
	}
	t := s.State.tenants[req.Msg.TenantId]
	exec := &v1.AgentExecution{
		Id:                    s.State.nextID("agt-exec"),
		TenantId:              req.Msg.TenantId,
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
		s.State.execByIdemKey[req.Msg.TenantId+"|"+req.Msg.IdempotencyKey] = exec.Id
	}
	return connect.NewResponse(&v1.CreateAgentExecutionResponse{Execution: proto.Clone(exec).(*v1.AgentExecution)}), nil
}

func (s *ControlPlaneServer) GetAgentExecution(_ context.Context, req *connect.Request[v1.GetAgentExecutionRequest]) (*connect.Response[v1.GetAgentExecutionResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	ex, ok := s.State.agentExecs[req.Msg.AgentExecutionId]
	if !ok || ex.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
	}
	return connect.NewResponse(&v1.GetAgentExecutionResponse{Execution: proto.Clone(ex).(*v1.AgentExecution)}), nil
}

func (s *ControlPlaneServer) ListAgentExecutions(_ context.Context, req *connect.Request[v1.ListAgentExecutionsRequest]) (*connect.Response[v1.ListAgentExecutionsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	var out []*v1.AgentExecution
	for _, ex := range s.State.agentExecs {
		if ex.TenantId == req.Msg.TenantId && (req.Msg.WorkItemId == "" || ex.WorkItemId == req.Msg.WorkItemId) {
			out = append(out, proto.Clone(ex).(*v1.AgentExecution))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListAgentExecutionsResponse{Executions: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
}

func (s *ControlPlaneServer) CancelAgentExecution(_ context.Context, req *connect.Request[v1.CancelAgentExecutionRequest]) (*connect.Response[v1.CancelAgentExecutionResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageWorkItemOps); err != nil {
		return nil, err
	}
	ex, ok := s.State.agentExecs[req.Msg.AgentExecutionId]
	if !ok || ex.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
	}
	ex.Status = "CANCELLED_BY_OPERATOR"
	ex.CompletedAt = timestamppb.Now()
	// Propagate cancellation strictly to pending Edge Tasks belonging to THIS AgentExecutionId!
	for _, et := range s.State.edgeTasks {
		if et.TenantID == req.Msg.TenantId && et.AgentExecutionID == ex.Id && !et.Completed {
			et.Cancelled = true
		}
	}
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "agent.execution_cancelled", "openmsp://agent_exec/"+ex.Id, map[string]any{"reason": req.Msg.Reason})
	return connect.NewResponse(&v1.CancelAgentExecutionResponse{Execution: proto.Clone(ex).(*v1.AgentExecution), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) buildOPAEvaluationInput(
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
		context.Background(),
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

func (s *ControlPlaneServer) isChangeFreezeActiveLocked(tenantID string, now time.Time) bool {
	for _, mw := range s.State.maintWindows[tenantID] {
		if mw.WindowKind == "CHANGE_FREEZE" && mw.StartsAt != nil && mw.EndsAt != nil && now.After(mw.StartsAt.AsTime()) && now.Before(mw.EndsAt.AsTime()) {
			return true
		}
	}
	return false
}

func (s *ControlPlaneServer) EvaluateAgentAction(ctx context.Context, req *connect.Request[v1.EvaluateAgentActionRequest]) (*connect.Response[v1.EvaluateAgentActionResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	canonicalInput, payloadJCSHash, err := audit.CanonicalizeJCS(json.RawMessage(req.Msg.ProposedToolInputJson))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid proposed_tool_input_json: %w", err))
	}
	now := time.Now().UTC()

	s.State.mu.Lock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermAgentExecution); err != nil {
		s.State.mu.Unlock()
		return nil, err
	}
	if req.Msg.IdempotencyKey != "" {
		if cached, ok := s.State.evalByIdemKey[req.Msg.TenantId+"|"+req.Msg.IdempotencyKey]; ok {
			cloned := proto.Clone(cached).(*v1.EvaluateAgentActionResponse)
			s.State.mu.Unlock()
			return connect.NewResponse(cloned), nil
		}
	}

	// Require a valid, active, same-tenant AgentExecution (fail-closed!)
	agentExec, exists := s.State.agentExecs[req.Msg.AgentExecutionId]
	if !exists || agentExec.TenantId != req.Msg.TenantId {
		s.State.mu.Unlock()
		return nil, connect.NewError(connect.CodeNotFound, errors.New("valid same-tenant agent_execution_id is required"))
	}
	if agentExec.Status == "CANCELLED_BY_OPERATOR" || agentExec.Status == "REJECTED_BY_QUORUM" {
		s.State.mu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("agent execution is %s", agentExec.Status))
	}

	tenant := proto.Clone(s.State.tenants[req.Msg.TenantId]).(*v1.Tenant)
	boundTenantID := agentExec.TenantId
	tainted := agentExec.TaintedUntrustedInput
	bpInput, ovInput := s.resolveBlueprintAndOverrideLocked(req.Msg.TenantId, req.Msg.WorkItemId)
	changeFreezeActive := s.isChangeFreezeActiveLocked(req.Msg.TenantId, now)
	hourlyUsed := s.State.hourlyBlastUnitsUsedLocked(req.Msg.TenantId, now)
	rootInfraID := s.State.provider.RootInfraTenantId
	s.State.mu.Unlock()

	evalIn, targetURIs, protoImpacted, brReport := s.buildOPAEvaluationInput(
		tenant,
		boundTenantID,
		req.Msg.ModelReportedConfidence,
		tainted,
		bpInput,
		ovInput,
		req.Msg.McpToolName,
		string(canonicalInput),
		changeFreezeActive,
		hourlyUsed,
		rootInfraID,
		now,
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
		s.State.recordBlastChargeLocked(req.Msg.TenantId, dec.BlastUnitsToCharge, now)
		jti, _ := crypto.RandomHexID(16)
		tok, mErr := s.State.Capabilities.Mint(crypto.CapabilityClaims{
			JTI:                 jti,
			TenantID:            req.Msg.TenantId,
			AgentExecutionID:    req.Msg.AgentExecutionId,
			MCPToolName:         req.Msg.McpToolName,
			ApprovedInputSHA256: payloadJCSHash,
			ExpiresAtUnix:       now.Add(5 * time.Minute).Unix(),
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
			Id:                      aprID,
			TenantId:                req.Msg.TenantId,
			SubjectKind:             "AGENT_MCP_ACTION",
			WorkItemId:              req.Msg.WorkItemId,
			AgentExecutionId:        req.Msg.AgentExecutionId,
			RequesterPseudonymId:    caller.SubjectID,
			McpToolName:             req.Msg.McpToolName,
			CurrentPayloadJson:      string(canonicalInput),
			CurrentPayloadJcsSha256: payloadJCSHash,
			TargetResourceUris:      targetURIs,
			BlastRadiusReportJson:   string(brBytes),
			OpaDecisionTraceJson:    string(opaBytes),
			Quorum:                  proto.Clone(resp.RequiredQuorum).(*v1.RequiredApprovalQuorum),
			Status:                  "PENDING",
			ExpiresAt:               timestamppb.New(now.Add(45 * time.Minute)),
			CreatedAt:               timestamppb.New(now),
		}
		s.State.approvals[aprID] = apr
		if ex, ok := s.State.agentExecs[req.Msg.AgentExecutionId]; ok {
			ex.Status = "AWAITING_HUMAN_QUORUM"
		}
		resp.ApprovalRequestId = aprID
		resp.TemporalApprovalSignalName = "openmsp.approval." + aprID
		s.State.emitDeltaLocked(apr.TenantId, v1.SyncCollection_SYNC_COLLECTION_APPROVALS, apr.Id, 1, v1.DeltaKind_DELTA_KIND_UPSERT, apr)

	default:
		resp.Outcome = v1.PolicyOutcome_POLICY_OUTCOME_DENY
	}

	resp.AuditSeal = s.State.appendAuditLocked(req.Msg.TenantId, caller, "agent.action_evaluated", "openmsp://mcp/"+req.Msg.McpToolName, map[string]any{
		"outcome":        dec.Outcome,
		"effective_tier": dec.EffectiveTier,
		"payload_jcs":    payloadJCSHash,
		"deny_reasons":   dec.DenyReasons,
	})
	if req.Msg.IdempotencyKey != "" {
		s.State.evalByIdemKey[req.Msg.TenantId+"|"+req.Msg.IdempotencyKey] = proto.Clone(resp).(*v1.EvaluateAgentActionResponse)
	}
	return connect.NewResponse(resp), nil
}

// ConsumeActionCapability atomically verifies and consumes a single-use JTI Action
// Capability Token bound to `(tenant_id, agent_execution_id, mcp_tool_name, jcs_sha256)`.
func (s *ControlPlaneServer) ConsumeActionCapability(_ context.Context, req *connect.Request[v1.ConsumeActionCapabilityRequest]) (*connect.Response[v1.ConsumeActionCapabilityResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	_, jcsSHA, err := audit.CanonicalizeJCS(json.RawMessage(req.Msg.ToolInputJson))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid tool_input_json: %w", err))
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermAgentExecution); err != nil {
		return nil, err
	}

	claims, err := s.State.Capabilities.VerifyAndConsumeSingleUse(
		req.Msg.ActionCapabilityToken,
		req.Msg.TenantId,
		req.Msg.McpToolName,
		jcsSHA,
		time.Now().UTC(),
	)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	if req.Msg.AgentExecutionId != "" && claims.AgentExecutionID != "" && claims.AgentExecutionID != req.Msg.AgentExecutionId {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("capability token agent_execution_id mismatch"))
	}

	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "capability.consumed", "openmsp://mcp/"+req.Msg.McpToolName, map[string]any{
		"jti":              claims.JTI,
		"agent_exec_id":    claims.AgentExecutionID,
		"input_jcs_sha256": jcsSHA,
	})
	return connect.NewResponse(&v1.ConsumeActionCapabilityResponse{
		Consumed:               true,
		CapabilityTokenJti:     claims.JTI,
		VerifiedInputJcsSha256: jcsSHA,
		AuditSeal:              seal,
	}), nil
}

func (s *ControlPlaneServer) ListApprovalRequests(_ context.Context, req *connect.Request[v1.ListApprovalRequestsRequest]) (*connect.Response[v1.ListApprovalRequestsResponse], error) {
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

func (s *ControlPlaneServer) GetApprovalRequest(_ context.Context, req *connect.Request[v1.GetApprovalRequestRequest]) (*connect.Response[v1.GetApprovalRequestResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	apr, ok := s.State.approvals[req.Msg.ApprovalRequestId]
	if !ok || apr.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("approval request not found"))
	}
	canSee := s.State.CanAccessTenantLocked(caller, apr.TenantId) ||
		(caller.IsMSP() && apr.SubjectKind == "JIT_BREAK_GLASS" && !apr.GetQuorum().GetRequireClientProdCosign())
	if !canSee {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("not authorized to inspect approval request"))
	}
	return connect.NewResponse(&v1.GetApprovalRequestResponse{Approval: proto.Clone(apr).(*v1.ApprovalRequestSummary)}), nil
}

func (s *ControlPlaneServer) findConnectorForToolLocked(tenantID, toolName string) *v1.ConnectorBinding {
	prefix := strings.Split(toolName, ".")[0]
	for _, cb := range s.State.connectors {
		if cb.TenantId != tenantID || !cb.Enabled {
			continue
		}
		if strings.Contains(cb.ConnectorType, prefix) {
			return cb
		}
	}
	return nil
}

func (s *ControlPlaneServer) DecideApprovalRequest(ctx context.Context, req *connect.Request[v1.DecideApprovalRequestRequest]) (*connect.Response[v1.DecideApprovalRequestResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	nowTime := time.Now().UTC()

	s.State.mu.Lock()
	apr, ok := s.State.approvals[req.Msg.ApprovalRequestId]
	if !ok || apr.TenantId != req.Msg.TenantId {
		s.State.mu.Unlock()
		return nil, connect.NewError(connect.CodeNotFound, errors.New("approval request not found"))
	}

	// Allow MSP peer dual-control sign-off on JIT_BREAK_GLASS before JIT is active;
	// all other approvals require active tenant operational access!
	allowPeerJitApprove := caller.IsMSP() && apr.SubjectKind == "JIT_BREAK_GLASS" && !apr.GetQuorum().GetRequireClientProdCosign()
	if !allowPeerJitApprove {
		if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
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

	// Enforce explicit approver role allowlist (blocks agent_worker, compliance_auditor, client_requester, client_it_staff!)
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

	// Strict Modify & Re-Validate Flow (Decision #4):
	// Re-run target extraction, CypherGuard blast radius, and OPA Rego v1; reset all votes;
	// record the modifier as `LastModifierPseudonymId` who CANNOT self-vote on their own edit!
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
		rootInfraID := s.State.provider.RootInfraTenantId
		toolName := apr.McpToolName
		s.State.mu.Unlock()

		evalIn, newTargets, newImpacted, _ := s.buildOPAEvaluationInput(
			tenantCopy,
			tenantCopy.Id,
			0.95,
			tainted,
			bpInput,
			ovInput,
			toolName,
			string(canonicalNew),
			changeFreeze,
			hourlyUsed,
			rootInfraID,
			nowTime,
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

	// Enforce Four-Eyes separation against both original requester and last payload modifier!
	if apr.GetQuorum().GetEnforceFourEyes() {
		if caller.SubjectID == apr.RequesterPseudonymId {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("four-eyes violation: requester cannot self-approve"))
		}
		if apr.LastModifierPseudonymId != "" && caller.SubjectID == apr.LastModifierPseudonymId {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("four-eyes violation: payload modifier cannot approve their own edit"))
		}
	}

	for _, existingDec := range apr.Decisions {
		if existingDec.ApproverPseudonymId == caller.SubjectID && existingDec.ApprovedPayloadJcsSha256 == apr.CurrentPayloadJcsSha256 {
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
		mintedToken     string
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
		}
		if apr.SubjectKind == "JIT_BREAK_GLASS" {
			delete(s.State.jitGrants, apr.TenantId+"|"+apr.RequesterPseudonymId)
		}
	} else {
		mspApproveCount := 0
		clientApproveCount := 0
		for _, d := range apr.Decisions {
			if d.Approved && d.ApprovedPayloadJcsSha256 == apr.CurrentPayloadJcsSha256 {
				if d.ApproverIsClientRole {
					clientApproveCount++
				} else {
					mspApproveCount++
				}
			}
		}
		if apr.SubjectKind == "JIT_BREAK_GLASS" {
			if apr.GetQuorum().GetRequireClientProdCosign() {
				quorumSatisfied = clientApproveCount >= 1
			} else {
				quorumSatisfied = mspApproveCount >= 1
			}
		} else if apr.GetQuorum().GetRequireClientProdCosign() {
			quorumSatisfied = mspApproveCount >= 1 && clientApproveCount >= 1
		} else {
			quorumSatisfied = (mspApproveCount + clientApproveCount) >= 1
		}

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
				// Real Single-Use JTI Capability Minting & Plane-Routed Dispatch (Decision #3)
				mintedJTI, _ = crypto.RandomHexID(16)
				tok, mErr := s.State.Capabilities.Mint(crypto.CapabilityClaims{
					JTI:                 mintedJTI,
					TenantID:            apr.TenantId,
					AgentExecutionID:    apr.AgentExecutionId,
					MCPToolName:         apr.McpToolName,
					ApprovedInputSHA256: apr.CurrentPayloadJcsSha256,
					ExpiresAtUnix:       nowTime.Add(5 * time.Minute).Unix(),
				})
				if mErr != nil {
					s.State.mu.Unlock()
					return nil, connect.NewError(connect.CodeInternal, mErr)
				}
				cb := s.findConnectorForToolLocked(apr.TenantId, apr.McpToolName)
				isEdge := cb != nil && cb.ExecutionPlane == "EDGE_MTLS" && cb.EdgeZone != ""

				if isEdge {
					edgeRawID := s.State.nextID("edge-task")
					queuedEdgeID = edgeRawID
					tenantIDCopy := apr.TenantId
					edgeZoneCopy := cb.EdgeZone
					execIDCopy := apr.AgentExecutionId
					cbIDCopy := cb.Id
					secretRefCopy := cb.SecretRefUri
					toolCopy := apr.McpToolName
					payloadCopy := apr.CurrentPayloadJson
					aprIDCopy := apr.Id
					pendingEdgeCall = func() error {
						return s.edgeDispatcher().EnqueueEdgeTask(tenantIDCopy, edgeZoneCopy, execIDCopy, edgeRawID, &v1.EdgeTaskEnvelope{
							IdempotencyKey:        "quorum-" + aprIDCopy,
							ConnectorBindingId:    cbIDCopy,
							McpToolName:           toolCopy,
							ToolInputJson:         payloadCopy,
							ActionCapabilityToken: tok,
							SecretRefUri:          secretRefCopy,
							ExpireExecutionAt:     timestamppb.New(nowTime.Add(5 * time.Minute)),
						})
					}
				} else {
					mintedToken = tok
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
							Summary:             fmt.Sprintf("Quorum satisfied (`%s`). Minted single-use JTI `%s` for worker execution.", apr.Id, mintedJTI),
							TokenizedDetailJson: apr.CurrentPayloadJson,
							Timestamp:           now,
						})
					}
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
	resp := &v1.DecideApprovalRequestResponse{
		Approval:              proto.Clone(apr).(*v1.ApprovalRequestSummary),
		QuorumFullySatisfied:  quorumSatisfied,
		Consistency:           s.State.nextConsistency(),
		AuditSeal:             seal,
		MintedCapabilityToken: mintedToken,
		CapabilityTokenJti:    mintedJTI,
		QueuedEdgeTaskId:      queuedEdgeID,
	}
	s.State.mu.Unlock()

	if pendingEdgeCall != nil {
		if err := pendingEdgeCall(); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	}
	return connect.NewResponse(resp), nil
}

func (s *ControlPlaneServer) AppendAgentTraceFrames(_ context.Context, req *connect.Request[v1.AppendAgentTraceFramesRequest]) (*connect.Response[v1.AppendAgentTraceFramesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermAgentExecution); err != nil {
		return nil, err
	}
	ex, ok := s.State.agentExecs[req.Msg.AgentExecutionId]
	if !ok || ex.TenantId != req.Msg.TenantId {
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
	return connect.NewResponse(&v1.AppendAgentTraceFramesResponse{LatestStepIndex: latest}), nil
}

func (s *ControlPlaneServer) StreamAgentTrace(_ context.Context, req *connect.Request[v1.StreamAgentTraceRequest], stream *connect.ServerStream[v1.StreamAgentTraceResponse]) error {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return err
	}
	s.State.mu.RLock()
	err = s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational)
	var frames []*v1.AgentTraceFrame
	if err == nil {
		ex, ok := s.State.agentExecs[req.Msg.AgentExecutionId]
		if !ok || ex.TenantId != req.Msg.TenantId {
			s.State.mu.RUnlock()
			return connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
		}
		for _, f := range s.State.agentTraces[ex.Id] {
			if f.StepIndex > req.Msg.SinceStepIndex {
				frames = append(frames, proto.Clone(f).(*v1.AgentTraceFrame))
			}
		}
	}
	s.State.mu.RUnlock()
	if err != nil {
		return err
	}
	for _, f := range frames {
		if err := stream.Send(&v1.StreamAgentTraceResponse{Frame: f}); err != nil {
			return err
		}
	}
	return nil
}

// =============================================================================
// 6. SyncServiceHandler (RAM-only AES-256-GCM key + Composite Cursor Streaming)
// =============================================================================

func (s *ControlPlaneServer) IssueBrowserCacheSessionKey(_ context.Context, req *connect.Request[v1.IssueBrowserCacheSessionKeyRequest]) (*connect.Response[v1.IssueBrowserCacheSessionKeyResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor does not subscribe to operational sync caches"))
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.IssueBrowserCacheSessionKeyResponse{
		Aes256GcmKeyMaterial: key,
		LeaseExpiresAt:       timestamppb.New(time.Now().UTC().Add(15 * time.Minute)),
		StoreEpochId:         s.State.storeEpochID,
	}), nil
}

func (s *ControlPlaneServer) StreamDeltas(ctx context.Context, req *connect.Request[v1.StreamDeltasRequest], stream *connect.ServerStream[v1.StreamDeltasResponse]) error {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return err
	}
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

	sendPending := func() (<-chan struct{}, error) {
		s.State.mu.RLock()
		waitCh := s.State.deltaWaitCh

		// If a slow subscriber fell behind the bounded delta ring buffer (in-memory stream mode), emit RESET_REQUIRED!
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

		currentAuth := s.State.authorizedTenantMapLocked(caller)
		ephemeralTenants := make(map[string]bool)
		for tid := range currentAuth {
			if t := s.State.tenants[tid]; t != nil && t.GetAutonomyGovernance().GetRequireJitForMsp() {
				ephemeralTenants[tid] = true
			}
		}
		var batch []*v1.EntityDelta

		// Detect mid-stream JIT grant expiration and emit synthetic TOMBSTONE_SCOPE frames
		// so the browser immediately purges volatile RAM rows for the expired JIT tenant!
		for prevTID := range prevAuthorizedTenants {
			if !currentAuth[prevTID] {
				batch = append(batch, &v1.EntityDelta{
					JetstreamSeq:     s.State.jetstreamSeq.Load(),
					TenantId:         prevTID,
					Collection:       v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS,
					EntityId:         "*",
					Kind:             v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE,
					EphemeralRamOnly: true,
					EmittedAt:        timestamppb.Now(),
				})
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
				// Allow TOMBSTONE_SCOPE frames through even after JIT revocation; block normal deltas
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
		}

		cons := s.State.currentConsistency()
		s.State.mu.RUnlock()

		if s.State.StreamBus != nil {
			natsDeltas, highSeq, fErr := s.State.StreamBus.FetchAuthorizedDeltas(
				ctx,
				natsCursor,
				128,
				currentAuth,
				func(tid string) bool { return ephemeralTenants[tid] },
				func(vis v1.VisibilityTier) bool { return CanViewVisibility(caller, vis) },
			)
			if fErr == nil && highSeq > natsCursor {
				natsCursor = highSeq
			}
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

	var natsPollCh <-chan time.Time
	if s.State.StreamBus != nil {
		natsPoll := time.NewTicker(300 * time.Millisecond)
		defer natsPoll.Stop()
		natsPollCh = natsPoll.C
	}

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
		case <-natsPollCh:
			var sendErr error
			waitCh, sendErr = sendPending()
			if sendErr != nil {
				return sendErr
			}
		case <-heartbeat.C:
			// Re-check mid-stream JIT grant expiry on every heartbeat!
			var sendErr error
			waitCh, sendErr = sendPending()
			if sendErr != nil {
				return sendErr
			}
			if err := stream.Send(&v1.StreamDeltasResponse{
				Deltas: []*v1.EntityDelta{
					{
						JetstreamSeq: s.State.jetstreamSeq.Load(),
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

func (s *ControlPlaneServer) RegisterConnectorBinding(_ context.Context, req *connect.Request[v1.RegisterConnectorBindingRequest]) (*connect.Response[v1.RegisterConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageConnectors); err != nil {
		return nil, err
	}
	now := timestamppb.Now()
	cb := &v1.ConnectorBinding{
		Id:                s.State.nextID("conn"),
		TenantId:          req.Msg.TenantId,
		ConnectorType:     req.Msg.ConnectorType,
		Name:              req.Msg.Name,
		MaxSourcePrio:     85,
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
	s.State.connectors[cb.Id] = cb
	seal := s.State.appendAuditLocked(cb.TenantId, caller, "connector.registered", "openmsp://connector/"+cb.Id, map[string]any{"type": cb.ConnectorType, "plane": cb.ExecutionPlane})
	return connect.NewResponse(&v1.RegisterConnectorBindingResponse{Binding: proto.Clone(cb).(*v1.ConnectorBinding), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) UpdateConnectorBinding(_ context.Context, req *connect.Request[v1.UpdateConnectorBindingRequest]) (*connect.Response[v1.UpdateConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageConnectors); err != nil {
		return nil, err
	}
	cb, ok := s.State.connectors[req.Msg.ConnectorBindingId]
	if !ok || cb.TenantId != req.Msg.TenantId {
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
	cb.Version++
	cb.UpdatedAt = timestamppb.Now()
	seal := s.State.appendAuditLocked(cb.TenantId, caller, "connector.updated", "openmsp://connector/"+cb.Id, map[string]any{"version": cb.Version, "enabled": cb.Enabled})
	return connect.NewResponse(&v1.UpdateConnectorBindingResponse{Binding: proto.Clone(cb).(*v1.ConnectorBinding), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) GetConnectorBinding(_ context.Context, req *connect.Request[v1.GetConnectorBindingRequest]) (*connect.Response[v1.GetConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	cb, ok := s.State.connectors[req.Msg.ConnectorBindingId]
	if !ok || cb.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
	}
	return connect.NewResponse(&v1.GetConnectorBindingResponse{Binding: proto.Clone(cb).(*v1.ConnectorBinding)}), nil
}

func (s *ControlPlaneServer) ListConnectorBindings(_ context.Context, req *connect.Request[v1.ListConnectorBindingsRequest]) (*connect.Response[v1.ListConnectorBindingsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	var out []*v1.ConnectorBinding
	for _, cb := range s.State.connectors {
		if cb.TenantId == req.Msg.TenantId {
			out = append(out, proto.Clone(cb).(*v1.ConnectorBinding))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListConnectorBindingsResponse{Bindings: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
}

func (s *ControlPlaneServer) DeleteConnectorBinding(_ context.Context, req *connect.Request[v1.DeleteConnectorBindingRequest]) (*connect.Response[v1.DeleteConnectorBindingResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageConnectors); err != nil {
		return nil, err
	}
	cb, ok := s.State.connectors[req.Msg.ConnectorBindingId]
	if !ok || cb.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("connector binding not found"))
	}
	delete(s.State.connectors, req.Msg.ConnectorBindingId)
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "connector.deleted", "openmsp://connector/"+req.Msg.ConnectorBindingId, map[string]any{"id": req.Msg.ConnectorBindingId})
	return connect.NewResponse(&v1.DeleteConnectorBindingResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) RegisterHubSubscription(_ context.Context, req *connect.Request[v1.RegisterHubSubscriptionRequest]) (*connect.Response[v1.RegisterHubSubscriptionResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	sub := &v1.HubSubscription{
		Id:          s.State.nextID("hub"),
		TenantId:    req.Msg.TenantId,
		TmfApiCode:  req.Msg.TmfApiCode,
		CallbackUrl: req.Msg.CallbackUrl,
		QueryFilter: req.Msg.QueryFilter,
		Active:      true,
		CreatedAt:   timestamppb.Now(),
	}
	s.State.hubSubscriptions[sub.Id] = sub
	seal := s.State.appendAuditLocked(sub.TenantId, caller, "hub.subscribed", "openmsp://hub/"+sub.Id, map[string]any{"tmf_api": sub.TmfApiCode, "callback": sub.CallbackUrl})
	return connect.NewResponse(&v1.RegisterHubSubscriptionResponse{Subscription: proto.Clone(sub).(*v1.HubSubscription), AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) GetHubSubscription(_ context.Context, req *connect.Request[v1.GetHubSubscriptionRequest]) (*connect.Response[v1.GetHubSubscriptionResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	sub, ok := s.State.hubSubscriptions[req.Msg.SubscriptionId]
	if !ok || sub.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
	}
	return connect.NewResponse(&v1.GetHubSubscriptionResponse{Subscription: proto.Clone(sub).(*v1.HubSubscription)}), nil
}

func (s *ControlPlaneServer) UnregisterHubSubscription(_ context.Context, req *connect.Request[v1.UnregisterHubSubscriptionRequest]) (*connect.Response[v1.UnregisterHubSubscriptionResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	sub, ok := s.State.hubSubscriptions[req.Msg.SubscriptionId]
	if !ok || sub.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
	}
	delete(s.State.hubSubscriptions, req.Msg.SubscriptionId)
	seal := s.State.appendAuditLocked(req.Msg.TenantId, caller, "hub.unsubscribed", "openmsp://hub/"+req.Msg.SubscriptionId, map[string]any{"id": req.Msg.SubscriptionId})
	return connect.NewResponse(&v1.UnregisterHubSubscriptionResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ListHubSubscriptions(_ context.Context, req *connect.Request[v1.ListHubSubscriptionsRequest]) (*connect.Response[v1.ListHubSubscriptionsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	var out []*v1.HubSubscription
	for _, sub := range s.State.hubSubscriptions {
		if sub.TenantId == req.Msg.TenantId && (req.Msg.TmfApiCode == "" || sub.TmfApiCode == req.Msg.TmfApiCode) {
			out = append(out, proto.Clone(sub).(*v1.HubSubscription))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return connect.NewResponse(&v1.ListHubSubscriptionsResponse{Subscriptions: out, Page: &v1.PageResponse{TotalCount: int64(len(out))}}), nil
}

func (s *ControlPlaneServer) ListWebhookDeliveries(_ context.Context, req *connect.Request[v1.ListWebhookDeliveriesRequest]) (*connect.Response[v1.ListWebhookDeliveriesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermReadOperational); err != nil {
		return nil, err
	}
	sub, ok := s.State.hubSubscriptions[req.Msg.SubscriptionId]
	if !ok || sub.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
	}
	recs := CloneSlice(s.State.webhookDeliveries[req.Msg.SubscriptionId])
	return connect.NewResponse(&v1.ListWebhookDeliveriesResponse{Deliveries: recs, Page: &v1.PageResponse{TotalCount: int64(len(recs))}}), nil
}

func (s *ControlPlaneServer) ReplayDeadLetterDeliveries(_ context.Context, req *connect.Request[v1.ReplayDeadLetterDeliveriesRequest]) (*connect.Response[v1.ReplayDeadLetterDeliveriesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	if err := s.State.CheckPermissionLocked(caller, req.Msg.TenantId, PermManageTenantAdmin); err != nil {
		return nil, err
	}
	sub, ok := s.State.hubSubscriptions[req.Msg.SubscriptionId]
	if !ok || sub.TenantId != req.Msg.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("hub subscription not found"))
	}
	count := int32(0)
	for _, rec := range s.State.webhookDeliveries[req.Msg.SubscriptionId] {
		if rec.Status == "DEAD_LETTER" {
			rec.Status = "REQUEUED"
			count++
		}
	}
	return connect.NewResponse(&v1.ReplayDeadLetterDeliveriesResponse{RequeuedCount: count}), nil
}

func (s *ControlPlaneServer) canInspectAuditTenantLocked(caller CallerPrincipal, tenantID string) (exists bool, canFull bool, isAuditor bool) {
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
	return true, false, false
}

func (s *ControlPlaneServer) ListAuditEntries(_ context.Context, req *connect.Request[v1.ListAuditEntriesRequest]) (*connect.Response[v1.ListAuditEntriesResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	tenantID := s.State.ResolveTenantIDLocked(req.Msg.TenantId)
	tenant, _ := s.State.tenants[tenantID]
	exists, canFull, isAuditor := s.canInspectAuditTenantLocked(caller, tenantID)
	jitRestricted := tenant != nil && tenant.GetAutonomyGovernance().GetRequireJitForMsp()
	s.State.mu.RUnlock()

	if !exists {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	if !canFull && !isAuditor {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("not authorized to inspect tenant audit ledger"))
	}

	includePayload := canFull
	if isAuditor && !jitRestricted {
		includePayload = true
	}

	raw := s.State.AuditLedger.List(tenantID, req.Msg.FromSeq, req.Msg.ToSeq)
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
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	tenantID := s.State.ResolveTenantIDLocked(req.Msg.TenantId)
	exists, canFull, isAuditor := s.canInspectAuditTenantLocked(caller, tenantID)
	// Also allow client_approver/client_it_staff of their own bound tenant to verify audit chain integrity
	ownClientVerify := exists && caller.IsClientRole() && caller.BoundTenantID == tenantID
	sess := s.State.SessionForCallerLocked(caller, tenantID)
	s.State.mu.RUnlock()
	if !exists {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	if !canFull && !isAuditor && !ownClientVerify {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("audit verification denied"))
	}
	if s.State.PGStore != nil {
		intact, hmacOK, count, firstBad, vErr := s.State.PGStore.VerifyAuditChain(ctx, sess, tenantID)
		if vErr != nil {
			return nil, connect.NewError(connect.CodeInternal, vErr)
		}
		return connect.NewResponse(&v1.VerifyAuditChainResponse{
			ChainIntact:          intact,
			OpenbaoHmacsVerified: hmacOK,
			VerifiedEntryCount:   count,
			FirstCorruptedSeq:    firstBad,
		}), nil
	}
	intact, hmacOK, count, firstBad := s.State.AuditLedger.VerifyChain(tenantID)
	return connect.NewResponse(&v1.VerifyAuditChainResponse{
		ChainIntact:          intact,
		OpenbaoHmacsVerified: hmacOK,
		VerifiedEntryCount:   count,
		FirstCorruptedSeq:    firstBad,
	}), nil
}

func (s *ControlPlaneServer) ListMerkleAnchors(_ context.Context, req *connect.Request[v1.ListMerkleAnchorsRequest]) (*connect.Response[v1.ListMerkleAnchorsResponse], error) {
	caller, err := s.State.AuthenticateHeader(req.Header())
	if err != nil {
		return nil, err
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	tenantID := s.State.ResolveTenantIDLocked(req.Msg.TenantId)
	exists, canFull, isAuditor := s.canInspectAuditTenantLocked(caller, tenantID)
	if !exists {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	if !canFull && !isAuditor {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("merkle anchor access denied"))
	}
	anchors := CloneSlice(s.State.merkleAnchors[tenantID])
	return connect.NewResponse(&v1.ListMerkleAnchorsResponse{
		Anchors: anchors,
		Page:    &v1.PageResponse{TotalCount: int64(len(anchors))},
	}), nil
}
