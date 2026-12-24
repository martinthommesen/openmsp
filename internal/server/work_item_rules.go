package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

// Creation resolves each reference against one catalog and validates the
// very same rule snapshots that are handed to storage. In memory the caller
// holds the state lock throughout creation.
type creationCatalog struct {
	byID, byKey map[string]*v1.Blueprint
	overrides   map[string]*v1.TenantBlueprintOverride
}

// A requester can order an offering without permission to list connector
// configurations or overrides. Resolve these server-side for the one tenant
// already authorized for the order, without granting a write scope.
func catalogReader(sess postgres.SessionContext, tenant string) (postgres.SessionContext, error) {
	if tenant == "" || !slices.Contains(sess.AuthorizedTenantIDs, tenant) {
		return postgres.SessionContext{}, connect.NewError(connect.CodePermissionDenied, errors.New("catalog tenant is not authorized"))
	}
	return postgres.SessionContext{ProviderID: sess.ProviderID, AuthorizedTenantIDs: []string{tenant}, ScopeMode: "client_it", ActorRole: sess.ActorRole, ActorPseudonymID: sess.ActorPseudonymID}, nil
}

func (s *ControlPlaneServer) creationCatalog(ctx context.Context, sess postgres.SessionContext, tenantID string) (*creationCatalog, error) {
	var versions []*v1.Blueprint
	var overrides []*v1.TenantBlueprintOverride
	if db := s.State.PGStore; db != nil {
		reader, err := catalogReader(sess, tenantID)
		if err != nil {
			return nil, err
		}
		versions, err = db.ListBlueprints(ctx, reader)
		if err != nil {
			return nil, fmt.Errorf("list blueprint revisions: %w", err)
		}
		overrides, err = db.ListTenantBlueprintOverrides(ctx, reader, tenantID)
		if err != nil {
			return nil, fmt.Errorf("load tenant blueprint overrides: %w", err)
		}
	} else {
		versions = slices.Collect(maps.Values(s.State.blueprints))
		overrides = slices.Collect(maps.Values(s.State.overrides))
	}
	catalog := &creationCatalog{
		byID: make(map[string]*v1.Blueprint), byKey: make(map[string]*v1.Blueprint),
		overrides: make(map[string]*v1.TenantBlueprintOverride),
	}
	for _, bp := range versions {
		if bp == nil || (bp.OwnerTenantId != "" && bp.OwnerTenantId != tenantID) {
			continue
		}
		catalog.byID[bp.Id] = bp
		if isBetterBlueprintVersion(bp, catalog.byKey[bp.Key]) {
			catalog.byKey[bp.Key] = bp
		}
	}
	for _, ov := range overrides {
		if ov.GetEnabled() && ov.TenantId == tenantID {
			catalog.overrides[overrideKey(tenantID, ov.BlueprintKey, ov.CompatibleMajorVersion)] = ov
		}
	}
	return catalog, nil
}

type creationRules struct {
	pins       blueprint.Pins
	plans      serviceorder.Plans
	priority   int32
	routedTeam string
}

func (s *ControlPlaneServer) validateWorkItemCreation(ctx context.Context, sess postgres.SessionContext, msg *v1.CreateWorkItemRequest) (creationRules, error) {
	result := creationRules{pins: make(blueprint.Pins), priority: msg.Priority}
	explicit := msg.Priority >= 1 && msg.Priority <= 5
	if !explicit {
		result.priority = 2
	}
	var catalog *creationCatalog
	resolve := func(ref string) (*v1.Blueprint, blueprint.Pin, error) {
		if catalog == nil {
			var err error
			catalog, err = s.creationCatalog(ctx, sess, msg.TenantId)
			if err != nil {
				return nil, blueprint.Pin{}, mapStoreErrorToConnect(err)
			}
		}
		bp := catalog.byID[ref]
		if bp == nil {
			bp = catalog.byKey[ref]
		}
		if bp == nil {
			return nil, blueprint.Pin{}, connect.NewError(connect.CodeNotFound, fmt.Errorf("blueprint %q not found", ref))
		}
		if bp.Status != v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED {
			return nil, blueprint.Pin{}, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint %q is not published", bp.Key))
		}
		pin, ok := result.pins[bp.Id]
		if !ok {
			pin = blueprint.Capture(bp, catalog.overrides[overrideKey(msg.TenantId, bp.Key, bp.MajorVersion)])
			if !pin.Matches(bp.Id) {
				return nil, blueprint.Pin{}, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("incomplete blueprint revision %q", bp.Key))
			}
			result.pins[bp.Id] = pin
		}
		return bp, pin, nil
	}
	var fields map[string]any
	if err := serviceorder.Normalize(msg); err != nil {
		return result, connect.NewError(connect.CodeInvalidArgument, err)
	}
	var bindings []*v1.ConnectorBinding
	if len(msg.OrderItems) > 0 {
		var err error
		bindings, err = s.orderBindings(ctx, sess, msg.TenantId)
		if err != nil {
			return result, mapStoreErrorToConnect(err)
		}
		result.plans = make(serviceorder.Plans, len(msg.OrderItems))
	}
	for i, item := range msg.OrderItems {
		bp, pin, err := resolve(item.BlueprintId)
		if err != nil {
			return result, err
		}
		item.BlueprintId = bp.Id
		values, err := blueprint.ValidatePayloadAgainstBlueprint(pin.JSONSchema, pin.OverridePatchJSON, firstNonEmptyString(strings.TrimSpace(item.ServiceCharacteristicsJson), "{}"))
		if err != nil {
			return result, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("order_items[%d] (%s): %w", i, bp.Key, err))
		}
		plan, err := planOrder(msg.TenantId, bp, bindings, s.State.Drivers.K8sConnectorEnabled)
		if err != nil {
			return result, orderPlanError(bp, err)
		}
		if err := validateOrderFields(plan, item, values, bindings); err != nil {
			return result, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("order_items[%d] (%s): %w", i, bp.Key, err))
		}
		result.plans[item.ItemCode] = plan
		if i == 0 {
			fields = values
		}
	}
	msg.BlueprintId = strings.TrimSpace(msg.BlueprintId)
	if msg.BlueprintId == "" {
		return result, nil
	}
	bp, pin, err := resolve(msg.BlueprintId)
	if err != nil {
		return result, err
	}
	msg.BlueprintId = bp.Id
	if payload := strings.TrimSpace(msg.CustomFieldsJson); payload != "" || (len(msg.OrderItems) == 0 && bp.Kind != v1.BlueprintKind_BLUEPRINT_KIND_RUNBOOK_WORKFLOW) {
		fields, err = blueprint.ValidatePayloadAgainstBlueprint(pin.JSONSchema, pin.OverridePatchJSON, firstNonEmptyString(payload, "{}"))
		if err != nil {
			return result, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("blueprint %s: %w", bp.Key, err))
		}
	}
	if fields == nil {
		fields = map[string]any{}
	}
	env, _ := fields["environment"].(string)
	ec := blueprint.EvalContext{Kind: msg.Kind.String(), Severity: msg.Severity.String(), Priority: int64(result.priority), Environment: env, Fields: fields}
	if !explicit && pin.PriorityCalcExpr != "" && s.State.CEL != nil {
		if prio, err := s.State.CEL.EvalPriorityCalc(pin.PriorityCalcExpr, ec); err == nil && prio >= 1 && prio <= 5 {
			result.priority = prio
			ec.Priority = int64(prio)
		}
	}
	if strings.TrimSpace(msg.AssignedTeamId) == "" && pin.TeamRoutingExpr != "" && s.State.CEL != nil {
		if team, err := s.State.CEL.EvalTeamRoute(pin.TeamRoutingExpr, ec); err == nil {
			result.routedTeam = strings.TrimSpace(team)
		}
	}
	return result, nil
}

func (s *ControlPlaneServer) workItemPin(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem) (blueprint.Pin, error) {
	var pin blueprint.Pin
	if db := s.State.PGStore; db != nil {
		var err error
		pin, err = db.GetWorkItemPin(ctx, sess, wi.TenantId, wi.Id)
		if err != nil {
			return pin, mapStoreErrorToConnect(err)
		}
	} else {
		pin = s.State.workItemPins[wi.Id][wi.BlueprintId]
	}
	if !pin.Matches(wi.BlueprintId) || wi.PinnedOverrideVersion != pin.OverrideVersion || (wi.PinnedOverrideId != "" && wi.PinnedOverrideId != pin.OverrideID) {
		return blueprint.Pin{}, connect.NewError(connect.CodeFailedPrecondition, blueprint.ErrMissingPin)
	}
	return pin, nil
}

func (s *ControlPlaneServer) validateUpdatedWorkItemCustomFields(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem, raw string) (string, error) {
	if wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER {
		return "", connect.NewError(connect.CodeFailedPrecondition, errors.New("custom_fields_json cannot be mutated on dispatched SERVICE_ORDER work items"))
	}
	payload := firstNonEmptyString(strings.TrimSpace(raw), "{}")
	if wi.BlueprintId == "" {
		if _, err := blueprint.DecodeNormalizedFields(payload); err != nil {
			return "", connect.NewError(connect.CodeInvalidArgument, err)
		}
		return payload, nil
	}
	pin, err := s.workItemPin(ctx, sess, wi)
	if err != nil {
		return "", err
	}
	if _, err := blueprint.ValidatePayloadAgainstBlueprint(pin.JSONSchema, pin.OverridePatchJSON, payload); err != nil {
		return "", connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("pinned blueprint %s: %w", pin.BlueprintKey, err))
	}
	return payload, nil
}

func isBetterBlueprintVersion(cand, best *v1.Blueprint) bool {
	if best == nil {
		return true
	}
	candPub := cand.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED
	bestPub := best.Status == v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED
	if candPub != bestPub {
		return candPub
	}
	if cand.MajorVersion != best.MajorVersion {
		return cand.MajorVersion > best.MajorVersion
	}
	if cand.MinorVersion != best.MinorVersion {
		return cand.MinorVersion > best.MinorVersion
	}
	return cand.Id > best.Id
}

func (s *ControlPlaneServer) evaluateWorkItemTransitionGuard(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem, targetState string) error {
	if wi.BlueprintId == "" {
		return nil
	}
	pin, err := s.workItemPin(ctx, sess, wi)
	if err != nil {
		return err
	}
	baseGuard, extGuard := pin.BaseTransitionGuard, pin.ExtTransitionGuard
	if baseGuard == "" && extGuard == "" {
		return nil
	}
	if s.State.CEL == nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("transition evaluator unavailable"))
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
