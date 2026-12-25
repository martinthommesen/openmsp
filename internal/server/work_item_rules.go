package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func invalidWorkItem(reason string) error {
	return connect.NewError(connect.CodeInvalidArgument, errors.New(reason))
}

// The database constrains these fields on every work item. Validate before
// side effects so memory and PostgreSQL reject the same requests.
func normalizeChangeFields(kind v1.WorkItemKind, changeType, riskLevel string) (string, string, error) {
	changeType = strings.ToLower(strings.TrimSpace(changeType))
	riskLevel = strings.ToLower(strings.TrimSpace(riskLevel))
	if kind != v1.WorkItemKind_WORK_ITEM_KIND_CHANGE && (changeType != "" || riskLevel != "") {
		return "", "", invalidWorkItem("change_type and risk_level require a change request")
	}
	switch changeType {
	case "", "standard", "normal", "emergency":
	default:
		return "", "", invalidWorkItem("change_type must be standard, normal or emergency")
	}
	switch riskLevel {
	case "", "low", "medium", "high", "critical":
	default:
		return "", "", invalidWorkItem("risk_level must be low, medium, high or critical")
	}
	return changeType, riskLevel, nil
}

func validWorkPriority(priority int32) bool {
	return priority >= 1 && priority <= 5
}

func validWorkSeverity(severity v1.SeverityLevel) bool {
	_, known := v1.SeverityLevel_name[int32(severity)]
	return known && severity != v1.SeverityLevel_SEVERITY_LEVEL_UNSPECIFIED
}

// The caller holds the state lock in memory. An empty reference explicitly
// clears an assignment. A reference that failed to resolve must not clear it.
func (s *State) workItemTeam(ctx context.Context, sess postgres.SessionContext, tenant, ref string) (string, error) {
	ref = strings.ToLower(strings.TrimSpace(ref))
	if ref == "" {
		return "", nil
	}
	var team *v1.Team
	if s.PGStore == nil {
		team = s.findTeamLocked(tenant, ref)
	} else {
		var err error
		team, err = s.PGStore.FindTeam(ctx, sess, tenant, ref)
		if err != nil {
			return "", mapStoreErrorToConnect(err)
		}
	}
	if team == nil {
		return "", invalidWorkItem("team not found in this tenant")
	}
	return team.Id, nil
}

func (s *State) workItemUnit(ctx context.Context, sess postgres.SessionContext, tenant, raw string) (string, error) {
	unit := strings.ToLower(strings.TrimSpace(raw))
	if unit == "" {
		return "", nil
	}
	if !id.IsUUID(unit) {
		return "", invalidWorkItem("invalid sub-unit ID")
	}
	var units []*v1.SubUnit
	if s.PGStore == nil {
		units = s.subUnits[tenant]
	} else {
		var err error
		units, err = s.PGStore.ListSubUnits(ctx, sess, tenant)
		if err != nil {
			return "", mapStoreErrorToConnect(err)
		}
	}
	for _, u := range units {
		if u.Id == unit {
			return unit, nil
		}
	}
	return "", invalidWorkItem("sub-unit not found in this tenant")
}

func workItemActor(ref string) string {
	if ref = strings.TrimSpace(ref); ref != "" {
		return id.CanonicalOrV5("actor", ref)
	}
	return ""
}

type creationRules struct {
	pins       blueprint.Pins
	plans      serviceorder.Plans
	priority   int32
	routedTeam string
}

func (s *ControlPlaneServer) validateWorkItemCreation(ctx context.Context, sess postgres.SessionContext, msg *v1.CreateWorkItemRequest) (creationRules, error) {
	result := creationRules{pins: make(blueprint.Pins), priority: msg.Priority}
	if _, ok := v1.WorkItemKind_name[int32(msg.Kind)]; !ok || msg.Kind == v1.WorkItemKind_WORK_ITEM_KIND_UNSPECIFIED {
		return result, invalidWorkItem("unknown work item kind")
	}
	change, risk, changeErr := normalizeChangeFields(msg.Kind, msg.ChangeType, msg.RiskLevel)
	if changeErr != nil {
		return result, changeErr
	}
	msg.ChangeType, msg.RiskLevel = change, risk
	if msg.Severity == v1.SeverityLevel_SEVERITY_LEVEL_UNSPECIFIED {
		msg.Severity = v1.SeverityLevel_SEVERITY_LEVEL_MINOR
	} else if !validWorkSeverity(msg.Severity) {
		return result, invalidWorkItem("unknown severity")
	}
	explicit := msg.Priority != 0
	if !explicit {
		result.priority = 2
	} else if !validWorkPriority(msg.Priority) {
		return result, invalidWorkItem("priority must be between 1 and 5")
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
		if active := catalog.byMajor[edition{bp.Key, bp.MajorVersion}]; active == nil || active.Id != bp.Id {
			return nil, blueprint.Pin{}, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("blueprint %q has been superseded, refresh the catalog and review the current version", bp.Key))
		}
		pin, ok := result.pins[bp.Id]
		if !ok {
			pin = blueprint.Capture(bp, catalog.overrides[edition{bp.Key, bp.MajorVersion}])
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
	msg.BlueprintId = strings.TrimSpace(msg.BlueprintId)
	// Choose the default before storage can reorder the lines by item code.
	if msg.BlueprintId == "" && len(msg.OrderItems) > 0 {
		msg.BlueprintId = msg.OrderItems[0].BlueprintId
	}
	if msg.BlueprintId == "" {
		if _, err := blueprint.DecodeNormalizedFields(msg.CustomFieldsJson); err != nil {
			return result, connect.NewError(connect.CodeInvalidArgument, err)
		}
		return result, nil
	}
	root, pin, err := resolve(msg.BlueprintId)
	if err != nil {
		return result, err
	}
	msg.BlueprintId = root.Id
	payload := strings.TrimSpace(msg.CustomFieldsJson)

	var bindings []*v1.ConnectorBinding
	if len(msg.OrderItems) > 0 {
		bindings, err = s.orderBindings(ctx, sess, msg.TenantId)
		if err != nil {
			return result, mapStoreErrorToConnect(err)
		}
		result.plans = make(serviceorder.Plans, len(msg.OrderItems))
	}
	for i, item := range msg.OrderItems {
		bp, linePin, err := resolve(item.BlueprintId)
		if err != nil {
			return result, err
		}
		item.BlueprintId = bp.Id
		values, err := blueprint.ValidatePayloadAgainstBlueprint(linePin.JSONSchema, linePin.OverridePatchJSON, item.ServiceCharacteristicsJson)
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
		if fields == nil && bp.Id == root.Id && (payload == "" || payload == strings.TrimSpace(item.ServiceCharacteristicsJson)) {
			// Transitions must see the same fields that routed the order.
			msg.CustomFieldsJson = item.ServiceCharacteristicsJson
			fields = values
		}
	}
	if fields == nil && (payload != "" || root.Kind != v1.BlueprintKind_BLUEPRINT_KIND_RUNBOOK_WORKFLOW) {
		fields, err = blueprint.ValidatePayloadAgainstBlueprint(pin.JSONSchema, pin.OverridePatchJSON, firstNonEmptyString(payload, "{}"))
		if err != nil {
			return result, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("blueprint %s: %w", root.Key, err))
		}
	}
	if fields == nil {
		fields = map[string]any{}
	}
	env, _ := fields["environment"].(string)
	ec := blueprint.EvalContext{Kind: msg.Kind.String(), Severity: msg.Severity.String(), Priority: int64(result.priority), Environment: env, Fields: fields}
	if !explicit && pin.PriorityCalcExpr != "" {
		if s.State.CEL == nil {
			return result, connect.NewError(connect.CodeUnavailable, errors.New("blueprint evaluator unavailable"))
		}
		prio, err := s.State.CEL.EvalPriorityCalc(pin.PriorityCalcExpr, ec)
		if err != nil || !validWorkPriority(prio) {
			return result, connect.NewError(connect.CodeFailedPrecondition, errors.New("blueprint could not calculate ticket priority"))
		}
		result.priority = prio
		ec.Priority = int64(prio)
	}
	if strings.TrimSpace(msg.AssignedTeamId) == "" && pin.TeamRoutingExpr != "" {
		if s.State.CEL == nil {
			return result, connect.NewError(connect.CodeUnavailable, errors.New("blueprint evaluator unavailable"))
		}
		team, err := s.State.CEL.EvalTeamRoute(pin.TeamRoutingExpr, ec)
		if err != nil {
			return result, connect.NewError(connect.CodeFailedPrecondition, errors.New("blueprint could not determine the assigned team"))
		}
		result.routedTeam = strings.TrimSpace(team)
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
	if !pin.Matches(wi.BlueprintId) || wi.PinnedOverrideVersion != pin.OverrideVersion || wi.PinnedOverrideId != pin.OverrideID {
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
	fields, err := blueprint.DecodeNormalizedFields(wi.CustomFieldsJson)
	if err != nil {
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("cannot evaluate transition using stored custom fields: %w", err))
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
