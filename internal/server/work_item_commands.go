package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *State) workItemText(ctx context.Context, sess postgres.SessionContext, tenant, text string) string {
	if s.PGStore == nil {
		return s.tokenizeTextLocked(tenant, text)
	}
	return s.TokenizeTextContext(ctx, sess, tenant, text)
}

// All callers for the in-memory store hold the state lock. PostgreSQL uses
// the command transaction and allocates the display key during insertion.
func (s *ControlPlaneServer) prepareWorkItem(ctx context.Context, sess postgres.SessionContext, caller CallerPrincipal, msg *v1.CreateWorkItemRequest) (*v1.WorkItem, creationRules, error) {
	rules, err := s.validateWorkItemCreation(ctx, sess, msg)
	if err != nil {
		return nil, rules, err
	}
	teamID, err := s.State.workItemTeam(ctx, sess, msg.TenantId, firstNonEmptyString(strings.TrimSpace(msg.AssignedTeamId), rules.routedTeam))
	if err != nil {
		return nil, rules, err
	}
	unit, err := s.State.workItemUnit(ctx, sess, msg.TenantId, msg.SubUnitId)
	if err != nil {
		return nil, rules, err
	}
	vis := msg.Visibility
	if vis == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		vis = v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
	}
	reqID := caller.SubjectID
	if r := workItemActor(msg.GetRequesterPseudonymId()); r != "" && caller.IsMSP() {
		reqID = r
	}
	// Portal-only users choose from current subscriptions. Operators can also
	// record observed impact on services outside the subscription list.
	portalOnly := caller.Role == "client_requester" || caller.Role == "client_approver"
	if portalOnly {
		if err := s.State.checkSubscriptions(ctx, sess, msg.TenantId, msg.ImpactedCfsUris); err != nil {
			return nil, rules, err
		}
	}
	impacted := append([]string(nil), msg.ImpactedCfsUris...)
	if len(impacted) == 0 && msg.PrimaryResourceUri != "" && !portalOnly {
		_, rootInfraID := s.State.ProviderIDs()
		br, err := s.State.ComputeBlastRadiusContext(ctx, caller, rootInfraID, msg.TenantId, []string{msg.PrimaryResourceUri}, map[string]bool{msg.TenantId: true}, time.Now().UTC())
		if err != nil {
			return nil, rules, err
		}
		for _, svc := range br.AuthorizedImpacted {
			impacted = append(impacted, svc.CFSURI)
		}
	}

	wiID := id.NewV7()
	now := timestamppb.Now()
	orderItems := prepareOrderItems(msg, wiID, now)

	at := now.AsTime()
	schedule, err := s.State.resolveSLA(ctx, sess, msg.TenantId, strings.ToLower(strings.TrimSpace(msg.SlaPolicyId)), &at)
	if err != nil {
		return nil, rules, err
	}

	initialState := "OPEN"
	if msg.Kind == v1.WorkItemKind_WORK_ITEM_KIND_CHANGE {
		initialState = "SCHEDULED"
	}

	wi := &v1.WorkItem{
		Id:                     wiID,
		TenantId:               msg.TenantId,
		SubUnitId:              unit,
		Kind:                   msg.Kind,
		Title:                  msg.Title,
		DescriptionTokenizedMd: s.State.workItemText(ctx, sess, msg.TenantId, msg.DescriptionMd),
		LifecycleState:         initialState,
		Severity:               msg.Severity,
		Priority:               rules.priority,
		Visibility:             vis,
		RequesterPseudonymId:   reqID,
		AssignedTeamId:         teamID,
		AssigneePseudonymId:    workItemActor(msg.AssigneePseudonymId),
		PrimaryResourceUri:     msg.PrimaryResourceUri,
		ImpactedCfsUris:        impacted,
		BlueprintId:            msg.BlueprintId,
		CustomFieldsJson:       msg.CustomFieldsJson,
		SlaPolicyId:            schedule.policy.GetId(),
		OrderItems:             orderItems,
		SlaTimers:              schedule.initialTimers(msg.Kind, rules.priority, initialState, now),
		PlannedStartAt:         msg.PlannedStartAt,
		PlannedEndAt:           msg.PlannedEndAt,
		ChangeType:             msg.ChangeType,
		RiskLevel:              msg.RiskLevel,
		Version:                1,
		CreatedAt:              now,
		UpdatedAt:              now,
	}

	if err := validateWorkDates(wi); err != nil {
		return nil, rules, err
	}
	return wi, rules, nil
}

func (s *ControlPlaneServer) createWorkItemContext(ctx context.Context, caller CallerPrincipal, msg *v1.CreateWorkItemRequest, recordAudit bool) (*v1.WorkItem, *v1.AuditSeal, error) {
	if s.State.PGStore == nil {
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		wi, lErr := s.createWorkItemLockedWithValidation(ctx, caller, msg)
		if lErr != nil {
			return nil, nil, lErr
		}
		var seal *v1.AuditSeal
		if recordAudit {
			seal = s.State.appendAuditLocked(wi.TenantId, caller, "work_item.created", "openmsp://work_item/"+wi.DisplayKey, map[string]any{
				"id":          wi.Id,
				"display_key": wi.DisplayKey,
				"kind":        wi.Kind.String(),
			})
		}
		s.dispatchServiceOrderIfApplicable(ctx, wi)
		return proto.Clone(wi).(*v1.WorkItem), seal, nil
	}

	sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermCreateTicketOrOrder, msg.TenantId, true)
	if sErr != nil {
		return nil, nil, sErr
	}
	wi, rules, err := s.prepareWorkItem(ctx, sess, caller, msg)
	if err != nil {
		return nil, nil, err
	}

	var auditPtr *postgres.AuditAppendInput
	if recordAudit {
		ai := s.State.BuildAuditInput(wi.TenantId, caller, "work_item.created", "openmsp://work_item/"+wi.Id, map[string]any{
			"id":   wi.Id,
			"kind": wi.Kind.String(),
		})
		auditPtr = &ai
	}
	storedWI, sealed, dbErr := s.State.PGStore.CreateWorkItemAtomic(ctx, sess, postgres.CreateWorkItemAtomicInput{
		WorkItem: wi, Pins: rules.pins, Plans: rules.plans, EmitWAL: true, AuditIn: auditPtr,
	})
	if dbErr != nil {
		return nil, nil, mapStoreErrorToConnect(dbErr)
	}
	if err := s.State.syncWorkItemGrants(ctx, nil, storedWI); err != nil {
		return nil, nil, err
	}
	var seal *v1.AuditSeal
	if sealed != nil {
		seal = auditEntryToProto(*sealed)
	}
	return storedWI, seal, nil
}

func (s *ControlPlaneServer) dispatchServiceOrderIfApplicable(ctx context.Context, wi *v1.WorkItem) {
	input := s.State.serviceOrders[wi.Id]
	if input == nil || s.State.Temporal == nil {
		return
	}
	_ = s.State.Temporal.DispatchNow(ctx, dispatch.Envelope{
		DispatchKind: "service_order", TenantID: wi.TenantId, WorkflowID: wi.TemporalWorkflowId,
		TaskQueue: serviceorder.Queue, WorkflowName: serviceorder.Workflow, ServiceOrderInput: input,
	})
}

func (s *ControlPlaneServer) createWorkItemLockedWithValidation(ctx context.Context, caller CallerPrincipal, msg *v1.CreateWorkItemRequest) (*v1.WorkItem, error) {
	wi, rules, err := s.prepareWorkItem(ctx, postgres.SessionContext{}, caller, msg)
	if err != nil {
		return nil, err
	}
	root := rules.pins[msg.BlueprintId]
	wi.PinnedOverrideId, wi.PinnedOverrideVersion = root.OverrideID, root.OverrideVersion
	prefix := "INC"
	switch wi.Kind {
	case v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER:
		prefix = "ORD"
	case v1.WorkItemKind_WORK_ITEM_KIND_CHANGE:
		prefix = "CHG"
	case v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM:
		prefix = "PRB"
	}
	wi.DisplayKey = fmt.Sprintf("%s-%d", prefix, s.State.idCounter.Add(1))
	var order *serviceorder.Input
	if wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER {
		order, err = serviceorder.Accepted(wi, rules.plans)
		if err != nil {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		wi.TemporalWorkflowId = serviceorder.WorkflowID(wi.TenantId, wi.Id)
	}
	if err := s.State.syncWorkItemGrants(ctx, nil, wi); err != nil {
		return nil, err
	}
	if order != nil {
		s.State.serviceOrders[wi.Id] = order
	}
	s.State.addWorkItemLocked(wi)
	if len(rules.pins) > 0 {
		s.State.workItemPins[wi.Id] = rules.pins
	}
	s.State.emitDeltaLocked(wi.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, v1.DeltaKind_DELTA_KIND_UPSERT, wi)
	return wi, nil
}

func validateWorkDates(wi *v1.WorkItem) error {
	for _, ts := range []*timestamppb.Timestamp{wi.PlannedStartAt, wi.PlannedEndAt, wi.ActualStartAt, wi.ActualEndAt} {
		if ts != nil && !ts.IsValid() {
			return invalidWorkItem("invalid work item date")
		}
	}
	if wi.PlannedStartAt != nil && wi.PlannedEndAt != nil && wi.PlannedEndAt.AsTime().Before(wi.PlannedStartAt.AsTime()) {
		return invalidWorkItem("planned end must not precede the start")
	}
	if wi.ActualStartAt != nil && wi.ActualEndAt != nil && wi.ActualEndAt.AsTime().Before(wi.ActualStartAt.AsTime()) {
		return invalidWorkItem("actual end must not precede the start")
	}
	return nil
}

func (s *ControlPlaneServer) applyWorkItemEdit(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem, m *v1.UpdateWorkItemRequest) error {
	if m.ExpectedVersion < 1 {
		return invalidWorkItem("expected_version must be positive")
	}
	if m.ExpectedVersion != wi.Version {
		return connect.NewError(connect.CodeAborted, errors.New("work item version conflict"))
	}
	if m.Priority != nil && !validWorkPriority(*m.Priority) {
		return invalidWorkItem("priority must be between 1 and 5")
	}
	if m.Severity != nil && !validWorkSeverity(*m.Severity) {
		return invalidWorkItem("unknown severity")
	}
	var err error
	if m.ChangeType != nil || m.RiskLevel != nil {
		change, risk := wi.ChangeType, wi.RiskLevel
		if m.ChangeType != nil {
			change = *m.ChangeType
			if strings.TrimSpace(change) == "" {
				return invalidWorkItem("change_type cannot be empty")
			}
		}
		if m.RiskLevel != nil {
			risk = *m.RiskLevel
		}
		wi.ChangeType, wi.RiskLevel, err = normalizeChangeFields(wi.Kind, change, risk)
		if err != nil {
			return err
		}
	}
	if m.SubUnitId != nil {
		wi.SubUnitId, err = s.State.workItemUnit(ctx, sess, wi.TenantId, *m.SubUnitId)
		if err != nil {
			return err
		}
	}
	if m.AssignedTeamId != nil {
		wi.AssignedTeamId, err = s.State.workItemTeam(ctx, sess, wi.TenantId, *m.AssignedTeamId)
		if err != nil {
			return err
		}
	}
	if m.CustomFieldsJson != nil {
		wi.CustomFieldsJson, err = s.validateUpdatedWorkItemCustomFields(ctx, sess, wi, *m.CustomFieldsJson)
		if err != nil {
			return err
		}
	}
	if m.Title != nil {
		wi.Title = *m.Title
	}
	if m.DescriptionMd != nil {
		wi.DescriptionTokenizedMd = s.State.workItemText(ctx, sess, wi.TenantId, *m.DescriptionMd)
	}
	if m.Severity != nil {
		wi.Severity = *m.Severity
	}
	if m.Priority != nil {
		wi.Priority = *m.Priority
	}
	if m.Visibility != nil {
		wi.Visibility = *m.Visibility
	}
	if m.AssigneePseudonymId != nil {
		wi.AssigneePseudonymId = workItemActor(*m.AssigneePseudonymId)
	}
	if m.PrimaryResourceUri != nil {
		wi.PrimaryResourceUri = strings.TrimSpace(*m.PrimaryResourceUri)
	}
	if m.PlannedStartAt != nil {
		wi.PlannedStartAt = m.PlannedStartAt
	}
	if m.PlannedEndAt != nil {
		wi.PlannedEndAt = m.PlannedEndAt
	}
	if m.ActualStartAt != nil {
		wi.ActualStartAt = m.ActualStartAt
	}
	if m.ActualEndAt != nil {
		wi.ActualEndAt = m.ActualEndAt
	}
	if m.UpdateImpactedCfsUris {
		wi.ImpactedCfsUris = append([]string(nil), m.ReplaceImpactedCfsUris...)
	}
	wi.UpdatedAt = timestamppb.Now()
	if err := validateWorkDates(wi); err != nil {
		return err
	}
	if m.SlaPolicyId != nil {
		return s.State.changeTicketPolicy(ctx, sess, wi, strings.ToLower(strings.TrimSpace(*m.SlaPolicyId)))
	}
	return nil
}

func (s *ControlPlaneServer) editWorkItem(ctx context.Context, caller CallerPrincipal, sess postgres.SessionContext, wi *v1.WorkItem, m *v1.UpdateWorkItemRequest) (*v1.WorkItem, *v1.AuditSeal, error) {
	st := s.State
	tenantID := wi.TenantId
	if st.PGStore == nil {
		st.mu.Lock()
		defer st.mu.Unlock()
		if err := st.CheckPermissionLocked(caller, tenantID, PermManageWorkItemOps); err != nil {
			return nil, nil, err
		}
		current := st.workItems[wi.Id]
		if current == nil || !CanViewVisibility(caller, current.Visibility) {
			return nil, nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
		}
		wi = proto.Clone(current).(*v1.WorkItem)
	}
	oldVis := wi.Visibility
	before := workItemGrants(wi)
	if err := s.applyWorkItemEdit(ctx, sess, wi, m); err != nil {
		return nil, nil, err
	}
	const action = "work_item.updated"
	target := "openmsp://work_item/" + wi.DisplayKey
	audit := map[string]any{"version": wi.Version + 1}
	if st.PGStore != nil {
		input := st.BuildAuditInput(tenantID, caller, action, target, audit)
		updated, seal, err := s.saveWorkItemCAS(ctx, sess, caller, postgres.UpdateWorkItemCASInput{
			WorkItem: wi, ExpectedVersion: m.ExpectedVersion, PrevVisibility: &oldVis, AuditIn: &input,
		})
		if err != nil {
			return nil, nil, err
		}
		if err := st.syncWorkItemGrants(ctx, before, updated); err != nil {
			return nil, nil, err
		}
		return updated, seal, nil
	}
	if err := st.syncWorkItemGrants(ctx, before, wi); err != nil {
		return nil, nil, err
	}
	wi.Version++
	st.workItems[wi.Id] = wi
	delta := v1.DeltaKind_DELTA_KIND_UPSERT
	if oldVis != wi.Visibility {
		delta = v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE
	}
	st.emitDeltaLocked(tenantID, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, wi.Id, wi.Version, delta, wi)
	seal := st.appendAuditLocked(tenantID, caller, action, target, audit)
	return proto.Clone(wi).(*v1.WorkItem), seal, nil
}

// A receipt returns the original revision. A caller must still be able to
// read both that revision and the ticket as it exists today.
func runWorkItemCommand[Req interface {
	proto.Message
	GetIdempotencyKey() string
}, T any, P interface {
	*T
	proto.Message
	GetWorkItem() *v1.WorkItem
}](ctx context.Context, s *ControlPlaneServer, caller CallerPrincipal, tenantID, procedure string, req Req, current *v1.WorkItem, apply func(context.Context) (P, error)) (*connect.Response[T], error) {
	applied := false
	res, err := runIdempotent(ctx, s.State, caller, tenantID, procedure, req.GetIdempotencyKey(), req, func(ctx context.Context) (P, error) {
		applied = true
		return apply(ctx)
	})
	if err != nil || applied {
		return res, err
	}
	saved := P(res.Msg).GetWorkItem()
	if saved == nil || saved.TenantId != tenantID || (current != nil && current.Id != saved.Id) || !s.State.CanCallerViewWorkItem(ctx, caller, saved) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found"))
	}
	// Create has no ticket ID to authorize until the ledger returns it.
	if current == nil {
		if _, _, err := s.loadAuthorizedWorkItemContext(ctx, caller, tenantID, saved.Id, PermCreateTicketOrOrder, true, ""); err != nil {
			return nil, err
		}
	}
	return res, nil
}
