package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/oncall"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func cloneEscalationSteps(steps []*v1.EscalationStep) []*v1.EscalationStep {
	if len(steps) == 0 {
		return nil
	}
	out := make([]*v1.EscalationStep, 0, len(steps))
	for _, st := range steps {
		if st != nil {
			out = append(out, proto.Clone(st).(*v1.EscalationStep))
		}
	}
	return out
}

// Prefer an exact ticket match if a standalone page also exists for the
// alarm. The alarm remains unique when it later acquires a ticket.
func (s *State) activePageLocked(request *v1.IncidentPage) *v1.IncidentPage {
	if request.WorkItemId == "" && request.AlarmId == "" {
		return nil
	}
	var byAlarm *v1.IncidentPage
	for _, page := range s.incidentPages[request.TenantId] {
		if page.EscalationPolicyId != request.EscalationPolicyId || (page.Status != "TRIGGERED" && page.Status != "ACKNOWLEDGED") {
			continue
		}
		if request.WorkItemId != "" && page.WorkItemId == request.WorkItemId {
			return proto.CloneOf(page)
		}
		if request.AlarmId != "" && page.AlarmId == request.AlarmId {
			byAlarm = page
		}
	}
	return proto.CloneOf(byAlarm)
}

func (s *ControlPlaneServer) triggerIncidentPageInternal(
	ctx context.Context,
	caller CallerPrincipal,
	tenantID string,
	pol *v1.EscalationPolicy,
	expectedTeam int64,
	workItemID string,
	alarmID string,
	visibility v1.VisibilityTier,
	summary string,
	triggerReason string,
) (*v1.IncidentPage, *v1.AuditSeal, error) {
	if pol == nil {
		return nil, nil, errors.New("escalation policy is required")
	}
	if pol.ArchivedAt != nil {
		return nil, nil, postgres.ErrPolicyArchived
	}
	now := time.Now().UTC()
	var sess postgres.SessionContext
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		sess = postgres.SessionContext{
			ScopeMode:           "system_projector",
			ActorRole:           caller.Role,
			ProviderID:          provID,
			ActorPseudonymID:    caller.SubjectID,
			AuthorizedTenantIDs: []string{tenantID},
			WriteTenantID:       tenantID,
		}
	}

	var firstStep *v1.EscalationStep
	firstStepNum := int32(1)
	if len(pol.Steps) > 0 {
		firstStep = pol.Steps[0]
		if firstStep.StepNumber > 0 {
			firstStepNum = firstStep.StepNumber
		}
	}
	responderID, err := s.resolveStepResponderInternal(ctx, sess, tenantID, pol.TeamId, firstStep, now)
	if err != nil {
		return nil, nil, err
	}

	pageID := id.NewV7()
	wfID := temporal.OnCallEscalationWorkflowID(tenantID, pageID)
	cleanSummary := strings.TrimSpace(summary)
	if cleanSummary == "" {
		cleanSummary = "High-priority OpenMSP operational page"
	}
	cleanReason := strings.TrimSpace(triggerReason)
	if cleanReason == "" {
		cleanReason = "manual_trigger"
	}

	pinnedPolicyVer := pol.Version
	if pinnedPolicyVer <= 0 {
		pinnedPolicyVer = 1
	}

	page := &v1.IncidentPage{
		Id:                          pageID,
		TenantId:                    tenantID,
		WorkItemId:                  strings.TrimSpace(workItemID),
		AlarmId:                     strings.TrimSpace(alarmID),
		EscalationPolicyId:          pol.Id,
		TeamId:                      pol.TeamId,
		Status:                      "TRIGGERED",
		CurrentStep:                 firstStepNum,
		CurrentCycle:                0,
		PinnedPolicyVersion:         pinnedPolicyVer,
		CurrentResponderPseudonymId: responderID,
		TemporalWorkflowId:          wfID,
		Summary:                     cleanSummary,
		TriggerReason:               cleanReason,
		Visibility:                  visibility,
		TriggeredAt:                 timestamppb.New(now),
		UpdatedAt:                   timestamppb.New(now),
	}

	initialOpID := buildOnCallOperationID(page.Id, 0, firstStepNum, false)
	initialNotif, teamVersion, err := s.notificationForPage(ctx, sess, page, "triggered", initialOpID, now)
	if err != nil {
		return nil, nil, err
	}
	if expectedTeam > 0 && teamVersion != expectedTeam {
		return nil, nil, postgres.ErrVersionConflict
	}
	page.DeliveryStatus = "SKIPPED"
	if initialNotif != nil {
		page.DeliveryStatus = "SAVED_QUEUED"
	}
	wfEnv := onCallDispatch(page, pol)

	auditPayload := map[string]any{
		"policy_id":             pol.Id,
		"pinned_policy_version": pinnedPolicyVer,
		"team_version":          teamVersion,
		"team_id":               pol.TeamId,
		"work_item_id":          page.WorkItemId,
		"alarm_id":              page.AlarmId,
		"responder":             page.CurrentResponderPseudonymId,
		"step":                  page.CurrentStep,
		"cycle":                 page.CurrentCycle,
		"reason":                page.TriggerReason,
		"visibility":            page.Visibility.String(),
	}

	var seal *v1.AuditSeal
	if s.State.PGStore != nil {
		walBytes, err := json.Marshal(wfEnv)
		if err != nil {
			return nil, nil, err
		}
		auditIn := s.State.BuildAuditInput(tenantID, caller, "oncall.page_triggered", "openmsp://incident_page/"+page.Id, auditPayload)
		stored, deduped, sealedEntry, uErr := s.State.PGStore.TriggerIncidentPageAtomicWithNotification(ctx, sess, page, teamVersion, walBytes, initialNotif, &auditIn)
		if uErr != nil {
			return nil, nil, uErr
		}
		if deduped {
			return stored, nil, nil
		}
		page = stored
		if sealedEntry != nil {
			seal = auditEntryToProto(*sealedEntry)
		}
	} else {
		s.State.mu.Lock()
		// Policy and responder resolution can outlive a ticket transition or
		// recovery. Recheck the target under the lock that inserts the page.
		target, targetErr := s.State.pagingTargetLocked(tenantID, page.WorkItemId, page.AlarmId)
		if targetErr != nil || !target.active() || target.visibility() != page.Visibility {
			s.State.mu.Unlock()
			return nil, nil, errInactiveTarget
		}
		if s.State.findTeamLocked(tenantID, pol.TeamId).GetVersion() != teamVersion || !slices.ContainsFunc(s.State.escalationPolicies[tenantID], func(current *v1.EscalationPolicy) bool {
			return current.Id == pol.Id && current.ArchivedAt == nil && current.Version == pol.Version
		}) {
			s.State.mu.Unlock()
			return nil, nil, postgres.ErrVersionConflict
		}
		if existing := s.State.activePageLocked(page); existing != nil {
			s.State.mu.Unlock()
			return existing, nil, nil
		}
		seal, err = s.State.AppendAuditContext(ctx, sess, tenantID, caller, "oncall.page_triggered", "openmsp://incident_page/"+page.Id, auditPayload)
		if err != nil {
			s.State.mu.Unlock()
			return nil, nil, err
		}
		stored := proto.CloneOf(page)
		s.State.incidentPages[tenantID] = append([]*v1.IncidentPage{stored}, s.State.incidentPages[tenantID]...)
		if s.State.incidentPagePinnedSteps == nil {
			s.State.incidentPagePinnedSteps = make(map[string][]*v1.EscalationStep)
		}
		s.State.incidentPagePinnedSteps[page.Id] = cloneEscalationSteps(pol.Steps)
		s.State.setPageNotificationLocked(stored, initialOpID, initialNotif)
		s.State.mu.Unlock()
	}

	if s.State.PGStore == nil && s.State.Temporal != nil {
		_ = s.State.Temporal.DispatchNow(ctx, wfEnv)
	}

	if initialNotif != nil && s.State.PGStore == nil {
		page, err = s.deliverPageOperation(ctx, page, initialOpID)
		if err != nil {
			return nil, nil, err
		}
	}
	return page, seal, nil
}

func (s *ControlPlaneServer) TriggerIncidentPage(ctx context.Context, req *connect.Request[v1.TriggerIncidentPageRequest]) (*connect.Response[v1.TriggerIncidentPageResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.operatorCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	if m.ExpectedTeamVersion <= 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("review the paging destination and supply the current team version"))
	}
	polID, err := reviewedResourceID(&m.EscalationPolicyId, m.ExpectedPolicyVersion)
	if err != nil {
		return nil, err
	}
	tenantID, caller := scope.tenant, scope.caller
	workItemID := strings.ToLower(strings.TrimSpace(m.WorkItemId))
	alarmID := strings.ToLower(strings.TrimSpace(m.AlarmId))
	if workItemID != "" && !id.IsUUID(workItemID) || alarmID != "" && !id.IsUUID(alarmID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("work item and alarm IDs must be UUIDs"))
	}
	// Look up the reviewed policy inside the command. A retry of a committed
	// trigger must still work after a subsequent policy edit or retirement.
	resp, err := runIdempotent(ctx, s.State, caller, tenantID, "TriggerIncidentPage", req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.TriggerIncidentPageResponse, error) {
		target, err := st.pagingTarget(ctx, scope.session, tenantID, workItemID, alarmID)
		if err != nil {
			return nil, err
		}
		if !CanViewVisibility(caller, target.visibility()) {
			return nil, pgx.ErrNoRows
		}
		if !target.active() {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errInactiveTarget)
		}
		var pol *v1.EscalationPolicy
		if st.PGStore != nil {
			pol, err = st.PGStore.GetEscalationPolicy(ctx, scope.session, tenantID, polID)
			if err != nil {
				return nil, err
			}
		} else {
			st.mu.RLock()
			for _, p := range st.escalationPolicies[tenantID] {
				if p.Id == polID {
					pol = proto.CloneOf(p)
					break
				}
			}
			st.mu.RUnlock()
		}
		if pol == nil {
			return nil, pgx.ErrNoRows
		}
		if pol.ArchivedAt != nil {
			return nil, postgres.ErrPolicyArchived
		}
		if pol.Version != m.ExpectedPolicyVersion {
			return nil, postgres.ErrVersionConflict
		}
		page, seal, tErr := s.triggerIncidentPageInternal(
			ctx,
			caller,
			tenantID,
			pol,
			m.ExpectedTeamVersion,
			workItemID,
			alarmID,
			target.visibility(),
			req.Msg.Summary,
			firstNonEmptyString(req.Msg.TriggerReason, "manual_trigger"),
		)
		if errors.Is(tErr, errInactiveTarget) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, tErr)
		}
		if tErr != nil {
			return nil, tErr
		}
		return &v1.TriggerIncidentPageResponse{Page: page, AuditSeal: seal}, nil
	})
	if err != nil {
		return nil, err
	}
	page := resp.Msg.Page
	if !CanViewVisibility(caller, page.GetVisibility()) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("page not found"))
	}
	if s.State.PGStore == nil {
		return resp, nil
	}
	if page.DeliveryStatus == "SAVED_QUEUED" {
		// The command and outbox are committed before contacting the receiver.
		op := buildOnCallOperationID(page.Id, page.CurrentCycle, page.CurrentStep, false)
		snapshot, err := s.State.PGStore.GetIncidentPageWithSnapshot(ctx, s.State.pagingSession(page.TenantId), page.TenantId, page.Id)
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, err)
		}
		page = snapshot.Page
		if snapshot.LastOperationID == op && page.DeliveryStatus == "SAVED_QUEUED" {
			page, err = s.deliverPageOperation(ctx, page, op)
		}
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, err)
		}
		resp.Msg.Page = page
	}
	return resp, nil
}

func (s *ControlPlaneServer) AcknowledgeIncidentPage(ctx context.Context, req *connect.Request[v1.AcknowledgeIncidentPageRequest]) (*connect.Response[v1.AcknowledgeIncidentPageResponse], error) {
	scope, err := s.State.operatorCommandScope(ctx, req.Header(), req.Msg.TenantId, req.Msg.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	tenantID, caller := scope.tenant, scope.caller
	pageID := strings.ToLower(strings.TrimSpace(req.Msg.PageId))
	if !id.IsUUID(pageID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a page UUID is required"))
	}
	resp, err := runIdempotent(ctx, s.State, caller, tenantID, "AcknowledgeIncidentPage", req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.AcknowledgeIncidentPageResponse, error) {
		note := strings.TrimSpace(req.Msg.Note)
		action := "oncall.page_acknowledged"
		targetStatus := "ACKNOWLEDGED"
		if req.Msg.Resolve {
			action = "oncall.page_resolved"
			targetStatus = "RESOLVED"
		}

		buildAckEnvelope := func(wfID string) dispatch.Envelope {
			return dispatch.Envelope{
				DispatchKind: "signal_oncall_ack",
				TenantID:     tenantID,
				WorkflowID:   wfID,
				SignalName:   temporal.SignalOnCallAck,
				OnCallAckSignal: &dispatch.OnCallAckSignalPayload{
					TenantID:            tenantID,
					PageID:              pageID,
					AcknowledgedBySubID: caller.SubjectID,
					Resolved:            req.Msg.Resolve,
					Note:                note,
				},
			}
		}

		var updated *v1.IncidentPage
		var seal *v1.AuditSeal
		sess := scope.session
		target := "openmsp://incident_page/" + pageID
		payload := map[string]any{"status": targetStatus, "note": note}
		if s.State.PGStore != nil {
			// Return a terminal or already acknowledged page without sending another signal.
			cur, gErr := s.State.PGStore.GetIncidentPage(ctx, sess, tenantID, pageID)
			if gErr != nil {
				if errors.Is(gErr, pgx.ErrNoRows) {
					return nil, connect.NewError(connect.CodeNotFound, errors.New("incident page not found"))
				}
				return nil, mapStoreErrorToConnect(gErr)
			}
			if !CanViewVisibility(caller, cur.Visibility) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("incident page not found"))
			}
			if !oncall.CanRespond(cur.Status, req.Msg.Resolve) {
				return &v1.AcknowledgeIncidentPageResponse{Page: cur}, nil
			}

			auditIn := s.State.BuildAuditInput(tenantID, caller, action, target, payload)
			var sealedEntry *audit.Entry
			var uErr error
			updated, sealedEntry, uErr = s.State.PGStore.AcknowledgeIncidentPageAtomic(
				ctx,
				sess,
				tenantID,
				pageID,
				caller.SubjectID,
				req.Msg.Resolve,
				caller.IsMSP(),
				func(wfID string) []byte {
					b, _ := json.Marshal(buildAckEnvelope(wfID))
					return b
				},
				&auditIn,
			)
			if uErr != nil {
				if errors.Is(uErr, pgx.ErrNoRows) {
					return nil, connect.NewError(connect.CodeNotFound, errors.New("incident page not found"))
				}
				return nil, mapStoreErrorToConnect(uErr)
			}
			// Another acknowledgement can have committed after our read.
			if sealedEntry == nil {
				return &v1.AcknowledgeIncidentPageResponse{Page: updated}, nil
			}
			seal = auditEntryToProto(*sealedEntry)
		} else {
			s.State.mu.Lock()
			pg := s.State.pageLocked(tenantID, pageID)
			if pg == nil || !CanViewVisibility(caller, pg.Visibility) {
				s.State.mu.Unlock()
				return nil, pgx.ErrNoRows
			}
			if !oncall.CanRespond(pg.Status, req.Msg.Resolve) {
				unchanged := proto.CloneOf(pg)
				s.State.mu.Unlock()
				return &v1.AcknowledgeIncidentPageResponse{Page: unchanged}, nil
			}
			var auditErr error
			seal, auditErr = s.State.AppendAuditContext(ctx, sess, tenantID, caller, action, target, payload)
			if auditErr != nil {
				s.State.mu.Unlock()
				return nil, auditErr
			}
			now := timestamppb.Now()
			if pg.AcknowledgedAt == nil {
				pg.AcknowledgedAt = now
				pg.AcknowledgedByPseudonymId = caller.SubjectID
			}
			if req.Msg.Resolve {
				pg.ResolvedAt = now
			}
			pg.Status = targetStatus
			s.State.setPageNotificationLocked(pg, "", nil)
			pg.UpdatedAt = now
			updated = proto.CloneOf(pg)
			s.State.mu.Unlock()
		}

		if s.State.PGStore == nil && s.State.Temporal != nil && updated.TemporalWorkflowId != "" {
			_ = s.State.Temporal.DispatchNow(ctx, buildAckEnvelope(updated.TemporalWorkflowId))
		}

		if err := s.queuePageStatus(ctx, sess, updated); err != nil {
			return nil, err
		}
		return &v1.AcknowledgeIncidentPageResponse{Page: updated, AuditSeal: seal}, nil
	})
	if err != nil {
		return nil, err
	}
	if !CanViewVisibility(caller, resp.Msg.Page.GetVisibility()) {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("incident page not found"))
	}
	return resp, nil
}

func (s *ControlPlaneServer) ListIncidentPages(ctx context.Context, req *connect.Request[v1.ListIncidentPagesRequest]) (*connect.Response[v1.ListIncidentPagesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false); err != nil {
		return nil, err
	}
	statusFilter := strings.ToUpper(strings.TrimSpace(req.Msg.StatusFilter))
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		list, lErr := s.State.PGStore.ListIncidentPages(ctx, sess, tenantID, statusFilter)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		filtered := make([]*v1.IncidentPage, 0, len(list))
		for _, pg := range list {
			if CanViewVisibility(caller, pg.Visibility) {
				filtered = append(filtered, pg)
			}
		}
		return connect.NewResponse(&v1.ListIncidentPagesResponse{Pages: filtered}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.IncidentPage
	for _, pg := range s.State.incidentPages[tenantID] {
		if !CanViewVisibility(caller, pg.Visibility) {
			continue
		}
		if statusFilter != "" && strings.ToUpper(pg.Status) != statusFilter {
			continue
		}
		out = append(out, proto.Clone(pg).(*v1.IncidentPage))
	}
	return connect.NewResponse(&v1.ListIncidentPagesResponse{Pages: out}), nil
}

func selectPinnedStep(steps []*v1.EscalationStep, stepNum int32) *v1.EscalationStep {
	for _, st := range steps {
		if st != nil && st.StepNumber == stepNum {
			return st
		}
	}
	return nil
}

func (s *State) pageSnapshot(ctx context.Context, sess postgres.SessionContext, tenant, pageID string) (*postgres.IncidentPageWithSnapshot, error) {
	if s.PGStore != nil {
		return s.PGStore.GetIncidentPageWithSnapshot(ctx, sess, tenant, pageID)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	page := s.pageLocked(tenant, pageID)
	if page == nil {
		return nil, pgx.ErrNoRows
	}
	return &postgres.IncidentPageWithSnapshot{
		Page:            proto.Clone(page).(*v1.IncidentPage),
		PinnedSteps:     cloneEscalationSteps(s.incidentPagePinnedSteps[pageID]),
		LastOperationID: s.incidentPageLastOpID[pageID],
	}, nil
}

func (s *State) advancePage(ctx context.Context, sess postgres.SessionContext, in postgres.AdvanceIncidentPageStepInput, caller CallerPrincipal, action string, payload map[string]any) (postgres.AdvanceIncidentPageStepResult, error) {
	target := "openmsp://incident_page/" + in.PageID
	if s.PGStore != nil {
		audit := s.BuildAuditInput(in.TenantID, caller, action, target, payload)
		in.AuditIn = &audit
		result, err := s.PGStore.AdvanceIncidentPageStepCAS(ctx, sess, in)
		if err != nil {
			return postgres.AdvanceIncidentPageStepResult{}, err
		}
		return *result, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	page := s.pageLocked(in.TenantID, in.PageID)
	if page == nil {
		return postgres.AdvanceIncidentPageStepResult{}, pgx.ErrNoRows
	}
	res, err := in.Classify(page, s.incidentPageLastOpID[in.PageID])
	if err == nil && !res.AlreadyTerminal && !res.Duplicate {
		if in.Exhausted {
			page.Status = "EXHAUSTED"
		}
		page.CurrentCycle, page.CurrentStep = in.CycleIndex, in.NextStep
		page.CurrentResponderPseudonymId = in.NextResponderID
		page.UpdatedAt = timestamppb.Now()
		s.setPageNotificationLocked(page, in.OperationID, in.Notification)
		s.appendAuditLocked(in.TenantID, caller, action, target, payload)
	}
	res.Page = proto.Clone(page).(*v1.IncidentPage)
	return res, err
}

func (s *ControlPlaneServer) handleInternalAdvanceOnCallStep(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
		return
	}
	var req struct {
		TenantID            string `json:"tenant_id"`
		PageID              string `json:"page_id"`
		StepNumber          int32  `json:"step_number"`
		CycleIndex          int32  `json:"cycle_index"`
		OperationID         string `json:"operation_id"`
		Exhausted           bool   `json:"exhausted"`
		PinnedPolicyVersion int64  `json:"pinned_policy_version"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<18)).Decode(&req); err != nil {
		writeTMFError(w, http.StatusBadRequest, "400", "invalid JSON request")
		return
	}
	caller, tenant, code, authErr := s.authenticateInternalWorker(r, req.TenantID)
	if authErr != nil {
		writeTMFError(w, code, fmt.Sprint(code), authErr.Error())
		return
	}
	if !id.IsUUID(req.PageID) || req.CycleIndex < 0 || req.StepNumber <= 0 {
		writeTMFError(w, http.StatusBadRequest, "400", "invalid page, cycle or step")
		return
	}
	ctx := r.Context()
	sess := s.State.pagingSession(tenant)
	sess.ActorRole, sess.ActorPseudonymID = caller.Role, caller.SubjectID
	snap, err := s.State.pageSnapshot(ctx, sess, tenant, req.PageID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeTMFError(w, http.StatusNotFound, "404", "incident page not found")
		return
	}
	if err != nil {
		writeTMFError(w, http.StatusServiceUnavailable, "503", "cannot load page")
		return
	}
	page := snap.Page
	op := buildOnCallOperationID(page.Id, req.CycleIndex, req.StepNumber, req.Exhausted)
	step := selectPinnedStep(snap.PinnedSteps, req.StepNumber)
	if req.OperationID != op || req.PinnedPolicyVersion != page.PinnedPolicyVersion || step == nil {
		writeTMFError(w, http.StatusConflict, "409", "operation does not match the pinned escalation policy")
		return
	}
	in := postgres.AdvanceIncidentPageStepInput{
		TenantID: tenant, PageID: page.Id, CycleIndex: req.CycleIndex,
		NextStep: req.StepNumber, OperationID: op, Exhausted: req.Exhausted,
	}
	// Replays use the persisted receiver, responder and event. A roster or
	// policy edit cannot retarget an already queued operation.
	result, err := in.Classify(page, snap.LastOperationID)
	if err == nil && !result.Duplicate && !result.AlreadyTerminal {
		at := time.Now().UTC()
		preview := proto.Clone(page).(*v1.IncidentPage)
		preview.CurrentCycle, preview.CurrentStep = req.CycleIndex, req.StepNumber
		event := "escalated"
		if req.Exhausted {
			event, preview.Status = "exhausted", "EXHAUSTED"
		} else {
			preview.CurrentResponderPseudonymId, err = s.resolveStepResponderInternal(ctx, sess, tenant, page.TeamId, step, at)
			if err != nil {
				writeTMFError(w, http.StatusServiceUnavailable, "503", "unable to resolve the scheduled responder")
				return
			}
		}
		in.NextResponderID = preview.CurrentResponderPseudonymId
		in.Notification, _, err = s.notificationForPage(ctx, sess, preview, event, op, at)
		if err == nil {
			result, err = s.State.advancePage(ctx, sess, in, caller, "oncall.page_"+event, map[string]any{
				"status": preview.Status, "step": req.StepNumber, "responder": in.NextResponderID,
				"cycle": req.CycleIndex, "operation_id": op,
			})
		}
	}
	if errors.Is(err, postgres.ErrStaleEscalationStep) || errors.Is(err, postgres.ErrVersionConflict) {
		writeTMFError(w, http.StatusConflict, "409", "stale page transition")
		return
	}
	if err != nil {
		writeTMFError(w, http.StatusServiceUnavailable, "503", "unable to persist escalation")
		return
	}
	page = result.Page
	if page.Status != "ACKNOWLEDGED" && page.Status != "RESOLVED" && page.DeliveryStatus != "SKIPPED" {
		page, err = s.deliverPageOperation(ctx, page, op)
		if err != nil {
			writeTMFError(w, http.StatusServiceUnavailable, "503", "unable to confirm delivery")
			return
		}
	}
	stopped := page.Status == "ACKNOWLEDGED" || page.Status == "RESOLVED"
	if !stopped && (page.CurrentCycle != req.CycleIndex || page.CurrentStep != req.StepNumber || (page.Status == "EXHAUSTED") != req.Exhausted) {
		writeTMFError(w, http.StatusConflict, "409", "page advanced during dispatch")
		return
	}
	pending := !stopped && page.DeliveryStatus != "DELIVERED" && page.DeliveryStatus != "SKIPPED"
	httpStatus := http.StatusOK
	if pending {
		httpStatus = http.StatusServiceUnavailable
	}
	writeTMFJSON(w, httpStatus, map[string]any{
		"operation_id": op, "status": page.Status, "delivery_status": page.DeliveryStatus,
		"delivery_failed": pending, "current_step": page.CurrentStep, "current_cycle": page.CurrentCycle,
		"already_terminal": stopped || (result.AlreadyTerminal && !pending),
		"duplicate":        result.Duplicate, "deduplicated": result.Duplicate,
	})
}

func (s *ControlPlaneServer) autoResolveOnCallForTarget(
	ctx context.Context,
	caller CallerPrincipal,
	tenantID string,
	workItemID string,
	alarmID string,
	reason string,
) error {
	if s == nil || s.State == nil || tenantID == "" || (strings.TrimSpace(workItemID) == "" && strings.TrimSpace(alarmID) == "") {
		return nil
	}
	buildSigEnv := func(pageID, wfID string) dispatch.Envelope {
		return dispatch.Envelope{
			DispatchKind: "signal_oncall_ack",
			TenantID:     tenantID,
			WorkflowID:   wfID,
			SignalName:   temporal.SignalOnCallAck,
			OnCallAckSignal: &dispatch.OnCallAckSignalPayload{
				TenantID:            tenantID,
				PageID:              pageID,
				AcknowledgedBySubID: caller.SubjectID,
				Resolved:            true,
				Note:                reason,
			},
		}
	}

	var resolvedPages []*v1.IncidentPage
	var sess postgres.SessionContext
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		sess = postgres.SessionContext{
			ScopeMode:           "system_projector",
			ActorRole:           caller.Role,
			ProviderID:          provID,
			ActorPseudonymID:    caller.SubjectID,
			AuthorizedTenantIDs: []string{tenantID},
			WriteTenantID:       tenantID,
		}
		var err error
		resolvedPages, err = s.State.PGStore.AutoResolveIncidentPagesForTarget(
			ctx,
			sess,
			tenantID,
			workItemID,
			alarmID,
			caller.SubjectID,
			func(pageID, wfID string) []byte {
				b, _ := json.Marshal(buildSigEnv(pageID, wfID))
				return b
			},
		)
		if err != nil {
			return err
		}
	} else {
		now := timestamppb.Now()
		s.State.mu.Lock()
		for _, pg := range s.State.incidentPages[tenantID] {
			if pg.Status != "TRIGGERED" && pg.Status != "ACKNOWLEDGED" && pg.Status != "EXHAUSTED" {
				continue
			}
			matched := (workItemID != "" && pg.WorkItemId == workItemID) || (alarmID != "" && pg.AlarmId == alarmID)
			if !matched {
				continue
			}
			if pg.AcknowledgedAt == nil {
				pg.AcknowledgedAt = now
				pg.AcknowledgedByPseudonymId = caller.SubjectID
			}
			pg.Status = "RESOLVED"
			s.State.setPageNotificationLocked(pg, "", nil)
			pg.ResolvedAt = now
			pg.UpdatedAt = now
			resolvedPages = append(resolvedPages, proto.Clone(pg).(*v1.IncidentPage))
		}
		s.State.mu.Unlock()
	}

	for _, pg := range resolvedPages {
		if s.State.PGStore == nil && s.State.Temporal != nil && pg.TemporalWorkflowId != "" {
			_ = s.State.Temporal.DispatchNow(ctx, buildSigEnv(pg.Id, pg.TemporalWorkflowId))
		}
		if err := s.queuePageStatus(ctx, sess, pg); err != nil {
			return err
		}
	}
	return nil
}

// ActiveOpenIncidentPagesCount returns the count of non-resolved (`TRIGGERED` or `ACKNOWLEDGED`)
// incident pages across all active tenants for internal `:9090/metrics` Prometheus export.
func (s *State) ActiveOpenIncidentPagesCount(ctx context.Context) int64 {
	if s == nil {
		return 0
	}
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		cnt, err := s.PGStore.CountActiveIncidentPagesGlobal(ctx, postgres.SessionContext{
			ScopeMode:  "system_projector",
			ProviderID: provID,
		})
		if err != nil {
			return 0
		}
		return cnt
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var total int64
	for _, list := range s.incidentPages {
		for _, p := range list {
			if p.Status == "TRIGGERED" || p.Status == "ACKNOWLEDGED" {
				total++
			}
		}
	}
	return total
}
