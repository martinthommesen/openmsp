package server

import (
	"context"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// The caller owns the command transaction. Save the new revision, resolve
// its pages, signal workflows and enqueue responder notifications together.
func (s *ControlPlaneServer) saveWorkItemCAS(ctx context.Context, sess postgres.SessionContext, caller CallerPrincipal, in postgres.UpdateWorkItemCASInput) (*v1.WorkItem, *v1.AuditSeal, error) {
	in.EmitWAL = true
	if in.TimelineEntry != nil && sla.IsTerminal(in.WorkItem.LifecycleState) {
		in.AutoResolvePagesActorID = caller.SubjectID
		in.BuildPageSignalJSON = resolutionSignal(in.WorkItem.TenantId, caller.SubjectID, resolutionReason(in.TimelineEntry))
	}
	item, pages, entry, err := s.State.PGStore.UpdateWorkItemCAS(ctx, sess, in)
	if err != nil {
		return nil, nil, mapStoreErrorToConnect(err)
	}
	if err := s.queueResolutions(ctx, sess, pages); err != nil {
		return nil, nil, err
	}
	if entry == nil {
		return item, nil, nil
	}
	return item, auditEntryToProto(*entry), nil
}

func resolutionReason(entry *v1.TimelineEntry) string {
	if entry.EntryType == "SWARM_BROADCAST" {
		return "swarm_resolved"
	}
	return "work_item_" + strings.ToLower(entry.ToLifecycleState)
}

func (s *ControlPlaneServer) autoResolveOnCallForTarget(ctx context.Context, caller CallerPrincipal, tenantID, workItemID, alarmID, reason string) error {
	if s.State.PGStore != nil {
		sess := s.State.tenantProjector(tenantID)
		sess.ActorRole, sess.ActorPseudonymID = caller.Role, caller.SubjectID
		pages, err := s.State.PGStore.AutoResolveIncidentPagesForTarget(ctx, sess, tenantID, workItemID, alarmID, caller.SubjectID, resolutionSignal(tenantID, caller.SubjectID, reason))
		if err != nil {
			return err
		}
		return s.queueResolutions(ctx, sess, pages)
	}
	s.State.mu.Lock()
	pages := s.State.resolvePagesLocked(caller, tenantID, workItemID, alarmID)
	s.State.mu.Unlock()
	return s.deliverResolutions(ctx, caller, pages, reason)
}

// Resolve while holding the target lock. A reopen may start a new page
// as soon as we release it, even before the previous signal is sent.
func (st *State) resolvePagesLocked(caller CallerPrincipal, tenantID, workItemID, alarmID string) []*v1.IncidentPage {
	now := timestamppb.Now()
	var pages []*v1.IncidentPage
	for _, pg := range st.incidentPages[tenantID] {
		if pg.Status != "TRIGGERED" && pg.Status != "ACKNOWLEDGED" && pg.Status != "EXHAUSTED" {
			continue
		}
		if (workItemID == "" || pg.WorkItemId != workItemID) && (alarmID == "" || pg.AlarmId != alarmID) {
			continue
		}
		if pg.AcknowledgedAt == nil {
			pg.AcknowledgedAt = now
			pg.AcknowledgedByPseudonymId = caller.SubjectID
		}
		pg.Status = "RESOLVED"
		st.setPageNotificationLocked(pg, "", nil)
		pg.ResolvedAt = now
		pg.UpdatedAt = now
		pages = append(pages, proto.CloneOf(pg))
	}
	return pages
}

func (s *ControlPlaneServer) deliverResolutions(ctx context.Context, caller CallerPrincipal, pages []*v1.IncidentPage, reason string) error {
	for _, pg := range pages {
		if s.State.Temporal != nil && pg.TemporalWorkflowId != "" {
			_ = s.State.Temporal.DispatchNow(ctx, pageSignal(pg.TenantId, pg.Id, pg.TemporalWorkflowId, caller.SubjectID, reason, true))
		}
	}
	return s.queueResolutions(ctx, postgres.SessionContext{}, pages)
}

func (s *ControlPlaneServer) queueResolutions(ctx context.Context, sess postgres.SessionContext, pages []*v1.IncidentPage) error {
	for _, pg := range pages {
		if err := s.queuePageStatus(ctx, sess, pg); err != nil {
			return err
		}
	}
	return nil
}
