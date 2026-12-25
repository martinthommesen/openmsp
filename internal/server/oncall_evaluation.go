package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

func (s *ControlPlaneServer) autoTriggerOnCallForWorkItem(ctx context.Context, caller CallerPrincipal, wi *v1.WorkItem) error {
	if wi == nil || wi.Kind != v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET || wi.Priority <= 0 || sla.IsTerminal(wi.LifecycleState) {
		return nil
	}
	return s.State.submitDelivery(ctx, wi.TenantId, commandDelivery{Action: "evaluate_page", Actor: caller.SubjectID, Role: caller.Role, Ticket: wi.Id})
}

func alarmPagePriority(alarm *v1.Alarm) int32 {
	if alarm == nil || alarm.SuppressedByMaintId != "" || alarm.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
		return 0
	}
	switch alarm.PerceivedSeverity {
	case v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL:
		return 1
	case v1.SeverityLevel_SEVERITY_LEVEL_MAJOR:
		return 2
	default:
		return 0
	}
}

// An existing fingerprint can become actionable when a window ends, a lost
// ticket link is repaired or the alarm crosses a paging threshold.
func (s *ControlPlaneServer) autoTriggerOnCallForAlarm(ctx context.Context, caller CallerPrincipal, previous, alarm *v1.Alarm) error {
	before, after := alarmPagePriority(previous), alarmPagePriority(alarm)
	if after == 0 || (before > 0 && before <= after && previous.WorkItemId == alarm.WorkItemId) {
		return nil
	}
	return s.State.submitDelivery(ctx, alarm.TenantId, commandDelivery{Action: "evaluate_page", Actor: caller.SubjectID, Role: caller.Role, Alarm: alarm.Id, Ticket: alarm.WorkItemId})
}

func slaPageRequest(event sla.Escalation) commandDelivery {
	return commandDelivery{Action: "evaluate_page", Actor: id.CanonicalOrV5("actor", "system-sla-monitor"), Role: "msp_operator", Ticket: event.WorkItemID, SLA: &event}
}

func pagesOnSLA(event sla.Escalation) bool {
	return event.ThresholdKind == "warned_90" || event.ThresholdKind == "breached"
}

func encodeSLAPage(event sla.Escalation) ([]byte, error) {
	if !pagesOnSLA(event) {
		return nil, nil
	}
	return json.Marshal(slaPageRequest(event))
}

func (s *State) autoTriggerOnCallForSLAEvents(ctx context.Context, events []sla.Escalation) error {
	var result error
	for _, event := range events {
		if pagesOnSLA(event) {
			result = errors.Join(result, s.submitDelivery(ctx, event.TenantID, slaPageRequest(event)))
		}
	}
	return result
}

type pagingTarget struct {
	ticket *v1.WorkItem
	alarm  *v1.Alarm
}

var errInactiveTarget = errors.New("a page requires an open ticket and an active alarm when specified")

func (p pagingTarget) active() bool {
	return (p.ticket == nil || !sla.IsTerminal(p.ticket.LifecycleState)) &&
		(p.alarm == nil || p.alarm.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED)
}

func (p pagingTarget) visibility() v1.VisibilityTier {
	if p.ticket.GetVisibility() == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		return v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
	}
	return p.ticket.Visibility
}

func (s *State) pagingTargetLocked(tenant, ticketID, alarmID string) (pagingTarget, error) {
	var p pagingTarget
	if ticketID != "" {
		p.ticket = s.workItems[ticketID]
		if p.ticket == nil || p.ticket.TenantId != tenant {
			return pagingTarget{}, pgx.ErrNoRows
		}
	}
	if alarmID != "" {
		p.alarm = s.alarms[alarmID]
		if p.alarm == nil || p.alarm.TenantId != tenant || p.alarm.WorkItemId != ticketID {
			return pagingTarget{}, pgx.ErrNoRows
		}
	}
	return p, nil
}

func (s *State) pagingTarget(ctx context.Context, sess postgres.SessionContext, tenant, ticketID, alarmID string) (pagingTarget, error) {
	if s.PGStore != nil {
		wi, al, err := s.PGStore.LockPagingTargets(ctx, sess, tenant, ticketID, alarmID)
		return pagingTarget{wi, al}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	target, err := s.pagingTargetLocked(tenant, ticketID, alarmID)
	if err != nil {
		return pagingTarget{}, err
	}
	return pagingTarget{proto.CloneOf(target.ticket), proto.CloneOf(target.alarm)}, nil
}

// A page decision is acknowledged in the same transaction as the page,
// audit entry, workflow start and notification. Reload the source under
// a lock so a delayed retry cannot page a ticket that was already closed.
func (s *State) evaluatePage(ctx context.Context, tenant string, d commandDelivery) error {
	target, err := s.pagingTarget(ctx, s.tenantProjector(tenant), tenant, d.Ticket, d.Alarm)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !target.active() {
		return nil
	}
	wi, alarm := target.ticket, target.alarm
	var policies []*v1.EscalationPolicy
	priority := wi.GetPriority()
	summary, reason := "", ""
	switch {
	case d.Alarm != "":
		priority = alarmPagePriority(alarm)
		if priority == 0 {
			return nil
		}
		summary = fmt.Sprintf("[Alarm %s] %s (%s)", alarm.PerceivedSeverity.String(), alarm.SpecificProblem, alarm.AffectedResourceUri)
		reason = "auto_critical_alarm"
		if priority == 2 {
			reason = "auto_major_alarm"
		}
	case d.SLA != nil:
		ev := d.SLA
		summary = fmt.Sprintf("[SLA %s] %s (%s %ds/%ds)", strings.ToUpper(ev.ThresholdKind), ev.DisplayKey, ev.MetricKind, ev.ActiveSecs, ev.TargetSecs)
		reason = "sla_" + ev.ThresholdKind
	default:
		if wi == nil || wi.Kind != v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET || priority <= 0 {
			return nil
		}
		summary = fmt.Sprintf("[P%d %s] %s", priority, wi.DisplayKey, wi.Title)
		reason = fmt.Sprintf("auto_priority_p%d", priority)
	}
	if s.PGStore != nil {
		policies, err = s.PGStore.ListEscalationPolicies(ctx, s.tenantProjector(tenant), tenant, "")
		if err != nil {
			return err
		}
	} else {
		s.mu.RLock()
		for _, pol := range s.escalationPolicies[tenant] {
			if pol != nil && pol.ArchivedAt == nil {
				policies = append(policies, proto.Clone(pol).(*v1.EscalationPolicy))
			}
		}
		s.mu.RUnlock()
	}
	// Automatic events select one policy. Apply the same name order on both
	// stores, independent of SQL collation, insertion order and policy edits.
	team := wi.GetAssignedTeamId()
	var selected *v1.EscalationPolicy
	for _, pol := range policies {
		if pol == nil || pol.ArchivedAt != nil || team != "" && pol.TeamId != team {
			continue
		}
		if d.SLA != nil && !pol.TriggerOnSlaWarning || d.SLA == nil && priority > pol.AutoTriggerMaxPriority {
			continue
		}
		if selected == nil || pol.Name < selected.Name {
			selected = pol
		}
	}
	if selected == nil {
		return nil
	}
	cp := &ControlPlaneServer{State: s}
	_, err = cp.triggerIncidentPageInternal(ctx, CallerPrincipal{SubjectID: d.Actor, Role: d.Role}, tenant, selected, 0, d.Ticket, d.Alarm, target.visibility(), summary, reason)
	if errors.Is(err, errInactiveTarget) {
		return nil
	}
	return err
}
