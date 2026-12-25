package server

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type slaSchedule struct {
	policy *v1.SlaPolicy
	clock  sla.Clock
}

func newSLASchedule(policy *v1.SlaPolicy, calendar *v1.BusinessCalendar) (slaSchedule, error) {
	clock, err := sla.NewClock(policy, calendar)
	if err != nil {
		return slaSchedule{}, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	return slaSchedule{policy: policy, clock: clock}, nil
}

// Existing tickets keep their policy choice, including a 24-hour clock with
// no policy. Only creation may select a default policy.
func (s *State) workItemSLA(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem) (slaSchedule, error) {
	if wi.SlaPolicyId == "" {
		return slaSchedule{}, nil
	}
	return s.resolveSLA(ctx, sess, wi.TenantId, wi.SlaPolicyId, nil)
}

// Callers hold the state lock for the in-memory store.
func (s *State) resolveSLA(ctx context.Context, sess postgres.SessionContext, tenantID, policyID string, assignAt *time.Time) (slaSchedule, error) {
	var policy *v1.SlaPolicy
	var calendar *v1.BusinessCalendar
	if s.PGStore != nil {
		var err error
		policy, calendar, err = s.PGStore.ResolveSLASchedule(ctx, sess, tenantID, policyID, assignAt)
		if err != nil {
			return slaSchedule{}, mapStoreErrorToConnect(err)
		}
	} else {
		for _, pol := range s.slaPolicies[tenantID] {
			if (policyID != "" && pol.Id != policyID) || (assignAt != nil && !sla.CanAssign(pol, *assignAt)) {
				continue
			}
			if policy == nil || pol.Name < policy.Name || (pol.Name == policy.Name && pol.Id < policy.Id) {
				policy = pol
			}
		}
		if calendarID := policy.GetCalendarId(); calendarID != "" {
			for _, cal := range s.calendars[tenantID] {
				if cal.Id == calendarID {
					calendar = cal
					break
				}
			}
		}
	}
	if policyID != "" && policy == nil {
		return slaSchedule{}, connect.NewError(connect.CodeInvalidArgument, errors.New("no active SLA policy with that ID in this tenant"))
	}
	return newSLASchedule(policy, calendar)
}

func (s *State) changeTicketPolicy(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem, next string) error {
	if wi.SlaPolicyId == next {
		return nil
	}
	var schedule slaSchedule
	if next != "" {
		var err error
		at := wi.UpdatedAt.AsTime()
		schedule, err = s.resolveSLA(ctx, sess, wi.TenantId, next, &at)
		if err != nil {
			return err
		}
	}
	// PostgreSQL reads the latest timers under the ticket lock in UpdateWorkItemCAS.
	if s.PGStore == nil {
		previous, err := s.workItemSLA(ctx, sess, wi)
		if err != nil {
			return err
		}
		for _, timer := range wi.SlaTimers {
			schedule.clock.AdvanceFrom(timer, wi.LifecycleState, wi.UpdatedAt.AsTime(), previous.clock.Calendar)
		}
	}
	wi.SlaPolicyId = next
	return nil
}

func (s slaSchedule) initialTimers(kind v1.WorkItemKind, priority int32, state string, now *timestamppb.Timestamp) []*v1.SlaTimerSnapshot {
	baseNow := time.Now().UTC().Truncate(time.Second)
	if now != nil {
		baseNow = now.AsTime().UTC().Truncate(time.Second)
	}
	resumedProto := timestamppb.New(baseNow)

	var bestRule *v1.SlaTargetRule
	bestScore := -1
	for _, r := range s.policy.GetTargetRules() {
		if r == nil || (r.ResponseTargetSecs <= 0 && r.ResolutionTargetSecs <= 0) {
			continue
		}
		kindMatches := r.Kind == kind
		kindWildcard := r.Kind == v1.WorkItemKind_WORK_ITEM_KIND_UNSPECIFIED
		if !kindMatches && !kindWildcard {
			continue
		}
		prioMatches := r.Priority == priority
		prioWildcard := r.Priority <= 0
		if !prioMatches && !prioWildcard {
			continue
		}
		score := 0
		if kindMatches {
			score += 2
		}
		if prioMatches {
			score += 1
		}
		if score > bestScore {
			bestScore = score
			bestRule = r
		}
	}

	var out []*v1.SlaTimerSnapshot
	addTimer := func(kind string, seconds int32) {
		if seconds <= 0 {
			return
		}
		timer := &v1.SlaTimerSnapshot{MetricKind: kind, TargetDurationSecs: seconds, ClockRunning: true, LastResumedAt: resumedProto}
		s.clock.Advance(timer, state, baseNow)
		out = append(out, timer)
	}
	addTimer("first_response", bestRule.GetResponseTargetSecs())
	addTimer("resolution", bestRule.GetResolutionTargetSecs())
	if len(out) == 0 {
		addTimer("resolution", 3600)
	}
	return out
}
