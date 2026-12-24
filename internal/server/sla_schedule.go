package server

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type slaSchedule struct {
	policy   *v1.SlaPolicy
	calendar *v1.BusinessCalendar
}

func (s slaSchedule) clockRules() (string, string, []string, []string) {
	paused := s.policy.GetPauseOnStates()
	if len(paused) == 0 {
		paused = []string{"held", "pending"}
	}
	return s.calendar.GetIanaTimezone(), s.calendar.GetWeeklyWindowsJson(), s.calendar.GetHolidayIsoDates(), paused
}

// Existing tickets keep their policy choice, including a 24-hour clock with
// no policy. Only creation may select a default policy.
func (s *State) workItemSLA(ctx context.Context, sess postgres.SessionContext, wi *v1.WorkItem) (slaSchedule, error) {
	if wi.SlaPolicyId == "" {
		return slaSchedule{}, nil
	}
	return s.resolveSLA(ctx, sess, wi.TenantId, wi.SlaPolicyId)
}

// Callers hold the state lock for the in-memory store.
func (s *State) resolveSLA(ctx context.Context, sess postgres.SessionContext, tenantID, policyID string) (slaSchedule, error) {
	var out slaSchedule
	if s.PGStore != nil {
		var err error
		out.policy, out.calendar, err = s.PGStore.ResolveSLASchedule(ctx, sess, tenantID, policyID)
		if err != nil {
			return slaSchedule{}, mapStoreErrorToConnect(err)
		}
	} else {
		for _, pol := range s.slaPolicies[tenantID] {
			if policyID != "" && pol.Id != policyID {
				continue
			}
			if out.policy == nil || pol.Name < out.policy.Name || (pol.Name == out.policy.Name && pol.Id < out.policy.Id) {
				out.policy = pol
			}
		}
		if calendarID := out.policy.GetCalendarId(); calendarID != "" {
			for _, cal := range s.calendars[tenantID] {
				if cal.Id == calendarID {
					out.calendar = cal
					break
				}
			}
		}
	}
	if policyID != "" && out.policy == nil {
		return slaSchedule{}, connect.NewError(connect.CodeInvalidArgument, errors.New("SLA policy not found for this tenant"))
	}
	if out.policy.GetCalendarId() != "" && out.calendar == nil {
		return slaSchedule{}, connect.NewError(connect.CodeFailedPrecondition, errors.New("SLA policy calendar is unavailable"))
	}
	return out, nil
}

func (s slaSchedule) initialTimers(kind v1.WorkItemKind, priority int32, now *timestamppb.Timestamp) []*v1.SlaTimerSnapshot {
	baseNow := time.Now().UTC().Truncate(time.Second)
	if now != nil {
		baseNow = now.AsTime().UTC().Truncate(time.Second)
	}
	resumedProto := timestamppb.New(baseNow)

	calTZ, calWin, calHolidays, _ := s.clockRules()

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

	projectBreach := func(targetSecs int32) *timestamppb.Timestamp {
		return timestamppb.New(postgres.ProjectBusinessDeadline(calTZ, calWin, calHolidays, baseNow, targetSecs))
	}

	var out []*v1.SlaTimerSnapshot
	if bestRule != nil {
		if bestRule.ResponseTargetSecs > 0 {
			out = append(out, &v1.SlaTimerSnapshot{
				MetricKind:            "first_response",
				TargetDurationSecs:    bestRule.ResponseTargetSecs,
				AccumulatedActiveSecs: 0,
				ClockRunning:          true,
				LastResumedAt:         resumedProto,
				ProjectedBreachAt:     projectBreach(bestRule.ResponseTargetSecs),
			})
		}
		if bestRule.ResolutionTargetSecs > 0 {
			out = append(out, &v1.SlaTimerSnapshot{
				MetricKind:            "resolution",
				TargetDurationSecs:    bestRule.ResolutionTargetSecs,
				AccumulatedActiveSecs: 0,
				ClockRunning:          true,
				LastResumedAt:         resumedProto,
				ProjectedBreachAt:     projectBreach(bestRule.ResolutionTargetSecs),
			})
		}
	}
	if len(out) == 0 {
		out = append(out, &v1.SlaTimerSnapshot{
			MetricKind:            "resolution",
			TargetDurationSecs:    3600,
			AccumulatedActiveSecs: 0,
			ClockRunning:          true,
			LastResumedAt:         resumedProto,
			ProjectedBreachAt:     projectBreach(3600),
		})
	}
	return out
}
