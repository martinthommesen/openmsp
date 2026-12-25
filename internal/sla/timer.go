package sla

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type Clock struct {
	Calendar    Calendar
	PauseStates []string
}

func NewClock(policy *v1.SlaPolicy, cal *v1.BusinessCalendar) (Clock, error) {
	if policy.GetCalendarId() != "" && cal == nil {
		return Clock{}, errors.New("SLA policy calendar is unavailable")
	}
	parsed, err := ParseCalendar(cal.GetIanaTimezone(), cal.GetWeeklyWindowsJson(), cal.GetHolidayIsoDates())
	if err != nil {
		return Clock{}, err
	}
	return Clock{Calendar: parsed, PauseStates: policy.GetPauseOnStates()}, nil
}

func lifecycleToken(state string) string {
	state = strings.ToLower(strings.TrimSpace(state))
	return strings.ReplaceAll(strings.ReplaceAll(state, "_", ""), "-", "")
}

func IsTerminal(state string) bool {
	switch lifecycleToken(state) {
	case "resolved", "closed", "cancelled", "canceled", "completed", "rejected", "failed", "aborted", "compensationfailed":
		return true
	}
	return false
}

func (c Clock) paused(state string) bool {
	token := lifecycleToken(state)
	held := token == "held" || token == "pending" || token == "onhold" || token == "waitingforcustomer" || token == "waitingcustomer" || strings.HasPrefix(token, "awaiting")
	if len(c.PauseStates) == 0 {
		return held
	}
	for _, s := range c.PauseStates {
		rule := lifecycleToken(s)
		if rule == token || (rule == "held" || rule == "pending") && held {
			return true
		}
	}
	return false
}

func (c Clock) Project(from time.Time, remaining int32) *timestamppb.Timestamp {
	deadline := c.Calendar.Deadline(from, remaining)
	if deadline.IsZero() {
		return nil
	}
	return timestamppb.New(deadline)
}

// Advance consumes the previous running interval before applying the new
// state. It reports state changes that need a delta apart from escalations.
// Completed intervals are immutable even when a ticket later reopens.
func (c Clock) Advance(t *v1.SlaTimerSnapshot, state string, now time.Time) bool {
	return c.AdvanceFrom(t, state, now, c.Calendar)
}

// AdvanceFrom charges the unobserved interval to the previous calendar.
// Only time from the handoff onward follows the new clock and pause rules.
func (c Clock) AdvanceFrom(t *v1.SlaTimerSnapshot, state string, now time.Time, previous Calendar) bool {
	if t == nil || t.CompletedAt != nil {
		return false
	}
	t.MetricKind = strings.ToLower(strings.TrimSpace(t.MetricKind))
	terminal := IsTerminal(state) || t.MetricKind == "first_response" && lifecycleToken(state) == "inprogress"
	paused := c.paused(state)
	running := t.ClockRunning
	if !running && paused && !terminal {
		return false
	}
	instant := now.UTC().Truncate(time.Second)
	if running && t.LastResumedAt != nil {
		from := t.LastResumedAt.AsTime()
		if instant.Before(from) {
			instant = from
			now = from
		}
		delta := previous.ActiveSeconds(from, instant)
		t.AccumulatedActiveSecs = int32(min(int64(math.MaxInt32), int64(t.AccumulatedActiveSecs)+int64(delta)))
	} else if t.PausedAt != nil && instant.Before(t.PausedAt.AsTime()) {
		now = t.PausedAt.AsTime()
		instant = now.Truncate(time.Second)
	}
	t.LastResumedAt = timestamppb.New(instant)
	if terminal {
		t.Breached = t.Breached || t.TargetDurationSecs > 0 && t.AccumulatedActiveSecs >= t.TargetDurationSecs
		t.ClockRunning = false
		t.PausedAt = nil
		t.CompletedAt = timestamppb.New(now)
		return true
	}
	t.ClockRunning = !paused
	if paused {
		// A future deadline is unknown until the timer resumes. Keep
		// the original instant when this interval already crossed it.
		if t.AccumulatedActiveSecs < t.TargetDurationSecs {
			t.ProjectedBreachAt = nil
		}
		t.PausedAt = timestamppb.New(now)
		return true
	}
	t.PausedAt = nil
	remaining := t.TargetDurationSecs - t.AccumulatedActiveSecs
	due := t.ProjectedBreachAt
	if remaining > 0 || due == nil {
		t.ProjectedBreachAt = c.Project(instant, remaining)
	}
	// A changed calendar can move a deadline without crossing a threshold.
	return !running || !t.ProjectedBreachAt.AsTime().Equal(due.AsTime())
}

// claimThreshold advances warning flags once, in order of severity. If one
// tick crosses multiple thresholds, only the most urgent alert is delivered.
func claimThreshold(t *v1.SlaTimerSnapshot) string {
	if t == nil || t.CompletedAt != nil || t.Breached || t.TargetDurationSecs <= 0 {
		return ""
	}
	pct, target := 100*int64(t.AccumulatedActiveSecs), int64(t.TargetDurationSecs)
	switch {
	case pct >= 100*target:
		t.Warned_75Pct, t.Warned_90Pct, t.Breached = true, true, true
		return "breached"
	case !t.ClockRunning:
		// A hold postpones warnings, but cannot reverse a breach.
		return ""
	case pct >= 90*target && !t.Warned_90Pct:
		t.Warned_75Pct, t.Warned_90Pct = true, true
		return "warned_90"
	case pct >= 75*target && !t.Warned_75Pct:
		t.Warned_75Pct = true
		return "warned_75"
	}
	return ""
}

type Escalation struct {
	TenantID          string
	WorkItemID        string
	DisplayKey        string
	MetricKind        string
	ThresholdKind     string // "warned_75", "warned_90", "breached"
	ActiveSecs        int32
	TargetSecs        int32
	ProjectedBreachAt time.Time
}

func (e Escalation) Message() string {
	return fmt.Sprintf("SLA %s reached %s (%ds / %ds active business time).", e.MetricKind, strings.ToUpper(e.ThresholdKind), e.ActiveSecs, e.TargetSecs)
}

func (e Escalation) AuditDetail() map[string]any {
	return map[string]any{"display_key": e.DisplayKey, "metric_kind": e.MetricKind, "active_secs": e.ActiveSecs, "target_secs": e.TargetSecs}
}

type TickResult struct {
	Updated     []*v1.SlaTimerSnapshot
	Escalations []Escalation
	Notify      bool
}

// Tick updates a ticket as a unit. Notify only after advancing all clocks so
// the client sees a consistent set of first-response and resolution timers.
func (c Clock) Tick(wi *v1.WorkItem, now time.Time) TickResult {
	var step TickResult
	for _, t := range wi.SlaTimers {
		if t == nil || t.CompletedAt != nil {
			continue
		}
		changed := c.Advance(t, wi.LifecycleState, now)
		threshold := claimThreshold(t)
		if !t.ClockRunning && !changed && threshold == "" {
			continue
		}
		step.Updated = append(step.Updated, t)
		step.Notify = step.Notify || changed || threshold != ""
		if threshold != "" {
			step.Escalations = append(step.Escalations, Escalation{
				TenantID: wi.TenantId, WorkItemID: wi.Id, DisplayKey: wi.DisplayKey,
				MetricKind: t.MetricKind, ThresholdKind: threshold, ActiveSecs: t.AccumulatedActiveSecs,
				TargetSecs: t.TargetDurationSecs, ProjectedBreachAt: t.ProjectedBreachAt.AsTime(),
			})
		}
	}
	return step
}
