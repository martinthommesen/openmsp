package sla

import (
	"testing"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTickTracksEachObligationAcrossCustomPausesAndReopening(t *testing.T) {
	start := time.Date(2026, time.May, 18, 8, 0, 0, 0, time.UTC)
	clock := Clock{PauseStates: []string{"AWAITING_CLIENT_SIGN_OFF"}}
	response := &v1.SlaTimerSnapshot{MetricKind: "first_response", ClockRunning: true, LastResumedAt: timestamppb.New(start), TargetDurationSecs: 5}
	resolution := &v1.SlaTimerSnapshot{MetricKind: "resolution", ClockRunning: true, LastResumedAt: timestamppb.New(start), TargetDurationSecs: 100}
	wi := &v1.WorkItem{SlaTimers: []*v1.SlaTimerSnapshot{response, resolution}}
	tick := func(state string, seconds int) TickResult {
		wi.LifecycleState = state
		return clock.Tick(wi, start.Add(time.Duration(seconds)*time.Second))
	}
	tick("WAITING_CUSTOMER", 2)
	tick("IN_PROGRESS", 5)
	if !response.Breached || response.CompletedAt == nil || resolution.CompletedAt != nil || resolution.AccumulatedActiveSecs != 5 {
		t.Fatalf("incorrect first response: %v", wi.SlaTimers)
	}
	tick("AWAITING_CLIENT_SIGN_OFF", 11)
	tick("AWAITING_CLIENT_SIGN_OFF", 70)
	if resolution.ClockRunning || resolution.AccumulatedActiveSecs != 11 || !resolution.PausedAt.AsTime().Equal(start.Add(11*time.Second)) {
		t.Fatalf("pause changed elapsed time: %v", resolution)
	}
	tick("IN_PROGRESS", 80)
	step := tick("IN_PROGRESS", 160)
	if len(step.Escalations) != 1 || step.Escalations[0].ThresholdKind != "warned_90" || !resolution.Warned_75Pct || !resolution.Warned_90Pct {
		t.Fatalf("missed warning: %v, %v", resolution, step)
	}
	if step = tick("IN_PROGRESS", 155); step.Notify || resolution.AccumulatedActiveSecs != 91 {
		t.Fatalf("an older observation moved the clock: %v", resolution)
	}
	tick("COMPLETED", 168)
	if resolution.Breached || resolution.AccumulatedActiveSecs != 99 || resolution.CompletedAt == nil {
		t.Fatalf("incorrect completion: %v", resolution)
	}
	before := proto.Clone(resolution)
	wi.LifecycleState = "IN_PROGRESS"
	if step = tick("IN_PROGRESS", 220); step.Notify || len(step.Updated) != 0 || !proto.Equal(resolution, before) {
		t.Fatalf("reopening changed a completed timer: %v", wi.SlaTimers)
	}
}

func TestCalendarChangePublishesOneRevisedDeadline(t *testing.T) {
	now := time.Date(2026, 5, 15, 16, 30, 0, 0, time.UTC)
	timer := &v1.SlaTimerSnapshot{MetricKind: "resolution", TargetDurationSecs: 3600, ClockRunning: true, LastResumedAt: timestamppb.New(now), ProjectedBreachAt: timestamppb.New(now.Add(time.Hour))}
	wi := &v1.WorkItem{LifecycleState: "OPEN", SlaTimers: []*v1.SlaTimerSnapshot{timer}}
	c := Clock{Calendar: mustCalendar(t, "UTC", "[{\"days\":[1,2,3,4,5],\"start\":\"08:00\",\"end\":\"17:00\"}]", nil)}
	if step := c.Tick(wi, now); !step.Notify || len(step.Escalations) > 0 || !timer.ProjectedBreachAt.AsTime().Equal(time.Date(2026, 5, 18, 8, 30, 0, 0, time.UTC)) {
		t.Fatalf("missing new deadline: %+v", step)
	}
	if c.Tick(wi, now.Add(time.Minute)).Notify {
		t.Error("redundant clock notification")
	}
}

func TestPauseAtDeadlineStillEscalatesOnce(t *testing.T) {
	start := time.Date(2026, 11, 16, 16, 0, 0, 0, time.UTC)
	deadline := start.Add(time.Hour)
	for _, elapsed := range []time.Duration{time.Hour - time.Second, time.Hour, time.Hour + time.Second} {
		t.Run(elapsed.String(), func(t *testing.T) {
			c := Clock{}
			timer := &v1.SlaTimerSnapshot{MetricKind: "resolution", ClockRunning: true, LastResumedAt: timestamppb.New(start), TargetDurationSecs: 3600, ProjectedBreachAt: timestamppb.New(deadline)}
			wi := &v1.WorkItem{LifecycleState: "AWAITING_CLIENT_SIGN_OFF", SlaTimers: []*v1.SlaTimerSnapshot{timer}}
			// The command records the pause before the monitor observes it.
			c.Advance(timer, wi.LifecycleState, start.Add(elapsed))
			step := c.Tick(wi, deadline.Add(time.Minute))
			if elapsed < time.Hour {
				if len(step.Escalations) != 0 || timer.Breached || timer.ProjectedBreachAt != nil {
					t.Errorf("premature warning or stale deadline during a hold: %v", timer)
				}
			} else if len(step.Escalations) != 1 || step.Escalations[0].ThresholdKind != "breached" || !step.Notify || len(step.Updated) != 1 || !timer.Breached || !step.Escalations[0].ProjectedBreachAt.Equal(deadline) {
				t.Errorf("lost breach when entering a hold: %v, %v", timer, step)
			}
			if again := c.Tick(wi, deadline.Add(2*time.Hour)); again.Notify || len(again.Escalations) != 0 || len(again.Updated) != 0 {
				t.Errorf("duplicate hold update: %v", again)
			}
		})
	}
}
