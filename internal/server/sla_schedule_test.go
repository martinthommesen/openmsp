package server

import (
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTicketCreationUsesPolicyCalendarBeforeFirstTick(t *testing.T) {
	state, cp, _, _, _ := v101StartMemServer(t)
	tenant := id.DemoTenantOsloLogisticsID
	cal := &v1.BusinessCalendar{Id: id.NewV7(), TenantId: tenant, IanaTimezone: "UTC", WeeklyWindowsJson: `[{"days":[1,2,3,4,5],"start":"08:00","end":"17:00"}]`}
	pol := &v1.SlaPolicy{Id: id.NewV7(), TenantId: tenant, Name: "Business hours", CalendarId: cal.Id, TargetRules: []*v1.SlaTargetRule{{ResponseTargetSecs: 3600, ResolutionTargetSecs: 5400}}}
	always := &v1.SlaPolicy{Id: id.NewV7(), TenantId: tenant, Name: "Continuous"}
	state.mu.Lock()
	state.calendars[tenant] = []*v1.BusinessCalendar{{Id: id.NewV7(), TenantId: tenant}, cal}
	state.slaPolicies[tenant] = []*v1.SlaPolicy{always, pol}
	state.mu.Unlock()
	friday := time.Date(2026, 5, 15, 16, 30, 0, 0, time.UTC)
	monday := time.Date(2026, 5, 18, 8, 30, 0, 0, time.UTC)
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(friday))
		token, err := state.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_lead", "", time.Hour, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		create := func(policyID string) (*v1.WorkItem, error) {
			resp, err := cp.CreateWorkItem(t.Context(), v101AuthReq(&v1.CreateWorkItemRequest{TenantId: tenant, Title: "Clock test", SlaPolicyId: policyID, IdempotencyKey: id.NewV7()}, token))
			if err != nil {
				return nil, err
			}
			return resp.Msg.WorkItem, nil
		}
		if _, err := create(id.NewV7()); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("unknown policy: %v", err)
		}
		check := func(wi *v1.WorkItem, policy string, want map[string]time.Time) {
			t.Helper()
			if wi.SlaPolicyId != policy || len(wi.SlaTimers) != len(want) {
				t.Fatalf("wrong policy or timer count: %v", wi)
			}
			for _, timer := range wi.SlaTimers {
				expected, ok := want[timer.MetricKind]
				if !ok || !timer.ProjectedBreachAt.AsTime().Equal(expected) {
					t.Errorf("%s due at %v, want %v", timer.MetricKind, timer.ProjectedBreachAt.AsTime(), expected)
				}
			}
		}
		for _, choice := range []string{pol.Id, "", always.Id} {
			wi, err := create(choice)
			if err != nil {
				t.Fatal(err)
			}
			policy := pol.Id
			want := map[string]time.Time{"first_response": monday, "resolution": monday.Add(30 * time.Minute)}
			if choice == always.Id {
				policy = always.Id
				want = map[string]time.Time{"resolution": friday.Add(time.Hour)}
			}
			check(wi, policy, want)
			if _, err := state.TickSLATimersAt(t.Context(), friday.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			response, err := cp.GetWorkItem(t.Context(), v101AuthReq(&v1.GetWorkItemRequest{TenantId: tenant, IdOrDisplayKey: wi.Id}, token))
			if err != nil {
				t.Fatal(err)
			}
			check(response.Msg.WorkItem, policy, want)
		}
	})
}

func TestTransitionAccountsForElapsedBusinessTimeBeforeCompletion(t *testing.T) {
	start := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for _, elapsed := range []time.Duration{time.Hour - time.Second, time.Hour, time.Hour + time.Minute, 10 * 24 * time.Hour} {
		t.Run(elapsed.String(), func(t *testing.T) {
			wi := &v1.WorkItem{LifecycleState: "OPEN", SlaTimers: []*v1.SlaTimerSnapshot{{MetricKind: "resolution", ClockRunning: true, TargetDurationSecs: 3600, LastResumedAt: timestamppb.New(start)}}}
			now := timestamppb.New(start.Add(elapsed))
			applyWorkItemStateTransitionTimers(wi, "RESOLVED", "", nil, now, slaSchedule{})
			timer := wi.SlaTimers[0]
			if timer.AccumulatedActiveSecs != int32(elapsed/time.Second) || timer.ClockRunning || timer.Breached != (elapsed >= time.Hour) || !timer.CompletedAt.AsTime().Equal(now.AsTime()) {
				t.Fatalf("completion lost active time or the breach: %v", timer)
			}
			applyWorkItemStateTransitionTimers(wi, "CLOSED", "", nil, timestamppb.New(start.AddDate(0, 1, 0)), slaSchedule{})
			if !timer.CompletedAt.AsTime().Equal(now.AsTime()) {
				t.Fatal("later close moved the completion into the next month")
			}
		})
	}
}
