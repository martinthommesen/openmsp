package server

import (
	"fmt"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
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

func TestTicketPolicyHandoff(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			// Exactly one working hour has elapsed since the last observation.
			// Pick a weekday far enough from today to be independent of midnight.
			start := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -5)
			day := int(start.Weekday()) + 1
			cal, err := c.cp.UpsertBusinessCalendar(ctx, v101AuthReq(&v1.UpsertBusinessCalendarRequest{
				TenantId: c.tenant, IdempotencyKey: id.NewV7(), Name: "Settlement", IanaTimezone: "UTC",
				WeeklyWindowsJson: fmt.Sprintf(`[{"days":[%d],"start":"08:00","end":"09:00"}]`, day),
			}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			policy := func(name, calendar string, paused ...string) string {
				t.Helper()
				p, err := c.cp.UpsertSlaPolicy(ctx, v101AuthReq(&v1.UpsertSlaPolicyRequest{
					TenantId: c.tenant, IdempotencyKey: id.NewV7(), Name: name, CalendarId: calendar, PauseOnStates: paused,
					TargetRules: []*v1.SlaTargetRule{{ResolutionTargetSecs: 10800}},
				}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return p.Msg.SlaPolicy.Id
			}
			office := policy("One hour", cal.Msg.Calendar.Id)
			hold := policy("Wait for acknowledgement", "", "OPEN")
			create := func(policy string) *v1.WorkItem {
				t.Helper()
				r, err := c.cp.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
					TenantId: c.tenant, IdempotencyKey: id.NewV7(), Title: "Transfer failed", SlaPolicyId: policy,
				}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return r.Msg.WorkItem
			}
			wi := create(office)
			if pg {
				conn, err := pgx.Connect(ctx, os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN"))
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close(ctx)
				if _, err := conn.Exec(ctx, `UPDATE public.work_item_sla_timers SET last_resumed_at=$1, accumulated_active_secs=80 WHERE tenant_id=$2 AND work_item_id=$3`, start, c.tenant, wi.Id); err != nil {
					t.Fatal(err)
				}
			} else {
				st := c.cp.State
				st.mu.Lock()
				timer := st.workItems[wi.Id].SlaTimers[0]
				timer.LastResumedAt = timestamppb.New(start)
				timer.AccumulatedActiveSecs = 80
				st.mu.Unlock()
			}
			choose := func(next string) *v1.SlaTimerSnapshot {
				t.Helper()
				resp, err := c.cp.UpdateWorkItem(ctx, v101AuthReq(&v1.UpdateWorkItemRequest{
					TenantId: c.tenant, WorkItemId: wi.Id, IdempotencyKey: id.NewV7(), ExpectedVersion: wi.Version, SlaPolicyId: &next,
				}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				wi = resp.Msg.WorkItem
				read, err := c.cp.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{TenantId: c.tenant, IdOrDisplayKey: wi.Id}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				if wi.SlaPolicyId != next || len(wi.SlaTimers) != 1 || !proto.Equal(wi.SlaTimers[0], read.Msg.WorkItem.SlaTimers[0]) {
					t.Fatalf("handoff response %v, read back %v", wi.SlaTimers, read.Msg.WorkItem.SlaTimers)
				}
				return wi.SlaTimers[0]
			}
			running := choose("")
			if !running.ClockRunning || running.AccumulatedActiveSecs != 3680 || running.TargetDurationSecs != 10800 || running.ProjectedBreachAt.AsTime().Sub(running.LastResumedAt.AsTime()) != 7120*time.Second {
				t.Errorf("handoff to continuous clock: %v", running)
			}
			paused := choose(hold)
			if paused.ClockRunning || paused.PausedAt == nil || paused.AccumulatedActiveSecs < 3680 {
				t.Errorf("new pause rule not applied: %v", paused)
			}
			resumed := choose(office)
			if !resumed.ClockRunning || resumed.PausedAt != nil || resumed.AccumulatedActiveSecs != paused.AccumulatedActiveSecs || !resumed.ProjectedBreachAt.AsTime().After(resumed.LastResumedAt.AsTime()) {
				t.Errorf("resumed timer: %v", resumed)
			}
			if fresh := create(hold).SlaTimers[0]; fresh.ClockRunning || fresh.PausedAt == nil || fresh.AccumulatedActiveSecs != 0 {
				t.Errorf("opening pause rule not applied: %v", fresh)
			}
		})
	}
}
