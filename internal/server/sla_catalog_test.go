package server

import (
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestSLACatalogCommands(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			expect := func(op string, err error, code connect.Code) {
				t.Helper()
				if connect.CodeOf(err) != code {
					t.Errorf("%s: want %s, got %v", op, code, err)
				}
			}
			saveCalendar := func(req *v1.UpsertBusinessCalendarRequest) (*v1.BusinessCalendar, error) {
				res, err := c.cp.UpsertBusinessCalendar(ctx, v101AuthReq(req, c.token))
				if err != nil {
					return nil, err
				}
				return res.Msg.Calendar, nil
			}
			savePolicy := func(req *v1.UpsertSlaPolicyRequest) (*v1.SlaPolicy, error) {
				res, err := c.cp.UpsertSlaPolicy(ctx, v101AuthReq(req, c.token))
				if err != nil {
					return nil, err
				}
				return res.Msg.SlaPolicy, nil
			}
			calReq := &v1.UpsertBusinessCalendarRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Name: "Settlement team", IanaTimezone: "Europe/Oslo", HolidayIsoDates: []string{"2027-05-17"}}
			cal, err := saveCalendar(calReq)
			if err != nil {
				t.Fatal(err)
			}
			if cal.Version != 1 || cal.WeeklyWindowsJson != "[]" {
				t.Errorf("empty week should cover all hours from v1: %v", cal)
			}
			calReq.IdempotencyKey = id.NewV7()
			_, err = saveCalendar(calReq)
			expect("duplicate calendar", err, connect.CodeAlreadyExists)
			calReq.CalendarId, calReq.ExpectedVersion, calReq.IdempotencyKey = cal.Id, 1, id.NewV7()
			calReq.Name = "Settlement hours"
			edited, err := saveCalendar(calReq)
			if err != nil {
				t.Fatal(err)
			}
			if edited.Id != cal.Id || edited.Version != 2 {
				t.Errorf("calendar edit: %v", edited)
			}
			calReq.IdempotencyKey = id.NewV7()
			_, err = saveCalendar(calReq)
			expect("stale calendar", err, connect.CodeAborted)
			delCal := func(ver int64) error {
				_, err := c.cp.DeleteBusinessCalendar(ctx, v101AuthReq(&v1.DeleteBusinessCalendarRequest{TenantId: c.tenant, CalendarId: cal.Id, ExpectedVersion: ver, IdempotencyKey: id.NewV7()}, c.token))
				return err
			}
			expect("stale calendar delete", delCal(1), connect.CodeAborted)
			p := &v1.UpsertSlaPolicyRequest{TenantId: c.tenant, Name: "Silver payments", IdempotencyKey: id.NewV7(), CalendarId: edited.Id, TargetRules: []*v1.SlaTargetRule{{Priority: 2, ResolutionTargetSecs: 240}}}
			first, err := savePolicy(p)
			if err != nil {
				t.Fatal(err)
			}
			if first.Version != 1 || first.TierCode != "silver" || first.ValidFrom == nil {
				t.Errorf("policy defaults: %v", first)
			}
			p.IdempotencyKey = id.NewV7()
			_, err = savePolicy(p)
			expect("duplicate policy", err, connect.CodeAlreadyExists)
			p.SlaPolicyId, p.ExpectedVersion, p.IdempotencyKey = first.Id, proto.Int64(1), id.NewV7()
			p.Name, p.ValidFrom, p.ValidUntil = "Extended hours", timestamppb.New(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)), timestamppb.New(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC))
			winner, err := savePolicy(p)
			if err != nil {
				t.Fatal(err)
			}
			if winner.Id != first.Id || winner.Version != 2 {
				t.Errorf("policy edit: %v", winner)
			}
			again, err := savePolicy(p)
			if err != nil || !proto.Equal(winner, again) {
				t.Fatalf("policy retry: %v, %v", again, err)
			}
			p.IdempotencyKey, p.Name = id.NewV7(), "Stale"
			_, err = savePolicy(p)
			expect("stale policy", err, connect.CodeAborted)
			get, err := c.cp.GetSlaPolicy(ctx, v101AuthReq(&v1.GetSlaPolicyRequest{TenantId: c.tenant, SlaPolicyId: first.Id}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			if got := get.Msg.SlaPolicy; got.Name != "Extended hours" || got.Version != 2 || !proto.Equal(got.ValidFrom, p.ValidFrom) || !proto.Equal(got.ValidUntil, p.ValidUntil) {
				t.Errorf("saved policy: %v", got)
			}
			expect("calendar still in use", delCal(2), connect.CodeFailedPrecondition)
			del := &v1.DeleteSlaPolicyRequest{TenantId: c.tenant, SlaPolicyId: first.Id, ExpectedVersion: 1, IdempotencyKey: id.NewV7()}
			delPol := func() error {
				_, err := c.cp.DeleteSlaPolicy(ctx, v101AuthReq(del, c.token))
				return err
			}
			expect("stale delete", delPol(), connect.CodeAborted)
			del.ExpectedVersion, del.IdempotencyKey = 2, ""
			expect("delete without retry key", delPol(), connect.CodeInvalidArgument)
			del.IdempotencyKey = id.NewV7()
			if err := delPol(); err != nil {
				t.Fatal(err)
			}
			if err := delPol(); err != nil {
				t.Fatalf("delete replay: %v", err)
			}
			if err := delCal(2); err != nil {
				t.Fatal(err)
			}
			p.IdempotencyKey, p.ExpectedVersion, p.CalendarId = id.NewV7(), proto.Int64(2), ""
			_, err = savePolicy(p)
			expect("edit after removal", err, connect.CodeAborted)
		})
	}
}

func TestSLAAssignmentWindow(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			now := time.Now().UTC()
			yesterday := timestamppb.New(now.Add(-24 * time.Hour))
			lastWeek := timestamppb.New(now.Add(-7 * 24 * time.Hour))
			tomorrow := timestamppb.New(now.Add(24 * time.Hour))
			save := func(req *v1.UpsertSlaPolicyRequest) *v1.SlaPolicy {
				t.Helper()
				req.IdempotencyKey = id.NewV7()
				req.TenantId = c.tenant
				r, err := c.cp.UpsertSlaPolicy(ctx, v101AuthReq(req, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return r.Msg.SlaPolicy
			}
			ended := save(&v1.UpsertSlaPolicyRequest{Name: "A expired", ValidFrom: lastWeek, ValidUntil: yesterday})
			later := save(&v1.UpsertSlaPolicyRequest{Name: "B scheduled", ValidFrom: tomorrow})
			active := save(&v1.UpsertSlaPolicyRequest{Name: "C active", ValidFrom: yesterday, ValidUntil: tomorrow, TargetRules: []*v1.SlaTargetRule{{ResolutionTargetSecs: 135}}})
			create := func(choice string) (*connect.Response[v1.CreateWorkItemResponse], error) {
				return c.cp.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{
					TenantId: c.tenant, IdempotencyKey: id.NewV7(), Title: "Settlement delayed", SlaPolicyId: choice,
				}, c.token))
			}
			for _, p := range []*v1.SlaPolicy{ended, later} {
				if _, err := create(p.Id); connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Fatalf("accepted outside policy window: %v, %v", p, err)
				}
			}
			resp, err := create("")
			if err != nil {
				t.Fatal(err)
			}
			wi := resp.Msg.WorkItem
			if wi.SlaPolicyId != active.Id || wi.SlaTimers[0].TargetDurationSecs != 135 {
				t.Fatalf("default policy: %v", wi)
			}
			archived := save(&v1.UpsertSlaPolicyRequest{Name: active.Name, SlaPolicyId: active.Id, ExpectedVersion: &active.Version, ValidFrom: lastWeek, ValidUntil: yesterday})
			laterResp, err := create("")
			if err != nil || laterResp.Msg.WorkItem.SlaPolicyId != "" {
				t.Fatalf("expired policy assigned to a new ticket: %v, %v", laterResp, err)
			}
			_, err = c.cp.DeleteSlaPolicy(ctx, v101AuthReq(&v1.DeleteSlaPolicyRequest{TenantId: c.tenant, SlaPolicyId: active.Id, ExpectedVersion: archived.Version, IdempotencyKey: id.NewV7()}, c.token))
			if connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("removed a referenced policy: %v", err)
			}
			current, err := c.cp.TransitionWorkItem(ctx, v101AuthReq(&v1.TransitionWorkItemRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), WorkItemId: wi.Id, ExpectedVersion: wi.Version, TargetLifecycleState: "IN_PROGRESS"}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			if saved := current.Msg.WorkItem; saved.SlaPolicyId != active.Id || saved.SlaTimers[0].TargetDurationSecs != 135 {
				t.Fatalf("existing ticket lost its policy: %v", saved)
			}
		})
	}
}

func TestSLACatalogConcurrentEditors(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{true: "postgres", false: "memory"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			saved, err := c.cp.UpsertSlaPolicy(ctx, v101AuthReq(&v1.UpsertSlaPolicyRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Name: "Overnight escalation"}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			policy := saved.Msg.SlaPolicy
			type attempt struct {
				policy *v1.SlaPolicy
				err    error
			}
			results := make(chan attempt, 2)
			start := make(chan struct{})
			for _, tier := range []string{"platinum", "bronze"} {
				go func() {
					req := v101AuthReq(&v1.UpsertSlaPolicyRequest{SlaPolicyId: strings.ToUpper(policy.Id), ExpectedVersion: proto.Int64(policy.Version), ValidFrom: policy.ValidFrom, TenantId: c.tenant, IdempotencyKey: id.NewV7(), Name: policy.Name, TierCode: tier}, c.token)
					<-start
					out, err := c.cp.UpsertSlaPolicy(ctx, req)
					if err != nil {
						results <- attempt{err: err}
						return
					}
					results <- attempt{policy: out.Msg.SlaPolicy}
				}()
			}
			close(start)
			a, b := <-results, <-results
			if b.err == nil {
				a, b = b, a
			}
			if a.err != nil || connect.CodeOf(b.err) != connect.CodeAborted {
				t.Fatalf("expected one commit and one conflict, got %v, %v", a.err, b.err)
			}
			if a.policy.Id != policy.Id || a.policy.Version != 2 {
				t.Fatalf("unexpected revision %+v", a.policy)
			}
			got, err := c.cp.GetSlaPolicy(ctx, v101AuthReq(&v1.GetSlaPolicyRequest{TenantId: c.tenant, SlaPolicyId: strings.ToUpper(policy.Id)}, c.token))
			if err != nil || !proto.Equal(got.Msg.SlaPolicy, a.policy) {
				t.Fatalf("stored winner = %v, %v, want %v", got, err, a.policy)
			}
		})
	}
}
