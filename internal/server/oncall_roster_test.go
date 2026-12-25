package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestOnCallDirectoryChanges(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			directory := c.scim(t)
			subject := directory.do("POST", "/Users", `{"externalId":"weekend","userName":"primary@example.test","displayName":"Weekend cover","active":true}`, 201)["id"].(string)
			st := c.cp.State
			st.AllowLoopbackWebhooksForTest = true
			type event struct {
				ID   string `json:"id"`
				Data struct {
					Responder *string `json:"current_responder_pseudonym_id"`
					Team      string  `json:"team_id"`
				} `json:"data"`
			}
			alerts := make(chan event, 4)
			var attempts atomic.Int32
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var payload event
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || r.Header.Get("X-OpenMSP-Signature-256") == "" {
					t.Errorf("invalid event: %v", err)
				}
				select {
				case alerts <- payload:
				default:
					t.Error("unexpected paging retry")
				}
				if attempts.Add(1) == 1 {
					w.WriteHeader(503)
					return
				}
				w.WriteHeader(202)
			}))
			defer receiver.Close()
			teamRes, err := c.cp.UpsertTeam(ctx, v101AuthReq(&v1.UpsertTeamRequest{IdempotencyKey: id.NewV7(), TenantId: c.tenant, Slug: "night-watch", PagingWebhook: receiver.URL}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			team := teamRes.Msg.Team.Id
			b, d := id.NewV7(), id.NewV7()
			now := time.Now().UTC().Truncate(time.Microsecond)
			schedRes, err := c.cp.UpsertOnCallSchedule(ctx, v101AuthReq(&v1.UpsertOnCallScheduleRequest{
				IdempotencyKey: id.NewV7(), TenantId: c.tenant, TeamId: team, Name: "Night watch", IanaTimezone: "Europe/Oslo",
				Layers: []*v1.OnCallRotationLayer{{ParticipantPseudonymIds: []string{subject, b, d}, RotationIntervalHours: 24, HandoffHourLocal: 7}},
			}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			sc := schedRes.Msg.Schedule
			if sc.Layers[0].EffectiveFrom.AsTime().Before(now) {
				t.Fatal("new rotation starts before it was written")
			}
			read := func(at time.Time) *v1.ResolvedOnCallResponder {
				t.Helper()
				res, err := c.cp.ResolveCurrentOnCall(ctx, v101AuthReq(&v1.ResolveCurrentOnCallRequest{TenantId: c.tenant, TeamId: strings.ToUpper(team), ScheduleId: sc.Id, AtTime: timestamppb.New(at)}, c.token))
				if err != nil || len(res.Msg.Responders) != 1 {
					t.Fatalf("read roster: %v %v", res, err)
				}
				return res.Msg.Responders[0]
			}
			at := sc.Layers[0].EffectiveFrom.AsTime()
			first := read(at)
			if first.PrimaryResponderPseudonymId != subject || first.SecondaryResponderPseudonymId != b {
				t.Fatal(first)
			}
			change := first.ShiftEndsAt.AsTime()
			if next := read(change); next.PrimaryResponderPseudonymId != b || next.SecondaryResponderPseudonymId != d {
				t.Fatal(next)
			}
			override, err := c.cp.CreateOnCallOverride(ctx, v101AuthReq(&v1.CreateOnCallOverrideRequest{
				ExpectedScheduleVersion: sc.Version,
				IdempotencyKey:          id.NewV7(), TenantId: c.tenant, ScheduleId: sc.Id, ResponderPseudonymId: subject, Reason: "Standby",
				StartsAt: timestamppb.New(change), EndsAt: timestamppb.New(change.Add(time.Hour)),
			}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			if next := read(change); next.ActiveOverrideId != override.Msg.Override.Id || next.PrimaryResponderPseudonymId != subject {
				t.Fatal(next)
			}
			policy, err := c.cp.UpsertEscalationPolicy(ctx, v101AuthReq(&v1.UpsertEscalationPolicyRequest{
				IdempotencyKey: id.NewV7(), TenantId: c.tenant, TeamId: team, Name: "Night watch",
				Steps: []*v1.EscalationStep{{TargetKind: "schedule", TargetId: sc.Id}, {TargetKind: "subject", TargetId: subject, DelaySeconds: 60}},
			}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			page, err := c.cp.TriggerIncidentPage(ctx, v101AuthReq(&v1.TriggerIncidentPageRequest{
				ExpectedTeamVersion: 1, ExpectedPolicyVersion: policy.Msg.Policy.Version,
				IdempotencyKey: id.NewV7(), TenantId: c.tenant, EscalationPolicyId: policy.Msg.Policy.Id, Summary: "Failed switch",
			}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			if len(alerts) != 1 || page.Msg.Page.CurrentResponderPseudonymId != subject {
				t.Fatalf("first alert: %d %v", len(alerts), page.Msg.Page)
			}
			delivery := <-alerts
			if delivery.Data.Responder == nil || *delivery.Data.Responder != subject {
				t.Fatal(delivery)
			}
			directory.do("PATCH", "/Users/"+subject, `{"Operations":[{"op":"replace","path":"active","value":false}]}`, 200)
			if current := read(at); current.PrimaryResponderPseudonymId != b || current.SecondaryResponderPseudonymId != d {
				t.Fatal(current)
			}
			if next := read(change); next.ActiveOverride || next.PrimaryResponderPseudonymId != b || next.SecondaryResponderPseudonymId != d {
				t.Fatal(next)
			}
			if got, err := c.cp.resolveStepResponderInternal(ctx, st.tenantProjector(c.tenant), c.tenant, team, policy.Msg.Policy.Steps[1], at); err != nil || got != "" {
				t.Fatalf("pinned subject remains eligible: %s %v", got, err)
			}
			claim, err := st.claimNotification(ctx, c.tenant, "", time.Now().Add(time.Minute))
			if err != nil || claim == nil {
				t.Fatalf("missing retry: %v %v", claim, err)
			}
			if ok, err := c.cp.deliverClaim(ctx, *claim, time.Now()); !ok || err != nil || len(alerts) != 1 {
				t.Fatalf("missing retry delivery: %t %v", ok, err)
			}
			retry := <-alerts
			if retry.ID != delivery.ID || retry.Data.Team != team || retry.Data.Responder == nil || *retry.Data.Responder != "" {
				t.Fatalf("retry named a disabled responder or changed the event: %+v", retry)
			}
			other := id.NewV7()
			unknown, err := c.cp.ResolveCurrentOnCall(ctx, v101AuthReq(&v1.ResolveCurrentOnCallRequest{TenantId: c.tenant, TeamId: other}, c.token))
			if err != nil || len(unknown.Msg.Responders) != 0 {
				t.Fatalf("broadened team filter: %v %v", unknown, err)
			}
			list, err := c.cp.ListOnCallSchedules(ctx, v101AuthReq(&v1.ListOnCallSchedulesRequest{TenantId: c.tenant, TeamId: other}, c.token))
			if err != nil || len(list.Msg.Schedules) != 0 {
				t.Fatalf("broadened schedule filter: %v %v", list, err)
			}
			policies, err := c.cp.ListEscalationPolicies(ctx, v101AuthReq(&v1.ListEscalationPoliciesRequest{TenantId: c.tenant, TeamId: other}, c.token))
			if err != nil || len(policies.Msg.Policies) != 0 {
				t.Fatalf("broadened policy filter: %v %v", policies, err)
			}
			for _, invalid := range []*v1.ResolveCurrentOnCallRequest{
				{TenantId: c.tenant, TeamId: "missing"}, {TenantId: c.tenant, ScheduleId: " "}, {TenantId: c.tenant, AtTime: &timestamppb.Timestamp{Nanos: -1}},
			} {
				if _, err := c.cp.ResolveCurrentOnCall(ctx, v101AuthReq(invalid, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
					t.Fatalf("invalid filter accepted: %v %v", invalid, err)
				}
			}
		})
	}
}
