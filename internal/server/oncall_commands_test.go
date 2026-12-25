package server

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (c tenantClient) rotationRequest(t *testing.T) *v1.UpsertOnCallScheduleRequest {
	t.Helper()
	team, err := c.cp.UpsertTeam(t.Context(), v101AuthReq(&v1.UpsertTeamRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Slug: "rotation-ops"}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	return &v1.UpsertOnCallScheduleRequest{TenantId: c.tenant, TeamId: team.Msg.Team.Id, IdempotencyKey: id.NewV7(), Name: "Payments",
		IanaTimezone: "Europe/Oslo", Layers: []*v1.OnCallRotationLayer{{ParticipantPseudonymIds: []string{id.NewV7(), id.NewV7()}, HandoffHourLocal: 9, RotationIntervalHours: 24}}}
}

func (c tenantClient) createRotation(t *testing.T) *v1.OnCallSchedule {
	t.Helper()
	req := c.rotationRequest(t)
	res, err := c.cp.UpsertOnCallSchedule(t.Context(), v101AuthReq(req, c.token))
	if err != nil {
		t.Fatal(err)
	}
	if res.Msg.Schedule.Version != 1 || res.Msg.AuditSeal == nil {
		t.Fatal(res.Msg)
	}
	return res.Msg.Schedule
}

func TestOnCallVersions(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			ctx := t.Context()
			c := commandClient(t, pg)
			req := c.rotationRequest(t)
			save := func(req *v1.UpsertOnCallScheduleRequest) (*connect.Response[v1.UpsertOnCallScheduleResponse], error) {
				return c.cp.UpsertOnCallSchedule(ctx, v101AuthReq(proto.CloneOf(req), c.token))
			}
			sc, err := save(req)
			if err != nil {
				t.Fatal(err)
			}
			s := sc.Msg.Schedule
			if replay, err := save(req); err != nil || !proto.Equal(sc.Msg, replay.Msg) {
				t.Fatalf("create retry: %v %v", replay, err)
			}
			duplicate := proto.CloneOf(req)
			duplicate.IdempotencyKey = id.NewV7()
			duplicate.Layers[0].HandoffHourLocal = 15
			if _, err := save(duplicate); connect.CodeOf(err) != connect.CodeAlreadyExists {
				t.Fatalf("duplicate name replaced rotation: %v", err)
			}
			missing := "invalid"
			duplicate.ScheduleId = &missing
			if _, err := save(duplicate); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("bad UUID accepted: %v", err)
			}
			duplicate.ScheduleId = &s.Id
			if _, err := save(duplicate); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("edit with no version: %v", err)
			}
			duplicate.ExpectedVersion = s.Version
			duplicate.Layers = proto.CloneOf(s).Layers
			duplicate.Layers[0].HandoffHourLocal = 15
			ov := &v1.CreateOnCallOverrideRequest{TenantId: c.tenant, ScheduleId: s.Id, IdempotencyKey: id.NewV7(), ExpectedScheduleVersion: s.Version,
				ResponderPseudonymId: id.NewV7(), StartsAt: timestamppb.Now(), EndsAt: timestamppb.New(time.Now().Add(24 * time.Hour))}
			override := func() (*connect.Response[v1.CreateOnCallOverrideResponse], error) {
				return c.cp.CreateOnCallOverride(ctx, v101AuthReq(proto.CloneOf(ov), c.token))
			}
			start := make(chan struct{})
			edits, swaps := make(chan error, 1), make(chan error, 1)
			go func() { <-start; _, err := save(duplicate); edits <- err }()
			go func() { <-start; _, err := override(); swaps <- err }()
			close(start)
			editErr, swapErr := <-edits, <-swaps
			if (editErr == nil) == (swapErr == nil) || editErr != nil && connect.CodeOf(editErr) != connect.CodeAborted || swapErr != nil && connect.CodeOf(swapErr) != connect.CodeAborted {
				t.Fatalf("only one reviewed change may win: edit=%v override=%v", editErr, swapErr)
			}
			check, err := c.cp.ListOnCallSchedules(ctx, v101AuthReq(&v1.ListOnCallSchedulesRequest{TenantId: c.tenant, TeamId: s.TeamId}, c.token))
			if err != nil || len(check.Msg.Schedules) != 1 || check.Msg.Schedules[0].Version != 2 {
				t.Fatalf("version after concurrent edits: %v %v", check, err)
			}
			if swapErr != nil {
				ov.ExpectedScheduleVersion = 2
				ov.IdempotencyKey = id.NewV7()
			}
			coverage, err := override()
			if err != nil {
				t.Fatal(err)
			}
			if replay, err := override(); err != nil || !proto.Equal(replay.Msg, coverage.Msg) {
				t.Fatalf("override retry: %v %v", replay, err)
			}
			version := coverage.Msg.ScheduleVersion
			discard := &v1.DeleteOnCallScheduleRequest{TenantId: c.tenant, ScheduleId: s.Id, IdempotencyKey: id.NewV7(), ExpectedVersion: version}
			if _, err := c.cp.DeleteOnCallSchedule(ctx, v101AuthReq(discard, c.token)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("cascade deletion: %v", err)
			}
			cancel := &v1.DeleteOnCallOverrideRequest{TenantId: c.tenant, OverrideId: coverage.Msg.Override.Id, ExpectedScheduleVersion: version - 1, IdempotencyKey: id.NewV7()}
			if _, err := c.cp.DeleteOnCallOverride(ctx, v101AuthReq(cancel, c.token)); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("stale cancellation: %v", err)
			}
			cancel.ExpectedScheduleVersion = version
			cancel.IdempotencyKey = id.NewV7()
			removed, err := c.cp.DeleteOnCallOverride(ctx, v101AuthReq(cancel, c.token))
			if err != nil || removed.Msg.ScheduleVersion != version+1 {
				t.Fatalf("coverage removal: %v %v", removed, err)
			}
			if replay, err := c.cp.DeleteOnCallOverride(ctx, v101AuthReq(cancel, c.token)); err != nil || !proto.Equal(replay.Msg, removed.Msg) {
				t.Fatalf("coverage removal retry: %v %v", replay, err)
			}
			discarded := func() (*connect.Response[v1.DeleteOnCallScheduleResponse], error) {
				return c.cp.DeleteOnCallSchedule(ctx, v101AuthReq(discard, c.token))
			}
			if _, err := discarded(); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("stale deletion: %v", err)
			}
			discard.ExpectedVersion = version + 1
			discard.IdempotencyKey = id.NewV7()
			done, err := discarded()
			if err != nil {
				t.Fatal(err)
			}
			if replay, err := discarded(); err != nil || !proto.Equal(done.Msg, replay.Msg) {
				t.Fatalf("schedule removal retry: %v %v", replay, err)
			}
			duplicate.ExpectedVersion = version + 1
			duplicate.IdempotencyKey = id.NewV7()
			if _, err := save(duplicate); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("edit resurrected removed schedule: %v", err)
			}
		})
	}
}

func TestPinnedCoverage(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			sc := c.createRotation(t)
			lead, err := c.cp.UpsertTeam(ctx, v101AuthReq(&v1.UpsertTeamRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Slug: "lead-team"}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			leadTeam := lead.Msg.Team.Id
			req := &v1.UpsertEscalationPolicyRequest{
				TenantId: c.tenant, TeamId: sc.TeamId, IdempotencyKey: id.NewV7(), Name: "Escalation",
				Steps: []*v1.EscalationStep{{TargetKind: "schedule", TargetId: sc.Id}, {TargetKind: "team_lead", TargetId: leadTeam, DelaySeconds: 60}},
			}
			save := func(req *v1.UpsertEscalationPolicyRequest) (*connect.Response[v1.UpsertEscalationPolicyResponse], error) {
				return c.cp.UpsertEscalationPolicy(ctx, v101AuthReq(req, c.token))
			}
			policy, err := save(req)
			if err != nil {
				t.Fatal(err)
			}
			p := policy.Msg.Policy
			req.IdempotencyKey = id.NewV7()
			req.Steps = []*v1.EscalationStep{{TargetKind: "subject", TargetId: id.NewV7()}}
			if _, err := save(req); connect.CodeOf(err) != connect.CodeAlreadyExists {
				t.Fatalf("policy overwritten: %v", err)
			}
			drop := func() error {
				_, err := c.cp.DeleteOnCallSchedule(ctx, v101AuthReq(&v1.DeleteOnCallScheduleRequest{TenantId: c.tenant, ScheduleId: sc.Id, ExpectedVersion: sc.Version, IdempotencyKey: id.NewV7()}, c.token))
				return err
			}
			mustRetain := func() {
				t.Helper()
				if err := drop(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
					t.Fatalf("schedule removed: %v", err)
				}
				if err := c.deleteTeam(t, leadTeam, 1); connect.CodeOf(err) != connect.CodeFailedPrecondition {
					t.Fatalf("lead team removed: %v", err)
				}
			}
			mustRetain()
			alert := &v1.TriggerIncidentPageRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), EscalationPolicyId: p.Id, ExpectedTeamVersion: 1, ExpectedPolicyVersion: p.Version, Summary: "Service down"}
			page := func(req *v1.TriggerIncidentPageRequest) (*connect.Response[v1.TriggerIncidentPageResponse], error) {
				return c.cp.TriggerIncidentPage(ctx, v101AuthReq(req, c.token))
			}
			beforeEdit := proto.CloneOf(alert)
			beforeEdit.ExpectedTeamVersion = 0
			if _, err := page(beforeEdit); connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("missing team review: %v", err)
			}
			tm, err := c.cp.UpsertTeam(ctx, v101AuthReq(&v1.UpsertTeamRequest{TenantId: c.tenant, TeamId: &sc.TeamId, Slug: "rotation-ops", DisplayName: "Updated", ExpectedVersion: alert.ExpectedTeamVersion, IdempotencyKey: id.NewV7()}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := page(alert); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("sent with stale team: %v", err)
			}
			alert.ExpectedTeamVersion = tm.Msg.Team.Version
			alert.IdempotencyKey = id.NewV7()
			sent, err := page(alert)
			if err != nil || sent.Msg.Page.PinnedPolicyVersion != p.Version || sent.Msg.Page.CurrentResponderPseudonymId != sc.Layers[0].ParticipantPseudonymIds[0] {
				t.Fatalf("incorrect page: %v %v", sent, err)
			}
			req.ExpectedVersion = p.Version
			req.PolicyId = &p.Id
			req.IdempotencyKey = id.NewV7()
			edited, err := save(req)
			if err != nil || edited.Msg.Policy.Version != p.Version+1 {
				t.Fatalf("update: %v %v", edited, err)
			}
			req.IdempotencyKey = id.NewV7()
			if _, err := save(req); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("stale policy update: %v", err)
			}
			stale := proto.CloneOf(alert)
			stale.IdempotencyKey = id.NewV7()
			if _, err := page(stale); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("sent a different policy: %v", err)
			}
			if replay, err := page(alert); err != nil || replay.Msg.Page.Id != sent.Msg.Page.Id {
				t.Fatalf("lost page receipt: %v %v", replay, err)
			}
			mustRetain()
			retire := &v1.DeleteEscalationPolicyRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), PolicyId: p.Id, ExpectedVersion: p.Version}
			archive := func() (*connect.Response[v1.DeleteEscalationPolicyResponse], error) {
				return c.cp.DeleteEscalationPolicy(ctx, v101AuthReq(retire, c.token))
			}
			if _, err := archive(); connect.CodeOf(err) != connect.CodeAborted {
				t.Fatalf("stale policy delete: %v", err)
			}
			retire.ExpectedVersion = edited.Msg.Policy.Version
			retire.IdempotencyKey = id.NewV7()
			if _, err := archive(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("retired in-use policy: %v", err)
			}
			if _, err := c.cp.AcknowledgeIncidentPage(ctx, v101AuthReq(&v1.AcknowledgeIncidentPageRequest{TenantId: c.tenant, PageId: sent.Msg.Page.Id, Resolve: true, IdempotencyKey: id.NewV7()}, c.token)); err != nil {
				t.Fatal(err)
			}
			if err := drop(); err != nil {
				t.Fatal(err)
			}
			if err := c.deleteTeam(t, leadTeam, 1); err != nil {
				t.Fatal(err)
			}
			retire.IdempotencyKey = id.NewV7()
			done, err := archive()
			if err != nil || done.Msg.AuditSeal.Action != "oncall.escalation_policy_archived" {
				t.Fatalf("history not retained: %v %v", done, err)
			}
			if replay, err := archive(); err != nil || !proto.Equal(done.Msg, replay.Msg) {
				t.Fatalf("retire replay: %v %v", replay, err)
			}
			if replay, err := page(alert); err != nil || replay.Msg.Page.Id != sent.Msg.Page.Id {
				t.Fatalf("lost archived policy receipt: %v %v", replay, err)
			}
			req.IdempotencyKey = id.NewV7()
			req.ExpectedVersion = 0
			req.PolicyId = nil
			replacement, err := save(req)
			if err != nil || replacement.Msg.Policy.Id == p.Id {
				t.Fatalf("retired identity reused: %v %v", replacement, err)
			}
		})
	}
}

func TestOnCallAuditRollback(t *testing.T) {
	c := commandClient(t, true)
	ctx := t.Context()
	sc := c.createRotation(t)
	db := c.cp.State.PGStore
	remove := func(key string) error {
		_, err := c.cp.DeleteOnCallSchedule(ctx, v101AuthReq(&v1.DeleteOnCallScheduleRequest{TenantId: c.tenant, ScheduleId: sc.Id, ExpectedVersion: sc.Version, IdempotencyKey: key}, c.token))
		return err
	}
	signer := db.KMS
	db.KMS = unavailableAuditSigner{signer}
	key := id.NewV7()
	if err := remove(key); err == nil {
		t.Fatal("deletion with a failed audit")
	}
	db.KMS = signer
	if err := remove(key); err != nil {
		t.Fatalf("audit failure lost schedule or consumed key: %v", err)
	}
}

func TestLateAcknowledgementDoesNotReopenExhaustedPage(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "postgres"}[pg], func(t *testing.T) {
			c := commandClient(t, pg)
			ctx := t.Context()
			sc := c.createRotation(t)
			p, err := c.cp.UpsertEscalationPolicy(ctx, v101AuthReq(&v1.UpsertEscalationPolicyRequest{
				TenantId: c.tenant, TeamId: sc.TeamId, IdempotencyKey: id.NewV7(), Name: "Limited",
				Steps: []*v1.EscalationStep{{TargetKind: "schedule", TargetId: sc.Id}},
			}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			req := v101AuthReq(&v1.TriggerIncidentPageRequest{
				TenantId: c.tenant, IdempotencyKey: id.NewV7(), EscalationPolicyId: p.Msg.Policy.Id, ExpectedTeamVersion: 1, ExpectedPolicyVersion: 1, Summary: "Late response",
			}, c.token)
			sent, err := c.cp.TriggerIncidentPage(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			scope, err := c.cp.State.operatorCommandScope(ctx, req.Header(), c.tenant, id.NewV7())
			if err != nil {
				t.Fatal(err)
			}
			page := sent.Msg.Page
			input := postgres.AdvanceIncidentPageStepInput{TenantID: c.tenant, PageID: page.Id, NextStep: page.CurrentStep, Exhausted: true, OperationID: buildOnCallOperationID(page.Id, 0, page.CurrentStep, true)}
			result, err := c.cp.State.advancePage(ctx, scope.session, input, scope.caller, "oncall.page_exhausted", nil)
			if err != nil || result.Page.GetStatus() != "EXHAUSTED" {
				t.Fatalf("exhaust: %v %v", result.Page, err)
			}
			respond := func(resolve bool) *v1.AcknowledgeIncidentPageResponse {
				t.Helper()
				res, err := c.cp.AcknowledgeIncidentPage(ctx, v101AuthReq(&v1.AcknowledgeIncidentPageRequest{
					IdempotencyKey: id.NewV7(), TenantId: c.tenant, PageId: page.Id, Resolve: resolve,
				}, c.token))
				if err != nil {
					t.Fatal(err)
				}
				return res.Msg
			}
			if ack := respond(false); ack.Page.Status != "EXHAUSTED" || ack.Page.AcknowledgedAt != nil || ack.AuditSeal != nil {
				t.Errorf("late ack changed exhausted page to %s", ack.Page.Status)
			}
			if done := respond(true); done.Page.Status != "RESOLVED" || done.AuditSeal == nil {
				t.Errorf("resolve: %v", done)
			}
		})
	}
}
