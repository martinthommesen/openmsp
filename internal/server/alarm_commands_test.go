package server

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"google.golang.org/protobuf/proto"
)

func (c tenantClient) alarm(t *testing.T, uri, fp, summary string) *v1.Alarm {
	t.Helper()
	st := c.cp.State
	if st.Graph == nil {
		_, root := st.ProviderIDs()
		st.Graph = graph.NewEngine(root)
		st.Temporal = temporal.NewRecorderBridge(st.KMS)
	}
	req := &v1.IngestAlarmRequest{TenantId: c.tenant, ExternalAlarmId: fp, DedupFingerprint: fp, IdempotencyKey: id.NewV7(), SpecificProblem: summary,
		PerceivedSeverity: v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL, AlarmState: v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED, AffectedResourceUri: uri}
	res, err := c.cp.IngestAlarm(t.Context(), v101AuthReq(req, c.token))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg.Alarm
}

func TestAlarmCommands(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		rotation := c.createRotation(t)
		_, err := c.cp.UpsertEscalationPolicy(ctx, v101AuthReq(&v1.UpsertEscalationPolicyRequest{TenantId: c.tenant, TeamId: rotation.TeamId, IdempotencyKey: id.NewV7(), Name: "Alert escalation", AutoTriggerMaxPriority: 1,
			Steps: []*v1.EscalationStep{{TargetKind: "schedule", TargetId: rotation.Id}}}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		const uri = "sid:resource:server:db01"
		first := c.alarm(t, uri, "db01", "Storage full")
		if first.Version != 1 || first.WorkItemId == "" {
			t.Fatal(first)
		}
		read := func(id string) (*v1.Alarm, error) {
			res, err := c.cp.GetAlarm(ctx, v101AuthReq(&v1.GetAlarmRequest{TenantId: c.tenant, AlarmId: id}, c.token))
			if err != nil {
				return nil, err
			}
			return res.Msg.Alarm, nil
		}
		page := func(want string) {
			t.Helper()
			pages, err := c.cp.ListIncidentPages(ctx, v101AuthReq(&v1.ListIncidentPagesRequest{TenantId: c.tenant}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, p := range pages.Msg.Pages {
				if p.AlarmId == first.Id {
					if p.Status != want {
						t.Errorf("page should be %s: %v", want, p)
					}
					count++
				}
			}
			if count != 1 {
				t.Fatalf("wanted one page for %s, got %v", first.Id, pages.Msg.Pages)
			}
		}
		get := func() *v1.Alarm {
			t.Helper()
			al, err := read(" " + strings.ToUpper(first.Id) + " ")
			if err != nil {
				t.Fatal(err)
			}
			return al
		}
		if _, err := read("unknown"); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("bad ID: %v", err)
		}
		if _, err := read(id.NewV7()); connect.CodeOf(err) != connect.CodeNotFound {
			t.Fatalf("missing: %v", err)
		}
		page("TRIGGERED")
		ack := func(key string, expected int64, flag *bool) (*connect.Response[v1.AcknowledgeAlarmResponse], error) {
			return c.cp.AcknowledgeAlarm(ctx, v101AuthReq(&v1.AcknowledgeAlarmRequest{IdempotencyKey: key, TenantId: c.tenant, AlarmId: first.Id, Acknowledged: flag, ExpectedVersion: expected}, c.token))
		}
		clear := func(key string, expected int64, reason string) (*connect.Response[v1.ClearAlarmResponse], error) {
			return c.cp.ClearAlarm(ctx, v101AuthReq(&v1.ClearAlarmRequest{IdempotencyKey: key, TenantId: c.tenant, AlarmId: first.Id, ExpectedVersion: expected, ClearReason: reason}, c.token))
		}
		yes, no := true, false
		if _, err := ack("", 1, &yes); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("empty key: %v", err)
		}
		if _, err := ack("ack", 0, &yes); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("no revision: %v", err)
		}
		if _, err := ack("ack", 1, nil); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("missing intent: %v", err)
		}
		if _, err := clear("gone", 1, "  "); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("missing reason: %v", err)
		}
		claimed := singleCommit(t, 5, connect.CodeAborted, func(int) (*connect.Response[v1.AcknowledgeAlarmResponse], error) { return ack(id.NewV7(), 1, &yes) })
		if claimed.AuditSeal == nil || claimed.Alarm.AckAt == nil || claimed.Alarm.AckActorPseudonymId == "" || claimed.Alarm.Version != 2 || !proto.Equal(get(), claimed.Alarm) {
			t.Fatalf("bad acknowledgement: %v", claimed)
		}
		if _, err := ack("take", 2, &yes); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("double claim: %v", err)
		}
		if _, err := clear("old", 1, "Resolved"); connect.CodeOf(err) != connect.CodeAborted {
			t.Fatalf("old clear: %v", err)
		}
		released, err := ack("release", 2, &no)
		if err != nil || released.Msg.Alarm.Version != 3 || released.Msg.Alarm.AckAt != nil || released.Msg.Alarm.AckActorPseudonymId != "" {
			t.Fatalf("release: %v %v", released, err)
		}
		update := c.alarm(t, uri, "db01", "Backups stopped")
		if update.Id != first.Id || update.Version != 4 || update.SpecificProblem != "Backups stopped" {
			t.Fatal(update)
		}
		if _, err := clear("stale", 3, "Stale"); connect.CodeOf(err) != connect.CodeAborted {
			t.Fatalf("stale clear: %v", err)
		}
		if again, err := ack("release", 2, &no); err != nil || !proto.Equal(again.Msg, released.Msg) {
			t.Fatalf("release replay: %v %v", again, err)
		}
		page("TRIGGERED")
		cleared, err := clear("clear", 4, "Backups restarted")
		if err != nil || cleared.Msg.AuditSeal == nil || cleared.Msg.Alarm.Version != 5 || cleared.Msg.Alarm.ClearedAt == nil || cleared.Msg.Alarm.PerceivedSeverity != v1.SeverityLevel_SEVERITY_LEVEL_CLEARED {
			t.Fatalf("clear: %v %v", cleared, err)
		}
		page("RESOLVED")
		if _, err := ack("late", 5, &yes); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("ack after clear: %v", err)
		}
		if _, err := clear("again", 5, "Late"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("second clear: %v", err)
		}
		next := c.alarm(t, uri, "db01", "Disk full again")
		if next.Id == first.Id || next.Version != 1 || next.ClearedAt != nil || next.AckAt != nil {
			t.Fatalf("reused cleared alarm: %v", next)
		}
		if replay, err := clear("clear", 4, "Backups restarted"); err != nil || !proto.Equal(replay.Msg, cleared.Msg) || !proto.Equal(get(), cleared.Msg.Alarm) {
			t.Fatalf("clear replay: %v %v", replay, err)
		}
		if row, err := read(next.Id); err != nil || !proto.Equal(row, next) {
			t.Fatalf("new alarm lost: %v %v", row, err)
		}
		if c.cp.State.PGStore != nil {
			_, _, events, _ := alarmCounts(t, c.tenant)
			if events != 6 {
				t.Fatalf("expected one relay event per version, got %d", events)
			}
		}
	})
}

func TestAlarmOriginSeparatesEventsAndSurvivesRetirement(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		if c.cp.State.Graph == nil {
			_, root := c.cp.State.ProviderIDs()
			c.cp.State.Graph = graph.NewEngine(root)
		}
		register := func(name string) *v1.ConnectorBinding {
			t.Helper()
			res, err := c.cp.RegisterConnectorBinding(ctx, v101AuthReq(&v1.RegisterConnectorBindingRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), Name: name,
				ConnectorType: "observability.otel", ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://tenants/" + c.tenant + "/metrics", ConfigPayloadJson: "{}"}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg.Binding
		}
		a, b := register("Main"), register("Standby")
		send := func(source, key string, severity v1.SeverityLevel) (*v1.IngestAlarmResponse, error) {
			req := &v1.IngestAlarmRequest{IdempotencyKey: key, TenantId: c.tenant, ExternalAlarmId: "42", DedupFingerprint: "alarm-42", SourceConnectorBindingId: source, SpecificProblem: "Replication stalled", PerceivedSeverity: severity, AffectedResourceUri: "sid:resource:server:standby"}
			res, err := c.cp.IngestAlarm(ctx, v101AuthReq(req, c.token))
			if err != nil {
				return nil, err
			}
			return res.Msg, nil
		}
		critical := v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL
		reports := map[string]*v1.IngestAlarmResponse{}
		var incident string
		for _, source := range []string{a.Id, b.Id, ""} {
			first, err := send(source, "firing", critical)
			if err != nil || first.Alarm.SourceConnectorBindingId != source || first.Deduplicated || first.Alarm.Version != 1 || first.CorrelatedWorkItemId == "" {
				t.Fatalf("first report %q: %v %v", source, first, err)
			}
			if incident != "" && first.CorrelatedWorkItemId != incident {
				t.Fatalf("duplicate incident: %v", first)
			}
			incident = first.CorrelatedWorkItemId
			if again, err := send(strings.ToUpper(source), "firing", critical); err != nil || !proto.Equal(again, first) {
				t.Fatalf("event replay %q: %v %v", source, again, err)
			}
			reports[source] = first
		}
		for _, change := range []*v1.IngestAlarmRequest{
			{AffectedResourceUri: "sid:resource:server:other"},
			{AffectedResourceUri: "sid:resource:server:standby", ConnectorBindingId: b.Id},
		} {
			change.TenantId, change.SourceConnectorBindingId = c.tenant, a.Id
			change.DedupFingerprint, change.IdempotencyKey = "alarm-42", id.NewV7()
			change.PerceivedSeverity = v1.SeverityLevel_SEVERITY_LEVEL_CLEARED
			if _, err := c.cp.IngestAlarm(ctx, v101AuthReq(change, c.token)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
				t.Fatalf("wrong target cleared an alarm: %v", err)
			}
		}
		if _, err := send(id.NewV7(), "firing", critical); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("missing binding: %v", err)
		}
		if _, err := send(a.Id, "", critical); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("missing event ID: %v", err)
		}
		if _, err := send(a.Id, "unknown", v1.SeverityLevel(99)); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("invalid severity: %v", err)
		}
		resolved, err := send(b.Id, "stable", v1.SeverityLevel_SEVERITY_LEVEL_CLEARED)
		if err != nil || resolved.Alarm.Id != reports[b.Id].Alarm.Id || resolved.Alarm.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED || !resolved.Deduplicated {
			t.Fatalf("recovery: %v %v", resolved, err)
		}
		pause, err := c.cp.UpdateConnectorBinding(ctx, v101AuthReq(&v1.UpdateConnectorBindingRequest{IdempotencyKey: "pause", TenantId: c.tenant, ConnectorBindingId: a.Id, ExpectedVersion: a.Version, Enabled: proto.Bool(false)}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := send(a.Id, "disabled", critical); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("disabled binding: %v", err)
		}
		if _, err := c.cp.DeleteConnectorBinding(ctx, v101AuthReq(&v1.DeleteConnectorBindingRequest{TenantId: c.tenant, ConnectorBindingId: a.Id, ExpectedVersion: pause.Msg.Binding.Version, IdempotencyKey: "retire"}, c.token)); err != nil {
			t.Fatal(err)
		}
		if _, err := send(a.Id, "late", critical); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("late update after retirement: %v", err)
		}
		if again, err := send(a.Id, "firing", critical); err != nil || !proto.Equal(again, reports[a.Id]) {
			t.Fatalf("retired source receipt: %v %v", again, err)
		}
		current, err := send("", "unbound", critical)
		if err != nil || current.Alarm.Id != reports[""].Alarm.Id || current.Alarm.Version != 2 {
			t.Fatalf("unbound update: %v %v", current, err)
		}
		rows, err := c.cp.ListAlarms(ctx, v101AuthReq(&v1.ListAlarmsRequest{TenantIds: []string{c.tenant}, WorkItemId: strings.ToUpper(incident)}, c.token))
		if err != nil || len(rows.Msg.Alarms) != 3 {
			t.Fatalf("alarm history: %v %v", rows, err)
		}
		found := false
		for _, row := range rows.Msg.Alarms {
			if proto.Equal(row, reports[a.Id].Alarm) {
				found = true
			}
		}
		if !found {
			t.Fatalf("earlier source lost: %v", rows.Msg)
		}
	})
}
