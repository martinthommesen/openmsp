package server

import (
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func windowRequest(tenant string, kind v1.MaintenanceWindowKind, start time.Time) *v1.UpsertMaintenanceWindowRequest {
	return &v1.UpsertMaintenanceWindowRequest{
		IdempotencyKey: id.NewV7(), TenantId: tenant, Title: "Database maintenance", WindowKind: kind,
		AffectedSidUris: []string{"sid:resource:rds:payments"}, StartsAt: timestamppb.New(start), EndsAt: timestamppb.New(start.Add(time.Hour)),
	}
}

func TestActiveMaintenanceEffects(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	tenant := id.DemoTenantFjordBankID
	req := windowRequest(tenant, suppressAlarms, now)
	w, err := scheduleWindow(req, tenant, id.NewV7(), nil, now)
	if err != nil {
		t.Fatal(err)
	}
	windows := []*v1.MaintenanceWindow{w}
	alarm := &v1.IngestAlarmRequest{TenantId: tenant, AffectedResourceUri: req.AffectedSidUris[0]}
	suppress := func(at time.Time) bool { return alarmFromRequest(alarm, windows, at).SuppressedByMaintId == w.Id }
	policy := actionPolicy{windows: windows}
	if suppress(now.Add(-1)) || !suppress(now) || !suppress(now.Add(time.Hour-1)) || suppress(now.Add(time.Hour)) || policy.frozen(alarm.AffectedResourceUri, now) {
		t.Fatal("expected suppression only in [start,end)")
	}
	w.WindowKind = freezeChanges
	if suppress(now) || !policy.frozen(alarm.AffectedResourceUri, now) || policy.frozen("sid:resource:rds:other", now) || policy.frozen("", now) {
		t.Fatal("change freeze must affect the named target only and keep alarms visible")
	}
	w.AffectedSidUris = nil
	if !policy.frozen("", now) || suppress(now) {
		t.Fatal("tenant freeze must preserve alarms")
	}
	w.CancelledAt = timestamppb.New(now)
	if policy.frozen("", now) {
		t.Fatal("cancelled freeze blocked automation")
	}
}

func TestMaintenanceCommands(t *testing.T) {
	_, cp, _, lead, _ := v101StartMemServer(t)
	exerciseMaintenance(t, cp, id.DemoTenantFjordBankID, lead)
}

func TestPostgresMaintenanceCommands(t *testing.T) {
	mem, _, _, _, _ := v101StartMemServer(t)
	for _, role := range []string{"client_admin", "msp_lead", "msp_operator"} {
		t.Run(role, func(t *testing.T) {
			st, sess, actor := postgresCommandState(t)
			st.Config, st.TokenAuth = mem.Config, mem.TokenAuth
			bound := ""
			if role == "client_admin" {
				bound = sess.WriteTenantID
			}
			_, token := bearerOption(t, st, actor.SubjectID, role, bound)
			exerciseMaintenance(t, NewControlPlaneServer(st), sess.WriteTenantID, token)
		})
	}
}

func exerciseMaintenance(t *testing.T, cp *ControlPlaneServer, tenant, lead string) {
	t.Helper()
	now := time.Now()
	save := func(m *v1.UpsertMaintenanceWindowRequest) (*v1.MaintenanceWindow, error) {
		res, err := cp.UpsertMaintenanceWindow(t.Context(), v101AuthReq(m, lead))
		if err != nil {
			return nil, err
		}
		if res.Msg.AuditSeal == nil {
			t.Fatal("missing schedule audit seal")
		}
		return res.Msg.MaintenanceWindow, nil
	}
	for name, edit := range map[string]func(*v1.UpsertMaintenanceWindowRequest){
		"title":              func(m *v1.UpsertMaintenanceWindowRequest) { m.Title = " " },
		"missing start":      func(m *v1.UpsertMaintenanceWindowRequest) { m.StartsAt = nil },
		"invalid interval":   func(m *v1.UpsertMaintenanceWindowRequest) { m.EndsAt = m.StartsAt },
		"invalid kind":       func(m *v1.UpsertMaintenanceWindowRequest) { m.WindowKind = 64 },
		"empty URI":          func(m *v1.UpsertMaintenanceWindowRequest) { m.AffectedSidUris = []string{" "} },
		"implicit tenant":    func(m *v1.UpsertMaintenanceWindowRequest) { m.AffectedSidUris = nil; m.WindowKind = freezeChanges },
		"tenant suppression": func(m *v1.UpsertMaintenanceWindowRequest) { m.AffectedSidUris = nil; m.TenantWide = true },
		"both scopes":        func(m *v1.UpsertMaintenanceWindowRequest) { m.WindowKind = freezeChanges; m.TenantWide = true },
		"version without id": func(m *v1.UpsertMaintenanceWindowRequest) { m.ExpectedVersion = 5 },
	} {
		m := windowRequest(tenant, suppressAlarms, now)
		edit(m)
		if _, err := save(m); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	m := windowRequest(tenant, suppressAlarms, now.Add(time.Hour))
	m.AffectedSidUris = append(m.AffectedSidUris, " "+m.AffectedSidUris[0])
	first, err := save(m)
	if err != nil || first.Version != 1 || len(first.AffectedSidUris) != 1 {
		t.Fatalf("create: %v %v", first, err)
	}
	m.IdempotencyKey = id.NewV7()
	if _, err := save(m); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("duplicate slot: %v", err)
	}
	m.WindowKind = freezeChanges
	m.TenantWide = true
	m.AffectedSidUris = nil
	m.MaintenanceWindowId = &first.Id
	m.ExpectedVersion = first.Version
	m.IdempotencyKey = id.NewV7()
	edited, err := save(m)
	if err != nil || edited.Version != 2 || len(edited.AffectedSidUris) > 0 || edited.Id != first.Id || edited.CreatedByPseudonymId != first.CreatedByPseudonymId {
		t.Fatalf("edit: %v %v", edited, err)
	}
	cancel := func(m *v1.CancelMaintenanceWindowRequest) (*connect.Response[v1.CancelMaintenanceWindowResponse], error) {
		return cp.CancelMaintenanceWindow(t.Context(), v101AuthReq(m, lead))
	}
	stale := &v1.CancelMaintenanceWindowRequest{IdempotencyKey: id.NewV7(), TenantId: tenant, MaintenanceWindowId: first.Id, ExpectedVersion: 1}
	if _, err := cancel(stale); connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("stale cancel: %v", err)
	}
	var won *v1.CancelMaintenanceWindowResponse
	type attempt struct {
		key    string
		result *connect.Response[v1.CancelMaintenanceWindowResponse]
		err    error
	}
	results := make(chan attempt, 2)
	for range 2 {
		go func() {
			req := proto.Clone(stale).(*v1.CancelMaintenanceWindowRequest)
			req.ExpectedVersion = edited.Version
			req.IdempotencyKey = id.NewV7()
			res, err := cancel(req)
			results <- attempt{req.IdempotencyKey, res, err}
		}()
	}
	var winnerKey string
	for range 2 {
		res := <-results
		if res.err == nil && won == nil {
			won, winnerKey = res.result.Msg, res.key
		} else if connect.CodeOf(res.err) != connect.CodeAborted {
			t.Errorf("concurrent cancellation: %v %v", res.result, res.err)
		}
	}
	if won == nil || won.MaintenanceWindow.Version != 3 || won.MaintenanceWindow.CancelledAt == nil || won.AuditSeal == nil {
		t.Fatalf("cancellation: %v", won)
	}
	stale.IdempotencyKey, stale.ExpectedVersion = winnerKey, edited.Version
	again, err := cancel(stale)
	if err != nil || !proto.Equal(won, again.Msg) {
		t.Fatalf("lost cancellation receipt: %v %v", again, err)
	}
	m.MaintenanceWindowId = nil
	m.ExpectedVersion = 0
	m.IdempotencyKey = id.NewV7()
	replacement, err := save(m)
	if err != nil || replacement.Id == first.Id {
		t.Fatalf("replacement: %v %v", replacement, err)
	}
	res, err := cp.ListMaintenanceWindows(t.Context(), v101AuthReq(&v1.ListMaintenanceWindowsRequest{TenantId: tenant}, lead))
	if err != nil || len(res.Msg.Windows) != 2 {
		t.Fatalf("history: %v %v", res, err)
	}
	for _, w := range res.Msg.Windows {
		if !proto.Equal(w, won.MaintenanceWindow) && !proto.Equal(w, replacement) {
			t.Fatalf("stored window mismatch: %v", w)
		}
	}
}

func TestPostgresMaintenanceReleasePagesOnce(t *testing.T) {
	st, sess, actor := postgresCommandState(t)
	mem, _, _, _, _ := v101StartMemServer(t)
	st.Config, st.TokenAuth = mem.Config, mem.TokenAuth
	st.Graph = graph.NewEngine(sess.AuthorizedTenantIDs[1])
	postgresPager(t, st, sess, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })
	_, lead := bearerOption(t, st, actor.SubjectID, "client_admin", sess.WriteTenantID)
	cp := NewControlPlaneServer(st)
	tenant := sess.WriteTenantID
	start := windowRequest(tenant, suppressAlarms, time.Now().Add(-time.Minute))
	win, err := cp.UpsertMaintenanceWindow(t.Context(), v101AuthReq(start, lead))
	if err != nil {
		t.Fatal(err)
	}
	w := win.Msg.MaintenanceWindow
	state := v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED
	severity := v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL
	ingest := func() *v1.IngestAlarmResponse {
		req := &v1.IngestAlarmRequest{IdempotencyKey: id.NewV7(), TenantId: tenant, ExternalAlarmId: "db", DedupFingerprint: "db", AffectedResourceUri: start.AffectedSidUris[0], AlarmState: state, PerceivedSeverity: severity, SpecificProblem: "Slow queries"}
		res, err := cp.IngestAlarm(postgresWorkerContext(t, sess), connect.NewRequest(req))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg
	}
	alarm := ingest()
	if alarm.Alarm.Version != 1 || !alarm.SuppressedByMaintenance || alarm.Alarm.SuppressedByMaintId != w.Id || alarm.CorrelatedWorkItemId != "" {
		t.Fatalf("suppressed: %v", alarm)
	}
	_, err = cp.CancelMaintenanceWindow(t.Context(), v101AuthReq(&v1.CancelMaintenanceWindowRequest{IdempotencyKey: id.NewV7(), TenantId: tenant, MaintenanceWindowId: w.Id, ExpectedVersion: w.Version}, lead))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := st.PGStore.GetAlarm(t.Context(), sess, tenant, alarm.Alarm.Id)
	if err != nil || stored.SuppressedByMaintId != w.Id {
		t.Fatalf("lost provenance: %v %v", stored, err)
	}
	for version := int64(2); version <= 3; version++ {
		after := ingest()
		if after.Alarm.Version != version || !after.Deduplicated || after.Alarm.Id != alarm.Alarm.Id || after.SuppressedByMaintenance || after.CorrelatedWorkItemId == "" {
			t.Fatalf("after: %v", after)
		}
	}
	pages, err := cp.ListIncidentPages(t.Context(), v101AuthReq(&v1.ListIncidentPagesRequest{TenantId: tenant}, lead))
	if err != nil || len(pages.Msg.Pages) != 1 || pages.Msg.Pages[0].AlarmId != alarm.Alarm.Id {
		t.Fatalf("expected one page for the released alarm: %v %v", pages, err)
	}

	for i, want := range []bool{true, false} {
		ack, err := cp.AcknowledgeAlarm(t.Context(), v101AuthReq(&v1.AcknowledgeAlarmRequest{
			IdempotencyKey: id.NewV7(), TenantId: tenant, AlarmId: alarm.Alarm.Id, Acknowledged: &want, ExpectedVersion: int64(3 + i),
		}, lead))
		if err != nil {
			t.Fatal(err)
		}
		row := ack.Msg.Alarm
		if row.Version != int64(4+i) || (row.AckAt != nil) != want || (row.AckActorPseudonymId != "") != want {
			t.Fatalf("acknowledge %t: %v", want, row)
		}
	}
	state = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
	cleared := ingest()
	if cleared.Alarm.Id != alarm.Alarm.Id || cleared.Alarm.Version != 6 || cleared.Alarm.PerceivedSeverity != v1.SeverityLevel_SEVERITY_LEVEL_CLEARED {
		t.Fatalf("clear: %v", cleared)
	}
	pages, err = cp.ListIncidentPages(t.Context(), v101AuthReq(&v1.ListIncidentPagesRequest{TenantId: tenant}, lead))
	if err != nil || len(pages.Msg.Pages) != 1 || pages.Msg.Pages[0].Status != "RESOLVED" {
		t.Fatalf("page still active after upstream clear: %v %v", pages, err)
	}
	state = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED
	severity = v1.SeverityLevel_SEVERITY_LEVEL_WARNING
	fresh := ingest()
	if fresh.Alarm.Id == alarm.Alarm.Id || fresh.Alarm.Version != 1 || fresh.Deduplicated {
		t.Fatalf("new incident: %v", fresh)
	}
	severity = v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL
	escalated := ingest()
	if escalated.Alarm.Version != 2 || escalated.Alarm.Id != fresh.Alarm.Id {
		t.Fatalf("escalated: %v", escalated)
	}
	pages, err = cp.ListIncidentPages(t.Context(), v101AuthReq(&v1.ListIncidentPagesRequest{TenantId: tenant, Statuses: []string{"TRIGGERED"}}, lead))
	if err != nil || len(pages.Msg.Pages) != 1 || pages.Msg.Pages[0].AlarmId != fresh.Alarm.Id {
		t.Fatalf("missed severity increase: %v %v", pages, err)
	}
}
