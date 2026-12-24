package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
	"google.golang.org/protobuf/proto"
)

func alarmCounts(t *testing.T, tenant string) (alarms, tickets, events, dispatches int) {
	t.Helper()
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	err = conn.QueryRow(ctx, `
        SELECT (SELECT count(*) FROM signals_alarms WHERE tenant_id=$1),
               (SELECT count(*) FROM work_items WHERE tenant_id=$1),
               count(*) FILTER (WHERE entity_type='alarm'),
               count(*) FILTER (WHERE entity_type='temporal_dispatch')
          FROM wal_relay_events WHERE tenant_id=$1`, tenant).Scan(&alarms, &tickets, &events, &dispatches)
	if err != nil {
		t.Fatal(err)
	}
	return
}

func TestPostgresIngestAlarmCommitsLinkedEventOnce(t *testing.T) {
	state, sess, _ := postgresCommandState(t)
	tenant := sess.WriteTenantID
	ctx := postgresWorkerContext(t, sess)
	caller, _ := CallerFromInternalWorkerContext(ctx)
	state.Graph = graph.NewEngine(sess.AuthorizedTenantIDs[1])
	state.Temporal = temporal.NewRecorderBridge(state.KMS)
	cp := NewControlPlaneServer(state)
	source, target := id.NewV7(), id.NewV7()
	for binding, kind := range map[string]string{source: "observability.prometheus-alertmanager", target: "gitops.argocd"} {
		err := state.PGStore.CreateConnectorBinding(ctx, sess, &v1.ConnectorBinding{TenantId: tenant, Id: binding, Name: kind, ConnectorType: kind, ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://tenants/" + tenant + "/test", Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
	}
	req := &v1.IngestAlarmRequest{TenantId: tenant, IdempotencyKey: "first", AlarmType: "availability", ExternalAlarmId: "first", DedupFingerprint: "availability", SourceConnectorBindingId: source, ConnectorBindingId: target, SpecificProblem: "Service unavailable", ProbableCause: "Unavailable", PerceivedSeverity: v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL, AffectedResourceUri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api"}
	for _, afterTicket := range []bool{false, true} {
		fault := errors.New("interrupted correlation")
		_, err := runIdempotent(ctx, state, caller, tenant, openmspv1connect.OperationsServiceIngestAlarmProcedure, req.IdempotencyKey, req, func(ctx context.Context) (*v1.Alarm, error) {
			input := &v1.Alarm{TenantId: tenant, AlarmState: v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED, DedupFingerprint: req.DedupFingerprint, ExternalAlarmId: req.ExternalAlarmId, SpecificProblem: req.SpecificProblem, PerceivedSeverity: req.PerceivedSeverity, AffectedResourceUri: req.AffectedResourceUri}
			al, _, err := state.PGStore.IngestAlarm(ctx, sess, input, nil, func(ctx context.Context, al *v1.Alarm) (string, error) {
				if afterTicket {
					if _, _, err := cp.createWorkItemContext(ctx, caller, incidentRequest(al), false); err != nil {
						return "", err
					}
				}
				return "", fault
			})
			return al, err
		})
		if !errors.Is(err, fault) {
			t.Fatalf("after ticket=%v: %v", afterTicket, err)
		}
		if a, w, e, d := alarmCounts(t, tenant); a+w+e+d != 0 {
			t.Fatalf("leaked alarm=%d ticket=%d alarm event=%d dispatch=%d", a, w, e, d)
		}
	}
	res, err := cp.IngestAlarm(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	wi := res.Msg.CorrelatedWorkItemId
	if wi == "" || res.Msg.Alarm.WorkItemId != wi || res.Msg.Deduplicated {
		t.Fatalf("incomplete linkage: %v", res.Msg)
	}
	again, err := cp.IngestAlarm(ctx, connect.NewRequest(req))
	if err != nil || !proto.Equal(res.Msg, again.Msg) {
		t.Fatalf("unstable response: %v %v", again, err)
	}
	if len(state.Temporal.RecordedDispatches()) != 0 {
		t.Fatal("workflow bypassed the outbox")
	}
	if a, w, e, d := alarmCounts(t, tenant); a != 1 || w != 1 || e != 1 || d != 1 {
		t.Fatalf("alarm=%d ticket=%d alarm event=%d dispatch=%d", a, w, e, d)
	}
	conn, err := pgx.Connect(ctx, os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var linked string
	var payload []byte
	err = conn.QueryRow(ctx, `
        SELECT a.tokenized_payload->>'work_item_id',d.tokenized_payload
          FROM wal_relay_events a JOIN wal_relay_events d USING(tenant_id)
         WHERE a.tenant_id=$1 AND a.entity_type='alarm' AND d.entity_type='temporal_dispatch'`, tenant).Scan(&linked, &payload)
	if err != nil || linked != wi {
		t.Fatalf("event link %q %v", linked, err)
	}
	var env dispatch.Envelope
	if err := json.Unmarshal(payload, &env); err != nil {
		t.Fatal(err)
	}
	if in := env.IncidentInput; in == nil || in.WorkItemID != wi || in.SourceConnectorBindingID != source || in.ConnectorBindingID != target || in.AlarmID != res.Msg.Alarm.Id {
		t.Fatalf("incorrect workflow payload: %+v", in)
	}
	req.IdempotencyKey = "update"
	updated, err := cp.IngestAlarm(ctx, connect.NewRequest(req))
	if err != nil || !updated.Msg.Deduplicated || updated.Msg.Alarm.WorkItemId != wi {
		t.Fatalf("duplicate: %v %v", updated, err)
	}
	if a, w, e, d := alarmCounts(t, tenant); a != 1 || w != 1 || e != 2 || d != 1 {
		t.Fatalf("duplicate alarm=%d ticket=%d alarm event=%d dispatch=%d", a, w, e, d)
	}
}

func TestPostgresConcurrentFingerprintsShareOneTicket(t *testing.T) {
	// Some writers wait on incident and fingerprint locks. The lock holder
	// must finish the impact read on the connection it already owns.
	limitCommandPool(t, 2)
	state, sess, _ := postgresCommandState(t)
	ctx, cancel := context.WithTimeout(postgresWorkerContext(t, sess), 20*time.Second)
	defer cancel()
	state.Graph = graph.NewEngine(sess.AuthorizedTenantIDs[1])
	cp := NewControlPlaneServer(state)
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			req := &v1.IngestAlarmRequest{TenantId: sess.WriteTenantID, IdempotencyKey: fmt.Sprint(i), ExternalAlarmId: fmt.Sprint(i % 3), DedupFingerprint: fmt.Sprint(i % 3), AffectedResourceUri: "sid:resource:k8s:deploy/example", SpecificProblem: "Test", PerceivedSeverity: v1.SeverityLevel_SEVERITY_LEVEL_MAJOR}
			res, err := cp.IngestAlarm(ctx, connect.NewRequest(req))
			if err != nil || res.Msg.GetCorrelatedWorkItemId() == "" {
				t.Errorf("correlation: %v %v", res, err)
			}
		})
	}
	wg.Wait()
	if a, w, e, d := alarmCounts(t, sess.WriteTenantID); a != 3 || w != 1 || e != 6 || d != 3 {
		t.Fatalf("alarm=%d ticket=%d alarm event=%d dispatch=%d", a, w, e, d)
	}
}

func TestPostgresRepairActiveAlarmWithoutIncident(t *testing.T) {
	state, sess, _ := postgresCommandState(t)
	ctx := postgresWorkerContext(t, sess)
	state.Graph = graph.NewEngine(sess.AuthorizedTenantIDs[1])
	cp := NewControlPlaneServer(state)
	tenant := sess.WriteTenantID
	req := &v1.IngestAlarmRequest{TenantId: tenant, DedupFingerprint: "missing-link", ExternalAlarmId: "check", SpecificProblem: "Test", PerceivedSeverity: v1.SeverityLevel_SEVERITY_LEVEL_MAJOR, AffectedResourceUri: "sid:resource:k8s:deploy/example"}
	conn, err := pgx.Connect(ctx, os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var alarmID string
	err = conn.QueryRow(ctx, `
        INSERT INTO signals_alarms(tenant_id,external_alarm_id,dedup_fingerprint,perceived_severity,alarm_state,specific_problem,affected_resource_uri)
        VALUES ($1,$2,$3,'major','raised',$4,$5) RETURNING id::text`, tenant, req.ExternalAlarmId, req.DedupFingerprint, req.SpecificProblem, req.AffectedResourceUri).Scan(&alarmID)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		res, err := cp.IngestAlarm(ctx, connect.NewRequest(req))
		if err != nil || !res.Msg.Deduplicated || res.Msg.Alarm.Id != alarmID || res.Msg.CorrelatedWorkItemId == "" {
			t.Fatalf("repair: %v %v", res, err)
		}
	}
	if a, w, e, d := alarmCounts(t, tenant); a != 1 || w != 1 || e != 2 || d != 1 {
		t.Fatalf("alarm=%d ticket=%d alarm event=%d dispatch=%d", a, w, e, d)
	}
}
