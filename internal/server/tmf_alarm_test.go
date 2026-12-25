package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestTMFAlarmPagesAndCurrentPermission(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		mux := http.NewServeMux()
		c.cp.mountTMFAlarms(mux, "/tmf-api")
		request := func(token, suffix string, status int) *httptest.ResponseRecorder {
			t.Helper()
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/tmf-api/alarmManagement/v5/alarm"+suffix, nil)
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != status {
				t.Fatalf("GET %s: got %d, want %d: %s", suffix, w.Code, status, w.Body.String())
			}
			return w
		}

		const resource = "sid:resource:server:alarms"
		c.alarm(t, resource, id.NewV7(), "Ignore a different severity")
		add := func(name string) *v1.Alarm {
			t.Helper()
			res, err := c.cp.IngestAlarm(ctx, v101AuthReq(&v1.IngestAlarmRequest{TenantId: c.tenant, ExternalAlarmId: name, IdempotencyKey: id.NewV7(), AffectedResourceUri: resource}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			return res.Msg.Alarm
		}
		a, b := add("sensor-a"), add("sensor-b")
		const query = "?perceivedSeverity=Indeterminate&state=RAISED&ackState=unacknowledged&limit=1&fields=ackState,perceivedSeverity"
		check := func(suffix string, want int, count, key string) {
			t.Helper()
			resp := request(c.token, suffix, want)
			var rows []map[string]any
			if err := json.Unmarshal(resp.Body.Bytes(), &rows); err != nil || len(rows) != 1 || resp.Header().Get("X-Total-Count") != count || resp.Header().Get("X-Result-Count") != "1" ||
				rows[0]["id"] != key || rows[0]["perceivedSeverity"] != "indeterminate" || rows[0]["ackState"] != "unacknowledged" || rows[0]["alarmType"] != nil {
				t.Fatalf("bad page: %v %s: %v", resp.Header(), resp.Body.String(), err)
			}
		}
		check(query, 206, "2", b.Id)
		check(query+"&offset=1&tenantId="+c.tenant, 206, "2", a.Id)
		request(c.token, query+"&tenantId=", 400)
		request(c.token, "/"+b.Id+"?tenantId="+id.NewV7(), 404)
		if resp := request(c.token, query+"&tenantId="+id.NewV7(), 200); resp.Header().Get("X-Total-Count") != "0" {
			t.Fatalf("wrong tenant: %s", resp.Body.String())
		}
		ack, err := c.cp.AcknowledgeAlarm(ctx, v101AuthReq(&v1.AcknowledgeAlarmRequest{
			TenantId: c.tenant, AlarmId: b.Id, Acknowledged: proto.Bool(true), ExpectedVersion: b.Version, IdempotencyKey: id.NewV7(),
		}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		check(query, 200, "1", a.Id)
		if _, err := c.cp.ClearAlarm(ctx, v101AuthReq(&v1.ClearAlarmRequest{TenantId: c.tenant, AlarmId: b.Id, ExpectedVersion: ack.Msg.Alarm.Version, IdempotencyKey: id.NewV7(), ClearReason: "Sensor recovered"}, c.token)); err != nil {
			t.Fatal(err)
		}
		var detail map[string]any
		if err := json.Unmarshal(request(c.token, "/"+b.Id, 200).Body.Bytes(), &detail); err != nil || detail["tenantId"] != c.tenant || detail["state"] != "cleared" || detail["ackState"] != "acknowledged" || detail["alarmClearedTime"] == nil || detail["ackStateChangeTime"] == nil || detail["alarmChangedTime"] == nil {
			t.Fatalf("alarm: %v %v", detail, err)
		}
		request(c.token, "/"+id.NewV7(), 404)
		user := c.scim(t).do("POST", "/Users", `{"userName":"alarm@tenant.example","externalId":"alarm-reader"}`, 201)["id"].(string)
		_, stale := bearerOption(t, c.cp.State, user, "client_it_staff", c.tenant)
		_, err = c.cp.UpsertPartyRole(ctx, v101AuthReq(&v1.UpsertPartyRoleRequest{TenantId: c.tenant, IdempotencyKey: id.NewV7(), RoleName: "Requester", EngagedSubjectId: user, SpicedbRelation: "client_requester"}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		if resp := request(stale, "", 200); resp.Header().Get("X-Total-Count") != "0" {
			t.Fatalf("stale role: %s", resp.Body.String())
		}
		request(stale, "/"+a.Id, 404)
		_, requester := bearerOption(t, c.cp.State, user, "client_requester", c.tenant)
		request(requester, "", 403)
		request(requester, "/"+b.Id, 403)
	})
}
