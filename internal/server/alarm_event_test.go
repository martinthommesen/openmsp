package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestAlarmEventIdentityAndRecovery(t *testing.T) {
	_, cp, server, token, _ := v101StartMemServer(t)
	ctx := t.Context()
	tenant := id.DemoTenantOsloLogisticsID
	type accepted struct {
		Alarm     string `json:"alarmId"`
		Ticket    string `json:"correlatedWorkItemId"`
		Duplicate bool   `json:"deduplicated"`
	}
	post := func(event string, want int) accepted {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/ingest/v1/cloudevents", strings.NewReader(event))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/cloudevents+json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			var msg any
			_ = json.NewDecoder(resp.Body).Decode(&msg)
			t.Fatalf("got %d, want %d: %v", resp.StatusCode, want, msg)
		}
		var result accepted
		if want == http.StatusAccepted {
			if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || result.Alarm == "" {
				t.Fatalf("missing alarm: %#v, %v", result, err)
			}
		}
		return result
	}
	read := func(a accepted) *v1.Alarm {
		t.Helper()
		res, err := cp.GetAlarm(ctx, v101AuthReq(&v1.GetAlarmRequest{TenantId: tenant, AlarmId: a.Alarm}, token))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg.Alarm
	}
	event := func(source, key, subject, severity string) string {
		return fmt.Sprintf(`{"specversion":"1.0","tenantid":%q,"source":%q,"id":%q,"type":"alert","subject":%q,"data":{"severity":%q,"sidUri":"sid:resource:db:oslo:primary"}}`, tenant, source, key, subject, severity)
	}
	first := event("ø-b", "c", "high-lag", "error")
	for _, bad := range []string{
		first + " {}",
		strings.Replace(first, `"type":"alert"`, `"type":" "`, 1),
		strings.Replace(first, `"data":{`, `"data":{"tenantId":"other",`, 1),
		event("  ", "c", "high-lag", "critical"),
		event("a", " ", "high-lag", "critical"),
	} {
		post(bad, 400)
	}
	a := post(first, 202)
	if a.Ticket == "" || a.Duplicate || a != post(first, 202) {
		t.Fatalf("inconsistent first event: %v", a)
	}
	post(event("ø-b", "c", "high-lag", "minor"), 409)
	b := post(event("ø", "b-c", "high-lag", "critical"), 202)
	c := post(event("ø-b", "d", "disk-full", "critical"), 202)
	if a.Alarm == b.Alarm || c.Alarm == a.Alarm || b.Duplicate || c.Duplicate || b.Ticket != a.Ticket || c.Ticket != a.Ticket {
		t.Fatalf("distinct conditions on one ticket: %v %v %v", a, b, c)
	}
	clear := post(event("ø-b", "e", "high-lag", " OK "), 202)
	if clear.Alarm != a.Alarm || !clear.Duplicate || clear.Ticket != a.Ticket || post(first, 202) != a {
		t.Fatal(clear)
	}
	al := read(a)
	if al.DedupFingerprint != "ce-4:ø-b8:high-lag28:sid:resource:db:oslo:primary" || al.Version != 2 || al.ClearedAt == nil || al.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
		t.Fatal(al)
	}
	for _, active := range []accepted{b, c} {
		if x := read(active); x.Version != 1 || x.ClearedAt != nil {
			t.Fatal(x)
		}
	}
	unpaired := post(event("ø-b", "f", "unknown", "resolved"), 202)
	if unpaired.Ticket != "" || read(unpaired).ClearedAt == nil {
		t.Fatal(unpaired)
	}
	next := post(event("ø-b", "g", "high-lag", "page"), 202)
	if next.Alarm == a.Alarm || next.Ticket != a.Ticket || read(next).PerceivedSeverity != v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL {
		t.Fatal(next)
	}
}
