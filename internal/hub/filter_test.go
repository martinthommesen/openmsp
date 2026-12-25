package hub

import "testing"

func TestWebhookEventFilter(t *testing.T) {
	for _, bad := range []string{
		"&", "contains", "contains=%20", "eventType=", "eventType=AlarmCreateEvent",
		"eventType=" + WorkItemUpserted, "contains=true&contains=false",
		"contains=%xy", "contains=%FF", "?contains=stale", "other=abc", "eventType=" + AlarmUpdated + "&eventType=" + AlarmUpdated,
	} {
		if _, err := ParseFilter(Alarm, bad); err == nil {
			t.Errorf("unexpected filter accepted: %s", bad)
		}
	}
	data := []byte(`{"resource":"Billing + Support & R&D","summary":"io.openmsp.v1.alarm.updated"}`)
	for _, tc := range []struct {
		query           string
		upsert, updated bool
	}{
		{"", true, true},
		{"eventType=" + AlarmUpdated, false, true},
		{"eventType=" + AlarmUpserted + "&contains=billing+%2B+support+%26+R%26D", true, false},
		{"contains=missing", false, false},
		{"contains=" + AlarmUpserted, false, false},
	} {
		f, err := ParseFilter(Alarm, tc.query)
		if err != nil || f.Matches(AlarmUpserted, data) != tc.upsert || f.Matches(AlarmUpdated, data) != tc.updated {
			t.Errorf("filter %q: upsert=%v, update=%v, err=%v", tc.query, f.Matches(AlarmUpserted, data), f.Matches(AlarmUpdated, data), err)
		}
	}
}
