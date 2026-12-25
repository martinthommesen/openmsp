package oncall_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/oncall"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestRotationHandoff(t *testing.T) {
	a, b, c := id.DemoActorAstridID, id.DemoActorErikID, id.DemoActorHenrikID
	for _, tt := range []struct {
		name, zone              string
		interval, hour          int32
		start, at, primary, end string
	}{
		{"elapsed after first handoff", "UTC", 4, 9, "2026-11-01T19:30:00Z", "2026-11-01T19:30:00Z", a, "2026-11-01T21:00:00Z"},
		{"elapsed next", "UTC", 4, 9, "2026-11-01T19:30:00Z", "2026-11-01T21:00:00Z", b, "2026-11-02T01:00:00Z"},
		{"long calendar", "UTC", 24, 0, "0001-01-01T00:00:00Z", "9001-01-01T00:00:00Z", b, "9001-01-02T00:00:00Z"},
		{"long elapsed", "UTC", 1, 0, "0001-01-01T00:00:00Z", "9001-01-01T00:00:00Z", a, "9001-01-01T01:00:00Z"},
		{"spring", "Europe/Oslo", 24, 9, "2026-03-28T08:00:00Z", "2026-03-28T23:00:00Z", a, "2026-03-29T07:00:00Z"},
		{"autumn", "Europe/Oslo", 24, 9, "2026-10-24T07:00:00Z", "2026-10-25T07:30:00Z", a, "2026-10-25T08:00:00Z"},
		{"skipped handoff", "America/New_York", 24, 2, "2026-03-07T07:00:00Z", "2026-03-08T06:50:00Z", a, "2026-03-08T07:00:00Z"},
		{"start in gap", "Europe/Oslo", 24, 2, "2026-03-29T01:00:00Z", "2026-03-29T01:00:00Z", a, "2026-03-30T00:00:00Z"},
		{"first repeated hour", "Europe/Oslo", 24, 2, "2026-10-24T00:00:00Z", "2026-10-25T00:15:00Z", b, "2026-10-26T01:00:00Z"},
		{"half hour gap", "Australia/Lord_Howe", 24, 2, "2026-10-02T15:30:00Z", "2026-10-03T15:00:00Z", a, "2026-10-03T15:30:00Z"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			parse := func(str string) time.Time {
				v, err := time.Parse(time.RFC3339, str)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			schedule := &v1.OnCallSchedule{IanaTimezone: tt.zone, Layers: []*v1.OnCallRotationLayer{
				{RotationIntervalHours: tt.interval, HandoffHourLocal: tt.hour, ParticipantPseudonymIds: []string{a, b, c}, EffectiveFrom: timestamppb.New(parse(tt.start))},
			}}
			r, err := oncall.Resolve(schedule, nil, nil, parse(tt.at))
			if err != nil {
				t.Fatal(err)
			}
			if r.PrimaryResponderPseudonymId != tt.primary || !r.ShiftEndsAt.AsTime().Equal(parse(tt.end)) {
				t.Errorf("got %s until %s, want %s until %s", r.PrimaryResponderPseudonymId, r.ShiftEndsAt.AsTime(), tt.primary, tt.end)
			}
		})
	}
}

func TestLayerInputs(t *testing.T) {
	a := id.DemoActorAstridID
	now := time.Date(2028, 4, 20, 23, 33, 6, 0, time.UTC)
	for _, tc := range []struct {
		zone  string
		layer *v1.OnCallRotationLayer
	}{
		{"Local", &v1.OnCallRotationLayer{ParticipantPseudonymIds: []string{a}}},
		{"Europe/Missing", &v1.OnCallRotationLayer{ParticipantPseudonymIds: []string{a}}},
		{"UTC", nil},
		{"UTC", &v1.OnCallRotationLayer{ParticipantPseudonymIds: []string{""}}},
		{"UTC", &v1.OnCallRotationLayer{ParticipantPseudonymIds: []string{"lead"}}},
		{"UTC", &v1.OnCallRotationLayer{ParticipantPseudonymIds: []string{a, strings.ToUpper(a)}}},
		{"UTC", &v1.OnCallRotationLayer{ParticipantPseudonymIds: []string{a}, EffectiveFrom: &timestamppb.Timestamp{Nanos: -1}}},
		{"UTC", &v1.OnCallRotationLayer{ParticipantPseudonymIds: []string{a}, HandoffHourLocal: 24}},
		{"UTC", &v1.OnCallRotationLayer{ParticipantPseudonymIds: []string{a}, RotationIntervalHours: 8761}},
	} {
		if _, err := oncall.ValidateLayers(tc.zone, []*v1.OnCallRotationLayer{tc.layer}, now); err == nil {
			t.Errorf("accepted %v %v", tc.zone, tc.layer)
		}
	}
	raw := &v1.OnCallRotationLayer{ParticipantPseudonymIds: []string{strings.ToUpper(a), id.DemoActorErikID}}
	list, err := oncall.ValidateLayers("UTC", []*v1.OnCallRotationLayer{raw}, now)
	if err != nil {
		t.Fatal(err)
	}
	if raw.EffectiveFrom != nil || list[0].RotationIntervalHours != 168 || list[0].ParticipantPseudonymIds[0] != a || !list[0].EffectiveFrom.AsTime().Equal(now) {
		t.Fatalf("layer defaults: %v, input %v", list, raw)
	}
}

func TestTemporaryCoverage(t *testing.T) {
	a, b, c, d := id.DemoActorAstridID, id.DemoActorErikID, id.DemoActorHenrikID, id.NewV7()
	start := time.Date(2028, 7, 12, 9, 0, 0, 0, time.UTC)
	ts := func(hours int) *timestamppb.Timestamp {
		return timestamppb.New(start.Add(time.Duration(hours) * time.Hour))
	}
	sc := &v1.OnCallSchedule{TenantId: "tenant", Id: "schedule", IanaTimezone: "UTC", Layers: []*v1.OnCallRotationLayer{
		{ParticipantPseudonymIds: []string{a, b}, EffectiveFrom: ts(0), RotationIntervalHours: 24, HandoffHourLocal: 9},
		{ParticipantPseudonymIds: []string{a}, EffectiveFrom: ts(2), RotationIntervalHours: 24, HandoffHourLocal: 9},
		{ParticipantPseudonymIds: []string{c}, EffectiveFrom: ts(3), RotationIntervalHours: 24, HandoffHourLocal: 9},
	}}
	overrides := []*v1.OnCallOverride{
		{Id: "one", TenantId: sc.TenantId, ScheduleId: sc.Id, ResponderPseudonymId: d, StartsAt: ts(1), EndsAt: ts(10), CreatedAt: ts(-1)},
		{Id: "two", TenantId: sc.TenantId, ScheduleId: sc.Id, ResponderPseudonymId: a, StartsAt: ts(4), EndsAt: ts(5), CreatedAt: ts(-1)},
		{Id: "old", TenantId: sc.TenantId, ScheduleId: sc.Id, ResponderPseudonymId: b, StartsAt: ts(6), EndsAt: ts(8), CreatedAt: ts(-2)},
		{Id: "foreign", TenantId: "other", ScheduleId: sc.Id, ResponderPseudonymId: b, StartsAt: ts(0), EndsAt: ts(20), CreatedAt: ts(0)},
	}
	for range 2 {
		for _, tc := range []struct {
			at, end                   int
			primary, backup, override string
			inactive                  oncall.Unavailable
		}{
			{-1, 0, "", "", "", nil},
			{0, 1, a, b, "", nil},
			{1, 2, d, a, "one", nil},
			{2, 3, d, a, "one", nil},
			{3, 4, d, a, "one", nil},
			{4, 5, a, c, "two", nil},
			{5, 10, d, a, "one", nil},
			{6, 10, d, a, "one", nil},
			{10, 24, a, c, "", nil},
			{10, 24, c, b, "", oncall.Unavailable{a: true}},
			{6, 8, b, a, "old", oncall.Unavailable{d: true}},
			{4, 10, d, c, "one", oncall.Unavailable{a: true}},
			{10, 24, "", "", "", oncall.Unavailable{a: true, b: true, c: true, d: true}},
		} {
			r, err := oncall.Resolve(sc, overrides, tc.inactive, ts(tc.at).AsTime())
			if err != nil {
				t.Fatal(err)
			}
			if r.PrimaryResponderPseudonymId != tc.primary || r.SecondaryResponderPseudonymId != tc.backup || r.ActiveOverrideId != tc.override || r.ActiveOverride != (tc.override != "") || !r.ShiftEndsAt.AsTime().Equal(ts(tc.end).AsTime()) {
				t.Errorf("case %+v: got %v", tc, r)
			}
		}
		slices.Reverse(overrides)
	}
}
