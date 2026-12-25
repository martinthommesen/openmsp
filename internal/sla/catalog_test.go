package sla

import (
	"testing"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestInvalidCatalogEntries(t *testing.T) {
	now := time.Date(2026, 5, 1, 14, 0, 0, 0, time.UTC)
	for name, policy := range map[string]*v1.SlaPolicy{
		"tier":           {TierCode: "unobtainium"},
		"empty interval": {ValidUntil: timestamppb.New(now)},
		"negative":       {TargetRules: []*v1.SlaTargetRule{{ResponseTargetSecs: -1, ResolutionTargetSecs: 90}}},
		"missing target": {TargetRules: []*v1.SlaTargetRule{{}}},
		"unknown kind":   {TargetRules: []*v1.SlaTargetRule{{Kind: 888, ResolutionTargetSecs: 60}}},
		"priority":       {TargetRules: []*v1.SlaTargetRule{{Priority: 6, ResponseTargetSecs: 3}}},
		"duplicate":      {TargetRules: []*v1.SlaTargetRule{{Priority: 2, ResolutionTargetSecs: 5}, {Priority: 2, ResponseTargetSecs: 10}}},
		"calendar":       {CalendarId: "missing"},
		"blank pause":    {PauseOnStates: []string{" "}},
		"routing":        {BreachRoutingSpecJson: "[]"},
	} {
		policy.Name = name
		if err := PreparePolicy(policy, now); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	for name, w := range map[string]string{
		"zero":  `[{"days":[0],"start":"01:00","end":"02:00"}]`,
		"start": `[{"days":[7],"start":"24:00","end":"02:00"}]`,
		"empty": `[{"days":[7],"start":"00:00","end":"00:00"}]`,
	} {
		if err := PrepareCalendar(&v1.BusinessCalendar{Name: name, IanaTimezone: "UTC", WeeklyWindowsJson: w}); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestPolicyAssignmentIncludesStartAndExcludesEnd(t *testing.T) {
	now := time.Date(2026, 5, 1, 14, 0, 0, 0, time.UTC)
	p := &v1.SlaPolicy{Name: "Holiday", ValidFrom: timestamppb.New(now), ValidUntil: timestamppb.New(now.Add(time.Hour))}
	if CanAssign(p, now.Add(-time.Microsecond)) || !CanAssign(p, now) || !CanAssign(p, now.Add(time.Hour-time.Microsecond)) || CanAssign(p, now.Add(time.Hour)) {
		t.Fatal("policy did not use a half-open interval")
	}
}
