package server

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestOnCallWorkerInput(t *testing.T) {
	page := &v1.IncidentPage{Id: "page-checkout", TenantId: id.DemoTenantFjordBankID, Summary: "P1 Checkout outage", PinnedPolicyVersion: 3, DeliveryStatus: "SKIPPED"}
	policy := &v1.EscalationPolicy{
		Id: "policy-checkout", TeamId: id.DemoTeamSrePaymentsID, Version: 3, FinalStepTimeoutSeconds: 180,
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, TargetKind: "schedule", TargetId: "sched-l1"},
			{StepNumber: 2, DelaySeconds: 60, TargetKind: "schedule", TargetId: "sched-l2"},
			{StepNumber: 3, DelaySeconds: 600, TargetKind: "team_lead", TargetId: id.DemoTeamSrePaymentsID},
		},
	}
	payload, err := json.Marshal(onCallDispatch(page, policy).OnCallInput)
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile("testdata/oncall-dispatch.json")
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if json.Unmarshal(payload, &got) != nil || json.Unmarshal(fixture, &want) != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("worker fixture differs from serialized dispatch %s", payload)
	}
}
