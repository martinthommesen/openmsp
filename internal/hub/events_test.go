package hub

import (
	"slices"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/schemas/webhooks"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestWorkNotifications(t *testing.T) {
	for kind, api := range map[v1.WorkItemKind]string{
		v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET: "TMF621",
		v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER:  "TMF641",
		v1.WorkItemKind_WORK_ITEM_KIND_CHANGE:         "TMF655",
		v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM:        "TMF656",
	} {
		wi := &v1.WorkItem{Id: "incident", Kind: kind, SlaTimers: []*v1.SlaTimerSnapshot{{MetricKind: "resolution"}, {MetricKind: "first_response"}}}
		events, raw, err := TimerUpdates(wi, sla.TickResult{Notify: true, Escalations: []sla.Escalation{{ThresholdKind: "warned_90"}}})
		if err != nil || len(events) != 1 || events[0] != "io.openmsp.v1.sla.warned_90" {
			t.Fatalf("expected a warning for %v: %v, %v", kind, events, err)
		}
		var update v1.WorkItem
		if err := protojson.Unmarshal(raw, &update); err != nil || WorkAPI(update.Kind) != api || len(update.SlaTimers) != 2 {
			t.Errorf("%s: expected both clocks on their work item's route: %s %v", api, raw, err)
		}
	}
	if WorkAPI(0) != "" || WorkAPI(999) != "" {
		t.Fatal("unknown kinds must not default to tickets")
	}
}

func TestTopologyNotifications(t *testing.T) {
	for layer, api := range map[string]string{
		"customer_facing_service": "TMF638", "resource": "TMF639", "resource_facing_service": "TMF639", "change_event": "", "party": "", "": "",
	} {
		if got := TopologyAPI(layer); got != api {
			t.Errorf("layer %q: got %q, want %q", layer, got, api)
		}
	}
}

func TestProducerTypesMatchCatalog(t *testing.T) {
	wi := &v1.WorkItem{Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET}
	work := []string{WorkItemUpserted}
	for _, threshold := range []string{"", "warned_75", "warned_90", "breached"} {
		step := sla.TickResult{Notify: true}
		if threshold != "" {
			step.Escalations = []sla.Escalation{{ThresholdKind: threshold}}
		}
		events, _, err := TimerUpdates(wi, step)
		if err != nil {
			t.Fatal(err)
		}
		work = append(work, events...)
	}
	for api, events := range map[string][]string{
		TroubleTicket: work, ServiceOrder: work, Problem: work, Change: work,
		Service: {TopologyAssertion}, Resource: {TopologyAssertion}, Alarm: {AlarmUpserted, AlarmUpdated}, Usage: {UsageGenerated},
	} {
		if got := webhooks.Types(api); !slices.Equal(got, events) {
			t.Errorf("%s publishes %v, catalog lists %v", api, events, got)
		}
	}
}
