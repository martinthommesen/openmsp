package hub

import (
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/sla"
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
