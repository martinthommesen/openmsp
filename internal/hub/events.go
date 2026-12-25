// Package hub defines the TMF routes and event types shared by publishers
// and subscribers. Only structured routing fields select an API.
package hub

import (
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/sla"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	TroubleTicket = "TMF621"
	Usage         = "TMF635"
	Service       = "TMF638"
	Resource      = "TMF639"
	ServiceOrder  = "TMF641"
	Alarm         = "TMF642"
	Change        = "TMF655"
	Problem       = "TMF656"

	WorkItemUpserted  = "io.openmsp.v1.work_item.upserted"
	AlarmUpserted     = "io.openmsp.v1.alarm.upserted"
	AlarmUpdated      = "io.openmsp.v1.alarm.updated"
	UsageGenerated    = "io.openmsp.v1.metering.usage_statement.generated"
	TopologyAssertion = "io.openmsp.v1.topology.assertion"
)

func WorkAPI(kind v1.WorkItemKind) string {
	switch kind {
	case v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET:
		return TroubleTicket
	case v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER:
		return ServiceOrder
	case v1.WorkItemKind_WORK_ITEM_KIND_CHANGE:
		return Change
	case v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM:
		return Problem
	}
	return ""
}

func TopologyAPI(layer string) string {
	switch layer {
	case "customer_facing_service":
		return Service
	case "resource", "resource_facing_service":
		return Resource
	}
	return ""
}

// TimerUpdates describes a single consistent snapshot after all clocks have
// advanced. Two clocks can cross the same threshold in a single tick.
func TimerUpdates(wi *v1.WorkItem, step sla.TickResult) ([]string, []byte, error) {
	payload, err := protojson.Marshal(&v1.WorkItem{
		Id: wi.Id, TenantId: wi.TenantId, Kind: wi.Kind, DisplayKey: wi.DisplayKey, SlaTimers: wi.SlaTimers,
	})
	if err != nil {
		return nil, nil, err
	}
	const prefix = "io.openmsp.v1.sla."
	if len(step.Escalations) == 0 {
		return []string{prefix + "state_changed"}, payload, nil
	}
	events := make([]string, 0, len(step.Escalations))
	for _, e := range step.Escalations {
		events = append(events, prefix+e.ThresholdKind)
	}
	return events, payload, nil
}

// Matches requires each nonempty term (or the value after '=') to occur
// in the event type or data. The filter is a text search, not a JSON path.
func Matches(filter, eventType string, payload []byte) bool {
	if filter == "" {
		return true
	}
	eventType = strings.ToLower(eventType)
	var text string
	for clause := range strings.SplitSeq(filter, "&") {
		if _, value, ok := strings.Cut(clause, "="); ok {
			clause = value
		}
		term := strings.ToLower(strings.TrimSpace(clause))
		if term == "" || strings.Contains(eventType, term) {
			continue
		}
		if text == "" {
			text = strings.ToLower(string(payload))
		}
		if !strings.Contains(text, term) {
			return false
		}
	}
	return true
}
