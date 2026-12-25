// Package serviceorder defines the accepted order shared by the control
// plane, transactional outbox and Temporal dispatcher.
package serviceorder

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

const Workflow = "serviceOrderFulfillmentWorkflow"

var Queue = v1.TemporalTaskQueue_TEMPORAL_TASK_QUEUE_CATALOG_V3.String()

func WorkflowID(tenant, order string) string {
	return "wf-order-" + tenant + "-" + order
}

type Plan struct {
	Provisioner    string `json:"provisioner"`
	BindingID      string `json:"connectorBindingId,omitempty"`
	BindingVersion int64  `json:"connectorBindingVersion,string,omitempty"`
}

type Plans map[string]Plan

type Item struct {
	ItemCode     string   `json:"itemCode"`
	Action       string   `json:"orderAction"`
	BlueprintID  string   `json:"blueprintId"`
	Target       string   `json:"targetCfsUri"`
	Dependencies []string `json:"reliesOnItemCodes"`
	Plan         Plan     `json:"plan"`
}

type Input struct {
	TenantID   string `json:"tenantId"`
	WorkItemID string `json:"workItemId"`
	Title      string `json:"title"`
	Items      []Item `json:"items"`
}

// The database, workflow payload and TMF641 facade use the same action names.
var actionNames = map[v1.OrderItemAction]string{
	v1.OrderItemAction_ORDER_ITEM_ACTION_ADD:       "add",
	v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY:    "modify",
	v1.OrderItemAction_ORDER_ITEM_ACTION_DELETE:    "delete",
	v1.OrderItemAction_ORDER_ITEM_ACTION_NO_CHANGE: "noChange",
}

func Action(action v1.OrderItemAction) string { return actionNames[action] }

func Actions() []string { return slices.Sorted(maps.Values(actionNames)) }

func ParseAction(name string) v1.OrderItemAction {
	for action, label := range actionNames {
		if label == name {
			return action
		}
	}
	return v1.OrderItemAction_ORDER_ITEM_ACTION_UNSPECIFIED
}

var codePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
var cfsPattern = regexp.MustCompile(`^sid:cfs:[a-zA-Z0-9._:/-]{1,504}$`)

// Normalize runs on a private copy of the request. Server-owned state
// never comes from a caller's copy of an existing item.
func Normalize(msg *v1.CreateWorkItemRequest) error {
	if msg.Kind != v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER {
		if len(msg.OrderItems) != 0 {
			return errors.New("only a service order can contain order items")
		}
		return nil
	}
	if len(msg.OrderItems) == 0 {
		return errors.New("a service order needs at least one item")
	}
	byCode := make(map[string]*v1.ServiceOrderItem, len(msg.OrderItems))
	targets := make(map[string]bool)
	for i, item := range msg.OrderItems {
		if item == nil {
			return fmt.Errorf("order item %d is empty", i+1)
		}
		code := strings.TrimSpace(item.ItemCode)
		if code == "" {
			code = fmt.Sprintf("item-%d", i+1)
		}
		if !codePattern.MatchString(code) || byCode[code] != nil {
			return fmt.Errorf("invalid or repeated order item code %q", code)
		}
		item.ItemCode = code
		item.Id = id.NewV7()
		item.ItemState = "ACKNOWLEDGED"
		item.TemporalChildWfId = ""
		byCode[code] = item
		item.BlueprintId = strings.TrimSpace(item.BlueprintId)
		if item.BlueprintId == "" || Action(item.OrderAction) == "" {
			return fmt.Errorf("item %q requires a catalog blueprint and a valid action", code)
		}
		item.TargetCfsUri = strings.TrimSpace(item.TargetCfsUri)
		if target := item.TargetCfsUri; target != "" || Action(item.OrderAction) != "add" {
			if !cfsPattern.MatchString(target) || targets[target] {
				return fmt.Errorf("item %q requires a distinct target CFS URI", code)
			}
			targets[target] = true
		}
		if strings.TrimSpace(item.ServiceCharacteristicsJson) == "" {
			item.ServiceCharacteristicsJson = "{}"
		}
	}
	// Validate the dependency graph before accepting or dispatching an order.
	visiting, done := make(map[string]bool), make(map[string]bool)
	var visit func(string) error
	visit = func(code string) error {
		if done[code] {
			return nil
		}
		if visiting[code] {
			return fmt.Errorf("order dependency cycle at %q", code)
		}
		visiting[code] = true
		seen := make(map[string]bool)
		for _, dep := range byCode[code].ReliesOnItemCodes {
			if byCode[dep] == nil || seen[dep] {
				return fmt.Errorf("item %q has an unknown or repeated dependency %q", code, dep)
			}
			seen[dep] = true
			if err := visit(dep); err != nil {
				return err
			}
		}
		delete(visiting, code)
		done[code] = true
		return nil
	}
	for _, item := range msg.OrderItems {
		if err := visit(item.ItemCode); err != nil {
			return err
		}
	}
	return nil
}

func Accepted(wi *v1.WorkItem, plans Plans) (*Input, error) {
	if len(wi.OrderItems) == 0 || len(wi.OrderItems) != len(plans) {
		return nil, errors.New("service order requires one plan per item")
	}
	input := &Input{TenantID: wi.TenantId, WorkItemID: wi.Id, Title: wi.Title}
	for _, line := range wi.OrderItems {
		plan := plans[line.ItemCode]
		if !plan.Valid() || Action(line.OrderAction) == "" || !id.IsUUID(line.BlueprintId) {
			return nil, fmt.Errorf("order item %q is missing an accepted catalog plan", line.ItemCode)
		}
		deps := line.ReliesOnItemCodes
		if deps == nil {
			deps = []string{}
		}
		input.Items = append(input.Items, Item{
			ItemCode: line.ItemCode, Action: Action(line.OrderAction), BlueprintID: line.BlueprintId,
			Target: line.TargetCfsUri, Dependencies: deps, Plan: plan,
		})
	}
	return input, nil
}

const (
	Inventory  = "inventory_ledger"
	Kubernetes = "kubernetes"
	GitOps     = "gitops"
	Webhook    = "webhook"
	RoleGrant  = "role_grant"
)

func (p Plan) Valid() bool {
	switch p.Provisioner {
	case Inventory:
		return p.BindingID == "" && p.BindingVersion == 0
	case Kubernetes, GitOps, Webhook, RoleGrant:
		return id.IsUUID(p.BindingID) && p.BindingVersion > 0
	}
	return false
}

// Role grants are new, expiring assignments. A requester cannot nominate
// another recipient, extend an existing assignment or choose an end time.
func RoleDuration(item *v1.ServiceOrderItem) (time.Duration, error) {
	var fields map[string]any
	if json.Unmarshal([]byte(item.GetServiceCharacteristicsJson()), &fields) != nil || len(fields) != 3 {
		return 0, errors.New("temporary roles require only role_slug, business_reason and duration_hours")
	}
	role, _ := fields["role_slug"].(string)
	reason, _ := fields["business_reason"].(string)
	hours, _ := fields["duration_hours"].(float64)
	if item.GetOrderAction() != v1.OrderItemAction_ORDER_ITEM_ACTION_ADD ||
		strings.TrimSpace(role) == "" || role != strings.TrimSpace(role) || strings.TrimSpace(reason) == "" ||
		hours < 1 || hours > 24 || hours != float64(int(hours)) {
		return 0, errors.New("temporary role orders require an add action, role_slug, business_reason and 1 to 24 whole hours")
	}
	return time.Duration(hours) * time.Hour, nil
}
