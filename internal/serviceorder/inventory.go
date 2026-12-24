package serviceorder

import (
	"encoding/json"
	"fmt"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
)

const source = "service-order"
const cfsLayer = "customer_facing_service"

// An order owns one contribution. Restoring the merged snapshot would copy
// unrelated discovery data into that source and overwrite subsequent updates.
func (o *Operation) reserve(r *v1.AdvanceServiceOrderOperationRequest, load LoadNode, previous LoadPrevious, now time.Time) error {
	node, exists, err := load()
	if err != nil {
		return err
	}
	if exists && (node.SidURI != o.Item.TargetCfsUri || node.SidLayer != cfsLayer) {
		return fmt.Errorf("%w: target does not match the requested service", ErrReconcile)
	}
	action := Action(o.Item.OrderAction)
	if action == "add" {
		if exists && len(node.ActiveSources) > 0 {
			return fmt.Errorf("%w: the target service already exists", ErrReconcile)
		}
	} else {
		if !exists || len(node.ActiveSources) == 0 {
			return fmt.Errorf("%w: the target service does not exist", ErrReconcile)
		}
		if action == "noChange" {
			o.Phase = Fulfilled
			return nil
		}
		current, owned := node.ActiveSources[source]
		priorID, _ := current.Attributes["order_operation_id"].(string)
		if !owned || !id.IsUUID(priorID) {
			return fmt.Errorf("%w: the service has no order record", ErrReconcile)
		}
		prior, err := previous(priorID)
		if err != nil {
			return err
		}
		if prior.Item == nil || prior.Item.Id != priorID || prior.Item.TargetCfsUri != o.Item.TargetCfsUri ||
			prior.Item.BlueprintId != o.Item.BlueprintId || prior.Plan != o.Plan ||
			prior.Phase != Fulfilled || !prior.Published || Action(prior.Item.OrderAction) == "delete" {
			return fmt.Errorf("%w: the order does not own this service", ErrReconcile)
		}
		fields, err := prior.effectiveFields()
		if err != nil {
			return err
		}
		if o.Plan.Provisioner == Kubernetes {
			var oldSlug string
			var next struct {
				Slug string `json:"namespace_slug"`
			}
			if json.Unmarshal(fields["namespace_slug"], &oldSlug) != nil ||
				json.Unmarshal([]byte(o.Item.ServiceCharacteristicsJson), &next) != nil || next.Slug == "" || next.Slug != oldSlug {
				return fmt.Errorf("%w: cannot rename a managed namespace", ErrReconcile)
			}
		}
		raw, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		o.Prior = &v1.ServiceOrderSnapshot{OperationId: priorID, CharacteristicsJson: string(raw), Receipt: prior.Receipt}
		o.PriorDisplayName, _ = current.Attributes["display_name"].(string)
		o.PriorAssertion = current.AssertionID
	}
	if o.Plan.Provisioner == RoleGrant {
		duration, err := RoleDuration(o.Item)
		if err != nil || !id.IsUUID(o.Requester) {
			return execution.ErrStaleOperation
		}
		o.Grant = &v1.OrderRoleGrant{RequesterPseudonymId: o.Requester, ExpiresAt: now.UTC().Add(duration).Format(time.RFC3339)}
	}
	o.Attempt, o.Execution = r.AttemptId, r.AgentExecutionId
	o.Phase = Submitting
	if o.Plan.Provisioner == Inventory {
		o.Phase = Applied
	}
	return nil
}

func (o Operation) ownsPublishedTarget(node graph.NodeSnapshot) bool {
	current, owned := node.ActiveSources[source]
	if Action(o.Item.OrderAction) == "delete" {
		return !owned
	}
	return owned && current.Attributes["order_operation_id"] == o.Item.Id
}

func (o *Operation) publish(r *v1.AdvanceServiceOrderOperationRequest, load LoadNode, now time.Time) (*graph.Assertion, error) {
	if r.Compensate && o.Phase == Compensated || !r.Compensate && o.Phase == Fulfilled {
		return nil, nil
	}
	if r.AgentExecutionId != o.Execution {
		return nil, execution.ErrStaleOperation
	}
	if r.Compensate {
		if o.Phase != Reversed {
			return nil, execution.ErrStaleOperation
		}
		if !o.Published {
			o.Phase = Compensated
			return nil, nil
		}
	} else if o.Phase != Applied {
		return nil, execution.ErrStaleOperation
	}

	node, exists, err := load()
	if err != nil {
		return nil, err
	}
	if exists && (node.SidURI != o.Item.TargetCfsUri || node.SidLayer != cfsLayer) {
		return nil, execution.ErrStaleOperation
	}
	current, owned := node.ActiveSources[source]
	action := Action(o.Item.OrderAction)
	if r.Compensate {
		if !o.ownsPublishedTarget(node) {
			return nil, fmt.Errorf("%w: target changed after fulfillment", ErrReconcile)
		}
	} else if action == "add" && len(node.ActiveSources) > 0 || action != "add" && (!owned || current.AssertionID != o.PriorAssertion) {
		return nil, fmt.Errorf("%w: target changed after reservation", ErrReconcile)
	}
	change := &graph.Assertion{
		Kind: "node_upsert", TenantID: r.TenantId, SubjectLayer: cfsLayer, SubjectURI: o.Item.TargetCfsUri,
		SubjectSubtype: "ProvisionedServiceOrderItem", SourceConnector: source, SourcePriority: 80,
		FreshnessPolicy: "human_attested", Now: now,
	}
	if r.Compensate && action == "add" || !r.Compensate && action == "delete" {
		change.Kind = "node_retire"
	} else {
		operationID := o.Item.Id
		name := o.PriorDisplayName
		if r.Compensate {
			if o.Prior == nil {
				return nil, execution.ErrStaleOperation
			}
			operationID = o.Prior.OperationId
		} else {
			fields, err := o.effectiveFields()
			if err != nil {
				return nil, err
			}
			if raw, ok := fields["display_name"]; ok {
				var label string
				if json.Unmarshal(raw, &label) == nil && label != "" {
					name = label
				}
			}
			if name == "" {
				name = o.Item.ItemCode
			}
		}
		change.Attributes = map[string]any{"display_name": name, "order_operation_id": operationID, "provisioner": o.Plan.Provisioner}
		if o.Grant != nil {
			change.Attributes["expires_at"] = o.Grant.ExpiresAt
		}
	}
	if r.Compensate {
		o.Phase = Compensated
	} else {
		o.Phase = Fulfilled
		o.Published = true
	}
	return change, nil
}

// Keep the request and receipt in the worker journal, outside topology reads,
// discovery payloads and graph exports. A modify overlays the previous fields.
// RawMessage preserves integer precision in provider-specific values.
func (o Operation) effectiveFields() (map[string]json.RawMessage, error) {
	fields := map[string]json.RawMessage{}
	if o.Prior != nil {
		if err := json.Unmarshal([]byte(o.Prior.CharacteristicsJson), &fields); err != nil {
			return nil, err
		}
	}
	if err := json.Unmarshal([]byte(o.Item.ServiceCharacteristicsJson), &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, ErrReconcile
	}
	return fields, nil
}
