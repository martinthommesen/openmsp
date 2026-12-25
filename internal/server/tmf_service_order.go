package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
)

type tmfOrderLine struct {
	ID       string `json:"id"`
	Action   string `json:"action"`
	State    string `json:"state,omitempty"`
	Type     string `json:"@type,omitempty"`
	Quantity *int   `json:"quantity,omitempty"`
	Service  struct {
		ID                   string `json:"id"`
		Type                 string `json:"@type,omitempty"`
		ServiceSpecification struct {
			ID   string `json:"id"`
			Type string `json:"@type,omitempty"`
		} `json:"serviceSpecification"`
		ServiceCharacteristic []struct {
			Name  string `json:"name"`
			Value any    `json:"value"`
		} `json:"serviceCharacteristic,omitempty"`
	} `json:"service"`
	Relationships []tmfOrderRelationship `json:"serviceOrderItemRelationship,omitempty"`
	// Reject instructions the flat, one-service-per-line plan cannot execute.
	Nested     json.RawMessage `json:"serviceOrderItem,omitempty"`
	ModifyPath json.RawMessage `json:"modifyPath,omitempty"`
	ReliesOn   json.RawMessage `json:"reliesOn,omitempty"`
}

type tmfOrderRelationship struct {
	Type             string `json:"@type,omitempty"`
	RelationshipType string `json:"relationshipType"`
	OrderItem        struct {
		Type             string `json:"@type,omitempty"`
		ItemID           string `json:"itemId"`
		ServiceOrderID   string `json:"serviceOrderId,omitempty"`
		ServiceOrderHref string `json:"serviceOrderHref,omitempty"`
	} `json:"orderItem"`
	ID json.RawMessage `json:"id,omitempty"`
}

const tmfDependency = "dependency"

func (line tmfOrderLine) request() (*v1.ServiceOrderItem, error) {
	item := &v1.ServiceOrderItem{
		ItemCode:     strings.TrimSpace(line.ID),
		OrderAction:  serviceorder.ParseAction(line.Action),
		BlueprintId:  strings.TrimSpace(line.Service.ServiceSpecification.ID),
		TargetCfsUri: strings.TrimSpace(line.Service.ID),
	}
	if item.ItemCode == "" {
		return nil, errors.New("id is required")
	}
	if item.OrderAction == v1.OrderItemAction_ORDER_ITEM_ACTION_UNSPECIFIED {
		return nil, fmt.Errorf("action must be one of %s", strings.Join(serviceorder.Actions(), ", "))
	}
	if line.Quantity != nil && *line.Quantity != 1 {
		return nil, errors.New("use a separate line for each service with quantity 1")
	}
	if line.Nested != nil || line.ModifyPath != nil {
		return nil, errors.New("nested serviceOrderItem and modifyPath are unsupported")
	}
	if line.ReliesOn != nil {
		return nil, errors.New("express dependencies in serviceOrderItemRelationship")
	}
	for idx, rel := range line.Relationships {
		target := strings.TrimSpace(rel.OrderItem.ItemID)
		if rel.RelationshipType != tmfDependency || target == "" || rel.ID != nil || rel.OrderItem.ServiceOrderID != "" || rel.OrderItem.ServiceOrderHref != "" {
			return nil, fmt.Errorf("serviceOrderItemRelationship[%d] must specify a dependency on orderItem.itemId in this order", idx)
		}
		// Normalize checks repeated edges, unknown targets and cycles across all lines.
		item.ReliesOnItemCodes = append(item.ReliesOnItemCodes, target)
	}
	if len(line.Service.ServiceCharacteristic) > 0 {
		fields := make(map[string]any, len(line.Service.ServiceCharacteristic))
		for _, ch := range line.Service.ServiceCharacteristic {
			name := strings.TrimSpace(ch.Name)
			if _, seen := fields[name]; name == "" || seen {
				return nil, errors.New("each characteristic needs a distinct name")
			}
			if ch.Value == nil {
				return nil, fmt.Errorf("characteristic %q requires a value", name)
			}
			fields[name] = ch.Value
		}
		var buf strings.Builder
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(fields); err != nil {
			return nil, err
		}
		item.ServiceCharacteristicsJson = strings.TrimSuffix(buf.String(), "\n")
	}
	return item, nil
}

func tmfOrderItems(wi *v1.WorkItem) []tmfOrderLine {
	items := make([]tmfOrderLine, len(wi.OrderItems))
	for i, item := range wi.OrderItems {
		line := &items[i]
		line.ID = item.ItemCode
		line.Action = serviceorder.Action(item.OrderAction)
		line.State = tmfOrderState(item.ItemState)
		line.Type = "ServiceOrderItem"
		line.Service.ID = item.TargetCfsUri
		line.Service.Type = "Service"
		line.Service.ServiceSpecification.ID = item.BlueprintId
		line.Service.ServiceSpecification.Type = "ServiceSpecificationRef"
		for _, code := range item.ReliesOnItemCodes {
			rel := tmfOrderRelationship{Type: "ServiceOrderItemRelationship", RelationshipType: tmfDependency}
			rel.OrderItem.Type = "ServiceOrderItemRef"
			rel.OrderItem.ItemID = code
			line.Relationships = append(line.Relationships, rel)
		}
	}
	return items
}

func (body *tmfWorkCreate) orderRequest(msg *v1.CreateWorkItemRequest) (*v1.CreateWorkItemRequest, error) {
	msg.Title = firstNonEmptyString(body.Description, msg.Title)
	if msg.Title == "" {
		msg.Title = firstNonEmptyString(body.Category, body.ExternalID)
	}
	if msg.Title == "" {
		return nil, errors.New("service order description or name is required")
	}
	orderItems := make([]*v1.ServiceOrderItem, 0, len(body.ServiceOrderItem))
	for idx, line := range body.ServiceOrderItem {
		item, err := line.request()
		if err != nil {
			return nil, fmt.Errorf("serviceOrderItem[%d]: %w", idx, err)
		}
		orderItems = append(orderItems, item)
	}

	var descParts []string
	if d := strings.TrimSpace(body.Description); d != "" {
		descParts = append(descParts, d)
	}
	if ext := strings.TrimSpace(body.ExternalID); ext != "" {
		descParts = append(descParts, "externalId: "+ext)
	}
	if cat := strings.TrimSpace(body.Category); cat != "" {
		descParts = append(descParts, "category: "+cat)
	}
	msg.DescriptionMd = strings.Join(descParts, "\n")
	msg.BlueprintId = strings.TrimSpace(body.BlueprintID)
	msg.OrderItems = orderItems
	return msg, nil
}
