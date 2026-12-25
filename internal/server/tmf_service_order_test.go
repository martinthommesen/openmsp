package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
)

func TestTMFServiceOrder(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		request := c.tmfRequest()
		_, err := c.cp.ApplyBlueprint(ctx, v101AuthReq(&v1.ApplyBlueprintRequest{
			Key: "test.linked", MajorVersion: 1, Kind: v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
			Status: v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED, Title: "Record linked services",
			JsonSchema: `{"type":"object"}`, FulfillmentWorkflowName: "recordInventoryWorkflow",
		}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		const relation = `{"relationshipType":"dependency","orderItem":{"itemId":"network"}}`
		const edge = `"serviceOrderItemRelationship":[` + relation + `]`
		body := fmt.Sprintf(`{"tenantId":%q,"name":"Link services","serviceOrderItem":[
  {"id":"network","action":"noChange","service":{"id":"sid:cfs:existing","serviceSpecification":{"id":"test.linked"}}},
  {"id":"database","action":"add","service":{"serviceSpecification":{"id":"test.linked"}},%s}
]}`, c.tenant, edge)
		for _, bad := range []string{
			`"reliesOn":["network"]`,
			`"serviceOrderItemRelationship":[{"relationshipType":"dependency","id":"network"}]`,
			`"serviceOrderItemRelationship":[` + relation + `,` + relation + `]`,
			strings.Replace(edge, "dependency", "unrecognized", 1),
			strings.Replace(edge, `"network"`, `""`, 1),
			strings.Replace(edge, `"network"`, `"missing"`, 1),
			strings.Replace(edge, `"network"`, `"database"`, 1),
			strings.Replace(edge, `"network"`, `"network","serviceOrderId":"other"`, 1),
			strings.Replace(edge, `"network"`, `"network","serviceOrderHref":"/other"`, 1),
			`"quantity":2`,
			`"modifyPath":[{"op":"remove","path":"/label"}]`,
			`"serviceOrderItem":[{"id":"child","action":"add"}]`,
		} {
			request(t, http.MethodPost, ordersAPI, tmfJSON, strings.Replace(body, edge, bad, 1), 400)
		}
		for _, part := range []string{`"id":"database",`, `"action":"add",`} {
			request(t, http.MethodPost, ordersAPI, tmfJSON, strings.Replace(body, part, "", 1), 400)
		}
		request(t, http.MethodPost, ticketsAPI, tmfJSON, body, 400)
		for _, bad := range []string{
			`"serviceCharacteristic":[{"name":"serial"}]`,
			`"serviceCharacteristic":[{"name":"serial","value":null}]`,
			`"serviceCharacteristic":[{"name":"serial","value":1},{"name":" serial ","value":2}]`,
		} {
			request(t, http.MethodPost, ordersAPI, tmfJSON, strings.Replace(body, `"id":"sid:cfs:existing"`, bad+`,"id":"sid:cfs:existing"`, 1), 400)
		}
		if got := request(t, http.MethodGet, ordersAPI+"?tenantId="+c.tenant, "", "", 200); strings.Contains(got, "Link services") {
			t.Errorf("rejected orders were stored")
		}
		// Expanding HTML entities would push this 12 KiB order above 64 KiB.
		notes := strings.Repeat("<>&", 4000)
		fields := fmt.Sprintf(`"serviceCharacteristic":[{"name":"serial","value":9007199254740993},{"name":"notes","value":%q}]`, notes)
		body = strings.Replace(body, `"id":"sid:cfs:existing"`, fields+`,"id":"sid:cfs:existing"`, 1)
		orderID := checkTMFLinkedOrder(t, request(t, http.MethodPost, ordersAPI, tmfJSON, body, 201))
		if got := checkTMFLinkedOrder(t, request(t, http.MethodGet, ordersAPI+"/"+orderID, "", "", 200)); got != orderID {
			t.Errorf("read %q after creating %q", got, orderID)
		}
		saved, err := c.cp.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{TenantId: c.tenant, IdOrDisplayKey: orderID}, c.token))
		if err != nil {
			t.Fatal(err)
		}
		values, err := blueprint.DecodeNormalizedFields(saved.Msg.WorkItem.CustomFieldsJson)
		if err != nil || values["serial"] != int64(9007199254740993) || values["notes"] != notes {
			t.Errorf("saved characteristics: serial %v, notes match %t, error %v", values["serial"], values["notes"] == notes, err)
		}
	})
}

func checkTMFLinkedOrder(t *testing.T, raw string) string {
	t.Helper()
	var order struct {
		ID    string `json:"id"`
		Items []struct {
			ID     string `json:"id"`
			Action string `json:"action"`
			Deps   []struct {
				Type   string `json:"relationshipType"`
				Target struct {
					ID string `json:"itemId"`
				} `json:"orderItem"`
			} `json:"serviceOrderItemRelationship"`
		} `json:"serviceOrderItem"`
	}
	if err := json.Unmarshal([]byte(raw), &order); err != nil || order.ID == "" || len(order.Items) != 2 {
		t.Fatalf("response %s: %v", raw, err)
	}
	if order.Items[0].ID == order.Items[1].ID {
		t.Fatalf("duplicate line %q", order.Items[0].ID)
	}
	for _, line := range order.Items {
		switch line.ID {
		case "network":
			if line.Action != "noChange" || len(line.Deps) != 0 {
				t.Errorf("network: %+v", line)
			}
		case "database":
			if line.Action != "add" || len(line.Deps) != 1 || line.Deps[0].Type != "dependency" || line.Deps[0].Target.ID != "network" {
				t.Errorf("database: %+v", line)
			}
		default:
			t.Errorf("unexpected item: %+v", line)
		}
	}
	return order.ID
}
