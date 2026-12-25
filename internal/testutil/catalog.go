// Package testutil builds shared fixtures through public service contracts.
package testutil

import (
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
)

func PublishInventory(t *testing.T, srv *httptest.Server, token string) string {
	t.Helper()
	client := openmspv1connect.NewCatalogServiceClient(srv.Client(), srv.URL)
	req := connect.NewRequest(&v1.ApplyBlueprintRequest{
		Key: "test.inventory", MajorVersion: 1, Kind: v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
		Status: v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED, Title: "Record an inventory item",
		JsonSchema: `{"type":"object"}`, FulfillmentWorkflowName: "recordInventoryWorkflow",
	})
	req.Header().Set("Authorization", "Bearer "+token)
	res, err := client.ApplyBlueprint(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg.Blueprint.Id
}

func ConfigureNamespace(t *testing.T, client openmspv1connect.ConnectorServiceClient, tenant string) {
	t.Helper()
	_, err := client.RegisterConnectorBinding(t.Context(), connect.NewRequest(&v1.RegisterConnectorBindingRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       tenant, ConnectorType: "cloud.kubernetes", Name: "Namespace orders", ExecutionPlane: "CONTROL_PLANE",
		SecretRefUri: "openbao://tenants/" + tenant + "/orders",
		ConfigPayloadJson: `{
			"catalog_keys":["k8s.namespace.provision"], "api_server_url":"https://api.example.test",
			"cluster_name":"orders", "cluster_secret_store":"orders",
			"argo_namespace":"argocd", "argo_project":"orders", "argo_repo_url":"https://git.example.test/namespaces",
			"argo_revision":"main", "argo_path":"base"
		}`,
	}))
	if err != nil {
		t.Fatal(err)
	}
}

func NamespaceOrder(tenant, title, ref, fields string) *v1.CreateWorkItemRequest {
	return &v1.CreateWorkItemRequest{
		TenantId: tenant, Kind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, Title: title,
		BlueprintId: ref, CustomFieldsJson: fields,
		OrderItems: []*v1.ServiceOrderItem{{ItemCode: "namespace", BlueprintId: ref,
			OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD, ServiceCharacteristicsJson: fields}},
	}
}
