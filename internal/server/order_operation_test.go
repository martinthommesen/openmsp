package server

import (
	"context"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"google.golang.org/protobuf/proto"
)

func TestOrderOperations(t *testing.T) {
	state, cp, _, _, _ := v101StartMemServer(t)
	tenant := id.DemoTenantOsloLogisticsID
	sess := postgres.SessionContext{ProviderID: id.DemoProviderNordicCloudID, WriteTenantID: tenant, ActorPseudonymID: id.NewV7()}
	state.Temporal = temporal.NewRecorderBridge(state.KMS)
	exerciseOrder(t, cp, sess)
}

func TestPostgresOrderOperations(t *testing.T) {
	st, sess, _ := postgresCommandState(t)
	exerciseOrder(t, NewControlPlaneServer(st), sess)
}

func orderFixture(t *testing.T, st *State, sess postgres.SessionContext, workflow, connectorType, cfg string) (*v1.Blueprint, *v1.ConnectorBinding) {
	t.Helper()
	return orderFixtureWithSchema(t, st, sess, workflow, connectorType, cfg, `{"type":"object"}`)
}

func orderFixtureWithSchema(t *testing.T, st *State, sess postgres.SessionContext, workflow, connectorType, cfg, schema string) (*v1.Blueprint, *v1.ConnectorBinding) {
	t.Helper()
	tenant := sess.WriteTenantID
	bp := &v1.Blueprint{Id: id.NewV7(), ProviderId: sess.ProviderID, Key: "service.testing", Title: "Test service", MajorVersion: 1, Kind: v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC, Status: v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED, JsonSchema: schema, FulfillmentWorkflowName: workflow}
	binding := &v1.ConnectorBinding{Id: id.NewV7(), TenantId: tenant, Name: "Orders", ConnectorType: connectorType, ExecutionPlane: "CONTROL_PLANE", ConfigPayloadJson: cfg, SecretRefUri: "openbao://tenants/" + tenant + "/orders", Version: 1, Enabled: true}
	if err := validateConnectorBindingConfig(tenant, binding); err != nil {
		t.Fatal(err)
	}
	if st.PGStore != nil {
		if err := st.PGStore.UpsertBlueprint(t.Context(), sess, bp); err != nil {
			t.Fatal(err)
		}
		if err := st.PGStore.CreateConnectorBinding(t.Context(), sess, binding); err != nil {
			t.Fatal(err)
		}
	} else {
		st.mu.Lock()
		st.blueprints[bp.Id] = bp
		st.connectors[binding.Id] = binding
		st.mu.Unlock()
	}
	return bp, binding
}

func createOrder(t *testing.T, cp *ControlPlaneServer, ctx context.Context, tenant, ref, target, fields string, action v1.OrderItemAction) *v1.WorkItem {
	t.Helper()
	created, err := cp.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{TenantId: tenant, Kind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, Title: "Order a service", OrderItems: []*v1.ServiceOrderItem{
		{ItemCode: "service", BlueprintId: ref, OrderAction: action, ServiceCharacteristicsJson: fields, TargetCfsUri: target, ItemState: "COMPLETED", TemporalChildWfId: "spoofed"},
	}}))
	if err != nil {
		t.Fatal(err)
	}
	order := created.Msg.WorkItem
	item := order.OrderItems[0]
	if item.ItemState != "ACKNOWLEDGED" || item.TemporalChildWfId != order.TemporalWorkflowId+"-item-service" || item.TargetCfsUri == "" {
		t.Fatalf("initial state: %v", item)
	}
	begin, err := cp.TransitionWorkItem(ctx, connect.NewRequest(&v1.TransitionWorkItemRequest{TenantId: tenant, WorkItemId: order.Id, TargetLifecycleState: "IN_PROGRESS", StatusChangeReason: "fulfilling"}))
	if err != nil || begin.Msg.WorkItem.LifecycleState != "IN_PROGRESS" {
		t.Fatalf("begin: %v %v", begin, err)
	}
	return order
}

func checkServiceAnchor(t *testing.T, st *State, tenant, uri string, want bool) {
	t.Helper()
	rel := cfsAnchor(tenant, uri)
	members, err := st.Authz.LookupRelationSubjects(t.Context(), rel.ResourceType, rel.ResourceID, rel.Relation, rel.SubjectType)
	if err != nil || want && (len(members) != 1 || members[0] != tenant) || !want && len(members) != 0 {
		t.Fatalf("service %s tenant relationship = %v, want active=%v: %v", uri, members, want, err)
	}
}

func exerciseOrder(t *testing.T, cp *ControlPlaneServer, sess postgres.SessionContext) {
	tenant := sess.WriteTenantID
	ctx := postgresWorkerContext(t, sess)
	bp, binding := orderFixture(t, cp.State, sess, "provisionWebhookWorkflow", "catalog.webhook", `{"endpoint_url":"https://example.test/orders","catalog_keys":["service.testing"]}`)
	order := createOrder(t, cp, ctx, tenant, bp.Id, "", `{"display_name":"Initial"}`, v1.OrderItemAction_ORDER_ITEM_ACTION_ADD)
	item := order.OrderItems[0]
	if item.BlueprintId != bp.Id {
		t.Fatal("lost catalog UUID")
	}
	if cp.State.PGStore == nil {
		ds := cp.State.Temporal.RecordedDispatches()
		accepted := ds[len(ds)-1].ServiceOrderInput.Items[0]
		if accepted.BlueprintID != bp.Id || accepted.Plan.BindingID != binding.Id || accepted.Plan.BindingVersion != binding.Version || accepted.Plan.Provisioner != "webhook" {
			t.Fatalf("incorrect dispatch %v", accepted)
		}
	}
	claim := func(reverse bool) *v1.AdvanceServiceOrderOperationRequest {
		t.Helper()
		child := item.TemporalChildWfId
		if reverse {
			child += ":compensate"
		}
		exec, err := cp.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{IdempotencyKey: id.NewV7(), TenantId: tenant, WorkItemId: order.Id, TemporalWorkflowId: child, TemporalRunId: id.NewV7()}))
		if err != nil {
			t.Fatal(err)
		}
		return &v1.AdvanceServiceOrderOperationRequest{TenantId: tenant, OrderWorkItemId: order.Id, AgentExecutionId: exec.Msg.Execution.Id, ItemCode: item.ItemCode, Compensate: reverse, AttemptId: id.NewV7(), Command: serviceorder.Reserve}
	}
	step := func(r *v1.AdvanceServiceOrderOperationRequest, c v1.OrderOperationCommand, want v1.OrderOperationPhase) *v1.AdvanceServiceOrderOperationResponse {
		t.Helper()
		r.Command = c
		res, err := cp.AdvanceServiceOrderOperation(ctx, connect.NewRequest(r))
		if err != nil || res.Msg.Phase != want || res.Msg.OperationId != item.Id || res.Msg.ConnectorBindingId != binding.Id || res.Msg.ConnectorBindingVersion != binding.Version {
			t.Fatalf("step %v expected %v: %v %v", c, want, res, err)
		}
		return res.Msg
	}
	transitionItem := func(status string) error {
		_, err := cp.TransitionServiceOrderItem(ctx, connect.NewRequest(&v1.TransitionServiceOrderItemRequest{TenantId: tenant, OrderWorkItemId: order.Id, ItemCode: item.ItemCode, TargetItemState: status}))
		return err
	}
	transitionOrder := func(status string) error {
		_, err := cp.TransitionWorkItem(ctx, connect.NewRequest(&v1.TransitionWorkItemRequest{TenantId: tenant, WorkItemId: order.Id, TargetLifecycleState: status}))
		return err
	}
	if err := transitionItem("COMPLETED"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("completed without an operation: %v", err)
	}
	if err := transitionOrder("COMPLETED"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("completed before its items: %v", err)
	}
	first := claim(false)
	second := proto.Clone(first).(*v1.AdvanceServiceOrderOperationRequest)
	second.AttemptId = id.NewV7()
	attempts := []*v1.AdvanceServiceOrderOperationRequest{first, second}
	admitted := make(chan *v1.AdvanceServiceOrderOperationRequest, 2)
	var wg sync.WaitGroup
	for _, r := range attempts {
		wg.Go(func() {
			res, err := cp.AdvanceServiceOrderOperation(ctx, connect.NewRequest(r))
			if err != nil {
				t.Error(err)
				return
			}
			if res.Msg.Admitted {
				admitted <- r
			}
		})
	}
	wg.Wait()
	if len(admitted) != 1 {
		t.Fatalf("admitted %d submissions", len(admitted))
	}
	r := <-admitted
	if step(r, serviceorder.Reserve, serviceorder.Submitting).Admitted {
		t.Fatal("a repeated reserve admitted another write")
	}
	if err := transitionItem("CANCELLED"); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("cancelled with a provider submission outstanding: %v", err)
	}
	original := order
	order = createOrder(t, cp, ctx, tenant, bp.Id, item.TargetCfsUri, `{}`, v1.OrderItemAction_ORDER_ITEM_ACTION_ADD)
	item = order.OrderItems[0]
	contender := claim(false)
	if _, err := cp.AdvanceServiceOrderOperation(ctx, connect.NewRequest(contender)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("second order claimed the same service: %v", err)
	}
	order, item = original, original.OrderItems[0]
	reverse := claim(true)
	if _, err := cp.AdvanceServiceOrderOperation(ctx, connect.NewRequest(reverse)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("reported rollback with a provider write outstanding: %v", err)
	}
	receipt := func(r *v1.AdvanceServiceOrderOperationRequest) {
		t.Helper()
		r.Receipt = &v1.ServiceOrderReceipt{Reference: "confirmed"}
		phase := serviceorder.Applied
		if r.Compensate {
			phase = serviceorder.Reversed
		}
		step(r, serviceorder.Record, phase)
		step(r, serviceorder.Record, phase)
		r.Receipt = nil
	}
	receipt(r)
	r.AttemptId = id.NewV7()
	if retry := step(r, serviceorder.Reserve, serviceorder.Applied); retry.Admitted || retry.Receipt.GetReference() != "confirmed" {
		t.Fatal("retry lost the receipt or permitted resubmission")
	}
	step(r, serviceorder.Publish, serviceorder.Fulfilled)
	step(r, serviceorder.Publish, serviceorder.Fulfilled)
	checkName := func(expected string) {
		t.Helper()
		node, err := cp.GetNode(ctx, connect.NewRequest(&v1.GetNodeRequest{TenantId: tenant, SidUri: item.TargetCfsUri}))
		if err != nil || node.Msg.Node.DisplayName != expected || strings.Contains(node.Msg.Node.String(), "confirmed") {
			t.Fatalf("expected node %s: %v %v", expected, node, err)
		}
	}
	checkName("Initial")
	if err := transitionItem("COMPLETED"); err != nil {
		t.Fatal(err)
	}
	if err := transitionOrder("COMPLETED"); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.AdvanceServiceOrderOperation(ctx, connect.NewRequest(reverse)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("rolled back a closed order: %v", err)
	}
	order = createOrder(t, cp, ctx, tenant, bp.Key, item.TargetCfsUri, `{"display_name":"Updated"}`, v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY)
	item = order.OrderItems[0]
	r = claim(false)
	if !step(r, serviceorder.Reserve, serviceorder.Submitting).Admitted {
		t.Fatal("missing admission")
	}
	receipt(r)
	step(r, serviceorder.Publish, serviceorder.Fulfilled)
	checkName("Updated")
	reverse = claim(true)
	saved := step(reverse, serviceorder.Reserve, serviceorder.Reversing)
	if !saved.Admitted || saved.Receipt.GetReference() != "confirmed" || saved.Prior.GetCharacteristicsJson() != `{"display_name":"Initial"}` || saved.Prior.GetReceipt().GetReference() != "confirmed" {
		t.Fatalf("lost recovery evidence: %v", saved)
	}
	receipt(reverse)
	step(reverse, serviceorder.Publish, serviceorder.Compensated)
	checkName("Initial")
	step(reverse, serviceorder.Publish, serviceorder.Compensated)
	if _, err := cp.AdvanceServiceOrderOperation(ctx, connect.NewRequest(r)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("late publication was accepted: %v", err)
	}
	if err := transitionItem("CANCELLED"); err != nil {
		t.Fatal(err)
	}
	if err := transitionOrder("CANCELLED"); err != nil {
		t.Fatal(err)
	}
	target := item.TargetCfsUri
	checkServiceAnchor(t, cp.State, tenant, target, true)
	order = createOrder(t, cp, ctx, tenant, bp.Id, target, `{}`, v1.OrderItemAction_ORDER_ITEM_ACTION_NO_CHANGE)
	item = order.OrderItems[0]
	noop := step(claim(false), serviceorder.Reserve, serviceorder.Fulfilled)
	if noop.Admitted || noop.Receipt != nil || noop.InventoryPublished {
		t.Fatal("noChange mutated provider or inventory")
	}
	checkName("Initial")
	order = createOrder(t, cp, ctx, tenant, bp.Id, target, `{}`, v1.OrderItemAction_ORDER_ITEM_ACTION_DELETE)
	item = order.OrderItems[0]
	r = claim(false)
	if restored := step(r, serviceorder.Reserve, serviceorder.Submitting); !restored.Admitted || restored.Prior.GetCharacteristicsJson() != `{"display_name":"Initial"}` {
		t.Fatal("delete omitted prior state")
	}
	receipt(r)
	step(r, serviceorder.Publish, serviceorder.Fulfilled)
	if result, err := cp.GetNode(ctx, connect.NewRequest(&v1.GetNodeRequest{TenantId: tenant, SidUri: target})); err == nil && result.Msg.Node.GetDisplayName() == "Initial" {
		t.Fatal("delete did not retire the order contribution")
	}
	checkServiceAnchor(t, cp.State, tenant, target, false)
	reverse = claim(true)
	step(reverse, serviceorder.Reserve, serviceorder.Reversing)
	receipt(reverse)
	step(reverse, serviceorder.Publish, serviceorder.Compensated)
	checkServiceAnchor(t, cp.State, tenant, target, true)
	checkName("Initial")
	order = createOrder(t, cp, ctx, tenant, bp.Id, "", `{}`, v1.OrderItemAction_ORDER_ITEM_ACTION_ADD)
	item = order.OrderItems[0]
	reverse = claim(true)
	if step(reverse, serviceorder.Reserve, serviceorder.Compensated).Admitted {
		t.Fatal("unnecessary rollback write")
	}
	if step(claim(false), serviceorder.Reserve, serviceorder.Compensated).Admitted {
		t.Fatal("late submission after cancellation")
	}
}

func TestPostgresRequesterOrder(t *testing.T) {
	st, sess, _ := postgresCommandState(t)
	mem, _, _, _, _ := v101StartMemServer(t)
	st.Config, st.TokenAuth = mem.Config, mem.TokenAuth
	cp := NewControlPlaneServer(st)
	tenant := sess.WriteTenantID
	ctx := t.Context()
	_, jwt := bearerOption(t, st, id.NewV7(), "client_requester", tenant)
	bp, cb := orderFixtureWithSchema(t, st, sess, "provisionWebhookWorkflow", "catalog.webhook", `{"endpoint_url":"https://example.test/orders","catalog_keys":["service.testing"]}`,
		`{"type":"object","properties":{"size":{"type":"integer","anyOf":[{"maximum":8},{"minimum":32}]}}}`)
	_, err := st.PGStore.UpsertTenantBlueprintOverride(ctx, sess, &v1.TenantBlueprintOverride{TenantId: tenant, ProviderId: sess.ProviderID, BlueprintKey: bp.Key, CompatibleMajorVersion: 1, Enabled: true, SchemaSubtypePatchJson: `{"properties":{"size":{"minimum":2,"anyOf":[{"maximum":2},{"minimum":6}]},"allocation":{"type":"integer"}}}`})
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := cp.ResolveEffectiveCatalog(ctx, v101AuthReq(&v1.ResolveEffectiveCatalogRequest{TenantId: tenant}, jwt))
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog.Msg.EffectiveCatalogSpecs) != 1 || catalog.Msg.EffectiveCatalogSpecs[0].OrderUnavailableReason != "" || !strings.Contains(catalog.Msg.EffectiveCatalogSpecs[0].JsonSchema, "minimum") || strings.Contains(catalog.Msg.String(), cb.Id) {
		t.Fatalf("wrong client catalog: %v", catalog)
	}
	input := &v1.CreateWorkItemRequest{TenantId: tenant, IdempotencyKey: "place", Title: "New order", Kind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, OrderItems: []*v1.ServiceOrderItem{{BlueprintId: bp.Id, OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD}}}
	preview := catalog.Msg.EffectiveCatalogSpecs[0].JsonSchema
	for _, payload := range []string{`{"size":1}`, `{"size":3}`, `{"size":10}`} {
		if _, err := blueprint.ValidatePayloadAgainstBlueprint(preview, "", payload); err == nil {
			t.Errorf("preview accepted %s", payload)
		}
		input.OrderItems[0].ServiceCharacteristicsJson = payload
		if _, err := cp.CreateWorkItem(ctx, v101AuthReq(input, jwt)); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("order disregarded effective schema for %s: %v", payload, err)
		}
	}
	input.OrderItems[0].ServiceCharacteristicsJson = `{"size":2,"allocation":9007199254740993}`
	if _, err := blueprint.ValidatePayloadAgainstBlueprint(preview, "", input.OrderItems[0].ServiceCharacteristicsJson); err != nil {
		t.Fatal(err)
	}
	result, err := cp.CreateWorkItem(ctx, v101AuthReq(input, jwt))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(result.Msg.String(), cb.Id) {
		t.Fatal("private binding in portal response")
	}
	replay, err := cp.CreateWorkItem(ctx, v101AuthReq(input, jwt))
	if err != nil || !proto.Equal(replay.Msg, result.Msg) {
		t.Fatalf("order was not replayed: %v", err)
	}
	wi := result.Msg.WorkItem
	row, err := cp.GetWorkItem(ctx, v101AuthReq(&v1.GetWorkItemRequest{TenantId: tenant, IdOrDisplayKey: wi.Id}, jwt))
	if err != nil || len(row.Msg.WorkItem.OrderItems) != 1 || row.Msg.WorkItem.OrderItems[0].ItemState != "ACKNOWLEDGED" {
		t.Fatalf("requester reload: %v %v", row, err)
	}
	stored, err := blueprint.DecodeNormalizedFields(row.Msg.WorkItem.OrderItems[0].ServiceCharacteristicsJson)
	if err != nil || stored["allocation"] != int64(9007199254740993) {
		t.Fatalf("stored characteristics %v: %v", stored, err)
	}
	if _, err := cp.AdvanceServiceOrderOperation(ctx, v101AuthReq(&v1.AdvanceServiceOrderOperationRequest{TenantId: tenant}, jwt)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("requester read private operation: %v", err)
	}
	if _, err := cp.GetConnectorBinding(ctx, v101AuthReq(&v1.GetConnectorBindingRequest{TenantId: tenant, ConnectorBindingId: cb.Id}, jwt)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("requester read private binding: %v", err)
	}
}

func TestRejectUnroutableOrders(t *testing.T) {
	st, cp, _, _, _ := v101StartMemServer(t)
	tenant := id.DemoTenantOsloLogisticsID
	sess := postgres.SessionContext{ProviderID: id.DemoProviderNordicCloudID, WriteTenantID: tenant, ActorPseudonymID: id.NewV7()}
	st.Temporal = temporal.NewRecorderBridge(st.KMS)
	bp, cb := orderFixture(t, st, sess, "provisionWebhookWorkflow", "catalog.webhook", `{"endpoint_url":"https://example.test/orders","catalog_keys":["service.testing"]}`)
	send := func(items ...*v1.ServiceOrderItem) {
		t.Helper()
		_, err := cp.CreateWorkItem(postgresWorkerContext(t, sess), connect.NewRequest(&v1.CreateWorkItemRequest{TenantId: tenant, Title: "Invalid", Kind: v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER, OrderItems: items}))
		if code := connect.CodeOf(err); code != connect.CodeFailedPrecondition && code != connect.CodeInvalidArgument {
			t.Fatalf("expected invalid item(s), got %v", err)
		}
	}
	valid := func() *v1.ServiceOrderItem {
		return &v1.ServiceOrderItem{ItemCode: "a", OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD, BlueprintId: bp.Id}
	}
	send()
	send(&v1.ServiceOrderItem{})
	send(valid(), valid())
	bad := valid()
	bad.ReliesOnItemCodes = []string{"missing"}
	send(bad)
	bad.ReliesOnItemCodes = []string{"a"}
	send(bad)
	bad = valid()
	bad.ServiceCharacteristicsJson = `{"provisioner":"inventory_ledger","webhook_url":"https://example.test/other"}`
	send(bad)
	bad = valid()
	bad.OrderAction = v1.OrderItemAction_ORDER_ITEM_ACTION_DELETE
	send(bad)
	cb.Enabled = false
	send(valid())
	cb.Enabled = true
	other := proto.Clone(cb).(*v1.ConnectorBinding)
	other.Id = id.NewV7()
	st.connectors[other.Id] = other
	send(valid())
	bp.FulfillmentWorkflowName = ""
	send(valid())
	if len(st.Temporal.RecordedDispatches()) != 0 {
		t.Fatal("invalid order dispatched")
	}
}

func TestOrderBindingConfiguration(t *testing.T) {
	tenant := id.NewV7()
	cb := &v1.ConnectorBinding{Name: "Webhook", ConnectorType: "catalog.webhook", ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://tenants/" + tenant + "/orders"}
	for _, bad := range []string{
		"", `{}`, `{"catalog_keys":[]}`,
		`{"catalog_keys":["example","example"],"endpoint_url":"https://example.test"}`,
		`{"CATALOG_KEYS":["example"],"endpoint_url":"https://example.test"}`,
		`{"catalog_keys":["example"],"endpoint_url":"http://example.test","ENDPOINT_URL":"https://example.test"}`,
		`{"catalog_keys":["example"],"endpoint_url":"https://example.test?token=unsafe"}`,
	} {
		cb.ConfigPayloadJson = bad
		if err := validateConnectorBindingConfig(tenant, cb); err == nil {
			t.Errorf("accepted invalid webhook %s", bad)
		}
	}
	cb.ConfigPayloadJson = `{"catalog_keys":["example"],"endpoint_url":"https://example.test"}`
	if err := validateConnectorBindingConfig(tenant, cb); err != nil {
		t.Fatal(err)
	}
	cb.ConnectorType = "cloud.kubernetes"
	cb.ConfigPayloadJson = `{"cluster_name":"orders","catalog_keys":["k8s.namespace.provision"],"api_server_url":"https://example.test","namespaces":["argocd"],"argo_namespace":"argocd","argo_project":"orders","argo_repo_url":"https://git.example.test/stack","argo_revision":"release","argo_path":"base","cluster_secret_store":"orders"}`
	if err := validateConnectorBindingConfig(tenant, cb); err == nil {
		t.Fatal("accepted a binding without a usable target namespace")
	}
	cb.ConfigPayloadJson = strings.Replace(cb.ConfigPayloadJson, `["argocd"]`, `["argocd","orders"]`, 1)
	if err := validateConnectorBindingConfig(tenant, cb); err != nil {
		t.Fatal(err)
	}
}
