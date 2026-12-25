package server_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/server"
	"github.com/martinthommesen/openmsp/internal/testutil"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func startHardeningTestServer(t *testing.T) (*server.State, *httptest.Server, string, string) {
	t.Helper()
	t.Setenv("OPENMSP_PROFILE", "k3d-dev")
	t.Setenv("OPENMSP_SEED_DEMO", "true")
	t.Setenv("OPENMSP_K8S_CONNECTOR_ENABLED", "true")
	ctx := context.Background()
	st, err := server.NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	t.Cleanup(func() { st.Close(context.Background()) })
	srv := httptest.NewServer(server.NewControlPlaneServer(st).Handler())
	t.Cleanup(srv.Close)

	now := time.Now().UTC()
	leadJWT, err := st.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_lead", "", time.Hour, now)
	if err != nil {
		t.Fatalf("MintDevToken(msp_lead): %v", err)
	}
	opJWT, err := st.TokenAuth.MintDevToken(id.DemoActorErikID, "msp_operator", "", time.Hour, now)
	if err != nil {
		t.Fatalf("MintDevToken(msp_operator): %v", err)
	}
	return st, srv, leadJWT, opJWT
}

func authReq[T any](msg *T, jwt string) *connect.Request[T] {
	req := connect.NewRequest(msg)
	req.Header().Set("Authorization", "Bearer "+jwt)
	return req
}

func TestServerHardening_CommandIdempotencyAndConflict(t *testing.T) {
	_, srv, leadJWT, _ := startHardeningTestServer(t)
	ctx := context.Background()
	opsClient := openmspv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	// B01: Identical CreateWorkItem retry with same IdempotencyKey MUST return identical ticket ID!
	reqMsg := &v1.CreateWorkItemRequest{
		IdempotencyKey: "idem-create-wi-001",
		TenantId:       id.DemoTenantOsloLogisticsID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:          "Idempotent outage ticket",
		DescriptionMd:  "Initial report",
		Priority:       2,
		Severity:       v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
	}
	first, err := opsClient.CreateWorkItem(ctx, authReq(reqMsg, leadJWT))
	if err != nil {
		t.Fatalf("CreateWorkItem #1: %v", err)
	}
	second, err := opsClient.CreateWorkItem(ctx, authReq(proto.Clone(reqMsg).(*v1.CreateWorkItemRequest), leadJWT))
	if err != nil {
		t.Fatalf("CreateWorkItem #2 replay: %v", err)
	}
	if first.Msg.WorkItem.Id != second.Msg.WorkItem.Id || first.Msg.WorkItem.DisplayKey != second.Msg.WorkItem.DisplayKey {
		t.Fatalf("B01: idempotent replay created duplicate ticket: first=%s/%s second=%s/%s",
			first.Msg.WorkItem.Id, first.Msg.WorkItem.DisplayKey, second.Msg.WorkItem.Id, second.Msg.WorkItem.DisplayKey)
	}

	// B01: Reusing same IdempotencyKey with a DIFFERENT payload MUST fail with CodeAlreadyExists!
	conflictMsg := proto.Clone(reqMsg).(*v1.CreateWorkItemRequest)
	conflictMsg.Title = "Different title reusing same key"
	_, cErr := opsClient.CreateWorkItem(ctx, authReq(conflictMsg, leadJWT))
	if connect.CodeOf(cErr) != connect.CodeAlreadyExists {
		t.Fatalf("B01: expected CodeAlreadyExists on conflicting idempotency payload, got %v", cErr)
	}
}

func TestServerHardening_WorkItemCASStateMachinePinnedSchemaAndCompFailed(t *testing.T) {
	st, srv, leadJWT, _ := startHardeningTestServer(t)
	ctx := context.Background()
	opsClient := openmspv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)
	catClient := openmspv1connect.NewCatalogServiceClient(srv.Client(), srv.URL)

	// B07: Publish blueprint v1.0 with minimum=10
	schemaV10 := `{"type":"object","required":["pool_size"],"properties":{"pool_size":{"type":"integer","minimum":10,"maximum":500}}}`
	bpV10, err := catClient.ApplyBlueprint(ctx, authReq(&v1.ApplyBlueprintRequest{
		Key:          "b07.pool.config",
		MajorVersion: 1,
		MinorVersion: 0,
		Kind:         v1.BlueprintKind_BLUEPRINT_KIND_WORK_ITEM_EXTENSION,
		Status:       v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
		Title:        "Pool Config v1.0",
		JsonSchema:   schemaV10,
	}, leadJWT))
	if err != nil {
		t.Fatalf("ApplyBlueprint v1.0: %v", err)
	}

	// Create ticket under v1.0 with pool_size=20
	created, err := opsClient.CreateWorkItem(ctx, authReq(&v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantOsloLogisticsID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:            "Legacy v1.0 Ticket",
		BlueprintId:      bpV10.Msg.Blueprint.Id,
		CustomFieldsJson: `{"pool_size":20}`,
		Priority:         3,
	}, leadJWT))
	if err != nil {
		t.Fatalf("CreateWorkItem v1.0: %v", err)
	}

	// Publish stricter minor v1.1 requiring minimum=100 — receives distinct immutable revision ID so v1.0 stays intact!
	schemaV11 := `{"type":"object","required":["pool_size"],"properties":{"pool_size":{"type":"integer","minimum":100,"maximum":500}}}`
	bpV11, err := catClient.ApplyBlueprint(ctx, authReq(&v1.ApplyBlueprintRequest{
		Key:          "b07.pool.config",
		MajorVersion: 1,
		MinorVersion: 1,
		Kind:         v1.BlueprintKind_BLUEPRINT_KIND_WORK_ITEM_EXTENSION,
		Status:       v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
		Title:        "Pool Config v1.1 (stricter)",
		JsonSchema:   schemaV11,
	}, leadJWT))
	if err != nil {
		t.Fatalf("ApplyBlueprint v1.1: %v", err)
	}
	if bpV11.Msg.Blueprint.Id == bpV10.Msg.Blueprint.Id {
		t.Fatalf("B07: expected v1.1 to keep a distinct immutable revision ID from v1.0 (%s)", bpV10.Msg.Blueprint.Id)
	}

	// B07: Editing the v1.0 ticket with pool_size=25 MUST succeed against its pinned v1.0 schema!
	newCustom := `{"pool_size":25}`
	updRes, err := opsClient.UpdateWorkItem(ctx, authReq(&v1.UpdateWorkItemRequest{
		TenantId:         id.DemoTenantOsloLogisticsID,
		WorkItemId:       created.Msg.WorkItem.Id,
		ExpectedVersion:  created.Msg.WorkItem.Version,
		CustomFieldsJson: &newCustom,
	}, leadJWT))
	if err != nil {
		t.Fatalf("B07: editing v1.0 ticket against pinned schema failed: %v", err)
	}

	// New ticket under v1.1 with pool_size=25 MUST be rejected!
	_, newTicketErr := opsClient.CreateWorkItem(ctx, authReq(&v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantOsloLogisticsID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:            "New v1.1 Ticket",
		BlueprintId:      bpV11.Msg.Blueprint.Id,
		CustomFieldsJson: `{"pool_size":25}`,
		Priority:         3,
	}, leadJWT))
	if connect.CodeOf(newTicketErr) != connect.CodeInvalidArgument {
		t.Fatalf("B07: expected CodeInvalidArgument for new ticket under stricter v1.1 schema, got %v", newTicketErr)
	}

	// B02: Stale ExpectedVersion MUST return CodeAborted!
	staleTitle := "Stale overwrite"
	_, staleErr := opsClient.UpdateWorkItem(ctx, authReq(&v1.UpdateWorkItemRequest{
		TenantId:        id.DemoTenantOsloLogisticsID,
		WorkItemId:      created.Msg.WorkItem.Id,
		ExpectedVersion: created.Msg.WorkItem.Version, // stale: now version 2
		Title:           &staleTitle,
	}, leadJWT))
	if connect.CodeOf(staleErr) != connect.CodeAborted {
		t.Fatalf("B02: expected CodeAborted on stale ExpectedVersion, got %v", staleErr)
	}

	// B06: Unknown target state MUST be rejected; distinct waiting states MUST be preserved!
	_, badStateErr := opsClient.TransitionWorkItem(ctx, authReq(&v1.TransitionWorkItemRequest{
		TenantId:             id.DemoTenantOsloLogisticsID,
		WorkItemId:           created.Msg.WorkItem.Id,
		ExpectedVersion:      updRes.Msg.WorkItem.Version,
		TargetLifecycleState: "COMPLETELY_UNKNOWN_STATE",
	}, leadJWT))
	if connect.CodeOf(badStateErr) != connect.CodeInvalidArgument {
		t.Fatalf("B06: expected CodeInvalidArgument for unknown target state, got %v", badStateErr)
	}

	waitCust, err := opsClient.TransitionWorkItem(ctx, authReq(&v1.TransitionWorkItemRequest{
		TenantId:             id.DemoTenantOsloLogisticsID,
		WorkItemId:           created.Msg.WorkItem.Id,
		ExpectedVersion:      updRes.Msg.WorkItem.Version,
		TargetLifecycleState: "WAITING_CUSTOMER",
	}, leadJWT))
	if err != nil {
		t.Fatalf("B06: TransitionWorkItem(WAITING_CUSTOMER): %v", err)
	}
	if waitCust.Msg.WorkItem.LifecycleState != "WAITING_CUSTOMER" {
		t.Fatalf("B06: expected WAITING_CUSTOMER preserved, got %q", waitCust.Msg.WorkItem.LifecycleState)
	}
	waitVend, err := opsClient.TransitionWorkItem(ctx, authReq(&v1.TransitionWorkItemRequest{
		TenantId:             id.DemoTenantOsloLogisticsID,
		WorkItemId:           created.Msg.WorkItem.Id,
		ExpectedVersion:      waitCust.Msg.WorkItem.Version,
		TargetLifecycleState: "WAITING_VENDOR",
	}, leadJWT))
	if err != nil {
		t.Fatalf("B06: TransitionWorkItem(WAITING_VENDOR): %v", err)
	}
	if waitVend.Msg.WorkItem.LifecycleState != "WAITING_VENDOR" {
		t.Fatalf("B06: expected WAITING_VENDOR preserved, got %q", waitVend.Msg.WorkItem.LifecycleState)
	}

	// K11: ServiceOrder item transitioning to COMPENSATION_FAILED MUST roll up parent to COMPENSATION_FAILED!
	inventory := testutil.PublishInventory(t, srv, leadJWT)
	ord, err := opsClient.CreateWorkItem(ctx, authReq(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		Title:    "Order with failed compensation",
		OrderItems: []*v1.ServiceOrderItem{
			{BlueprintId: inventory, ItemCode: "ns-1", OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD},
			{BlueprintId: inventory, ItemCode: "db-2", OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD},
		},
	}, leadJWT))
	if err != nil {
		t.Fatalf("CreateWorkItem(service order): %v", err)
	}
	workerJWT, err := st.TokenAuth.MintDevToken(id.NewV7(), "agent_worker", id.DemoTenantOsloLogisticsID, time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opsClient.TransitionWorkItem(ctx, authReq(&v1.TransitionWorkItemRequest{
		TenantId: id.DemoTenantOsloLogisticsID, WorkItemId: ord.Msg.WorkItem.Id, TargetLifecycleState: "IN_PROGRESS",
	}, workerJWT)); err != nil {
		t.Fatal(err)
	}
	trItem, err := opsClient.TransitionServiceOrderItem(ctx, authReq(&v1.TransitionServiceOrderItemRequest{
		TenantId:        id.DemoTenantOsloLogisticsID,
		OrderWorkItemId: ord.Msg.WorkItem.Id,
		ItemCode:        "db-2",
		TargetItemState: "COMPENSATION_FAILED",
	}, workerJWT))
	if err != nil {
		t.Fatalf("TransitionServiceOrderItem(COMPENSATION_FAILED): %v", err)
	}
	if trItem.Msg.ParentOrderLifecycleState != "COMPENSATION_FAILED" {
		t.Fatalf("K11: expected parent order state COMPENSATION_FAILED, got %q", trItem.Msg.ParentOrderLifecycleState)
	}
}

func TestServerHardening_PaginationFiltersAndLiveIntentRouting(t *testing.T) {
	_, srv, leadJWT, _ := startHardeningTestServer(t)
	ctx := context.Background()
	opsClient := openmspv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)
	catClient := openmspv1connect.NewCatalogServiceClient(srv.Client(), srv.URL)

	// B15: Create 3 distinct work items assigned to Erik and paginate 2 + 1!
	for i := 0; i < 3; i++ {
		_, err := opsClient.CreateWorkItem(ctx, authReq(&v1.CreateWorkItemRequest{
			TenantId:            id.DemoTenantOsloLogisticsID,
			Kind:                v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
			Title:               "Paged Ticket",
			AssigneePseudonymId: id.DemoActorErikID,
			Priority:            3,
		}, leadJWT))
		if err != nil {
			t.Fatalf("CreateWorkItem %d: %v", i, err)
		}
	}
	page1, err := opsClient.ListWorkItems(ctx, authReq(&v1.ListWorkItemsRequest{
		TenantIds:           []string{id.DemoTenantOsloLogisticsID},
		AssigneePseudonymId: id.DemoActorErikID,
		SearchQuery:         "Paged Ticket",
		Page:                &v1.PageRequest{PageSize: 2},
	}, leadJWT))
	if err != nil {
		t.Fatalf("ListWorkItems page 1: %v", err)
	}
	if len(page1.Msg.Items) != 2 || page1.Msg.Page.TotalCount < 3 || page1.Msg.Page.NextPageToken == "" {
		t.Fatalf("B15: unexpected page 1: items=%d total=%d next=%q", len(page1.Msg.Items), page1.Msg.Page.TotalCount, page1.Msg.Page.NextPageToken)
	}
	page2, err := opsClient.ListWorkItems(ctx, authReq(&v1.ListWorkItemsRequest{
		TenantIds:           []string{id.DemoTenantOsloLogisticsID},
		AssigneePseudonymId: id.DemoActorErikID,
		SearchQuery:         "Paged Ticket",
		Page:                &v1.PageRequest{PageSize: 2, PageToken: page1.Msg.Page.NextPageToken},
	}, leadJWT))
	if err != nil {
		t.Fatalf("ListWorkItems page 2: %v", err)
	}
	if len(page2.Msg.Items) != 1 || page2.Msg.Page.NextPageToken != "" {
		t.Fatalf("B15: unexpected page 2: items=%d next=%q", len(page2.Msg.Items), page2.Msg.Page.NextPageToken)
	}

	// B22: ReadConsistency with mismatched ExpectedStoreEpochId OR unreachable future MinJetstreamSeq MUST fail closed!
	_, epochErr := opsClient.ListWorkItems(ctx, authReq(&v1.ListWorkItemsRequest{
		TenantIds: []string{id.DemoTenantOsloLogisticsID},
		Consistency: &v1.ReadConsistency{
			ExpectedStoreEpochId: "mismatched-epoch",
		},
	}, leadJWT))
	if connect.CodeOf(epochErr) != connect.CodeFailedPrecondition {
		t.Fatalf("B22: expected CodeFailedPrecondition on mismatched ExpectedStoreEpochId, got %v", epochErr)
	}
	shortCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	_, consErr := opsClient.ListWorkItems(shortCtx, authReq(&v1.ListWorkItemsRequest{
		TenantIds: []string{id.DemoTenantOsloLogisticsID},
		Consistency: &v1.ReadConsistency{
			MinJetstreamSeq: 999999999,
		},
	}, leadJWT))
	if consErr == nil {
		t.Fatalf("B22: expected error when ReadConsistency min_jetstream_seq is not yet reached")
	}

	// B08: RouteConversationalIntent resolves tenant's live PUBLISHED catalog and omits fictional cost centers!
	customBP, err := catClient.ApplyBlueprint(ctx, authReq(&v1.ApplyBlueprintRequest{
		OwnerTenantId: id.DemoTenantOsloLogisticsID,
		Key:           "k8s.namespace.provision",
		MajorVersion:  2,
		MinorVersion:  0,
		Kind:          v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
		Status:        v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
		Title:         "Tenant Custom Namespace v2",
		JsonSchema:    `{"type":"object"}`,
	}, leadJWT))
	if err != nil {
		t.Fatalf("ApplyBlueprint(tenant custom namespace): %v", err)
	}
	routed, err := catClient.RouteConversationalIntent(ctx, authReq(&v1.RouteConversationalIntentRequest{
		TenantId:      id.DemoTenantOsloLogisticsID,
		UserUtterance: "Please provision a production kubernetes namespace",
	}, leadJWT))
	if err != nil {
		t.Fatalf("RouteConversationalIntent: %v", err)
	}
	if routed.Msg.RecommendedBlueprintId != customBP.Msg.Blueprint.Id {
		t.Fatalf("B08: expected live tenant published blueprint ID %s, got %s", customBP.Msg.Blueprint.Id, routed.Msg.RecommendedBlueprintId)
	}
	if strings.Contains(routed.Msg.PrefilledFieldsJson, "CC-9010") || strings.Contains(routed.Msg.PrefilledFieldsJson, "analytics-") {
		t.Fatalf("B08: prefilled fields leaked fictional demo values: %s", routed.Msg.PrefilledFieldsJson)
	}
}

func TestServerHardening_ApprovalAmendOnlyTraceDedupK8sGateAndGitOpsConflict(t *testing.T) {
	st, srv, leadJWT, opJWT := startHardeningTestServer(t)
	ctx := context.Background()
	intelClient := openmspv1connect.NewIntelligenceServiceClient(srv.Client(), srv.URL)
	connClient := openmspv1connect.NewConnectorServiceClient(srv.Client(), srv.URL)
	catClient := openmspv1connect.NewCatalogServiceClient(srv.Client(), srv.URL)

	// Create an AgentExecution + pending approval request
	execRes, err := intelClient.CreateAgentExecution(ctx, authReq(&v1.CreateAgentExecutionRequest{
		IdempotencyKey:     id.NewV7(),
		TenantId:           id.DemoTenantFjordBankID,
		WorkItemId:         id.DemoWorkItemFjordBank1042ID,
		TemporalWorkflowId: "wf-hardening-w01",
		TemporalRunId:      "run-001",
	}, opJWT))
	if err != nil {
		t.Fatalf("CreateAgentExecution: %v", err)
	}

	// B17 & K09: Duplicate frame_id is deduplicated; step_index is contiguous; explicit executionStatus preserved!
	f1, err := intelClient.AppendAgentTraceFrames(ctx, authReq(&v1.AppendAgentTraceFramesRequest{
		TenantId:         id.DemoTenantFjordBankID,
		AgentExecutionId: execRes.Msg.Execution.Id,
		Frames: []*v1.AgentTraceFrame{
			{FrameId: "frame-a", StepIndex: 99, Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, Summary: "step A"},
			{FrameId: "frame-b", StepIndex: 100, Phase: v1.TracePhase_TRACE_PHASE_GRAPH_CORRELATE, Summary: "step B"},
		},
	}, opJWT))
	if err != nil {
		t.Fatalf("AppendAgentTraceFrames #1: %v", err)
	}
	if f1.Msg.LatestStepIndex != 2 {
		t.Fatalf("B17: expected contiguous server-assigned latest_step_index=2, got %d", f1.Msg.LatestStepIndex)
	}
	// Replay frame-b + append terminal frame-c with explicit OBSERVED_NO_ACTION status
	f2, err := intelClient.AppendAgentTraceFrames(ctx, authReq(&v1.AppendAgentTraceFramesRequest{
		TenantId:         id.DemoTenantFjordBankID,
		AgentExecutionId: execRes.Msg.Execution.Id,
		Frames: []*v1.AgentTraceFrame{
			{FrameId: "frame-b", Phase: v1.TracePhase_TRACE_PHASE_GRAPH_CORRELATE, Summary: "duplicate retry"},
			{FrameId: "frame-c", Phase: v1.TracePhase_TRACE_PHASE_COMPLETE, Summary: "observed only", TokenizedDetailJson: `{"executionStatus":"OBSERVED_NO_ACTION"}`},
		},
	}, opJWT))
	if err != nil {
		t.Fatalf("AppendAgentTraceFrames #2: %v", err)
	}
	if f2.Msg.LatestStepIndex != 3 {
		t.Fatalf("B17: expected deduplicated latest_step_index=3, got %d", f2.Msg.LatestStepIndex)
	}
	gotExec, err := intelClient.GetAgentExecution(ctx, authReq(&v1.GetAgentExecutionRequest{
		TenantId:         id.DemoTenantFjordBankID,
		AgentExecutionId: execRes.Msg.Execution.Id,
	}, opJWT))
	if err != nil {
		t.Fatalf("GetAgentExecution: %v", err)
	}
	if gotExec.Msg.Execution.Status != "OBSERVED_NO_ACTION" {
		t.Fatalf("K09: expected explicit terminal status OBSERVED_NO_ACTION, got %q", gotExec.Msg.Execution.Status)
	}

	// W01: Blank/whitespace/unchanged amend_only edit on pending approval MUST return CodeInvalidArgument and record ZERO votes!
	aprList, err := intelClient.ListApprovalRequests(ctx, authReq(&v1.ListApprovalRequestsRequest{
		TenantIds: []string{id.DemoTenantFjordBankID},
		Status:    "PENDING",
	}, leadJWT))
	if err != nil || len(aprList.Msg.Items) == 0 {
		t.Fatalf("ListApprovalRequests: err=%v count=%d", err, len(aprList.Msg.Items))
	}
	apr := aprList.Msg.Items[0]
	beforeVotes := len(apr.Decisions)

	blank := "   "
	_, blankErr := intelClient.DecideApprovalRequest(ctx, authReq(&v1.DecideApprovalRequestRequest{
		IdempotencyKey:           id.NewV7(),
		TenantId:                 apr.TenantId,
		ApprovalRequestId:        apr.Id,
		ExpectedPayloadJcsSha256: apr.CurrentPayloadJcsSha256,
		Approved:                 true, // Even if a buggy client leaves approved=true!
		AmendOnly:                true,
		ModifiedPayloadJson:      &blank,
	}, leadJWT))
	if connect.CodeOf(blankErr) != connect.CodeInvalidArgument {
		t.Fatalf("W01: expected CodeInvalidArgument on blank amend_only edit, got %v", blankErr)
	}
	unchanged := apr.CurrentPayloadJson
	_, sameErr := intelClient.DecideApprovalRequest(ctx, authReq(&v1.DecideApprovalRequestRequest{
		IdempotencyKey:           id.NewV7(),
		TenantId:                 apr.TenantId,
		ApprovalRequestId:        apr.Id,
		ExpectedPayloadJcsSha256: apr.CurrentPayloadJcsSha256,
		Approved:                 true,
		AmendOnly:                true,
		ModifiedPayloadJson:      &unchanged,
	}, leadJWT))
	if connect.CodeOf(sameErr) != connect.CodeInvalidArgument {
		t.Fatalf("W01: expected CodeInvalidArgument on unchanged amend_only payload, got %v", sameErr)
	}
	afterApr, err := intelClient.GetApprovalRequest(ctx, authReq(&v1.GetApprovalRequestRequest{
		TenantId:          apr.TenantId,
		ApprovalRequestId: apr.Id,
	}, leadJWT))
	if err != nil {
		t.Fatalf("GetApprovalRequest: %v", err)
	}
	if len(afterApr.Msg.Approval.Decisions) != beforeVotes || afterApr.Msg.Approval.Status != "PENDING" {
		t.Fatalf("W01: blank/unchanged amend mutated votes or status: votes=%d->%d status=%s",
			beforeVotes, len(afterApr.Msg.Approval.Decisions), afterApr.Msg.Approval.Status)
	}

	// B28: Conflicting GitOps publications for same (key, v1.0) MUST fail with CodeAlreadyExists while identical retry succeeds!
	makeGitOpsReq := func(title string) *v1.ApplyBlueprintRequest {
		r := &v1.ApplyBlueprintRequest{
			Key:           "b28.conflict.bp",
			MajorVersion:  1,
			MinorVersion:  0,
			Kind:          v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
			Status:        v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
			Title:         title,
			JsonSchema:    `{"type":"object"}`,
			GitopsManaged: true,
		}
		sha, hErr := blueprint.ComputeBlueprintProtoManifestSHA256(&v1.Blueprint{
			Key:             r.Key,
			MajorVersion:    r.MajorVersion,
			MinorVersion:    r.MinorVersion,
			Kind:            r.Kind,
			Status:          r.Status,
			Title:           r.Title,
			JsonSchema:      r.JsonSchema,
			MaxAutonomyTier: v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
		})
		if hErr != nil {
			t.Fatalf("ComputeBlueprintProtoManifestSHA256: %v", hErr)
		}
		r.GitopsManifestSha256 = sha
		return r
	}
	reqFirst := makeGitOpsReq("First GitOps Title")
	if _, err := catClient.ApplyBlueprint(ctx, authReq(reqFirst, leadJWT)); err != nil {
		t.Fatalf("B28: first GitOps publish failed: %v", err)
	}
	// Identical retry succeeds
	if _, err := catClient.ApplyBlueprint(ctx, authReq(reqFirst, leadJWT)); err != nil {
		t.Fatalf("B28: identical GitOps retry should succeed, got: %v", err)
	}
	// Conflicting manifest at same v1.0 fails with CodeAlreadyExists
	if _, conflictErr := catClient.ApplyBlueprint(ctx, authReq(makeGitOpsReq("Conflicting Second Title"), leadJWT)); connect.CodeOf(conflictErr) != connect.CodeAlreadyExists {
		t.Fatalf("B28: expected CodeAlreadyExists for conflicting v1.0 GitOps publish, got %v", conflictErr)
	}

	// D18: Disabling K8sConnectorEnabled blocks cloud.kubernetes registration AND k8s.* EvaluateAgentAction fail-closed!
	st.Drivers.K8sConnectorEnabled = false
	_, k8sBindErr := connClient.RegisterConnectorBinding(ctx, authReq(&v1.RegisterConnectorBindingRequest{
		IdempotencyKey:    id.NewV7(),
		TenantId:          id.DemoTenantOsloLogisticsID,
		ConnectorType:     "cloud.kubernetes",
		Name:              "Blocked K8s",
		ExecutionPlane:    "CONTROL_PLANE_DIRECT",
		ConfigPayloadJson: `{"auth_mode":"in_cluster_service_account"}`,
	}, leadJWT))
	if connect.CodeOf(k8sBindErr) != connect.CodeFailedPrecondition {
		t.Fatalf("D18: expected CodeFailedPrecondition registering cloud.kubernetes while disabled, got %v", k8sBindErr)
	}
	_, k8sEvalErr := intelClient.EvaluateAgentAction(ctx, authReq(&v1.EvaluateAgentActionRequest{
		TenantId:              id.DemoTenantFjordBankID,
		AgentExecutionId:      execRes.Msg.Execution.Id,
		McpToolName:           "k8s.restartDeployment",
		ProposedToolInputJson: `{"namespace":"default","deployment":"api"}`,
	}, opJWT))
	if connect.CodeOf(k8sEvalErr) != connect.CodeFailedPrecondition {
		t.Fatalf("D18: expected CodeFailedPrecondition evaluating k8s.* while disabled, got %v", k8sEvalErr)
	}
}

func TestServerHardening_SyncBootstrapCursorAndBulkTopologyAtomicity(t *testing.T) {
	_, srv, leadJWT, _ := startHardeningTestServer(t)
	ctx := context.Background()
	syncClient := openmspv1connect.NewSyncServiceClient(srv.Client(), srv.URL)
	topoClient := openmspv1connect.NewTopologyServiceClient(srv.Client(), srv.URL)
	opsClient := openmspv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)

	// B11/W03: BootstrapSyncSnapshot returns StoreEpochId, Consistency.JetstreamSeq, and per-collection Cursors!
	boot, err := syncClient.BootstrapSyncSnapshot(ctx, authReq(&v1.BootstrapSyncSnapshotRequest{
		TenantIds: []string{id.DemoTenantOsloLogisticsID},
	}, leadJWT))
	if err != nil {
		t.Fatalf("BootstrapSyncSnapshot: %v", err)
	}
	watermarkSeq := boot.Msg.GetConsistency().GetJetstreamSeq()
	if boot.Msg.StoreEpochId == "" || watermarkSeq == 0 || len(boot.Msg.Cursors) == 0 {
		t.Fatalf("B11: expected non-empty store_epoch_id, consistency seq, and cursors, got epoch=%q seq=%d cursors=%d",
			boot.Msg.StoreEpochId, watermarkSeq, len(boot.Msg.Cursors))
	}

	// B14/W04: StreamDeltas with wrong ExpectedStoreEpochId emits SNAPSHOT_REQUIRED!
	badStream, err := syncClient.StreamDeltas(ctx, authReq(&v1.StreamDeltasRequest{
		ExpectedStoreEpochId: "stale-epoch-id",
		Cursors:              boot.Msg.Cursors,
	}, leadJWT))
	if err != nil {
		t.Fatalf("StreamDeltas(stale epoch): %v", err)
	}
	if !badStream.Receive() {
		t.Fatalf("B14: expected SNAPSHOT_REQUIRED frame on epoch mismatch, got err=%v", badStream.Err())
	}
	sawResetReq := false
	for _, d := range badStream.Msg().Deltas {
		if d.Kind == v1.DeltaKind_DELTA_KIND_RESET_REQUIRED {
			sawResetReq = true
		}
	}
	if !sawResetReq {
		t.Fatalf("B14: expected DELTA_KIND_RESET_REQUIRED in deltas, got %+v", badStream.Msg().Deltas)
	}
	_ = badStream.Close()

	// Create a new work item AFTER bootstrap, then stream from boot.Msg.Cursors using catchup_once!
	created, err := opsClient.CreateWorkItem(ctx, authReq(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "Post-bootstrap delta ticket",
		Priority: 3,
	}, leadJWT))
	if err != nil {
		t.Fatalf("CreateWorkItem: %v", err)
	}
	reqDelta := authReq(&v1.StreamDeltasRequest{
		ExpectedStoreEpochId: boot.Msg.StoreEpochId,
		Cursors:              boot.Msg.Cursors,
	}, leadJWT)
	reqDelta.Header().Set("X-OpenMSP-Stream-Mode", "catchup_once")
	deltaStream, err := syncClient.StreamDeltas(ctx, reqDelta)
	if err != nil {
		t.Fatalf("StreamDeltas(post-bootstrap): %v", err)
	}
	foundCreated := false
	for deltaStream.Receive() {
		for _, d := range deltaStream.Msg().Deltas {
			if d.EntityId == created.Msg.WorkItem.Id {
				foundCreated = true
			}
		}
	}
	_ = deltaStream.Close()
	if !foundCreated {
		t.Fatalf("B11: StreamDeltas from watermarkSeq=%d missed post-bootstrap ticket %s",
			watermarkSeq, created.Msg.WorkItem.Id)
	}

	// B16: IngestAssertions with 1 valid + 1 invalid assertion MUST reject entire batch with ZERO partial writes!
	_, bulkErr := topoClient.IngestAssertions(ctx, authReq(&v1.IngestAssertionsRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantOsloLogisticsID,
		Assertions: []*v1.GraphAssertionInput{
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:oslo:atomic-rollback-node",
				SubjectSubtype: "k8s_deployment",
				AttributesJson: `{"name":"atomic-rollback-node"}`,
			},
			{
				AssertionKind: v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:  v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:    "", // invalid!
			},
		},
	}, leadJWT))
	if connect.CodeOf(bulkErr) != connect.CodeInvalidArgument {
		t.Fatalf("B16: expected CodeInvalidArgument on invalid bulk topology item, got %v", bulkErr)
	}
	_, getErr := topoClient.GetNode(ctx, authReq(&v1.GetNodeRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
		SidUri:   "sid:resource:oslo:atomic-rollback-node",
	}, leadJWT))
	if connect.CodeOf(getErr) != connect.CodeNotFound {
		t.Fatalf("B16: partial topology mutation leaked after failed bulk batch (GetNode err=%v)", getErr)
	}
}

func TestServerHardening_OnCallPriorityPromotionAndHubValidation(t *testing.T) {
	st, srv, leadJWT, _ := startHardeningTestServer(t)
	st.AllowLoopbackWebhooksForTest = true
	ctx := context.Background()
	opsClient := openmspv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)
	oncallClient := opsClient
	hubClient := openmspv1connect.NewEventHubServiceClient(srv.Client(), srv.URL)

	// B21/D08: Reject unimplemented TMF634 / TMF651 hub registrations!
	_, badHubErr := hubClient.RegisterHubSubscription(ctx, authReq(&v1.RegisterHubSubscriptionRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantOsloLogisticsID,
		TmfApiCode:     "TMF651",
		CallbackUrl:    "http://127.0.0.1:19999/hook",
	}, leadJWT))
	if connect.CodeOf(badHubErr) != connect.CodeInvalidArgument {
		t.Fatalf("B21: expected CodeInvalidArgument for unimplemented TMF651 hub, got %v", badHubErr)
	}

	// B25: Create P3 ticket -> no on-call page; promote to P1 via UpdateWorkItem -> triggers incident page!
	sched, err := oncallClient.UpsertOnCallSchedule(ctx, authReq(&v1.UpsertOnCallScheduleRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantOsloLogisticsID,
		TeamId:         id.DemoTeamPlatformK8sID,
		Name:           "B25 Promo Schedule",
		IanaTimezone:   "UTC",
		Layers: []*v1.OnCallRotationLayer{
			{
				Name:                    "Primary",
				RotationIntervalHours:   168,
				HandoffHourLocal:        0,
				ParticipantPseudonymIds: []string{id.DemoActorAstridID},
				EffectiveFrom:           timestamppb.New(time.Now().UTC().Add(-24 * time.Hour)),
			},
		},
	}, leadJWT))
	if err != nil {
		t.Fatalf("UpsertOnCallSchedule: %v", err)
	}
	_, err = oncallClient.UpsertEscalationPolicy(ctx, authReq(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey:         id.NewV7(),
		TenantId:               id.DemoTenantOsloLogisticsID,
		TeamId:                 id.DemoTeamPlatformK8sID,
		Name:                   "B25 Promo Policy",
		AutoTriggerMaxPriority: 1,
		Steps: []*v1.EscalationStep{
			{
				StepNumber:   1,
				DelaySeconds: 0,
				TargetKind:   "schedule",
				TargetId:     sched.Msg.Schedule.Id,
			},
		},
	}, leadJWT))
	if err != nil {
		t.Fatalf("UpsertEscalationPolicy: %v", err)
	}

	wiP3, err := opsClient.CreateWorkItem(ctx, authReq(&v1.CreateWorkItemRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:          "Initially P3 ticket",
		AssignedTeamId: id.DemoTeamPlatformK8sID,
		Priority:       3,
	}, leadJWT))
	if err != nil {
		t.Fatalf("CreateWorkItem(P3): %v", err)
	}
	pagesBefore, err := oncallClient.ListIncidentPages(ctx, authReq(&v1.ListIncidentPagesRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
	}, leadJWT))
	if err != nil {
		t.Fatalf("ListIncidentPages before: %v", err)
	}
	for _, pg := range pagesBefore.Msg.Pages {
		if pg.WorkItemId == wiP3.Msg.WorkItem.Id {
			t.Fatalf("B25: P3 ticket should NOT auto-trigger an on-call page")
		}
	}

	// Promote priority 3 -> 1 via UpdateWorkItem
	p1 := int32(1)
	if _, err := opsClient.UpdateWorkItem(ctx, authReq(&v1.UpdateWorkItemRequest{
		TenantId:        id.DemoTenantOsloLogisticsID,
		WorkItemId:      wiP3.Msg.WorkItem.Id,
		ExpectedVersion: wiP3.Msg.WorkItem.Version,
		Priority:        &p1,
	}, leadJWT)); err != nil {
		t.Fatalf("UpdateWorkItem(promote to P1): %v", err)
	}
	pagesAfter, err := oncallClient.ListIncidentPages(ctx, authReq(&v1.ListIncidentPagesRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
	}, leadJWT))
	if err != nil {
		t.Fatalf("ListIncidentPages after: %v", err)
	}
	triggered := false
	for _, pg := range pagesAfter.Msg.Pages {
		if pg.WorkItemId == wiP3.Msg.WorkItem.Id {
			triggered = true
			break
		}
	}
	if !triggered {
		t.Fatalf("B25: expected priority promotion 3->1 to trigger on-call incident page")
	}
}

func TestServerHardening_VerifierFollowups_B01_W30_B33_K05(t *testing.T) {
	st, srv, leadJWT, opJWT := startHardeningTestServer(t)
	st.AllowLoopbackWebhooksForTest = true
	ctx := context.Background()
	opsClient := openmspv1connect.NewOperationsServiceClient(srv.Client(), srv.URL)
	intelClient := openmspv1connect.NewIntelligenceServiceClient(srv.Client(), srv.URL)
	catClient := openmspv1connect.NewCatalogServiceClient(srv.Client(), srv.URL)
	connClient := openmspv1connect.NewConnectorServiceClient(srv.Client(), srv.URL)
	hubClient := openmspv1connect.NewEventHubServiceClient(srv.Client(), srv.URL)

	// 1. B01: CancelAgentExecution idempotency replay & conflicting payload -> CodeAlreadyExists
	ex1, err := intelClient.CreateAgentExecution(ctx, authReq(&v1.CreateAgentExecutionRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantOsloLogisticsID,
		WorkItemId:     id.DemoWorkItemOsloOrder2018ID,
	}, opJWT))
	if err != nil {
		t.Fatalf("CreateAgentExecution #1: %v", err)
	}
	ex2, err := intelClient.CreateAgentExecution(ctx, authReq(&v1.CreateAgentExecutionRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantOsloLogisticsID,
		WorkItemId:     id.DemoWorkItemOsloOrder2018ID,
	}, opJWT))
	if err != nil {
		t.Fatalf("CreateAgentExecution #2: %v", err)
	}
	c1, err := intelClient.CancelAgentExecution(ctx, authReq(&v1.CancelAgentExecutionRequest{
		IdempotencyKey:   "idem-cancel-001",
		TenantId:         id.DemoTenantOsloLogisticsID,
		AgentExecutionId: ex1.Msg.Execution.Id,
		Reason:           "operator stop",
	}, leadJWT))
	if err != nil {
		t.Fatalf("CancelAgentExecution #1: %v", err)
	}
	c1Replay, err := intelClient.CancelAgentExecution(ctx, authReq(&v1.CancelAgentExecutionRequest{
		IdempotencyKey:   "idem-cancel-001",
		TenantId:         id.DemoTenantOsloLogisticsID,
		AgentExecutionId: ex1.Msg.Execution.Id,
		Reason:           "operator stop",
	}, leadJWT))
	if err != nil || c1Replay.Msg.Execution.Id != c1.Msg.Execution.Id {
		t.Fatalf("B01 CancelAgentExecution replay failed: err=%v", err)
	}
	_, cConflict := intelClient.CancelAgentExecution(ctx, authReq(&v1.CancelAgentExecutionRequest{
		IdempotencyKey:   "idem-cancel-001",
		TenantId:         id.DemoTenantOsloLogisticsID,
		AgentExecutionId: ex2.Msg.Execution.Id,
		Reason:           "different target",
	}, leadJWT))
	if connect.CodeOf(cConflict) != connect.CodeAlreadyExists {
		t.Fatalf("B01 CancelAgentExecution expected CodeAlreadyExists on conflicting payload, got %v", cConflict)
	}

	if _, err := intelClient.CancelAgentExecution(ctx, authReq(&v1.CancelAgentExecutionRequest{
		IdempotencyKey: "new-stop-after-terminal",
		TenantId:       id.DemoTenantOsloLogisticsID, AgentExecutionId: ex1.Msg.Execution.Id, Reason: "operator stop",
	}, leadJWT)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("fresh command must not overwrite a terminal execution: %v", err)
	}

	// 2. B01: ReplayDeadLetterDeliveries idempotency replay & conflicting payload -> CodeAlreadyExists
	sub1, err := hubClient.RegisterHubSubscription(ctx, authReq(&v1.RegisterHubSubscriptionRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantOsloLogisticsID,
		TmfApiCode:     "TMF621",
		CallbackUrl:    "http://127.0.0.1:19991/sub1",
	}, leadJWT))
	if err != nil {
		t.Fatalf("RegisterHubSubscription #1: %v", err)
	}
	sub2, err := hubClient.RegisterHubSubscription(ctx, authReq(&v1.RegisterHubSubscriptionRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantOsloLogisticsID,
		TmfApiCode:     "TMF621",
		CallbackUrl:    "http://127.0.0.1:19992/sub2",
	}, leadJWT))
	if err != nil {
		t.Fatalf("RegisterHubSubscription #2: %v", err)
	}
	if _, err := hubClient.ReplayDeadLetterDeliveries(ctx, authReq(&v1.ReplayDeadLetterDeliveriesRequest{
		IdempotencyKey: "idem-dlq-001",
		TenantId:       id.DemoTenantOsloLogisticsID,
		SubscriptionId: sub1.Msg.Subscription.Id,
	}, leadJWT)); err != nil {
		t.Fatalf("ReplayDeadLetterDeliveries #1: %v", err)
	}
	if _, dlqConflict := hubClient.ReplayDeadLetterDeliveries(ctx, authReq(&v1.ReplayDeadLetterDeliveriesRequest{
		IdempotencyKey: "idem-dlq-001",
		TenantId:       id.DemoTenantOsloLogisticsID,
		SubscriptionId: sub2.Msg.Subscription.Id,
	}, leadJWT)); connect.CodeOf(dlqConflict) != connect.CodeAlreadyExists {
		t.Fatalf("B01 ReplayDeadLetterDeliveries expected CodeAlreadyExists on conflicting payload, got %v", dlqConflict)
	}

	// 3. W30: release_gitops_locks on major v1 MUST NOT clear GitOps lock on major v2!
	makeGitOpsMajor := func(major int32, title string) *v1.ApplyBlueprintRequest {
		r := &v1.ApplyBlueprintRequest{
			Key:           "w30.scoped.lock",
			MajorVersion:  major,
			MinorVersion:  0,
			Kind:          v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
			Status:        v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
			Title:         title,
			JsonSchema:    `{"type":"object"}`,
			GitopsManaged: true,
		}
		sha, _ := blueprint.ComputeBlueprintProtoManifestSHA256(&v1.Blueprint{
			Key:             r.Key,
			MajorVersion:    r.MajorVersion,
			MinorVersion:    r.MinorVersion,
			Kind:            r.Kind,
			Status:          r.Status,
			Title:           r.Title,
			JsonSchema:      r.JsonSchema,
			MaxAutonomyTier: v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
		})
		r.GitopsManifestSha256 = sha
		return r
	}
	v1Res, err := catClient.ApplyBlueprint(ctx, authReq(makeGitOpsMajor(1, "Locked v1"), leadJWT))
	if err != nil {
		t.Fatalf("ApplyBlueprint locked v1: %v", err)
	}
	v2Res, err := catClient.ApplyBlueprint(ctx, authReq(makeGitOpsMajor(2, "Locked v2"), leadJWT))
	if err != nil {
		t.Fatalf("ApplyBlueprint locked v2: %v", err)
	}
	if _, err := catClient.ApplyBlueprint(ctx, authReq(&v1.ApplyBlueprintRequest{
		Key:                "w30.scoped.lock",
		MajorVersion:       1,
		MinorVersion:       0,
		Kind:               v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
		Status:             v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
		Title:              "Locked v1",
		JsonSchema:         `{"type":"object"}`,
		ReleaseGitopsLocks: map[string]string{v1Res.Msg.Blueprint.Id: v1Res.Msg.Blueprint.GitopsManifestSha256},
	}, leadJWT)); err != nil {
		t.Fatalf("ApplyBlueprint release_gitops_locks v1: %v", err)
	}
	gotV2, err := catClient.GetBlueprint(ctx, authReq(&v1.GetBlueprintRequest{BlueprintId: v2Res.Msg.Blueprint.Id}, leadJWT))
	if err != nil {
		t.Fatalf("GetBlueprint v2: %v", err)
	}
	if !gotV2.Msg.Blueprint.GitopsManaged {
		t.Fatalf("W30: breaking GitOps lock on v1 cleared GitOps lock on v2!")
	}

	// 4. B33: Memory BroadcastSwarmUpdate with ResolveAllChildren=true MUST return CodeAborted when a child cannot transition to RESOLVED!
	masterWI, err := opsClient.CreateWorkItem(ctx, authReq(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "B33 Swarm Master",
		Priority: 1,
	}, leadJWT))
	if err != nil {
		t.Fatalf("CreateWorkItem master: %v", err)
	}
	orderChild, err := opsClient.CreateWorkItem(ctx, authReq(&v1.CreateWorkItemRequest{
		TenantId:   id.DemoTenantOsloLogisticsID,
		Kind:       v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		Title:      "B33 Order Child",
		OrderItems: []*v1.ServiceOrderItem{{ItemCode: "service", BlueprintId: testutil.PublishInventory(t, srv, leadJWT), OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD}},
		Priority:   2,
	}, leadJWT))
	if err != nil {
		t.Fatalf("CreateWorkItem order child: %v", err)
	}
	if _, err := opsClient.AttachToMajorIncidentSwarm(ctx, authReq(&v1.AttachToMajorIncidentSwarmRequest{
		IdempotencyKey:            "attach-order",
		MasterTenantId:            id.DemoTenantOsloLogisticsID,
		MasterWorkItemId:          masterWI.Msg.WorkItem.Id,
		ChildTenantId:             id.DemoTenantOsloLogisticsID,
		ChildWorkItemId:           orderChild.Msg.WorkItem.Id,
		PropagateSanitizedUpdates: true,
	}, leadJWT)); err != nil {
		t.Fatalf("AttachToMajorIncidentSwarm: %v", err)
	}
	_, swarmErr := opsClient.BroadcastSwarmUpdate(ctx, authReq(&v1.BroadcastSwarmUpdateRequest{
		IdempotencyKey:           "resolve-swarm-children",
		MasterTenantId:           id.DemoTenantOsloLogisticsID,
		MasterWorkItemId:         masterWI.Msg.WorkItem.Id,
		SanitizedPublicMessageMd: "Resolving children",
		ResolveAllChildren:       true,
	}, leadJWT))
	if connect.CodeOf(swarmErr) != connect.CodeAborted {
		t.Fatalf("B33: expected CodeAborted when child SERVICE_ORDER cannot transition to RESOLVED, got %v", swarmErr)
	}

	// 5. K05: Incompatible explicit connector_binding_id AND ambiguous multiple matching bindings fail closed with CodeFailedPrecondition!
	bergenPrefix := "openbao://tenants/" + id.DemoTenantBergenEnergyID + "/"
	promCB, err := connClient.RegisterConnectorBinding(ctx, authReq(&v1.RegisterConnectorBindingRequest{
		IdempotencyKey:    id.NewV7(),
		TenantId:          id.DemoTenantBergenEnergyID,
		ConnectorType:     "observability.prometheus-alertmanager",
		Name:              "Bergen Prometheus",
		SecretRefUri:      bergenPrefix + "prom",
		ExecutionPlane:    "CONTROL_PLANE",
		InboundHmacRef:    bergenPrefix + "prom-hmac",
		ConfigPayloadJson: `{}`,
	}, leadJWT))
	if err != nil {
		t.Fatalf("RegisterConnectorBinding(prometheus): %v", err)
	}
	argo1, err := connClient.RegisterConnectorBinding(ctx, authReq(&v1.RegisterConnectorBindingRequest{
		IdempotencyKey:    id.NewV7(),
		TenantId:          id.DemoTenantBergenEnergyID,
		ConnectorType:     "gitops.argocd",
		Name:              "Bergen ArgoCD #1",
		ExecutionPlane:    "CONTROL_PLANE",
		SecretRefUri:      bergenPrefix + "argocd-1",
		ConfigPayloadJson: `{"server_url":"https://argocd-1.bergen.example"}`,
	}, leadJWT))
	if err != nil {
		t.Fatalf("RegisterConnectorBinding(argocd #1): %v", err)
	}
	_, err = connClient.RegisterConnectorBinding(ctx, authReq(&v1.RegisterConnectorBindingRequest{
		IdempotencyKey:    id.NewV7(),
		TenantId:          id.DemoTenantBergenEnergyID,
		ConnectorType:     "gitops.argocd",
		Name:              "Bergen ArgoCD #2",
		ExecutionPlane:    "EDGE_MTLS",
		EdgeZone:          "bergen-edge-1",
		SecretRefUri:      bergenPrefix + "argocd-2",
		ConfigPayloadJson: `{"server_url":"https://argocd-2.bergen.example"}`,
	}, leadJWT))
	if err != nil {
		t.Fatalf("RegisterConnectorBinding(argocd #2): %v", err)
	}
	bergenExec, err := intelClient.CreateAgentExecution(ctx, authReq(&v1.CreateAgentExecutionRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantBergenEnergyID,
		WorkItemId:     id.DemoWorkItemBergen3009ID,
	}, opJWT))
	if err != nil {
		t.Fatalf("CreateAgentExecution(bergen): %v", err)
	}
	// Explicit incompatible binding -> tool_connector_type_mismatch
	_, mismatchErr := intelClient.EvaluateAgentAction(ctx, authReq(&v1.EvaluateAgentActionRequest{
		TenantId:              id.DemoTenantBergenEnergyID,
		AgentExecutionId:      bergenExec.Msg.Execution.Id,
		WorkItemId:            id.DemoWorkItemBergen3009ID,
		ConnectorBindingId:    promCB.Msg.Binding.Id,
		McpToolName:           "argocd.rollbackToRevision",
		ProposedToolInputJson: `{"app_name":"scada","target_revision":"42"}`,
	}, opJWT))
	if connect.CodeOf(mismatchErr) != connect.CodeFailedPrecondition || !strings.Contains(mismatchErr.Error(), "tool_connector_type_mismatch") {
		t.Fatalf("K05: expected CodeFailedPrecondition(tool_connector_type_mismatch), got %v", mismatchErr)
	}
	// Omitted binding with 2 enabled argocd bindings -> CodeFailedPrecondition (ambiguous)
	_, ambigErr := intelClient.EvaluateAgentAction(ctx, authReq(&v1.EvaluateAgentActionRequest{
		TenantId:              id.DemoTenantBergenEnergyID,
		AgentExecutionId:      bergenExec.Msg.Execution.Id,
		WorkItemId:            id.DemoWorkItemBergen3009ID,
		McpToolName:           "argocd.rollbackToRevision",
		ProposedToolInputJson: `{"app_name":"scada","target_revision":"42"}`,
	}, opJWT))
	if connect.CodeOf(ambigErr) != connect.CodeFailedPrecondition || !strings.Contains(ambigErr.Error(), "ambiguous connector bindings") {
		t.Fatalf("K05: expected CodeFailedPrecondition(ambiguous connector bindings), got %v", ambigErr)
	}
	// Explicit compatible binding -> succeeds!
	if _, okErr := intelClient.EvaluateAgentAction(ctx, authReq(&v1.EvaluateAgentActionRequest{
		TenantId:              id.DemoTenantBergenEnergyID,
		AgentExecutionId:      bergenExec.Msg.Execution.Id,
		WorkItemId:            id.DemoWorkItemBergen3009ID,
		ConnectorBindingId:    argo1.Msg.Binding.Id,
		McpToolName:           "argocd.rollbackToRevision",
		ProposedToolInputJson: `{"app_name":"scada","target_revision":"42"}`,
	}, opJWT)); okErr != nil {
		t.Fatalf("K05: expected explicit compatible argocd binding to succeed, got %v", okErr)
	}
}
