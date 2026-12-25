package server

import (
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestProviderOperationsThroughConnect(t *testing.T) {
	st, _, server, lead, _ := v101StartMemServer(t)
	ctx := t.Context()
	tenant := id.DemoTenantFjordBankID
	opt, _ := bearerOption(t, st, id.TemporalWorkerID, "agent_worker", tenant)
	client := openmspv1connect.NewIntelligenceServiceClient(server.Client(), server.URL, opt)
	create, err := client.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{IdempotencyKey: id.NewV7(), TenantId: tenant, TemporalWorkflowId: "workflow", TemporalRunId: "run"}))
	if err != nil {
		t.Fatal(err)
	}
	msg := &v1.ReserveProviderOperationRequest{TenantId: tenant, AgentExecutionId: create.Msg.Execution.Id, AttemptId: id.NewV7(), ConnectorBindingId: id.DeterministicV5("connector:fb-github"), ConnectorBindingVersion: 1, CapabilityTokenJti: "grant", OperationName: "catalog.createRollbackPullRequest", InputJson: `{"revision":"abce123"}`}
	plain := openmspv1connect.NewIntelligenceServiceClient(server.Client(), server.URL)
	if _, err := plain.ReserveProviderOperation(ctx, v101AuthReq(msg, lead)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("operator received a write grant: %v", err)
	}
	first, err := client.ReserveProviderOperation(ctx, connect.NewRequest(msg))
	if err != nil || !first.Msg.Acquired {
		t.Fatalf("first reserve: %v %v", err, first)
	}
	msg.AttemptId = id.NewV7()
	pending, err := client.ReserveProviderOperation(ctx, connect.NewRequest(msg))
	if err != nil || pending.Msg.Acquired || pending.Msg.OperationId != first.Msg.OperationId || pending.Msg.ProviderOutputJson != "" {
		t.Fatalf("ambiguous retry: %v %v", err, pending)
	}
	record := &v1.RecordProviderOutcomeRequest{TenantId: tenant, AgentExecutionId: msg.AgentExecutionId, OperationId: first.Msg.OperationId, ProviderOutputJson: `{"pullRequestNumber":12}`}
	if _, err := client.RecordProviderOutcome(ctx, connect.NewRequest(record)); err != nil {
		t.Fatal(err)
	}
	replay, err := client.ReserveProviderOperation(ctx, connect.NewRequest(msg))
	if err != nil || replay.Msg.Acquired || replay.Msg.ProviderOutputJson != record.ProviderOutputJson {
		t.Fatalf("receipt: %v %v", err, replay)
	}
	msg.CapabilityTokenJti = "another"
	if _, err := client.ReserveProviderOperation(ctx, connect.NewRequest(msg)); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("wrong authorization reused: %v", err)
	}
	msg.CapabilityTokenJti = "grant"
	msg.ConnectorBindingVersion++
	if _, err := client.ReserveProviderOperation(ctx, connect.NewRequest(msg)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("stale binding reused: %v", err)
	}
	msg.TenantId = id.DemoTenantOsloLogisticsID
	if _, err := client.ReserveProviderOperation(ctx, connect.NewRequest(msg)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("worker outside tenant: %v", err)
	}
}
