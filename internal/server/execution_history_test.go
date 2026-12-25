package server

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func (c tenantClient) startRun(t *testing.T, work string) *v1.AgentExecution {
	t.Helper()
	res, err := c.cp.CreateAgentExecution(t.Context(), v101AuthReq(&v1.CreateAgentExecutionRequest{
		TenantId: c.tenant, WorkItemId: work, TemporalWorkflowId: "ticket-" + work, TemporalRunId: id.NewV7(), IdempotencyKey: id.NewV7(),
	}, c.token))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg.Execution
}

func TestExecutionHistory(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		ticket := c.ticket(t, "Multiple automation attempts", v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL)
		older := c.startRun(t, ticket.Id)
		newer := c.startRun(t, ticket.Id)
		unrelated := c.ticket(t, "Unrelated", v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL)
		c.startRun(t, unrelated.Id)
		page := func(token string, total bool) *v1.ListAgentExecutionsResponse {
			t.Helper()
			result, err := c.cp.ListAgentExecutions(ctx, v101AuthReq(&v1.ListAgentExecutionsRequest{
				TenantId: c.tenant, WorkItemId: ticket.Id, Page: &v1.PageRequest{PageSize: 1, PageToken: token, IncludeTotalCount: total},
			}, c.token))
			if err != nil {
				t.Fatal(err)
			}
			return result.Msg
		}
		first := page("", true)
		if len(first.Executions) != 1 || first.Executions[0].Id != newer.Id || first.Page.GetTotalCount() != 2 || first.Page.GetNextPageToken() == "" {
			t.Fatalf("first page: %v", first)
		}
		c.startRun(t, ticket.Id)
		second := page(first.Page.NextPageToken, false)
		if len(second.Executions) != 1 || second.Executions[0].Id != older.Id || second.Page.GetNextPageToken() != "" || second.Page.GetTotalCount() != 0 {
			t.Fatalf("older page moved after insert: %v", second)
		}
		for _, invalid := range []*v1.PageRequest{{PageToken: "bad"}, {Offset: -1}, {PageSize: -1}, {Offset: 1, PageToken: first.Page.NextPageToken}} {
			_, err := c.cp.ListAgentExecutions(ctx, v101AuthReq(&v1.ListAgentExecutionsRequest{TenantId: c.tenant, WorkItemId: ticket.Id, Page: invalid}, c.token))
			if connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Errorf("bad page %v: %v", invalid, err)
			}
		}
	})
}

func TestExecutionIdentityScope(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		ticket := c.ticket(t, "Scope", v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL)
		ex := c.startRun(t, strings.ToUpper(ticket.Id))
		if ex.WorkItemId != ticket.Id {
			t.Errorf("work item ID was not canonical: %s", ex.WorkItemId)
		}
		result, err := c.cp.GetAgentExecution(ctx, v101AuthReq(&v1.GetAgentExecutionRequest{
			TenantId: strings.ToUpper(c.tenant), AgentExecutionId: strings.ToUpper(ex.Id),
		}, c.token))
		if err != nil || result.Msg.Execution.GetId() != ex.Id {
			t.Errorf("get by UUID: %v %v", result, err)
		}
		for value, expected := range map[string]connect.Code{"bad": connect.CodeInvalidArgument, id.NewV7(): connect.CodeNotFound} {
			_, err := c.cp.CreateAgentExecution(ctx, v101AuthReq(&v1.CreateAgentExecutionRequest{
				TenantId: c.tenant, WorkItemId: value, TemporalWorkflowId: id.NewV7(), TemporalRunId: id.NewV7(), IdempotencyKey: id.NewV7(),
			}, c.token))
			if connect.CodeOf(err) != expected {
				t.Errorf("execution without a matching work item %q: %v", value, err)
			}
		}
		_, err = c.cp.ListAgentExecutions(ctx, v101AuthReq(&v1.ListAgentExecutionsRequest{TenantId: c.tenant, WorkItemId: "bad"}, c.token))
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("invalid work filter: %v", err)
		}
	})
}

func TestExecutionCommands(t *testing.T) {
	forEachCommandStore(t, func(t *testing.T, c tenantClient) {
		ctx := t.Context()
		req := &v1.CreateAgentExecutionRequest{TenantId: c.tenant}
		if _, err := c.cp.CreateAgentExecution(ctx, v101AuthReq(req, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("create without a key: %v", err)
		}
		req.IdempotencyKey = id.NewV7()
		created, err := c.cp.CreateAgentExecution(ctx, v101AuthReq(req, c.token))
		if err != nil {
			t.Fatal(err)
		}
		again, err := c.cp.CreateAgentExecution(ctx, v101AuthReq(req, c.token))
		ex := created.Msg.Execution
		if err != nil || again.Msg.Execution.Id != ex.Id || ex.WorkItemId != "" {
			t.Fatalf("standalone discovery retry: %v %v", again, err)
		}
		cancel := &v1.CancelAgentExecutionRequest{TenantId: c.tenant, AgentExecutionId: strings.ToUpper(ex.Id), Reason: "Stop this attempt"}
		if _, err := c.cp.CancelAgentExecution(ctx, v101AuthReq(cancel, c.token)); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Fatalf("cancel without key: %v", err)
		}
		cancel.IdempotencyKey = id.NewV7()
		result, err := c.cp.CancelAgentExecution(ctx, v101AuthReq(cancel, c.token))
		if err != nil || result.Msg.Execution.Status != "CANCELLED" || result.Msg.AuditSeal.GetTargetUri() != "openmsp://agent_exec/"+ex.Id {
			t.Fatalf("cancellation: %v %v", result, err)
		}
		replay, err := c.cp.CancelAgentExecution(ctx, v101AuthReq(cancel, c.token))
		if err != nil || replay.Msg.AuditSeal.GetTenantSeq() != result.Msg.AuditSeal.GetTenantSeq() {
			t.Fatalf("replayed cancellation: %v %v", replay, err)
		}
	})
}
