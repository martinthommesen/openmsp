package server

import (
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTerminalFrameExpiresPendingApprovals(t *testing.T) {
	st, _, _, _, _ := v101StartMemServer(t)
	st.mu.Lock()
	defer st.mu.Unlock()
	ex := st.agentExecs[id.DemoAgentExec701ID]
	frame := &v1.AgentTraceFrame{FrameId: "timeout", Phase: v1.TracePhase_TRACE_PHASE_ERROR, TokenizedDetailJson: `{"executionStatus":"APPROVAL_EXPIRED"}`}
	st.appendAgentFramesLocked(ex, frame, frame)
	got := st.approvals[id.DemoApprovalApr501ID]
	if ex.Status != "APPROVAL_EXPIRED" || got.Status != "EXPIRED" || got.ResolvedAt == nil || got.Version != 2 {
		t.Fatalf("expired approval: %v, %v", ex, got)
	}
}

func TestAgentActionReview(t *testing.T) {
	st, cp, _, lead, _ := v101StartMemServer(t)
	checkActionReview(t, cp, st.agentExecs[id.DemoAgentExec701ID], lead)
}

func TestPostgresAgentActionReview(t *testing.T) {
	limitCommandPool(t, 1)
	mem, _, _, lead, _ := v101StartMemServer(t)
	st, sess, _ := postgresCommandState(t)
	st.Config, st.TokenAuth, st.OPA, st.Graph = mem.Config, mem.TokenAuth, mem.OPA, mem.Graph
	st.Capabilities = mem.Capabilities
	ctx := t.Context()
	tenant, err := st.PGStore.GetTenant(ctx, sess, sess.WriteTenantID)
	if err != nil {
		t.Fatal(err)
	}
	tenant.DefaultAutonomyTier = v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED
	if err := st.PGStore.UpdateTenant(ctx, sess, tenant, tenant.Version); err != nil {
		t.Fatal(err)
	}
	ex, err := st.PGStore.CreateOrGetAgentExecution(ctx, sess, &v1.AgentExecution{
		TenantId: tenant.Id, Status: "RUNNING", EffectiveTier: tenant.DefaultAutonomyTier,
	})
	if err != nil {
		t.Fatal(err)
	}
	cb := &v1.ConnectorBinding{
		TenantId: tenant.Id, ConnectorType: "gitops.argocd", Name: "review",
		ExecutionPlane: "CONTROL_PLANE", Enabled: true,
		SecretRefUri:      "openbao://tenants/" + tenant.Id + "/reviews",
		ConfigPayloadJson: `{"server":"https://gitops.example.org"}`,
	}
	if err := st.PGStore.CreateConnectorBinding(ctx, sess, cb); err != nil {
		t.Fatal(err)
	}
	cp := NewControlPlaneServer(st)
	reviewed := checkActionReview(t, cp, ex, lead)
	// A worker retry key cannot suppress a decision made by the control plane.
	c := tenantClient{cp: cp, tenant: tenant.Id, token: lead}
	c.recordFrames(t, ex.Id, &v1.AgentTraceFrame{FrameId: "decision:" + reviewed.Id, Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, Summary: "Awaiting decision"})
	_, peer := bearerOption(t, st, id.NewV7(), "msp_lead", "")
	msg := &v1.DecideApprovalRequestRequest{
		IdempotencyKey:           id.NewV7(),
		TenantId:                 tenant.Id,
		ApprovalRequestId:        reviewed.Id,
		Approved:                 true,
		ExpectedPayloadJcsSha256: reviewed.CurrentPayloadJcsSha256,
		DecisionReason:           "verified updated resource",
	}
	var jti string
	for range 2 {
		res, err := cp.DecideApprovalRequest(ctx, v101AuthReq(msg, peer))
		if err != nil {
			t.Fatal(err)
		}
		if !res.Msg.QuorumFullySatisfied || len(res.Msg.Approval.Decisions) != 1 || res.Msg.Approval.Status != "APPROVED" || res.Msg.CapabilityTokenJti == "" || jti != "" && res.Msg.CapabilityTokenJti != jti {
			t.Fatalf("unexpected approval response: %v", res.Msg)
		}
		jti = res.Msg.CapabilityTokenJti
	}
	run, err := st.PGStore.GetAgentExecution(ctx, sess, tenant.Id, ex.Id)
	if err != nil || run.GetStatus() != "APPROVED_READY_FOR_WORKER" {
		t.Fatalf("execution after approval: %s %v", run.GetStatus(), err)
	}
	trace, err := st.PGStore.ReadAgentTrace(ctx, sess, tenant.Id, ex.Id, 0)
	if err != nil || len(trace.Frames) != 2 || trace.Frames[1].Phase != v1.TracePhase_TRACE_PHASE_OPA_GATE {
		t.Fatalf("expected exactly one worker step and one decision: %v %v", trace, err)
	}
	execID, sealed, status, err := st.PGStore.GetSealedApprovalCapability(ctx, sess, tenant.Id, reviewed.Id)
	if err != nil || execID != ex.Id || status != "approved" || sealed == "" {
		t.Fatalf("stored grant: execution=%q status=%q err=%v", execID, status, err)
	}
	token, err := st.KMS.OpenTenantEnvelope(ctx, tenant.Id, sealed, approvalCapabilityAAD(tenant.Id, reviewed.Id))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PGStore.UpdateConnectorBinding(ctx, sess, cb, cb.Version); err != nil {
		t.Fatal(err)
	}
	_, worker := bearerOption(t, st, id.NewV7(), "agent_worker", tenant.Id)
	decision, err := cp.GetActionApprovalDecision(ctx, v101AuthReq(&v1.GetActionApprovalDecisionRequest{
		TenantId: tenant.Id, AgentExecutionId: ex.Id, ApprovalRequestId: reviewed.Id,
	}, worker))
	if err != nil {
		t.Fatal(err)
	}
	if decision.Msg.Outcome != v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_APPROVED || decision.Msg.ApprovedPayloadJson != reviewed.CurrentPayloadJson || decision.Msg.RemainingMs != 0 || decision.Msg.DispatchedEdgeTaskId != "" {
		t.Fatalf("worker decision: %v", decision.Msg)
	}
	_, err = cp.ConsumeActionCapability(ctx, v101AuthReq(&v1.ConsumeActionCapabilityRequest{
		TenantId:              tenant.Id,
		AgentExecutionId:      ex.Id,
		ConnectorBindingId:    cb.Id,
		ActionCapabilityToken: string(token),
		McpToolName:           reviewed.McpToolName,
		ToolInputJson:         reviewed.CurrentPayloadJson,
	}, worker))
	if connect.CodeOf(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "connector changed") {
		t.Fatalf("expected rejection after rotation, got %v", err)
	}
}

func checkActionReview(t *testing.T, cp *ControlPlaneServer, ex *v1.AgentExecution, lead string) *v1.ApprovalRequestSummary {
	t.Helper()
	ctx := t.Context()
	_, worker := bearerOption(t, cp.State, id.NewV7(), "agent_worker", ex.TenantId)
	const body = `{"target_sid_uri":"sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api","expected_current_revision":"before","target_revision":"7f3d901","application":"payments-checkout"}`
	msg := &v1.EvaluateAgentActionRequest{
		TenantId: ex.TenantId, AgentExecutionId: ex.Id, WorkItemId: ex.WorkItemId,
		McpToolName: "argocd.rollbackToRevision", ProposedToolInputJson: body,
		ModelReportedConfidence: 0.98, IdempotencyKey: id.NewV7(),
	}
	for _, tc := range []struct {
		name   string
		mutate func(*v1.EvaluateAgentActionRequest)
		want   connect.Code
	}{
		{"ticket", func(req *v1.EvaluateAgentActionRequest) { req.WorkItemId = id.NewV7() }, connect.CodeFailedPrecondition},
		{"revision", func(req *v1.EvaluateAgentActionRequest) { req.ExpectedTargetPreconditionRevision = "other" }, connect.CodeInvalidArgument},
		{"non-object", func(req *v1.EvaluateAgentActionRequest) { req.ProposedToolInputJson = "[]" }, connect.CodeInvalidArgument},
	} {
		input := proto.Clone(msg).(*v1.EvaluateAgentActionRequest)
		input.IdempotencyKey = id.NewV7()
		tc.mutate(input)
		if _, err := cp.EvaluateAgentAction(ctx, v101AuthReq(input, worker)); connect.CodeOf(err) != tc.want {
			t.Fatalf("wrong %s: expected %v, got %v", tc.name, tc.want, err)
		}
	}
	eval, err := cp.EvaluateAgentAction(ctx, v101AuthReq(msg, worker))
	if err != nil {
		t.Fatal(err)
	}
	if eval.Msg.Outcome != v1.PolicyOutcome_POLICY_OUTCOME_REQUIRE_HUMAN_APPROVAL {
		t.Fatalf("expected supervised action, got %v", eval.Msg)
	}
	res, err := cp.GetApprovalRequest(ctx, v101AuthReq(&v1.GetApprovalRequestRequest{
		TenantId: ex.TenantId, ApprovalRequestId: eval.Msg.ApprovalRequestId,
	}, lead))
	if err != nil {
		t.Fatal(err)
	}
	reviewed := res.Msg.Approval
	query := &v1.GetActionApprovalDecisionRequest{TenantId: ex.TenantId, AgentExecutionId: ex.Id, WorkItemId: ex.WorkItemId, ApprovalRequestId: reviewed.Id}
	pending, err := cp.GetActionApprovalDecision(ctx, v101AuthReq(query, worker))
	if err != nil {
		t.Fatal(err)
	}
	if pending.Msg.Outcome != v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_PENDING || pending.Msg.RemainingMs == 0 || pending.Msg.ApprovedPayloadJson != "" || pending.Msg.DispatchedEdgeTaskId != "" {
		t.Fatalf("pending worker read exposed a grant: %v", pending.Msg)
	}
	if _, err := cp.GetActionApprovalDecision(ctx, v101AuthReq(query, lead)); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("non-worker read: %v", err)
	}
	query.AgentExecutionId = id.NewV7()
	if _, err := cp.GetActionApprovalDecision(ctx, v101AuthReq(query, worker)); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("wrong execution: %v", err)
	}
	query.AgentExecutionId = ex.Id
	query.WorkItemId = id.NewV7()
	if _, err := cp.GetActionApprovalDecision(ctx, v101AuthReq(query, worker)); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("wrong ticket: %v", err)
	}

	if reviewed.ConnectorBindingId == "" || reviewed.ConnectorBindingId != eval.Msg.ConnectorBindingId || reviewed.ConnectorBindingVersion != 1 || eval.Msg.ConnectorBindingVersion != 1 || eval.Msg.ExpectedTargetPreconditionRevision != "before" {
		t.Fatalf("proposal lost evaluated revisions: %v", reviewed)
	}
	edit := func(body string) *v1.DecideApprovalRequestRequest {
		return &v1.DecideApprovalRequestRequest{
			IdempotencyKey: id.NewV7(), TenantId: ex.TenantId, ApprovalRequestId: reviewed.Id,
			ExpectedPayloadJcsSha256: reviewed.CurrentPayloadJcsSha256,
			AmendOnly:                true, ModifiedPayloadJson: &body, DecisionReason: "adjust revision",
		}
	}
	for _, invalid := range []string{
		strings.Replace(body, "checkout-api", "other-api", 1),
		strings.Replace(body, `"expected_current_revision":"before",`, "", 1),
		strings.Replace(body, "before", "after", 1),
	} {
		if _, err := cp.DecideApprovalRequest(ctx, v101AuthReq(edit(invalid), lead)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("edited scope %s: %v", invalid, err)
		}
	}
	next := strings.Replace(body, "7f3d901", "abc1234", 1)
	req := edit(next)
	amended, err := cp.DecideApprovalRequest(ctx, v101AuthReq(req, lead))
	if err != nil {
		t.Fatal(err)
	}
	got := amended.Msg.Approval
	if got.CurrentPayloadJcsSha256 == reviewed.CurrentPayloadJcsSha256 || !strings.Contains(got.CurrentPayloadJson, "abc1234") ||
		got.ExpectedTargetPreconditionRevision != "before" || got.Status != "PENDING" || len(got.Decisions) != 0 ||
		got.Version != reviewed.Version+1 || !strings.Contains(got.OpaDecisionTraceJson, "REQUIRE_HUMAN_APPROVAL") ||
		got.LastModifierPseudonymId == "" || !proto.Equal(got.Quorum, reviewed.Quorum) {
		t.Fatalf("edited proposal: %v", got)
	}
	t.Run("receipt", func(t *testing.T) {
		_, viewer := bearerOption(t, cp.State, id.DemoActorAstridID, "client_requester", ex.TenantId)
		if _, err := cp.DecideApprovalRequest(ctx, v101AuthReq(req, viewer)); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("receipt after reviewer access changed: %v", err)
		}
		_, approver := bearerOption(t, cp.State, id.DemoActorAstridID, "client_approver", ex.TenantId)
		if _, err := cp.DecideApprovalRequest(ctx, v101AuthReq(req, approver)); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("amendment receipt without edit permission: %v", err)
		}
		again, err := cp.DecideApprovalRequest(ctx, v101AuthReq(req, lead))
		if err != nil || !proto.Equal(again.Msg, amended.Msg) {
			t.Errorf("authorized retry changed result: %v", err)
		}
	})
	t.Run("managed reviewer", func(t *testing.T) {
		client := tenantClient{cp: cp, tenant: ex.TenantId, token: lead}
		_, portal := client.clientIdentity(t, "client_approver", "client_requester")
		if _, err := cp.GetApprovalRequest(ctx, v101AuthReq(&v1.GetApprovalRequestRequest{TenantId: ex.TenantId, ApprovalRequestId: got.Id}, portal)); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("requester read with stale approver claim: %v", err)
		}
		resp, err := cp.ListApprovalRequests(ctx, v101AuthReq(&v1.ListApprovalRequestsRequest{TenantIds: []string{ex.TenantId}}, portal))
		if err != nil {
			t.Fatal(err)
		}
		if n := len(resp.Msg.Items); n != 0 {
			t.Errorf("requester queue with stale approver claim returned %d items", n)
		}
		actor, stale := client.clientIdentity(t, "client_approver", "client_operator")
		_, oldAdmin := bearerOption(t, cp.State, actor, "client_admin", ex.TenantId)
		denied := edit(strings.Replace(next, "abc1234", "feed123", 1))
		denied.ExpectedPayloadJcsSha256 = got.CurrentPayloadJcsSha256
		if _, err := cp.DecideApprovalRequest(ctx, v101AuthReq(denied, oldAdmin)); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("operator amendment with stale admin claim: %v", err)
		}

		if _, err := cp.GetApprovalRequest(ctx, v101AuthReq(&v1.GetApprovalRequestRequest{TenantId: ex.TenantId, ApprovalRequestId: got.Id}, stale)); err != nil {
			t.Fatalf("operator read: %v", err)
		}
		if _, err := cp.DecideApprovalRequest(ctx, v101AuthReq(&v1.DecideApprovalRequestRequest{
			IdempotencyKey: id.NewV7(), TenantId: ex.TenantId, ApprovalRequestId: got.Id, ExpectedPayloadJcsSha256: got.CurrentPayloadJcsSha256,
		}, stale)); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Errorf("operator decision with stale approver claim: %v", err)
		}
	})
	return got
}

func TestApprovalChecksLivePolicyAndBindingBeforeVoting(t *testing.T) {
	for _, change := range []struct {
		name  string
		apply func(*State, *v1.ApprovalRequestSummary)
		want  connect.Code
	}{
		{"policy denies action", func(st *State, a *v1.ApprovalRequestSummary) {
			st.tenants[a.TenantId].AutonomyGovernance.DeniedMcpTools = []string{a.McpToolName}
		}, connect.CodePermissionDenied},
		{"connector rotated", func(st *State, a *v1.ApprovalRequestSummary) {
			st.connectors[a.ConnectorBindingId].Version++
		}, connect.CodeFailedPrecondition},
		{"reviewer scope changed", func(_ *State, a *v1.ApprovalRequestSummary) {
			a.Quorum.AllProductionCfsUris = nil
		}, connect.CodeFailedPrecondition},
	} {
		t.Run(change.name, func(t *testing.T) {
			st, cp, _, lead, _ := v101StartMemServer(t)
			st.mu.Lock()
			apr := st.approvals[id.DemoApprovalApr501ID]
			change.apply(st, apr)
			st.mu.Unlock()
			vote := func(yes bool) (*connect.Response[v1.DecideApprovalRequestResponse], error) {
				return cp.DecideApprovalRequest(t.Context(), v101AuthReq(&v1.DecideApprovalRequestRequest{
					IdempotencyKey: id.NewV7(), TenantId: apr.TenantId, ApprovalRequestId: apr.Id,
					ExpectedPayloadJcsSha256: apr.CurrentPayloadJcsSha256,
					Approved:                 yes, DecisionReason: "review latest scope",
				}, lead))
			}
			if _, err := vote(true); connect.CodeOf(err) != change.want {
				t.Fatalf("accepted stale proposal, expected %v, got %v", change.want, err)
			}
			rejected, err := vote(false)
			if err != nil {
				t.Fatal(err)
			}
			got := rejected.Msg.Approval
			st.mu.RLock()
			frames := st.agentTraces[apr.AgentExecutionId]
			completed := st.agentExecs[apr.AgentExecutionId].CompletedAt != nil
			st.mu.RUnlock()
			if !completed || len(frames) == 0 {
				t.Fatal("rejection must immediately complete the execution with a trace")
			}
			if last := frames[len(frames)-1]; last.Phase != v1.TracePhase_TRACE_PHASE_COMPLETE || !strings.Contains(last.Summary, "review latest scope") {
				t.Fatalf("rejection frame: %v", last)
			}
			_, worker := bearerOption(t, st, id.NewV7(), "agent_worker", apr.TenantId)
			decision, err := cp.GetActionApprovalDecision(t.Context(), v101AuthReq(&v1.GetActionApprovalDecisionRequest{
				TenantId: apr.TenantId, WorkItemId: apr.WorkItemId, AgentExecutionId: apr.AgentExecutionId, ApprovalRequestId: apr.Id,
			}, worker))
			if err != nil || decision.Msg.Outcome != v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_REJECTED || decision.Msg.DecisionReason != "review latest scope" || decision.Msg.ApprovedPayloadJson != "" {
				t.Fatalf("rejection receipt: %v %v", decision, err)
			}

			if got.Status != "REJECTED" || len(got.Decisions) != 1 || got.Decisions[0].Approved || rejected.Msg.QueuedEdgeTaskId != "" || rejected.Msg.CapabilityTokenJti != "" {
				t.Fatalf("failed vote changed request: %v", got)
			}
		})
	}
}

func TestApprovalDeadlineSweep(t *testing.T) {
	st, cp, _, lead, _ := v101StartMemServer(t)
	ctx := t.Context()
	st.mu.Lock()
	apr := st.approvals[id.DemoApprovalApr501ID]
	deadline := time.Now().UTC().Add(-time.Minute)
	apr.ExpiresAt = timestamppb.New(deadline)
	vote := &v1.DecideApprovalRequestRequest{
		TenantId: apr.TenantId, ApprovalRequestId: apr.Id, IdempotencyKey: id.NewV7(),
		ExpectedPayloadJcsSha256: apr.CurrentPayloadJcsSha256, Approved: true,
	}
	st.mu.Unlock()
	if _, err := cp.DecideApprovalRequest(ctx, v101AuthReq(vote, lead)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("late vote before sweep: %v", err)
	}
	for range 2 {
		if err := st.expireDueApprovals(ctx); err != nil {
			t.Fatal(err)
		}
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.expireExecutionApprovalsLocked(st.agentExecs[apr.AgentExecutionId])
	if apr.Status != "EXPIRED" || apr.Version != 2 || !deadline.Equal(apr.ResolvedAt.AsTime()) || len(apr.Decisions) != 0 {
		t.Fatalf("late approval: %v", apr)
	}
}
