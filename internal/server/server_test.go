package server

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
)

func bearerOption(t *testing.T, state *State, sub, role, tenantID string) (connect.ClientOption, string) {
	t.Helper()
	jwt, err := state.TokenAuth.MintDevToken(sub, role, tenantID, time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatalf("MintDevToken(%s,%s,%s): %v", sub, role, tenantID, err)
	}
	opt := connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			req.Header().Set("Authorization", "Bearer "+jwt)
			return next(ctx, req)
		}
	}))
	return opt, jwt
}

func TestControlPlaneZeroTrustAuthRBACQuorumAndTMFFacade(t *testing.T) {
	ctx := context.Background()
	state, err := NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	cpServer := NewControlPlaneServer(state)
	cpSrv := httptest.NewServer(cpServer.Handler())
	defer cpSrv.Close()

	metricsSrv := httptest.NewServer(cpServer.MetricsHandler())
	defer metricsSrv.Close()

	// 0. Unauthenticated requests & forged X-OpenMSP-Actor-* headers MUST fail closed!
	unauthReq, _ := http.NewRequest(http.MethodGet, cpSrv.URL+"/tmf-api/troubleTicket/v5/troubleTicket", nil)
	unauthReq.Header.Set("X-OpenMSP-Actor-Id", id.DemoActorAstridID)
	unauthReq.Header.Set("X-OpenMSP-Actor-Role", "msp_operator")
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth GET TMF621: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized on forged X-OpenMSP-Actor-* headers, got %d", unauthResp.StatusCode)
	}

	// Dedicated :9090 MetricsHandler serves Prometheus gauges
	mResp, err := http.Get(metricsSrv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	mBytes, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK || !strings.Contains(string(mBytes), "openmsp_tenants_total") {
		t.Fatalf("unexpected /metrics response: status=%d body=%s", mResp.StatusCode, string(mBytes))
	}

	// 1. Verify TMF Open API v5 CTK pagination, camelCase enums, GET /{id}, and ?fields=none
	mspOpt, mspJWT := bearerOption(t, state, id.DemoActorAstridID, "msp_operator", "")

	reqTMF, _ := http.NewRequest(http.MethodGet, cpSrv.URL+"/tmf-api/troubleTicket/v5/troubleTicket?offset=0&limit=1", nil)
	reqTMF.Header.Set("Authorization", "Bearer "+mspJWT)
	resp, err := http.DefaultClient.Do(reqTMF)
	if err != nil {
		t.Fatalf("GET TMF621: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected TMF621 status %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Total-Count") == "" || resp.Header.Get("X-Result-Count") != "1" {
		t.Fatalf("missing TMF CTK headers: X-Total-Count=%q X-Result-Count=%q", resp.Header.Get("X-Total-Count"), resp.Header.Get("X-Result-Count"))
	}
	var tickets []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&tickets); err != nil {
		t.Fatalf("decode TMF621 JSON: %v", err)
	}
	if len(tickets) != 1 || tickets[0]["@type"] != "TroubleTicket" {
		t.Fatalf("unexpected TMF621 envelope: %+v", tickets)
	}

	// Verify single-item GET /{id} with ?fields=none projects strictly id, href, @type
	reqItem, _ := http.NewRequest(http.MethodGet, cpSrv.URL+"/tmf-api/troubleTicket/v5/troubleTicket/"+id.DemoWorkItemFjordBank1042ID+"?fields=none", nil)
	reqItem.Header.Set("Authorization", "Bearer "+mspJWT)
	itemResp, err := http.DefaultClient.Do(reqItem)
	if err != nil {
		t.Fatalf("GET TMF621/{id}: %v", err)
	}
	var singleItem map[string]any
	_ = json.NewDecoder(itemResp.Body).Decode(&singleItem)
	itemResp.Body.Close()
	if itemResp.StatusCode != http.StatusOK || singleItem["id"] != id.DemoWorkItemFjordBank1042ID || singleItem["description"] != nil {
		t.Fatalf("expected ?fields=none minimal projection on GET /{id}, got status=%d body=%+v", itemResp.StatusCode, singleItem)
	}

	// 2. Verify explicit tool registry defeats substring trick (`k8s.deleteTarget` must NOT match `"get"` -> `read_only`!)
	if cls := ClassifyRegisteredMCPTool("k8s.deleteTarget"); cls != "destructive" {
		t.Fatalf("expected unregistered k8s.deleteTarget to fail-closed to destructive, got %q", cls)
	}

	// 3. Verify RBAC hardening: compliance_auditor, client_requester, and agent_worker cannot escalate privileges
	auditorOpt, _ := bearerOption(t, state, id.DemoActorAuditorID, "compliance_auditor", "")
	auditorOps := openmspv1connect.NewOperationsServiceClient(cpSrv.Client(), cpSrv.URL, auditorOpt)
	if _, err := auditorOps.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantFjordBankID,
		IdOrDisplayKey: id.DemoWorkItemFjordBank1042ID,
	})); err == nil {
		t.Fatal("expected compliance_auditor to be denied operational WorkItem data-plane access")
	}

	reqOpt, _ := bearerOption(t, state, id.DemoActorMajaID, "client_requester", id.DemoTenantBergenEnergyID)
	reqParty := openmspv1connect.NewPartyServiceClient(cpSrv.Client(), cpSrv.URL, reqOpt)
	defTier := v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS
	if _, err := reqParty.UpdateTenant(ctx, connect.NewRequest(&v1.UpdateTenantRequest{
		TenantId:            id.DemoTenantBergenEnergyID,
		DefaultAutonomyTier: &defTier,
	})); err == nil {
		t.Fatal("expected client_requester to be blocked from UpdateTenant governance escalation")
	}
	// client_requester must also be blocked from TENANT_INTERNAL ticket BE-INC-3009
	reqOps := openmspv1connect.NewOperationsServiceClient(cpSrv.Client(), cpSrv.URL, reqOpt)
	if _, err := reqOps.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantBergenEnergyID,
		IdOrDisplayKey: id.DemoWorkItemBergen3009ID,
	})); err == nil {
		t.Fatal("expected client_requester to be blocked from VISIBILITY_TIER_TENANT_INTERNAL work item")
	}

	// 4. Verify Tier-1 Supervised + Modify & Re-Validate strict Four-Eyes OPA re-evaluation + real Edge dispatch
	agentOpt, _ := bearerOption(t, state, id.TemporalWorkerID, "agent_worker", id.DemoTenantFjordBankID)
	agentIntel := openmspv1connect.NewIntelligenceServiceClient(cpSrv.Client(), cpSrv.URL, agentOpt)

	evalRes, err := agentIntel.EvaluateAgentAction(ctx, connect.NewRequest(&v1.EvaluateAgentActionRequest{
		IdempotencyKey:          "idem-eval-fb-1",
		TenantId:                id.DemoTenantFjordBankID,
		AgentExecutionId:        id.DemoAgentExec701ID,
		WorkItemId:              id.DemoWorkItemFjordBank1042ID,
		McpToolName:             "argocd.rollbackToRevision",
		ProposedToolInputJson:   `{"target_sid_uri":"sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api","target_revision":"7f3d901"}`,
		ModelReportedConfidence: 0.97,
	}))
	if err != nil {
		t.Fatalf("EvaluateAgentAction Tier 1: %v", err)
	}
	if evalRes.Msg.Outcome != v1.PolicyOutcome_POLICY_OUTCOME_REQUIRE_HUMAN_APPROVAL || !evalRes.Msg.RequiredQuorum.RequireClientProdCosign {
		t.Fatalf("expected REQUIRE_HUMAN_APPROVAL + RequireClientProdCosign, got %+v", evalRes.Msg)
	}
	aprID := evalRes.Msg.ApprovalRequestId
	if !id.IsUUID(aprID) {
		t.Fatalf("expected runtime ApprovalRequestId to be canonical UUIDv7, got %q", aprID)
	}

	mspIntel := openmspv1connect.NewIntelligenceServiceClient(cpSrv.Client(), cpSrv.URL, mspOpt)
	aprView, err := mspIntel.GetApprovalRequest(ctx, connect.NewRequest(&v1.GetApprovalRequestRequest{
		TenantId:          id.DemoTenantFjordBankID,
		ApprovalRequestId: aprID,
	}))
	if err != nil {
		t.Fatalf("GetApprovalRequest: %v", err)
	}
	jcsHash := aprView.Msg.Approval.CurrentPayloadJcsSha256

	// Attempting to modify payload to a protected resource URI (`sid:resource:k8s:statefulset/core-ledger-pg`) MUST be rejected by OPA re-evaluation!
	protectedMod := `{"target_sid_uri":"sid:resource:k8s:statefulset/core-ledger-pg","target_revision":"7f3d901"}`
	if _, err := mspIntel.DecideApprovalRequest(ctx, connect.NewRequest(&v1.DecideApprovalRequestRequest{
		IdempotencyKey:           id.NewV7(),
		TenantId:                 id.DemoTenantFjordBankID,
		ApprovalRequestId:        aprID,
		ExpectedPayloadJcsSha256: jcsHash,
		Approved:                 true,
		ModifiedPayloadJson:      &protectedMod,
		DecisionReason:           "attempt bypass to protected ledger",
	})); err == nil {
		t.Fatal("expected OPA re-evaluation on ModifiedPayloadJson to reject protected resource URI")
	}

	// Valid modification by Astrid updates JCS hash, resets votes, and prevents Astrid from self-voting on her own edit!
	validMod := `{"application":"payments-checkout","target_sid_uri":"sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api","target_revision":"7f3d901"}`
	modRes, err := mspIntel.DecideApprovalRequest(ctx, connect.NewRequest(&v1.DecideApprovalRequestRequest{
		IdempotencyKey:           id.NewV7(),
		TenantId:                 id.DemoTenantFjordBankID,
		ApprovalRequestId:        aprID,
		ExpectedPayloadJcsSha256: jcsHash,
		Approved:                 true,
		ModifiedPayloadJson:      &validMod,
		DecisionReason:           "added application field",
	}))
	if err != nil {
		t.Fatalf("Modify payload failed: %v", err)
	}
	if modRes.Msg.QuorumFullySatisfied || len(modRes.Msg.Approval.Decisions) != 0 {
		t.Fatalf("modifier must NOT receive a self-approval vote, got %+v", modRes.Msg)
	}
	newJCS := modRes.Msg.Approval.CurrentPayloadJcsSha256

	// Astrid attempting to approve her own edit MUST fail Four-Eyes check!
	if _, err := mspIntel.DecideApprovalRequest(ctx, connect.NewRequest(&v1.DecideApprovalRequestRequest{
		IdempotencyKey:           id.NewV7(),
		TenantId:                 id.DemoTenantFjordBankID,
		ApprovalRequestId:        aprID,
		ExpectedPayloadJcsSha256: newJCS,
		Approved:                 true,
		DecisionReason:           "modifier self-approve attempt",
	})); err == nil {
		t.Fatal("expected payload modifier self-approval to fail Four-Eyes separation")
	}

	// Second independent MSP Lead (`DemoActorErikID`) casts MSP vote + FjordBank Production Owner (`DemoActorHenrikID`) co-signs!
	mspPeerOpt, _ := bearerOption(t, state, id.DemoActorErikID, "msp_lead", "")
	mspPeerIntel := openmspv1connect.NewIntelligenceServiceClient(cpSrv.Client(), cpSrv.URL, mspPeerOpt)
	vote1, err := mspPeerIntel.DecideApprovalRequest(ctx, connect.NewRequest(&v1.DecideApprovalRequestRequest{
		IdempotencyKey:           id.NewV7(),
		TenantId:                 id.DemoTenantFjordBankID,
		ApprovalRequestId:        aprID,
		ExpectedPayloadJcsSha256: newJCS,
		Approved:                 true,
		DecisionReason:           "Independent MSP peer verified rollback payload",
	}))
	if err != nil || vote1.Msg.QuorumFullySatisfied {
		t.Fatalf("MSP peer vote unexpected state: err=%v res=%+v", err, vote1)
	}

	clientApproverOpt, _ := bearerOption(t, state, id.DemoActorHenrikID, "client_approver", id.DemoTenantFjordBankID)
	clientApproverIntel := openmspv1connect.NewIntelligenceServiceClient(cpSrv.Client(), cpSrv.URL, clientApproverOpt)
	vote2, err := clientApproverIntel.DecideApprovalRequest(ctx, connect.NewRequest(&v1.DecideApprovalRequestRequest{
		IdempotencyKey:           id.NewV7(),
		TenantId:                 id.DemoTenantFjordBankID,
		ApprovalRequestId:        aprID,
		ExpectedPayloadJcsSha256: newJCS,
		Approved:                 true,
		DecisionReason:           "FjordBank Production Owner co-sign approved",
	}))
	if err != nil {
		t.Fatalf("Client co-sign failed: %v", err)
	}
	if !vote2.Msg.QuorumFullySatisfied || vote2.Msg.QueuedEdgeTaskId == "" || vote2.Msg.CapabilityTokenJti == "" {
		t.Fatalf("expected quorum satisfied + real Edge task queued with JTI, got %+v", vote2.Msg)
	}

	decision, err := agentIntel.GetActionApprovalDecision(ctx, connect.NewRequest(&v1.GetActionApprovalDecisionRequest{
		TenantId: id.DemoTenantFjordBankID, WorkItemId: id.DemoWorkItemFjordBank1042ID,
		AgentExecutionId: id.DemoAgentExec701ID, ApprovalRequestId: aprID,
	}))
	if err != nil || decision.Msg.Outcome != v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_APPROVED || decision.Msg.DispatchedEdgeTaskId != vote2.Msg.QueuedEdgeTaskId || decision.Msg.ApprovedPayloadJson != modRes.Msg.Approval.CurrentPayloadJson {
		t.Fatalf("approved edge task missing from worker decision: %v, %v", decision, err)
	}

	// 5. Verify Tier-2 Catalog Autopilot + single-use ConsumeActionCapability RPC
	olAgentOpt, _ := bearerOption(t, state, id.DeterministicV5("actor:agent-fulfill-v1"), "agent_worker", id.DemoTenantOsloLogisticsID)
	olIntel := openmspv1connect.NewIntelligenceServiceClient(cpSrv.Client(), cpSrv.URL, olAgentOpt)
	olExec, err := olIntel.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{
		IdempotencyKey:        "idem-ol-exec-1",
		TenantId:              id.DemoTenantOsloLogisticsID,
		WorkItemId:            id.DemoWorkItemOsloOrder2018ID,
		TemporalWorkflowId:    "wf-order-2018",
		TaintedUntrustedInput: false,
		LlmProviderModel:      "ollama-eu-north/qwen2.5-coder:32b",
	}))
	if err != nil {
		t.Fatalf("CreateAgentExecution Oslo Logistics: %v", err)
	}
	catInput := `{"target_sid_uri":"sid:resource:k8s:ns/staging-dispatch","namespace_slug":"route-opt-stg"}`
	olEval, err := olIntel.EvaluateAgentAction(ctx, connect.NewRequest(&v1.EvaluateAgentActionRequest{
		TenantId:                id.DemoTenantOsloLogisticsID,
		AgentExecutionId:        olExec.Msg.Execution.Id,
		WorkItemId:              id.DemoWorkItemOsloOrder2018ID,
		McpToolName:             "catalog.provisionNamespace",
		ProposedToolInputJson:   catInput,
		ModelReportedConfidence: 0.94,
	}))
	if err != nil || olEval.Msg.Outcome != v1.PolicyOutcome_POLICY_OUTCOME_ALLOW_AUTO || olEval.Msg.ActionCapabilityToken == "" {
		t.Fatalf("expected ALLOW_AUTO + capability token, err=%v msg=%+v", err, olEval)
	}

	// First ConsumeActionCapability succeeds; replay or tampered input fails!
	consumeRes, err := olIntel.ConsumeActionCapability(ctx, connect.NewRequest(&v1.ConsumeActionCapabilityRequest{
		TenantId:              id.DemoTenantOsloLogisticsID,
		AgentExecutionId:      olExec.Msg.Execution.Id,
		McpToolName:           "catalog.provisionNamespace",
		ToolInputJson:         catInput,
		ActionCapabilityToken: olEval.Msg.ActionCapabilityToken,
	}))
	if err != nil || !consumeRes.Msg.Consumed {
		t.Fatalf("ConsumeActionCapability first use failed: err=%v res=%+v", err, consumeRes)
	}
	if _, err := olIntel.ConsumeActionCapability(ctx, connect.NewRequest(&v1.ConsumeActionCapabilityRequest{
		TenantId:              id.DemoTenantOsloLogisticsID,
		AgentExecutionId:      olExec.Msg.Execution.Id,
		McpToolName:           "catalog.provisionNamespace",
		ToolInputJson:         catInput,
		ActionCapabilityToken: olEval.Msg.ActionCapabilityToken,
	})); err == nil {
		t.Fatal("expected single-use JTI replay rejection on second ConsumeActionCapability call")
	}

	// 6. Verify JIT Break-Glass ticket validation & metadata-only Compliance Auditor on Nordic Defense
	mspOps := openmspv1connect.NewOperationsServiceClient(cpSrv.Client(), cpSrv.URL, mspOpt)
	if _, err := mspOps.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantNordicDefenseID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "Should fail without JIT elevation",
	})); err == nil {
		t.Fatal("expected JIT-restricted tenant to reject MSP access before RequestJitElevation")
	}

	mspParty := openmspv1connect.NewPartyServiceClient(cpSrv.Client(), cpSrv.URL, mspOpt)
	// Bogus unverified ticket string MUST fail!
	if _, err := mspParty.RequestJitElevation(ctx, connect.NewRequest(&v1.RequestJitElevationRequest{
		TenantId:           id.DemoTenantNordicDefenseID,
		VerifiedWorkItemId: "BOGUS-TICKET-999",
		DurationSeconds:    900,
		Justification:      "Attempt fake ticket break-glass",
	})); err == nil {
		t.Fatal("expected bogus unverified ticket key to be rejected by RequestJitElevation")
	}

	// Real active sovereign ticket `ND-SEC-881` unlocks time-boxed JIT!
	jitRes, err := mspParty.RequestJitElevation(ctx, connect.NewRequest(&v1.RequestJitElevationRequest{
		TenantId:           id.DemoTenantNordicDefenseID,
		VerifiedWorkItemId: "ND-SEC-881",
		DurationSeconds:    900,
		Justification:      "Investigate sovereign airgap alert ND-SEC-881",
	}))
	if err != nil || jitRes.Msg.State != v1.JitGrantState_JIT_GRANT_STATE_ACTIVE {
		t.Fatalf("RequestJitElevation failed: err=%v res=%+v", err, jitRes)
	}

	createdWI, err := mspOps.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantNordicDefenseID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "Airgap Link Flap Investigated under JIT",
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem under active JIT failed: %v", err)
	}
	if !id.IsUUID(createdWI.Msg.WorkItem.Id) {
		t.Fatalf("expected new WorkItem ID to be canonical UUIDv7, got %q", createdWI.Msg.WorkItem.Id)
	}

	auditorClient := openmspv1connect.NewAuditServiceClient(cpSrv.Client(), cpSrv.URL, auditorOpt)
	verifyRes, err := auditorClient.VerifyAuditChain(ctx, connect.NewRequest(&v1.VerifyAuditChainRequest{
		TenantId: id.DemoTenantNordicDefenseID,
	}))
	if err != nil || !verifyRes.Msg.ChainIntact || !verifyRes.Msg.OpenbaoHmacsVerified {
		t.Fatalf("VerifyAuditChain failed: err=%v msg=%+v", err, verifyRes)
	}
	auditList, err := auditorClient.ListAuditEntries(ctx, connect.NewRequest(&v1.ListAuditEntriesRequest{
		TenantId: id.DemoTenantNordicDefenseID,
	}))
	if err != nil || len(auditList.Msg.Entries) == 0 {
		t.Fatalf("ListAuditEntries failed: err=%v", err)
	}
	for _, entry := range auditList.Msg.Entries {
		if entry.DecryptedForensicPayloadJson != "" {
			t.Fatalf("expected metadata-only auditor payload redaction on JIT tenant, got %q", entry.DecryptedForensicPayloadJson)
		}
	}
}

func TestEdgeGatewayRealTLS13SpiffeMTLSAndVisibilityLeases(t *testing.T) {
	ctx := context.Background()
	state, err := NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	edgeGw := NewEdgeGatewayServer(state)

	// Start real TLS 1.3 SPIFFE mTLS server (RequireAndVerifyClientCert)
	edgeSrv := httptest.NewUnstartedServer(edgeGw.Handler())
	edgeSrv.TLS = state.SpiffeDev.ServerTLS
	edgeSrv.StartTLS()
	defer edgeSrv.Close()

	fbTLS, err := state.SpiffeDev.IssueEdgeWorkerClientTLS(id.DemoTenantFjordBankID, "no-oslo-dc1")
	if err != nil {
		t.Fatal(err)
	}
	fbHTTPClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: fbTLS, ForceAttemptHTTP2: true},
	}

	evilTLS, err := state.SpiffeDev.IssueEdgeWorkerClientTLS(id.DemoTenantOsloLogisticsID, "no-oslo-dc1")
	if err != nil {
		t.Fatal(err)
	}
	evilHTTPClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: evilTLS, ForceAttemptHTTP2: true},
	}

	// Management services MUST NOT be mounted on EdgeGateway (:8444)
	partyOnEdge := openmspv1connect.NewPartyServiceClient(fbHTTPClient, edgeSrv.URL)
	if _, err := partyOnEdge.GetProvider(ctx, connect.NewRequest(&v1.GetProviderRequest{})); err == nil {
		t.Fatal("PartyService must NOT be reachable on EdgeGateway listener")
	}

	// Enqueue mutating Edge task WITHOUT capability token MUST fail!
	toolInput := `{"target_revision":"7f3d901"}`
	if _, err := edgeGw.EnqueueEdgeTask(ctx, id.DemoTenantFjordBankID, "no-oslo-dc1", id.DemoAgentExec701ID, &v1.EdgeTaskEnvelope{
		IdempotencyKey:     "idem-no-cap",
		ConnectorBindingId: id.DemoConnectorFjordBankArgoID,
		McpToolName:        "argocd.rollbackToRevision",
		ToolInputJson:      toolInput,
	}); err == nil {
		t.Fatal("expected EnqueueEdgeTask without capability token to be rejected")
	}

	// Mint a real single-use JTI capability token bound to JCS SHA-256 of toolInput
	_, jcsSHA, _ := audit.CanonicalizeJCS(json.RawMessage(toolInput))
	capTok, err := state.Capabilities.Mint(crypto.CapabilityClaims{
		TenantID:                id.DemoTenantFjordBankID,
		ConnectorBindingID:      id.DemoConnectorFjordBankArgoID,
		ConnectorBindingVersion: 1,
		AgentExecutionID:        id.DemoAgentExec701ID,
		MCPToolName:             "argocd.rollbackToRevision",
		ApprovedInputSHA256:     jcsSHA,
		ExpiresAtUnix:           time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	taskInput := &v1.EdgeTaskEnvelope{
		IdempotencyKey:        "idem-edge-1",
		ConnectorBindingId:    id.DemoConnectorFjordBankArgoID,
		McpToolName:           "argocd.rollbackToRevision",
		ToolInputJson:         toolInput,
		ActionCapabilityToken: capTok,
	}
	enqueue := func() (string, error) {
		return edgeGw.EnqueueEdgeTask(ctx, id.DemoTenantFjordBankID, "no-oslo-dc1", id.DemoAgentExec701ID, taskInput)
	}
	taskID, err := enqueue()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := enqueue(); err != nil || again != taskID {
		t.Fatalf("grant retry %s: %v", again, err)
	}
	taskInput.IdempotencyKey = "another-key"
	if again, err := enqueue(); !errors.Is(err, postgres.ErrIdempotencyConflict) {
		t.Fatalf("second task for same grant: %s, %v", again, err)
	}

	fbWorker := openmspv1connect.NewEdgeGatewayServiceClient(fbHTTPClient, edgeSrv.URL)
	pollRes, err := fbWorker.PollEdgeTask(ctx, connect.NewRequest(&v1.PollEdgeTaskRequest{WorkerInstanceId: "edge-pod-1"}))
	if err != nil || !pollRes.Msg.HasTask {
		t.Fatalf("PollEdgeTask failed: err=%v res=%+v", err, pollRes)
	}
	sealedTok := pollRes.Msg.Task.AeadSealedTaskToken

	// Concurrent second worker in the SAME zone MUST NOT receive the already-leased mutating task!
	pollRes2, err := fbWorker.PollEdgeTask(ctx, connect.NewRequest(&v1.PollEdgeTaskRequest{WorkerInstanceId: "edge-pod-2"}))
	if err != nil || pollRes2.Msg.HasTask {
		t.Fatalf("expected leased task visibility lock to prevent duplicate delivery, got err=%v res=%+v", err, pollRes2)
	}

	// Compromised Edge Worker in Tenant B attempting to forge headers while presenting Tenant B X.509 SVID MUST fail AEAD verification!
	evilWorker := openmspv1connect.NewEdgeGatewayServiceClient(evilHTTPClient, edgeSrv.URL)
	forgedReq := connect.NewRequest(&v1.CompleteEdgeTaskRequest{
		AeadSealedTaskToken: sealedTok,
		Status:              v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_SUCCEEDED,
	})
	forgedReq.Header().Set("X-OpenMSP-Spiffe-Tenant-Id", id.DemoTenantFjordBankID)
	forgedReq.Header().Set("X-OpenMSP-Spiffe-Edge-Zone", "no-oslo-dc1")
	if _, err := evilWorker.CompleteEdgeTask(ctx, forgedReq); err == nil {
		t.Fatal("expected cross-tenant X.509 SVID to reject Tenant A's sealed token despite forged HTTP headers")
	}

	// Legitimate FjordBank worker heartbeats and completes task once
	hb, err := fbWorker.HeartbeatEdgeTask(ctx, connect.NewRequest(&v1.HeartbeatEdgeTaskRequest{
		AeadSealedTaskToken: sealedTok,
		ProgressDetail:      "syncing revision 7f3d901",
	}))
	if err != nil || hb.Msg.CancelRequested || !hb.Msg.LeasedUntil.AsTime().After(time.Now()) || hb.Msg.LeasedUntil.AsTime().After(pollRes.Msg.Task.ExpireExecutionAt.AsTime()) {
		t.Fatalf("HeartbeatEdgeTask failed: err=%v hb=%+v", err, hb)
	}
	// Simulate a missed lease without a second poll. Neither a late heartbeat
	// nor a result may revive this attempt.
	state.mu.Lock()
	task := state.edgeTasks[taskID]
	until := task.lease.Until
	task.lease.Until = time.Now().Add(-time.Millisecond)
	state.mu.Unlock()
	checkStopped := func() {
		t.Helper()
		hb, err := fbWorker.HeartbeatEdgeTask(ctx, connect.NewRequest(&v1.HeartbeatEdgeTaskRequest{AeadSealedTaskToken: sealedTok}))
		if err != nil || !hb.Msg.CancelRequested || hb.Msg.LeasedUntil != nil {
			t.Errorf("expected stop on inactive lease, got %v %v", hb, err)
		}
	}
	checkStopped()
	if _, err := fbWorker.CompleteEdgeTask(ctx, connect.NewRequest(&v1.CompleteEdgeTaskRequest{AeadSealedTaskToken: sealedTok, Status: v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_SUCCEEDED})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("missed lease completion: %v", err)
	}
	state.mu.Lock()
	task.lease.Until = until
	state.mu.Unlock()
	for _, bad := range []*v1.CompleteEdgeTaskRequest{
		{AeadSealedTaskToken: sealedTok},
		{AeadSealedTaskToken: sealedTok, Status: v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_SUCCEEDED, OutputSummaryJson: "{"},
		{AeadSealedTaskToken: sealedTok, Status: v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_SUCCEEDED, OutputSummaryJson: strings.Repeat("é", 8193)},
		{AeadSealedTaskToken: sealedTok, Status: v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_NON_RETRYABLE_ERROR, ErrorMessage: strings.Repeat("é", 1025)},
	} {
		if _, err := fbWorker.CompleteEdgeTask(ctx, connect.NewRequest(bad)); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("invalid result: %v", err)
		}
	}
	if _, err := fbWorker.CompleteEdgeTask(ctx, connect.NewRequest(&v1.CompleteEdgeTaskRequest{
		AeadSealedTaskToken: sealedTok,
		Status:              v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_SUCCEEDED,
		OutputSummaryJson:   `{"revision":"7f3d901"}`,
	})); err != nil {
		t.Fatalf("CompleteEdgeTask failed: %v", err)
	}

	checkStopped()

	// Duplicate CompleteEdgeTask MUST be rejected!
	if _, err := fbWorker.CompleteEdgeTask(ctx, connect.NewRequest(&v1.CompleteEdgeTaskRequest{
		AeadSealedTaskToken: sealedTok,
		Status:              v1.EdgeTaskResultStatus_EDGE_TASK_RESULT_STATUS_SUCCEEDED,
	})); err == nil {
		t.Fatal("expected duplicate CompleteEdgeTask to be rejected")
	}
}

func TestClientRequesterHorizontalIsolationAndPortalSplit(t *testing.T) {
	ctx := context.Background()
	state, err := NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	cpServer := NewControlPlaneServer(state)
	cpSrv := httptest.NewServer(cpServer.Handler())
	defer cpSrv.Close()

	majaOpt, majaJWT := bearerOption(t, state, id.DemoActorMajaID, "client_requester", id.DemoTenantOsloLogisticsID)
	peerEmployeeID := id.CanonicalOrV5("actor", "lars.hansen@oslologistics.no")
	larsOpt, _ := bearerOption(t, state, peerEmployeeID, "client_requester", id.DemoTenantOsloLogisticsID)

	majaOps := openmspv1connect.NewOperationsServiceClient(cpSrv.Client(), cpSrv.URL, majaOpt)
	larsOps := openmspv1connect.NewOperationsServiceClient(cpSrv.Client(), cpSrv.URL, larsOpt)
	majaCat := openmspv1connect.NewCatalogServiceClient(cpSrv.Client(), cpSrv.URL, majaOpt)
	majaTopo := openmspv1connect.NewTopologyServiceClient(cpSrv.Client(), cpSrv.URL, majaOpt)
	majaSync := openmspv1connect.NewSyncServiceClient(cpSrv.Client(), cpSrv.URL, majaOpt)

	// 1. Maja (client_requester) CAN browse published Catalog Blueprints
	catRes, err := majaCat.ListBlueprints(ctx, connect.NewRequest(&v1.ListBlueprintsRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
	}))
	if err != nil || len(catRes.Msg.Blueprints) == 0 {
		t.Fatalf("expected client_requester to read published catalog blueprints: err=%v count=%d", err, len(catRes.Msg.GetBlueprints()))
	}

	// 2. Maja creates a PUBLIC_REQUESTER trouble ticket; Lars creates his own PUBLIC_REQUESTER trouble ticket
	majaTicket, err := majaOps.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:      id.DemoTenantOsloLogisticsID,
		Kind:          v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:         "Maja VPN token replacement",
		DescriptionMd: "Lost hardware token while traveling",
		Visibility:    v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
	}))
	if err != nil {
		t.Fatalf("Maja CreateWorkItem: %v", err)
	}
	larsTicket, err := larsOps.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:      id.DemoTenantOsloLogisticsID,
		Kind:          v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:         "Lars payroll SSO issue",
		DescriptionMd: "Cannot sign into HR payroll app",
		Visibility:    v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
	}))
	if err != nil {
		t.Fatalf("Lars CreateWorkItem: %v", err)
	}

	// 3. Horizontal isolation: Maja sees ONLY her own ticket(s), NEVER Lars's PUBLIC_REQUESTER ticket!
	if _, err := majaOps.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		IdOrDisplayKey: majaTicket.Msg.WorkItem.Id,
	})); err != nil {
		t.Fatalf("Maja should read her own ticket: %v", err)
	}
	if _, err := majaOps.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantOsloLogisticsID,
		IdOrDisplayKey: larsTicket.Msg.WorkItem.Id,
	})); err == nil {
		t.Fatal("HORIZONTAL LEAK: Maja (client_requester) read colleague Lars's PUBLIC_REQUESTER ticket!")
	}
	listed, err := majaOps.ListWorkItems(ctx, connect.NewRequest(&v1.ListWorkItemsRequest{
		TenantIds: []string{id.DemoTenantOsloLogisticsID},
	}))
	if err != nil {
		t.Fatalf("Maja ListWorkItems: %v", err)
	}
	for _, wi := range listed.Msg.Items {
		if wi.Id == larsTicket.Msg.WorkItem.Id {
			t.Fatal("HORIZONTAL LEAK: ListWorkItems returned colleague Lars's ticket to Maja!")
		}
	}

	// 4. Operational isolation: Maja is blocked from Alarms, Topology, StreamDeltas, and TMF642/638/639/669
	if _, err := majaOps.ListAlarms(ctx, connect.NewRequest(&v1.ListAlarmsRequest{
		TenantIds: []string{id.DemoTenantOsloLogisticsID},
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied on ListAlarms for client_requester, got %v", err)
	}
	if _, err := majaTopo.ListNodes(ctx, connect.NewRequest(&v1.ListNodesRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied on TopologyService.ListNodes for client_requester, got %v", err)
	}
	streamReq := connect.NewRequest(&v1.StreamDeltasRequest{
		SubscribedCollections: []v1.SyncCollection{v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS},
	})
	streamReq.Header().Set("Authorization", "Bearer "+majaJWT)
	stream, err := majaSync.StreamDeltas(ctx, streamReq)
	if err == nil {
		if stream.Receive() {
			t.Fatal("expected StreamDeltas to reject client_requester")
		}
		if connect.CodeOf(stream.Err()) != connect.CodePermissionDenied {
			t.Fatalf("expected CodePermissionDenied from StreamDeltas, got %v", stream.Err())
		}
	} else if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied from StreamDeltas, got %v", err)
	}

	for _, blockedPath := range []string{
		"/tmf-api/alarmManagement/v5/alarm",
		"/tmf-api/serviceInventory/v5/service",
		"/tmf-api/resourceInventory/v5/resource",
		"/tmf-api/partyRoleManagement/v5/partyRole",
	} {
		req, _ := http.NewRequest(http.MethodGet, cpSrv.URL+blockedPath, nil)
		req.Header.Set("Authorization", "Bearer "+majaJWT)
		res, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatalf("GET %s: %v", blockedPath, doErr)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden on %s for client_requester, got %d", blockedPath, res.StatusCode)
		}
	}

	// TMF621 GET /{id} on Lars's ticket MUST return 404 for Maja!
	larsTMFReq, _ := http.NewRequest(http.MethodGet, cpSrv.URL+"/tmf-api/troubleTicket/v5/troubleTicket/"+larsTicket.Msg.WorkItem.Id, nil)
	larsTMFReq.Header.Set("Authorization", "Bearer "+majaJWT)
	larsTMFRes, err := http.DefaultClient.Do(larsTMFReq)
	if err != nil {
		t.Fatalf("GET TMF621 Lars ticket: %v", err)
	}
	larsTMFRes.Body.Close()
	if larsTMFRes.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 NotFound when Maja fetches Lars's TMF621 ticket, got %d", larsTMFRes.StatusCode)
	}
}
