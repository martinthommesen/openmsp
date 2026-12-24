package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
	"github.com/martinthommesen/openmsp/internal/testutil"
)

func TestTemporalDEKEndpointLeastPrivilegeAndRemoteCodecAuthzAndShredding(t *testing.T) {
	ctx := context.Background()
	state, err := NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	cpServer := NewControlPlaneServer(state)
	cpSrv := httptest.NewServer(cpServer.Handler())
	defer cpSrv.Close()

	// Dedicated :8443 east-west SPIFFE mTLS 1.3 worker listener (`M3H-Q1`)
	intWorkerSrv := httptest.NewUnstartedServer(NewInternalWorkerServer(state, cpServer).Handler())
	intWorkerSrv.TLS = state.SpiffeDev.ServerTLS.Clone()
	intWorkerSrv.StartTLS()
	defer intWorkerSrv.Close()

	// 1. /auth/config advertises 32-byte Ed25519 capability public key + kid ring
	cfgResp, err := cpSrv.Client().Get(cpSrv.URL + "/auth/config")
	if err != nil {
		t.Fatalf("GET /auth/config: %v", err)
	}
	defer cfgResp.Body.Close()
	var authCfg map[string]any
	if err := json.NewDecoder(cfgResp.Body).Decode(&authCfg); err != nil {
		t.Fatal(err)
	}
	pubB64, _ := authCfg["capability_ed25519_public_key"].(string)
	rawPub, decErr := base64.RawURLEncoding.DecodeString(pubB64)
	if decErr != nil || len(rawPub) != 32 {
		t.Fatalf("expected 32-byte base64url Ed25519 public key on /auth/config, got %q (err=%v)", pubB64, decErr)
	}
	kidStr, _ := authCfg["capability_ed25519_active_kid"].(string)
	if strings.TrimSpace(kidStr) == "" {
		t.Fatalf("expected non-empty capability_ed25519_active_kid on /auth/config")
	}
	keyRing, _ := authCfg["capability_ed25519_public_keys"].(map[string]any)
	if keyRing[kidStr] != pubB64 {
		t.Fatalf("expected capability_ed25519_public_keys[%q] == %q, got %v", kidStr, pubB64, keyRing)
	}

	_, astridJWT := bearerOption(t, state, id.DemoActorAstridID, "msp_operator", "")
	_, leadJWT := bearerOption(t, state, id.DemoActorErikID, "msp_lead", "")
	_, majaJWT := bearerOption(t, state, id.DemoActorMajaID, "client_requester", id.DemoTenantOsloLogisticsID)
	_, osloAdminJWT := bearerOption(t, state, id.DemoActorHenrikID, "client_admin", id.DemoTenantOsloLogisticsID)
	_, auditorJWT := bearerOption(t, state, id.DemoActorAuditorID, "compliance_auditor", "")
	_, osloWorkerJWT := bearerOption(t, state, id.CanonicalOrV5("actor", "worker-oslo"), "agent_worker", id.DemoTenantOsloLogisticsID)
	_, sysWorkerJWT := bearerOption(t, state, id.DemoActorAgentID, "system_temporal_worker", "")

	rawDEK := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, rawDEK); err != nil {
		t.Fatal(err)
	}
	dekB64 := base64.StdEncoding.EncodeToString(rawDEK)

	doJSONWithClient := func(client *http.Client, baseURL, path, jwt string, payload any) (*http.Response, []byte) {
		t.Helper()
		b, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if jwt != "" {
			req.Header.Set("Authorization", "Bearer "+jwt)
		}
		resp, reqErr := client.Do(req)
		if reqErr != nil {
			t.Fatalf("POST %s%s: %v", baseURL, path, reqErr)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp, out
	}
	doJSON := func(path, jwt string, payload any) (*http.Response, []byte) {
		return doJSONWithClient(cpSrv.Client(), cpSrv.URL, path, jwt, payload)
	}

	// 2. M3H-Q1: ALL human roles (`msp_operator`, `msp_lead`, `client_*`, `compliance_auditor`) and cross-tenant workers MUST fail closed 403 on `/internal/v1/*`!
	for _, humanCase := range []struct {
		name string
		jwt  string
	}{
		{"msp_operator", astridJWT},
		{"msp_lead", leadJWT},
		{"client_requester", majaJWT},
		{"client_admin", osloAdminJWT},
		{"compliance_auditor", auditorJWT},
	} {
		if resp, _ := doJSON("/internal/v1/kms/temporal-dek/wrap", humanCase.jwt, map[string]any{
			"tenant_id":  id.DemoTenantOsloLogisticsID,
			"dek_base64": dekB64,
		}); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for human role %s on worker DEK wrap, got %d", humanCase.name, resp.StatusCode)
		}
	}
	if resp, _ := doJSON("/internal/v1/kms/temporal-dek/wrap", osloWorkerJWT, map[string]any{
		"tenant_id":  id.DemoTenantFjordBankID,
		"dek_base64": dekB64,
	}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant bound agent_worker JWT on DEK wrap, got %d", resp.StatusCode)
	}

	// Non-32-byte key MUST be rejected
	if resp, _ := doJSON("/internal/v1/kms/temporal-dek/wrap", sysWorkerJWT, map[string]any{
		"tenant_id":  id.DemoTenantOsloLogisticsID,
		"dek_base64": base64.StdEncoding.EncodeToString([]byte("short-key")),
	}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-32-byte DEK, got %d", resp.StatusCode)
	}

	// 2b. Dedicated :8443 SPIFFE mTLS 1.3 verification:
	// - Edge worker SVID (`spiffe://<domain>/tenant/<tid>/zone/<zone>`) MUST be rejected 401 on :8443!
	// - Internal worker SVID (`spiffe://<domain>/ns/openmsp/sa/openmsp-worker-ts`) MUST succeed without any Bearer JWT,
	//   even on JIT-restricted sovereign tenant `nordic-defense` (because `nordic-defense` has `active_agent` in SpiceDB)!
	edgeTLS, err := state.SpiffeDev.IssueEdgeWorkerClientTLS(id.DemoTenantOsloLogisticsID, "edge-oslo-1")
	if err != nil {
		t.Fatalf("IssueEdgeWorkerClientTLS: %v", err)
	}
	edgeHTTPClient := &http.Client{Transport: &http.Transport{TLSClientConfig: edgeTLS, ForceAttemptHTTP2: true}}
	if resp, _ := doJSONWithClient(edgeHTTPClient, intWorkerSrv.URL, "/internal/v1/kms/temporal-dek/wrap", "", map[string]any{
		"tenant_id":  id.DemoTenantOsloLogisticsID,
		"dek_base64": dekB64,
	}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when customer Edge Worker SVID connects to internal :8443 listener, got %d", resp.StatusCode)
	}

	workerTLS, err := state.SpiffeDev.IssueInternalWorkerClientTLS("openmsp", "openmsp-worker-ts")
	if err != nil {
		t.Fatalf("IssueInternalWorkerClientTLS: %v", err)
	}
	workerMTLSClient := &http.Client{Transport: &http.Transport{TLSClientConfig: workerTLS, ForceAttemptHTTP2: true}}
	wrapResp, wrapBody := doJSONWithClient(workerMTLSClient, intWorkerSrv.URL, "/internal/v1/kms/temporal-dek/wrap", "", map[string]any{
		"tenant_id":  id.DemoTenantOsloLogisticsID,
		"dek_base64": dekB64,
	})
	if wrapResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on :8443 SPIFFE mTLS worker DEK wrap, got %d: %s", wrapResp.StatusCode, string(wrapBody))
	}
	var wrappedObj struct {
		WrappedDEK string `json:"wrapped_dek"`
	}
	_ = json.Unmarshal(wrapBody, &wrappedObj)

	unwrapResp, unwrapBody := doJSONWithClient(workerMTLSClient, intWorkerSrv.URL, "/internal/v1/kms/temporal-dek/unwrap", "", map[string]any{
		"tenant_id":   id.DemoTenantOsloLogisticsID,
		"wrapped_dek": wrappedObj.WrappedDEK,
	})
	if unwrapResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on :8443 SPIFFE mTLS worker DEK unwrap, got %d: %s", unwrapResp.StatusCode, string(unwrapBody))
	}
	var unwrappedObj struct {
		DEKBase64 string `json:"dek_base64"`
	}
	_ = json.Unmarshal(unwrapBody, &unwrappedObj)
	if unwrappedObj.DEKBase64 != dekB64 {
		t.Fatalf("round-trip DEK mismatch: got %s want %s", unwrappedObj.DEKBase64, dekB64)
	}

	// Sovereign JIT-locked tenant (`nordic-defense`) denies `system_temporal_worker` by default (`403`),
	// and permits autonomous worker DEK wrap (`200`) once `client_admin` explicitly opts into `active_agent` (without human MSP JIT)!
	if defDenyResp, _ := doJSONWithClient(workerMTLSClient, intWorkerSrv.URL, "/internal/v1/kms/temporal-dek/wrap", "", map[string]any{
		"tenant_id":  id.DemoTenantNordicDefenseID,
		"dek_base64": dekB64,
	}); defDenyResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for system_temporal_worker on un-opted-in sovereign nordic-defense, got %d", defDenyResp.StatusCode)
	}
	defenseAdminOpt, _ := bearerOption(t, state, id.CanonicalOrV5("actor", "defense-ciso"), "client_admin", id.DemoTenantNordicDefenseID)
	defensePartyClient := openmspv1connect.NewPartyServiceClient(cpSrv.Client(), cpSrv.URL, defenseAdminOpt)
	if _, pErr := defensePartyClient.UpsertPartyRole(ctx, connect.NewRequest(&v1.UpsertPartyRoleRequest{
		IdempotencyKey:   "optin-defense-agent",
		TenantId:         id.DemoTenantNordicDefenseID,
		EngagedSubjectId: id.DemoActorAgentID,
		RoleName:         "AUTONOMOUS_TRIAGE_AGENT",
		SpicedbRelation:  "active_agent",
	})); pErr != nil {
		t.Fatalf("UpsertPartyRole(active_agent) by sovereign client_admin: %v", pErr)
	}
	if defWrapResp, defBody := doJSONWithClient(workerMTLSClient, intWorkerSrv.URL, "/internal/v1/kms/temporal-dek/wrap", "", map[string]any{
		"tenant_id":  id.DemoTenantNordicDefenseID,
		"dek_base64": dekB64,
	}); defWrapResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for system_temporal_worker on sovereign nordic-defense after active_agent opt-in, got %d: %s", defWrapResp.StatusCode, string(defBody))
	}

	// Verify `production-ha` unmounts `/internal/v1/*` completely from public `:8080`!
	prodState, err := NewState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prodState.Config.Profile = "production-ha"
	prodPublicSrv := httptest.NewServer(NewControlPlaneServer(prodState).Handler())
	defer prodPublicSrv.Close()
	if resp, _ := doJSONWithClient(prodPublicSrv.Client(), prodPublicSrv.URL, "/internal/v1/kms/temporal-dek/wrap", sysWorkerJWT, map[string]any{
		"tenant_id":  id.DemoTenantOsloLogisticsID,
		"dek_base64": dekB64,
	}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found for /internal/v1/* on public :8080 in production-ha, got %d", resp.StatusCode)
	}

	// Verify :8443 rejects unauthenticated TLS connection when client presents no certificate
	noCertTLS := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: workerTLS.RootCAs}
	noCertClient := &http.Client{Transport: &http.Transport{TLSClientConfig: noCertTLS, ForceAttemptHTTP2: true}}
	if _, tlsErr := noCertClient.Get(intWorkerSrv.URL + "/readyz"); tlsErr == nil {
		t.Fatalf("expected TLS handshake failure without client certificate on :8443")
	}

	// 2c. M3H-Q1 & M3H-Q3: `/internal/v1/kms/openbao-secret/lease` binding & `/internal/v1/kms/capability/redeem` Zero-Token Bus!
	intelWorkerClient := openmspv1connect.NewIntelligenceServiceClient(workerMTLSClient, intWorkerSrv.URL)
	connLeadOpt, _ := bearerOption(t, state, id.DemoActorErikID, "msp_lead", "")
	connLeadClient := openmspv1connect.NewConnectorServiceClient(cpSrv.Client(), cpSrv.URL, connLeadOpt)

	// Seed a CONTROL_PLANE secret in memory KMS & register an enabled CONTROL_PLANE ConnectorBinding for Oslo Logistics
	secretURI := "openbao://tenants/" + id.DemoTenantOsloLogisticsID + "/connectors/argocd-cp"
	if err := state.KMS.WriteTenantKVSecret(ctx, state.Drivers.OpenBaoKVSecretMount, id.DemoTenantOsloLogisticsID, secretURI, map[string]string{
		"token": "argocd-super-secret-token",
	}); err != nil {
		t.Fatalf("WriteTenantKVSecret: %v", err)
	}
	cpConnResp, err := connLeadClient.RegisterConnectorBinding(ctx, connect.NewRequest(&v1.RegisterConnectorBindingRequest{
		IdempotencyKey:    "reg-oslo-cp-argo",
		TenantId:          id.DemoTenantOsloLogisticsID,
		Name:              "Oslo ArgoCD Control-Plane",
		ConnectorType:     "gitops.argocd",
		ExecutionPlane:    "CONTROL_PLANE",
		SecretRefUri:      secretURI,
		ConfigPayloadJson: `{"endpoint_url":"https://argocd.oslo.example.no"}`,
	}))
	if err != nil {
		t.Fatalf("RegisterConnectorBinding: %v", err)
	}
	cpConnectorID := cpConnResp.Msg.Binding.Id

	startExecResp, err := intelWorkerClient.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{
		IdempotencyKey:     "exec-oslo-m3h-1",
		TenantId:           id.DemoTenantOsloLogisticsID,
		WorkItemId:         id.DemoWorkItemOsloOrder2018ID,
		TemporalWorkflowId: temporal.IncidentWorkflowID(id.DemoTenantOsloLogisticsID, id.DemoWorkItemOsloOrder2018ID),
		TemporalRunId:      "run-oslo-1",
	}))
	if err != nil {
		t.Fatalf("CreateAgentExecution over :8443 SPIFFE mTLS: %v", err)
	}
	agentExecID := startExecResp.Msg.Execution.Id

	// Missing connector_binding_id / agent_execution_id -> 400
	if resp, _ := doJSONWithClient(workerMTLSClient, intWorkerSrv.URL, "/internal/v1/kms/openbao-secret/lease", "", map[string]any{
		"tenant_id":      id.DemoTenantOsloLogisticsID,
		"secret_ref_uri": secretURI,
	}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when connector_binding_id/agent_execution_id omitted on secret lease, got %d", resp.StatusCode)
	}
	// Mismatched secret_ref_uri -> 403
	if resp, _ := doJSONWithClient(workerMTLSClient, intWorkerSrv.URL, "/internal/v1/kms/openbao-secret/lease", "", map[string]any{
		"tenant_id":            id.DemoTenantOsloLogisticsID,
		"connector_binding_id": cpConnectorID,
		"agent_execution_id":   agentExecID,
		"secret_ref_uri":       "openbao://tenants/" + id.DemoTenantOsloLogisticsID + "/connectors/other-secret",
	}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched secret_ref_uri override attempt, got %d", resp.StatusCode)
	}
	// Valid lease succeeds and reads `cb.SecretRefUri` from DB!
	leaseResp, leaseBody := doJSONWithClient(workerMTLSClient, intWorkerSrv.URL, "/internal/v1/kms/openbao-secret/lease", "", map[string]any{
		"tenant_id":            id.DemoTenantOsloLogisticsID,
		"connector_binding_id": cpConnectorID,
		"agent_execution_id":   agentExecID,
	})
	if leaseResp.StatusCode != http.StatusOK || !strings.Contains(string(leaseBody), "argocd-super-secret-token") {
		t.Fatalf("expected 200 with connector secret on valid lease, got %d: %s", leaseResp.StatusCode, string(leaseBody))
	}

	// Zero-Token Bus (`M3H-Q3`): Request REQUIRE_HUMAN_APPROVAL on CONTROL_PLANE connector, approve with Four-Eyes operator/client quorum,
	// verify `MintedCapabilityToken == ""` on RPC response AND zero token on Temporal signal,
	// and redeem sealed capability via `/internal/v1/kms/capability/redeem`!
	evalResp, err := intelWorkerClient.EvaluateAgentAction(ctx, connect.NewRequest(&v1.EvaluateAgentActionRequest{
		IdempotencyKey:          "eval-oslo-m3h-1",
		TenantId:                id.DemoTenantOsloLogisticsID,
		AgentExecutionId:        agentExecID,
		WorkItemId:              id.DemoWorkItemOsloOrder2018ID,
		McpToolName:             "argocd.rollbackToRevision",
		ProposedToolInputJson:   `{"connector_binding_id":"` + cpConnectorID + `","target_sid_uri":"sid:resource:k8s:oslo:deploy/scanner-api","application_name":"scanner-api","target_revision":"abcdef1"}`,
		ModelReportedConfidence: 0.55,
	}))
	if err != nil {
		t.Fatalf("EvaluateAgentAction: %v", err)
	}
	approvalID := evalResp.Msg.ApprovalRequestId
	if approvalID == "" {
		t.Fatalf("expected REQUIRE_HUMAN_APPROVAL approval_request_id, got outcome=%v", evalResp.Msg.Outcome)
	}

	astridApproveOpt, _ := bearerOption(t, state, id.DemoActorAstridID, "msp_operator", "")
	intelMSPClient := openmspv1connect.NewIntelligenceServiceClient(cpSrv.Client(), cpSrv.URL, astridApproveOpt)
	proposal, err := intelMSPClient.GetApprovalRequest(ctx, connect.NewRequest(&v1.GetApprovalRequestRequest{
		TenantId: id.DemoTenantOsloLogisticsID, ApprovalRequestId: approvalID,
	}))
	if err != nil {
		t.Fatalf("inspect approval: %v", err)
	}
	decideResp, err := intelMSPClient.DecideApprovalRequest(ctx, connect.NewRequest(&v1.DecideApprovalRequestRequest{
		IdempotencyKey:           "decide-oslo-m3h-msp",
		TenantId:                 id.DemoTenantOsloLogisticsID,
		ApprovalRequestId:        approvalID,
		ExpectedPayloadJcsSha256: proposal.Msg.Approval.CurrentPayloadJcsSha256,
		Approved:                 true,
		DecisionReason:           "MSP approved rollback",
	}))
	if err != nil {
		t.Fatalf("DecideApprovalRequest(MSP): %v", err)
	}
	if !decideResp.Msg.QuorumFullySatisfied {
		osloApproverOpt, _ := bearerOption(t, state, id.DemoActorHenrikID, "client_approver", id.DemoTenantOsloLogisticsID)
		intelApproverClient := openmspv1connect.NewIntelligenceServiceClient(cpSrv.Client(), cpSrv.URL, osloApproverOpt)
		decideResp, err = intelApproverClient.DecideApprovalRequest(ctx, connect.NewRequest(&v1.DecideApprovalRequestRequest{
			IdempotencyKey:           "decide-oslo-m3h-client",
			TenantId:                 id.DemoTenantOsloLogisticsID,
			ApprovalRequestId:        approvalID,
			ExpectedPayloadJcsSha256: proposal.Msg.Approval.CurrentPayloadJcsSha256,
			Approved:                 true,
			DecisionReason:           "Client co-signed rollback",
		}))
		if err != nil {
			t.Fatalf("DecideApprovalRequest(Client): %v", err)
		}
	}
	if !decideResp.Msg.QuorumFullySatisfied {
		t.Fatalf("expected QuorumFullySatisfied=true after MSP + client approval")
	}
	if decideResp.Msg.MintedCapabilityToken != "" {
		t.Fatalf("expected MintedCapabilityToken to be empty on RPC response (zero-token bus), got %q", decideResp.Msg.MintedCapabilityToken)
	}

	// Wrong agent_execution_id MUST be rejected 403 on `/internal/v1/kms/capability/redeem`
	if resp, _ := doJSONWithClient(workerMTLSClient, intWorkerSrv.URL, "/internal/v1/kms/capability/redeem", "", map[string]any{
		"tenant_id":           id.DemoTenantOsloLogisticsID,
		"approval_request_id": approvalID,
		"agent_execution_id":  id.NewV7(),
	}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when redeeming capability with wrong agent_execution_id, got %d", resp.StatusCode)
	}
	redeemResp, redeemBody := doJSONWithClient(workerMTLSClient, intWorkerSrv.URL, "/internal/v1/kms/capability/redeem", "", map[string]any{
		"tenant_id":           id.DemoTenantOsloLogisticsID,
		"approval_request_id": approvalID,
		"agent_execution_id":  agentExecID,
	})
	if redeemResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid capability redeem, got %d: %s", redeemResp.StatusCode, string(redeemBody))
	}
	var redeemed struct {
		ActionCapabilityToken string `json:"action_capability_token"`
	}
	_ = json.Unmarshal(redeemBody, &redeemed)
	if parts := strings.Split(redeemed.ActionCapabilityToken, "."); len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		t.Fatalf("expected valid 3-segment dual-signed capability token from redeem, got %q", redeemed.ActionCapabilityToken)
	}

	// 3. Remote Codec Server (/codec/encode & /codec/decode) SpiceDB, Enumeration Prevention & Audit Seals (`M3H-Q2`)
	dcOslo := temporal.NewTenantDataConverter(state.KMS, id.DemoTenantOsloLogisticsID)
	osloPayloads, err := dcOslo.ToPayloads(dispatch.IncidentTriageWorkflowInput{
		TenantID:        id.DemoTenantOsloLogisticsID,
		WorkItemID:      "wi-oslo-1",
		SpecificProblem: "Oslo warehouse barcode scanner 503",
	})
	if err != nil {
		t.Fatal(err)
	}
	osloCodecJSON, err := temporal.MarshalCodecPayloadsJSON(osloPayloads.Payloads)
	if err != nil {
		t.Fatal(err)
	}

	doRawCodec := func(path, jwt, tenantHdr string, rawJSON []byte) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodPost, cpSrv.URL+path, bytes.NewReader(rawJSON))
		req.Header.Set("Content-Type", "application/json")
		if jwt != "" {
			req.Header.Set("Authorization", "Bearer "+jwt)
		}
		if tenantHdr != "" {
			req.Header.Set("X-OpenMSP-Tenant-Id", tenantHdr)
		}
		resp, reqErr := cpSrv.Client().Do(req)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp, out
	}

	if resp, _ := doRawCodec("/codec/decode", "", "", osloCodecJSON); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated on /codec/decode, got %d", resp.StatusCode)
	}
	if resp, _ := doRawCodec("/codec/decode", auditorJWT, "", osloCodecJSON); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for metadata-only compliance_auditor on /codec/decode, got %d", resp.StatusCode)
	}
	// Anti-enumeration: non-existent tenant UUID MUST return uniform 403 (never 404!)
	if resp, _ := doRawCodec("/codec/encode", astridJWT, id.NewV7(), []byte(`{"payloads":[{"metadata":{"encoding":"anNvbi9wbGFpbg=="},"data":"e30="}]}`)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected uniform 403 (anti-enumeration) for unknown tenant UUID on /codec/encode, got %d", resp.StatusCode)
	}
	// Cross-tenant client_admin MUST return 403!
	if resp, _ := doRawCodec("/codec/encode", osloAdminJWT, id.DemoTenantFjordBankID, []byte(`{"payloads":[{"metadata":{"encoding":"anNvbi9wbGFpbg=="},"data":"e30="}]}`)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-tenant client_admin on /codec/encode, got %d", resp.StatusCode)
	}

	decResp, decBody := doRawCodec("/codec/decode", astridJWT, "", osloCodecJSON)
	if decResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authorized /codec/decode, got %d: %s", decResp.StatusCode, string(decBody))
	}
	decodedWrapper, _, parseErr := temporal.ParseAndExtractCodecPayloads(decBody, "")
	if parseErr != nil || len(decodedWrapper.Payloads) != 1 || string(decodedWrapper.Payloads[0].Metadata["encoding"]) != "json/plain" || !strings.Contains(string(decodedWrapper.Payloads[0].Data), "Oslo warehouse barcode scanner 503") {
		t.Fatalf("unexpected decoded payload: err=%v body=%s", parseErr, string(decBody))
	}
	// Second immediate `/codec/decode` within 60s MUST be deduplicated to 1 `temporal.codec.decode` audit entry!
	if decResp2, _ := doRawCodec("/codec/decode", astridJWT, "", osloCodecJSON); decResp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on second /codec/decode, got %d", decResp2.StatusCode)
	}
	astridOpt, _ := bearerOption(t, state, id.DemoActorAstridID, "msp_operator", "")
	auditClient := openmspv1connect.NewAuditServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)
	auditList, err := auditClient.ListAuditEntries(ctx, connect.NewRequest(&v1.ListAuditEntriesRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
		Page:     &v1.PageRequest{PageSize: 100},
	}))
	if err != nil {
		t.Fatalf("ListAuditEntries: %v", err)
	}
	decodeAuditCount := 0
	for _, ae := range auditList.Msg.Entries {
		if ae.GetSeal().GetAction() == "temporal.codec.decode" {
			decodeAuditCount++
		}
	}
	if decodeAuditCount != 1 {
		t.Fatalf("expected exactly 1 deduplicated temporal.codec.decode audit entry within 60s window, got %d", decodeAuditCount)
	}

	// Unscoped `/codec/encode` (payload lacking `tenant_id` and no `X-OpenMSP-Tenant-Id` header) MUST fail 403!
	if resp, _ := doRawCodec("/codec/encode", astridJWT, "", []byte(`{"payloads":[{"metadata":{"encoding":"anNvbi9wbGFpbg=="},"data":"e30="}]}`)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on unscoped /codec/encode without X-OpenMSP-Tenant-Id, got %d", resp.StatusCode)
	}

	// JIT-restricted tenant (`nordic-defense`, RequireJitForMsp = true): human MSP operator without active JIT elevation MUST be denied 403!
	dcDefense := temporal.NewTenantDataConverter(state.KMS, id.DemoTenantNordicDefenseID)
	defensePayloads, err := dcDefense.ToPayloads(dispatch.IncidentTriageWorkflowInput{
		TenantID:        id.DemoTenantNordicDefenseID,
		WorkItemID:      "wi-defense-secret",
		SpecificProblem: "Nordic Defense sovereign radar link latency",
	})
	if err != nil {
		t.Fatal(err)
	}
	defenseCodecJSON, _ := temporal.MarshalCodecPayloadsJSON(defensePayloads.Payloads)
	if resp, _ := doRawCodec("/codec/decode", astridJWT, "", defenseCodecJSON); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for un-elevated MSP operator on JIT-restricted Nordic Defense /codec/decode, got %d", resp.StatusCode)
	}

	// 4. IngestAlarm & CreateWorkItem (ServiceOrder) record deterministic canonical-<tenant_uuid> Temporal workflow dispatches
	opsClient := openmspv1connect.NewOperationsServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)
	_, err = opsClient.IngestAlarm(ctx, connect.NewRequest(&v1.IngestAlarmRequest{
		IdempotencyKey:      "m3-test-alm-1",
		TenantId:            id.DemoTenantOsloLogisticsID,
		ExternalAlarmId:     "ext-99",
		DedupFingerprint:    "fp-m3-99",
		PerceivedSeverity:   v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
		ProbableCause:       "HighErrorRate",
		SpecificProblem:     "Checkout 5xx",
		AffectedResourceUri: "sid:resource:k8s:oslo:deploy/scanner-api",
	}))
	if err != nil {
		t.Fatalf("IngestAlarm: %v", err)
	}
	inventory := testutil.PublishInventory(t, cpSrv, leadJWT)
	_, err = opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		IdempotencyKey: "m3-test-ord-1",
		TenantId:       id.DemoTenantOsloLogisticsID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		Title:          "Provision staging namespace",
		OrderItems: []*v1.ServiceOrderItem{
			{BlueprintId: inventory, ItemCode: "ns", OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD},
			{BlueprintId: inventory, ItemCode: "rbac", OrderAction: v1.OrderItemAction_ORDER_ITEM_ACTION_ADD, ReliesOnItemCodes: []string{"ns"}},
		},
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem(SERVICE_ORDER): %v", err)
	}
	dispatches := state.Temporal.RecordedDispatches()
	var sawTriage, sawOrder, sawZeroTokenSignal bool
	for _, d := range dispatches {
		if d.DispatchKind == "incident_triage" && d.TenantID == id.DemoTenantOsloLogisticsID {
			if !strings.HasPrefix(d.WorkflowID, "wf-triage-"+id.DemoTenantOsloLogisticsID+"-") {
				t.Fatalf("expected canonical tenant UUID embedded in triage WorkflowID, got %q", d.WorkflowID)
			}
			sawTriage = true
		}
		if d.DispatchKind == "service_order" && d.TenantID == id.DemoTenantOsloLogisticsID && d.ServiceOrderInput != nil && len(d.ServiceOrderInput.Items) == 2 {
			if !strings.HasPrefix(d.WorkflowID, "wf-order-"+id.DemoTenantOsloLogisticsID+"-") {
				t.Fatalf("expected canonical tenant UUID embedded in service order WorkflowID, got %q", d.WorkflowID)
			}
			sawOrder = true
		}
		if d.DispatchKind == "signal_approval" && d.TenantID == id.DemoTenantOsloLogisticsID && d.ApprovalSignal != nil && d.ApprovalSignal.ApprovalRequestID == approvalID {
			// A notification carries only the IDs needed to read the decision.
			rawSig, _ := json.Marshal(d.ApprovalSignal)
			var fields map[string]string
			if json.Unmarshal(rawSig, &fields) != nil || len(fields) != 4 || fields["agentExecutionId"] == "" || fields["workItemId"] == "" || fields["tenantId"] != d.TenantID || fields["approvalRequestId"] != approvalID {
				t.Fatalf("expected zero bearer token in ApprovalDecisionSignalPayload, got %s", string(rawSig))
			}
			sawZeroTokenSignal = true
		}
	}
	if !sawTriage || !sawOrder || !sawZeroTokenSignal {
		t.Fatalf("expected recorded incident_triage (%v), service_order (%v), and zero-token signal_approval (%v), got %+v", sawTriage, sawOrder, sawZeroTokenSignal, dispatches)
	}

	// 5. Crypto-shredding Oslo Logistics immediately causes /codec/decode and /internal/v1/kms/temporal-dek/unwrap to fail 410 Gone!
	partyClient := openmspv1connect.NewPartyServiceClient(cpSrv.Client(), cpSrv.URL, connLeadOpt)
	org, err := partyClient.GetTenant(ctx, connect.NewRequest(&v1.GetTenantRequest{TenantId: id.DemoTenantOsloLogisticsID}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = partyClient.UpdateTenant(ctx, connect.NewRequest(&v1.UpdateTenantRequest{
		ExpectedVersion: org.Msg.Tenant.Version,
		TenantId:        id.DemoTenantOsloLogisticsID,
		Status:          v1.TenantStatus_TENANT_STATUS_SUSPENDED.Enum(),
	}))
	if err != nil {
		t.Fatalf("UpdateTenant(SUSPENDED): %v", err)
	}
	reviewedTenant, err := partyClient.GetTenant(ctx, connect.NewRequest(&v1.GetTenantRequest{TenantId: id.DemoTenantOsloLogisticsID}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = partyClient.InitiateTenantOffboarding(ctx, connect.NewRequest(&v1.InitiateTenantOffboardingRequest{
		ExpectedVersion:        reviewedTenant.Msg.Tenant.Version,
		IdempotencyKey:         "shred-oslo-m3",
		TenantId:               id.DemoTenantOsloLogisticsID,
		ShredOpenbaoTransitKek: true,
	}))
	if err != nil {
		t.Fatalf("InitiateTenantOffboarding: %v", err)
	}

	if resp, _ := doRawCodec("/codec/decode", astridJWT, "", osloCodecJSON); resp.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone on /codec/decode after ShredTenant, got %d", resp.StatusCode)
	}
	if resp, _ := doJSONWithClient(workerMTLSClient, intWorkerSrv.URL, "/internal/v1/kms/temporal-dek/unwrap", "", map[string]any{
		"tenant_id":   id.DemoTenantOsloLogisticsID,
		"wrapped_dek": wrappedObj.WrappedDEK,
	}); resp.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone on worker DEK unwrap after ShredTenant, got %d", resp.StatusCode)
	}
}
