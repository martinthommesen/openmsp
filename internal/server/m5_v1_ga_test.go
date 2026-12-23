package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/server"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestZitadelStage2bAutoBootstrapAndZeroTouchAuthConfig(t *testing.T) {
	ctx := context.Background()

	var (
		mu             sync.Mutex
		projectID      string
		projectCreates int
		rolesByKey     = map[string]bool{}
		webAppID       string
		webClientID    string
		appCreates     int
	)

	mockZitadel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer zitadel-first-instance-pat" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/instances/me":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"instance": map[string]any{"id": "inst-openmsp-01"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/management/v1/projects/_search":
			if projectID == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"result": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": []map[string]any{{"id": projectID, "name": "OpenMSP"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/management/v1/projects":
			projectCreates++
			projectID = "zitadel-proj-openmsp-100"
			_ = json.NewEncoder(w).Encode(map[string]any{"id": projectID})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/roles"):
			var body struct {
				RoleKey string `json:"roleKey"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if rolesByKey[body.RoleKey] {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "role already exists"})
				return
			}
			rolesByKey[body.RoleKey] = true
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/apps/_search"):
			if webClientID == "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"result": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": []map[string]any{
					{
						"id":         webAppID,
						"name":       "openmsp-web",
						"oidcConfig": map[string]any{"clientId": webClientID},
					},
				},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/apps/oidc"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["authMethodType"] != "OIDC_AUTH_METHOD_TYPE_NONE" || body["appType"] != "OIDC_APP_TYPE_USER_AGENT" {
				t.Errorf("expected zero-secret PKCE user-agent app, got %+v", body)
			}
			appCreates++
			webAppID = "zitadel-app-web-200"
			webClientID = "2910481920481920@openmsp"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"appId":    webAppID,
				"clientId": webClientID,
			})
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/oidc_config"):
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockZitadel.Close()

	cfg := bootstrap.ZitadelBootstrapConfig{
		AdminURL:       mockZitadel.URL,
		AdminPAT:       "zitadel-first-instance-pat",
		RedirectURIs:   []string{"https://ops.openmsp.local/auth/callback"},
		PostLogoutURIs: []string{"https://ops.openmsp.local/"},
		DevModeHTTP:    true,
	}

	// Run 1: Creates Project, 7 role keys, and PKCE S256 Web App
	res1, err := bootstrap.BootstrapZitadelOIDC(ctx, cfg)
	if err != nil {
		t.Fatalf("BootstrapZitadelOIDC run 1: %v", err)
	}
	if res1.ProjectID != "zitadel-proj-openmsp-100" || res1.WebClientID != "2910481920481920@openmsp" {
		t.Fatalf("unexpected Zitadel bootstrap result: %+v", res1)
	}
	if len(rolesByKey) != 7 {
		t.Fatalf("expected all 7 canonical OpenMSP role assertions provisioned, got %d: %+v", len(rolesByKey), rolesByKey)
	}

	// Run 2: Strictly idempotent (reuses Project & App, handles HTTP 409 on roles cleanly)
	res2, err := bootstrap.BootstrapZitadelOIDC(ctx, cfg)
	if err != nil {
		t.Fatalf("BootstrapZitadelOIDC run 2: %v", err)
	}
	if res2.WebClientID != res1.WebClientID || projectCreates != 1 || appCreates != 1 {
		t.Fatalf("expected idempotent Zitadel bootstrap (1 project create, 1 app create), got proj=%d app=%d res2=%+v",
			projectCreates, appCreates, res2)
	}

	// Verify /auth/config resolves oidc_client_id dynamically from Provider when static OIDCClientID is unset!
	state, err := server.NewStateWithConfig(ctx, server.StateConfig{
		Profile: "k3d-dev",
		Domain:  "openmsp.local",
		// Static OIDCClientID intentionally left empty ("")!
	})
	if err != nil {
		t.Fatalf("NewStateWithConfig: %v", err)
	}
	defer state.Close(ctx)
	state.SetProviderOIDCMetadata(res1.WebClientID, res1.ProjectID)

	cp := server.NewControlPlaneServer(state)
	srv := httptest.NewServer(cp.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/auth/config")
	if err != nil {
		t.Fatalf("GET /auth/config: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var authCfg map[string]any
	if err := json.Unmarshal(raw, &authCfg); err != nil {
		t.Fatalf("decode /auth/config: %v", err)
	}
	if authCfg["oidc_client_id"] != "2910481920481920@openmsp" {
		t.Fatalf("expected zero-touch oidc_client_id from Provider, got %+v", authCfg)
	}
}

func TestSCIMv2ProvisioningGroupRoleMappingAndInstantDeprovisioning(t *testing.T) {
	ctx := context.Background()
	state, err := server.NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer state.Close(ctx)

	cp := server.NewControlPlaneServer(state)
	srv := httptest.NewServer(cp.Handler())
	defer srv.Close()

	now := time.Now().UTC()
	mspJWT, _ := state.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_lead", "", time.Hour, now)
	newAuthInterceptor := func(jwt string) connect.Option {
		return connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				req.Header().Set("Authorization", "Bearer "+jwt)
				return next(ctx, req)
			}
		}))
	}
	partyClient := openmspv1connect.NewPartyServiceClient(http.DefaultClient, srv.URL, newAuthInterceptor(mspJWT))

	// 1. Issue per-tenant SCIM 2.0 bearer token + group-to-role mapping rule
	tokRes, err := partyClient.CreateScimToken(ctx, connect.NewRequest(&v1.CreateScimTokenRequest{
		TenantId:    id.DemoTenantFjordBankID,
		Description: "FjordBank Entra ID SCIM",
	}))
	if err != nil {
		t.Fatalf("CreateScimToken: %v", err)
	}
	scimBearer := tokRes.Msg.PlaintextBearerToken
	if !strings.HasPrefix(scimBearer, "omsp_scim_") {
		t.Fatalf("unexpected SCIM token prefix: %q", scimBearer)
	}

	_, err = partyClient.UpsertScimGroupRoleMapping(ctx, connect.NewRequest(&v1.UpsertScimGroupRoleMappingRequest{
		TenantId:        id.DemoTenantFjordBankID,
		ScimGroupKey:    "FjordBank-Prod-Approvers",
		SpicedbRelation: "client_approver",
	}))
	if err != nil {
		t.Fatalf("UpsertScimGroupRoleMapping: %v", err)
	}

	doSCIM := func(method, path, bearer, body string) (*http.Response, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequestWithContext(ctx, method, srv.URL+path, rdr)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/scim+json")
		}
		resp, dErr := http.DefaultClient.Do(req)
		if dErr != nil {
			t.Fatalf("SCIM %s %s: %v", method, path, dErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw
	}

	// Wrong bearer secret MUST fail closed 401
	badResp, _ := doSCIM(http.MethodGet, "/scim/v2/Users", scimBearer+"tampered", "")
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on tampered SCIM bearer token, got %d", badResp.StatusCode)
	}

	// 2. Provision SCIM User
	uResp, uRaw := doSCIM(
		http.MethodPost,
		"/scim/v2/Users",
		scimBearer,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"entra-ingrid-01","userName":"ingrid.halvorsen@fjordbank.no","displayName":"Ingrid Halvorsen","active":true,"emails":[{"value":"ingrid.halvorsen@fjordbank.no","primary":true}]}`,
	)
	if uResp.StatusCode != http.StatusCreated {
		t.Fatalf("SCIM POST /Users expected 201, got %d: %s", uResp.StatusCode, string(uRaw))
	}
	var scimUser struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(uRaw, &scimUser)
	if !id.IsUUID(scimUser.ID) {
		t.Fatalf("expected canonical subject pseudonym UUID from SCIM POST /Users, got %q", scimUser.ID)
	}

	// 3. Provision SCIM Group mapped to `client_approver` containing Ingrid -> syncs Team + team#member + tenant_org#client_approver
	gResp, gRaw := doSCIM(
		http.MethodPost,
		"/scim/v2/Groups",
		scimBearer,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"grp-approvers","displayName":"FjordBank-Prod-Approvers","members":[{"value":"`+scimUser.ID+`","display":"Ingrid Halvorsen"}]}`,
	)
	if gResp.StatusCode != http.StatusCreated {
		t.Fatalf("SCIM POST /Groups expected 201, got %d: %s", gResp.StatusCode, string(gRaw))
	}

	// Ingrid now has SpiceDB `approve_client_only_remediation` permission on FjordBank AND a browser cache key!
	allowedBefore, _, cErr := state.Authz.CheckPermission(ctx, authz.CheckRequest{
		ResourceType: authz.TypeTenantOrg,
		ResourceID:   id.DemoTenantFjordBankID,
		Permission:   "approve_client_only_remediation",
		SubjectType:  authz.TypeUser,
		SubjectID:    scimUser.ID,
		Consistency:  authz.ConsistencyFullyConsistent,
		Now:          now,
	})
	if cErr != nil || !allowedBefore {
		t.Fatalf("expected Ingrid to hold approve_client_only_remediation via SCIM group mapping, got allowed=%v err=%v", allowedBefore, cErr)
	}

	ingridJWT, _ := state.TokenAuth.MintDevToken(scimUser.ID, "client_approver", id.DemoTenantFjordBankID, time.Hour, now)
	syncClient := openmspv1connect.NewSyncServiceClient(http.DefaultClient, srv.URL, newAuthInterceptor(ingridJWT))
	keyBefore, err := syncClient.IssueBrowserCacheSessionKey(ctx, connect.NewRequest(&v1.IssueBrowserCacheSessionKeyRequest{
		BrowserDeviceFingerprint: "scim-browser-test",
	}))
	if err != nil {
		t.Fatalf("IssueBrowserCacheSessionKey before SCIM offboarding: %v", err)
	}

	// 4. Deprovision Ingrid via SCIM PATCH `active: false`
	patchResp, patchRaw := doSCIM(
		http.MethodPatch,
		"/scim/v2/Users/"+scimUser.ID,
		scimBearer,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`,
	)
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("SCIM PATCH active=false expected 200, got %d: %s", patchResp.StatusCode, string(patchRaw))
	}

	// SpiceDB permission MUST be revoked immediately!
	allowedAfter, _, _ := state.Authz.CheckPermission(ctx, authz.CheckRequest{
		ResourceType: authz.TypeTenantOrg,
		ResourceID:   id.DemoTenantFjordBankID,
		Permission:   "approve_client_only_remediation",
		SubjectType:  authz.TypeUser,
		SubjectID:    scimUser.ID,
		Consistency:  authz.ConsistencyFullyConsistent,
		Now:          time.Now().UTC(),
	})
	if allowedAfter {
		t.Fatalf("SECURITY VIOLATION: SCIM deactivated user still holds SpiceDB approve_client_only_remediation!")
	}

	// Browser cache-key nonce MUST have rotated so sealed IndexedDB envelopes are cryptographically invalidated!
	keyAfter, err := syncClient.IssueBrowserCacheSessionKey(ctx, connect.NewRequest(&v1.IssueBrowserCacheSessionKeyRequest{
		BrowserDeviceFingerprint: "scim-browser-test",
	}))
	if err != nil {
		t.Fatalf("IssueBrowserCacheSessionKey after SCIM offboarding: %v", err)
	}
	if bytes.Equal(keyBefore.Msg.Aes256GcmKeyMaterial, keyAfter.Msg.Aes256GcmKeyMaterial) {
		t.Fatalf("expected browser cache AES-256-GCM session key to rotate on SCIM active=false deprovisioning!")
	}

	// NIS2 forensic pseudonym & Subject DEK MUST remain intact (not shredded until explicit GDPR EraseSubjectPii!)
	resolved, err := partyClient.BatchResolveSubjects(ctx, connect.NewRequest(&v1.BatchResolveSubjectsRequest{
		TenantId:            id.DemoTenantFjordBankID,
		SubjectPseudonymIds: []string{scimUser.ID},
	}))
	if err != nil || len(resolved.Msg.Subjects) != 1 || resolved.Msg.Subjects[0].IsShredded {
		t.Fatalf("expected NIS2 subject pseudonym & DEK preserved on SCIM offboarding, got err=%v subjects=%+v", err, resolved.Msg.GetSubjects())
	}
}

func TestOnCallRotationsOverridesAutoPagingAndEscalationStepAdvance(t *testing.T) {
	ctx := context.Background()
	state, err := server.NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer state.Close(ctx)
	state.AllowLoopbackWebhooksForTest = true

	var (
		whMu        sync.Mutex
		cloudEvents []map[string]any
		whSigs      []string
	)
	pagerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		whMu.Lock()
		cloudEvents = append(cloudEvents, doc)
		whSigs = append(whSigs, r.Header.Get("X-OpenMSP-Signature-256"))
		whMu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer pagerSrv.Close()

	cp := server.NewControlPlaneServer(state)
	apiSrv := httptest.NewServer(cp.Handler())
	defer apiSrv.Close()

	internalSrv := httptest.NewUnstartedServer(server.NewInternalWorkerServer(state, cp).Handler())
	internalSrv.TLS = state.SpiffeDev.ServerTLS.Clone()
	internalSrv.StartTLS()
	defer internalSrv.Close()

	now := time.Now().UTC()
	mspJWT, _ := state.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_lead", "", time.Hour, now)
	authOpt := connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			req.Header().Set("Authorization", "Bearer "+mspJWT)
			return next(ctx, req)
		}
	}))
	partyClient := openmspv1connect.NewPartyServiceClient(http.DefaultClient, apiSrv.URL, authOpt)
	opsClient := openmspv1connect.NewOperationsServiceClient(http.DefaultClient, apiSrv.URL, authOpt)

	// Configure Team paging_webhook to our local receiver + set Erik as team lead
	teamRes, err := partyClient.UpsertTeam(ctx, connect.NewRequest(&v1.UpsertTeamRequest{
		TenantId:      id.DemoTenantFjordBankID,
		Slug:          "sre-oncall-v1",
		DisplayName:   "FjordBank On-Call SRE",
		PagingWebhook: pagerSrv.URL,
	}))
	if err != nil {
		t.Fatalf("UpsertTeam: %v", err)
	}
	teamID := teamRes.Msg.Team.Id
	_, _ = partyClient.SetTeamMember(ctx, connect.NewRequest(&v1.SetTeamMemberRequest{
		TenantId:           id.DemoTenantFjordBankID,
		TeamId:             teamID,
		SubjectPseudonymId: id.DemoActorErikID,
		IsLead:             true,
	}))

	// 1. Create timezone-aware On-Call Schedule
	schedRes, err := opsClient.UpsertOnCallSchedule(ctx, connect.NewRequest(&v1.UpsertOnCallScheduleRequest{
		TenantId:     id.DemoTenantFjordBankID,
		TeamId:       teamID,
		Name:         "FjordBank Core Banking 24x7",
		IanaTimezone: "Europe/Oslo",
		Layers: []*v1.OnCallRotationLayer{
			{
				Name:                    "L1 Primary",
				ParticipantPseudonymIds: []string{id.DemoActorAstridID},
				RotationIntervalHours:   168,
				HandoffHourLocal:        9,
			},
		},
	}))
	if err != nil {
		t.Fatalf("UpsertOnCallSchedule: %v", err)
	}
	schedID := schedRes.Msg.Schedule.Id

	// Verify Astrid is primary before override, and Erik becomes primary during time-boxed override!
	ro1, err := opsClient.ResolveCurrentOnCall(ctx, connect.NewRequest(&v1.ResolveCurrentOnCallRequest{
		TenantId:   id.DemoTenantFjordBankID,
		ScheduleId: schedID,
	}))
	if err != nil || len(ro1.Msg.Responders) != 1 || ro1.Msg.Responders[0].PrimaryResponderPseudonymId != id.DemoActorAstridID {
		t.Fatalf("expected Astrid on call before override, got err=%v responders=%+v", err, ro1.Msg.GetResponders())
	}

	ovRes, err := opsClient.CreateOnCallOverride(ctx, connect.NewRequest(&v1.CreateOnCallOverrideRequest{
		TenantId:             id.DemoTenantFjordBankID,
		ScheduleId:           schedID,
		ResponderPseudonymId: id.DemoActorErikID,
		Reason:               "Dentist appointment swap",
		StartsAt:             timestamppb.New(now.Add(-5 * time.Minute)),
		EndsAt:               timestamppb.New(now.Add(2 * time.Hour)),
	}))
	if err != nil {
		t.Fatalf("CreateOnCallOverride: %v", err)
	}

	ro2, err := opsClient.ResolveCurrentOnCall(ctx, connect.NewRequest(&v1.ResolveCurrentOnCallRequest{
		TenantId:   id.DemoTenantFjordBankID,
		ScheduleId: schedID,
	}))
	if err != nil || !ro2.Msg.Responders[0].ActiveOverride || ro2.Msg.Responders[0].PrimaryResponderPseudonymId != id.DemoActorErikID {
		t.Fatalf("expected Erik on call via active override, got err=%v responders=%+v", err, ro2.Msg.GetResponders())
	}
	_, _ = opsClient.DeleteOnCallOverride(ctx, connect.NewRequest(&v1.DeleteOnCallOverrideRequest{
		TenantId:   id.DemoTenantFjordBankID,
		OverrideId: ovRes.Msg.Override.Id,
	}))

	// 2. Create EscalationPolicy with AutoTriggerMaxPriority=2 (auto-pages on P1/P2 incidents!)
	polRes, err := opsClient.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		TenantId: id.DemoTenantFjordBankID,
		TeamId:   teamID,
		Name:     "Core Banking P1/P2 Policy",
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "schedule", TargetId: schedID},
			{StepNumber: 2, DelaySeconds: 60, TargetKind: "team_lead", TargetId: teamID},
		},
		RepeatCycles:           1,
		AutoTriggerMaxPriority: 2,
		TriggerOnSlaWarning:    true,
	}))
	if err != nil {
		t.Fatalf("UpsertEscalationPolicy: %v", err)
	}

	// 3. Creating a P1 TroubleTicket assigned to `teamID` MUST auto-trigger an IncidentPage & HMAC-signed CloudEvent!
	wiRes, err := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:       id.DemoTenantFjordBankID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:          "SEPA Instant Clearing Timeout",
		DescriptionMd:  "Elevated p99 clearing latency",
		Severity:       v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
		Priority:       1,
		AssignedTeamId: teamID,
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem(P1): %v", err)
	}

	pagesRes, err := opsClient.ListIncidentPages(ctx, connect.NewRequest(&v1.ListIncidentPagesRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	if err != nil || len(pagesRes.Msg.Pages) == 0 {
		t.Fatalf("expected auto-triggered IncidentPage for P1 TroubleTicket, got err=%v pages=%+v", err, pagesRes.Msg.GetPages())
	}
	var triggeredPage *v1.IncidentPage
	for _, p := range pagesRes.Msg.Pages {
		if p.WorkItemId == wiRes.Msg.WorkItem.Id {
			triggeredPage = p
			break
		}
	}
	if triggeredPage == nil || triggeredPage.Status != "TRIGGERED" || triggeredPage.CurrentStep != 1 || triggeredPage.CurrentResponderPseudonymId != id.DemoActorAstridID {
		t.Fatalf("unexpected auto-triggered page: %+v", triggeredPage)
	}

	whMu.Lock()
	ceCount1 := len(cloudEvents)
	var firstSig string
	if len(whSigs) > 0 {
		firstSig = whSigs[0]
	}
	whMu.Unlock()
	if ceCount1 == 0 || !strings.HasPrefix(firstSig, "sha256=") {
		t.Fatalf("expected HMAC-signed CloudEvent delivered to Team.paging_webhook, got count=%d sig=%q", ceCount1, firstSig)
	}

	// 4. Advance escalation to Step 2 over SPIFFE mTLS `:8443` (`/internal/v1/oncall/advance-step`)
	workerTLS, err := state.SpiffeDev.IssueInternalWorkerClientTLS("openmsp", "openmsp-worker-ts")
	if err != nil {
		t.Fatalf("IssueInternalWorkerClientTLS: %v", err)
	}
	mtlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: workerTLS, ForceAttemptHTTP2: true}}
	advBody, _ := json.Marshal(map[string]any{
		"tenant_id":   id.DemoTenantFjordBankID,
		"page_id":     triggeredPage.Id,
		"step_number": 2,
		"cycle_index": 0,
		"exhausted":   false,
	})
	advResp, err := mtlsClient.Post(internalSrv.URL+"/internal/v1/oncall/advance-step", "application/json", bytes.NewReader(advBody))
	if err != nil {
		t.Fatalf("POST /internal/v1/oncall/advance-step: %v", err)
	}
	_ = advResp.Body.Close()
	if advResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /internal/v1/oncall/advance-step, got %d", advResp.StatusCode)
	}

	// Verify Step 2 responder is now team lead Erik!
	pagesAfterAdv, _ := opsClient.ListIncidentPages(ctx, connect.NewRequest(&v1.ListIncidentPagesRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	for _, p := range pagesAfterAdv.Msg.Pages {
		if p.Id == triggeredPage.Id {
			if p.CurrentStep != 2 || p.CurrentResponderPseudonymId != id.DemoActorErikID {
				t.Fatalf("expected Step 2 responder Erik (%s), got step=%d responder=%s",
					id.DemoActorErikID, p.CurrentStep, p.CurrentResponderPseudonymId)
			}
		}
	}

	// 5. Acknowledge & Resolve page
	ackRes, err := opsClient.AcknowledgeIncidentPage(ctx, connect.NewRequest(&v1.AcknowledgeIncidentPageRequest{
		TenantId: id.DemoTenantFjordBankID,
		PageId:   triggeredPage.Id,
		Resolve:  false,
		Note:     "Investigating SEPA clearing timeout",
	}))
	if err != nil || ackRes.Msg.Page.Status != "ACKNOWLEDGED" {
		t.Fatalf("AcknowledgeIncidentPage(ack): err=%v page=%+v", err, ackRes.Msg.GetPage())
	}
	resPage, err := opsClient.AcknowledgeIncidentPage(ctx, connect.NewRequest(&v1.AcknowledgeIncidentPageRequest{
		TenantId: id.DemoTenantFjordBankID,
		PageId:   triggeredPage.Id,
		Resolve:  true,
		Note:     "Mitigated via pool resize",
	}))
	if err != nil || resPage.Msg.Page.Status != "RESOLVED" {
		t.Fatalf("AcknowledgeIncidentPage(resolve): err=%v page=%+v", err, resPage.Msg.GetPage())
	}
	_ = polRes
}

func TestRedTeamSCIMOIDCUnificationZitadelArrayAudOnCallIsolationAndMSPMetering(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	// Stand up a real Ed25519 JWKS endpoint to test Zitadel RFC 7519 array `aud` + dynamic SpiceDB role/tenant resolution
	oidcPub, oidcPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "OKP",
					"crv": "Ed25519",
					"use": "sig",
					"kid": "zitadel-ed-k1",
					"x":   base64.RawURLEncoding.EncodeToString(oidcPub),
				},
			},
		})
	}))
	defer jwksSrv.Close()

	state, err := server.NewStateWithConfig(ctx, server.StateConfig{
		Profile:      "k3d-dev",
		Domain:       "openmsp.local",
		OIDCIssuer:   "https://auth.openmsp.local",
		OIDCAudience: "openmsp-api",
		OIDCJWKSURL:  jwksSrv.URL,
	})
	if err != nil {
		t.Fatalf("NewStateWithConfig: %v", err)
	}
	defer state.Close(ctx)
	state.AllowLoopbackWebhooksForTest = true
	state.SetProviderOIDCMetadata("2910481920481920@openmsp", "zitadel-proj-openmsp-100")

	signZitadelJWT := func(claims map[string]any) string {
		t.Helper()
		hdrBytes, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": "zitadel-ed-k1"})
		clmBytes, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(clmBytes)
		sig := ed25519.Sign(oidcPriv, []byte(input))
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	cp := server.NewControlPlaneServer(state)
	srv := httptest.NewServer(cp.Handler())
	defer srv.Close()

	mspLeadJWT := signZitadelJWT(map[string]any{
		"iss": "https://auth.openmsp.local",
		"sub": id.DemoActorAstridID,
		"aud": []string{"2910481920481920@openmsp", "zitadel-proj-openmsp-100"},
		"urn:zitadel:iam:org:project:roles": map[string]any{
			"msp_lead": map[string]any{"1001": "openmsp.local"},
		},
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
	})

	withBearer := func(jwt string) connect.Option {
		return connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				req.Header().Set("Authorization", "Bearer "+jwt)
				return next(ctx, req)
			}
		}))
	}

	partyLead := openmspv1connect.NewPartyServiceClient(http.DefaultClient, srv.URL, withBearer(mspLeadJWT))
	opsLead := openmspv1connect.NewOperationsServiceClient(http.DefaultClient, srv.URL, withBearer(mspLeadJWT))
	catLead := openmspv1connect.NewCatalogServiceClient(http.DefaultClient, srv.URL, withBearer(mspLeadJWT))

	// 1. SCIM + OIDC Identity Unification (`id.CanonicalOrV5("actor", extID)`), Non-Clobbering `team#membership`, & Deactivated User Sync Rejection (`M5-P0-01`..`03`, `M5-P1-02`, `M5-P1-04`, `M5-P1-15`)
	tokRes, err := partyLead.CreateScimToken(ctx, connect.NewRequest(&v1.CreateScimTokenRequest{
		TenantId:    id.DemoTenantFjordBankID,
		Description: "Red-Team SCIM Token",
	}))
	if err != nil {
		t.Fatalf("CreateScimToken: %v", err)
	}
	scimBearer := tokRes.Msg.PlaintextBearerToken

	doSCIM := func(method, path, body string) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequestWithContext(ctx, method, srv.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+scimBearer)
		if body != "" {
			req.Header.Set("Content-Type", "application/scim+json")
		}
		resp, dErr := http.DefaultClient.Do(req)
		if dErr != nil {
			t.Fatalf("SCIM %s %s: %v", method, path, dErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, raw
	}

	// Root `/scim/v2` returns SCIM ServiceProviderConfig JSON (never HTML), unknown `/scim/v2/UnknownResource` returns SCIM JSON 404, and lowercase `/scim/v2/users` routes cleanly
	rootCode, rootRaw := doSCIM(http.MethodGet, "/scim/v2", "")
	if rootCode != http.StatusOK || !strings.Contains(string(rootRaw), "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig") {
		t.Fatalf("expected SCIM ServiceProviderConfig 200 on /scim/v2, got %d: %s", rootCode, string(rootRaw))
	}
	unkCode, unkRaw := doSCIM(http.MethodGet, "/scim/v2/UnknownResource", "")
	if unkCode != http.StatusNotFound || !strings.Contains(string(unkRaw), "urn:ietf:params:scim:api:messages:2.0:Error") {
		t.Fatalf("expected SCIM JSON 404 on /scim/v2/UnknownResource, got %d: %s", unkCode, string(unkRaw))
	}
	lcCode, _ := doSCIM(http.MethodGet, "/scim/v2/users", "")
	if lcCode != http.StatusOK {
		t.Fatalf("expected 200 on case-insensitive /scim/v2/users, got %d", lcCode)
	}

	const extSub = "zitadel-sub-maren-42"
	expectedMarenID := id.CanonicalOrV5("actor", extSub)
	uCode, uRaw := doSCIM(http.MethodPost, "/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"`+extSub+`","userName":"maren.solberg@fjordbank.no","displayName":"Maren Solberg","active":true,"emails":[{"value":"maren.solberg@fjordbank.no","primary":true}]}`)
	if uCode != http.StatusCreated {
		t.Fatalf("SCIM POST /Users expected 201, got %d: %s", uCode, string(uRaw))
	}
	var marenSCIM struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(uRaw, &marenSCIM)
	if marenSCIM.ID != expectedMarenID {
		t.Fatalf("expected unified SCIM+OIDC subject pseudonym %s, got %s", expectedMarenID, marenSCIM.ID)
	}

	// Grant Maren a direct PartyRole (`client_lockbox_approver`) AND map SCIM group `Fjord-Platform-Ops` -> `client_operator`
	if _, err := partyLead.UpsertPartyRole(ctx, connect.NewRequest(&v1.UpsertPartyRoleRequest{
		TenantId:         id.DemoTenantFjordBankID,
		EngagedSubjectId: marenSCIM.ID,
		RoleName:         "Lockbox Security Approver",
		SpicedbRelation:  "client_lockbox_approver",
	})); err != nil {
		t.Fatalf("UpsertPartyRole(client_lockbox_approver): %v", err)
	}
	mapRes, err := partyLead.UpsertScimGroupRoleMapping(ctx, connect.NewRequest(&v1.UpsertScimGroupRoleMappingRequest{
		TenantId:        id.DemoTenantFjordBankID,
		ScimGroupKey:    "Fjord-Platform-Ops",
		SpicedbRelation: "client_operator",
	}))
	if err != nil {
		t.Fatalf("UpsertScimGroupRoleMapping: %v", err)
	}
	gCode, gRaw := doSCIM(http.MethodPost, "/scim/v2/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"grp-fjord-ops","displayName":"Fjord-Platform-Ops","members":[{"value":"`+marenSCIM.ID+`"}]}`)
	if gCode != http.StatusCreated {
		t.Fatalf("SCIM POST /Groups expected 201, got %d: %s", gCode, string(gRaw))
	}
	var scimGrp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(gRaw, &scimGrp)

	// Real Zitadel PKCE JWT with array `aud` and ZERO flat `role` or `tenant_id` claims MUST resolve Maren's SpiceDB role & tenant dynamically!
	marenUnboundOIDC := signZitadelJWT(map[string]any{
		"iss": "https://auth.openmsp.local",
		"sub": extSub,
		"aud": []string{"2910481920481920@openmsp"},
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
	})
	authCfgReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/auth/config", nil)
	authCfgReq.Header.Set("Authorization", "Bearer "+marenUnboundOIDC)
	authCfgResp, err := http.DefaultClient.Do(authCfgReq)
	if err != nil {
		t.Fatalf("authenticated GET /auth/config: %v", err)
	}
	authCfgRaw, _ := io.ReadAll(authCfgResp.Body)
	_ = authCfgResp.Body.Close()
	var hydratedCfg map[string]any
	_ = json.Unmarshal(authCfgRaw, &hydratedCfg)
	if hydratedCfg["authenticated_subject_id"] != expectedMarenID || hydratedCfg["authenticated_tenant_id"] != id.DemoTenantFjordBankID || hydratedCfg["authenticated_role"] == "" {
		t.Fatalf("expected /auth/config to hydrate dynamic SpiceDB persona for SCIM-provisioned OIDC user, got %+v", hydratedCfg)
	}

	marenParty := openmspv1connect.NewPartyServiceClient(http.DefaultClient, srv.URL, withBearer(marenUnboundOIDC))
	marenTenants, err := marenParty.ListAuthorizedTenants(ctx, connect.NewRequest(&v1.ListAuthorizedTenantsRequest{}))
	if err != nil || len(marenTenants.Msg.Tenants) != 1 || marenTenants.Msg.Tenants[0].Id != id.DemoTenantFjordBankID {
		t.Fatalf("expected SCIM+OIDC unified user to list FjordBank via dynamic SpiceDB resolution, got err=%v tenants=%+v", err, marenTenants.Msg.GetTenants())
	}

	// Deleting the SCIM group-to-role mapping MUST revoke `client_operator` (`triage`) WITHOUT clobbering Maren's direct `client_lockbox_approver` role!
	if _, err := partyLead.DeleteScimGroupRoleMapping(ctx, connect.NewRequest(&v1.DeleteScimGroupRoleMappingRequest{
		TenantId:  id.DemoTenantFjordBankID,
		MappingId: mapRes.Msg.Mapping.Id,
	})); err != nil {
		t.Fatalf("DeleteScimGroupRoleMapping: %v", err)
	}
	stillHasLockbox, _, _ := state.Authz.CheckPermission(ctx, authz.CheckRequest{
		ResourceType: authz.TypeTenantOrg,
		ResourceID:   id.DemoTenantFjordBankID,
		Permission:   "approve_jit_customer_lockbox",
		SubjectType:  authz.TypeUser,
		SubjectID:    marenSCIM.ID,
		Consistency:  authz.ConsistencyFullyConsistent,
		Now:          time.Now().UTC(),
	})
	if !stillHasLockbox {
		t.Fatal("REGRESSION: DeleteScimGroupRoleMapping clobbered direct UpsertPartyRole(client_lockbox_approver)!")
	}

	// Value-less SCIM PATCH `{"op":"remove","path":"members"}` clears all group members (`M5-P1-04`)
	rmCode, rmRaw := doSCIM(http.MethodPatch, "/scim/v2/Groups/"+scimGrp.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members"}]}`)
	if rmCode != http.StatusOK || strings.Contains(string(rmRaw), marenSCIM.ID) {
		t.Fatalf("expected value-less remove members to clear SCIM group members, got %d: %s", rmCode, string(rmRaw))
	}

	// Deactivate Maren via SCIM PATCH `active: false` -> subsequent SCIM group sync MUST strip deactivated Maren from active members & grant ZERO SpiceDB permissions (`M5-P0-01`), while unknown/cross-tenant member UUIDs fail closed with HTTP 400!
	if _, err := partyLead.UpsertScimGroupRoleMapping(ctx, connect.NewRequest(&v1.UpsertScimGroupRoleMappingRequest{
		TenantId:        id.DemoTenantFjordBankID,
		ScimGroupKey:    "Fjord-Platform-Ops",
		SpicedbRelation: "client_operator",
	})); err != nil {
		t.Fatalf("re-create UpsertScimGroupRoleMapping: %v", err)
	}
	deactCode, _ := doSCIM(http.MethodPatch, "/scim/v2/Users/"+marenSCIM.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)
	if deactCode != http.StatusOK {
		t.Fatalf("expected 200 on SCIM deactivate, got %d", deactCode)
	}
	readdCode, readdRaw := doSCIM(http.MethodPatch, "/scim/v2/Groups/"+scimGrp.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"members","value":[{"value":"`+marenSCIM.ID+`"}]}]}`)
	if readdCode != http.StatusOK || strings.Contains(string(readdRaw), marenSCIM.ID) {
		t.Fatalf("SECURITY VIOLATION: SCIM group sync included deactivated user %s in active group members (status=%d body=%s)!", marenSCIM.ID, readdCode, string(readdRaw))
	}
	restoredAfterSync, _, _ := state.Authz.CheckPermission(ctx, authz.CheckRequest{
		ResourceType: authz.TypeTenantOrg,
		ResourceID:   id.DemoTenantFjordBankID,
		Permission:   "triage_operations",
		SubjectType:  authz.TypeUser,
		SubjectID:    marenSCIM.ID,
		Consistency:  authz.ConsistencyFullyConsistent,
		Now:          time.Now().UTC(),
	})
	if restoredAfterSync {
		t.Fatalf("SECURITY VIOLATION: SCIM group sync restored SpiceDB triage_operations to deactivated user %s!", marenSCIM.ID)
	}
	crossTenantCode, _ := doSCIM(http.MethodPatch, "/scim/v2/Groups/"+scimGrp.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"members","value":[{"value":"`+id.CanonicalOrV5("actor", "unknown-cross-tenant-user")+`"}]}]}`)
	if crossTenantCode != http.StatusBadRequest {
		t.Fatalf("expected 400 BadRequest when adding unknown/cross-tenant member UUID to SCIM group, got %d", crossTenantCode)
	}

	// 2. On-Call Overflow Bounds, Cross-Tenant `team_lead` IDOR Block, Per-Team HKDF Webhook Signing & `MSP_INTERNAL` Isolation (`M5-P0-08`..`09`, `M5-P1-08`..`09`)
	var (
		whMu   sync.Mutex
		sigMap = map[string]string{}
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		teamTag := r.URL.Query().Get("team")
		whMu.Lock()
		sigMap[teamTag] = r.Header.Get("X-OpenMSP-Signature-256")
		whMu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer whSrv.Close()

	teamA, err := partyLead.UpsertTeam(ctx, connect.NewRequest(&v1.UpsertTeamRequest{
		TenantId:      id.DemoTenantFjordBankID,
		Slug:          "fjord-hkdf-a",
		DisplayName:   "Fjord HKDF Team A",
		PagingWebhook: whSrv.URL + "?team=a",
	}))
	if err != nil {
		t.Fatalf("UpsertTeam A: %v", err)
	}
	teamB, err := partyLead.UpsertTeam(ctx, connect.NewRequest(&v1.UpsertTeamRequest{
		TenantId:      id.DemoTenantFjordBankID,
		Slug:          "fjord-hkdf-b",
		DisplayName:   "Fjord HKDF Team B",
		PagingWebhook: whSrv.URL + "?team=b",
	}))
	if err != nil {
		t.Fatalf("UpsertTeam B: %v", err)
	}

	// RotationIntervalHours > 8760 MUST fail closed (`M5-P0-09`)
	_, overflowErr := opsLead.UpsertOnCallSchedule(ctx, connect.NewRequest(&v1.UpsertOnCallScheduleRequest{
		TenantId:     id.DemoTenantFjordBankID,
		TeamId:       teamA.Msg.Team.Id,
		Name:         "Overflow Schedule",
		IanaTimezone: "Europe/Oslo",
		Layers: []*v1.OnCallRotationLayer{
			{Name: "L1", ParticipantPseudonymIds: []string{id.DemoActorAstridID}, RotationIntervalHours: 999999999},
		},
	}))
	if connect.CodeOf(overflowErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument on RotationIntervalHours > 8760, got %v", overflowErr)
	}

	// Cross-tenant `team_lead` TargetId (Oslo Logistics team on FjordBank escalation policy) MUST fail closed (`M5-P1-08`)
	_, idorPolErr := opsLead.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		TenantId: id.DemoTenantFjordBankID,
		TeamId:   teamA.Msg.Team.Id,
		Name:     "Cross-Tenant IDOR Policy",
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "team_lead", TargetId: id.DemoTeamPlatformK8sID},
		},
	}))
	if connect.CodeOf(idorPolErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument on cross-tenant team_lead TargetId, got %v", idorPolErr)
	}

	// Create valid policies on Team A & Team B to verify per-team distinct HKDF signatures + MSP_INTERNAL isolation
	_, _ = partyLead.SetTeamMember(ctx, connect.NewRequest(&v1.SetTeamMemberRequest{
		TenantId:           id.DemoTenantFjordBankID,
		TeamId:             teamA.Msg.Team.Id,
		SubjectPseudonymId: id.DemoActorAstridID,
		IsLead:             true,
	}))
	_, _ = partyLead.SetTeamMember(ctx, connect.NewRequest(&v1.SetTeamMemberRequest{
		TenantId:           id.DemoTenantFjordBankID,
		TeamId:             teamB.Msg.Team.Id,
		SubjectPseudonymId: id.DemoActorErikID,
		IsLead:             true,
	}))
	polA, err := opsLead.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		TenantId:               id.DemoTenantFjordBankID,
		TeamId:                 teamA.Msg.Team.Id,
		Name:                   "Policy Team A",
		Steps:                  []*v1.EscalationStep{{StepNumber: 1, DelaySeconds: 0, TargetKind: "team_lead", TargetId: teamA.Msg.Team.Id}},
		AutoTriggerMaxPriority: 1,
	}))
	if err != nil {
		t.Fatalf("UpsertEscalationPolicy A: %v", err)
	}
	polB, err := opsLead.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		TenantId:               id.DemoTenantFjordBankID,
		TeamId:                 teamB.Msg.Team.Id,
		Name:                   "Policy Team B",
		Steps:                  []*v1.EscalationStep{{StepNumber: 1, DelaySeconds: 0, TargetKind: "team_lead", TargetId: teamB.Msg.Team.Id}},
		AutoTriggerMaxPriority: 1,
	}))
	if err != nil {
		t.Fatalf("UpsertEscalationPolicy B: %v", err)
	}

	// Triggering a P1 `VISIBILITY_TIER_MSP_INTERNAL` WorkItem assigned to Team A MUST NOT fire customer webhook or appear in client_admin ListIncidentPages!
	mspInternalWI, err := opsLead.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:       id.DemoTenantFjordBankID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:          "CONFIDENTIAL MSP Internal SOC Investigation",
		DescriptionMd:  "Internal threat-hunting correlation",
		Severity:       v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
		Priority:       1,
		Visibility:     v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		AssignedTeamId: teamA.Msg.Team.Id,
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem(MSP_INTERNAL): %v", err)
	}
	whMu.Lock()
	_, firedForInternal := sigMap["a"]
	whMu.Unlock()
	if firedForInternal {
		t.Fatal("SECURITY VIOLATION: Customer team webhook fired for VISIBILITY_TIER_MSP_INTERNAL WorkItem!")
	}

	requesterID := id.CanonicalOrV5("actor", "fjord-requester-sofie")
	_, _ = partyLead.UpsertPartyRole(ctx, connect.NewRequest(&v1.UpsertPartyRoleRequest{
		TenantId:         id.DemoTenantFjordBankID,
		EngagedSubjectId: requesterID,
		RoleName:         "Portal Requester",
		SpicedbRelation:  "client_requester",
	}))

	clientAdminJWT := signZitadelJWT(map[string]any{
		"iss":       "https://auth.openmsp.local",
		"sub":       id.DemoActorHenrikID,
		"aud":       "openmsp-api",
		"role":      "client_admin",
		"tenant_id": id.DemoTenantFjordBankID,
		"iat":       now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
	})
	clientReqJWT := signZitadelJWT(map[string]any{
		"iss":       "https://auth.openmsp.local",
		"sub":       requesterID,
		"aud":       "openmsp-api",
		"role":      "client_requester",
		"tenant_id": id.DemoTenantFjordBankID,
		"iat":       now.Unix(),
		"exp":       now.Add(time.Hour).Unix(),
	})
	opsClientAdmin := openmspv1connect.NewOperationsServiceClient(http.DefaultClient, srv.URL, withBearer(clientAdminJWT))
	opsClientReq := openmspv1connect.NewOperationsServiceClient(http.DefaultClient, srv.URL, withBearer(clientReqJWT))
	catClientAdmin := openmspv1connect.NewCatalogServiceClient(http.DefaultClient, srv.URL, withBearer(clientAdminJWT))
	catClientReq := openmspv1connect.NewCatalogServiceClient(http.DefaultClient, srv.URL, withBearer(clientReqJWT))

	// client_requester MUST be denied On-Call reads (`PermReadOperational`)
	if _, reqPagesErr := opsClientReq.ListIncidentPages(ctx, connect.NewRequest(&v1.ListIncidentPagesRequest{
		TenantId: id.DemoTenantFjordBankID,
	})); connect.CodeOf(reqPagesErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when client_requester lists On-Call pages, got %v", reqPagesErr)
	}

	// client_admin MUST NOT see `VISIBILITY_TIER_MSP_INTERNAL` incident pages!
	adminPages, err := opsClientAdmin.ListIncidentPages(ctx, connect.NewRequest(&v1.ListIncidentPagesRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	if err != nil {
		t.Fatalf("client_admin ListIncidentPages: %v", err)
	}
	for _, p := range adminPages.Msg.Pages {
		if p.WorkItemId == mspInternalWI.Msg.WorkItem.Id || strings.Contains(p.Summary, "CONFIDENTIAL MSP Internal") {
			t.Fatalf("SECURITY VIOLATION: MSP_INTERNAL IncidentPage leaked to client_admin: %+v", p)
		}
	}

	// Trigger tenant-visible pages on Team A and Team B -> both deliver signed webhooks!
	_, _ = opsLead.TriggerIncidentPage(ctx, connect.NewRequest(&v1.TriggerIncidentPageRequest{
		TenantId:           id.DemoTenantFjordBankID,
		EscalationPolicyId: polA.Msg.Policy.Id,
		Summary:            "Tenant-Visible Page",
	}))
	_, _ = opsLead.TriggerIncidentPage(ctx, connect.NewRequest(&v1.TriggerIncidentPageRequest{
		TenantId:           id.DemoTenantFjordBankID,
		EscalationPolicyId: polB.Msg.Policy.Id,
		Summary:            "Tenant-Visible Page",
	}))
	whMu.Lock()
	sigA, sigB := sigMap["a"], sigMap["b"]
	whMu.Unlock()
	if !strings.HasPrefix(sigA, "sha256=") || !strings.HasPrefix(sigB, "sha256=") || sigA == sigB {
		t.Fatalf("expected distinct non-empty per-team HKDF webhook signatures, got sigA=%q sigB=%q", sigA, sigB)
	}

	// 3. MSP-Exclusive Canonical `YYYY-MM` TMF635 Metering (`M5-P0-10`, `M5-P1-09`)
	if _, genErr := catClientAdmin.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		TenantId:      id.DemoTenantFjordBankID,
		BillingPeriod: "2026-12",
	})); connect.CodeOf(genErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when client_admin calls GenerateTenantUsageStatement, got %v", genErr)
	}
	if _, badPeriodErr := catLead.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		TenantId:      id.DemoTenantFjordBankID,
		BillingPeriod: "2026-13",
	})); connect.CodeOf(badPeriodErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument on non-YYYY-MM BillingPeriod, got %v", badPeriodErr)
	}
	if _, customWindowErr := catLead.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		TenantId:      id.DemoTenantFjordBankID,
		BillingPeriod: "2026-12",
		PeriodStart:   timestamppb.New(now.Add(-1 * time.Hour)),
		PeriodEnd:     timestamppb.New(now),
	})); connect.CodeOf(customWindowErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument on non-canonical custom PeriodStart/PeriodEnd window, got %v", customWindowErr)
	}
	if _, reqListErr := catClientReq.ListTenantUsageStatements(ctx, connect.NewRequest(&v1.ListTenantUsageStatementsRequest{
		TenantId: id.DemoTenantFjordBankID,
	})); connect.CodeOf(reqListErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when client_requester lists TMF635 statements, got %v", reqListErr)
	}
}
