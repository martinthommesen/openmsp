package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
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

	// 1. Issue a per-tenant SCIM token before provisioning the group
	tokRes, err := partyClient.CreateScimToken(ctx, connect.NewRequest(&v1.CreateScimTokenRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		Description:    "FjordBank Entra ID SCIM",
	}))
	if err != nil {
		t.Fatalf("CreateScimToken: %v", err)
	}
	scimBearer := tokRes.Msg.PlaintextBearerToken
	if !strings.HasPrefix(scimBearer, "omsp_scim_") {
		t.Fatal("unexpected SCIM token prefix")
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

	var createdGroup struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(gRaw, &createdGroup); err != nil {
		t.Fatal(err)
	}
	_, err = partyClient.UpsertScimGroupRoleMapping(ctx, connect.NewRequest(&v1.UpsertScimGroupRoleMappingRequest{
		IdempotencyKey:  id.NewV7(),
		TenantId:        id.DemoTenantFjordBankID,
		GroupId:         createdGroup.ID,
		SpicedbRelation: "client_approver",
	}))
	if err != nil {
		t.Fatalf("UpsertScimGroupRoleMapping: %v", err)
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
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		Slug:           "sre-oncall-v1",
		DisplayName:    "FjordBank On-Call SRE",
		PagingWebhook:  pagerSrv.URL,
	}))
	if err != nil {
		t.Fatalf("UpsertTeam: %v", err)
	}
	teamID := teamRes.Msg.Team.Id
	if _, err := partyClient.SetTeamMember(ctx, connect.NewRequest(&v1.SetTeamMemberRequest{
		IdempotencyKey:     id.NewV7(),
		TenantId:           id.DemoTenantFjordBankID,
		TeamId:             teamID,
		SubjectPseudonymId: id.DemoActorErikID,
		IsLead:             true,
	})); err != nil {
		t.Fatal(err)
	}

	// 1. Create timezone-aware On-Call Schedule
	schedRes, err := opsClient.UpsertOnCallSchedule(ctx, connect.NewRequest(&v1.UpsertOnCallScheduleRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamID,
		Name:           "FjordBank Core Banking 24x7",
		IanaTimezone:   "Europe/Oslo",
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
		IdempotencyKey: id.NewV7(), ExpectedScheduleVersion: schedRes.Msg.Schedule.Version,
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
	if _, err := opsClient.DeleteOnCallOverride(ctx, connect.NewRequest(&v1.DeleteOnCallOverrideRequest{
		IdempotencyKey: id.NewV7(), ExpectedScheduleVersion: ovRes.Msg.ScheduleVersion,
		TenantId:   id.DemoTenantFjordBankID,
		OverrideId: ovRes.Msg.Override.Id,
	})); err != nil {
		t.Fatal(err)
	}

	// 2. Create EscalationPolicy with AutoTriggerMaxPriority=2 (auto-pages on P1/P2 incidents!)
	polRes, err := opsClient.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamID,
		Name:           "Core Banking P1/P2 Policy",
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
		"tenant_id":             id.DemoTenantFjordBankID,
		"page_id":               triggeredPage.Id,
		"pinned_policy_version": triggeredPage.PinnedPolicyVersion, "operation_id": triggeredPage.Id + ":c0:s2",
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
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		PageId:         triggeredPage.Id,
		Resolve:        false,
		Note:           "Investigating SEPA clearing timeout",
	}))
	if err != nil || ackRes.Msg.Page.Status != "ACKNOWLEDGED" {
		t.Fatalf("AcknowledgeIncidentPage(ack): err=%v page=%+v", err, ackRes.Msg.GetPage())
	}
	resPage, err := opsClient.AcknowledgeIncidentPage(ctx, connect.NewRequest(&v1.AcknowledgeIncidentPageRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		PageId:         triggeredPage.Id,
		Resolve:        true,
		Note:           "Mitigated via pool resize",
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
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		Description:    "Red-Team SCIM Token",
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
		IdempotencyKey:   id.NewV7(),
		TenantId:         id.DemoTenantFjordBankID,
		EngagedSubjectId: marenSCIM.ID,
		RoleName:         "Lockbox Security Approver",
		SpicedbRelation:  "client_lockbox_approver",
	})); err != nil {
		t.Fatalf("UpsertPartyRole(client_lockbox_approver): %v", err)
	}
	gCode, gRaw := doSCIM(http.MethodPost, "/scim/v2/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"grp-fjord-ops","displayName":"Fjord-Platform-Ops","members":[{"value":"`+marenSCIM.ID+`"}]}`)
	if gCode != http.StatusCreated {
		t.Fatalf("SCIM POST /Groups expected 201, got %d: %s", gCode, string(gRaw))
	}
	var scimGrp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(gRaw, &scimGrp)

	mapRes, err := partyLead.UpsertScimGroupRoleMapping(ctx, connect.NewRequest(&v1.UpsertScimGroupRoleMappingRequest{
		IdempotencyKey:  id.NewV7(),
		TenantId:        id.DemoTenantFjordBankID,
		GroupId:         scimGrp.ID,
		SpicedbRelation: "client_operator",
	}))
	if err != nil {
		t.Fatalf("UpsertScimGroupRoleMapping: %v", err)
	}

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
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		MappingId:      mapRes.Msg.Mapping.Id,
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
		IdempotencyKey:  id.NewV7(),
		TenantId:        id.DemoTenantFjordBankID,
		GroupId:         scimGrp.ID,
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
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		Slug:           "fjord-hkdf-a",
		DisplayName:    "Fjord HKDF Team A",
		PagingWebhook:  whSrv.URL + "?team=a",
	}))
	if err != nil {
		t.Fatalf("UpsertTeam A: %v", err)
	}
	teamB, err := partyLead.UpsertTeam(ctx, connect.NewRequest(&v1.UpsertTeamRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		Slug:           "fjord-hkdf-b",
		DisplayName:    "Fjord HKDF Team B",
		PagingWebhook:  whSrv.URL + "?team=b",
	}))
	if err != nil {
		t.Fatalf("UpsertTeam B: %v", err)
	}

	// RotationIntervalHours > 8760 MUST fail closed (`M5-P0-09`)
	_, overflowErr := opsLead.UpsertOnCallSchedule(ctx, connect.NewRequest(&v1.UpsertOnCallScheduleRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamA.Msg.Team.Id,
		Name:           "Overflow Schedule",
		IanaTimezone:   "Europe/Oslo",
		Layers: []*v1.OnCallRotationLayer{
			{Name: "L1", ParticipantPseudonymIds: []string{id.DemoActorAstridID}, RotationIntervalHours: 999999999},
		},
	}))
	if connect.CodeOf(overflowErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument on RotationIntervalHours > 8760, got %v", overflowErr)
	}

	// Cross-tenant `team_lead` TargetId (Oslo Logistics team on FjordBank escalation policy) MUST fail closed (`M5-P1-08`)
	_, idorPolErr := opsLead.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamA.Msg.Team.Id,
		Name:           "Cross-Tenant IDOR Policy",
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "team_lead", TargetId: id.DemoTeamPlatformK8sID},
		},
	}))
	if connect.CodeOf(idorPolErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument on cross-tenant team_lead TargetId, got %v", idorPolErr)
	}

	// Create valid policies on Team A & Team B to verify per-team distinct HKDF signatures + MSP_INTERNAL isolation
	if _, err := partyLead.SetTeamMember(ctx, connect.NewRequest(&v1.SetTeamMemberRequest{
		IdempotencyKey:     id.NewV7(),
		TenantId:           id.DemoTenantFjordBankID,
		TeamId:             teamA.Msg.Team.Id,
		SubjectPseudonymId: id.DemoActorAstridID,
		IsLead:             true,
	})); err != nil {
		t.Fatal(err)
	}
	if _, err := partyLead.SetTeamMember(ctx, connect.NewRequest(&v1.SetTeamMemberRequest{
		IdempotencyKey:     id.NewV7(),
		TenantId:           id.DemoTenantFjordBankID,
		TeamId:             teamB.Msg.Team.Id,
		SubjectPseudonymId: id.DemoActorErikID,
		IsLead:             true,
	})); err != nil {
		t.Fatal(err)
	}
	polA, err := opsLead.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey:         id.NewV7(),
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
		IdempotencyKey:         id.NewV7(),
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
	if _, err := partyLead.UpsertPartyRole(ctx, connect.NewRequest(&v1.UpsertPartyRoleRequest{
		IdempotencyKey:   id.NewV7(),
		TenantId:         id.DemoTenantFjordBankID,
		EngagedSubjectId: requesterID,
		RoleName:         "Portal Requester",
		SpicedbRelation:  "client_requester",
	})); err != nil {
		t.Fatal(err)
	}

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
	if _, err := opsLead.TriggerIncidentPage(ctx, connect.NewRequest(&v1.TriggerIncidentPageRequest{
		IdempotencyKey: id.NewV7(), ExpectedTeamVersion: 1, ExpectedPolicyVersion: polA.Msg.Policy.Version,
		TenantId:           id.DemoTenantFjordBankID,
		EscalationPolicyId: polA.Msg.Policy.Id,
		Summary:            "Tenant-Visible Page",
	})); err != nil {
		t.Fatal(err)
	}
	if _, err := opsLead.TriggerIncidentPage(ctx, connect.NewRequest(&v1.TriggerIncidentPageRequest{
		IdempotencyKey: id.NewV7(), ExpectedTeamVersion: 1, ExpectedPolicyVersion: polB.Msg.Policy.Version,
		TenantId:           id.DemoTenantFjordBankID,
		EscalationPolicyId: polB.Msg.Policy.Id,
		Summary:            "Tenant-Visible Page",
	})); err != nil {
		t.Fatal(err)
	}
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

func TestOnCallHardeningFutureActivationOutboxCASPinningAndPolicyArchival(t *testing.T) {
	ctx := context.Background()
	state, err := server.NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer state.Close(ctx)
	state.AllowLoopbackWebhooksForTest = true

	var pagerReturn503, blockOne atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	var pagerAttempts atomic.Int32
	var pagerAccepted atomic.Int32
	pagerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pagerAttempts.Add(1)
		op := r.Header.Get("X-OpenMSP-Operation-Id")
		if op == "" || r.Header.Get("Idempotency-Key") != op {
			t.Errorf("missing receiver operation key %q", op)
		}
		if blockOne.Swap(false) {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			case <-time.After(5 * time.Second):
				return
			}
		}
		if pagerReturn503.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		pagerAccepted.Add(1)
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

	teamA, err := partyClient.UpsertTeam(ctx, connect.NewRequest(&v1.UpsertTeamRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		Slug:           "oncall-hardening-team-a",
		DisplayName:    "On-Call Hardening Team A",
		PagingWebhook:  pagerSrv.URL,
	}))
	if err != nil {
		t.Fatalf("UpsertTeam A: %v", err)
	}
	teamB, err := partyClient.UpsertTeam(ctx, connect.NewRequest(&v1.UpsertTeamRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		Slug:           "oncall-hardening-team-b",
		DisplayName:    "On-Call Hardening Team B",
	}))
	if err != nil {
		t.Fatalf("UpsertTeam B: %v", err)
	}
	teamAID := teamA.Msg.Team.Id
	teamBID := teamB.Msg.Team.Id

	// 1. B26: Future `effective_from` MUST NOT return a responder early; 3-layer schedule evaluates ALL layers!
	futureEff := time.Date(2027, 2, 1, 9, 0, 0, 0, time.UTC)
	twoDaysBefore := futureEff.Add(-48 * time.Hour)
	actorC := id.CanonicalOrV5("actor", "oncall-layer3-responder")

	futureSched, err := opsClient.UpsertOnCallSchedule(ctx, connect.NewRequest(&v1.UpsertOnCallScheduleRequest{
		IdempotencyKey: "b26-future-sched",
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamAID,
		Name:           "Future Rotation",
		IanaTimezone:   "UTC",
		Layers: []*v1.OnCallRotationLayer{
			{
				Name:                    "Future L1",
				ParticipantPseudonymIds: []string{id.DemoActorAstridID, id.DemoActorErikID},
				RotationIntervalHours:   168,
				HandoffHourLocal:        9,
				EffectiveFrom:           timestamppb.New(futureEff),
			},
		},
	}))
	if err != nil {
		t.Fatalf("UpsertOnCallSchedule(future): %v", err)
	}
	beforeRes, err := opsClient.ResolveCurrentOnCall(ctx, connect.NewRequest(&v1.ResolveCurrentOnCallRequest{
		TenantId:   id.DemoTenantFjordBankID,
		ScheduleId: futureSched.Msg.Schedule.Id,
		AtTime:     timestamppb.New(twoDaysBefore),
	}))
	if err != nil || len(beforeRes.Msg.Responders) != 1 {
		t.Fatalf("ResolveCurrentOnCall(before): err=%v res=%+v", err, beforeRes.Msg.GetResponders())
	}
	if beforeRes.Msg.Responders[0].PrimaryResponderPseudonymId != "" || beforeRes.Msg.Responders[0].SecondaryResponderPseudonymId != "" {
		t.Fatalf("B26: expected NO responder 2 days before effective_from, got %+v", beforeRes.Msg.Responders[0])
	}
	if !beforeRes.Msg.Responders[0].ShiftEndsAt.AsTime().Equal(futureEff) {
		t.Fatalf("B26: expected ShiftEndsAt=%v before activation, got %v", futureEff, beforeRes.Msg.Responders[0].ShiftEndsAt.AsTime())
	}
	atRes, err := opsClient.ResolveCurrentOnCall(ctx, connect.NewRequest(&v1.ResolveCurrentOnCallRequest{
		TenantId:   id.DemoTenantFjordBankID,
		ScheduleId: futureSched.Msg.Schedule.Id,
		AtTime:     timestamppb.New(futureEff),
	}))
	if err != nil || atRes.Msg.Responders[0].PrimaryResponderPseudonymId != id.DemoActorAstridID {
		t.Fatalf("B26: expected Astrid active at effective_from, got err=%v resp=%+v", err, atRes.Msg.GetResponders())
	}

	// 3-layer schedule: Layer 0 future (skipped), Layer 1 active Astrid, Layer 2 active actorC -> Primary=Astrid, Secondary=actorC
	multiSched, err := opsClient.UpsertOnCallSchedule(ctx, connect.NewRequest(&v1.UpsertOnCallScheduleRequest{
		IdempotencyKey: "b26-multi-layer",
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamAID,
		Name:           "Three Layer Schedule",
		IanaTimezone:   "UTC",
		Layers: []*v1.OnCallRotationLayer{
			{
				Name:                    "Future L0",
				ParticipantPseudonymIds: []string{id.DemoActorHenrikID},
				RotationIntervalHours:   24,
				HandoffHourLocal:        9,
				EffectiveFrom:           timestamppb.New(futureEff),
			},
			{
				Name:                    "Active L1",
				ParticipantPseudonymIds: []string{id.DemoActorAstridID},
				RotationIntervalHours:   24,
				HandoffHourLocal:        9,
				EffectiveFrom:           timestamppb.New(now.Add(-48 * time.Hour)),
			},
			{
				Name:                    "Active L2",
				ParticipantPseudonymIds: []string{actorC},
				RotationIntervalHours:   24,
				HandoffHourLocal:        9,
				EffectiveFrom:           timestamppb.New(now.Add(-48 * time.Hour)),
			},
		},
	}))
	if err != nil {
		t.Fatalf("UpsertOnCallSchedule(3-layer): %v", err)
	}
	multiRes, err := opsClient.ResolveCurrentOnCall(ctx, connect.NewRequest(&v1.ResolveCurrentOnCallRequest{
		TenantId:   id.DemoTenantFjordBankID,
		ScheduleId: multiSched.Msg.Schedule.Id,
		AtTime:     timestamppb.New(now),
	}))
	if err != nil || multiRes.Msg.Responders[0].PrimaryResponderPseudonymId != id.DemoActorAstridID || multiRes.Msg.Responders[0].SecondaryResponderPseudonymId != actorC {
		t.Fatalf("B26: expected 3-layer evaluation Primary=Astrid Secondary=actorC, got err=%v resp=%+v", err, multiRes.Msg.GetResponders())
	}

	// 2. K27 duplicate step_number rejection & W25 cross-team schedule target rejection
	if _, dupErr := opsClient.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamAID,
		Name:           "Dup Steps Policy",
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "subject", TargetId: id.DemoActorAstridID},
			{StepNumber: 1, DelaySeconds: 60, TargetKind: "subject", TargetId: id.DemoActorErikID},
		},
	})); connect.CodeOf(dupErr) != connect.CodeInvalidArgument {
		t.Fatalf("K27: expected CodeInvalidArgument on duplicate step_number, got %v", dupErr)
	}
	schedTeamB, err := opsClient.UpsertOnCallSchedule(ctx, connect.NewRequest(&v1.UpsertOnCallScheduleRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamBID,
		Name:           "Team B Rotation",
		IanaTimezone:   "UTC",
		Layers:         []*v1.OnCallRotationLayer{{Name: "L1", ParticipantPseudonymIds: []string{id.DemoActorErikID}, RotationIntervalHours: 24, HandoffHourLocal: 9}},
	}))
	if err != nil {
		t.Fatalf("UpsertOnCallSchedule(teamB): %v", err)
	}
	if _, crossTeamErr := opsClient.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamAID,
		Name:           "Cross Team Schedule Policy",
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "schedule", TargetId: schedTeamB.Msg.Schedule.Id},
		},
	})); connect.CodeOf(crossTeamErr) != connect.CodeInvalidArgument {
		t.Fatalf("W25: expected CodeInvalidArgument when escalation step references schedule of another team, got %v", crossTeamErr)
	}

	// 3. K28 FinalStepTimeoutSeconds persisted & K25/K26/K27/W27/W32/B27 end-to-end
	polRes, err := opsClient.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey:          "pol-hardening-1",
		TenantId:                id.DemoTenantFjordBankID,
		TeamId:                  teamAID,
		Name:                    "Hardening Escalation Policy",
		FinalStepTimeoutSeconds: 180,
		RepeatCycles:            2,
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "subject", TargetId: id.DemoActorAstridID},
			{StepNumber: 2, DelaySeconds: 60, TargetKind: "subject", TargetId: id.DemoActorErikID},
		},
	}))
	if err != nil || polRes.Msg.Policy.FinalStepTimeoutSeconds != 180 {
		t.Fatalf("K28: expected FinalStepTimeoutSeconds=180, got err=%v pol=%+v", err, polRes.Msg.GetPolicy())
	}
	polID := polRes.Msg.Policy.Id

	// Simulate pager returning 503 on trigger (`K25`, `W32`) + manual double-click idempotency (`W27`)!
	pagerReturn503.Store(true)
	trig1, err := opsClient.TriggerIncidentPage(ctx, connect.NewRequest(&v1.TriggerIncidentPageRequest{
		ExpectedTeamVersion: 1, ExpectedPolicyVersion: polRes.Msg.Policy.Version,
		IdempotencyKey:     "manual-page-w27-1",
		TenantId:           id.DemoTenantFjordBankID,
		EscalationPolicyId: polID,
		Summary:            "Manual P1 Outage",
	}))
	if err != nil {
		t.Fatalf("TriggerIncidentPage(1): %v", err)
	}
	pageID := trig1.Msg.Page.Id
	if trig1.Msg.Page.DeliveryStatus != "DELIVERY_PENDING" {
		t.Fatalf("K25/W32: expected DeliveryStatus=DELIVERY_PENDING when pager returns 503, got %q", trig1.Msg.Page.DeliveryStatus)
	}
	// Duplicate manual click with same IdempotencyKey MUST replay exact page with zero second webhook!
	attemptsAfterFirst := pagerAttempts.Load()
	trig2, err := opsClient.TriggerIncidentPage(ctx, connect.NewRequest(&v1.TriggerIncidentPageRequest{
		ExpectedTeamVersion: 1, ExpectedPolicyVersion: polRes.Msg.Policy.Version,
		IdempotencyKey:     "manual-page-w27-1",
		TenantId:           id.DemoTenantFjordBankID,
		EscalationPolicyId: polID,
		Summary:            "Manual P1 Outage",
	}))
	if err != nil || trig2.Msg.Page.Id != pageID || pagerAttempts.Load() != attemptsAfterFirst {
		t.Fatalf("W27: expected idempotent replay of manual TriggerIncidentPage, got err=%v id1=%s id2=%s attempts=%d/%d",
			err, pageID, trig2.Msg.GetPage().GetId(), attemptsAfterFirst, pagerAttempts.Load())
	}

	// B27: Deleting a policy with an active TRIGGERED page MUST fail with CodeFailedPrecondition and keep the page intact!
	if _, delActiveErr := opsClient.DeleteEscalationPolicy(ctx, connect.NewRequest(&v1.DeleteEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(), ExpectedVersion: polRes.Msg.Policy.Version,
		TenantId: id.DemoTenantFjordBankID,
		PolicyId: polID,
	})); connect.CodeOf(delActiveErr) != connect.CodeFailedPrecondition {
		t.Fatalf("B27: expected CodeFailedPrecondition deleting policy with active TRIGGERED page, got %v", delActiveErr)
	}

	// K27: Edit policy Step 2 to actorC AFTER page was triggered -> active page MUST STILL escalate to pinned Erik!
	polIDCopy := polID
	if _, editErr := opsClient.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(), ExpectedVersion: polRes.Msg.Policy.Version,
		TenantId: id.DemoTenantFjordBankID,
		PolicyId: &polIDCopy,
		TeamId:   teamAID,
		Name:     "Hardening Escalation Policy",
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "subject", TargetId: id.DemoActorAstridID},
			{StepNumber: 2, DelaySeconds: 60, TargetKind: "subject", TargetId: actorC},
		},
	})); editErr != nil {
		t.Fatalf("UpsertEscalationPolicy(edit): %v", editErr)
	}

	workerTLS, err := state.SpiffeDev.IssueInternalWorkerClientTLS("openmsp", "openmsp-worker-ts")
	if err != nil {
		t.Fatalf("IssueInternalWorkerClientTLS: %v", err)
	}
	mtlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: workerTLS, ForceAttemptHTTP2: true}}
	postAdvance := func(payload map[string]any) (int, map[string]any) {
		t.Helper()
		payload["pinned_policy_version"] = trig1.Msg.Page.PinnedPolicyVersion
		b, _ := json.Marshal(payload)
		resp, dErr := mtlsClient.Post(internalSrv.URL+"/internal/v1/oncall/advance-step", "application/json", bytes.NewReader(b))
		if dErr != nil {
			t.Fatalf("advance-step POST: %v", dErr)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// K25: While pager returns 503, advancing to Step 2 MUST return HTTP 503 (delivery_failed=true), NEVER silent 200!
	code503, body503 := postAdvance(map[string]any{
		"tenant_id":    id.DemoTenantFjordBankID,
		"page_id":      pageID,
		"step_number":  2,
		"cycle_index":  0,
		"operation_id": pageID + ":c0:s2",
	})
	if code503 != http.StatusServiceUnavailable || body503["delivery_failed"] != true {
		t.Fatalf("K25: expected 503 + delivery_failed=true when pager returns 503, got code=%d body=%+v", code503, body503)
	}

	// Heal pager -> retrying exact same (cycle=0, step=2, opID) succeeds 200 and delivers!
	pagerReturn503.Store(false)
	codeRetry, bodyRetry := postAdvance(map[string]any{
		"tenant_id":    id.DemoTenantFjordBankID,
		"page_id":      pageID,
		"step_number":  2,
		"cycle_index":  0,
		"operation_id": pageID + ":c0:s2",
	})
	if codeRetry != http.StatusOK || bodyRetry["delivery_status"] != "DELIVERED" {
		t.Fatalf("K25: expected healed retry to return 200 DELIVERED, got code=%d body=%+v", codeRetry, bodyRetry)
	}

	// Verify K27: responder is pinned Erik (NOT edited actorC)!
	pagesAfter, _ := opsClient.ListIncidentPages(ctx, connect.NewRequest(&v1.ListIncidentPagesRequest{TenantId: id.DemoTenantFjordBankID}))
	for _, p := range pagesAfter.Msg.Pages {
		if p.Id == pageID && p.CurrentResponderPseudonymId != id.DemoActorErikID {
			t.Fatalf("K27: expected active page Step 2 to keep pinned responder Erik (%s), got %s", id.DemoActorErikID, p.CurrentResponderPseudonymId)
		}
	}

	// K26: Repeating already-delivered (cycle=0, step=2) MUST return 200 duplicate=true with ZERO extra webhook!
	acceptedBeforeDup := pagerAccepted.Load()
	codeDup, bodyDup := postAdvance(map[string]any{
		"tenant_id":    id.DemoTenantFjordBankID,
		"page_id":      pageID,
		"step_number":  2,
		"cycle_index":  0,
		"operation_id": pageID + ":c0:s2",
	})
	if codeDup != http.StatusOK || bodyDup["duplicate"] != true || pagerAccepted.Load() != acceptedBeforeDup {
		t.Fatalf("K26: expected duplicate step callback to suppress duplicate webhook, got code=%d body=%+v accepted=%d/%d",
			codeDup, bodyDup, acceptedBeforeDup, pagerAccepted.Load())
	}

	// K26: Stale earlier step (cycle=0, step=1) MUST be rejected with HTTP 409 Conflict!
	codeStale, _ := postAdvance(map[string]any{
		"tenant_id":    id.DemoTenantFjordBankID,
		"page_id":      pageID,
		"step_number":  1,
		"cycle_index":  0,
		"operation_id": pageID + ":c0:s1-stale",
	})
	if codeStale != http.StatusConflict {
		t.Fatalf("K26: expected 409 Conflict on stale earlier step (c0, s1), got %d", codeStale)
	}

	// K26: Legitimate repeat cycle (cycle=1, step=1) MUST succeed with HTTP 200!
	codeCycle1, bodyCycle1 := postAdvance(map[string]any{
		"tenant_id":    id.DemoTenantFjordBankID,
		"page_id":      pageID,
		"step_number":  1,
		"cycle_index":  1,
		"operation_id": pageID + ":c1:s1",
	})
	if codeCycle1 != http.StatusOK || bodyCycle1["current_cycle"] != float64(1) {
		t.Fatalf("K26: expected repeat cycle (c1, s1) to succeed 200, got code=%d body=%+v", codeCycle1, bodyCycle1)
	}

	// A newer step supersedes the pending initial page.
	attempted, delivered, err := state.ProcessPendingOnCallNotificationsAt(ctx, time.Now().Add(time.Minute))
	if err != nil || attempted != 0 || delivered != 0 {
		t.Fatalf("superseded trigger sent: %d %d %v", attempted, delivered, err)
	}

	// Hold a receiver open while a duplicate callback and background scanner
	// compete. Neither can confirm the receipt or issue a second POST.
	blockOne.Store(true)
	before := pagerAttempts.Load()
	fresh := func() map[string]any {
		return map[string]any{
			"tenant_id": id.DemoTenantFjordBankID, "page_id": pageID, "step_number": 2, "cycle_index": 1, "operation_id": pageID + ":c1:s2",
		}
	}
	first := make(chan int, 1)
	go func() {
		raw := fresh()
		raw["pinned_policy_version"] = trig1.Msg.Page.PinnedPolicyVersion
		b, _ := json.Marshal(raw)
		res, err := mtlsClient.Post(internalSrv.URL+"/internal/v1/oncall/advance-step", "application/json", bytes.NewReader(b))
		if err != nil {
			first <- 0
			return
		}
		res.Body.Close()
		first <- res.StatusCode
	}()
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("receiver never saw the first request")
	}
	duplicateCode, body := postAdvance(fresh())
	attempted, _, err = state.ProcessPendingOnCallNotificationsAt(ctx, time.Now().Add(time.Minute))
	close(release)
	if status := <-first; status != 200 || duplicateCode != 503 || body["delivery_failed"] != true || attempted != 0 || err != nil || pagerAttempts.Load() != before+1 {
		t.Fatalf("concurrent dispatch status=%d duplicate=%d body=%v background=%d err=%v requests=%d", status, duplicateCode, body, attempted, err, pagerAttempts.Load()-before)
	}

	// The final event has its own receipt even though its cycle and step
	// are identical to the last successfully delivered responder.
	exhaust := fresh()
	exhaust["operation_id"] = pageID + ":c1:s2:exhausted"
	exhaust["exhausted"] = true
	pagerReturn503.Store(true)
	for range 5 {
		code, body := postAdvance(exhaust)
		if code != 503 || body["delivery_failed"] != true || body["already_terminal"] == true {
			t.Fatalf("exhaustion acknowledged while receiver offline: %d %v", code, body)
		}
	}
	pagerReturn503.Store(false)
	before = pagerAttempts.Load()
	for range 2 {
		code, body := postAdvance(exhaust)
		if code != 200 || body["delivery_status"] != "DELIVERED" || body["status"] != "EXHAUSTED" || pagerAttempts.Load() != before+1 {
			t.Fatalf("exhaustion receipt: %d %v attempts %d", code, body, pagerAttempts.Load()-before)
		}
	}

	// Resolve page, then verify W32 (acknowledging an already-RESOLVED page does NOT fire a misleading ack webhook!)
	if _, rErr := opsClient.AcknowledgeIncidentPage(ctx, connect.NewRequest(&v1.AcknowledgeIncidentPageRequest{
		IdempotencyKey: "ack-resolve-1",
		TenantId:       id.DemoTenantFjordBankID,
		PageId:         pageID,
		Resolve:        true,
		Note:           "Fixed",
	})); rErr != nil {
		t.Fatalf("AcknowledgeIncidentPage(resolve): %v", rErr)
	}
	acceptedAfterResolve := pagerAccepted.Load()
	ackResolved, err := opsClient.AcknowledgeIncidentPage(ctx, connect.NewRequest(&v1.AcknowledgeIncidentPageRequest{
		IdempotencyKey: "ack-after-resolved-w32",
		TenantId:       id.DemoTenantFjordBankID,
		PageId:         pageID,
		Resolve:        false,
		Note:           "Late ack",
	}))
	if err != nil || ackResolved.Msg.Page.Status != "RESOLVED" || pagerAccepted.Load() != acceptedAfterResolve {
		t.Fatalf("W32: expected ack on already-RESOLVED page to return RESOLVED with zero extra webhook, got err=%v status=%q accepted=%d/%d",
			err, ackResolved.Msg.GetPage().GetStatus(), acceptedAfterResolve, pagerAccepted.Load())
	}

	// B27: Deleting the policy now (only historical RESOLVED page references it) MUST soft-archive it,
	//      remove it from active ListEscalationPolicies, retain historical pages, and reject new triggers!
	if _, delHistErr := opsClient.DeleteEscalationPolicy(ctx, connect.NewRequest(&v1.DeleteEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(), ExpectedVersion: polRes.Msg.Policy.Version + 1,
		TenantId: id.DemoTenantFjordBankID,
		PolicyId: polID,
	})); delHistErr != nil {
		t.Fatalf("B27: expected DeleteEscalationPolicy with only historical pages to soft-archive cleanly, got %v", delHistErr)
	}
	activePols, _ := opsClient.ListEscalationPolicies(ctx, connect.NewRequest(&v1.ListEscalationPoliciesRequest{TenantId: id.DemoTenantFjordBankID}))
	for _, p := range activePols.Msg.Policies {
		if p.Id == polID {
			t.Fatal("B27: soft-archived policy must be filtered out of active ListEscalationPolicies")
		}
	}
	if _, trigArchErr := opsClient.TriggerIncidentPage(ctx, connect.NewRequest(&v1.TriggerIncidentPageRequest{
		IdempotencyKey: id.NewV7(), ExpectedTeamVersion: 1, ExpectedPolicyVersion: polRes.Msg.Policy.Version + 1,
		TenantId:           id.DemoTenantFjordBankID,
		EscalationPolicyId: polID,
		Summary:            "Should fail on archived policy",
	})); connect.CodeOf(trigArchErr) != connect.CodeFailedPrecondition {
		t.Fatalf("B27: expected CodeFailedPrecondition triggering new page on archived policy, got %v", trigArchErr)
	}
	histPages, _ := opsClient.ListIncidentPages(ctx, connect.NewRequest(&v1.ListIncidentPagesRequest{TenantId: id.DemoTenantFjordBankID}))
	foundHist := false
	for _, p := range histPages.Msg.Pages {
		if p.Id == pageID && p.Status == "RESOLVED" {
			foundHist = true
			break
		}
	}
	if !foundHist {
		t.Fatal("B27: historical RESOLVED page was lost after policy archival!")
	}

	// 4. B25: Creating a P3 ticket generates 0 pages; promoting it to P1 via UpdateWorkItem MUST auto-trigger 1 page!
	autoPol, err := opsClient.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey:         "b25-auto-pol",
		TenantId:               id.DemoTenantFjordBankID,
		TeamId:                 teamAID,
		Name:                   "B25 Auto Trigger P1/P2 Policy",
		AutoTriggerMaxPriority: 2,
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "subject", TargetId: id.DemoActorAstridID},
		},
	}))
	if err != nil {
		t.Fatalf("UpsertEscalationPolicy(b25): %v", err)
	}
	p3WI, err := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		IdempotencyKey: "b25-p3-ticket",
		TenantId:       id.DemoTenantFjordBankID,
		Kind:           v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:          "B25 Minor Issue Initially P3",
		Severity:       v1.SeverityLevel_SEVERITY_LEVEL_MINOR,
		Priority:       3,
		AssignedTeamId: teamAID,
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem(P3): %v", err)
	}
	countPagesForWI := func(wiID string) int {
		t.Helper()
		res, lErr := opsClient.ListIncidentPages(ctx, connect.NewRequest(&v1.ListIncidentPagesRequest{TenantId: id.DemoTenantFjordBankID}))
		if lErr != nil {
			t.Fatalf("ListIncidentPages: %v", lErr)
		}
		n := 0
		for _, p := range res.Msg.Pages {
			if p.WorkItemId == wiID && p.EscalationPolicyId == autoPol.Msg.Policy.Id {
				n++
			}
		}
		return n
	}
	if got := countPagesForWI(p3WI.Msg.WorkItem.Id); got != 0 {
		t.Fatalf("B25: expected 0 pages for P3 ticket below threshold=2, got %d", got)
	}
	p1 := int32(1)
	if _, uErr := opsClient.UpdateWorkItem(ctx, connect.NewRequest(&v1.UpdateWorkItemRequest{
		TenantId:        id.DemoTenantFjordBankID,
		WorkItemId:      p3WI.Msg.WorkItem.Id,
		ExpectedVersion: p3WI.Msg.WorkItem.Version,
		Priority:        &p1,
	})); uErr != nil {
		t.Fatalf("UpdateWorkItem(promote P3->P1): %v", uErr)
	}
	if got := countPagesForWI(p3WI.Msg.WorkItem.Id); got != 1 {
		t.Fatalf("B25: expected 1 auto-triggered page after promoting P3->P1, got %d", got)
	}
}

func TestMeteringImmutableRevisionsTemporalPresenceAndPagination(t *testing.T) {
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
	authOpt := connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			req.Header().Set("Authorization", "Bearer "+mspJWT)
			return next(ctx, req)
		}
	}))
	partyClient := openmspv1connect.NewPartyServiceClient(http.DefaultClient, srv.URL, authOpt)
	topoClient := openmspv1connect.NewTopologyServiceClient(http.DefaultClient, srv.URL, authOpt)
	catClient := openmspv1connect.NewCatalogServiceClient(http.DefaultClient, srv.URL, authOpt)

	// Create a clean isolated tenant to verify temporal resource presence intervals (`B24`)
	tRes, err := partyClient.CreateTenant(ctx, connect.NewRequest(&v1.CreateTenantRequest{
		Slug:        "metering-b24-corp",
		DisplayName: "Metering B24 Corp",
	}))
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	tid := tRes.Msg.Tenant.Id
	curPeriod := now.Format("2006-01")

	// Observe 1 live SID resource in current billing month
	if _, err := topoClient.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{
		IdempotencyKey: "b24-node-upsert",
		TenantId:       tid,
		Assertions: []*v1.GraphAssertionInput{
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:k8s:b24:deploy/worker-1",
				SubjectSubtype: "Deployment",
				AttributesJson: `{"display_name":"worker-1"}`,
			},
		},
	})); err != nil {
		t.Fatalf("IngestAssertions(upsert): %v", err)
	}

	// Rev 1 for current month -> DiscoveredSidResourcesCount=1, StatementRevision=1
	rev1Res, err := catClient.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		IdempotencyKey: "b24-gen-cur-r1",
		TenantId:       tid,
		BillingPeriod:  curPeriod,
	}))
	if err != nil {
		t.Fatalf("GenerateTenantUsageStatement(rev1): %v", err)
	}
	rev1 := rev1Res.Msg.Statement
	if rev1.StatementRevision != 1 || rev1.DiscoveredSidResourcesCount != 1 {
		t.Fatalf("B24: expected rev=1 resources=1, got rev=%d resources=%d", rev1.StatementRevision, rev1.DiscoveredSidResourcesCount)
	}

	// Historical month before resource existed -> DiscoveredSidResourcesCount=0
	pastRes, err := catClient.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		IdempotencyKey: "b24-gen-2025-01",
		TenantId:       tid,
		BillingPeriod:  "2025-01",
	}))
	if err != nil || pastRes.Msg.Statement.DiscoveredSidResourcesCount != 0 {
		t.Fatalf("B24: expected 2025-01 before resource observation to have 0 resources, got err=%v count=%d", err, pastRes.Msg.GetStatement().GetDiscoveredSidResourcesCount())
	}

	// Retire the resource now -> B24: current month STILL saw that resource active!
	if _, err := topoClient.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{
		IdempotencyKey: "b24-node-retire",
		TenantId:       tid,
		Assertions: []*v1.GraphAssertionInput{
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:k8s:b24:deploy/worker-1",
				SubjectSubtype: "Deployment",
			},
		},
	})); err != nil {
		t.Fatalf("IngestAssertions(retire): %v", err)
	}

	// Regenerating same period with AllowNewRevision=false MUST fail with CodeAlreadyExists!
	if _, dupPeriodErr := catClient.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		IdempotencyKey:   "b24-gen-cur-no-allow",
		TenantId:         tid,
		BillingPeriod:    curPeriod,
		AllowNewRevision: false,
	})); connect.CodeOf(dupPeriodErr) != connect.CodeAlreadyExists {
		t.Fatalf("B24/W28: expected CodeAlreadyExists when AllowNewRevision=false on existing period, got %v", dupPeriodErr)
	}

	// Regenerating with AllowNewRevision=true appends immutable Revision 2 with fresh UUID while retaining Revision 1!
	rev2Res, err := catClient.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		IdempotencyKey:   "b24-gen-cur-r2",
		TenantId:         tid,
		BillingPeriod:    curPeriod,
		AllowNewRevision: true,
	}))
	if err != nil {
		t.Fatalf("GenerateTenantUsageStatement(rev2): %v", err)
	}
	rev2 := rev2Res.Msg.Statement
	if rev2.StatementRevision != 2 || rev2.Id == rev1.Id || rev2.DiscoveredSidResourcesCount != 1 {
		t.Fatalf("B24/W28: expected immutable rev2 with fresh UUID and preserved resources=1, got rev2=%+v vs rev1.Id=%s", rev2, rev1.Id)
	}

	// W28: Verify BOTH Rev 1 and Rev 2 independently by exact statement ID!
	for _, st := range []*v1.TenantUsageStatement{rev1, rev2} {
		vRes, vErr := catClient.VerifyUsageStatementSignature(ctx, connect.NewRequest(&v1.VerifyUsageStatementSignatureRequest{
			TenantId:    tid,
			StatementId: st.Id,
		}))
		if vErr != nil || !vRes.Msg.SignatureValid || !vRes.Msg.JcsDigestValid || vRes.Msg.Statement.StatementRevision != st.StatementRevision {
			t.Fatalf("W28: VerifyUsageStatementSignature(rev=%d id=%s) failed: err=%v res=%+v", st.StatementRevision, st.Id, vErr, vRes.Msg)
		}
	}

	// W31: Generate additional periods and verify full pagination via NextPageToken!
	for _, period := range []string{"2025-02", "2025-03"} {
		if _, err := catClient.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
			IdempotencyKey: fmt.Sprintf("w31-gen-%s", period),
			TenantId:       tid,
			BillingPeriod:  period,
		})); err != nil {
			t.Fatalf("GenerateTenantUsageStatement(%s): %v", period, err)
		}
	}

	var collectedIDs []string
	token := ""
	pagesFetched := 0
	for {
		listRes, lErr := catClient.ListTenantUsageStatements(ctx, connect.NewRequest(&v1.ListTenantUsageStatementsRequest{
			TenantId: tid,
			Page:     &v1.PageRequest{PageSize: 2, PageToken: token},
		}))
		if lErr != nil {
			t.Fatalf("ListTenantUsageStatements(page %d): %v", pagesFetched, lErr)
		}
		pagesFetched++
		for _, st := range listRes.Msg.Statements {
			collectedIDs = append(collectedIDs, st.Id)
		}
		token = listRes.Msg.Page.GetNextPageToken()
		if token == "" {
			break
		}
		if pagesFetched > 10 {
			t.Fatal("W31: pagination loop did not terminate")
		}
	}
	if len(collectedIDs) != 5 || pagesFetched != 3 {
		t.Fatalf("W31: expected 5 total statements across 3 pages of size 2, got %d items across %d pages", len(collectedIDs), pagesFetched)
	}
}
