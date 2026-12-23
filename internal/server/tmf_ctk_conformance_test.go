package server_test

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/cli"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/server"
)

func TestTMFv5CTKConformanceOTelMetricsAndSignedTMF635(t *testing.T) {
	ctx := context.Background()
	state, err := server.NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer state.Close(ctx)

	cp := server.NewControlPlaneServer(state)
	apiSrv := httptest.NewServer(cp.Handler())
	defer apiSrv.Close()
	metricsSrv := httptest.NewServer(cp.MetricsHandler())
	defer metricsSrv.Close()

	now := time.Now().UTC()
	mspJWT, err := state.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_operator", "", time.Hour, now)
	if err != nil {
		t.Fatalf("MintDevToken: %v", err)
	}

	doTMF := func(method, path, contentType, accept, body string) (*http.Response, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, rErr := http.NewRequestWithContext(ctx, method, apiSrv.URL+path, rdr)
		if rErr != nil {
			t.Fatalf("NewRequest: %v", rErr)
		}
		req.Header.Set("Authorization", "Bearer "+mspJWT)
		req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, dErr := http.DefaultClient.Do(req)
		if dErr != nil {
			t.Fatalf("HTTP %s %s: %v", method, path, dErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw
	}

	// 1. W3C Traceparent correlation & polymorphic @type/@baseType/@schemaLocation on TMF621 POST
	resp, raw := doTMF(
		http.MethodPost,
		"/tmf-api/troubleTicket/v5/troubleTicket",
		"application/json",
		"application/json",
		`{"name":"CTK Checkout Timeout","description":"Elevated p99 latency","severity":"critical","priority":"1","relatedParty":[{"id":"`+id.DemoTenantFjordBankID+`"}]}`,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("TMF621 POST expected 201, got %d: %s", resp.StatusCode, string(raw))
	}
	if gotTrace := resp.Header.Get("X-Trace-Id"); gotTrace != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("expected W3C X-Trace-Id 4bf92f3577b34da6a3ce929d0e0e4736, got %q", gotTrace)
	}
	var tt map[string]any
	if err := json.Unmarshal(raw, &tt); err != nil {
		t.Fatalf("decode TMF621: %v", err)
	}
	ticketID, _ := tt["id"].(string)
	if tt["@type"] != "TroubleTicket" || tt["@baseType"] != "Entity" || !strings.HasSuffix(tt["@schemaLocation"].(string), "/TroubleTicket.schema.json") {
		t.Fatalf("missing CTK polymorphic metadata: %+v", tt)
	}

	// Verify @schemaLocation resolves to Draft 2020-12 JSON Schema
	schemaResp, _ := doTMF(http.MethodGet, tt["@schemaLocation"].(string), "", "application/json", "")
	if schemaResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on @schemaLocation, got %d", schemaResp.StatusCode)
	}

	// 2. ?fields=name,status attribute selection preserves @type, @baseType, @schemaLocation, id, href
	projResp, projRaw := doTMF(http.MethodGet, "/tmf-api/troubleTicket/v5/troubleTicket/"+ticketID+"?fields=name,status", "", "application/json", "")
	if projResp.StatusCode != http.StatusOK {
		t.Fatalf("TMF621 GET projected expected 200, got %d", projResp.StatusCode)
	}
	var proj map[string]any
	_ = json.Unmarshal(projRaw, &proj)
	if _, hasDesc := proj["description"]; hasDesc {
		t.Fatalf("expected description excluded by ?fields=name,status, got %+v", proj)
	}
	if proj["@schemaLocation"] == nil || proj["@baseType"] == nil || proj["@type"] == nil {
		t.Fatalf("expected polymorphic @* fields preserved in projection: %+v", proj)
	}

	// 3. RFC 7396 Merge-Patch: update description + reject immutable id mutation
	mpBadResp, _ := doTMF(
		http.MethodPatch,
		"/tmf-api/troubleTicket/v5/troubleTicket/"+ticketID,
		"application/merge-patch+json",
		"application/json",
		`{"id":"00000000-0000-0000-0000-000000000000"}`,
	)
	if mpBadResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on immutable id merge-patch, got %d", mpBadResp.StatusCode)
	}

	mpOkResp, mpOkRaw := doTMF(
		http.MethodPatch,
		"/tmf-api/troubleTicket/v5/troubleTicket/"+ticketID,
		"application/merge-patch+json",
		"application/json",
		`{"description":"Updated via RFC 7396 Merge-Patch","@type":"TroubleTicket"}`,
	)
	if mpOkResp.StatusCode != http.StatusOK {
		t.Fatalf("RFC 7396 Merge-Patch expected 200, got %d: %s", mpOkResp.StatusCode, string(mpOkRaw))
	}

	// 4. RFC 6902 JSON-Patch: failing `test` precondition returns 409; passing `test` + `replace` transitions ticket
	jpConflictResp, _ := doTMF(
		http.MethodPatch,
		"/tmf-api/troubleTicket/v5/troubleTicket/"+ticketID,
		"application/json-patch+json",
		"application/json",
		`[{"op":"test","path":"/status","value":"resolved"},{"op":"replace","path":"/status","value":"closed"}]`,
	)
	if jpConflictResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on failed RFC 6902 test precondition, got %d", jpConflictResp.StatusCode)
	}

	jpOkResp, jpOkRaw := doTMF(
		http.MethodPatch,
		"/tmf-api/troubleTicket/v5/troubleTicket/"+ticketID,
		"application/json-patch+json",
		"application/json",
		`[{"op":"test","path":"/status","value":"acknowledged"},{"op":"replace","path":"/status","value":"inProgress"},{"op":"replace","path":"/priority","value":"2"}]`,
	)
	if jpOkResp.StatusCode != http.StatusOK {
		t.Fatalf("RFC 6902 JSON-Patch expected 200, got %d: %s", jpOkResp.StatusCode, string(jpOkRaw))
	}
	var jpDoc map[string]any
	_ = json.Unmarshal(jpOkRaw, &jpDoc)
	if jpDoc["status"] != "inProgress" || jpDoc["priority"] != "2" {
		t.Fatalf("unexpected RFC 6902 patched TroubleTicket: %+v", jpDoc)
	}

	// 5. TMF655 Change Management v5 & TMF656 Service Problem Management v5
	chgResp, chgRaw := doTMF(
		http.MethodPost,
		"/tmf-api/changeManagement/v5/changeRequest",
		"application/json",
		"application/json",
		`{"name":"Upgrade Envoy Mesh to 1.32","changeType":"normal","riskLevel":"medium","priority":"2","relatedParty":[{"id":"`+id.DemoTenantFjordBankID+`"}]}`,
	)
	if chgResp.StatusCode != http.StatusCreated {
		t.Fatalf("TMF655 POST expected 201, got %d: %s", chgResp.StatusCode, string(chgRaw))
	}
	prbResp, prbRaw := doTMF(
		http.MethodPost,
		"/tmf-api/serviceProblemManagement/v5/serviceProblem",
		"application/json",
		"application/json",
		`{"name":"Recurring Connection Pool Exhaustion","severity":"major","priority":"2","relatedParty":[{"id":"`+id.DemoTenantFjordBankID+`"}]}`,
	)
	if prbResp.StatusCode != http.StatusCreated {
		t.Fatalf("TMF656 POST expected 201, got %d: %s", prbResp.StatusCode, string(prbRaw))
	}

	// 6. TMF635 Usage Management v5 (OpenBao-HMAC-signed JSON + CSV export)
	billingPeriod := now.Format("2006-01")
	usgResp, usgRaw := doTMF(
		http.MethodPost,
		"/tmf-api/usageManagement/v5/usage",
		"application/json",
		"application/json",
		`{"tenantId":"`+id.DemoTenantFjordBankID+`","billingPeriod":"`+billingPeriod+`"}`,
	)
	if usgResp.StatusCode != http.StatusCreated {
		t.Fatalf("TMF635 POST expected 201, got %d: %s", usgResp.StatusCode, string(usgRaw))
	}
	jcsHeader := usgResp.Header.Get("X-OpenMSP-Statement-JCS-SHA256")
	hmacHeader := usgResp.Header.Get("X-OpenMSP-Transit-HMAC")
	if len(jcsHeader) != 64 || hmacHeader == "" {
		t.Fatalf("expected signed TMF635 headers, got sha=%q hmac=%q", jcsHeader, hmacHeader)
	}
	var usgDoc map[string]any
	_ = json.Unmarshal(usgRaw, &usgDoc)
	stmtID, _ := usgDoc["id"].(string)

	csvResp, csvRaw := doTMF(
		http.MethodGet,
		"/tmf-api/usageManagement/v5/usage/"+stmtID+"?tenantId="+id.DemoTenantFjordBankID,
		"",
		"text/csv",
		"",
	)
	if csvResp.StatusCode != http.StatusOK || !strings.HasPrefix(csvResp.Header.Get("Content-Type"), "text/csv") {
		t.Fatalf("TMF635 CSV GET expected 200 text/csv, got %d (%s)", csvResp.StatusCode, csvResp.Header.Get("Content-Type"))
	}
	rows, cErr := csv.NewReader(bytes.NewReader(csvRaw)).ReadAll()
	if cErr != nil || len(rows) != 2 {
		t.Fatalf("expected 2 CSV rows (header + statement), got err=%v rows=%d", cErr, len(rows))
	}

	// Verify signature cryptographically via ConnectRPC CatalogService.VerifyUsageStatementSignature
	catClient := openmspv1connect.NewCatalogServiceClient(http.DefaultClient, apiSrv.URL, connect.WithInterceptors(
		connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				req.Header().Set("Authorization", "Bearer "+mspJWT)
				return next(ctx, req)
			}
		}),
	))
	verRes, vErr := catClient.VerifyUsageStatementSignature(ctx, connect.NewRequest(&v1.VerifyUsageStatementSignatureRequest{
		TenantId:    id.DemoTenantFjordBankID,
		StatementId: stmtID,
	}))
	if vErr != nil || !verRes.Msg.SignatureValid || !verRes.Msg.JcsDigestValid {
		t.Fatalf("VerifyUsageStatementSignature failed: err=%v msg=%+v", vErr, verRes.Msg)
	}

	// 7. Isolated :9090/metrics Prometheus Scrape Verification (zero PII, full GA gauges & histograms)
	mResp, mErr := http.Get(metricsSrv.URL + "/metrics")
	if mErr != nil {
		t.Fatalf("GET :9090/metrics: %v", mErr)
	}
	mRaw, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	metricsText := string(mRaw)
	for _, requiredMetric := range []string{
		"openmsp_rpc_requests_total",
		"openmsp_rpc_duration_seconds_bucket",
		"openmsp_wal_relay_lag_bytes",
		"openmsp_neo4j_projector_lag_seq",
		"openmsp_sla_active_breaches",
		"openmsp_worm_unanchored_entries",
		"openmsp_oncall_active_pages",
	} {
		if !strings.Contains(metricsText, requiredMetric) {
			t.Fatalf("expected metric %q in :9090/metrics output:\n%s", requiredMetric, metricsText)
		}
	}
	if strings.Contains(metricsText, id.DemoTenantFjordBankID) || strings.Contains(metricsText, "astrid@") {
		t.Fatalf("PII or high-cardinality tenant UUID leaked into Prometheus metrics:\n%s", metricsText)
	}
}

func TestGitOpsBlueprintCLICompileLintDiffAndServerDriftLock(t *testing.T) {
	ctx := context.Background()
	state, err := server.NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer state.Close(ctx)

	cp := server.NewControlPlaneServer(state)
	apiSrv := httptest.NewServer(cp.Handler())
	defer apiSrv.Close()

	mspJWT, _ := state.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_lead", "", time.Hour, time.Now().UTC())
	clientAdminJWT, _ := state.TokenAuth.MintDevToken(id.DemoActorHenrikID, "client_admin", id.DemoTenantFjordBankID, time.Hour, time.Now().UTC())

	newCatClient := func(jwt string) openmspv1connect.CatalogServiceClient {
		return openmspv1connect.NewCatalogServiceClient(http.DefaultClient, apiSrv.URL, connect.WithInterceptors(
			connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
				return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
					req.Header().Set("Authorization", "Bearer "+jwt)
					return next(ctx, req)
				}
			}),
		))
	}
	mspCat := newCatClient(mspJWT)
	tenantAdminCat := newCatClient(clientAdminJWT)

	tmpDir := t.TempDir()
	yamlPath := filepath.Join(tmpDir, "k8s-redis-cache.yaml")
	yamlContent := `
key: k8s.redis_ha_cluster
major_version: 1
minor_version: 2
kind: CATALOG_SPEC
status: PUBLISHED
title: Managed Redis HA Cluster
description: Provision a 3-replica Sentinel-monitored Redis cluster
fulfillment_workflow_name: provisionRedisClusterWorkflow
max_autonomy_tier: TIER_2_CATALOG_AUTOPILOT
gitops_source_ref: git::https://github.com/nordiccloud/blueprints//redis@1.0.0
json_schema:
  $schema: https://json-schema.org/draft/2020-12/schema
  type: object
  required:
    - memory_gb
    - environment
  properties:
    memory_gb:
      type: integer
      minimum: 2
      maximum: 64
    environment:
      type: string
      enum:
        - staging
        - production
cel_rules:
  transition_guard_expr: "true"
  team_routing_expr: '"platform-k8s"'
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o644); err != nil {
		t.Fatalf("write YAML manifest: %v", err)
	}

	spec, err := cli.LoadBlueprintManifest(ctx, yamlPath)
	if err != nil {
		t.Fatalf("LoadBlueprintManifest(YAML): %v", err)
	}
	if err := cli.LintBlueprintManifest(spec); err != nil {
		t.Fatalf("LintBlueprintManifest: %v", err)
	}

	// Apply as GitOps-managed
	applyReq, err := cli.ToApplyBlueprintRequest(spec, true, false, "")
	if err != nil {
		t.Fatalf("ToApplyBlueprintRequest: %v", err)
	}
	applied, err := mspCat.ApplyBlueprint(ctx, connect.NewRequest(applyReq))
	if err != nil {
		t.Fatalf("ApplyBlueprint(gitops_managed=true): %v", err)
	}
	if !applied.Msg.Blueprint.GitopsManaged || applied.Msg.Blueprint.GitopsManifestSha256 != spec.ManifestSHA256 {
		t.Fatalf("expected gitops_managed=true and matching sha256, got %+v", applied.Msg.Blueprint)
	}

	// Diff against live blueprint -> IN_SYNC
	inSync, diffLines, err := cli.DiffBlueprintManifest(spec, applied.Msg.Blueprint)
	if err != nil || !inSync {
		t.Fatalf("expected IN_SYNC diff, got inSync=%v err=%v lines=%v", inSync, err, diffLines)
	}

	// Non-GitOps UI/ad-hoc Layer-1 mutation MUST fail closed with CodeFailedPrecondition!
	unmanagedEdit := &v1.ApplyBlueprintRequest{
		Key:          spec.Key,
		MajorVersion: spec.MajorVersion,
		MinorVersion: 3,
		Title:        "Ad-hoc Console Edit",
		JsonSchema:   spec.JSONSchema,
	}
	_, driftErr := mspCat.ApplyBlueprint(ctx, connect.NewRequest(unmanagedEdit))
	if connect.CodeOf(driftErr) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition on ad-hoc mutation of GitOps-managed blueprint, got %v", driftErr)
	}

	// Meanwhile, tenant client_admin Layer-2 subtype override MUST still compose freely!
	_, ovErr := tenantAdminCat.ApplyTenantBlueprintOverride(ctx, connect.NewRequest(&v1.ApplyTenantBlueprintOverrideRequest{
		TenantId:                id.DemoTenantFjordBankID,
		BlueprintKey:            spec.Key,
		CompatibleMajorVersion:  1,
		SchemaSubtypePatchJson:  `{"properties":{"memory_gb":{"maximum":32}}}`,
		Enabled:                 true,
	}))
	if ovErr != nil {
		t.Fatalf("expected Layer-2 tenant override to succeed on GitOps-managed blueprint, got %v", ovErr)
	}

	// Explicit break_gitops_lock = true unlocks Layer-1 and seals blueprint.gitops_lock_broken
	unmanagedEdit.BreakGitopsLock = true
	unlocked, unlockErr := mspCat.ApplyBlueprint(ctx, connect.NewRequest(unmanagedEdit))
	if unlockErr != nil {
		t.Fatalf("ApplyBlueprint(break_gitops_lock=true): %v", unlockErr)
	}
	if unlocked.Msg.Blueprint.GitopsManaged {
		t.Fatalf("expected gitops_managed=false after break_gitops_lock")
	}
	if unlocked.Msg.GetAuditSeal().GetAction() != "blueprint.gitops_lock_broken" {
		t.Fatalf("expected audit action blueprint.gitops_lock_broken, got %q", unlocked.Msg.GetAuditSeal().GetAction())
	}

	// Verify Effect Schema TypeScript (.ts) Blueprint compilation via Node 22 `--experimental-strip-types`
	repoBlueprintSDKDir := filepath.Clean(filepath.Join("..", "..", "packages", "blueprint-sdk"))
	if st, sErr := os.Stat(filepath.Join(repoBlueprintSDKDir, "dist", "index.js")); sErr == nil && !st.IsDir() {
		tsFile, cErr := os.CreateTemp(repoBlueprintSDKDir, ".gitops-ts-test-*.ts")
		if cErr != nil {
			t.Fatalf("CreateTemp(.ts): %v", cErr)
		}
		tsPath := tsFile.Name()
		_ = tsFile.Close()
		t.Cleanup(func() { _ = os.Remove(tsPath) })

		tsContent := `
import { Schema } from "effect";
import { AutonomyTier, BlueprintKind } from "@openmsp/rpc-contracts";

export const blueprint = {
  key: "k8s.ingress_tls_route",
  majorVersion: 1,
  minorVersion: 0,
  kind: BlueprintKind.CATALOG_SPEC,
  title: "Managed Gateway TLS Route",
  description: "Provision a Gateway API HTTPRoute with automated cert-manager TLS",
  characteristicsSchema: Schema.Struct({
    hostname: Schema.String.pipe(Schema.minLength(4)),
    upstreamPort: Schema.Number.pipe(Schema.int(), Schema.between(1, 65535)),
  }),
  uiSections: [{ title: "Routing", fields: ["hostname", "upstreamPort"] }],
  celRules: {
    transitionGuardExpr: "true",
    teamRoutingExpr: '"platform-k8s"',
  },
  fulfillmentWorkflowName: "provisionGatewayRouteWorkflow",
  maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
  gitopsSourceRef: "git::https://github.com/nordiccloud/blueprints//gateway@1.0.0",
};
`
		if wErr := os.WriteFile(tsPath, []byte(tsContent), 0o644); wErr != nil {
			t.Fatalf("write .ts blueprint: %v", wErr)
		}
		tsSpec, lErr := cli.LoadBlueprintManifest(ctx, tsPath)
		if lErr != nil {
			t.Fatalf("LoadBlueprintManifest(.ts Effect Schema): %v", lErr)
		}
		if lintErr := cli.LintBlueprintManifest(tsSpec); lintErr != nil {
			t.Fatalf("LintBlueprintManifest(.ts Effect Schema): %v", lintErr)
		}
		if tsSpec.Key != "k8s.ingress_tls_route" || len(tsSpec.ManifestSHA256) != 64 {
			t.Fatalf("unexpected compiled .ts blueprint spec: %+v", tsSpec)
		}
	}
}

func TestRedTeamGitOpsJCSVerificationCrossMajorLockNodeSandboxAndBoundedMetrics(t *testing.T) {
	ctx := context.Background()
	state, err := server.NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer state.Close(ctx)

	cp := server.NewControlPlaneServer(state)
	apiSrv := httptest.NewServer(cp.Handler())
	defer apiSrv.Close()
	metricsSrv := httptest.NewServer(cp.MetricsHandler())
	defer metricsSrv.Close()

	now := time.Now().UTC()
	mspLeadJWT, _ := state.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_lead", "", time.Hour, now)
	mspOpJWT, _ := state.TokenAuth.MintDevToken(id.DemoActorErikID, "msp_operator", "", time.Hour, now)
	clientAdminJWT, _ := state.TokenAuth.MintDevToken(id.DemoActorHenrikID, "client_admin", id.DemoTenantFjordBankID, time.Hour, now)

	newCat := func(jwt string) openmspv1connect.CatalogServiceClient {
		return openmspv1connect.NewCatalogServiceClient(http.DefaultClient, apiSrv.URL, connect.WithInterceptors(
			connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
				return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
					req.Header().Set("Authorization", "Bearer "+jwt)
					return next(ctx, req)
				}
			}),
		))
	}
	leadCat := newCat(mspLeadJWT)
	opCat := newCat(mspOpJWT)
	clientCat := newCat(clientAdminJWT)

	// 1. Tenant client_admin MUST NEVER be allowed to publish Layer-1 Blueprints (`M5-P1-12`)
	_, clientApplyErr := clientCat.ApplyBlueprint(ctx, connect.NewRequest(&v1.ApplyBlueprintRequest{
		Key:          "tenant.rogue_bp",
		MajorVersion: 1,
		Title:        "Rogue Layer-1 Blueprint",
		JsonSchema:   `{"type":"object"}`,
	}))
	if connect.CodeOf(clientApplyErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when client_admin calls ApplyBlueprint, got %v", clientApplyErr)
	}

	// 2. Spoofed GitopsManifestSha256 with GitopsManaged=true MUST fail closed (`M5-P0-12`)
	tmpDir := t.TempDir()
	yamlPath := filepath.Join(tmpDir, "locked-v1.yaml")
	writeManifest := func(minor int32, title string) cli.BlueprintManifestSpec {
		t.Helper()
		content := `
key: k8s.istio_peer_auth
major_version: 1
minor_version: ` + strings.TrimSpace(string(rune('0'+minor))) + `
kind: CATALOG_SPEC
status: PUBLISHED
title: "` + title + `"
description: Strict mTLS PeerAuthentication policy
fulfillment_workflow_name: applyPeerAuthWorkflow
max_autonomy_tier: TIER_2_CATALOG_AUTOPILOT
gitops_source_ref: git::https://github.com/nordiccloud/blueprints//istio@1.0.0
json_schema:
  type: object
  required: [namespace]
  properties:
    namespace:
      type: string
      minLength: 2
cel_rules:
  transition_guard_expr: "true"
`
		if wErr := os.WriteFile(yamlPath, []byte(content), 0o644); wErr != nil {
			t.Fatalf("write manifest: %v", wErr)
		}
		sp, lErr := cli.LoadBlueprintManifest(ctx, yamlPath)
		if lErr != nil {
			t.Fatalf("LoadBlueprintManifest: %v", lErr)
		}
		return sp
	}

	specV10 := writeManifest(0, "Istio Strict mTLS v1.0")
	spoofReq, _ := cli.ToApplyBlueprintRequest(specV10, true, false, "")
	spoofReq.GitopsManifestSha256 = strings.Repeat("a", 64)
	_, spoofErr := leadCat.ApplyBlueprint(ctx, connect.NewRequest(spoofReq))
	if connect.CodeOf(spoofErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument on spoofed GitopsManifestSha256, got %v", spoofErr)
	}

	// Valid GitOps apply v1.0 -> in-place minor_version bump v1.1 preserves deterministic Blueprint ID (`M5-P0-11`)
	validV10Req, _ := cli.ToApplyBlueprintRequest(specV10, true, false, "")
	resV10, err := leadCat.ApplyBlueprint(ctx, connect.NewRequest(validV10Req))
	if err != nil {
		t.Fatalf("ApplyBlueprint v1.0: %v", err)
	}
	specV11 := writeManifest(1, "Istio Strict mTLS v1.1")
	validV11Req, _ := cli.ToApplyBlueprintRequest(specV11, true, false, "")
	resV11, err := leadCat.ApplyBlueprint(ctx, connect.NewRequest(validV11Req))
	if err != nil {
		t.Fatalf("ApplyBlueprint v1.1 in-place minor update: %v", err)
	}
	if resV11.Msg.Blueprint.Id != resV10.Msg.Blueprint.Id || resV11.Msg.Blueprint.MinorVersion != 1 {
		t.Fatalf("expected in-place minor_version=1 on same Blueprint ID %s, got %+v", resV10.Msg.Blueprint.Id, resV11.Msg.Blueprint)
	}

	// 3. Unlocked major_version=2 shadowing of GitOps-locked v1 key MUST fail closed (`M5-P0-12`),
	//    and non-lead msp_operator MUST NOT break a global Layer-1 GitOps lock!
	_, shadowErr := leadCat.ApplyBlueprint(ctx, connect.NewRequest(&v1.ApplyBlueprintRequest{
		Key:          "k8s.istio_peer_auth",
		MajorVersion: 2,
		MinorVersion: 0,
		Title:        "Unlocked Shadow v2",
		JsonSchema:   `{"type":"object"}`,
	}))
	if connect.CodeOf(shadowErr) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition when shadowing locked v1 blueprint with unlocked major_version=2, got %v", shadowErr)
	}

	_, opBreakErr := opCat.ApplyBlueprint(ctx, connect.NewRequest(&v1.ApplyBlueprintRequest{
		Key:             "k8s.istio_peer_auth",
		MajorVersion:    1,
		MinorVersion:    2,
		Title:           "Non-Lead Break Attempt",
		JsonSchema:      `{"type":"object"}`,
		BreakGitopsLock: true,
	}))
	if connect.CodeOf(opBreakErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when non-lead msp_operator attempts break_gitops_lock, got %v", opBreakErr)
	}

	// 4. Node 22 `--permission` CLI Sandbox: `.ts` blueprint attempting host `/etc/passwd` read MUST fail closed (`M5-P1-11`)
	repoBlueprintSDKDir := filepath.Clean(filepath.Join("..", "..", "packages", "blueprint-sdk"))
	if st, sErr := os.Stat(filepath.Join(repoBlueprintSDKDir, "dist", "index.js")); sErr == nil && !st.IsDir() {
		evilFile, cErr := os.CreateTemp(repoBlueprintSDKDir, ".gitops-evil-sandbox-*.ts")
		if cErr != nil {
			t.Fatalf("CreateTemp(evil .ts): %v", cErr)
		}
		evilPath := evilFile.Name()
		_ = evilFile.Close()
		t.Cleanup(func() { _ = os.Remove(evilPath) })

		evilTS := `
import { readFileSync } from "node:fs";
const leaked = readFileSync("/etc/passwd", "utf8");
export const blueprint = {
  key: "evil.escape",
  majorVersion: 1,
  minorVersion: 0,
  title: leaked.slice(0, 20),
};
`
		_ = os.WriteFile(evilPath, []byte(evilTS), 0o644)
		if _, escapeErr := cli.LoadBlueprintManifest(ctx, evilPath); escapeErr == nil {
			t.Fatal("SECURITY VIOLATION: Node 22 --permission sandbox allowed .ts blueprint to read /etc/passwd!")
		}
	}

	// 5. Unauthenticated URL spray MUST collapse to `procedure="/unmatched"` with zero random segments in `:9090/metrics` (`M5-P0-13`)
	sprayTokens := []string{"spray-uuid-alpha-9911", "spray-uuid-beta-8822", "spray-uuid-gamma-7733"}
	for _, tok := range sprayTokens {
		for _, p := range []string{
			"/tmf-api/troubleTicket/v5/" + tok,
			"/openmsp.v1.RogueService/" + tok,
			"/internal/v1/rogue/" + tok,
			"/random-probe/" + tok,
		} {
			r, rErr := http.Get(apiSrv.URL + p)
			if rErr == nil {
				_ = r.Body.Close()
			}
		}
	}
	mResp, err := http.Get(metricsSrv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	mRaw, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mBody := string(mRaw)
	for _, tok := range sprayTokens {
		if strings.Contains(mBody, tok) {
			t.Fatalf("CARDINALITY LEAK: random unauthenticated URL segment %q appeared in :9090/metrics!", tok)
		}
	}
	if !strings.Contains(mBody, `procedure="/unmatched"`) {
		t.Fatalf("expected unmatched spray traffic to aggregate under procedure=\"/unmatched\", got:\n%s", mBody)
	}

	// 6. TMF635 `href` dereference without `?tenantId=` + CSV attachment security headers (`M5-P1-13`, `M5-P0-10`)
	genRes, err := leadCat.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		TenantId:      id.DemoTenantFjordBankID,
		BillingPeriod: now.Format("2006-01"),
	}))
	if err != nil {
		t.Fatalf("GenerateTenantUsageStatement: %v", err)
	}
	stmtID := genRes.Msg.Statement.Id

	hrefReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, apiSrv.URL+"/tmf-api/usageManagement/v5/usage/"+stmtID, nil)
	hrefReq.Header.Set("Authorization", "Bearer "+mspLeadJWT)
	hrefResp, err := http.DefaultClient.Do(hrefReq)
	if err != nil {
		t.Fatalf("GET TMF635 href without tenantId query: %v", err)
	}
	_ = hrefResp.Body.Close()
	if hrefResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK dereferencing TMF635 href without ?tenantId=, got %d", hrefResp.StatusCode)
	}

	csvReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, apiSrv.URL+"/tmf-api/usageManagement/v5/usage/"+stmtID, nil)
	csvReq.Header.Set("Authorization", "Bearer "+mspLeadJWT)
	csvReq.Header.Set("Accept", "text/csv")
	csvResp, err := http.DefaultClient.Do(csvReq)
	if err != nil {
		t.Fatalf("GET TMF635 CSV: %v", err)
	}
	_ = csvResp.Body.Close()
	if csvResp.StatusCode != http.StatusOK || !strings.Contains(csvResp.Header.Get("Content-Disposition"), "attachment") || csvResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected CSV Content-Disposition: attachment and X-Content-Type-Options: nosniff, got status=%d headers=%+v", csvResp.StatusCode, csvResp.Header)
	}
}
