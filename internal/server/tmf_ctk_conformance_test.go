package server_test

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/cli"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/server"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/testutil"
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
	usagePost := func(body string) (*http.Response, []byte) {
		t.Helper()
		return doTMF(http.MethodPost, "/tmf-api/usageManagement/v5/usage", "application/json", "application/json", body)
	}
	usageBody := `{"tenantId":"` + id.DemoTenantFjordBankID + `","billingPeriod":"` + billingPeriod + `","idempotencyKey":"issue-month"}`
	for _, invalid := range []string{"null", "{", usageBody + `{}`, `{"tenantId":"` + id.DemoTenantFjordBankID + `"}`} {
		resp, body := usagePost(invalid)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("unexpected response to malformed issuance: %d %s", resp.StatusCode, body)
		}
	}
	usgResp, usgRaw := usagePost(usageBody)
	if usgResp.StatusCode != http.StatusCreated {
		t.Fatalf("TMF635 POST expected 201, got %d: %s", usgResp.StatusCode, string(usgRaw))
	}
	jcsHeader := usgResp.Header.Get("X-OpenMSP-Statement-JCS-SHA256")
	hmacHeader := usgResp.Header.Get("X-OpenMSP-Transit-HMAC")
	if len(jcsHeader) != 64 || hmacHeader == "" {
		t.Fatalf("expected signed TMF635 headers, got sha=%q hmac=%q", jcsHeader, hmacHeader)
	}
	replay, _ := usagePost(usageBody)
	if replay.StatusCode != http.StatusCreated || replay.Header.Get("X-OpenMSP-Statement-JCS-SHA256") != jcsHeader {
		t.Fatal("lost the receipt for repeated statement POST")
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

	fields := (&v1.TenantUsageStatement{}).ProtoReflect().Descriptor().Fields()
	if len(rows[0]) != fields.Len() {
		t.Fatalf("only %d of %d statement fields in CSV", len(rows[0]), fields.Len())
	}
	for i, name := range rows[0] {
		expected := string(fields.Get(i).Name())
		if expected == "id" {
			expected = "statement_id"
		}
		if name != expected || rows[1][i] == "" {
			t.Fatalf("missing or misplaced %s field: %v", expected, rows)
		}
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
	applyReq, err := cli.ToApplyBlueprintRequest(spec, true, "")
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

	// The seeded subject starts as an approver. The token alone cannot
	// confer administration. An explicit role grant unlocks the override.
	override := func() error {
		_, err := tenantAdminCat.ApplyTenantBlueprintOverride(ctx, connect.NewRequest(&v1.ApplyTenantBlueprintOverrideRequest{
			TenantId:               id.DemoTenantFjordBankID,
			BlueprintKey:           spec.Key,
			CompatibleMajorVersion: 1,
			SchemaSubtypePatchJson: `{"properties":{"memory_gb":{"maximum":32}}}`,
			Enabled:                true,
		}))
		return err
	}
	if err := override(); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("approver override: %v", err)
	}
	assignment := connect.NewRequest(&v1.UpsertPartyRoleRequest{TenantId: id.DemoTenantFjordBankID, IdempotencyKey: id.NewV7(), EngagedSubjectId: id.DemoActorHenrikID, RoleName: "Blueprint administrator", SpicedbRelation: "client_admin"})
	assignment.Header().Set("Authorization", "Bearer "+mspJWT)
	if _, err := cp.UpsertPartyRole(ctx, assignment); err != nil {
		t.Fatal(err)
	}
	ovErr := override()
	if ovErr != nil {
		t.Fatalf("expected Layer-2 tenant override to succeed on GitOps-managed blueprint, got %v", ovErr)
	}

	// Explicit release_gitops_locks unlocks Layer-1 and seals blueprint.gitops_lock_broken
	unmanagedEdit.ReleaseGitopsLocks = map[string]string{applied.Msg.Blueprint.Id: applied.Msg.Blueprint.GitopsManifestSha256}
	unlocked, unlockErr := mspCat.ApplyBlueprint(ctx, connect.NewRequest(unmanagedEdit))
	if unlockErr != nil {
		t.Fatalf("ApplyBlueprint(release_gitops_locks): %v", unlockErr)
	}
	if unlocked.Msg.Blueprint.GitopsManaged {
		t.Fatalf("expected gitops_managed=false after release_gitops_locks")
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
	spoofReq, _ := cli.ToApplyBlueprintRequest(specV10, true, "")
	spoofReq.GitopsManifestSha256 = strings.Repeat("a", 64)
	_, spoofErr := leadCat.ApplyBlueprint(ctx, connect.NewRequest(spoofReq))
	if connect.CodeOf(spoofErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument on spoofed GitopsManifestSha256, got %v", spoofErr)
	}

	// Valid GitOps apply v1.0 -> immutable minor_version bump v1.1 gets a distinct deterministic revision ID so v1.0 remains intact (`B07`, `B23`)
	validV10Req, _ := cli.ToApplyBlueprintRequest(specV10, true, "")
	resV10, err := leadCat.ApplyBlueprint(ctx, connect.NewRequest(validV10Req))
	if err != nil {
		t.Fatalf("ApplyBlueprint v1.0: %v", err)
	}
	specV11 := writeManifest(1, "Istio Strict mTLS v1.1")
	validV11Req, _ := cli.ToApplyBlueprintRequest(specV11, true, "")
	resV11, err := leadCat.ApplyBlueprint(ctx, connect.NewRequest(validV11Req))
	if err != nil {
		t.Fatalf("ApplyBlueprint v1.1 immutable minor revision: %v", err)
	}
	if resV11.Msg.Blueprint.Id == resV10.Msg.Blueprint.Id || resV11.Msg.Blueprint.MinorVersion != 1 {
		t.Fatalf("expected immutable minor_version=1 to receive a distinct Blueprint ID from v1.0 (%s), got %+v", resV10.Msg.Blueprint.Id, resV11.Msg.Blueprint)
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
		Key:                "k8s.istio_peer_auth",
		MajorVersion:       1,
		MinorVersion:       2,
		Title:              "Non-Lead Break Attempt",
		JsonSchema:         `{"type":"object"}`,
		ReleaseGitopsLocks: map[string]string{resV10.Msg.Blueprint.Id: resV10.Msg.Blueprint.GitopsManifestSha256, resV11.Msg.Blueprint.Id: resV11.Msg.Blueprint.GitopsManifestSha256},
	}))
	if connect.CodeOf(opBreakErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when non-lead msp_operator attempts release_gitops_locks, got %v", opBreakErr)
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
		IdempotencyKey: "usage-href",
		TenantId:       id.DemoTenantFjordBankID,
		BillingPeriod:  now.Format("2006-01"),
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

type fakeProjectorSeqReporter struct {
	epoch string
	seq   uint64
}

func (f fakeProjectorSeqReporter) AppliedJetStreamSeq(epoch string) uint64 {
	if epoch != "" && f.epoch != "" && epoch != f.epoch {
		return 0
	}
	return f.seq
}

type failingReadyzAuthzEngine struct {
	authz.Engine
	err error
}

func (f failingReadyzAuthzEngine) CheckPermission(_ context.Context, _ authz.CheckRequest) (bool, string, error) {
	return false, "", f.err
}

func TestTMFv5ODADiscoveryServiceOrderingAndHubs(t *testing.T) {
	ctx := context.Background()
	state, err := server.NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer state.Close(ctx)
	state.AllowLoopbackWebhooksForTest = true

	cp := server.NewControlPlaneServer(state)
	srv := httptest.NewServer(cp.Handler())
	defer srv.Close()

	// 1. D08: ALL 11 advertised ODA versioned URLs + lowercase/alias/json variants MUST return 200;
	//    unimplemented TMF634 & TMF651 MUST return 404.
	implementedODA := []string{
		"/openapi/tmf/TMF621-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF632-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF633-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF635-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF638-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF639-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF641-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF642-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF655-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF656-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF669-v5.0.0.oas.yaml",
		"/openapi/tmf/tmf621.yaml",
		"/openapi/tmf/trouble-ticket.yaml",
		"/openapi/tmf/service-order.yaml",
		"/openapi/tmf/TMF641-v5.0.0.oas.json",
	}
	for _, p := range implementedODA {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d: %s", p, resp.StatusCode, string(raw))
		}
		if strings.Contains(strings.ToLower(p), "tmf641") {
			if !strings.Contains(string(raw), `"post"`) && !strings.Contains(string(raw), "post:") {
				t.Fatalf("expected TMF641 OpenAPI spec (%s) to advertise POST /serviceOrder:\n%s", p, string(raw))
			}
		}
	}
	for _, unimplemented := range []string{
		"/openapi/tmf/TMF634-v5.0.0.oas.yaml",
		"/openapi/tmf/TMF651-v5.0.0.oas.yaml",
		"/openapi/tmf/tmf634.yaml",
		"/openapi/tmf/tmf651.yaml",
	} {
		resp, err := http.Get(srv.URL + unimplemented)
		if err != nil {
			t.Fatalf("GET %s: %v", unimplemented, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for unimplemented %s, got %d", unimplemented, resp.StatusCode)
		}
	}

	// Verify disabled TMF facade suppresses `/openapi/tmf/*`
	disabledState, err := server.NewStateWithConfig(ctx, server.StateConfig{Profile: "k3d-dev", TMFEnabled: false})
	if err != nil {
		t.Fatalf("NewStateWithConfig(TMFEnabled=false): %v", err)
	}
	defer disabledState.Close(ctx)
	disRec := httptest.NewRecorder()
	server.NewControlPlaneServer(disabledState).Handler().ServeHTTP(disRec, httptest.NewRequest(http.MethodGet, "/openapi/tmf/TMF621-v5.0.0.oas.yaml", nil))
	if disRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when TMF facade disabled, got %d", disRec.Code)
	}

	// 2. B21: POST /tmf-api/serviceOrdering/v5/serviceOrder delegates to CreateWorkItem with WORK_ITEM_KIND_SERVICE_ORDER
	now := time.Now().UTC()
	mspJWT, _ := state.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_lead", "", time.Hour, now)
	auditorJWT, _ := state.TokenAuth.MintDevToken(id.DemoActorAuditorID, "compliance_auditor", "", time.Hour, now)

	doReq := func(method, path, jwt, idemKey, body string) (*http.Response, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequestWithContext(ctx, method, srv.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+jwt)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		resp, dErr := http.DefaultClient.Do(req)
		if dErr != nil {
			t.Fatalf("%s %s: %v", method, path, dErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw
	}

	inventory := testutil.PublishInventory(t, srv, mspJWT)
	orderBody := `{
		"externalId": "erp-order-901",
		"category": "Managed Kubernetes",
		"description": "Provision FjordBank Staging Namespace",
		"priority": "4",
		"relatedParty": [{"id": "` + id.DemoTenantFjordBankID + `", "role": "customer"}],
		"serviceOrderItem": [
			{
				"id": "item-a",
				"action": "add",
				"service": {
					"id": "sid:cfs:fjordbank:k8s-staging",
                    "serviceSpecification": {"id":"` + inventory + `"},
					"serviceCharacteristic": [{"name": "namespace", "value": "staging-payments"}]
				}
			},
			{
				"id": "item-b",
				"action": "modify",
				"service": {"id": "sid:cfs:fjordbank:ingress-staging", "serviceSpecification": {"id":"` + inventory + `"}},
				"serviceOrderItemRelationship": [{"relationshipType": "dependency", "orderItem": {"itemId":"item-a"}}]
			}
		]
	}`

	// Compliance auditor is forbidden from POST /serviceOrder
	audResp, _ := doReq(http.MethodPost, "/tmf-api/serviceOrdering/v5/serviceOrder", auditorJWT, "", orderBody)
	if audResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for compliance_auditor on POST /serviceOrder, got %d", audResp.StatusCode)
	}

	// Valid POST creates a ServiceOrder with mapped serviceOrderItems
	ordResp, ordRaw := doReq(http.MethodPost, "/tmf-api/serviceOrdering/v5/serviceOrder", mspJWT, "tmf641-idem-1", orderBody)
	if ordResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /serviceOrder expected 201, got %d: %s", ordResp.StatusCode, string(ordRaw))
	}
	var ordDoc map[string]any
	if err := json.Unmarshal(ordRaw, &ordDoc); err != nil {
		t.Fatalf("decode TMF641 response: %v", err)
	}
	orderID, _ := ordDoc["id"].(string)
	if orderID == "" || ordDoc["@type"] != "ServiceOrder" || ordDoc["priority"] != "4" || ordDoc["description"] != "Provision FjordBank Staging Namespace" {
		t.Fatalf("unexpected TMF641 ServiceOrder payload: %+v", ordDoc)
	}
	rawItems, _ := ordDoc["serviceOrderItem"].([]any)
	if len(rawItems) != 2 {
		t.Fatalf("expected 2 serviceOrderItems, got %d: %+v", len(rawItems), ordDoc["serviceOrderItem"])
	}

	// Verify created ServiceOrder via Connect OperationsService.GetWorkItem
	opsClient := openmspv1connect.NewOperationsServiceClient(http.DefaultClient, srv.URL, connect.WithInterceptors(
		connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				req.Header().Set("Authorization", "Bearer "+mspJWT)
				return next(ctx, req)
			}
		}),
	))
	gotWI, gErr := opsClient.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantFjordBankID,
		IdOrDisplayKey: orderID,
	}))
	if gErr != nil {
		t.Fatalf("GetWorkItem for TMF641 order: %v", gErr)
	}
	if gotWI.Msg.WorkItem.Kind != v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER || len(gotWI.Msg.WorkItem.OrderItems) != 2 {
		t.Fatalf("expected WORK_ITEM_KIND_SERVICE_ORDER with 2 items, got kind=%v items=%d", gotWI.Msg.WorkItem.Kind, len(gotWI.Msg.WorkItem.OrderItems))
	}
	wi := gotWI.Msg.WorkItem
	if wi.Priority != 4 || wi.BlueprintId != wi.OrderItems[0].BlueprintId || wi.CustomFieldsJson != wi.OrderItems[0].ServiceCharacteristicsJson {
		t.Fatalf("order lost priority or primary offering: %d, %q, %q", wi.Priority, wi.BlueprintId, wi.CustomFieldsJson)
	}
	if gotWI.Msg.WorkItem.OrderItems[1].OrderAction != v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY ||
		len(gotWI.Msg.WorkItem.OrderItems[1].ReliesOnItemCodes) != 1 || gotWI.Msg.WorkItem.OrderItems[1].ReliesOnItemCodes[0] != "item-a" {
		t.Fatalf("expected order item[1] modify relying on item-a, got %+v", gotWI.Msg.WorkItem.OrderItems[1])
	}

	// 3. Verify TMF638 & TMF639 event hubs are mounted and accept POST/GET/DELETE
	for _, hubPath := range []string{
		"/tmf-api/serviceInventory/v5/hub",
		"/tmf-api/resourceInventory/v5/hub",
	} {
		hResp, hRaw := doReq(http.MethodPost, hubPath, mspJWT, "", `{"tenantId":"`+id.DemoTenantFjordBankID+`","callback":"http://127.0.0.1:9999/webhook","query":"eventType=io.openmsp.v1.topology.assertion"}`)
		if hResp.StatusCode != http.StatusCreated {
			t.Fatalf("POST %s expected 201, got %d: %s", hubPath, hResp.StatusCode, string(hRaw))
		}
		var subDoc map[string]any
		_ = json.Unmarshal(hRaw, &subDoc)
		subID, _ := subDoc["id"].(string)
		getResp, _ := doReq(http.MethodGet, hubPath+"/"+subID, mspJWT, "", "")
		if getResp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s/%s expected 200, got %d", hubPath, subID, getResp.StatusCode)
		}
		delResp, _ := doReq(http.MethodDelete, hubPath+"/"+subID, mspJWT, "", "")
		if delResp.StatusCode != http.StatusNoContent {
			t.Fatalf("DELETE %s/%s expected 204, got %d", hubPath, subID, delResp.StatusCode)
		}
	}
}

func TestTMFv5RFC6902PatchRealRemovalAndAtomicTransition(t *testing.T) {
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
	opsClient := openmspv1connect.NewOperationsServiceClient(http.DefaultClient, srv.URL, authOpt)
	catClient := openmspv1connect.NewCatalogServiceClient(http.DefaultClient, srv.URL, authOpt)

	doPatch := func(path, body string) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPatch, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+mspJWT)
		req.Header.Set("Content-Type", "application/json-patch+json")
		resp, dErr := http.DefaultClient.Do(req)
		if dErr != nil {
			t.Fatalf("PATCH %s: %v", path, dErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw
	}

	// Create a TroubleTicket with a non-empty description (version 1)
	created, err := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:      id.DemoTenantFjordBankID,
		Kind:          v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:         "B31 Patch Test Ticket",
		DescriptionMd: "Initial ticket details",
		Severity:      v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
		Priority:      2,
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem: %v", err)
	}
	ticketID := created.Msg.WorkItem.Id
	patchPath := "/tmf-api/troubleTicket/v5/troubleTicket/" + ticketID

	// 1. Consecutive double-remove of /description MUST fail with HTTP 422 and commit NOTHING!
	dupResp, dupRaw := doPatch(patchPath, `[
		{"op":"replace","path":"/name","value":"Mutated Before Failure"},
		{"op":"remove","path":"/description"},
		{"op":"remove","path":"/description"}
	]`)
	if dupResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("B31: expected 422 on duplicate remove /description, got %d: %s", dupResp.StatusCode, string(dupRaw))
	}
	afterDup, err := opsClient.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantFjordBankID,
		IdOrDisplayKey: ticketID,
	}))
	if err != nil {
		t.Fatalf("GetWorkItem after rejected double remove: %v", err)
	}
	if afterDup.Msg.WorkItem.Version != 1 || afterDup.Msg.WorkItem.Title != "B31 Patch Test Ticket" || afterDup.Msg.WorkItem.DescriptionTokenizedMd != "Initial ticket details" {
		t.Fatalf("B31: rejected double remove mutated ticket: v=%d title=%q desc=%q", afterDup.Msg.WorkItem.Version, afterDup.Msg.WorkItem.Title, afterDup.Msg.WorkItem.DescriptionTokenizedMd)
	}

	// 2. Single remove /description succeeds (v1 -> v2) and omits "description" from subsequent working doc
	rmOkResp, rmOkRaw := doPatch(patchPath, `[{"op":"remove","path":"/description"}]`)
	if rmOkResp.StatusCode != http.StatusOK {
		t.Fatalf("single remove /description expected 200, got %d: %s", rmOkResp.StatusCode, string(rmOkRaw))
	}
	var rmDoc map[string]any
	_ = json.Unmarshal(rmOkRaw, &rmDoc)
	if _, hasDesc := rmDoc["description"]; hasDesc {
		t.Fatalf("expected removed description omitted from response, got %+v", rmDoc)
	}

	// 3. Subsequent remove / replace / test on now-absent /description MUST fail with HTTP 422!
	for _, opBody := range []string{
		`[{"op":"remove","path":"/description"}]`,
		`[{"op":"replace","path":"/description","value":"cannot replace missing"}]`,
		`[{"op":"test","path":"/description","value":""}]`,
	} {
		resp, raw := doPatch(patchPath, opBody)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 for absent /description op %s, got %d: %s", opBody, resp.StatusCode, string(raw))
		}
	}

	// 4. Combined field update + state transition commits ATOMICALLY in ONE version increment (v2 -> v3)!
	combResp, combRaw := doPatch(patchPath, `[
		{"op":"add","path":"/description","value":"Restored atomically"},
		{"op":"replace","path":"/priority","value":"1"},
		{"op":"replace","path":"/status","value":"inProgress"}
	]`)
	if combResp.StatusCode != http.StatusOK {
		t.Fatalf("combined field+state PATCH expected 200, got %d: %s", combResp.StatusCode, string(combRaw))
	}
	afterComb, err := opsClient.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantFjordBankID,
		IdOrDisplayKey: ticketID,
	}))
	if err != nil {
		t.Fatalf("GetWorkItem after combined PATCH: %v", err)
	}
	if afterComb.Msg.WorkItem.Version != 3 ||
		afterComb.Msg.WorkItem.Priority != 1 ||
		afterComb.Msg.WorkItem.LifecycleState != "IN_PROGRESS" ||
		afterComb.Msg.WorkItem.DescriptionTokenizedMd != "Restored atomically" {
		t.Fatalf("expected single atomic version=3 commit with priority=1 & IN_PROGRESS, got v=%d prio=%d state=%q desc=%q",
			afterComb.Msg.WorkItem.Version, afterComb.Msg.WorkItem.Priority, afterComb.Msg.WorkItem.LifecycleState, afterComb.Msg.WorkItem.DescriptionTokenizedMd)
	}

	// 5. Combined field update + CEL-rejected transition MUST fail atomically without committing the field update!
	bpRes, err := catClient.ApplyBlueprint(ctx, connect.NewRequest(&v1.ApplyBlueprintRequest{
		Key:          "b31.guarded_ticket",
		MajorVersion: 1,
		MinorVersion: 0,
		Kind:         v1.BlueprintKind_BLUEPRINT_KIND_WORK_ITEM_EXTENSION,
		Status:       v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
		Title:        "B31 Guarded Ticket",
		JsonSchema:   `{"type":"object"}`,
		CelRules: &v1.BlueprintCelRules{
			TransitionGuardExpr: `to_state != "CLOSED"`,
		},
	}))
	if err != nil {
		t.Fatalf("ApplyBlueprint(b31.guarded_ticket): %v", err)
	}
	guardedRes, err := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:      id.DemoTenantFjordBankID,
		Kind:          v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:         "Guarded Original Title",
		DescriptionMd: "Guarded desc",
		BlueprintId:   bpRes.Msg.Blueprint.Id,
		Priority:      2,
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem(guarded): %v", err)
	}
	guardedID := guardedRes.Msg.WorkItem.Id
	guardPatchResp, guardPatchRaw := doPatch("/tmf-api/troubleTicket/v5/troubleTicket/"+guardedID, `[
		{"op":"replace","path":"/name","value":"Must Not Persist"},
		{"op":"replace","path":"/status","value":"closed"}
	]`)
	if guardPatchResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when CEL guard rejects combined PATCH transition, got %d: %s", guardPatchResp.StatusCode, string(guardPatchRaw))
	}
	afterGuard, err := opsClient.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
		TenantId:       id.DemoTenantFjordBankID,
		IdOrDisplayKey: guardedID,
	}))
	if err != nil {
		t.Fatalf("GetWorkItem(guarded): %v", err)
	}
	if afterGuard.Msg.WorkItem.Version != 1 || afterGuard.Msg.WorkItem.Title != "Guarded Original Title" {
		t.Fatalf("B31: failed combined transition leaked field update! v=%d title=%q", afterGuard.Msg.WorkItem.Version, afterGuard.Msg.WorkItem.Title)
	}
}

func TestReadinessMetricsScrapeErrorAndProjectorLag(t *testing.T) {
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

	getBody := func(targetURL string) (int, string) {
		t.Helper()
		resp, err := http.Get(targetURL)
		if err != nil {
			t.Fatalf("GET %s: %v", targetURL, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(raw)
	}

	// 1. D14: Healthy memory mode -> /livez 200 and /readyz 200
	if code, body := getBody(apiSrv.URL + "/livez"); code != http.StatusOK {
		t.Fatalf("/livez expected 200, got %d: %s", code, body)
	}
	if code, body := getBody(apiSrv.URL + "/readyz"); code != http.StatusOK || !strings.Contains(body, `"status":"ready"`) {
		t.Fatalf("/readyz expected 200 ready, got %d: %s", code, body)
	}

	// Healthy metrics scrape reports scrape_ok=1, errors_total=0, slot_present, and real fleet gauges
	if code, mBody := getBody(metricsSrv.URL + "/metrics"); code != http.StatusOK ||
		!strings.Contains(mBody, "openmsp_metrics_scrape_ok 1\n") ||
		!strings.Contains(mBody, "openmsp_metrics_scrape_errors_total 0\n") ||
		!strings.Contains(mBody, "openmsp_wal_relay_slot_present 0\n") ||
		!strings.Contains(mBody, "openmsp_tenants_total ") {
		t.Fatalf("expected healthy metrics scrape gauges, got status=%d:\n%s", code, mBody)
	}

	// 2. D14 + D15: Simulated Postgres outage (uninitialized pool) -> /livez stays 200, /readyz returns 503,
	//    and /metrics emits openmsp_metrics_scrape_ok 0 + increments error counter WITHOUT fabricated 0 fleet gauges!
	state.PGStore = &postgres.Store{}
	if code, _ := getBody(apiSrv.URL + "/livez"); code != http.StatusOK {
		t.Fatalf("D14: /livez MUST stay 200 during Postgres outage, got %d", code)
	}
	if code, rBody := getBody(apiSrv.URL + "/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(rBody, `"postgres"`) {
		t.Fatalf("D14: /readyz MUST return 503 during Postgres outage, got %d: %s", code, rBody)
	}

	mCode1, mBody1 := getBody(metricsSrv.URL + "/metrics")
	if mCode1 != http.StatusOK ||
		!strings.Contains(mBody1, "openmsp_metrics_scrape_ok 0\n") ||
		!strings.Contains(mBody1, "openmsp_metrics_scrape_errors_total 1\n") {
		t.Fatalf("D15: expected scrape_ok=0 and scrape_errors_total=1 on Postgres failure, got %d:\n%s", mCode1, mBody1)
	}
	for _, forbiddenZeroGauge := range []string{
		"openmsp_tenants_total",
		"openmsp_work_items_total",
		"openmsp_alarms_total",
		"openmsp_approval_requests_total",
		"openmsp_wal_relay_lag_bytes",
		"openmsp_sla_active_breaches",
		"openmsp_worm_unanchored_entries",
		"openmsp_oncall_active_pages",
	} {
		if strings.Contains(mBody1, forbiddenZeroGauge) {
			t.Fatalf("D15: fabricated fleet gauge %q MUST NOT be emitted on scrape error:\n%s", forbiddenZeroGauge, mBody1)
		}
	}
	// Second failed scrape increments counter to 2
	_, mBody2 := getBody(metricsSrv.URL + "/metrics")
	if !strings.Contains(mBody2, "openmsp_metrics_scrape_errors_total 2\n") {
		t.Fatalf("D15: expected scrape_errors_total=2 on second error, got:\n%s", mBody2)
	}
	state.PGStore = nil

	// 3. D14: Simulated SpiceDB outage -> /readyz returns 503 with spicedb check failure
	origAuthz := state.Authz
	origAuthzDriver := state.Drivers.Authz
	state.Drivers.Authz = drivers.AuthzSpiceDB
	state.Authz = failingReadyzAuthzEngine{Engine: origAuthz, err: errors.New("spicedb connection refused")}
	if code, rBody := getBody(apiSrv.URL + "/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(rBody, `"spicedb"`) {
		t.Fatalf("D14: /readyz MUST return 503 during SpiceDB outage, got %d: %s", code, rBody)
	}
	state.Authz = origAuthz
	state.Drivers.Authz = origAuthzDriver

	// 4. D19: Projector lag uses AppliedJetStreamSeq(epoch) and reports WORST (max) lag across replicas!
	epochA := state.StoreEpochID()
	if lag := server.ComputeNeo4jProjectorLagSeq(100, epochA, []server.ProjectorSeqReporter{
		fakeProjectorSeqReporter{epoch: epochA, seq: 100},
	}); lag != 0 {
		t.Fatalf("D19: expected lag 0 when projector applied seq 100 == watermark 100, got %d", lag)
	}
	if lag := server.ComputeNeo4jProjectorLagSeq(100, epochA, []server.ProjectorSeqReporter{
		fakeProjectorSeqReporter{epoch: epochA, seq: 100},
		fakeProjectorSeqReporter{epoch: epochA, seq: 40},
	}); lag != 60 {
		t.Fatalf("D19: expected worst lag 60 across healthy(100) + stalled(40) replicas, got %d", lag)
	}
	if lag := server.ComputeNeo4jProjectorLagSeq(100, "epoch-rotated", []server.ProjectorSeqReporter{
		fakeProjectorSeqReporter{epoch: epochA, seq: 100},
	}); lag != 100 {
		t.Fatalf("D19: expected lag 100 on epoch mismatch, got %d", lag)
	}
	if lag := server.ComputeNeo4jProjectorLagSeq(100, epochA, []server.ProjectorSeqReporter{
		fakeProjectorSeqReporter{epoch: epochA, seq: 115},
	}); lag != 0 {
		t.Fatalf("D19: expected lag 0 when appliedSeq >= wmSeq, got %d", lag)
	}
}

func TestSCIMv2FilterASTAtomicPatchAndCommandIdempotency(t *testing.T) {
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
	partyClient := openmspv1connect.NewPartyServiceClient(http.DefaultClient, srv.URL, connect.WithInterceptors(
		connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
			return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
				req.Header().Set("Authorization", "Bearer "+mspJWT)
				return next(ctx, req)
			}
		}),
	))

	// 1. B01: Command idempotency on CreateScimToken and UpsertScimGroupRoleMapping
	tok1, err := partyClient.CreateScimToken(ctx, connect.NewRequest(&v1.CreateScimTokenRequest{
		IdempotencyKey: "scim-tok-idem-1",
		TenantId:       id.DemoTenantFjordBankID,
		Description:    "Primary Entra SCIM",
	}))
	if err != nil {
		t.Fatalf("CreateScimToken #1: %v", err)
	}
	tok2, err := partyClient.CreateScimToken(ctx, connect.NewRequest(&v1.CreateScimTokenRequest{
		IdempotencyKey: "scim-tok-idem-1",
		TenantId:       id.DemoTenantFjordBankID,
		Description:    "Primary Entra SCIM",
	}))
	if err != nil {
		t.Fatalf("CreateScimToken replay: %v", err)
	}
	if !id.IsUUID(tok1.Msg.TokenId) || tok1.Msg.TokenId != tok2.Msg.TokenId || tok1.Msg.PlaintextBearerToken == "" || tok2.Msg.PlaintextBearerToken != "" {
		t.Fatal("expected a stable SCIM token ID and a one-time bearer")
	}
	if _, conflictErr := partyClient.CreateScimToken(ctx, connect.NewRequest(&v1.CreateScimTokenRequest{
		IdempotencyKey: "scim-tok-idem-1",
		TenantId:       id.DemoTenantFjordBankID,
		Description:    "Conflicting Modified Description",
	})); connect.CodeOf(conflictErr) != connect.CodeAlreadyExists {
		t.Fatalf("B01: expected CodeAlreadyExists on modified CreateScimToken replay, got %v", conflictErr)
	}

	scimBearer := tok1.Msg.PlaintextBearerToken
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

	// Provision active Ada and inactive Bob
	u1Code, u1Raw := doSCIM(http.MethodPost, "/scim/v2/Users", `{
		"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
		"externalId":"ext-ada-review",
		"userName":"ada.review@fjordbank.no",
		"displayName":"Ada Review",
		"active":true,
		"emails":[{"value":"ada.review@fjordbank.no","primary":true}]
	}`)
	if u1Code != http.StatusCreated {
		t.Fatalf("POST Ada expected 201, got %d: %s", u1Code, string(u1Raw))
	}
	var adaDoc struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(u1Raw, &adaDoc)

	u2Code, u2Raw := doSCIM(http.MethodPost, "/scim/v2/Users", `{
		"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
		"externalId":"ext-bob-inactive",
		"userName":"bob.inactive@fjordbank.no",
		"displayName":"Bob Inactive",
		"active":false,
		"emails":[{"value":"bob.inactive@fjordbank.no","primary":true}]
	}`)
	if u2Code != http.StatusCreated {
		t.Fatalf("POST Bob expected 201, got %d: %s", u2Code, string(u2Raw))
	}

	// 2. B29: RFC 7644 SCIM Filter AST evaluation & strict invalidFilter rejections
	assertFilterTotal := func(endpoint, filter string, wantTotal int) {
		t.Helper()
		code, raw := doSCIM(http.MethodGet, endpoint+"?filter="+url.QueryEscape(filter), "")
		if code != http.StatusOK {
			t.Fatalf("B29: %s filter=%q expected 200, got %d: %s", endpoint, filter, code, string(raw))
		}
		var list struct {
			TotalResults int `json:"totalResults"`
		}
		_ = json.Unmarshal(raw, &list)
		if list.TotalResults != wantTotal {
			t.Fatalf("B29: %s filter=%q expected totalResults=%d, got %d (body=%s)", endpoint, filter, wantTotal, list.TotalResults, string(raw))
		}
	}

	assertFilterTotal("/scim/v2/Users", `externalId eq "not-there"`, 0)
	assertFilterTotal("/scim/v2/Users", `active eq false`, 1)
	assertFilterTotal("/scim/v2/Users", `active eq true`, 1)
	assertFilterTotal("/scim/v2/Users", `userName sw "nobody"`, 0)
	assertFilterTotal("/scim/v2/Users", `userName eq "Ada Review"`, 0) // MUST NOT match displayName!
	assertFilterTotal("/scim/v2/Users", `displayName eq "Ada Review"`, 1)
	assertFilterTotal("/scim/v2/Users", `userName sw "ada." and active eq true`, 1)
	assertFilterTotal("/scim/v2/Users", `not (active eq false) and emails.value ew "@fjordbank.no"`, 1)
	assertFilterTotal("/scim/v2/Users", `(userName co "ada" or userName co "bob") and active pr`, 2)
	assertFilterTotal("/scim/v2/Users", `userName ne "ada.review@fjordbank.no"`, 1)

	for _, badFilter := range []string{
		`unknownField eq "abc"`,
		`userName gt "a"`,
		`active co "tr"`,
		`active eq "true"`,
		`userName eq unquoted`,
		`userName eq "ada" and (`,
		`()`,
	} {
		code, raw := doSCIM(http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(badFilter), "")
		if code != http.StatusBadRequest || !strings.Contains(string(raw), `"scimType":"invalidFilter"`) {
			t.Fatalf("B29: expected 400 invalidFilter for %q, got %d: %s", badFilter, code, string(raw))
		}
	}

	// Provision SCIM Group and verify Group filter AST + invalid attribute rejection
	gCode, gRaw := doSCIM(http.MethodPost, "/scim/v2/Groups", `{
		"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],
		"externalId":"grp-review-ops",
		"displayName":"Fjord-Review-Ops",
		"members":[{"value":"`+adaDoc.ID+`"}]
	}`)
	if gCode != http.StatusCreated {
		t.Fatalf("POST Group expected 201, got %d: %s", gCode, string(gRaw))
	}
	var grpDoc struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(gRaw, &grpDoc)

	map1, err := partyClient.UpsertScimGroupRoleMapping(ctx, connect.NewRequest(&v1.UpsertScimGroupRoleMappingRequest{
		IdempotencyKey:  "scim-map-idem-1",
		TenantId:        id.DemoTenantFjordBankID,
		GroupId:         grpDoc.ID,
		SpicedbRelation: "client_operator",
	}))
	if err != nil {
		t.Fatalf("UpsertScimGroupRoleMapping #1: %v", err)
	}
	map2, err := partyClient.UpsertScimGroupRoleMapping(ctx, connect.NewRequest(&v1.UpsertScimGroupRoleMappingRequest{
		IdempotencyKey:  "scim-map-idem-1",
		TenantId:        id.DemoTenantFjordBankID,
		GroupId:         grpDoc.ID,
		SpicedbRelation: "client_operator",
	}))
	if err != nil || map1.Msg.Mapping.Id != map2.Msg.Mapping.Id {
		t.Fatalf("B01: expected idempotent UpsertScimGroupRoleMapping replay, err=%v", err)
	}

	assertFilterTotal("/scim/v2/Groups", `displayName sw "Fjord" and externalId eq "grp-review-ops"`, 1)
	assertFilterTotal("/scim/v2/Groups", `displayName eq "nonexistent"`, 0)
	if badGCode, badGRaw := doSCIM(http.MethodGet, "/scim/v2/Groups?filter="+url.QueryEscape(`active eq true`), ""); badGCode != http.StatusBadRequest || !strings.Contains(string(badGRaw), `"scimType":"invalidFilter"`) {
		t.Fatalf("B29: expected 400 invalidFilter for active on /Groups, got %d: %s", badGCode, string(badGRaw))
	}

	// 3. B30: Atomic SCIM PATCH rejection on unknown path / unsupported op leaves resource completely unchanged!
	badUserPatchCode, badUserPatchRaw := doSCIM(http.MethodPatch, "/scim/v2/Users/"+adaDoc.ID, `{
		"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[
			{"op":"replace","path":"displayName","value":"Updated Review"},
			{"op":"replace","path":"unknownAttribute","value":"nope"}
		]
	}`)
	if badUserPatchCode != http.StatusBadRequest || !strings.Contains(string(badUserPatchRaw), `"scimType":"invalidPath"`) {
		t.Fatalf("B30: expected 400 invalidPath on User PATCH with unknown attribute, got %d: %s", badUserPatchCode, string(badUserPatchRaw))
	}
	_, adaAfterRaw := doSCIM(http.MethodGet, "/scim/v2/Users/"+adaDoc.ID, "")
	if !strings.Contains(string(adaAfterRaw), `"displayName":"Ada Review"`) || strings.Contains(string(adaAfterRaw), "Updated Review") {
		t.Fatalf("B30: rejected User PATCH mutated displayName! got: %s", string(adaAfterRaw))
	}

	// Unsupported op name on User PATCH -> 400 invalidSyntax
	if badOpCode, badOpRaw := doSCIM(http.MethodPatch, "/scim/v2/Users/"+adaDoc.ID, `{
		"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"upsert","path":"displayName","value":"Nope"}]
	}`); badOpCode != http.StatusBadRequest || !strings.Contains(string(badOpRaw), `"scimType":"invalidSyntax"`) {
		t.Fatalf("B30: expected 400 invalidSyntax on unsupported SCIM op, got %d: %s", badOpCode, string(badOpRaw))
	}

	// Atomic Group PATCH rejection: valid displayName replace followed by unknown path MUST NOT mutate Group/Team!
	badGrpPatchCode, badGrpPatchRaw := doSCIM(http.MethodPatch, "/scim/v2/Groups/"+grpDoc.ID, `{
		"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[
			{"op":"replace","path":"displayName","value":"Mutated Group Name"},
			{"op":"replace","path":"nonexistentAttr","value":"bad"}
		]
	}`)
	if badGrpPatchCode != http.StatusBadRequest || !strings.Contains(string(badGrpPatchRaw), `"scimType":"invalidPath"`) {
		t.Fatalf("B30: expected 400 invalidPath on Group PATCH with unknown attribute, got %d: %s", badGrpPatchCode, string(badGrpPatchRaw))
	}
	_, grpAfterRaw := doSCIM(http.MethodGet, "/scim/v2/Groups/"+grpDoc.ID, "")
	if !strings.Contains(string(grpAfterRaw), `"displayName":"Fjord-Review-Ops"`) || strings.Contains(string(grpAfterRaw), "Mutated Group Name") {
		t.Fatalf("B30: rejected Group PATCH mutated displayName! got: %s", string(grpAfterRaw))
	}
}
