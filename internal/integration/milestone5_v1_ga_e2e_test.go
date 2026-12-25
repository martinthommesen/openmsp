package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/cli"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/server"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/nats-io/nats.go"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	temporalclient "go.temporal.io/sdk/client"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestLiveMilestone5V1ProductionGAStack(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live Milestone 5 (v1.0.0 GA) multi-container E2E suite in -short mode")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("Docker daemon unavailable: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	rootDir := repoRootDir(t)
	runTag := id.NewV7()[:8]
	const (
		pgSuperPass  = "openmsp-m5-pg-super"
		pgAppPass    = "openmsp-m5-pg-app"
		pgWALPass    = "openmsp-m5-pg-wal"
		baoRootToken = "openmsp-m5-openbao-root"
		spicePSK     = "openmsp-m5-spicedb-psk-v5"
		neo4jPass    = "openmsp-m5-neo4j-secret"
		s3AccessKey  = "openmsp-m5-s3-access"
		s3SecretKey  = "openmsp-m5-s3-secret-key-01234567"
	)

	// =========================================================================
	// 1. Boot All 7 Real Backing Containers in Parallel (PostgreSQL 17, NATS
	//    JetStream, SpiceDB, OpenBao, Neo4j 5.26, SeaweedFS 3.80 S3 WORM & Temporal!)
	// =========================================================================
	var (
		pgC, natsC, spiceC, baoC, neoC, seaweedC, temporalC ephemeralContainer
		bootWG                                              sync.WaitGroup
	)
	bootWG.Add(7)
	go func() {
		defer bootWG.Done()
		pgC = startContainer(
			t,
			"openmsp-m5-pg-"+runTag,
			"5432",
			"pgvector/pgvector:pg17",
			[]string{
				"POSTGRES_USER=postgres",
				"POSTGRES_PASSWORD=" + pgSuperPass,
				"POSTGRES_DB=openmsp",
			},
			[]string{"postgres", "-c", "wal_level=logical", "-c", "max_replication_slots=8", "-c", "max_wal_senders=8"},
		)
	}()
	go func() {
		defer bootWG.Done()
		natsC = startContainer(t, "openmsp-m5-nats-"+runTag, "4222", "nats:2.10.24-alpine", nil, []string{"-js"})
	}()
	go func() {
		defer bootWG.Done()
		spiceC = startContainer(
			t,
			"openmsp-m5-spicedb-"+runTag,
			"50051",
			"authzed/spicedb:v1.39.1",
			nil,
			[]string{"serve", "--grpc-preshared-key=" + spicePSK, "--datastore-engine=memory"},
		)
	}()
	go func() {
		defer bootWG.Done()
		baoC = startContainer(
			t,
			"openmsp-m5-openbao-"+runTag,
			"8200",
			"quay.io/openbao/openbao:2.1.0",
			nil,
			[]string{"server", "-dev", "-dev-root-token-id=" + baoRootToken, "-dev-listen-address=0.0.0.0:8200"},
		)
	}()
	go func() {
		defer bootWG.Done()
		neoC = startContainer(
			t,
			"openmsp-m5-neo4j-"+runTag,
			"7687",
			"neo4j:5.26-community",
			[]string{
				"NEO4J_AUTH=neo4j/" + neo4jPass,
				"NEO4J_server_memory_heap_initial__size=128m",
				"NEO4J_server_memory_heap_max__size=256m",
				"NEO4J_server_memory_pagecache_size=64m",
			},
			nil,
		)
	}()
	go func() {
		defer bootWG.Done()
		seaweedC = startSeaweedFSS3Container(t, "openmsp-m5-seaweed-"+runTag, s3AccessKey, s3SecretKey)
	}()
	go func() {
		defer bootWG.Done()
		temporalC = startContainerWithEntrypoint(
			t,
			"openmsp-m5-temporal-"+runTag,
			"7233",
			"temporal",
			"temporalio/admin-tools:1.26.2",
			nil,
			[]string{"server", "start-dev", "--ip", "0.0.0.0", "--port", "7233", "--headless"},
		)
	}()
	bootWG.Wait()

	pgSuperDSN := fmt.Sprintf("postgres://postgres:%s@%s/openmsp?sslmode=disable", pgSuperPass, pgC.HostPort)
	pgAppDSN := fmt.Sprintf("postgres://openmsp_app:%s@%s/openmsp?sslmode=disable", pgAppPass, pgC.HostPort)
	pgReplDSN := fmt.Sprintf("postgres://openmsp_wal_replicator:%s@%s/openmsp?sslmode=disable&replication=database", pgWALPass, pgC.HostPort)
	natsURL := "nats://" + natsC.HostPort
	baoAddr := "http://" + baoC.HostPort
	neoURI := "bolt://" + neoC.HostPort
	s3Endpoint := "http://" + seaweedC.HostPort

	waitReady := func(name string, timeout time.Duration, probe func() error) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		var lastErr error
		for time.Now().Before(deadline) {
			if err := probe(); err == nil {
				return
			} else {
				lastErr = err
			}
			time.Sleep(350 * time.Millisecond)
		}
		t.Fatalf("%s did not become ready within %s: %v", name, timeout, lastErr)
	}

	waitReady("PostgreSQL 17", 45*time.Second, func() error {
		c, err := pgx.Connect(ctx, pgSuperDSN)
		if err != nil {
			return err
		}
		defer c.Close(ctx)
		return c.Ping(ctx)
	})
	waitReady("NATS JetStream", 25*time.Second, func() error {
		nc, err := nats.Connect(natsURL)
		if err != nil {
			return err
		}
		nc.Close()
		return nil
	})
	waitReady("OpenBao", 30*time.Second, func() error {
		resp, err := http.Get(baoAddr + "/v1/sys/health")
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	})
	waitReady("SpiceDB", 30*time.Second, func() error {
		cc, err := grpc.NewClient(spiceC.HostPort, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return err
		}
		_ = cc.Close()
		eng, err := authz.NewSpiceDBEngine(authz.SpiceDBConfig{
			Endpoint:     spiceC.HostPort,
			PresharedKey: spicePSK,
			Insecure:     true,
		})
		if err != nil {
			return err
		}
		defer eng.Close()
		_, _, err = eng.LookupAuthorizedTenants(ctx, authz.TypeUser, id.DemoActorAstridID, "view", authz.ConsistencyFullyConsistent, "", time.Now().UTC())
		if err != nil && strings.Contains(strings.ToLower(err.Error()), "connection refused") {
			return err
		}
		return nil
	})
	waitReady("Neo4j 5.26", 75*time.Second, func() error {
		drv, err := neo4j.NewDriverWithContext(neoURI, neo4j.BasicAuth("neo4j", neo4jPass, ""))
		if err != nil {
			return err
		}
		defer drv.Close(ctx)
		return drv.VerifyConnectivity(ctx)
	})
	waitReady("SeaweedFS S3", 30*time.Second, func() error {
		resp, err := http.Get(s3Endpoint + "/")
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		return nil
	})
	var rawTemporalClient temporalclient.Client
	waitReady("Temporal Server 1.26.2", 45*time.Second, func() error {
		c, err := temporalclient.Dial(temporalclient.Options{
			HostPort:  temporalC.HostPort,
			Namespace: "default",
		})
		if err != nil {
			return err
		}
		rawTemporalClient = c
		return nil
	})
	defer rawTemporalClient.Close()

	// =========================================================================
	// 2. Mock Zitadel Management API v1 & Bootstrap Schemas 001..006 (v1.0.0)
	// =========================================================================
	mockZitadel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/v1/instances/me":
			_ = json.NewEncoder(w).Encode(map[string]any{"instance": map[string]any{"id": "zit-inst-v1"}})
		case r.Method == http.MethodPost && r.URL.Path == "/management/v1/projects/_search":
			_ = json.NewEncoder(w).Encode(map[string]any{"result": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/management/v1/projects":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "zit-proj-v1-ga"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/roles"):
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/apps/_search"):
			_ = json.NewEncoder(w).Encode(map[string]any{"result": []any{}})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/apps/oidc"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"appId":    "zit-app-web-v1",
				"clientId": "openmsp-web-pkce-v1@openmsp",
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	defer mockZitadel.Close()

	bootRes, err := bootstrap.Run(ctx, bootstrap.Options{
		Profile:               "k3d-dev",
		SeedDemo:              true,
		IAMMode:               "bundled-zitadel",
		PostgresBootstrapDSN:  pgSuperDSN,
		PostgresAppDSN:        pgAppDSN,
		PostgresAppPassword:   pgAppPass,
		PostgresWALPassword:   pgWALPass,
		OpenBaoAddr:           baoAddr,
		OpenBaoToken:          baoRootToken,
		OpenBaoTransitMount:   "transit",
		SpiceDBAddr:           spiceC.HostPort,
		SpiceDBPSK:            spicePSK,
		SpiceDBInsecure:       true,
		NATSURL:               natsURL,
		Neo4jBoltURIs:         []string{neoURI},
		Neo4jUsername:         "neo4j",
		Neo4jPassword:         neo4jPass,
		S3InternalEndpoint:    s3Endpoint,
		S3Region:              "eu-north-1",
		S3AccessKey:           s3AccessKey,
		S3SecretKey:           s3SecretKey,
		S3AttachmentsBucket:   "openmsp-attachments",
		S3AuditWORMBucket:     "openmsp-audit-worm",
		ZitadelAdminURL:       mockZitadel.URL,
		ZitadelAdminPAT:       "zitadel-bootstrap-pat",
		ZitadelRedirectURIs:   []string{"http://localhost:8080/auth/callback"},
		ZitadelPostLogoutURIs: []string{"http://localhost:8080/"},
	})
	if err != nil {
		t.Fatalf("bootstrap.Run(v1.0.1) failed: %v", err)
	}
	if bootRes.OIDCWebClientID != "openmsp-web-pkce-v1@openmsp" || bootRes.ZitadelProjectID != "zit-proj-v1-ga" {
		t.Fatalf("expected Stage 2b Zitadel OIDC IDs in bootstrap result, got %+v", bootRes)
	}

	// Verify schema_version = '1.0.1' AND FORCE ROW LEVEL SECURITY under openmsp_app (`NOBYPASSRLS`)!
	rlsConn, err := pgx.Connect(ctx, pgAppDSN)
	if err != nil {
		t.Fatalf("connect openmsp_app: %v", err)
	}
	defer rlsConn.Close(ctx)
	var schemaVer string
	metaTx, err := rlsConn.Begin(ctx)
	if err != nil {
		t.Fatalf("begin store_metadata tx: %v", err)
	}
	if _, err := metaTx.Exec(ctx, `SET LOCAL app.current_scope_mode = 'system_projector'`); err != nil {
		t.Fatalf("SET LOCAL app.current_scope_mode: %v", err)
	}
	if err := metaTx.QueryRow(ctx, `SELECT schema_version FROM public.store_metadata WHERE singleton_key = TRUE`).Scan(&schemaVer); err != nil {
		t.Fatalf("read store_metadata.schema_version: %v", err)
	}
	_ = metaTx.Commit(ctx)
	if schemaVer != "1.0.1" {
		t.Fatalf("expected PostgreSQL schema_version = '1.0.1', got %q", schemaVer)
	}
	// With empty GUC context under FORCE RLS, selecting from public.scim_tokens / incident_pages / tenant_usage_statements MUST return 0 rows!
	for _, tbl := range []string{"public.scim_tokens", "public.oncall_schedules", "public.incident_pages", "public.tenant_usage_statements"} {
		var cnt int
		if err := rlsConn.QueryRow(ctx, "SELECT COUNT(*) FROM "+tbl).Scan(&cnt); err != nil {
			t.Fatalf("FORCE RLS empty-GUC query on %s failed: %v", tbl, err)
		}
		if cnt != 0 {
			t.Fatalf("FORCE RLS VIOLATION on %s: expected 0 rows with empty GUC, got %d", tbl, cnt)
		}
	}

	// =========================================================================
	// 3. Start Go Control Plane (:8080 + :8443 SPIFFE mTLS + :9090 Metrics) &
	//    Real `@openmsp/worker-ts` Node Process Connected to Temporal!
	// =========================================================================
	drvCfg := drivers.Config{
		Profile:                "k3d-dev",
		Storage:                drivers.StoragePostgres,
		Stream:                 drivers.StreamNATS,
		Authz:                  drivers.AuthzSpiceDB,
		KMS:                    drivers.KMSOpenBao,
		Graph:                  drivers.GraphNeo4j,
		PostgresAppDSN:         pgAppDSN,
		PostgresReplicationDSN: pgReplDSN,
		NATSURL:                natsURL,
		SpiceDBAddr:            spiceC.HostPort,
		SpiceDBPresharedKey:    spicePSK,
		SpiceDBInsecure:        true,
		OpenBaoAddr:            baoAddr,
		OpenBaoToken:           baoRootToken,
		OpenBaoTransitMount:    "transit",
		OpenBaoKVSecretMount:   "secret",
		Neo4jBoltURIs:          []string{neoURI},
		Neo4jUsername:          "neo4j",
		Neo4jPassword:          neo4jPass,
		Neo4jMaxReplicationLag: 5 * time.Second,
		TemporalAddr:           temporalC.HostPort,
		TemporalNamespace:      "default",
		S3ObjectStoreDriver:    "s3",
		S3InternalEndpoint:     s3Endpoint,
		S3PublicEndpoint:       s3Endpoint,
		S3Region:               "eu-north-1",
		S3AccessKey:            s3AccessKey,
		S3SecretKey:            s3SecretKey,
		S3AttachmentsBucket:    "openmsp-attachments",
		S3AuditWORMBucket:      "openmsp-audit-worm",
	}

	cpState, err := server.NewStateWithConfig(ctx, server.StateConfig{
		Profile:              "k3d-dev",
		Domain:               "openmsp.local",
		TMFEnabled:           true,
		EdgeTokenAEADKey:     []byte("0123456789abcdef0123456789abcdef"),
		CapabilitySigningKey: []byte("fedcba9876543210fedcba9876543210"),
		EmailPepper:          []byte("k3d-dev-bootstrap-email-pepper-0123"),
		Drivers:              &drvCfg,
	})
	if err != nil {
		t.Fatalf("NewStateWithConfig: %v", err)
	}
	defer cpState.Close(ctx)
	cpState.AllowLoopbackWebhooksForTest = true

	stopLoops := cpState.StartBackgroundLoops(ctx, nil)
	defer stopLoops()

	cpCore := server.NewControlPlaneServer(cpState)
	cpSrv := httptest.NewServer(cpCore.Handler())
	defer cpSrv.Close()

	metricsSrv := httptest.NewServer(cpCore.MetricsHandler())
	defer metricsSrv.Close()

	internalWorkerSrv := httptest.NewUnstartedServer(server.NewInternalWorkerServer(cpState, cpCore).Handler())
	internalWorkerSrv.EnableHTTP2 = true
	internalWorkerSrv.TLS = cpState.SpiffeDev.ServerTLS
	internalWorkerSrv.StartTLS()
	defer internalWorkerSrv.Close()

	// Verify zero-touch /auth/config loaded oidc_client_id directly from PostgreSQL public.providers!
	authCfgResp, err := http.Get(cpSrv.URL + "/auth/config")
	if err != nil {
		t.Fatalf("GET /auth/config: %v", err)
	}
	authCfgRaw, _ := io.ReadAll(authCfgResp.Body)
	_ = authCfgResp.Body.Close()
	if !strings.Contains(string(authCfgRaw), "openmsp-web-pkce-v1@openmsp") {
		t.Fatalf("expected /auth/config to serve PostgreSQL-persisted oidc_web_client_id, got %s", string(authCfgRaw))
	}

	// Start real `@openmsp/worker-ts` over `:8443` SPIFFE mTLS 1.3
	workerSpiffeDir := filepath.Join(t.TempDir(), "worker-spiffe")
	_ = os.MkdirAll(workerSpiffeDir, 0o700)
	wCertPEM, wKeyPEM, wCAPEM, err := cpState.SpiffeDev.IssueInternalWorkerClientPEM("openmsp", "openmsp-worker-ts")
	if err != nil {
		t.Fatalf("IssueInternalWorkerClientPEM: %v", err)
	}
	wCertFile := filepath.Join(workerSpiffeDir, "tls.crt")
	wKeyFile := filepath.Join(workerSpiffeDir, "tls.key")
	wCAFile := filepath.Join(workerSpiffeDir, "ca.crt")
	_ = os.WriteFile(wCertFile, wCertPEM, 0o600)
	_ = os.WriteFile(wKeyFile, wKeyPEM, 0o600)
	_ = os.WriteFile(wCAFile, wCAPEM, 0o600)

	workerCmd := exec.CommandContext(ctx, "node", filepath.Join(rootDir, "workers", "worker-ts", "dist", "index.js"))
	workerCmd.Dir = filepath.Join(rootDir, "workers", "worker-ts")
	workerCmd.Env = append(
		os.Environ(),
		"OPENMSP_PROFILE=production-ha",
		"OPENMSP_CONTROL_PLANE_URL="+internalWorkerSrv.URL,
		"OPENMSP_CONTROL_PLANE_INTERNAL_URL="+internalWorkerSrv.URL,
		"OPENMSP_INTERNAL_TLS_CERT_FILE="+wCertFile,
		"OPENMSP_INTERNAL_TLS_KEY_FILE="+wKeyFile,
		"OPENMSP_INTERNAL_TLS_CA_FILE="+wCAFile,
		"OPENMSP_TEMPORAL_ADDR="+temporalC.HostPort,
		"OPENMSP_TEMPORAL_NAMESPACE=default",
		"OPENMSP_WORKER_HEALTH_PORT=0",
		"OPENMSP_ALLOW_LOOPBACK_FOR_LOCAL_TEST=true",
		"OPENMSP_LLM_API_URL=http://127.0.0.1:9",
		"OPENMSP_LLM_API_KEY=local-vllm-test-key",
		"OPENMSP_LLM_PROVIDER_ID=local_vllm",
		"OPENMSP_LLM_MODEL=qwen2.5-coder:32b",
		"OPENMSP_LLM_REGION=eu-north-1",
	)
	var workerLogs syncLogBuffer
	workerCmd.Stdout = &workerLogs
	workerCmd.Stderr = &workerLogs
	if err := workerCmd.Start(); err != nil {
		t.Fatalf("start @openmsp/worker-ts failed: %v", err)
	}
	t.Cleanup(func() {
		if workerCmd.Process != nil {
			_ = workerCmd.Process.Kill()
			_, _ = workerCmd.Process.Wait()
		}
	})

	waitReady("@openmsp/worker-ts startup", 35*time.Second, func() error {
		if strings.Contains(workerLogs.String(), "openmsp-worker-ts_started") {
			return nil
		}
		return fmt.Errorf("awaiting openmsp-worker-ts_started log")
	})

	astridOpt, astridTok := bearerOptWithToken(t, cpState, id.DemoActorAstridID, "msp_lead", "")
	partyClient := openmspv1connect.NewPartyServiceClient(http.DefaultClient, cpSrv.URL, astridOpt)
	opsClient := openmspv1connect.NewOperationsServiceClient(http.DefaultClient, cpSrv.URL, astridOpt)
	catClient := openmspv1connect.NewCatalogServiceClient(http.DefaultClient, cpSrv.URL, astridOpt)
	auditClient := openmspv1connect.NewAuditServiceClient(http.DefaultClient, cpSrv.URL, astridOpt)

	// =========================================================================
	// 4. Live SCIM 2.0 Provisioning & Instant SpiceDB + NATS KV Nonce Revocation
	// =========================================================================
	scimTokRes, err := partyClient.CreateScimToken(ctx, connect.NewRequest(&v1.CreateScimTokenRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		Description:    "Live E2E Okta SCIM",
	}))
	if err != nil {
		t.Fatalf("CreateScimToken: %v", err)
	}
	scimSecret := scimTokRes.Msg.PlaintextBearerToken

	scimReq := func(method, path, body string) (int, []byte) {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequestWithContext(ctx, method, cpSrv.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+scimSecret)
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

	uCode, uRaw := scimReq(http.MethodPost, "/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"okta-karen-1","userName":"karen.lunde@fjordbank.no","displayName":"Karen Lunde","active":true,"emails":[{"value":"karen.lunde@fjordbank.no","primary":true}]}`)
	if uCode != http.StatusCreated {
		t.Fatalf("live SCIM POST /Users expected 201, got %d: %s", uCode, string(uRaw))
	}
	var createdUser struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(uRaw, &createdUser)

	gCode, gRaw := scimReq(http.MethodPost, "/scim/v2/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"okta-grp-admins","displayName":"Fjord-SecOps-Admins","members":[{"value":"`+createdUser.ID+`"}]}`)
	if gCode != http.StatusCreated {
		t.Fatalf("live SCIM POST /Groups expected 201, got %d: %s", gCode, string(gRaw))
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
		SpicedbRelation: "client_admin",
	}))
	if err != nil {
		t.Fatalf("UpsertScimGroupRoleMapping: %v", err)
	}

	allowedBeforeDelete, _, cErr := cpState.Authz.CheckPermission(ctx, authz.CheckRequest{
		ResourceType: authz.TypeTenantOrg,
		ResourceID:   id.DemoTenantFjordBankID,
		Permission:   "manage_connectors",
		SubjectType:  authz.TypeUser,
		SubjectID:    createdUser.ID,
		Consistency:  authz.ConsistencyFullyConsistent,
		Now:          time.Now().UTC(),
	})
	if cErr != nil || !allowedBeforeDelete {
		t.Fatalf("expected Karen to hold live SpiceDB manage_connectors via SCIM client_admin group mapping, got allowed=%v err=%v", allowedBeforeDelete, cErr)
	}

	karenOpt, _ := bearerOptWithToken(t, cpState, createdUser.ID, "client_admin", id.DemoTenantFjordBankID)
	karenSync := openmspv1connect.NewSyncServiceClient(http.DefaultClient, cpSrv.URL, karenOpt)
	kBefore, err := karenSync.IssueBrowserCacheSessionKey(ctx, connect.NewRequest(&v1.IssueBrowserCacheSessionKeyRequest{
		BrowserDeviceFingerprint: "e2e-karen-tab",
	}))
	if err != nil {
		t.Fatalf("Karen IssueBrowserCacheSessionKey before offboarding: %v", err)
	}

	// Deprovision Karen via SCIM DELETE /scim/v2/Users/{id} -> revokes SpiceDB tuples & rotates NATS KV browser nonce!
	delCode, delRaw := scimReq(http.MethodDelete, "/scim/v2/Users/"+createdUser.ID, "")
	if delCode != http.StatusNoContent {
		t.Fatalf("live SCIM DELETE /Users expected 204, got %d: %s", delCode, string(delRaw))
	}

	allowedLive, _, _ := cpState.Authz.CheckPermission(ctx, authz.CheckRequest{
		ResourceType: authz.TypeTenantOrg,
		ResourceID:   id.DemoTenantFjordBankID,
		Permission:   "manage_connectors",
		SubjectType:  authz.TypeUser,
		SubjectID:    createdUser.ID,
		Consistency:  authz.ConsistencyFullyConsistent,
		Now:          time.Now().UTC(),
	})
	if allowedLive {
		t.Fatalf("live SpiceDB manage_connectors tuple still active after SCIM DELETE!")
	}
	kAfter, err := karenSync.IssueBrowserCacheSessionKey(ctx, connect.NewRequest(&v1.IssueBrowserCacheSessionKeyRequest{
		BrowserDeviceFingerprint: "e2e-karen-tab",
	}))
	if err != nil {
		t.Fatalf("IssueBrowserCacheSessionKey after SCIM DELETE: %v", err)
	}
	if bytes.Equal(kBefore.Msg.Aes256GcmKeyMaterial, kAfter.Msg.Aes256GcmKeyMaterial) {
		t.Fatalf("expected live NATS KV browser cache nonce rotation on SCIM DELETE!")
	}

	// =========================================================================
	// 5. Live Temporal `onCallEscalationWorkflow` Durable Timer -> Step 2 Advance
	//    Over `:8443` SPIFFE mTLS -> Signal `openmsp.oncall.ack` Completion!
	// =========================================================================
	type delivery struct {
		Page      string `json:"page_id"`
		Step      int32  `json:"current_step"`
		Responder string `json:"current_responder_pseudonym_id"`
	}
	var pagerMu sync.Mutex
	delivered := make(map[delivery]bool)
	pagerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event struct {
			Data delivery `json:"data"`
		}
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Errorf("invalid page notification: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pagerMu.Lock()
		delivered[event.Data] = true
		pagerMu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer pagerSrv.Close()

	teamRes, err := partyClient.UpsertTeam(ctx, connect.NewRequest(&v1.UpsertTeamRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		Slug:           "live-temporal-oncall",
		DisplayName:    "Live Temporal On-Call SRE",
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

	schedRes, err := opsClient.UpsertOnCallSchedule(ctx, connect.NewRequest(&v1.UpsertOnCallScheduleRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamID,
		Name:           "Live Temporal Primary Schedule",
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

	// Start the two-second timer only after the first delivery.
	polRes, err := opsClient.UpsertEscalationPolicy(ctx, connect.NewRequest(&v1.UpsertEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		TeamId:         teamID,
		Name:           "Fast 2s Live Temporal Escalation",
		Steps: []*v1.EscalationStep{
			{StepNumber: 1, DelaySeconds: 0, TargetKind: "schedule", TargetId: schedRes.Msg.Schedule.Id},
			{StepNumber: 2, DelaySeconds: 2, TargetKind: "team_lead", TargetId: teamID},
		},
		RepeatCycles:           1,
		AutoTriggerMaxPriority: 0,
	}))
	if err != nil {
		t.Fatalf("UpsertEscalationPolicy: %v", err)
	}

	trigRes, err := opsClient.TriggerIncidentPage(ctx, connect.NewRequest(&v1.TriggerIncidentPageRequest{
		IdempotencyKey: id.NewV7(), ExpectedTeamVersion: 1, ExpectedPolicyVersion: polRes.Msg.Policy.Version,
		TenantId:           id.DemoTenantFjordBankID,
		EscalationPolicyId: polRes.Msg.Policy.Id,
		Summary:            "Live Temporal Durable Escalation Verification",
		TriggerReason:      "e2e_temporal_timer_test",
	}))
	if err != nil {
		t.Fatalf("TriggerIncidentPage: %v", err)
	}
	pageID := trigRes.Msg.Page.Id

	// PostgreSQL commits the new step before the webhook attempt. Wait for
	// both receipts, so two deliveries of the same step cannot pass the test.
	waitReady("Temporal escalation and delivery to both responders", 20*time.Second, func() error {
		listed, lErr := opsClient.ListIncidentPages(ctx, connect.NewRequest(&v1.ListIncidentPagesRequest{
			TenantId: id.DemoTenantFjordBankID,
		}))
		if lErr != nil {
			return lErr
		}
		for _, p := range listed.Msg.Pages {
			if p.Id == pageID {
				if p.CurrentStep != 2 || p.CurrentResponderPseudonymId != id.DemoActorErikID || p.DeliveryStatus != "DELIVERED" {
					return fmt.Errorf("page at step=%d responder=%s delivery=%s", p.CurrentStep, p.CurrentResponderPseudonymId, p.DeliveryStatus)
				}
				pagerMu.Lock()
				defer pagerMu.Unlock()
				for _, expected := range []delivery{{pageID, 1, id.DemoActorAstridID}, {pageID, 2, id.DemoActorErikID}} {
					if !delivered[expected] {
						return fmt.Errorf("missing webhook for %+v, received %v", expected, delivered)
					}
				}
				return nil
			}
		}
		return fmt.Errorf("page %s not found", pageID)
	})

	// B27 (active): Deleting escalation policy while active TRIGGERED page exists MUST fail closed and keep page active!
	if _, delActiveErr := opsClient.DeleteEscalationPolicy(ctx, connect.NewRequest(&v1.DeleteEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(), ExpectedVersion: polRes.Msg.Policy.Version,
		TenantId: id.DemoTenantFjordBankID,
		PolicyId: polRes.Msg.Policy.Id,
	})); connect.CodeOf(delActiveErr) != connect.CodeFailedPrecondition {
		t.Fatalf("B27: expected CodeFailedPrecondition deleting policy with active page in live PG17, got %v", delActiveErr)
	}

	// Acknowledge & resolve -> signals `openmsp.oncall.ack` to complete Temporal workflow!
	ackRes, err := opsClient.AcknowledgeIncidentPage(ctx, connect.NewRequest(&v1.AcknowledgeIncidentPageRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		PageId:         pageID,
		Resolve:        true,
		Note:           "Resolved in live Temporal E2E",
	}))
	if err != nil || ackRes.Msg.Page.Status != "RESOLVED" {
		t.Fatalf("AcknowledgeIncidentPage(resolve): err=%v page=%+v", err, ackRes.Msg.GetPage())
	}

	// B33 (live PG17): A failed child ticket CAS write with AutoResolvePagesActorID MUST roll back and keep its active page TRIGGERED!
	b33WI, err := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantFjordBankID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "B33 Live PG17 Child Ticket",
		Priority: 2,
	}))
	if err != nil {
		t.Fatalf("B33 CreateWorkItem: %v", err)
	}
	b33PageRes, err := opsClient.TriggerIncidentPage(ctx, connect.NewRequest(&v1.TriggerIncidentPageRequest{
		IdempotencyKey: id.NewV7(), ExpectedTeamVersion: 1, ExpectedPolicyVersion: polRes.Msg.Policy.Version,
		TenantId:           id.DemoTenantFjordBankID,
		EscalationPolicyId: polRes.Msg.Policy.Id,
		WorkItemId:         b33WI.Msg.WorkItem.Id,
		Summary:            "B33 Active Page Must Survive Failed Child CAS",
	}))
	if err != nil {
		t.Fatalf("B33 TriggerIncidentPage: %v", err)
	}
	b33Sess := postgres.SessionContext{
		ScopeMode:           "platform_admin",
		ActorPseudonymID:    id.DemoActorAstridID,
		ProviderID:          id.DemoProviderNordicCloudID,
		AuthorizedTenantIDs: []string{id.DemoTenantFjordBankID},
		WriteTenantID:       id.DemoTenantFjordBankID,
	}
	b33StaleWI := b33WI.Msg.WorkItem
	b33StaleWI.LifecycleState = "RESOLVED"
	if _, _, _, casErr := cpState.PGStore.UpdateWorkItemCAS(ctx, b33Sess, postgres.UpdateWorkItemCASInput{
		WorkItem:                b33StaleWI,
		ExpectedVersion:         99, // deliberate CAS conflict!
		AutoResolvePagesActorID: id.DemoActorAstridID,
	}); !errors.Is(casErr, postgres.ErrVersionConflict) {
		t.Fatalf("B33: expected ErrVersionConflict on stale UpdateWorkItemCAS, got %v", casErr)
	}
	b33Pages, err := opsClient.ListIncidentPages(ctx, connect.NewRequest(&v1.ListIncidentPagesRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	if err != nil {
		t.Fatalf("B33 ListIncidentPages: %v", err)
	}
	b33StillActive := false
	for _, p := range b33Pages.Msg.Pages {
		if p.Id == b33PageRes.Msg.Page.Id && p.Status == "TRIGGERED" {
			b33StillActive = true
		}
	}
	if !b33StillActive {
		t.Fatalf("B33 VIOLATION: failed child CAS closed active incident page %s!", b33PageRes.Msg.Page.Id)
	}
	if _, err := opsClient.AcknowledgeIncidentPage(ctx, connect.NewRequest(&v1.AcknowledgeIncidentPageRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       id.DemoTenantFjordBankID,
		PageId:         b33PageRes.Msg.Page.Id,
		Resolve:        true,
		Note:           "Cleanup after B33 check",
	})); err != nil {
		t.Fatalf("B33 cleanup resolve page: %v", err)
	}

	// B27 (historical): Deleting policy once all pages are RESOLVED soft-archives it and preserves resolved pages!
	if _, delHistErr := opsClient.DeleteEscalationPolicy(ctx, connect.NewRequest(&v1.DeleteEscalationPolicyRequest{
		IdempotencyKey: id.NewV7(), ExpectedVersion: polRes.Msg.Policy.Version,
		TenantId: id.DemoTenantFjordBankID,
		PolicyId: polRes.Msg.Policy.Id,
	})); delHistErr != nil {
		t.Fatalf("B27: expected DeleteEscalationPolicy to soft-archive cleanly once pages resolved, got %v", delHistErr)
	}
	histPagesAfterDel, err := opsClient.ListIncidentPages(ctx, connect.NewRequest(&v1.ListIncidentPagesRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	if err != nil {
		t.Fatalf("B27 ListIncidentPages after policy delete: %v", err)
	}
	foundResolvedPage := false
	for _, p := range histPagesAfterDel.Msg.Pages {
		if p.Id == pageID && p.Status == "RESOLVED" {
			foundResolvedPage = true
			break
		}
	}
	if !foundResolvedPage {
		t.Fatalf("B27 VIOLATION: resolved page %s disappeared after DeleteEscalationPolicy!", pageID)
	}

	// =========================================================================
	// 6. Live OpenBao-Signed `TMF635` Usage Statement (`B24` Temporal Invariance),
	//    GitOps Drift Lock (`B07`/`B23`), S3 WORM Merkle Seal & `:9090/metrics` (`D15`)
	// =========================================================================
	usgReq, _ := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		cpSrv.URL+"/tmf-api/usageManagement/v5/usage",
		strings.NewReader(`{"tenantId":"`+id.DemoTenantFjordBankID+`","billingPeriod":"2026-12"}`),
	)
	usgReq.Header.Set("Authorization", "Bearer "+astridTok)
	usgReq.Header.Set("Content-Type", "application/json")
	usgReq.Header.Set("Idempotency-Key", "live-usage-2026-12")
	usgResp, err := http.DefaultClient.Do(usgReq)
	if err != nil {
		t.Fatalf("POST /tmf-api/usageManagement/v5/usage: %v", err)
	}
	usgRaw, _ := io.ReadAll(usgResp.Body)
	_ = usgResp.Body.Close()
	if usgResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 from live TMF635 POST, got %d: %s", usgResp.StatusCode, string(usgRaw))
	}
	var usgDoc struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(usgRaw, &usgDoc)

	// Cryptographically verify OpenBao Transit HMAC (`vault:v1:...`) on persisted TMF635 statement!
	verUsg, err := catClient.VerifyUsageStatementSignature(ctx, connect.NewRequest(&v1.VerifyUsageStatementSignatureRequest{
		TenantId:    id.DemoTenantFjordBankID,
		StatementId: usgDoc.ID,
	}))
	if err != nil || !verUsg.Msg.SignatureValid || !verUsg.Msg.JcsDigestValid || !strings.HasPrefix(verUsg.Msg.Statement.OpenbaoTransitHmac, "vault:") {
		t.Fatalf("expected live OpenBao Transit HMAC verification on TMF635 statement, got err=%v msg=%+v", err, verUsg.Msg)
	}

	// B24 (live PG17): Post-period resource rename MUST leave earlier billing month invariant,
	// and regenerating requires AllowNewRevision=true creating immutable Revision 2!
	topoClient := openmspv1connect.NewTopologyServiceClient(http.DefaultClient, cpSrv.URL, astridOpt)
	b24TenantRes, err := partyClient.CreateTenant(ctx, connect.NewRequest(&v1.CreateTenantRequest{
		Slug:        "m5-b24-metering-corp",
		DisplayName: "M5 B24 Metering Corp",
	}))
	if err != nil {
		t.Fatalf("B24 CreateTenant: %v", err)
	}
	b24TID := b24TenantRes.Msg.Tenant.Id
	if _, err := topoClient.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       b24TID,
		Assertions: []*v1.GraphAssertionInput{
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:k8s:m5b24:deploy/ledger-orig",
				SubjectSubtype: "Deployment",
				AttributesJson: `{"display_name":"ledger-orig"}`,
			},
		},
	})); err != nil {
		t.Fatalf("B24 IngestAssertions(orig): %v", err)
	}
	// Backdate first_observed_at in PostgreSQL 17 `resource_presence_intervals` to `2026-01-10` so `2026-01` sees 1 resource.
	b24SuperConn, err := pgx.Connect(ctx, pgSuperDSN)
	if err != nil {
		t.Fatalf("B24 connect super: %v", err)
	}
	if _, err := b24SuperConn.Exec(ctx, `
		UPDATE public.resource_presence_intervals
		   SET first_observed_at = '2026-01-10T00:00:00Z'::TIMESTAMPTZ
		 WHERE tenant_id = $1::UUID AND canonical_uri = 'sid:resource:k8s:m5b24:deploy/ledger-orig'
	`, b24TID); err != nil {
		_ = b24SuperConn.Close(ctx)
		t.Fatalf("B24 backdate presence interval: %v", err)
	}
	_ = b24SuperConn.Close(ctx)

	b24Rev1, err := catClient.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		IdempotencyKey: "m5-b24-2026-01-r1",
		TenantId:       b24TID,
		BillingPeriod:  "2026-01",
	}))
	if err != nil || b24Rev1.Msg.Statement.DiscoveredSidResourcesCount != 1 || b24Rev1.Msg.Statement.StatementRevision != 1 {
		t.Fatalf("B24 rev1 expected resources=1 rev=1, got err=%v stmt=%+v", err, b24Rev1.Msg.GetStatement())
	}
	// Post-period rename in current month (retire old URI + upsert renamed URI)
	if _, err := topoClient.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       b24TID,
		Assertions: []*v1.GraphAssertionInput{
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:k8s:m5b24:deploy/ledger-orig",
				SubjectSubtype: "Deployment",
			},
			{
				AssertionKind:  v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:   v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:     "sid:resource:k8s:m5b24:deploy/ledger-renamed",
				SubjectSubtype: "Deployment",
				AttributesJson: `{"display_name":"ledger-renamed"}`,
			},
		},
	})); err != nil {
		t.Fatalf("B24 post-period rename: %v", err)
	}
	if _, dupErr := catClient.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		IdempotencyKey:   "m5-b24-2026-01-no-rev",
		TenantId:         b24TID,
		BillingPeriod:    "2026-01",
		AllowNewRevision: false,
	})); connect.CodeOf(dupErr) != connect.CodeAlreadyExists {
		t.Fatalf("B24: expected CodeAlreadyExists when AllowNewRevision=false, got %v", dupErr)
	}
	b24Rev2, err := catClient.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		IdempotencyKey:   "m5-b24-2026-01-r2",
		TenantId:         b24TID,
		BillingPeriod:    "2026-01",
		AllowNewRevision: true,
	}))
	if err != nil || b24Rev2.Msg.Statement.StatementRevision != 2 || b24Rev2.Msg.Statement.Id == b24Rev1.Msg.Statement.Id || b24Rev2.Msg.Statement.DiscoveredSidResourcesCount != 1 {
		t.Fatalf("B24 VIOLATION: post-period rename changed 2026-01 billing count or failed revisioning! err=%v rev2=%+v", err, b24Rev2.Msg.GetStatement())
	}

	// MSP-only TMF635 enforcement + compliance_auditor RLS read/verify in live PostgreSQL 17 (`M5-P0-10`, `M5-P1-09`)
	henrikOpt, _ := bearerOptWithToken(t, cpState, id.DemoActorHenrikID, "client_admin", id.DemoTenantFjordBankID)
	henrikCat := openmspv1connect.NewCatalogServiceClient(http.DefaultClient, cpSrv.URL, henrikOpt)
	if _, clientGenErr := henrikCat.GenerateTenantUsageStatement(ctx, connect.NewRequest(&v1.GenerateTenantUsageStatementRequest{
		TenantId:      id.DemoTenantFjordBankID,
		BillingPeriod: "2026-12",
	})); connect.CodeOf(clientGenErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied when client_admin calls GenerateTenantUsageStatement on live Postgres, got %v", clientGenErr)
	}

	auditorOpt, _ := bearerOptWithToken(t, cpState, id.DemoActorAuditorID, "compliance_auditor", "")
	auditorCat := openmspv1connect.NewCatalogServiceClient(http.DefaultClient, cpSrv.URL, auditorOpt)
	audList, err := auditorCat.ListTenantUsageStatements(ctx, connect.NewRequest(&v1.ListTenantUsageStatementsRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	if err != nil || len(audList.Msg.Statements) == 0 {
		t.Fatalf("expected compliance_auditor to list TMF635 statements under live Postgres RLS, got err=%v count=%d", err, len(audList.Msg.GetStatements()))
	}
	audVer, err := auditorCat.VerifyUsageStatementSignature(ctx, connect.NewRequest(&v1.VerifyUsageStatementSignatureRequest{
		TenantId:    id.DemoTenantFjordBankID,
		StatementId: usgDoc.ID,
	}))
	if err != nil || !audVer.Msg.SignatureValid || !audVer.Msg.JcsDigestValid {
		t.Fatalf("expected compliance_auditor VerifyUsageStatementSignature to pass under live Postgres RLS, got err=%v msg=%+v", err, audVer.Msg)
	}

	// GitOps Blueprint apply + immutable minor_version bump (0 -> 1 preserving v1.0 for B07/B23) + cross-major drift lock in PostgreSQL 17!
	tmpYAML := filepath.Join(t.TempDir(), "live-gitops-bp.yaml")
	_ = os.WriteFile(tmpYAML, []byte(`
key: k8s.pg_bouncer_pool
major_version: 1
minor_version: 0
kind: CATALOG_SPEC
status: PUBLISHED
title: Managed PgBouncer Pooler
json_schema:
  type: object
  required: [max_client_conn]
  properties:
    max_client_conn:
      type: integer
      minimum: 50
      maximum: 2000
cel_rules:
  transition_guard_expr: "true"
`), 0o644)
	spec, err := cli.LoadBlueprintManifest(ctx, tmpYAML)
	if err != nil {
		t.Fatalf("cli.LoadBlueprintManifest: %v", err)
	}
	applyReq, _ := cli.ToApplyBlueprintRequest(spec, true, "")
	bpV10, err := catClient.ApplyBlueprint(ctx, connect.NewRequest(applyReq))
	if err != nil {
		t.Fatalf("ApplyBlueprint(gitops v1.0): %v", err)
	}

	_ = os.WriteFile(tmpYAML, []byte(`
key: k8s.pg_bouncer_pool
major_version: 1
minor_version: 1
kind: CATALOG_SPEC
status: PUBLISHED
title: Managed PgBouncer Pooler v1.1
json_schema:
  type: object
  required: [max_client_conn]
  properties:
    max_client_conn:
      type: integer
      minimum: 50
      maximum: 2000
cel_rules:
  transition_guard_expr: "true"
`), 0o644)
	specV11, err := cli.LoadBlueprintManifest(ctx, tmpYAML)
	if err != nil {
		t.Fatalf("cli.LoadBlueprintManifest(v1.1): %v", err)
	}
	applyReqV11, _ := cli.ToApplyBlueprintRequest(specV11, true, "")
	bpV11, err := catClient.ApplyBlueprint(ctx, connect.NewRequest(applyReqV11))
	if err != nil {
		t.Fatalf("ApplyBlueprint(gitops v1.1 immutable minor publish in Postgres): %v", err)
	}
	if bpV11.Msg.Blueprint.Id == bpV10.Msg.Blueprint.Id || bpV11.Msg.Blueprint.MinorVersion != 1 {
		t.Fatalf("B07/B23: expected Postgres ApplyBlueprint v1.1 to create distinct immutable minor revision (v1.0=%s), got %+v", bpV10.Msg.Blueprint.Id, bpV11.Msg.Blueprint)
	}
	gotV10Still, err := catClient.GetBlueprint(ctx, connect.NewRequest(&v1.GetBlueprintRequest{
		BlueprintId: bpV10.Msg.Blueprint.Id,
	}))
	if err != nil || gotV10Still.Msg.Blueprint.MinorVersion != 0 || gotV10Still.Msg.Blueprint.Title != "Managed PgBouncer Pooler" {
		t.Fatalf("B07/B23: expected immutable v1.0 blueprint row preserved after publishing v1.1, got err=%v bp=%+v", err, gotV10Still.Msg.GetBlueprint())
	}

	_, driftErr := catClient.ApplyBlueprint(ctx, connect.NewRequest(&v1.ApplyBlueprintRequest{
		Key:          "k8s.pg_bouncer_pool",
		MajorVersion: 1,
		MinorVersion: 2,
		Title:        "Unmanaged Ad-hoc Edit",
		JsonSchema:   spec.JSONSchema,
	}))
	if connect.CodeOf(driftErr) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition on unmanaged edit of GitOps blueprint in PostgreSQL, got %v", driftErr)
	}
	_, shadowV2Err := catClient.ApplyBlueprint(ctx, connect.NewRequest(&v1.ApplyBlueprintRequest{
		Key:          "k8s.pg_bouncer_pool",
		MajorVersion: 2,
		MinorVersion: 0,
		Title:        "Unlocked v2 Shadow Attempt",
		JsonSchema:   spec.JSONSchema,
	}))
	if connect.CodeOf(shadowV2Err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition on unlocked major_version=2 shadowing locked v1 blueprint in PostgreSQL, got %v", shadowV2Err)
	}

	// Seal S3 Object Lock WORM Merkle Anchor in SeaweedFS & verify intact audit chain!
	if _, err := auditClient.SealMerkleAnchor(ctx, connect.NewRequest(&v1.SealMerkleAnchorRequest{
		TenantId:        id.DemoTenantFjordBankID,
		MaxBatchEntries: 512,
	})); err != nil {
		t.Fatalf("SealMerkleAnchor: %v", err)
	}
	chainRes, err := auditClient.VerifyAuditChain(ctx, connect.NewRequest(&v1.VerifyAuditChainRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	if err != nil || !chainRes.Msg.ChainIntact || !chainRes.Msg.OpenbaoHmacsVerified || !chainRes.Msg.WormAnchorsVerified {
		t.Fatalf("VerifyAuditChain failed on live v1.0.1 stack: err=%v msg=%+v", err, chainRes.Msg)
	}

	// D15: Verify isolated `:9090/metrics` exposes zero-PII Prometheus metrics AND nonzero live PG17 fleet gauges as `openmsp_app`!
	mResp, err := http.Get(metricsSrv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET :9090/metrics: %v", err)
	}
	mRaw, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mBody := string(mRaw)
	if !strings.Contains(mBody, "openmsp_rpc_requests_total") || strings.Contains(mBody, "karen.lunde@") {
		t.Fatalf("unexpected :9090/metrics payload:\n%s", mBody)
	}
	if !strings.Contains(mBody, "openmsp_metrics_scrape_ok 1\n") || !strings.Contains(mBody, "openmsp_metrics_scrape_errors_total 0\n") {
		t.Fatalf("D15: expected healthy live PG17 metrics scrape_ok=1 and scrape_errors_total=0, got:\n%s", mBody)
	}
	for _, gaugeName := range []string{"openmsp_tenants_total", "openmsp_work_items_total", "openmsp_alarms_total"} {
		re := regexp.MustCompile(`(?m)^` + gaugeName + `\s+([0-9]+(?:\.[0-9]+)?)$`)
		match := re.FindStringSubmatch(mBody)
		if len(match) != 2 {
			t.Fatalf("D15: missing gauge %s on :9090/metrics:\n%s", gaugeName, mBody)
		}
		val, pErr := strconv.ParseFloat(match[1], 64)
		if pErr != nil || val <= 0 {
			t.Fatalf("D15: expected nonzero gauge %s on live PG17 stack, got %q (err=%v)", gaugeName, match[1], pErr)
		}
	}
}
