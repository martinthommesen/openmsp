package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"google.golang.org/protobuf/proto"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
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
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/rag"
	"github.com/martinthommesen/openmsp/internal/server"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
	"github.com/nats-io/nats.go"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	commonpb "go.temporal.io/api/common/v1"
	enumspb "go.temporal.io/api/enums/v1"
	temporalclient "go.temporal.io/sdk/client"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startContainerWithEntrypoint(
	t *testing.T,
	name, containerPort, entrypoint, image string,
	env []string,
	cmdArgs []string,
) ephemeralContainer {
	t.Helper()
	_ = exec.Command("docker", "rm", "-f", name).Run()

	args := []string{"run", "-d", "--name", name, "-p", "127.0.0.1::" + containerPort}
	if entrypoint != "" {
		args = append(args, "--entrypoint", entrypoint)
	}
	for _, e := range env {
		args = append(args, "-e", e)
	}
	args = append(args, image)
	args = append(args, cmdArgs...)

	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run %s (%s) failed: %v\n%s", name, image, err, string(out))
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", name).Run()
	})

	portOut, err := exec.Command("docker", "port", name, containerPort+"/tcp").CombinedOutput()
	if err != nil {
		t.Fatalf("docker port %s failed: %v\n%s", name, err, string(portOut))
	}
	var hostAddr string
	for _, line := range strings.Split(strings.TrimSpace(string(portOut)), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "127.0.0.1:") {
			hostAddr = trimmed
			break
		}
	}
	if hostAddr == "" {
		t.Fatalf("could not parse mapped 127.0.0.1 port for %s from %q", name, string(portOut))
	}
	return ephemeralContainer{Name: name, HostPort: hostAddr}
}

func repoRootDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func TestLiveMilestone3TemporalEdgeAndHybridRagStack(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live Milestone 3 multi-container + Temporal + Edge Worker E2E suite in -short mode")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("Docker daemon unavailable: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	rootDir := repoRootDir(t)
	runTag := id.NewV7()[:8]
	const (
		pgSuperPass  = "openmsp-m3-pg-super"
		pgAppPass    = "openmsp-m3-pg-app"
		pgWALPass    = "openmsp-m3-pg-wal"
		baoRootToken = "openmsp-m3-openbao-root"
		spicePSK     = "openmsp-m3-spicedb-psk-v3"
		neo4jPass    = "openmsp-m3-neo4j-secret"
	)

	// =========================================================================
	// 1. Boot All 6 Real Backing Containers in Parallel (PostgreSQL 17 + pgvector,
	//    NATS JetStream, SpiceDB, OpenBao, Neo4j, and Temporal Server!)
	// =========================================================================
	var (
		pgC, natsC, spiceC, baoC, neoC, temporalC ephemeralContainer
		bootWG                                    sync.WaitGroup
	)
	bootWG.Add(6)
	go func() {
		defer bootWG.Done()
		pgC = startContainer(
			t,
			"openmsp-m3-pg-"+runTag,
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
		natsC = startContainer(t, "openmsp-m3-nats-"+runTag, "4222", "nats:2.10.24-alpine", nil, []string{"-js"})
	}()
	go func() {
		defer bootWG.Done()
		spiceC = startContainer(
			t,
			"openmsp-m3-spicedb-"+runTag,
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
			"openmsp-m3-openbao-"+runTag,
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
			"openmsp-m3-neo4j-"+runTag,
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
		temporalC = startContainerWithEntrypoint(
			t,
			"openmsp-m3-temporal-"+runTag,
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
		resp.Body.Close()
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
	// 2. Mock Upstream Servers: BAAI/bge-m3 1024d Embeddings, @effect/ai vLLM,
	//    ArgoCD GitOps API, and TMF /hub CloudEvents Webhook Receiver
	// =========================================================================
	var (
		upstreamMu         sync.Mutex
		embeddedTexts      []string
		llmPromptsReceived []string
		argoRevisionByApp  = map[string]string{
			"bergen-checkout": "a81f2c9",
			"fjord-payments":  "a81f2c9",
		}
		argoAuthHeaders   = map[string]string{}
		webhookDeliveries []struct {
			Timestamp string
			Signature string
			Body      string
		}
		failWebhookMode bool
	)

	mockEmbedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Input any `json:"input"`
		}
		_ = json.Unmarshal(body, &req)
		var text string
		switch v := req.Input.(type) {
		case string:
			text = v
		case []any:
			if len(v) > 0 {
				text, _ = v[0].(string)
			}
		}
		upstreamMu.Lock()
		embeddedTexts = append(embeddedTexts, text)
		upstreamMu.Unlock()

		vec := rag.DeterministicSemanticEmbed1024(text)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"index": 0, "embedding": vec},
			},
		})
	}))
	defer mockEmbedSrv.Close()

	mockVllmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		promptBody := string(bodyBytes)
		upstreamMu.Lock()
		llmPromptsReceived = append(llmPromptsReceived, promptBody)
		upstreamMu.Unlock()

		appName := "fjord-payments"
		targetURI := "sid:resource:k8s:fjord:payments/deploy/payments-api"
		if strings.Contains(promptBody, "sid:resource:k8s:bergen:grid/deploy/grid-controller") {
			appName = "bergen-checkout"
			targetURI = "sid:resource:k8s:bergen:grid/deploy/grid-controller"
		}

		structured := map[string]any{
			"rootCauseMarkdown": fmt.Sprintf("Correlated alarm on `%s` with ArgoCD sync `a81f2c9` and hybrid RRF runbook; rolling back `%s` to `7f3d901`.", targetURI, appName),
			"confidence":        0.96,
			"proposedMcpTool":   "argocd.rollbackToRevision",
			"proposedToolInputJson": fmt.Sprintf(
				`{"application":%q,"target_sid_uri":%q,"target_revision":"7f3d901","expected_current_revision":"a81f2c9"}`,
				appName,
				targetURI,
			),
		}
		structuredStr, _ := json.Marshal(structured)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":                 "resp_m3_live",
			"object":             "response",
			"created_at":         1700000000,
			"status":             "completed",
			"error":              nil,
			"incomplete_details": nil,
			"instructions":       nil,
			"max_output_tokens":  nil,
			"model":              "qwen2.5-coder:32b",
			"output": []map[string]any{
				{
					"type":   "message",
					"id":     "msg_m3_live",
					"status": "completed",
					"role":   "assistant",
					"content": []map[string]any{
						{
							"type":        "output_text",
							"text":        string(structuredStr),
							"annotations": []any{},
						},
					},
				},
			},
			"parallel_tool_calls":  true,
			"previous_response_id": nil,
			"reasoning":            map[string]any{"effort": nil, "summary": nil},
			"store":                false,
			"temperature":          0,
			"text":                 map[string]any{"format": map[string]any{"type": "text"}},
			"tool_choice":          "auto",
			"tools":                []any{},
			"top_p":                1,
			"truncation":           "disabled",
			"usage": map[string]any{
				"input_tokens":          128,
				"input_tokens_details":  map[string]any{"cached_tokens": 0},
				"output_tokens":         64,
				"output_tokens_details": map[string]any{"reasoning_tokens": 0},
				"total_tokens":          192,
			},
			"user":     nil,
			"metadata": map[string]any{},
		})
	}))
	defer mockVllmSrv.Close()

	mockArgoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/applications" {
			upstreamMu.Lock()
			argoAuthHeaders["__list__"] = r.Header.Get("Authorization")
			fjordRev := argoRevisionByApp["fjord-payments"]
			upstreamMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{
							"name":   "fjord-edge-discovered-app",
							"labels": map[string]string{"environment": "production"},
						},
						"status": map[string]any{
							"sync":   map[string]any{"status": "Synced", "revision": fjordRev},
							"health": map[string]any{"status": "Healthy"},
							"resources": []map[string]any{
								{
									"kind":      "Deployment",
									"namespace": "payments",
									"name":      "fjord-discovered-worker",
								},
							},
						},
					},
				},
			})
			return
		}

		path := strings.TrimPrefix(r.URL.Path, "/api/v1/applications/")
		parts := strings.Split(path, "/")
		appName := parts[0]

		upstreamMu.Lock()
		argoAuthHeaders[appName] = r.Header.Get("Authorization")
		currRev := argoRevisionByApp[appName]
		if currRev == "" {
			currRev = "a81f2c9"
		}
		upstreamMu.Unlock()

		cluster, namespace, workload := "fjord", "payments", "payments-api"
		if appName == "bergen-checkout" {
			cluster, namespace, workload = "bergen", "grid", "grid-controller"
		}
		reply := func() {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]string{"name": appName},
				"spec":     map[string]any{"destination": map[string]string{"name": cluster, "namespace": namespace}},
				"status": map[string]any{
					"resources":      []map[string]string{{"kind": "Deployment", "name": workload, "namespace": namespace}},
					"sync":           map[string]any{"status": "Synced", "revision": currRev},
					"health":         map[string]any{"status": "Healthy"},
					"operationState": map[string]any{"phase": "Succeeded"},
				},
			})
		}
		if r.Method == http.MethodGet && len(parts) == 1 {
			reply()
			return
		}
		if r.Method == http.MethodPost && len(parts) == 2 && parts[1] == "sync" {
			var syncReq struct {
				Revision string `json:"revision"`
			}
			_ = json.NewDecoder(r.Body).Decode(&syncReq)
			upstreamMu.Lock()
			if syncReq.Revision != "" {
				argoRevisionByApp[appName] = syncReq.Revision
				currRev = syncReq.Revision
			}
			upstreamMu.Unlock()
			reply()
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockArgoSrv.Close()

	mockWebhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamMu.Lock()
		shouldFail := failWebhookMode
		upstreamMu.Unlock()
		if shouldFail {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("simulated downstream outage"))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		upstreamMu.Lock()
		webhookDeliveries = append(webhookDeliveries, struct {
			Timestamp string
			Signature string
			Body      string
		}{
			Timestamp: r.Header.Get("X-OpenMSP-Delivery-Timestamp"),
			Signature: r.Header.Get("X-OpenMSP-Signature-256"),
			Body:      string(raw),
		})
		upstreamMu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer mockWebhookSrv.Close()

	// =========================================================================
	// 3. Bootstrap Schema 001..007 & Start Go Control Plane (:8080 + :8444 mTLS 1.3)
	// =========================================================================
	bootOpts := bootstrap.Options{
		Profile:              "k3d-dev",
		SeedDemo:             true,
		IAMMode:              "bundled-zitadel",
		PostgresBootstrapDSN: pgSuperDSN,
		PostgresAppDSN:       pgAppDSN,
		PostgresAppPassword:  pgAppPass,
		PostgresWALPassword:  pgWALPass,
		OpenBaoAddr:          baoAddr,
		OpenBaoToken:         baoRootToken,
		OpenBaoTransitMount:  "transit",
		SpiceDBAddr:          spiceC.HostPort,
		SpiceDBPSK:           spicePSK,
		SpiceDBInsecure:      true,
		NATSURL:              natsURL,
		Neo4jBoltURIs:        []string{neoURI},
		Neo4jUsername:        "neo4j",
		Neo4jPassword:        neo4jPass,
	}
	if _, err := bootstrap.Run(ctx, bootOpts); err != nil {
		t.Fatalf("bootstrap.Run failed: %v", err)
	}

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
		EmbeddingEndpoint:      mockEmbedSrv.URL,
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
		t.Fatalf("NewStateWithConfig failed: %v", err)
	}
	defer cpState.Close(ctx)
	cpState.AllowLoopbackWebhooksForTest = true

	stopLoops := cpState.StartBackgroundLoops(ctx, nil)
	defer stopLoops()

	cpCore := server.NewControlPlaneServer(cpState)
	cpSrv := httptest.NewServer(cpCore.Handler())
	defer cpSrv.Close()

	internalWorkerSrv := httptest.NewUnstartedServer(server.NewInternalWorkerServer(cpState, cpCore).Handler())
	internalWorkerSrv.EnableHTTP2 = true
	internalWorkerSrv.TLS = cpState.SpiffeDev.ServerTLS
	internalWorkerSrv.StartTLS()
	defer internalWorkerSrv.Close()

	edgeGw := server.NewEdgeGatewayServer(cpState)
	edgeSrv := httptest.NewUnstartedServer(edgeGw.Handler())
	edgeSrv.EnableHTTP2 = true
	edgeSrv.TLS = cpState.SpiffeDev.ServerTLS
	edgeSrv.StartTLS()
	defer edgeSrv.Close()

	// Wait for Neo4j projector to catch up to seeded assertions
	expectedGraphSeq, _, _ := cpState.StreamBus.GraphAssertionWatermark(ctx)
	waitReady("Neo4j projector catchup", 20*time.Second, func() error {
		seq, _, wErr := cpState.Neo4j.Pods[0].Watermark(ctx)
		if wErr != nil {
			return wErr
		}
		if seq < expectedGraphSeq {
			return fmt.Errorf("seq %d < %d", seq, expectedGraphSeq)
		}
		return nil
	})

	// =========================================================================
	// 4. Spawn Real `@openmsp/worker-ts` (over `:8443` SPIFFE mTLS 1.3!) and
	//    Customer-VPC SPIFFE mTLS `@openmsp/edge-worker` (over `:8444` mTLS 1.3!)
	// =========================================================================
	astridOpt, astridTok := bearerOptWithToken(t, cpState, id.DemoActorAstridID, "msp_lead", "")
	_, erikOperatorTok := bearerOptWithToken(t, cpState, id.DemoActorErikID, "msp_operator", "")
	henrikAdminOpt := bearerOpt(t, cpState, id.DemoActorHenrikID, "client_approver", id.DemoTenantFjordBankID)
	_, auditorTok := bearerOptWithToken(t, cpState, id.DemoActorAuditorID, "compliance_auditor", "")
	_, itStaffTok := bearerOptWithToken(t, cpState, id.NewV7(), "client_it_staff", id.DemoTenantBergenEnergyID)

	// M3H-Q1 / C-01 Proof: Human `msp_operator` MUST be rejected 403 Forbidden on `/internal/v1/*`!
	humanInternalReq, _ := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		cpSrv.URL+"/internal/v1/kms/temporal-dek/wrap",
		strings.NewReader(fmt.Sprintf(`{"tenant_id":%q,"dek_base64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`, id.DemoTenantFjordBankID)),
	)
	humanInternalReq.Header.Set("Authorization", "Bearer "+erikOperatorTok)
	humanInternalReq.Header.Set("Content-Type", "application/json")
	humanInternalRes, err := cpSrv.Client().Do(humanInternalReq)
	if err != nil {
		t.Fatalf("human operator /internal/v1/kms/temporal-dek/wrap probe failed: %v", err)
	}
	_ = humanInternalRes.Body.Close()
	if humanInternalRes.StatusCode != http.StatusForbidden {
		t.Fatalf("C-01 VIOLATION! Expected 403 Forbidden when human msp_operator calls /internal/v1/*, got %d", humanInternalRes.StatusCode)
	}

	// Provision single-URI SAN SPIFFE SVID (`spiffe://openmsp.local/ns/openmsp/sa/openmsp-worker-ts`) for `@openmsp/worker-ts`
	workerSpiffeDir := filepath.Join(t.TempDir(), "worker-spiffe")
	if err := os.MkdirAll(workerSpiffeDir, 0o700); err != nil {
		t.Fatalf("mkdir workerSpiffeDir: %v", err)
	}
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
		"OPENMSP_LLM_API_URL="+mockVllmSrv.URL,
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

	waitReady("@openmsp/worker-ts Temporal task-queue registration (:8443 SPIFFE mTLS + pre-bundled V8)", 35*time.Second, func() error {
		logs := workerLogs.String()
		if strings.Contains(logs, "openmsp-worker-ts_started") {
			if !strings.Contains(logs, `"internalSpiffeMtlsEnabled":true`) || !strings.Contains(logs, `"prebundledWorkflowIsolate":true`) {
				t.Fatalf("expected worker-ts to run with internalSpiffeMtlsEnabled=true and prebundledWorkflowIsolate=true, got logs: %s", logs)
			}
			return nil
		}
		return fmt.Errorf("waiting for worker-ts startup (logs so far: %s)", logs)
	})

	// Provision X.509 SPIFFE SVID PEMs & local projected secret directory for `@openmsp/edge-worker`
	edgeTmpDir := t.TempDir()
	spiffeDir := filepath.Join(edgeTmpDir, "spiffe")
	projSecDir := filepath.Join(edgeTmpDir, "projected", "argocd-fjord-edge")
	projMeshDir := filepath.Join(edgeTmpDir, "projected", "argocd-prod-mesh")
	if err := os.MkdirAll(spiffeDir, 0o700); err != nil {
		t.Fatalf("mkdir spiffeDir: %v", err)
	}
	if err := os.MkdirAll(projSecDir, 0o700); err != nil {
		t.Fatalf("mkdir projSecDir: %v", err)
	}
	if err := os.MkdirAll(projMeshDir, 0o700); err != nil {
		t.Fatalf("mkdir projMeshDir: %v", err)
	}
	certPEM, keyPEM, caPEM, err := cpState.SpiffeDev.IssueEdgeWorkerClientPEM(id.DemoTenantFjordBankID, "no-oslo-dc1")
	if err != nil {
		t.Fatalf("IssueEdgeWorkerClientPEM: %v", err)
	}
	certFile := filepath.Join(spiffeDir, "tls.crt")
	keyFile := filepath.Join(spiffeDir, "tls.key")
	caFile := filepath.Join(spiffeDir, "ca.crt")
	_ = os.WriteFile(certFile, certPEM, 0o600)
	_ = os.WriteFile(keyFile, keyPEM, 0o600)
	_ = os.WriteFile(caFile, caPEM, 0o600)
	_ = os.WriteFile(filepath.Join(projSecDir, "token"), []byte("fjord-vpc-projected-argo-secret\n"), 0o600)
	_ = os.WriteFile(filepath.Join(projMeshDir, "token"), []byte("fjord-vpc-projected-argo-secret\n"), 0o600)

	edgeCmd := exec.CommandContext(ctx, "node", filepath.Join(rootDir, "workers", "edge-worker", "dist", "index.js"))
	edgeCmd.Dir = filepath.Join(rootDir, "workers", "edge-worker")
	edgeCmd.Env = append(
		os.Environ(),
		"OPENMSP_PROFILE=production-ha",
		"OPENMSP_EDGE_GATEWAY_URL="+edgeSrv.URL,
		"OPENMSP_EDGE_TLS_CERT_FILE="+certFile,
		"OPENMSP_EDGE_TLS_KEY_FILE="+keyFile,
		"OPENMSP_EDGE_SPIFFE_CA_FILE="+caFile,
		"OPENMSP_CAPABILITY_ED25519_PUBLIC_KEY="+cpState.Capabilities.Ed25519PublicKeyBase64URL(),
		"OPENMSP_EDGE_SECRET_MOUNT_DIR="+filepath.Join(edgeTmpDir, "projected"),
		"OPENMSP_EDGE_POLL_INTERVAL_MS=150",
		"OPENMSP_EDGE_HEARTBEAT_INTERVAL_MS=300",
		"OPENMSP_EDGE_HEALTH_PORT=0",
		"OPENMSP_ALLOW_LOOPBACK_FOR_LOCAL_TEST=true",
	)
	var edgeLogs syncLogBuffer
	edgeCmd.Stdout = &edgeLogs
	edgeCmd.Stderr = &edgeLogs
	if err := edgeCmd.Start(); err != nil {
		t.Fatalf("start @openmsp/edge-worker failed: %v", err)
	}
	t.Cleanup(func() {
		if edgeCmd.Process != nil {
			_ = edgeCmd.Process.Kill()
			_, _ = edgeCmd.Process.Wait()
		}
	})

	waitReady("@openmsp/edge-worker SPIFFE mTLS 1.3 startup", 20*time.Second, func() error {
		if strings.Contains(edgeLogs.String(), "openmsp-edge-worker_started") {
			return nil
		}
		return fmt.Errorf("waiting for edge-worker startup (logs so far: %s)", edgeLogs.String())
	})

	partyClient := openmspv1connect.NewPartyServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)
	catClient := openmspv1connect.NewCatalogServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)
	topoClient := openmspv1connect.NewTopologyServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)
	connClient := openmspv1connect.NewConnectorServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)
	opsClient := openmspv1connect.NewOperationsServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)
	intelClient := openmspv1connect.NewIntelligenceServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)
	henrikIntelClient := openmspv1connect.NewIntelligenceServiceClient(cpSrv.Client(), cpSrv.URL, henrikAdminOpt)
	hubClient := openmspv1connect.NewEventHubServiceClient(cpSrv.Client(), cpSrv.URL, astridOpt)

	// =========================================================================
	// PROOF A: Hybrid pgvector 1024d (`relaxed_order`) + FTS RRF RAG & GDPR Re-Embedding
	// =========================================================================
	subjRes, err := partyClient.UpsertSubject(ctx, connect.NewRequest(&v1.UpsertSubjectRequest{
		IdempotencyKey: "m3-e2e-article-writer",
		TenantId:       id.DemoTenantBergenEnergyID,
		DisplayName:    "Alice Johansen",
		Email:          "alice.vip@fjordbank.no",
	}))
	if err != nil {
		t.Fatalf("UpsertSubject: %v", err)
	}
	aliceSubjID := subjRes.Msg.SubjectPseudonymId

	kbBody := fmt.Sprintf(
		"When `DB_POOL_MAX` regression occurs after ArgoCD sync `a81f2c9`, roll back to `7f3d901`. Escalation owner: {{pii:%s:email}} or backup.oncall@bergengrid.no.",
		aliceSubjID,
	)
	savedKB, err := catClient.UpsertKnowledgeEntry(ctx, connect.NewRequest(&v1.UpsertKnowledgeEntryRequest{
		IdempotencyKey: "m3-e2e-kb-bergen",
		TenantId:       id.DemoTenantBergenEnergyID,
		EntryKind:      "runbook",
		Visibility:     v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		Title:          "Grid Controller DB Pool Rollback Runbook",
		BodyMarkdown:   kbBody,
	}))
	if err != nil {
		t.Fatalf("UpsertKnowledgeEntry(Bergen): %v", err)
	}
	if _, err := catClient.UpsertKnowledgeEntry(ctx, connect.NewRequest(&v1.UpsertKnowledgeEntryRequest{
		IdempotencyKey: "m3-e2e-kb-fjord",
		TenantId:       id.DemoTenantFjordBankID,
		EntryKind:      "runbook",
		Visibility:     v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		Title:          "Fjord Payments ArgoCD Rollback Runbook",
		BodyMarkdown:   "Roll back `fjord-payments` to `7f3d901` when `a81f2c9` exhausts DB pool.",
	})); err != nil {
		t.Fatalf("UpsertKnowledgeEntry(FjordBank): %v", err)
	}

	searchRes, err := catClient.SearchKnowledgeEntries(ctx, connect.NewRequest(&v1.SearchKnowledgeEntriesRequest{
		TenantId:  id.DemoTenantBergenEnergyID,
		QueryText: "DB_POOL_MAX ArgoCD rollback 7f3d901",
		TopK:      3,
	}))
	if err != nil || len(searchRes.Msg.Results) == 0 {
		t.Fatalf("SearchKnowledgeEntries Hybrid RRF failed: err=%v results=%+v", err, searchRes)
	}

	upstreamMu.Lock()
	for _, embTxt := range embeddedTexts {
		if strings.Contains(embTxt, "alice.vip@fjordbank.no") || strings.Contains(embTxt, "backup.oncall@bergengrid.no") || strings.Contains(embTxt, "{{pii:") {
			upstreamMu.Unlock()
			t.Fatalf("M3-Q7 PII LEAK! Raw email or PII token reached embedding model: %q", embTxt)
		}
	}
	embedsBeforeErase := len(embeddedTexts)
	upstreamMu.Unlock()

	if _, err := partyClient.EraseSubjectPii(ctx, connect.NewRequest(&v1.EraseSubjectPiiRequest{
		ExpectedProfileVersion: subjRes.Msg.ProfileVersion,
		IdempotencyKey:         "m3-e2e-gdpr-erase",
		TenantId:               id.DemoTenantBergenEnergyID,
		SubjectPseudonymId:     aliceSubjID,
		GdprRequestReference:   "GDPR-2026-E2E",
	})); err != nil {
		t.Fatalf("EraseSubjectPii: %v", err)
	}
	upstreamMu.Lock()
	if len(embeddedTexts) <= embedsBeforeErase {
		upstreamMu.Unlock()
		t.Fatal("expected GDPR Art. 17 EraseSubjectPii re-embedding to invoke embedding endpoint")
	}
	upstreamMu.Unlock()
	afterErase, err := catClient.GetKnowledgeEntry(ctx, connect.NewRequest(&v1.GetKnowledgeEntryRequest{
		TenantId: id.DemoTenantBergenEnergyID, KnowledgeEntryId: savedKB.Msg.KnowledgeEntryId,
	}))
	if err != nil {
		t.Fatalf("Retrieve erased runbook: %v", err)
	}
	scrubbed := afterErase.Msg.Entry
	if scrubbed.Version != savedKB.Msg.Version+1 ||
		strings.Contains(scrubbed.BodyTokenizedMarkdown, aliceSubjID) ||
		!strings.Contains(scrubbed.BodyTokenizedMarkdown, "[ERASED_GDPR_ART17]") {
		t.Fatal("Erasure did not persist a scrubbed version of the original runbook")
	}

	// =========================================================================
	// PROOF B: Tier-3 Autonomous `CONTROL_PLANE` Triage via Real Temporal +
	//          OpenBao KV v2 Secret Lease + `@effect/ai` + Mock ArgoCD
	// =========================================================================
	bergenSecretURI := fmt.Sprintf("openbao://tenants/%s/argocd", id.DemoTenantBergenEnergyID)
	if err := cpState.KMS.WriteTenantKVSecret(ctx, "secret", id.DemoTenantBergenEnergyID, bergenSecretURI, map[string]string{
		"token": "bergen-openbao-kv2-argo-secret",
	}); err != nil {
		t.Fatalf("WriteTenantKVSecret(Bergen): %v", err)
	}

	// Ensure Bergen Energy allows `local_vllm` in `eu-north-1`
	bergenGet, err := partyClient.GetTenant(ctx, connect.NewRequest(&v1.GetTenantRequest{
		TenantId: id.DemoTenantBergenEnergyID,
	}))
	if err != nil {
		t.Fatalf("GetTenant(Bergen): %v", err)
	}
	tier3 := v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS
	if _, err := partyClient.UpdateTenant(ctx, connect.NewRequest(&v1.UpdateTenantRequest{
		IdempotencyKey:      "m3-bergen-gov-1",
		TenantId:            id.DemoTenantBergenEnergyID,
		ExpectedVersion:     bergenGet.Msg.Tenant.Version,
		DefaultAutonomyTier: &tier3,
		LlmRoutingPolicy: &v1.LlmRoutingPolicy{
			AllowedProviders: []string{"local_vllm"},
			PiiRedaction:     true,
			ResidencyRegion:  "eu-north-1",
		},
	})); err != nil {
		t.Fatalf("UpdateTenant(Bergen): %v", err)
	}

	bergenConnRes, err := connClient.RegisterConnectorBinding(ctx, connect.NewRequest(&v1.RegisterConnectorBindingRequest{
		IdempotencyKey:    "m3-bergen-cp-argo",
		TenantId:          id.DemoTenantBergenEnergyID,
		ConnectorType:     "gitops.argocd",
		Name:              "Bergen Staging ArgoCD (Control Plane)",
		ExecutionPlane:    "CONTROL_PLANE",
		SecretRefUri:      bergenSecretURI,
		ConfigPayloadJson: fmt.Sprintf(`{"server":%q}`, mockArgoSrv.URL),
	}))
	if err != nil {
		t.Fatalf("RegisterConnectorBinding(Bergen): %v", err)
	}
	bergenArgoID := bergenConnRes.Msg.Binding.Id

	// Assert staging topology + recent ChangeEvent for Bergen grid-controller
	if _, err := topoClient.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{
		IdempotencyKey: "m3-bergen-staging-topo",
		TenantId:       id.DemoTenantBergenEnergyID,
		Assertions: []*v1.GraphAssertionInput{
			{
				AssertionKind:   v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:    v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE,
				SubjectUri:      "sid:cfs:bergen:staging-grid",
				SubjectSubtype:  "StagingGridTelemetry",
				AttributesJson:  `{"display_name":"Bergen Staging Grid","environment":"staging","sla_tier":"silver"}`,
				FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED,
				Confidence:      proto.Float64(1),
			},
			{
				AssertionKind:   v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:    v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:      "sid:resource:k8s:bergen:grid/deploy/grid-controller",
				SubjectSubtype:  "KubernetesDeployment",
				AttributesJson:  `{"display_name":"deploy/grid-controller","environment":"staging"}`,
				FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED,
				Confidence:      proto.Float64(1),
			},
			{
				AssertionKind:   v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT,
				SubjectLayer:    v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE,
				SubjectUri:      "sid:cfs:bergen:staging-grid",
				Predicate:       "DEPENDS_ON",
				ObjectTenantId:  id.DemoTenantBergenEnergyID,
				ObjectLayer:     v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				ObjectUri:       "sid:resource:k8s:bergen:grid/deploy/grid-controller",
				FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED,
				Confidence:      proto.Float64(1),
			},
			{
				AssertionKind:   v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:    v1.SidEntityLayer_SID_ENTITY_LAYER_CHANGE_EVENT,
				SubjectUri:      "sid:change:bergen:argo-a81f2c9",
				SubjectSubtype:  "ArgoCdSync",
				AttributesJson:  `{"commit_or_run_id":"a81f2c9","rollback_target":"7f3d901"}`,
				FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED,
				Confidence:      proto.Float64(1),
			},
			{
				AssertionKind:   v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT,
				SubjectLayer:    v1.SidEntityLayer_SID_ENTITY_LAYER_CHANGE_EVENT,
				SubjectUri:      "sid:change:bergen:argo-a81f2c9",
				Predicate:       "MODIFIED",
				ObjectTenantId:  id.DemoTenantBergenEnergyID,
				ObjectLayer:     v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				ObjectUri:       "sid:resource:k8s:bergen:grid/deploy/grid-controller",
				FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED,
				Confidence:      proto.Float64(1),
			},
		},
	})); err != nil {
		t.Fatalf("IngestAssertions(Bergen): %v", err)
	}

	// Wait for Neo4j projector to project Bergen's staging topology
	bergenSeq, _, _ := cpState.StreamBus.GraphAssertionWatermark(ctx)
	waitReady("Neo4j Bergen staging projection", 15*time.Second, func() error {
		seq, _, wErr := cpState.Neo4j.Pods[0].Watermark(ctx)
		if wErr != nil || seq < bergenSeq {
			return fmt.Errorf("seq %d < %d (%v)", seq, bergenSeq, wErr)
		}
		return nil
	})

	bergenWIRes, err := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:           id.DemoTenantBergenEnergyID,
		Kind:               v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:              "Staging Grid Controller 5xx Spike",
		PrimaryResourceUri: "sid:resource:k8s:bergen:grid/deploy/grid-controller",
		Severity:           v1.SeverityLevel_SEVERITY_LEVEL_MAJOR,
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem(Bergen): %v", err)
	}
	bergenWIID := bergenWIRes.Msg.WorkItem.Id
	bergenWfID := fmt.Sprintf("wf-triage-%s-%s", id.DemoTenantBergenEnergyID, bergenWIID)

	// Dispatch trusted internal SLO triage workflow (`TaintedUntrusted: false` -> eligible for Tier-3 ALLOW_AUTO!)
	if err := cpState.Temporal.DispatchNow(ctx, dispatch.Envelope{
		DispatchKind: "incident_triage",
		TenantID:     id.DemoTenantBergenEnergyID,
		WorkflowID:   bergenWfID,
		TaskQueue:    temporal.TaskQueueTriage,
		WorkflowName: temporal.WorkflowIncidentTriage,
		IncidentInput: &dispatch.IncidentTriageWorkflowInput{
			TenantID:            id.DemoTenantBergenEnergyID,
			WorkItemID:          bergenWIID,
			AlarmID:             "",
			ConnectorBindingID:  bergenArgoID,
			AffectedResourceURI: "sid:resource:k8s:bergen:grid/deploy/grid-controller",
			ProbableCause:       "DBPoolExhausted",
			SpecificProblem:     "5xx spike affecting customer alice.vip@fjordbank.no from 84.210.12.9",
			Severity:            "MAJOR",
			TaintedUntrusted:    false,
		},
	}); err != nil {
		t.Fatalf("DispatchNow(Bergen ALLOW_AUTO): %v", err)
	}

	waitReady("Bergen Tier-3 Autonomous Temporal Auto-Remediation -> RESOLVED", 35*time.Second, func() error {
		wi, gErr := opsClient.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
			TenantId:       id.DemoTenantBergenEnergyID,
			IdOrDisplayKey: bergenWIID,
		}))
		if gErr != nil {
			return gErr
		}
		if wi.Msg.WorkItem.LifecycleState != "RESOLVED" {
			return fmt.Errorf("work item state=%s (worker logs: %s)", wi.Msg.WorkItem.LifecycleState, workerLogs.String())
		}
		return nil
	})

	upstreamMu.Lock()
	if argoRevisionByApp["bergen-checkout"] != "7f3d901" {
		upstreamMu.Unlock()
		t.Fatalf("expected Bergen ArgoCD app to be rolled back to 7f3d901, got %q", argoRevisionByApp["bergen-checkout"])
	}
	if argoAuthHeaders["bergen-checkout"] != "Bearer bergen-openbao-kv2-argo-secret" {
		upstreamMu.Unlock()
		t.Fatalf("expected Control-Plane mediated OpenBao KV v2 secret on Bergen ArgoCD request, got %q", argoAuthHeaders["bergen-checkout"])
	}
	for _, p := range llmPromptsReceived {
		if strings.Contains(p, "alice.vip@fjordbank.no") || strings.Contains(p, "84.210.12.9") {
			upstreamMu.Unlock()
			t.Fatalf("M3-Q7 PII LEAK! Raw customer email or IPv4 leaked to vLLM prompt: %s", p)
		}
	}
	upstreamMu.Unlock()

	// =========================================================================
	// PROOF C: Tier-1 Production Four-Eyes Quorum Pause -> Signal Resume ->
	//          Zero-Trust SPIFFE mTLS 1.3 `@openmsp/edge-worker` Remediation!
	// =========================================================================
	fjordGet, err := partyClient.GetTenant(ctx, connect.NewRequest(&v1.GetTenantRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	if err != nil {
		t.Fatalf("GetTenant(FjordBank): %v", err)
	}
	tier1 := v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED
	gov := fjordGet.Msg.Tenant.GetAutonomyGovernance()
	if gov == nil {
		gov = &v1.AutonomyGovernancePolicy{}
	}
	gov.RequireClientProductionSignoff = true
	if _, err := partyClient.UpdateTenant(ctx, connect.NewRequest(&v1.UpdateTenantRequest{
		IdempotencyKey:      "m3-fjord-gov-1",
		TenantId:            id.DemoTenantFjordBankID,
		ExpectedVersion:     fjordGet.Msg.Tenant.Version,
		DefaultAutonomyTier: &tier1,
		AutonomyGovernance:  gov,
		LlmRoutingPolicy: &v1.LlmRoutingPolicy{
			AllowedProviders: []string{"local_vllm"},
			PiiRedaction:     true,
			ResidencyRegion:  "eu-north-1",
		},
	})); err != nil {
		t.Fatalf("UpdateTenant(FjordBank): %v", err)
	}

	fjordConnRes, err := connClient.RegisterConnectorBinding(ctx, connect.NewRequest(&v1.RegisterConnectorBindingRequest{
		IdempotencyKey:    "m3-fjord-edge-argo",
		TenantId:          id.DemoTenantFjordBankID,
		ConnectorType:     "gitops.argocd",
		Name:              "FjordBank Production VPC ArgoCD (EDGE_MTLS)",
		ExecutionPlane:    "EDGE_MTLS",
		EdgeZone:          "no-oslo-dc1",
		SecretRefUri:      "edge-secret://argocd-fjord-edge",
		ConfigPayloadJson: fmt.Sprintf(`{"server":%q}`, mockArgoSrv.URL),
	}))
	if err != nil {
		t.Fatalf("RegisterConnectorBinding(FjordBank EDGE_MTLS): %v", err)
	}
	fjordEdgeArgoID := fjordConnRes.Msg.Binding.Id

	if _, err := topoClient.IngestAssertions(ctx, connect.NewRequest(&v1.IngestAssertionsRequest{
		IdempotencyKey: "m3-fjord-prod-topo",
		TenantId:       id.DemoTenantFjordBankID,
		Assertions: []*v1.GraphAssertionInput{
			{
				AssertionKind:   v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:    v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE,
				SubjectUri:      "sid:cfs:fjordbank:instant-payments",
				SubjectSubtype:  "CoreBankingPayments",
				AttributesJson:  `{"display_name":"FjordBank Instant Payments","environment":"production","sla_tier":"platinum"}`,
				FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED,
				Confidence:      proto.Float64(1),
			},
			{
				AssertionKind:   v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:    v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				SubjectUri:      "sid:resource:k8s:fjord:payments/deploy/payments-api",
				SubjectSubtype:  "KubernetesDeployment",
				AttributesJson:  `{"display_name":"deploy/payments-api","environment":"production"}`,
				FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED,
				Confidence:      proto.Float64(1),
			},
			{
				AssertionKind:   v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT,
				SubjectLayer:    v1.SidEntityLayer_SID_ENTITY_LAYER_CUSTOMER_FACING_SERVICE,
				SubjectUri:      "sid:cfs:fjordbank:instant-payments",
				Predicate:       "DEPENDS_ON",
				ObjectTenantId:  id.DemoTenantFjordBankID,
				ObjectLayer:     v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				ObjectUri:       "sid:resource:k8s:fjord:payments/deploy/payments-api",
				FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED,
				Confidence:      proto.Float64(1),
			},
			{
				AssertionKind:   v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT,
				SubjectLayer:    v1.SidEntityLayer_SID_ENTITY_LAYER_CHANGE_EVENT,
				SubjectUri:      "sid:change:fjord:argo-a81f2c9",
				SubjectSubtype:  "ArgoCdSync",
				AttributesJson:  `{"commit_or_run_id":"a81f2c9","rollback_target":"7f3d901"}`,
				FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED,
				Confidence:      proto.Float64(1),
			},
			{
				AssertionKind:   v1.AssertionKind_ASSERTION_KIND_EDGE_UPSERT,
				SubjectLayer:    v1.SidEntityLayer_SID_ENTITY_LAYER_CHANGE_EVENT,
				SubjectUri:      "sid:change:fjord:argo-a81f2c9",
				Predicate:       "MODIFIED",
				ObjectTenantId:  id.DemoTenantFjordBankID,
				ObjectLayer:     v1.SidEntityLayer_SID_ENTITY_LAYER_RESOURCE,
				ObjectUri:       "sid:resource:k8s:fjord:payments/deploy/payments-api",
				FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED,
				Confidence:      proto.Float64(1),
			},
		},
	})); err != nil {
		t.Fatalf("IngestAssertions(FjordBank): %v", err)
	}

	fjordSeq, _, _ := cpState.StreamBus.GraphAssertionWatermark(ctx)
	waitReady("Neo4j FjordBank prod projection", 15*time.Second, func() error {
		seq, _, wErr := cpState.Neo4j.Pods[0].Watermark(ctx)
		if wErr != nil || seq < fjordSeq {
			return fmt.Errorf("seq %d < %d (%v)", seq, fjordSeq, wErr)
		}
		return nil
	})

	// Ingest firing production TMF642 alarm -> triggers `wal_relay_events` + Temporal `SignalWithStartWorkflow`!
	ingestedRes, err := opsClient.IngestAlarm(ctx, connect.NewRequest(&v1.IngestAlarmRequest{
		IdempotencyKey:      "m3-fjord-prod-alarm-1",
		TenantId:            id.DemoTenantFjordBankID,
		ConnectorBindingId:  fjordEdgeArgoID,
		ExternalAlarmId:     "prom-fjord-991",
		DedupFingerprint:    "prom-fjord-payments-5xx",
		AlarmType:           "QualityOfServiceAlarm",
		PerceivedSeverity:   v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
		AlarmState:          v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED,
		ProbableCause:       "HighErrorRate5xx",
		SpecificProblem:     "FjordBank Instant Payments 5xx > 42% after ArgoCD sync a81f2c9",
		AffectedResourceUri: "sid:resource:k8s:fjord:payments/deploy/payments-api",
	}))
	if err != nil {
		t.Fatalf("IngestAlarm(FjordBank): %v", err)
	}
	fjordWIID := ingestedRes.Msg.CorrelatedWorkItemId

	// Wait for Temporal `incidentTriageWorkflow` to pause on Four-Eyes Quorum ApprovalRequest!
	var pendingAprID, reviewedSHA string
	waitReady("FjordBank Four-Eyes ApprovalRequest creation by Temporal worker", 35*time.Second, func() error {
		listRes, lErr := intelClient.ListApprovalRequests(ctx, connect.NewRequest(&v1.ListApprovalRequestsRequest{
			TenantIds: []string{id.DemoTenantFjordBankID},
			Status:    "PENDING",
		}))
		if lErr != nil {
			return lErr
		}
		for _, a := range listRes.Msg.Items {
			if a.WorkItemId == fjordWIID {
				pendingAprID, reviewedSHA = a.Id, a.CurrentPayloadJcsSha256
				return nil
			}
		}
		return fmt.Errorf("no pending approval for workItem %s yet", fjordWIID)
	})

	// Vote 1: MSP Lead Astrid approves
	vote1, err := intelClient.DecideApprovalRequest(ctx, connect.NewRequest(&v1.DecideApprovalRequestRequest{
		ApprovalRequestId:        pendingAprID,
		ExpectedPayloadJcsSha256: reviewedSHA,
		TenantId:                 id.DemoTenantFjordBankID,
		Approved:                 true,
		DecisionReason:           "MSP Lead verified rollback SHA 7f3d901",
	}))
	if err != nil || vote1.Msg.QuorumFullySatisfied {
		t.Fatalf("expected Vote 1 to await Client Production co-sign, got err=%v res=%+v", err, vote1)
	}

	// Vote 2: FjordBank Client Admin Henrik co-signs -> satisfies Four-Eyes Quorum, mints dual-signed Ed25519
	// capability token, enqueues AEAD-sealed EdgeTask for `no-oslo-edge-1`, and signals `openmsp.approval.decided`!
	vote2, err := henrikIntelClient.DecideApprovalRequest(ctx, connect.NewRequest(&v1.DecideApprovalRequestRequest{
		ApprovalRequestId:        pendingAprID,
		ExpectedPayloadJcsSha256: reviewedSHA,
		TenantId:                 id.DemoTenantFjordBankID,
		Approved:                 true,
		DecisionReason:           "FjordBank Client Admin co-signed emergency production rollback",
	}))
	if err != nil || !vote2.Msg.QuorumFullySatisfied || vote2.Msg.QueuedEdgeTaskId == "" {
		t.Fatalf("expected Vote 2 to satisfy quorum and enqueue EDGE_MTLS task, got err=%v res=%+v", err, vote2)
	}

	// Wait for live `@openmsp/edge-worker` over SPIFFE mTLS 1.3 `:8444` to execute `argocd.rollbackToRevision`
	// with local projected secret + Ed25519 verification, call `CompleteEdgeTask` (`openmsp.edge.completed` signal),
	// and Temporal `incidentTriageWorkflow` to resolve FjordBank's WorkItem!
	waitReady("SPIFFE mTLS Edge Worker execution + Temporal signal completion -> RESOLVED", 35*time.Second, func() error {
		wi, gErr := opsClient.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
			TenantId:       id.DemoTenantFjordBankID,
			IdOrDisplayKey: fjordWIID,
		}))
		if gErr != nil {
			return gErr
		}
		if wi.Msg.WorkItem.LifecycleState != "RESOLVED" {
			return fmt.Errorf("fjord workItem state=%s (edge logs: %s)", wi.Msg.WorkItem.LifecycleState, edgeLogs.String())
		}
		return nil
	})

	upstreamMu.Lock()
	if argoRevisionByApp["fjord-payments"] != "7f3d901" {
		upstreamMu.Unlock()
		t.Fatalf("expected Edge Worker to roll back fjord-payments to 7f3d901, got %q", argoRevisionByApp["fjord-payments"])
	}
	if argoAuthHeaders["fjord-payments"] != "Bearer fjord-vpc-projected-argo-secret" {
		upstreamMu.Unlock()
		t.Fatalf("expected Edge Worker to use local K8s projected secret, got %q", argoAuthHeaders["fjord-payments"])
	}
	upstreamMu.Unlock()

	// M3H-Q3 / C-07 Proof: Verify ZERO bearer capability tokens were persisted onto `wal_relay_events`!
	walCheckConn, err := pgx.Connect(ctx, pgSuperDSN)
	if err != nil {
		t.Fatalf("pgx.Connect(wal_relay_events check): %v", err)
	}
	var leakedWalTokenCount int
	if err := walCheckConn.QueryRow(ctx, `
		SELECT COUNT(*)
		  FROM public.wal_relay_events
		 WHERE tokenized_payload::TEXT LIKE '%actionCapabilityToken%'
		    OR tokenized_payload::TEXT LIKE '%action_capability_token%'
	`).Scan(&leakedWalTokenCount); err != nil {
		_ = walCheckConn.Close(ctx)
		t.Fatalf("query wal_relay_events for leaked capability tokens: %v", err)
	}
	_ = walCheckConn.Close(ctx)
	if leakedWalTokenCount != 0 {
		t.Fatalf("C-07 VIOLATION! Found %d wal_relay_events rows containing bearer capability token fields", leakedWalTokenCount)
	}

	// Registration starts recurring edge discovery without a separate start request.
	fjordDiscWfID := temporal.ConnectorDiscoveryWorkflowID(id.DemoTenantFjordBankID, fjordEdgeArgoID)
	waitReady("registered EDGE_MTLS discovery", 35*time.Second, func() error {
		desc, err := rawTemporalClient.DescribeWorkflowExecution(ctx, fjordDiscWfID, "")
		if err != nil {
			return err
		}
		info := desc.GetWorkflowExecutionInfo()
		if info.GetType().GetName() != temporal.WorkflowTopologyRefresh || info.GetStatus() != enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING {
			return fmt.Errorf("discovery status %v", info.GetStatus())
		}
		upstreamMu.Lock()
		defer upstreamMu.Unlock()
		if argoAuthHeaders["__list__"] != "Bearer fjord-vpc-projected-argo-secret" {
			return fmt.Errorf("edge discovery has not listed applications")
		}
		return nil
	})
	upstreamMu.Lock()
	listAuth := argoAuthHeaders["__list__"]
	upstreamMu.Unlock()
	if listAuth != "Bearer fjord-vpc-projected-argo-secret" {
		t.Fatalf("C-03 VIOLATION! Expected EDGE_MTLS discovery to run on @openmsp/edge-worker with local VPC secret, got Authorization=%q", listAuth)
	}

	// =========================================================================
	// PROOF D: Raw Temporal Server History Encryption Verification +
	//          SpiceDB-Gated Remote Codec Server `/codec/decode`
	// =========================================================================
	var bergenEncryptedPayloads []*commonpb.Payload
	histIter := rawTemporalClient.GetWorkflowHistory(ctx, bergenWfID, "", false, enumspb.HISTORY_EVENT_FILTER_TYPE_ALL_EVENT)
	for histIter.HasNext() {
		ev, hErr := histIter.Next()
		if hErr != nil {
			t.Fatalf("GetWorkflowHistory(Bergen): %v", hErr)
		}
		if attr := ev.GetWorkflowExecutionStartedEventAttributes(); attr != nil && attr.Input != nil {
			for _, p := range attr.Input.Payloads {
				enc := string(p.Metadata[temporal.MetadataEncodingKey])
				if enc != temporal.MetadataEncryptedV1 {
					t.Fatalf("M3-Q3 VIOLATION! Found unencrypted Temporal workflow input payload in history (encoding=%q)", enc)
				}
				if strings.Contains(string(p.Data), "grid-controller") || strings.Contains(string(p.Data), "DBPoolExhausted") {
					t.Fatalf("M3-Q3 VIOLATION! Plaintext leaked into raw Temporal history Data!")
				}
				bergenEncryptedPayloads = append(bergenEncryptedPayloads, p)
			}
		}
	}
	if len(bergenEncryptedPayloads) == 0 {
		t.Fatal("expected at least 1 encrypted workflow payload in raw Temporal history")
	}

	codecReqBytes, err := temporal.MarshalCodecPayloadsJSON(bergenEncryptedPayloads)
	if err != nil {
		t.Fatalf("MarshalCodecPayloadsJSON: %v", err)
	}

	// `client_it_staff` and metadata-only `compliance_auditor` lack `read_audit_ledger_full` -> `/codec/decode` MUST reject 403!
	for _, unauthCase := range []struct {
		name string
		tok  string
	}{
		{name: "client_it_staff", tok: itStaffTok},
		{name: "metadata_only_compliance_auditor", tok: auditorTok},
	} {
		forbidReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, cpSrv.URL+"/codec/decode", bytes.NewReader(codecReqBytes))
		forbidReq.Header.Set("Authorization", "Bearer "+unauthCase.tok)
		forbidReq.Header.Set("Content-Type", "application/json")
		forbidRes, err := cpSrv.Client().Do(forbidReq)
		if err != nil {
			t.Fatalf("POST /codec/decode (%s): %v", unauthCase.name, err)
		}
		_ = forbidRes.Body.Close()
		if forbidRes.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden on /codec/decode for %s, got %d", unauthCase.name, forbidRes.StatusCode)
		}
	}

	// `msp_operator` (`astridTok`) holds `read_audit_ledger_full` on Bergen -> `/codec/decode` decrypts 200 OK!
	auditDecReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, cpSrv.URL+"/codec/decode", bytes.NewReader(codecReqBytes))
	auditDecReq.Header.Set("Authorization", "Bearer "+astridTok)
	auditDecReq.Header.Set("Content-Type", "application/json")
	auditDecRes, err := cpSrv.Client().Do(auditDecReq)
	if err != nil {
		t.Fatalf("POST /codec/decode (msp_operator read_audit_ledger_full): %v", err)
	}
	auditDecBody, _ := io.ReadAll(auditDecRes.Body)
	_ = auditDecRes.Body.Close()
	if auditDecRes.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on /codec/decode for read_audit_ledger_full principal, got %d: %s", auditDecRes.StatusCode, string(auditDecBody))
	}
	decodedWrapper, _, err := temporal.ParseAndExtractCodecPayloads(auditDecBody, "")
	if err != nil || len(decodedWrapper.Payloads) == 0 || !strings.Contains(string(decodedWrapper.Payloads[0].Data), "grid-controller") {
		t.Fatalf("expected /codec/decode to restore plaintext payload JSON, err=%v wrapper=%+v", err, decodedWrapper)
	}

	// =========================================================================
	// PROOF E: Multi-Item Topological DAG `SERVICE_ORDER`, Partial-Wave Sibling
	//          Reverse-Order Saga Rollback (`C-06`) & Encrypted `Failure` Stack Traces (`H-03`)
	// =========================================================================
	for _, bpKey := range []string{"bp-vpc", "bp-pg", "bp-redis"} {
		if _, bErr := catClient.ApplyBlueprint(ctx, connect.NewRequest(&v1.ApplyBlueprintRequest{
			Key:                     bpKey,
			MajorVersion:            1,
			MinorVersion:            0,
			Kind:                    v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC,
			Status:                  v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED,
			Title:                   "Saga Test Blueprint " + bpKey,
			FulfillmentWorkflowName: "recordInventoryWorkflow",
			JsonSchema:              `{"type":"object","properties":{"environment":{"type":"string"}}}`,
		})); bErr != nil {
			t.Fatalf("ApplyBlueprint(%s): %v", bpKey, bErr)
		}
	}
	soRollbackRes, err := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		Title:    "Provision Multi-Tier Warehouse Stack (Missing Redis Service)",
		OrderItems: []*v1.ServiceOrderItem{
			{
				ItemCode:                   "vpc-base",
				OrderAction:                v1.OrderItemAction_ORDER_ITEM_ACTION_ADD,
				BlueprintId:                "bp-vpc",
				TargetCfsUri:               "sid:cfs:oslo:saga-vpc",
				ServiceCharacteristicsJson: `{"environment":"staging"}`,
			},
			{
				ItemCode:                   "pg-db",
				OrderAction:                v1.OrderItemAction_ORDER_ITEM_ACTION_ADD,
				BlueprintId:                "bp-pg",
				TargetCfsUri:               "sid:cfs:oslo:saga-pg",
				ServiceCharacteristicsJson: `{"environment":"staging"}`,
				ReliesOnItemCodes:          []string{"vpc-base"},
			},
			{
				// A modify must fail when the target has never been provisioned.
				ItemCode:                   "redis-sibling-fail",
				OrderAction:                v1.OrderItemAction_ORDER_ITEM_ACTION_MODIFY,
				BlueprintId:                "bp-redis",
				TargetCfsUri:               "sid:cfs:oslo:saga-redis",
				ServiceCharacteristicsJson: `{"environment":"staging"}`,
				ReliesOnItemCodes:          []string{"vpc-base"},
			},
		},
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem(SERVICE_ORDER Saga): %v", err)
	}
	sagaOrderID := soRollbackRes.Msg.WorkItem.Id

	var cancelledSagaWI *v1.WorkItem
	waitReady("DAG Service Order partial-wave reverse-order Saga compensation -> CANCELLED", 35*time.Second, func() error {
		wi, gErr := opsClient.GetWorkItem(ctx, connect.NewRequest(&v1.GetWorkItemRequest{
			TenantId:       id.DemoTenantOsloLogisticsID,
			IdOrDisplayKey: sagaOrderID,
		}))
		if gErr != nil {
			return gErr
		}
		if wi.Msg.WorkItem.LifecycleState != "CANCELLED" {
			return fmt.Errorf("saga order state=%s", wi.Msg.WorkItem.LifecycleState)
		}
		cancelledSagaWI = wi.Msg.WorkItem
		return nil
	})
	if len(cancelledSagaWI.OrderItems) != 3 {
		t.Fatalf("missing cancelled items: %v", cancelledSagaWI.OrderItems)
	}
	for _, item := range cancelledSagaWI.OrderItems {
		if item.ItemState != "CANCELLED" {
			t.Fatalf("%s was left %s", item.ItemCode, item.ItemState)
		}
	}
	orderDB, err := pgx.Connect(ctx, pgSuperDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer orderDB.Close(ctx)
	for _, target := range []string{"sid:cfs:oslo:saga-pg", "sid:cfs:oslo:saga-vpc"} {
		var added, retired int
		err := orderDB.QueryRow(ctx, `SELECT count(*) FILTER(WHERE assertion_kind='node_upsert'),
			count(*) FILTER(WHERE assertion_kind='node_retire')
			FROM public.graph_assertions WHERE tenant_id=$1 AND subject_uri=$2 AND source_connector='service-order'`, id.DemoTenantOsloLogisticsID, target).Scan(&added, &retired)
		if err != nil || added != 1 || retired != 1 {
			t.Fatalf("%s: got %d additions and %d retirements: %v", target, added, retired, err)
		}
	}

	// H-03 Proof: Verify failed child workflow's `Failure` message & stack_trace are encrypted (`Encoded failure`) in raw Temporal history!
	failedChildWfID := fmt.Sprintf("wf-order-%s-%s-item-redis-sibling-fail", id.DemoTenantOsloLogisticsID, sagaOrderID)
	sawEncryptedFailure := false
	failHistIter := rawTemporalClient.GetWorkflowHistory(ctx, failedChildWfID, "", false, enumspb.HISTORY_EVENT_FILTER_TYPE_ALL_EVENT)
	for failHistIter.HasNext() {
		ev, fErr := failHistIter.Next()
		if fErr != nil {
			t.Fatalf("GetWorkflowHistory(failedChildWfID): %v", fErr)
		}
		if attr := ev.GetActivityTaskFailedEventAttributes(); attr != nil && attr.Failure != nil {
			if attr.Failure.Message != "Encoded failure" || attr.Failure.StackTrace != "" || attr.Failure.EncodedAttributes == nil {
				t.Fatalf("H-03 VIOLATION! Unencrypted Activity Failure leaked into Temporal history: msg=%q stack=%q", attr.Failure.Message, attr.Failure.StackTrace)
			}
			if string(attr.Failure.EncodedAttributes.Metadata[temporal.MetadataEncodingKey]) != temporal.MetadataEncryptedV1 {
				t.Fatalf("H-03 VIOLATION! Failure.EncodedAttributes was not sealed under TenantPayloadCodec!")
			}
			sawEncryptedFailure = true
		}
	}
	if !sawEncryptedFailure {
		t.Fatal("expected at least 1 encrypted ActivityTaskFailedEventAttributes in failed child workflow history")
	}

	// =========================================================================
	// PROOF F: Business-Calendar SLA Escalation + OpenBao-HMAC-Signed TMF `/hub`
	//          CloudEvents Webhooks + Dead-Letter Replay + 410 Gone KEK & KV Shredding
	// =========================================================================
	osloHookSecretURI := fmt.Sprintf("openbao://tenants/%s/webhooks/noc", id.DemoTenantOsloLogisticsID)
	const hookHmacSecret = "oslo-openbao-webhook-hmac-secret-2026"
	if err := cpState.KMS.WriteTenantKVSecret(ctx, "secret", id.DemoTenantOsloLogisticsID, osloHookSecretURI, map[string]string{
		"hmac_secret": hookHmacSecret,
	}); err != nil {
		t.Fatalf("WriteTenantKVSecret(Oslo webhook): %v", err)
	}

	subRes, err := hubClient.RegisterHubSubscription(ctx, connect.NewRequest(&v1.RegisterHubSubscriptionRequest{
		IdempotencyKey:   "m3-oslo-hub-sub-1",
		TenantId:         id.DemoTenantOsloLogisticsID,
		TmfApiCode:       "TMF621",
		CallbackUrl:      mockWebhookSrv.URL + "/tmf-events",
		HmacSecretRefUri: osloHookSecretURI,
	}))
	if err != nil {
		t.Fatalf("RegisterHubSubscription: %v", err)
	}
	subID := subRes.Msg.Subscription.Id

	// Force initial 503 failure -> dead_letter BEFORE creating the WorkItem so background WAL delivery hits 503,
	// then replay via ReplayDeadLetterDeliveries!
	upstreamMu.Lock()
	failWebhookMode = true
	webhookDeliveries = nil
	upstreamMu.Unlock()

	slaBase := time.Now().UTC()
	slaWIRes, err := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: id.DemoTenantOsloLogisticsID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "Oslo Scanner Gateway SLA Breach Verification",
		Severity: v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem(SLA): %v", err)
	}
	slaWIID := slaWIRes.Msg.WorkItem.Id

	seenThresholds := map[string]bool{}
	for _, offset := range []time.Duration{46 * time.Minute, 55 * time.Minute, 65 * time.Minute} {
		firedSLA, sErr := cpState.TickSLATimersAt(ctx, slaBase.Add(offset))
		if sErr != nil {
			t.Fatalf("TickSLATimersAt(+%v): %v", offset, sErr)
		}
		for _, ev := range firedSLA {
			if ev.WorkItemID == slaWIID {
				seenThresholds[ev.ThresholdKind] = true
			}
		}
	}
	if !seenThresholds["warned_75"] || !seenThresholds["warned_90"] || !seenThresholds["breached"] {
		t.Fatalf("expected warned_75, warned_90, and breached SLA escalations on %s, got %+v", slaWIID, seenThresholds)
	}

	// Wait for WAL relay to enqueue the TMF621 webhook delivery and exhaust 3 attempts into `dead_letter`
	attemptCursor := time.Now().UTC()
	waitReady("WAL relay -> webhook dead-letter transition", 15*time.Second, func() error {
		for i := 0; i < 4; i++ {
			_, _, _ = cpState.ProcessPendingWebhooksAt(ctx, attemptCursor)
			attemptCursor = attemptCursor.Add(5 * time.Minute)
		}
		dlqList, lErr := hubClient.ListWebhookDeliveries(ctx, connect.NewRequest(&v1.ListWebhookDeliveriesRequest{
			TenantId:       id.DemoTenantOsloLogisticsID,
			SubscriptionId: subID,
			Status:         "dead_letter",
		}))
		if lErr != nil {
			return lErr
		}
		if len(dlqList.Msg.Deliveries) == 0 {
			return errors.New("waiting for dead_letter webhook delivery row")
		}
		return nil
	})

	// Restore downstream callback health, then replay dead-letter deliveries!
	upstreamMu.Lock()
	failWebhookMode = false
	upstreamMu.Unlock()

	rep, err := hubClient.ReplayDeadLetterDeliveries(ctx, connect.NewRequest(&v1.ReplayDeadLetterDeliveriesRequest{
		IdempotencyKey: "m3-replay-dlq-oslo",
		TenantId:       id.DemoTenantOsloLogisticsID,
		SubscriptionId: subID,
	}))
	if err != nil || rep.Msg.RequeuedCount == 0 {
		t.Fatalf("expected ReplayDeadLetterDeliveries to requeue >=1 dead-letter event, got err=%v res=%+v", err, rep)
	}

	waitReady("Replayed CloudEvents 1.0 webhook HMAC delivery", 10*time.Second, func() error {
		_, _, _ = cpState.ProcessPendingWebhooksAt(ctx, time.Now().UTC().Add(time.Hour))
		upstreamMu.Lock()
		defer upstreamMu.Unlock()
		if len(webhookDeliveries) == 0 {
			return errors.New("waiting for delivered CloudEvents 1.0 webhook payload")
		}
		return nil
	})

	upstreamMu.Lock()
	firstHook := webhookDeliveries[0]
	upstreamMu.Unlock()

	var tsUnix int64
	_, _ = fmt.Sscanf(firstHook.Timestamp, "%d", &tsUnix)
	expectedSig := server.ComputeWebhookHMACSignature256(hookHmacSecret, tsUnix, []byte(firstHook.Body))
	if firstHook.Signature != expectedSig {
		t.Fatalf("webhook HMAC signature mismatch: got %q want %q", firstHook.Signature, expectedSig)
	}

	// Finally: Crypto-shred Bergen Energy (`InitiateTenantOffboarding`) and prove BOTH `/codec/decode`
	// returns `410 Gone` AND OpenBao KV v2 `secret/tenants/<bergen>/*` is recursively destroyed (`H-02`)!
	reviewedTenant, err := partyClient.GetTenant(ctx, connect.NewRequest(&v1.GetTenantRequest{TenantId: id.DemoTenantBergenEnergyID}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := partyClient.InitiateTenantOffboarding(ctx, connect.NewRequest(&v1.InitiateTenantOffboardingRequest{
		ExpectedVersion:        reviewedTenant.Msg.Tenant.Version,
		IdempotencyKey:         "m3-shred-bergen",
		TenantId:               id.DemoTenantBergenEnergyID,
		ShredOpenbaoTransitKek: true,
	})); err != nil {
		t.Fatalf("InitiateTenantOffboarding(Bergen): %v", err)
	}

	shredDecReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, cpSrv.URL+"/codec/decode", bytes.NewReader(codecReqBytes))
	shredDecReq.Header.Set("Authorization", "Bearer "+astridTok)
	shredDecReq.Header.Set("Content-Type", "application/json")
	shredDecRes, err := cpSrv.Client().Do(shredDecReq)
	if err != nil {
		t.Fatalf("POST /codec/decode after KEK shredding: %v", err)
	}
	_ = shredDecRes.Body.Close()
	if shredDecRes.StatusCode != http.StatusGone {
		t.Fatalf("M3-Q3 VIOLATION! Expected 410 Gone on /codec/decode after tenant KEK shredding, got %d", shredDecRes.StatusCode)
	}

	if _, kvErr := cpState.KMS.ReadTenantKVSecret(ctx, "secret", id.DemoTenantBergenEnergyID, bergenSecretURI); kvErr == nil {
		t.Fatal("H-02 VIOLATION! Expected OpenBao KV v2 tenant secret read to fail closed after ShredTenantKEK!")
	}
}
