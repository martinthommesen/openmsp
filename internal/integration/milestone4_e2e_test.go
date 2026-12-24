package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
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
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/server"
	"github.com/martinthommesen/openmsp/internal/storage"
	"github.com/nats-io/nats.go"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type m4BearerInterceptor struct {
	token string
}

func (i m4BearerInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		req.Header().Set("Authorization", "Bearer "+i.token)
		return next(ctx, req)
	}
}

func (i m4BearerInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return func(ctx context.Context, spec connect.Spec) connect.StreamingClientConn {
		conn := next(ctx, spec)
		conn.RequestHeader().Set("Authorization", "Bearer "+i.token)
		return conn
	}
}

func (i m4BearerInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

func startSeaweedFSS3Container(t *testing.T, name, accessKey, secretKey string) ephemeralContainer {
	t.Helper()
	_ = exec.Command("docker", "rm", "-f", "-v", name).Run()

	tmpDir := t.TempDir()
	s3CfgPath := filepath.Join(tmpDir, "s3.json")
	s3CfgJSON := fmt.Sprintf(
		`{"identities":[{"name":"openmsp-s3","credentials":[{"accessKey":%q,"secretKey":%q}],"actions":["Admin","Read","List","Tagging","Write"]}]}`,
		accessKey,
		secretKey,
	)
	if err := os.WriteFile(s3CfgPath, []byte(s3CfgJSON), 0o644); err != nil {
		t.Fatalf("write s3.json: %v", err)
	}

	args := []string{
		"run", "-d",
		"--name", name,
		"-p", "127.0.0.1::8333",
		"-v", s3CfgPath + ":/etc/seaweedfs/s3.json:ro",
		"chrislusf/seaweedfs:3.80",
		"server", "-dir=/data", "-master.volumeSizeLimitMB=64", "-volume.max=64", "-s3", "-s3.port=8333", "-s3.config=/etc/seaweedfs/s3.json",
	}
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run seaweedfs failed: %v\n%s", err, string(out))
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", "-v", name).Run()
	})

	portOut, err := exec.Command("docker", "port", name, "8333/tcp").CombinedOutput()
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

func TestLiveMilestone4SeaweedFSS3WORMMultiPodTraceAndBlueprints(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live Milestone 4 SeaweedFS S3 WORM + Multi-Pod Trace E2E suite in -short mode")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("Docker daemon unavailable: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	rootDir := repoRootDir(t)
	runTag := id.NewV7()[:8]
	const (
		pgSuperPass  = "openmsp-m4-pg-super"
		pgAppPass    = "openmsp-m4-pg-app"
		pgWALPass    = "openmsp-m4-pg-wal"
		baoRootToken = "openmsp-m4-openbao-root"
		spicePSK     = "openmsp-m4-spicedb-psk-v4"
		neo4jPass    = "openmsp-m4-neo4j-secret"
		s3AccessKey  = "openmsp-m4-s3-access"
		s3SecretKey  = "openmsp-m4-s3-secret-key-01234567"
	)

	// =========================================================================
	// 1. Boot All 6 Backing Containers in Parallel (PostgreSQL 17, NATS JetStream,
	//    SpiceDB, OpenBao, Neo4j 5.26, and Apache-2.0 SeaweedFS 3.80 S3 + WORM!)
	// =========================================================================
	var (
		pgC, natsC, spiceC, baoC, neoC, seaweedC ephemeralContainer
		bootWG                                   sync.WaitGroup
	)
	bootWG.Add(6)
	go func() {
		defer bootWG.Done()
		pgC = startContainer(
			t,
			"openmsp-m4-pg-"+runTag,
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
		natsC = startContainer(t, "openmsp-m4-nats-"+runTag, "4222", "nats:2.10.24-alpine", nil, []string{"-js"})
	}()
	go func() {
		defer bootWG.Done()
		spiceC = startContainer(
			t,
			"openmsp-m4-spicedb-"+runTag,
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
			"openmsp-m4-openbao-"+runTag,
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
			"openmsp-m4-neo4j-"+runTag,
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
		seaweedC = startSeaweedFSS3Container(t, "openmsp-m4-seaweed-"+runTag, s3AccessKey, s3SecretKey)
	}()
	bootWG.Wait()

	pgSuperDSN := fmt.Sprintf("postgres://postgres:%s@%s/openmsp?sslmode=disable", pgSuperPass, pgC.HostPort)
	pgAppDSN := fmt.Sprintf("postgres://openmsp_app:%s@%s/openmsp?sslmode=disable", pgAppPass, pgC.HostPort)
	pgReplDSN := fmt.Sprintf("postgres://openmsp_wal_replicator:%s@%s/openmsp?sslmode=disable&replication=database", pgWALPass, pgC.HostPort)
	natsURL := "nats://" + natsC.HostPort
	baoAddr := "http://" + baoC.HostPort
	neoURI := "bolt://" + neoC.HostPort
	s3InternalEndpoint := "http://" + seaweedC.HostPort

	// Split-Endpoint Public S3 Gateway (`s3.<domain>` equivalent): preserves incoming `Host` header
	// so SigV4 signatures minted against `S3PublicEndpoint` validate cleanly at SeaweedFS!
	seaweedTargetURL, err := url.Parse(s3InternalEndpoint)
	if err != nil {
		t.Fatalf("parse seaweed internal URL: %v", err)
	}
	s3ReverseProxy := httputil.NewSingleHostReverseProxy(seaweedTargetURL)
	origDirector := s3ReverseProxy.Director
	s3ReverseProxy.Director = func(req *http.Request) {
		incomingHost := req.Host
		origDirector(req)
		req.Host = incomingHost
	}
	publicS3Gateway := httptest.NewServer(s3ReverseProxy)
	defer publicS3Gateway.Close()
	s3PublicEndpoint := publicS3Gateway.URL

	if s3PublicEndpoint == s3InternalEndpoint {
		t.Fatalf("expected distinct internal (%s) and public (%s) S3 endpoints", s3InternalEndpoint, s3PublicEndpoint)
	}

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
		c, cErr := pgx.Connect(ctx, pgSuperDSN)
		if cErr != nil {
			return cErr
		}
		defer c.Close(ctx)
		return c.Ping(ctx)
	})
	waitReady("NATS JetStream", 25*time.Second, func() error {
		nc, cErr := nats.Connect(natsURL)
		if cErr != nil {
			return cErr
		}
		nc.Close()
		return nil
	})
	waitReady("OpenBao", 30*time.Second, func() error {
		resp, cErr := http.Get(baoAddr + "/v1/sys/health")
		if cErr != nil {
			return cErr
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	})
	waitReady("SpiceDB", 30*time.Second, func() error {
		cc, cErr := grpc.NewClient(spiceC.HostPort, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if cErr != nil {
			return cErr
		}
		_ = cc.Close()
		eng, cErr := authz.NewSpiceDBEngine(authz.SpiceDBConfig{
			Endpoint:     spiceC.HostPort,
			PresharedKey: spicePSK,
			Insecure:     true,
		})
		if cErr != nil {
			return cErr
		}
		defer eng.Close()
		_, _, cErr = eng.LookupAuthorizedTenants(ctx, authz.TypeUser, id.DemoActorAstridID, "view", authz.ConsistencyFullyConsistent, "", time.Now().UTC())
		if cErr != nil && strings.Contains(strings.ToLower(cErr.Error()), "connection refused") {
			return cErr
		}
		return nil
	})
	waitReady("Neo4j 5.26", 75*time.Second, func() error {
		drv, cErr := neo4j.NewDriverWithContext(neoURI, neo4j.BasicAuth("neo4j", neo4jPass, ""))
		if cErr != nil {
			return cErr
		}
		defer drv.Close(ctx)
		return drv.VerifyConnectivity(ctx)
	})

	directS3, err := storage.NewS3Client(storage.S3Config{
		InternalEndpoint:  s3InternalEndpoint,
		PublicEndpoint:    s3PublicEndpoint,
		Region:            "eu-north-1",
		AccessKeyID:       s3AccessKey,
		SecretAccessKey:   s3SecretKey,
		AttachmentsBucket: "openmsp-attachments",
		AuditWORMBucket:   "openmsp-audit-worm",
	})
	if err != nil {
		t.Fatalf("storage.NewS3Client: %v", err)
	}
	waitReady("SeaweedFS S3 3.80", 35*time.Second, func() error {
		return directS3.EnsureBuckets(ctx)
	})

	// =========================================================================
	// 2. Run Full 6-Stage Bootstrap (including SQL 005 & Stage 5b S3 WORM Buckets)
	//    and Start TWO Independent Control Plane Pods Sharing PG + NATS + S3!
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
		S3InternalEndpoint:   s3InternalEndpoint,
		S3Region:             "eu-north-1",
		S3AccessKey:          s3AccessKey,
		S3SecretKey:          s3SecretKey,
		S3AttachmentsBucket:  "openmsp-attachments",
		S3AuditWORMBucket:    "openmsp-audit-worm",
	}
	if _, err := bootstrap.Run(ctx, bootOpts); err != nil {
		t.Fatalf("bootstrap.Run failed: %v", err)
	}

	makeDriverCfg := func() drivers.Config {
		return drivers.Config{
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
			S3ObjectStoreDriver:    "s3",
			S3InternalEndpoint:     s3InternalEndpoint,
			S3PublicEndpoint:       s3PublicEndpoint,
			S3Region:               "eu-north-1",
			S3AccessKey:            s3AccessKey,
			S3SecretKey:            s3SecretKey,
			S3AttachmentsBucket:    "openmsp-attachments",
			S3AuditWORMBucket:      "openmsp-audit-worm",
		}
	}

	drv1 := makeDriverCfg()
	pod1State, err := server.NewStateWithConfig(ctx, server.StateConfig{
		Profile:              "k3d-dev",
		Domain:               "openmsp.local",
		OIDCClientID:         "openmsp-web-e2e",
		TMFEnabled:           true,
		EdgeTokenAEADKey:     []byte("0123456789abcdef0123456789abcdef"),
		CapabilitySigningKey: []byte("fedcba9876543210fedcba9876543210"),
		EmailPepper:          []byte("k3d-dev-bootstrap-email-pepper-0123"),
		Drivers:              &drv1,
	})
	if err != nil {
		t.Fatalf("pod1 NewStateWithConfig: %v", err)
	}
	defer pod1State.Close(ctx)
	stopPod1Loops := pod1State.StartBackgroundLoops(ctx, nil)
	defer stopPod1Loops()
	pod1Srv := httptest.NewServer(server.NewControlPlaneServer(pod1State).Handler())
	defer pod1Srv.Close()

	drv2 := makeDriverCfg()
	pod2State, err := server.NewStateWithConfig(ctx, server.StateConfig{
		Profile:              "k3d-dev",
		Domain:               "openmsp.local",
		OIDCClientID:         "openmsp-web-e2e",
		TMFEnabled:           true,
		EdgeTokenAEADKey:     []byte("0123456789abcdef0123456789abcdef"),
		CapabilitySigningKey: []byte("fedcba9876543210fedcba9876543210"),
		EmailPepper:          []byte("k3d-dev-bootstrap-email-pepper-0123"),
		Drivers:              &drv2,
	})
	if err != nil {
		t.Fatalf("pod2 NewStateWithConfig: %v", err)
	}
	defer pod2State.Close(ctx)
	stopPod2Loops := pod2State.StartBackgroundLoops(ctx, nil)
	defer stopPod2Loops()
	pod2Srv := httptest.NewServer(server.NewControlPlaneServer(pod2State).Handler())
	defer pod2Srv.Close()

	// Verify /auth/config exposes oidc_client_id
	authCfgRes, err := http.Get(pod1Srv.URL + "/auth/config")
	if err != nil {
		t.Fatalf("GET /auth/config: %v", err)
	}
	defer authCfgRes.Body.Close()
	var authCfgBody map[string]any
	if err := json.NewDecoder(authCfgRes.Body).Decode(&authCfgBody); err != nil {
		t.Fatalf("decode /auth/config: %v", err)
	}
	if authCfgBody["oidc_client_id"] != "openmsp-web-e2e" {
		t.Fatalf("expected oidc_client_id=openmsp-web-e2e, got %v", authCfgBody["oidc_client_id"])
	}

	astridToken, err := pod1State.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_lead", "", time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatalf("MintDevToken pod1: %v", err)
	}
	astridTokenPod2, err := pod2State.TokenAuth.MintDevToken(id.DemoActorAstridID, "msp_lead", "", time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatalf("MintDevToken pod2: %v", err)
	}
	authOpt := connect.WithInterceptors(m4BearerInterceptor{token: astridToken})
	authOptPod2 := connect.WithInterceptors(m4BearerInterceptor{token: astridTokenPod2})

	opsPod1 := openmspv1connect.NewOperationsServiceClient(pod1Srv.Client(), pod1Srv.URL, authOpt)
	auditPod1 := openmspv1connect.NewAuditServiceClient(pod1Srv.Client(), pod1Srv.URL, authOpt)
	catalogPod1 := openmspv1connect.NewCatalogServiceClient(pod1Srv.Client(), pod1Srv.URL, authOpt)
	intelPod1 := openmspv1connect.NewIntelligenceServiceClient(pod1Srv.Client(), pod1Srv.URL, authOpt)
	intelPod2 := openmspv1connect.NewIntelligenceServiceClient(pod2Srv.Client(), pod2Srv.URL, authOptPod2)

	// =========================================================================
	// 3. Split-Endpoint AWS SigV4 2-Phase Verified Attachment Upload & Download
	// =========================================================================
	pngPayload := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte("OPENMSP-SEAWEEDFS-PNG"), 40)...)
	pngSum := sha256.Sum256(pngPayload)
	pngHex := hex.EncodeToString(pngSum[:])

	upRes, err := opsPod1.CreateAttachmentUploadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentUploadUrlRequest{
		TenantId:     id.DemoTenantFjordBankID,
		WorkItemId:   id.DemoWorkItemFjordBank1042ID,
		Visibility:   v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		Filename:     "cnpg-saturation-flamegraph.png",
		ContentType:  "image/png",
		ByteSize:     int64(len(pngPayload)),
		Sha256Digest: pngHex,
	}))
	if err != nil {
		t.Fatalf("CreateAttachmentUploadUrl: %v", err)
	}
	if !strings.HasPrefix(upRes.Msg.PresignedPutUrl, s3PublicEndpoint+"/") {
		t.Fatalf("expected presigned PUT URL to target public S3 endpoint %s, got %s", s3PublicEndpoint, upRes.Msg.PresignedPutUrl)
	}

	// Tampered payload against SigV4-pinned presigned PUT MUST be rejected directly by SeaweedFS!
	tamperedBytes := append([]byte("TAMPERED"), pngPayload...)
	tamperedReq, err := http.NewRequestWithContext(ctx, http.MethodPut, upRes.Msg.PresignedPutUrl, bytes.NewReader(tamperedBytes))
	if err != nil {
		t.Fatalf("NewRequest tampered PUT: %v", err)
	}
	tamperedReq.Header.Set("Content-Type", "image/png")
	tamperedReq.Header.Set("X-Amz-Content-Sha256", pngHex)
	tamperedResp, err := http.DefaultClient.Do(tamperedReq)
	if err != nil {
		t.Fatalf("tampered PUT HTTP call: %v", err)
	}
	_ = tamperedResp.Body.Close()
	if tamperedResp.StatusCode == http.StatusOK || tamperedResp.StatusCode == http.StatusCreated {
		t.Fatalf("expected live SeaweedFS SigV4 verification to reject tampered payload/Content-Length, got status=%d", tamperedResp.StatusCode)
	}

	// Upload directly via public S3 gateway with SigV4-pinned Content-Type + X-Amz-Content-Sha256 (browser path)
	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, upRes.Msg.PresignedPutUrl, bytes.NewReader(pngPayload))
	if err != nil {
		t.Fatalf("NewRequest PUT: %v", err)
	}
	putReq.Header.Set("Content-Type", "image/png")
	putReq.Header.Set("X-Amz-Content-Sha256", pngHex)
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatalf("direct SigV4 PUT to SeaweedFS via public gateway: %v", err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK && putResp.StatusCode != http.StatusCreated {
		t.Fatalf("SeaweedFS PUT failed status=%d body=%s", putResp.StatusCode, string(putBody))
	}

	// Before ConfirmAttachmentUpload, ListAttachments MUST hide pending_upload rows
	preList, err := opsPod1.ListAttachments(ctx, connect.NewRequest(&v1.ListAttachmentsRequest{
		TenantId:   id.DemoTenantFjordBankID,
		WorkItemId: id.DemoWorkItemFjordBank1042ID,
	}))
	if err != nil {
		t.Fatalf("ListAttachments pre-confirm: %v", err)
	}
	for _, a := range preList.Msg.Attachments {
		if a.Id == upRes.Msg.AttachmentId {
			t.Fatalf("pending_upload attachment %s leaked in ListAttachments before ConfirmAttachmentUpload", a.Id)
		}
	}

	// ConfirmAttachmentUpload streams & verifies magic bytes + SHA-256 over S3InternalEndpoint
	confRes, err := opsPod1.ConfirmAttachmentUpload(ctx, connect.NewRequest(&v1.ConfirmAttachmentUploadRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: upRes.Msg.AttachmentId,
	}))
	if err != nil {
		t.Fatalf("ConfirmAttachmentUpload: %v", err)
	}
	if st := confRes.Msg.Attachment.GetUploadStatus(); st != "CLEAN_VERIFIED" && st != "verified" {
		t.Fatalf("expected upload_status=CLEAN_VERIFIED, got %q", st)
	}

	// CreateAttachmentDownloadUrl returns presigned GET on S3PublicEndpoint with Content-Disposition: attachment
	dlRes, err := opsPod1.CreateAttachmentDownloadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentDownloadUrlRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: upRes.Msg.AttachmentId,
	}))
	if err != nil {
		t.Fatalf("CreateAttachmentDownloadUrl: %v", err)
	}
	if !strings.HasPrefix(dlRes.Msg.PresignedGetUrl, s3PublicEndpoint+"/") {
		t.Fatalf("expected presigned GET URL to target public S3 endpoint %s, got %s", s3PublicEndpoint, dlRes.Msg.PresignedGetUrl)
	}
	if !strings.Contains(dlRes.Msg.PresignedGetUrl, "response-content-disposition=attachment") {
		t.Fatalf("expected forced attachment disposition in presigned GET URL: %s", dlRes.Msg.PresignedGetUrl)
	}
	getResp, err := http.Get(dlRes.Msg.PresignedGetUrl)
	if err != nil {
		t.Fatalf("GET presigned attachment from SeaweedFS: %v", err)
	}
	downloadedBytes, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(downloadedBytes, pngPayload) {
		t.Fatalf("downloaded bytes mismatch: status=%d len=%d want=%d", getResp.StatusCode, len(downloadedBytes), len(pngPayload))
	}

	// Verify active SpiceDB `client_it_staff` can delete `tenant_internal` attachment under PostgreSQL 17 FORCE RLS (`005` attachments_delete policy)
	fbClientITActor := id.CanonicalOrV5("actor", "fb-e2e-it-staff")
	if _, err := pod1State.Authz.UpsertRelationships(ctx, []authz.Relationship{
		{
			ResourceType: authz.TypeTenantOrg,
			ResourceID:   id.DemoTenantFjordBankID,
			Relation:     "client_operator",
			SubjectType:  authz.TypeUser,
			SubjectID:    fbClientITActor,
		},
	}); err != nil {
		t.Fatalf("UpsertRelationships(fbClientITActor): %v", err)
	}
	clientITToken, err := pod2State.TokenAuth.MintDevToken(fbClientITActor, "client_it_staff", id.DemoTenantFjordBankID, time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatalf("MintDevToken(client_it_staff): %v", err)
	}
	opsClientITPod2 := openmspv1connect.NewOperationsServiceClient(
		pod2Srv.Client(),
		pod2Srv.URL,
		connect.WithInterceptors(m4BearerInterceptor{token: clientITToken}),
	)
	if _, err := opsClientITPod2.DeleteAttachment(ctx, connect.NewRequest(&v1.DeleteAttachmentRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: upRes.Msg.AttachmentId,
	})); err != nil {
		t.Fatalf("expected client_it_staff DeleteAttachment on tenant_internal attachment under PG17 RLS to succeed, got %v", err)
	}

	// =========================================================================
	// 4. Disguised SVG XSS Rejection + S3 Object Deletion & 30m Orphan Reaper
	// =========================================================================
	svgXSS := []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(document.domain)"></svg>`)
	svgSum := sha256.Sum256(svgXSS)
	svgHex := hex.EncodeToString(svgSum[:])
	xssUp, err := opsPod1.CreateAttachmentUploadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentUploadUrlRequest{
		TenantId:     id.DemoTenantFjordBankID,
		WorkItemId:   id.DemoWorkItemFjordBank1042ID,
		Visibility:   v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		Filename:     "sneaky-xss.png",
		ContentType:  "image/png",
		ByteSize:     int64(len(svgXSS)),
		Sha256Digest: svgHex,
	}))
	if err != nil {
		t.Fatalf("CreateAttachmentUploadUrl disguised SVG: %v", err)
	}
	xssPutReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, xssUp.Msg.PresignedPutUrl, bytes.NewReader(svgXSS))
	xssPutReq.Header.Set("Content-Type", "image/png")
	xssPutReq.Header.Set("X-Amz-Content-Sha256", svgHex)
	xssPutResp, err := http.DefaultClient.Do(xssPutReq)
	if err != nil {
		t.Fatalf("PUT disguised SVG: %v", err)
	}
	xssPutResp.Body.Close()

	if _, err := opsPod1.ConfirmAttachmentUpload(ctx, connect.NewRequest(&v1.ConfirmAttachmentUploadRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: xssUp.Msg.AttachmentId,
	})); err == nil {
		t.Fatalf("expected ConfirmAttachmentUpload to reject disguised SVG payload")
	}
	extractS3KeyFromPresignedURL := func(presigned string) string {
		u, pErr := url.Parse(presigned)
		if pErr != nil {
			t.Fatalf("parse presigned URL: %v", pErr)
		}
		return strings.TrimPrefix(u.Path, "/openmsp-attachments/")
	}

	xssKey := extractS3KeyFromPresignedURL(xssUp.Msg.PresignedPutUrl)
	if rc, _, hErr := directS3.OpenObject(ctx, "openmsp-attachments", xssKey); !errors.Is(hErr, storage.ErrObjectNotFound) {
		if rc != nil {
			_ = rc.Close()
		}
		t.Fatalf("expected disguised SVG object to be deleted from SeaweedFS, got err=%v", hErr)
	}

	// Unconfirmed pending_upload orphan reaper (>30m)
	orphanBytes := []byte("unconfirmed orphan diagnostic bundle\n")
	orphanSum := sha256.Sum256(orphanBytes)
	orphanHex := hex.EncodeToString(orphanSum[:])
	orphanUp, err := opsPod1.CreateAttachmentUploadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentUploadUrlRequest{
		TenantId:     id.DemoTenantFjordBankID,
		WorkItemId:   id.DemoWorkItemFjordBank1042ID,
		Visibility:   v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		Filename:     "orphan.txt",
		ContentType:  "text/plain",
		ByteSize:     int64(len(orphanBytes)),
		Sha256Digest: orphanHex,
	}))
	if err != nil {
		t.Fatalf("CreateAttachmentUploadUrl orphan: %v", err)
	}
	orphanPutReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, orphanUp.Msg.PresignedPutUrl, bytes.NewReader(orphanBytes))
	orphanPutReq.Header.Set("Content-Type", "text/plain")
	orphanPutReq.Header.Set("X-Amz-Content-Sha256", orphanHex)
	orphanPutResp, err := http.DefaultClient.Do(orphanPutReq)
	if err != nil {
		t.Fatalf("PUT orphan: %v", err)
	}
	orphanPutResp.Body.Close()

	reapedCount, err := pod1State.ReapExpiredPendingAttachmentsAt(ctx, time.Now().UTC().Add(35*time.Minute), 30*time.Minute)
	if err != nil {
		t.Fatalf("ReapExpiredPendingAttachmentsAt: %v", err)
	}
	if reapedCount < 1 {
		t.Fatalf("expected at least 1 expired pending_upload attachment reaped, got %d", reapedCount)
	}
	orphanKey := extractS3KeyFromPresignedURL(orphanUp.Msg.PresignedPutUrl)
	if rc, _, hErr := directS3.OpenObject(ctx, "openmsp-attachments", orphanKey); !errors.Is(hErr, storage.ErrObjectNotFound) {
		if rc != nil {
			_ = rc.Close()
		}
		t.Fatalf("expected reaped orphan object to be deleted from SeaweedFS, got err=%v", hErr)
	}

	// =========================================================================
	// 5. S3 Object Lock WORM RFC-6962 Merkle Anchoring + Proof + CLI Verify
	// =========================================================================
	sealRes, err := auditPod1.SealMerkleAnchor(ctx, connect.NewRequest(&v1.SealMerkleAnchorRequest{
		TenantId:        id.DemoTenantFjordBankID,
		MaxBatchEntries: 256,
	}))
	if err != nil {
		t.Fatalf("SealMerkleAnchor: %v", err)
	}
	if sealRes.Msg.NoUnanchoredEntries || sealRes.Msg.Anchor == nil {
		t.Fatalf("expected live WORM Merkle anchor to seal unanchored audit entries")
	}
	expectedWormPrefix := "s3://openmsp-audit-worm/tenants/" + id.DemoTenantFjordBankID + "/merkle/"
	if !strings.HasPrefix(sealRes.Msg.Anchor.WormObjectUri, expectedWormPrefix) {
		t.Fatalf("unexpected WORM URI: %s (want prefix %s)", sealRes.Msg.Anchor.WormObjectUri, expectedWormPrefix)
	}

	proofRes, err := auditPod1.GetMerkleProof(ctx, connect.NewRequest(&v1.GetMerkleProofRequest{
		TenantId:  id.DemoTenantFjordBankID,
		TenantSeq: sealRes.Msg.Anchor.FromSeq,
	}))
	if err != nil {
		t.Fatalf("GetMerkleProof: %v", err)
	}
	if !proofRes.Msg.ProofVerified || !proofRes.Msg.WormObjectVerified {
		t.Fatalf("expected proof_verified=true & worm_object_verified=true, got %+v", proofRes.Msg)
	}
	steps := make([]audit.ProofStep, len(proofRes.Msg.ProofPath))
	for i, st := range proofRes.Msg.ProofPath {
		steps[i] = audit.ProofStep{
			SiblingHashSHA256: st.SiblingHashSha256,
			SiblingIsLeft:     st.SiblingIsLeft,
		}
	}
	leafIndex := proofRes.Msg.TenantSeq - proofRes.Msg.Anchor.FromSeq
	treeSize := proofRes.Msg.Anchor.ToSeq - proofRes.Msg.Anchor.FromSeq + 1
	if !audit.VerifyInclusionProofAt(proofRes.Msg.EntryHashSha256, proofRes.Msg.Anchor.MerkleRootSha256, leafIndex, treeSize, steps) {
		t.Fatalf("independent RFC-6962 VerifyInclusionProofAt failed")
	}

	verifyRes, err := auditPod1.VerifyAuditChain(ctx, connect.NewRequest(&v1.VerifyAuditChainRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if !verifyRes.Msg.ChainIntact || !verifyRes.Msg.OpenbaoHmacsVerified || !verifyRes.Msg.WormAnchorsVerified || verifyRes.Msg.VerifiedAnchorCount < 1 {
		t.Fatalf("VerifyAuditChain WORM verification failed: %+v", verifyRes.Msg)
	}

	// Verify `openmsp audit verify` CLI against live Control Plane + SeaweedFS WORM
	cliCmd := exec.CommandContext(
		ctx,
		"go", "run", "./cmd/openmsp",
		"--server", pod1Srv.URL,
		"--token", astridToken,
		"audit", "verify",
		"--tenant", id.DemoTenantFjordBankID,
	)
	cliCmd.Dir = rootDir
	cliOut, err := cliCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("openmsp audit verify CLI failed: %v\n%s", err, string(cliOut))
	}
	if !strings.Contains(string(cliOut), "WORM Anchors Verified: true") {
		t.Fatalf("expected CLI output to confirm WORM Anchors Verified: true, got:\n%s", string(cliOut))
	}

	// =========================================================================
	// 6. Server-Side Blueprint JSON-Schema + Layer-2 Narrowing + Multi-Pod Live
	//    WAL-to-JetStream `StreamAgentTrace` + Cross-Pod Cache Key & Logout!
	// =========================================================================
	syncPod1 := openmspv1connect.NewSyncServiceClient(pod1Srv.Client(), pod1Srv.URL, authOpt)
	syncPod2 := openmspv1connect.NewSyncServiceClient(pod2Srv.Client(), pod2Srv.URL, authOptPod2)
	keyPod1, err := syncPod1.IssueBrowserCacheSessionKey(ctx, connect.NewRequest(&v1.IssueBrowserCacheSessionKeyRequest{
		BrowserDeviceFingerprint: "e2e-tab-pod1",
	}))
	if err != nil {
		t.Fatalf("IssueBrowserCacheSessionKey pod1: %v", err)
	}
	keyPod2, err := syncPod2.IssueBrowserCacheSessionKey(ctx, connect.NewRequest(&v1.IssueBrowserCacheSessionKeyRequest{
		BrowserDeviceFingerprint: "e2e-tab-pod2",
	}))
	if err != nil {
		t.Fatalf("IssueBrowserCacheSessionKey pod2: %v", err)
	}
	if !bytes.Equal(keyPod1.Msg.Aes256GcmKeyMaterial, keyPod2.Msg.Aes256GcmKeyMaterial) {
		t.Fatal("expected Pod 1 and Pod 2 to derive identical AES-256-GCM browser cache key via OpenBao Transit HMAC + NATS KV nonce")
	}
	logoutReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, pod1Srv.URL+"/auth/logout", nil)
	logoutReq.Header.Set("Authorization", "Bearer "+astridToken)
	logoutResp, err := pod1Srv.Client().Do(logoutReq)
	if err != nil || logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /auth/logout on Pod 1 failed: err=%v resp=%v", err, logoutResp)
	}
	_ = logoutResp.Body.Close()

	keyPod2AfterLogout, err := syncPod2.IssueBrowserCacheSessionKey(ctx, connect.NewRequest(&v1.IssueBrowserCacheSessionKeyRequest{
		BrowserDeviceFingerprint: "e2e-tab-pod2-after-logout",
	}))
	if err != nil {
		t.Fatalf("IssueBrowserCacheSessionKey pod2 after logout: %v", err)
	}
	if bytes.Equal(keyPod1.Msg.Aes256GcmKeyMaterial, keyPod2AfterLogout.Msg.Aes256GcmKeyMaterial) {
		t.Fatal("expected POST /auth/logout on Pod 1 to rotate NATS KV nonce and change derived AES-256-GCM key on Pod 2")
	}

	_, err = catalogPod1.ApplyTenantBlueprintOverride(ctx, connect.NewRequest(&v1.ApplyTenantBlueprintOverrideRequest{
		TenantId:               id.DemoTenantFjordBankID,
		BlueprintKey:           "k8s.namespace.provision",
		CompatibleMajorVersion: 1,
		SchemaSubtypePatchJson: `{"properties":{"cpu_quota_cores":{"type":"integer","minimum":2,"maximum":16}}}`,
		AutonomyCap:            v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED.Enum(),
		Enabled:                true,
	}))
	if err != nil {
		t.Fatalf("ApplyTenantBlueprintOverride: %v", err)
	}

	// Violates Layer-2 max 16 cores (even though Layer-1 allows 64) -> MUST fail closed!
	_, err = opsPod1.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantFjordBankID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		Title:            "Oversized Namespace Order",
		BlueprintId:      id.DemoBlueprintK8sNamespaceID,
		CustomFieldsJson: `{"namespace_slug":"oversized-ns","environment":"staging","cpu_quota_cores":32,"cost_center":"CC-900"}`,
	}))
	if err == nil {
		t.Fatalf("expected CreateWorkItem to reject cpu_quota_cores=32 exceeding Layer-2 override max 16")
	}

	// Complies with Layer-1 + Layer-2 schema (passing Blueprint Key to verify Key -> UUID canonicalization!)
	validOrder, err := opsPod1.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantFjordBankID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		Title:            "Compliant Production Namespace Order",
		BlueprintId:      "k8s.namespace.provision",
		CustomFieldsJson: `{"namespace_slug":"compliant-prod","environment":"production","cpu_quota_cores":8,"cost_center":"CC-901"}`,
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem compliant blueprint order: %v", err)
	}
	if validOrder.Msg.WorkItem == nil || validOrder.Msg.WorkItem.BlueprintId != id.DemoBlueprintK8sNamespaceID {
		t.Fatalf("expected created work item with canonical Blueprint UUID, got %+v", validOrder.Msg.WorkItem)
	}

	// Multi-Pod Live `StreamAgentTrace`: Create execution on Pod 1, tail live stream on Pod 2,
	// append frames on Pod 1 -> PG 005 trigger -> WAL relay -> NATS JetStream -> Pod 2!
	execRes, err := intelPod1.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{
		TenantId:           id.DemoTenantFjordBankID,
		WorkItemId:         id.DemoWorkItemFjordBank1042ID,
		TemporalWorkflowId: "wf-m4-multipod-trace-" + runTag,
		TemporalRunId:      "run-m4-1",
		LlmProviderModel:   "vllm/qwen2.5-coder:32b",
	}))
	if err != nil {
		t.Fatalf("CreateAgentExecution on Pod 1: %v", err)
	}
	execID := execRes.Msg.Execution.Id

	// client_it_staff MUST be denied StreamAgentTrace on Pod 2!
	intelClientITPod2 := openmspv1connect.NewIntelligenceServiceClient(
		pod2Srv.Client(),
		pod2Srv.URL,
		connect.WithInterceptors(m4BearerInterceptor{token: clientITToken}),
	)
	deniedTrace, dErr := intelClientITPod2.StreamAgentTrace(ctx, connect.NewRequest(&v1.StreamAgentTraceRequest{
		TenantId:         id.DemoTenantFjordBankID,
		AgentExecutionId: execID,
	}))
	if dErr == nil {
		for deniedTrace.Receive() {
		}
		dErr = deniedTrace.Err()
	}
	if connect.CodeOf(dErr) != connect.CodePermissionDenied {
		t.Fatalf("expected client_it_staff StreamAgentTrace on Pod 2 to fail PermissionDenied, got %v", dErr)
	}

	traceStreamPod2, err := intelPod2.StreamAgentTrace(ctx, connect.NewRequest(&v1.StreamAgentTraceRequest{
		TenantId:         id.DemoTenantFjordBankID,
		AgentExecutionId: execID,
	}))
	if err != nil {
		t.Fatalf("StreamAgentTrace on Pod 2: %v", err)
	}

	go func() {
		time.Sleep(150 * time.Millisecond)
		_, _ = intelPod1.AppendAgentTraceFrames(ctx, connect.NewRequest(&v1.AppendAgentTraceFramesRequest{
			TenantId:         id.DemoTenantFjordBankID,
			AgentExecutionId: execID,
			Frames: []*v1.AgentTraceFrame{
				{StepIndex: 1, Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, Summary: "Pod1 WAL Frame 1"},
			},
		}))
		time.Sleep(150 * time.Millisecond)
		_, _ = intelPod1.AppendAgentTraceFrames(ctx, connect.NewRequest(&v1.AppendAgentTraceFramesRequest{
			TenantId:         id.DemoTenantFjordBankID,
			AgentExecutionId: execID,
			Frames: []*v1.AgentTraceFrame{
				{StepIndex: 2, Phase: v1.TracePhase_TRACE_PHASE_COMPLETE, Summary: "Pod1 WAL Frame 2 Complete"},
			},
		}))
	}()

	var pod2Frames []string
	for traceStreamPod2.Receive() {
		pod2Frames = append(pod2Frames, traceStreamPod2.Msg().GetFrame().GetSummary())
	}
	if err := traceStreamPod2.Err(); err != nil {
		t.Fatalf("Pod 2 StreamAgentTrace error: %v", err)
	}
	if len(pod2Frames) != 2 || pod2Frames[0] != "Pod1 WAL Frame 1" || pod2Frames[1] != "Pod1 WAL Frame 2 Complete" {
		t.Fatalf("expected Pod 2 to tail 2 live WAL->JetStream frames from Pod 1, got %v", pod2Frames)
	}
}
