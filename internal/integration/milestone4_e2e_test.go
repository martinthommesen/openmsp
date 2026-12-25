package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/server"
	"github.com/martinthommesen/openmsp/internal/storage"
	"github.com/martinthommesen/openmsp/internal/testutil"
	"google.golang.org/protobuf/proto"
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

func TestLiveMilestone4SeaweedFSS3WORMMultiPodTraceAndBlueprints(t *testing.T) {
	requireDocker(t)

	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()

	rootDir := repoRootDir(t)
	services := startLiveStack(t, ctx, stackNeeds{seaweed: true})

	// Split-Endpoint Public S3 Gateway (`s3.<domain>` equivalent): preserves incoming `Host` header
	// so SigV4 signatures minted against `S3PublicEndpoint` validate cleanly at SeaweedFS!
	seaweedTargetURL, err := url.Parse(services.s3Endpoint)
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

	if s3PublicEndpoint == services.s3Endpoint {
		t.Fatalf("expected distinct internal (%s) and public (%s) S3 endpoints", services.s3Endpoint, s3PublicEndpoint)
	}

	directS3, err := storage.NewS3Client(storage.S3Config{
		InternalEndpoint:  services.s3Endpoint,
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
	waitReady(t, ctx, "SeaweedFS S3 3.80", 35*time.Second, func(ctx context.Context) error {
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
		PostgresBootstrapDSN: services.pgSuperDSN,
		PostgresAppDSN:       services.pgAppDSN,
		PostgresAppPassword:  pgAppPass,
		PostgresWALPassword:  pgWALPass,
		OpenBaoAddr:          services.baoAddr,
		OpenBaoToken:         baoRootToken,
		OpenBaoTransitMount:  "transit",
		SpiceDBAddr:          services.spiceAddr,
		SpiceDBPSK:           spicePSK,
		SpiceDBInsecure:      true,
		NATSURL:              services.natsURL,
		Neo4jBoltURIs:        []string{services.neoURI},
		Neo4jUsername:        "neo4j",
		Neo4jPassword:        neo4jPass,
		S3InternalEndpoint:   services.s3Endpoint,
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
			K8sConnectorEnabled:    true,
			Profile:                "k3d-dev",
			Storage:                drivers.StoragePostgres,
			Stream:                 drivers.StreamNATS,
			Authz:                  drivers.AuthzSpiceDB,
			KMS:                    drivers.KMSOpenBao,
			Graph:                  drivers.GraphNeo4j,
			PostgresAppDSN:         services.pgAppDSN,
			PostgresReplicationDSN: services.pgReplDSN,
			NATSURL:                services.natsURL,
			SpiceDBAddr:            services.spiceAddr,
			SpiceDBPresharedKey:    spicePSK,
			SpiceDBInsecure:        true,
			OpenBaoAddr:            services.baoAddr,
			OpenBaoToken:           baoRootToken,
			OpenBaoTransitMount:    "transit",
			OpenBaoKVSecretMount:   "secret",
			Neo4jBoltURIs:          []string{services.neoURI},
			Neo4jUsername:          "neo4j",
			Neo4jPassword:          neo4jPass,
			Neo4jMaxReplicationLag: 5 * time.Second,
			S3ObjectStoreDriver:    "s3",
			S3InternalEndpoint:     services.s3Endpoint,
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
	if st := confRes.Msg.Attachment.GetUploadStatus(); st != v1.AttachmentUploadStatus_ATTACHMENT_UPLOAD_STATUS_VERIFIED {
		t.Fatalf("expected upload_status=VERIFIED, got %q", st)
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
	if _, err := pod1State.Authz.WriteRelationships(ctx, authz.Changes{Touch: []authz.Relationship{
		{
			ResourceType: authz.TypeTenantOrg,
			ResourceID:   id.DemoTenantFjordBankID,
			Relation:     "client_operator",
			SubjectType:  authz.TypeUser,
			SubjectID:    fbClientITActor,
		},
	}}); err != nil {
		t.Fatalf("WriteRelationships(fbClientITActor): %v", err)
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
		IdempotencyKey:  id.NewV7(),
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
	t.Run("shared_browser_cache", func(t *testing.T) {
		checkSharedBrowserCache(t, ctx, pod1Srv, pod2Srv, authOpt, authOptPod2, astridToken)
	})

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

	testutil.ConfigureNamespace(t, openmspv1connect.NewConnectorServiceClient(pod1Srv.Client(), pod1Srv.URL, authOpt), id.DemoTenantFjordBankID)
	// Violates Layer-2 max 16 cores (even though Layer-1 allows 64) -> MUST fail closed!
	_, err = opsPod1.CreateWorkItem(ctx, connect.NewRequest(testutil.NamespaceOrder(id.DemoTenantFjordBankID, "Oversized Namespace Order", id.DemoBlueprintK8sNamespaceID,
		`{"namespace_slug":"oversized-ns","environment":"staging","cpu_quota_cores":32,"cost_center":"CC-900"}`)))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected invalid argument for cpu_quota_cores=32 exceeding Layer-2 max 16, got %v", err)
	}

	// Complies with Layer-1 + Layer-2 schema (passing Blueprint Key to verify Key -> UUID canonicalization!)
	validOrder, err := opsPod1.CreateWorkItem(ctx, connect.NewRequest(testutil.NamespaceOrder(id.DemoTenantFjordBankID, "Compliant Production Namespace Order", "k8s.namespace.provision",
		`{"namespace_slug":"compliant-prod","environment":"production","cpu_quota_cores":8,"cost_center":"CC-901"}`)))
	if err != nil {
		t.Fatalf("CreateWorkItem compliant blueprint order: %v", err)
	}
	if validOrder.Msg.WorkItem == nil || validOrder.Msg.WorkItem.BlueprintId != id.DemoBlueprintK8sNamespaceID {
		t.Fatalf("expected created work item with canonical Blueprint UUID, got %+v", validOrder.Msg.WorkItem)
	}
	if got := validOrder.Msg.WorkItem.AssignedTeamId; got != id.DemoTeamFjordPlatformID {
		t.Fatalf("production namespace routed to %q, want FjordBank platform team", got)
	}

	// Multi-Pod Live `StreamAgentTrace`: Create execution on Pod 1, tail live stream on Pod 2,
	// A stream on the second replica must match the committed history on the first.
	execRes, err := intelPod1.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{
		IdempotencyKey:     id.NewV7(),
		TenantId:           id.DemoTenantFjordBankID,
		WorkItemId:         id.DemoWorkItemFjordBank1042ID,
		TemporalWorkflowId: "wf-m4-multipod-trace-" + id.NewV7(),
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

	traceCtx, cancelTrace := context.WithTimeout(ctx, 20*time.Second)
	defer cancelTrace()
	traceStreamPod2, err := intelPod2.StreamAgentTrace(traceCtx, connect.NewRequest(&v1.StreamAgentTraceRequest{
		TenantId:         id.DemoTenantFjordBankID,
		AgentExecutionId: execID,
	}))
	if err != nil {
		t.Fatalf("StreamAgentTrace on Pod 2: %v", err)
	}

	defer traceStreamPod2.Close()
	var live []*v1.AgentTraceFrame
	for step, frame := range []*v1.AgentTraceFrame{
		{Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, FrameId: "step-1", Summary: "Pod1 WAL Frame 1"},
		{Phase: v1.TracePhase_TRACE_PHASE_COMPLETE, FrameId: "step-2", Summary: "Proposal sent", TokenizedDetailJson: `{"executionStatus":"WAITING_CHANGE"}`},
		{Phase: v1.TracePhase_TRACE_PHASE_COMPLETE, FrameId: "step-3", Summary: "Deployment verified"},
	} {
		index := int64(step + 1)
		res, err := intelPod1.AppendAgentTraceFrames(traceCtx, connect.NewRequest(&v1.AppendAgentTraceFramesRequest{
			TenantId: id.DemoTenantFjordBankID, AgentExecutionId: execID, Frames: []*v1.AgentTraceFrame{frame},
		}))
		if err != nil {
			t.Fatalf("append frame %d on pod 1: %v", index, err)
		}
		if res.Msg.LatestStepIndex != index {
			t.Fatalf("pod 1 committed step %d, want %d", res.Msg.LatestStepIndex, index)
		}
		if !traceStreamPod2.Receive() {
			t.Fatalf("missing frame %d on pod 2: %v", index, traceStreamPod2.Err())
		}
		got := traceStreamPod2.Msg().GetFrame()
		live = append(live, got)
		if got.GetStepIndex() != index || got.GetPhase() != frame.Phase || got.GetSummary() != frame.Summary {
			t.Fatalf("unexpected frame at step %d: %v", index, got)
		}
	}
	if traceStreamPod2.Receive() || traceStreamPod2.Err() != nil {
		t.Fatalf("expected trace to end cleanly after the terminal frame: %v", traceStreamPod2.Err())
	}
	replay, err := intelPod1.StreamAgentTrace(traceCtx, connect.NewRequest(&v1.StreamAgentTraceRequest{TenantId: id.DemoTenantFjordBankID, AgentExecutionId: execID, SinceStepIndex: 1}))
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	for _, expected := range live[1:] {
		if !replay.Receive() {
			t.Fatalf("missing replayed step %d: %v", expected.StepIndex, replay.Err())
		}
		if actual := replay.Msg().GetFrame(); !proto.Equal(actual, expected) {
			t.Fatalf("live and replayed frames differ: %v vs %v", expected, actual)
		}
	}
	if replay.Receive() || replay.Err() != nil {
		t.Fatalf("unexpected replay result: %v", replay.Err())
	}
}
