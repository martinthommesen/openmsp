package storage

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

	"github.com/martinthommesen/openmsp/schemas/attachments"
)

func TestSigV4PresigningPinnedHeadersAndSplitEndpoints(t *testing.T) {
	fixedNow := time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)
	client, err := NewS3Client(S3Config{
		InternalEndpoint: "http://openmsp-seaweedfs:8333",
		PublicEndpoint:   "https://s3.openmsp.example.com",
		Region:           "eu-north-1",
		AccessKeyID:      "AKIAOPENMSPTEST",
		SecretAccessKey:  "super-secret-s3-signing-key",
		Now:              func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}

	sample := []byte("crash log line\n")
	sum := sha256.Sum256(sample)
	sampleHex := hex.EncodeToString(sum[:])

	putURL, err := client.PresignPutURL(
		client.AttachmentsBucket(),
		"tenants/t1/attachments/a1/ crash log (1).txt",
		15*time.Minute,
		int64(len(sample)),
		sampleHex,
		"text/plain",
	)
	if err != nil {
		t.Fatalf("PresignPutURL: %v", err)
	}
	if !strings.HasPrefix(putURL, "https://s3.openmsp.example.com/openmsp-attachments/tenants/t1/attachments/a1/%20crash%20log%20%281%29.txt?") {
		t.Fatalf("expected presigned PUT URL on public endpoint with %%20 encoding, got %s", putURL)
	}
	if !strings.Contains(putURL, "X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost%3Bx-amz-content-sha256") {
		t.Fatalf("expected SigV4 PresignPutURL to pin content-length, content-type, host, and x-amz-content-sha256, got %s", putURL)
	}
	if strings.Contains(putURL, "openmsp-seaweedfs") || strings.Contains(putURL, "+") {
		t.Fatalf("presigned URL leaked internal endpoint or '+' space encoding: %s", putURL)
	}

	getURL, err := client.PresignGetURL(client.AttachmentsBucket(), "tenants/t1/attachments/a1/report.pdf", 5*time.Minute, `evil";%..\r\nSet-Cookie:x=1.pdf`, "application/pdf")
	if err != nil {
		t.Fatalf("PresignGetURL: %v", err)
	}
	if !strings.Contains(getURL, "response-content-disposition=attachment%3B%20filename%3D") {
		t.Fatalf("expected forced attachment response-content-disposition in presigned GET URL: %s", getURL)
	}
	if strings.Contains(strings.ToLower(getURL), "set-cookie%3a") && strings.Contains(getURL, "%0D") {
		t.Fatalf("expected CR/LF/quote characters sanitized from filename: %s", getURL)
	}
}

func TestSanitizeFilenameAndFullStreamMarkupAndExtensionAllowlist(t *testing.T) {
	// SanitizeAttachmentFilename strips '%', collapses '..', and preserves UTF-8 + extension
	san := SanitizeAttachmentFilename("cpu_98%..trace_" + strings.Repeat("å", 90) + ".log")
	if strings.Contains(san, "%") || strings.Contains(san, "..") || !strings.HasSuffix(san, ".log") || len(san) > 160 {
		t.Fatalf("unexpected sanitized filename %q (len=%d)", san, len(san))
	}

	// Disallowed executable/archive extensions (.jar, .apk, .html) MUST be rejected
	if attachments.MediaType("exploit.jar", "application/zip") != "" {
		t.Fatal("expected .jar extension to be disallowed")
	}
	if attachments.MediaType("app.apk", "application/zip") != "" {
		t.Fatal("expected .apk extension to be disallowed")
	}

	validPDF := []byte("%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /URI >> >>\nendobj\n")
	sum := sha256.Sum256(validPDF)
	pdfHex := hex.EncodeToString(sum[:])

	res, err := VerifyUploadedAttachmentStream(bytes.NewReader(validPDF), int64(len(validPDF)), 1024*1024, pdfHex, "application/pdf", "runbook.pdf")
	if err != nil {
		t.Fatalf("expected valid PDF to pass verification, got %v", err)
	}
	if res.VerifiedContentType != "application/pdf" || res.ByteSize != int64(len(validPDF)) {
		t.Fatalf("unexpected verified PDF result: %+v", res)
	}

	// Disguised SVG XSS uploaded with image/png Content-Type MUST be rejected!
	svgXSS := []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(document.domain)"></svg>`)
	xssSum := sha256.Sum256(svgXSS)
	xssHex := hex.EncodeToString(xssSum[:])
	if _, err := VerifyUploadedAttachmentStream(bytes.NewReader(svgXSS), int64(len(svgXSS)), 1024*1024, xssHex, "image/png", "avatar.png"); !errors.Is(err, ErrDisallowedAttachmentMIME) {
		t.Fatalf("expected disguised SVG XSS to fail with ErrDisallowedAttachmentMIME, got %v", err)
	}

	// Active HTML/SVG hidden AFTER 8192 bytes of clean log padding MUST ALSO be rejected by full-stream scan!
	paddedXSS := append(bytes.Repeat([]byte("2026-12-22 INFO normal diagnostic line\n"), 260), []byte("\n<script>fetch('https://evil.example')</script>\n")...)
	padSum := sha256.Sum256(paddedXSS)
	padHex := hex.EncodeToString(padSum[:])
	if _, err := VerifyUploadedAttachmentStream(bytes.NewReader(paddedXSS), int64(len(paddedXSS)), 1024*1024, padHex, "text/plain", "padded.log"); !errors.Is(err, ErrDisallowedAttachmentMIME) {
		t.Fatalf("expected >4096B offset script payload in text stream to fail with ErrDisallowedAttachmentMIME, got %v", err)
	}

	// Tampered byte with valid PNG magic header MUST fail SHA-256 verification!
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x01, 0x02}
	if _, err := VerifyUploadedAttachmentStream(bytes.NewReader(pngBytes), int64(len(pngBytes)), 1024*1024, pdfHex, "image/png", "shot.png"); !errors.Is(err, ErrAttachmentDigestMismatch) {
		t.Fatalf("expected mismatched SHA-256 to fail with ErrAttachmentDigestMismatch, got %v", err)
	}

	// Oversized stream MUST abort without reading beyond maxBytes+1!
	if _, err := VerifyUploadedAttachmentStream(bytes.NewReader(validPDF), 10, 16, pdfHex, "application/pdf", "big.pdf"); !errors.Is(err, ErrAttachmentTooLarge) {
		t.Fatalf("expected oversized stream to fail with ErrAttachmentTooLarge, got %v", err)
	}
}

func TestMemoryObjectStorePinnedPutSignedGetAndWORMImmutability(t *testing.T) {
	ctx := context.Background()
	mem := NewMemoryObjectStore("", 1024*1024)
	mux := http.NewServeMux()
	mux.Handle("/dev-s3/", mem.ServePresignedHTTP("/dev-s3"))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mem.SetPublicBaseURL(srv.URL + "/dev-s3")

	payload := []byte("2026-12-22T20:00:00Z ERROR pg_pool max_connections reached\n")
	pSum := sha256.Sum256(payload)
	pHex := hex.EncodeToString(pSum[:])

	putURL, err := mem.PresignPutURL(mem.AttachmentsBucket(), "tenants/t1/attachments/a1/diag.log", 5*time.Minute, int64(len(payload)), pHex, "text/plain")
	if err != nil {
		t.Fatalf("PresignPutURL: %v", err)
	}

	// Oversized / mismatched upload against pinned 59-byte presigned URL MUST fail with 403!
	badReq, _ := http.NewRequest(http.MethodPut, putURL, bytes.NewReader(bytes.Repeat([]byte("A"), 2048)))
	badReq.Header.Set("Content-Type", "text/plain")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("bad PUT request error: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected mismatched byte-length PUT to be rejected with 403, got %d", badResp.StatusCode)
	}

	// CORS OPTIONS preflight succeeds
	optReq, _ := http.NewRequest(http.MethodOptions, putURL, nil)
	optReq.Header.Set("Origin", "http://localhost:5173")
	optResp, err := http.DefaultClient.Do(optReq)
	if err != nil || optResp.StatusCode != http.StatusNoContent || optResp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("expected CORS OPTIONS 204 with Access-Control-Allow-Origin, got err=%v resp=%v", err, optResp)
	}
	_ = optResp.Body.Close()

	req, _ := http.NewRequest(http.MethodPut, putURL, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-Amz-Content-Sha256", pHex)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("presigned PUT failed: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	getURL, err := mem.PresignGetURL(mem.AttachmentsBucket(), "tenants/t1/attachments/a1/diag.log", 5*time.Minute, "diag.log", "text/plain")
	if err != nil {
		t.Fatalf("PresignGetURL: %v", err)
	}
	// Rewriting response-content-type=text/html MUST invalidate HMAC signature!
	tamperedGetURL := strings.Replace(getURL, "response-content-type=text%2Fplain", "response-content-type=text%2Fhtml", 1)
	tamperedResp, err := http.Get(tamperedGetURL)
	if err != nil {
		t.Fatalf("tampered GET error: %v", err)
	}
	_ = tamperedResp.Body.Close()
	if tamperedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected tampered response-content-type GET to fail 403, got %d", tamperedResp.StatusCode)
	}

	getResp, err := http.Get(getURL)
	if err != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("presigned GET failed: err=%v status=%v", err, getResp)
	}
	defer getResp.Body.Close()
	if disp := getResp.Header.Get("Content-Disposition"); !strings.HasPrefix(disp, "attachment;") {
		t.Fatalf("expected Content-Disposition: attachment, got %q", disp)
	}
	gotBytes, _ := io.ReadAll(getResp.Body)
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded payload mismatch: %q", string(gotBytes))
	}

	// Verify WORM immutability, ListWORMObjects, and dedicated WORM bucket enforcement!
	wormURI, err := mem.PutWORMObject(ctx, "tenants/t1/merkle/1-10.json", []byte(`{"merkle_root":"abc"}`), "application/json", time.Now().UTC().Add(24*time.Hour))
	if err != nil {
		t.Fatalf("PutWORMObject: %v", err)
	}
	if _, err := mem.PutWORMObject(ctx, "tenants/t1/merkle/1-10.json", []byte(`{"tampered":true}`), "application/json", time.Now().UTC().Add(24*time.Hour)); !errors.Is(err, ErrWORMImmutable) {
		t.Fatalf("expected WORM overwrite to fail with ErrWORMImmutable, got %v", err)
	}
	if err := mem.DeleteObject(ctx, mem.AuditWORMBucket(), "tenants/t1/merkle/1-10.json"); !errors.Is(err, ErrWORMImmutable) {
		t.Fatalf("expected WORM delete to fail with ErrWORMImmutable, got %v", err)
	}
	if _, _, err := mem.GetWORMObject(ctx, "s3://openmsp-attachments/tenants/t1/attachments/a1/diag.log"); err == nil {
		t.Fatal("expected GetWORMObject redirected to mutable attachments bucket to fail closed")
	}
	listed, err := mem.ListWORMObjects(ctx, "tenants/t1/merkle/")
	if err != nil || len(listed) != 1 || listed[0].Key != "tenants/t1/merkle/1-10.json" {
		t.Fatalf("unexpected ListWORMObjects: err=%v listed=%+v", err, listed)
	}
	wormData, meta, err := mem.GetWORMObject(ctx, wormURI)
	if err != nil || meta.ObjectLockMode != "COMPLIANCE" || string(wormData) != `{"merkle_root":"abc"}` {
		t.Fatalf("unexpected GetWORMObject result: err=%v meta=%+v data=%s", err, meta, string(wormData))
	}
}

func TestAttachmentFormatMustMatchContent(t *testing.T) {
	for _, tc := range []struct{ filename, declared, contents, want string }{
		{"logs.txt", "text/plain", "%PDF-1.7", ""},
		{"export.pdf", "application/pdf", "plain text", ""},
		{"export.pdf", "image/png", "%PDF-1.7", ""},
		{"export.png", "", "%PDF-1.7", ""},
		{"report.PDF", "application/octet-stream", "%PDF-1.7", "application/pdf"},
		{"report.yaml", "text/x-yaml", "name: result", "application/yaml"},
		{"log.csv", "text/plain; charset=utf-8", "time,event\n", "text/csv"},
		{"report.log", "text/x-log", "2026-12-21 notice", "text/plain"},
		{"report.zip", "application/x-zip-compressed", "PK\x03\x04", "application/zip"},
	} {
		t.Run(tc.filename+" "+tc.declared, func(t *testing.T) {
			mime, err := DetectAllowedMagicMIME([]byte(tc.contents), tc.declared, tc.filename)
			if tc.want == "" {
				if !errors.Is(err, ErrDisallowedAttachmentMIME) {
					t.Fatalf("accepted as %q: %v", mime, err)
				}
			} else if err != nil || mime != tc.want {
				t.Fatalf("got %q: %v, want %q", mime, err, tc.want)
			}
		})
	}
}
