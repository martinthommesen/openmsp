package kms

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
)

func TestLocalProviderEnvelopeAADSubjectDEKCacheEvictionAndShredding(t *testing.T) {
	ctx := context.Background()
	p := NewLocalProvider([]byte("unit-test-audit-hmac-key-0123456789"))

	tenantA := id.DemoTenantFjordBankID
	tenantB := id.DemoTenantOsloLogisticsID
	subjectA := id.DemoActorHenrikID

	if err := p.EnsureBootstrapKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.EnsureTenantKEK(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	if err := p.EnsureTenantKEK(ctx, tenantB); err != nil {
		t.Fatal(err)
	}

	// 1. Audit HMAC sign + verify + tamper detection
	frame := []byte("36:" + tenantA + ";1:1;10:seed.event;")
	sig, err := p.SignAuditFrame(ctx, frame)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := p.VerifyAuditFrame(ctx, frame, sig)
	if err != nil || !ok {
		t.Fatalf("expected valid audit HMAC, got ok=%v err=%v", ok, err)
	}
	tamperedOK, _ := p.VerifyAuditFrame(ctx, []byte("tampered"), sig)
	if tamperedOK {
		t.Fatal("expected tampered frame to fail HMAC verification")
	}

	// 2. Tenant AEAD envelope bound to AAD rejects cross-tenant or wrong-AAD decryption
	aad := []byte(tenantA + "|jcs-hash-1")
	ct, err := p.SealTenantEnvelope(ctx, tenantA, []byte(`{"diff":"secret"}`), aad)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := p.OpenTenantEnvelope(ctx, tenantA, ct, aad)
	if err != nil || string(pt) != `{"diff":"secret"}` {
		t.Fatalf("OpenTenantEnvelope failed: pt=%s err=%v", string(pt), err)
	}
	if _, err := p.OpenTenantEnvelope(ctx, tenantB, ct, aad); err == nil {
		t.Fatal("expected cross-tenant KEK decrypt to fail")
	}
	if _, err := p.OpenTenantEnvelope(ctx, tenantA, ct, []byte("wrong-aad")); err == nil {
		t.Fatal("expected wrong AAD decrypt to fail")
	}

	// 3. Subject DEK wrap, Subject-DEK profile seal/open, cache hit, EvictSubjectDEK, and ShredTenantKEK
	wrapped, dek1, err := p.GenerateSubjectDEK(ctx, tenantA, subjectA)
	if err != nil {
		t.Fatal(err)
	}
	profCT, err := SealWithSubjectDEK(dek1, []byte(`{"email":"henrik@fjordbank.no"}`), []byte("profile-aad"))
	if err != nil {
		t.Fatal(err)
	}
	profPT, err := OpenWithSubjectDEK(dek1, profCT, []byte("profile-aad"))
	if err != nil || string(profPT) != `{"email":"henrik@fjordbank.no"}` {
		t.Fatalf("OpenWithSubjectDEK failed: %v", err)
	}
	if _, err := OpenWithSubjectDEK(dek1, profCT, []byte("wrong-aad")); err == nil {
		t.Fatal("expected wrong AAD on OpenWithSubjectDEK to fail")
	}

	dek2, err := p.UnwrapSubjectDEK(ctx, tenantA, subjectA, wrapped)
	if err != nil || !bytes.Equal(dek1, dek2) {
		t.Fatalf("UnwrapSubjectDEK mismatch: err=%v", err)
	}
	p.EvictSubjectDEK(tenantA, subjectA)

	// After ShredTenantKEK, both cached and uncached unwrap + envelope decrypt MUST fail permanently!
	if err := p.ShredTenantKEK(ctx, tenantA); err != nil {
		t.Fatal(err)
	}
	if _, err := p.UnwrapSubjectDEK(ctx, tenantA, subjectA, wrapped); err == nil {
		t.Fatal("expected UnwrapSubjectDEK after ShredTenantKEK to fail")
	}
	if _, err := p.OpenTenantEnvelope(ctx, tenantA, ct, aad); err == nil {
		t.Fatal("expected OpenTenantEnvelope after ShredTenantKEK to fail")
	}
}

func TestOpenBaoTransitProviderTLSResurrectionOutageAndEvictionRace(t *testing.T) {
	ctx := context.Background()
	var (
		mu              sync.Mutex
		keys            = map[string]bool{}
		simulateOutage  atomic.Bool
		encryptAttempts atomic.Int32
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "bao-token-test" {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		// Least-privilege token: forbid `/v1/sys/mounts`!
		if strings.HasPrefix(r.URL.Path, "/v1/sys/mounts") {
			http.Error(w, `{"errors":["1 error occurred: permission denied on sys/mounts"]}`, http.StatusForbidden)
			return
		}
		if simulateOutage.Load() {
			http.Error(w, `{"errors":["Vault is sealed"]}`, http.StatusServiceUnavailable)
			return
		}

		mu.Lock()
		defer mu.Unlock()

		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/transit/keys/") && strings.HasSuffix(r.URL.Path, "/config"):
			keyName := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/transit/keys/"), "/config")
			if !keys[keyName] {
				http.Error(w, `{"errors":["encryption key not found"]}`, http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)

		case strings.HasPrefix(r.URL.Path, "/v1/transit/keys/"):
			keyName := strings.TrimPrefix(r.URL.Path, "/v1/transit/keys/")
			switch r.Method {
			case http.MethodGet:
				if !keys[keyName] {
					http.Error(w, `{"errors":["encryption key not found"]}`, http.StatusNotFound)
					return
				}
				_, _ = w.Write([]byte(`{"data":{"name":"` + keyName + `"}}`))
			case http.MethodPost:
				keys[keyName] = true
				w.WriteHeader(http.StatusNoContent)
			case http.MethodDelete:
				delete(keys, keyName)
				w.WriteHeader(http.StatusNoContent)
			}

		case strings.HasPrefix(r.URL.Path, "/v1/transit/encrypt/"):
			encryptAttempts.Add(1)
			keyName := strings.TrimPrefix(r.URL.Path, "/v1/transit/encrypt/")
			// Real OpenBao would auto-create `keys[keyName] = true` here if called!
			keys[keyName] = true
			var body struct {
				Plaintext string `json:"plaintext"`
				Context   string `json:"context"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			_, _ = w.Write([]byte(`{"data":{"ciphertext":"vault:v1:` + body.Context + `:` + body.Plaintext + `"}}`))

		case strings.HasPrefix(r.URL.Path, "/v1/transit/decrypt/"):
			keyName := strings.TrimPrefix(r.URL.Path, "/v1/transit/decrypt/")
			if !keys[keyName] {
				http.Error(w, `{"errors":["encryption key not found"]}`, http.StatusBadRequest)
				return
			}
			var body struct {
				Ciphertext string `json:"ciphertext"`
				Context    string `json:"context"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			prefix := "vault:v1:" + body.Context + ":"
			if !strings.HasPrefix(body.Ciphertext, prefix) {
				http.Error(w, `{"errors":["unable to decrypt"]}`, http.StatusBadRequest)
				return
			}
			ptB64 := strings.TrimPrefix(body.Ciphertext, prefix)
			_, _ = w.Write([]byte(`{"data":{"plaintext":"` + ptB64 + `"}}`))
		}
	}))
	defer srv.Close()

	// Write server's self-signed TLS cert to a temporary PEM file to exercise `TLSCACertFile`!
	caPath := filepath.Join(t.TempDir(), "openbao-ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	podA, err := NewOpenBaoTransitProvider(OpenBaoConfig{
		Addr:          srv.URL,
		Token:         "bao-token-test",
		TransitMount:  "transit",
		TLSCACertFile: caPath,
	})
	if err != nil {
		t.Fatalf("NewOpenBaoTransitProvider podA: %v", err)
	}
	podB, err := NewOpenBaoTransitProvider(OpenBaoConfig{
		Addr:          srv.URL,
		Token:         "bao-token-test",
		TransitMount:  "transit",
		TLSCACertFile: caPath,
	})
	if err != nil {
		t.Fatalf("NewOpenBaoTransitProvider podB: %v", err)
	}

	// 1. Least-privilege EnsureBootstrapKeys succeeds even when `/v1/sys/mounts` returns 403!
	if err := podA.EnsureBootstrapKeys(ctx); err != nil {
		t.Fatalf("EnsureBootstrapKeys failed under least-privilege token: %v", err)
	}

	tenantID := id.DemoTenantFjordBankID
	subjectID := id.DemoActorHenrikID
	if err := podA.EnsureTenantKEK(ctx, tenantID); err != nil {
		t.Fatalf("EnsureTenantKEK: %v", err)
	}

	wrapped, dek, err := podA.GenerateSubjectDEK(ctx, tenantID, subjectID)
	if err != nil {
		t.Fatalf("GenerateSubjectDEK: %v", err)
	}

	// 2. Eviction TOCTOU race test on Pod B: evict subject mid-unwrap and prove cache stays empty!
	podB.unwrapHook = func() {
		podB.EvictSubjectDEK(tenantID, subjectID)
	}
	unwrapped, err := podB.UnwrapSubjectDEK(ctx, tenantID, subjectID, wrapped)
	if err != nil || !bytes.Equal(dek, unwrapped) {
		t.Fatalf("UnwrapSubjectDEK on podB: %v", err)
	}
	podB.unwrapHook = nil
	if _, cached, _ := podB.cache.getOrGen(tenantID, subjectID, wrapped, time.Now().UTC()); cached {
		t.Fatal("TOCTOU regression: stale Subject DEK was cached after concurrent EvictSubjectDEK!")
	}

	// 3. HTTP 503 outage MUST NOT be misclassified as `ErrKeyShredded`!
	simulateOutage.Store(true)
	_, err = podB.OpenTenantEnvelope(ctx, tenantID, wrapped, subjectDEKAAD(tenantID, subjectID))
	if err == nil || errors.Is(err, ErrKeyShredded) {
		t.Fatalf("expected non-shredded 503 error, got %v", err)
	}
	simulateOutage.Store(false)

	// 4. Wrong AAD (`400 unable to decrypt`) MUST NOT be misclassified as `ErrKeyShredded`!
	_, err = podB.OpenTenantEnvelope(ctx, tenantID, wrapped, []byte("wrong-aad"))
	if err == nil || errors.Is(err, ErrKeyShredded) {
		t.Fatalf("expected non-shredded AAD error, got %v", err)
	}

	// 5. ShredTenantKEK on Pod A -> `SealTenantEnvelope` on a fresh Pod C MUST NOT hit `/encrypt` (no resurrection)!
	if err := podA.ShredTenantKEK(ctx, tenantID); err != nil {
		t.Fatalf("ShredTenantKEK: %v", err)
	}
	podC, err := NewOpenBaoTransitProvider(OpenBaoConfig{
		Addr:          srv.URL,
		Token:         "bao-token-test",
		TransitMount:  "transit",
		TLSCACertFile: caPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	beforeEncrypts := encryptAttempts.Load()
	_, err = podC.SealTenantEnvelope(ctx, tenantID, []byte("post-shred-write"), []byte("aad"))
	if !errors.Is(err, ErrKeyShredded) {
		t.Fatalf("expected ErrKeyShredded on post-shred SealTenantEnvelope, got %v", err)
	}
	if encryptAttempts.Load() != beforeEncrypts {
		t.Fatal("post-shred resurrection bug: /v1/transit/encrypt was invoked for a deleted KEK!")
	}
}
