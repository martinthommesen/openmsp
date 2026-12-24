package bootstrap

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestZitadelPreflightValidationAndPublicOriginDerivation(t *testing.T) {
	// 1. Missing both RedirectURIs and PostLogoutURIs in production fails cleanly.
	err := ValidateZitadelBootstrapConfig(ZitadelBootstrapConfig{
		AdminURL:    "https://auth.acme.example.com",
		AdminPAT:    "pat-secret-123",
		DevModeHTTP: false,
	})
	if err == nil || !strings.Contains(err.Error(), "RedirectURIs are required when DevModeHTTP is false") {
		t.Fatalf("expected missing RedirectURIs error, got %v", err)
	}

	// 2. Partial config (only RedirectURIs, missing PostLogoutURIs) fails cleanly.
	err = ValidateZitadelBootstrapConfig(ZitadelBootstrapConfig{
		AdminURL:     "https://auth.acme.example.com",
		AdminPAT:     "pat-secret-123",
		RedirectURIs: []string{"https://console.acme.example.com/auth/callback"},
		DevModeHTTP:  false,
	})
	if err == nil || !strings.Contains(err.Error(), "PostLogoutURIs are required when DevModeHTTP is false") {
		t.Fatalf("expected missing PostLogoutURIs error, got %v", err)
	}

	// 3. Partial config (only PostLogoutURIs, missing RedirectURIs) fails cleanly.
	err = ValidateZitadelBootstrapConfig(ZitadelBootstrapConfig{
		AdminURL:       "https://auth.acme.example.com",
		AdminPAT:       "pat-secret-123",
		PostLogoutURIs: []string{"https://console.acme.example.com/"},
		DevModeHTTP:    false,
	})
	if err == nil || !strings.Contains(err.Error(), "RedirectURIs are required when DevModeHTTP is false") {
		t.Fatalf("expected missing RedirectURIs error, got %v", err)
	}

	// 4. Deriving both URI lists from PublicOrigin succeeds in production.
	norm, err := normalizeZitadelBootstrapConfig(ZitadelBootstrapConfig{
		AdminURL:     "https://auth.acme.example.com/",
		AdminPAT:     "pat-secret-123",
		PublicOrigin: "https://console.acme.example.com/",
		DevModeHTTP:  false,
	})
	if err != nil {
		t.Fatalf("expected PublicOrigin derivation to succeed, got %v", err)
	}
	if len(norm.RedirectURIs) != 1 || norm.RedirectURIs[0] != "https://console.acme.example.com/auth/callback" {
		t.Fatalf("unexpected derived RedirectURIs: %v", norm.RedirectURIs)
	}
	if len(norm.PostLogoutURIs) != 1 || norm.PostLogoutURIs[0] != "https://console.acme.example.com/" {
		t.Fatalf("unexpected derived PostLogoutURIs: %v", norm.PostLogoutURIs)
	}

	// 5. Plaintext http:// PublicOrigin is rejected in production.
	err = ValidateZitadelBootstrapConfig(ZitadelBootstrapConfig{
		AdminURL:     "https://auth.acme.example.com",
		AdminPAT:     "pat-secret-123",
		PublicOrigin: "http://console.acme.example.com",
		DevModeHTTP:  false,
	})
	if err == nil || !strings.Contains(err.Error(), "must use https://") {
		t.Fatalf("expected http:// PublicOrigin to fail in production, got %v", err)
	}

	// 6. Run() executes Zitadel preflight BEFORE Stage 1 (even before checking Postgres DSNs!).
	_, runErr := Run(context.Background(), Options{
		Profile:              "production-ha",
		IAMMode:              "bundled-zitadel",
		InitialProviderSlug:  "acme-msp",
		InitialProviderName:  "Acme Managed Ops",
		InitialPlatformAdmin: "admin@acme.example.com",
		ZitadelAdminURL:      "https://auth.acme.example.com",
		ZitadelAdminPAT:      "pat-secret-123",
		// Intentionally omit RedirectURIs, PostLogoutURIs, PublicOrigin, and Postgres DSNs
	})
	if runErr == nil || !strings.Contains(runErr.Error(), "preflight (zitadel oidc bootstrap)") {
		t.Fatalf("expected Run() to fail in Zitadel preflight before Stage 1 migrations, got: %v", runErr)
	}
}

func TestWaitForOpenBaoReadyPollingAndActionableErrors(t *testing.T) {
	ctx := context.Background()

	// 1. Transitions from sealed (503) to unsealed (200) within bounded retries.
	var attempts atomic.Int32
	srvTransition := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sys/health" {
			t.Errorf("unexpected OpenBao health path %q", r.URL.Path)
		}
		n := attempts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"initialized":true,"sealed":true,"standby":false}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"initialized":true,"sealed":false,"standby":false,"version":"2.1.0"}`))
	}))
	defer srvTransition.Close()

	if err := WaitForOpenBaoReady(ctx, srvTransition.URL, "", "", 2*time.Second, 10*time.Millisecond); err != nil {
		t.Fatalf("expected OpenBao transition to ready to succeed, got %v", err)
	}
	if attempts.Load() < 3 {
		t.Fatalf("expected >= 3 polling attempts, got %d", attempts.Load())
	}

	// 2. Uninitialized OpenBao (501) returns actionable error mentioning `bao operator init` & `autoUnseal`.
	srvUninit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		_, _ = w.Write([]byte(`{"initialized":false,"sealed":true}`))
	}))
	defer srvUninit.Close()

	err := WaitForOpenBaoReady(ctx, srvUninit.URL, "", "", 60*time.Millisecond, 15*time.Millisecond)
	if err == nil {
		t.Fatal("expected uninitialized OpenBao to fail readiness wait")
	}
	if !strings.Contains(err.Error(), "uninitialized") || !strings.Contains(err.Error(), "bao operator init") || !strings.Contains(err.Error(), "autoUnseal") {
		t.Fatalf("expected actionable uninitialized error message, got: %v", err)
	}

	// 3. Sealed OpenBao (503) returns actionable error mentioning `sealed` & `autoUnseal` / `unseal`.
	srvSealed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"initialized":true,"sealed":true}`))
	}))
	defer srvSealed.Close()

	err = WaitForOpenBaoReady(ctx, srvSealed.URL, "", "", 60*time.Millisecond, 15*time.Millisecond)
	if err == nil {
		t.Fatal("expected sealed OpenBao to fail readiness wait")
	}
	if !strings.Contains(err.Error(), "sealed") || !strings.Contains(err.Error(), "autoUnseal") {
		t.Fatalf("expected actionable sealed error message, got: %v", err)
	}

	// 4. Standby unsealed OpenBao (429 with initialized=true, sealed=false) is accepted.
	srvStandby := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"initialized":true,"sealed":false,"standby":true}`))
	}))
	defer srvStandby.Close()

	if err := WaitForOpenBaoReady(ctx, srvStandby.URL, "", "", time.Second, 10*time.Millisecond); err != nil {
		t.Fatalf("expected standby unsealed OpenBao to pass readiness check, got %v", err)
	}
}

func TestSeedDemoGating(t *testing.T) {
	// 1. production-ha forbids SeedDemo=true both in shouldSeedDemo and Run() preflight.
	if seed, err := shouldSeedDemo("production-ha", true, false); err == nil || seed {
		t.Fatalf("expected production-ha + SeedDemo=true to return error, got seed=%v err=%v", seed, err)
	}
	if _, err := Run(context.Background(), Options{
		Profile:              "production-ha",
		IAMMode:              "bundled-zitadel",
		SeedDemo:             true,
		InitialProviderSlug:  "acme-msp",
		InitialProviderName:  "Acme Managed Ops",
		InitialPlatformAdmin: "admin@acme.example.com",
	}); err == nil || !strings.Contains(err.Error(), "forbidden in production-ha") {
		t.Fatalf("expected Run() to reject SeedDemo=true in production-ha before Stage 1, got %v", err)
	}

	// 2. production-ha with SeedDemo=false never seeds demo data.
	if seed, err := shouldSeedDemo("production-ha", false, false); err != nil || seed {
		t.Fatalf("expected production-ha + SeedDemo=false -> (false, nil), got (%v, %v)", seed, err)
	}

	// 3. k3d-dev with SeedDemo=false skips demo data even on an empty DB.
	if seed, err := shouldSeedDemo("k3d-dev", false, false); err != nil || seed {
		t.Fatalf("expected k3d-dev + SeedDemo=false -> (false, nil), got (%v, %v)", seed, err)
	}

	// 4. k3d-dev with SeedDemo=true skips demo data when database already has work items.
	if seed, err := shouldSeedDemo("k3d-dev", true, true); err != nil || seed {
		t.Fatalf("expected k3d-dev + SeedDemo=true + existing work items -> (false, nil), got (%v, %v)", seed, err)
	}

	// 5. k3d-dev with SeedDemo=true on empty database enables demo seeding.
	if seed, err := shouldSeedDemo("k3d-dev", true, false); err != nil || !seed {
		t.Fatalf("expected k3d-dev + SeedDemo=true + empty DB -> (true, nil), got (%v, %v)", seed, err)
	}
}
