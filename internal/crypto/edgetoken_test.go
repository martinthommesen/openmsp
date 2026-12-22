package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
)

func TestEdgeTokenSealerRejectsCrossTenantHijackAndBindsLeaseEpoch(t *testing.T) {
	sealer, err := NewEdgeTokenSealer([]byte("32-byte-secret-key-for-edge-gw!!"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	sealed, err := sealer.SealWithEpochAt("tenant-acme", "eu-north-1", []byte("temporal-raw-token-99"), 7, now)
	if err != nil {
		t.Fatal(err)
	}

	got, err := sealer.OpenAt("tenant-acme", "eu-north-1", sealed, now.Add(5*time.Minute), 15*time.Minute)
	if err != nil || string(got.RawTemporalToken) != "temporal-raw-token-99" || got.LeaseEpoch != 7 {
		t.Fatalf("expected valid open with lease_epoch=7, got err=%v payload=%+v", err, got)
	}

	if _, err := sealer.OpenAt("tenant-victim", "eu-north-1", sealed, now, 15*time.Minute); err == nil {
		t.Fatal("expected AEAD authentication failure when opened by sibling tenant")
	}

	shifted, err := sealer.SealAt("tenant|a", "zone", []byte("tok"), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sealer.OpenAt("tenant", "a|zone", shifted, now, 15*time.Minute); err == nil {
		t.Fatal("expected length-prefixed AAD to reject shifted pipe boundary")
	}

	if _, err := sealer.OpenAt("tenant-acme", "eu-north-1", sealed, now.Add(16*time.Minute), 15*time.Minute); err == nil {
		t.Fatal("expected expired edge task token to be rejected")
	}
}

func TestCapabilityTokenKeyRingIdempotentExecutionRetryAndReplayRejection(t *testing.T) {
	_, edPrivV2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldAuth := NewCapabilityAuthority([]byte("old-hmac-key"))
	auth, err := NewCapabilityAuthorityWithKeyRing(
		[]byte("cap-signing-key"),
		"cap-ed25519-v2",
		edPrivV2,
		map[string]ed25519.PublicKey{"cap-ed25519-v1": oldAuth.Ed25519PublicKey()},
	)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()

	// Non-UUID explicit JTI must be rejected (no silent overwrite)
	if _, err := auth.MintAt(CapabilityClaims{
		JTI:                 "jti-not-a-uuid",
		TenantID:            id.DemoTenantFjordBankID,
		AgentExecutionID:    id.DemoAgentExec701ID,
		MCPToolName:         "argocd.rollbackToRevision",
		ApprovedInputSHA256: "deadbeef",
		ExpiresAtUnix:       now.Add(5 * time.Minute).Unix(),
	}, now); err == nil {
		t.Fatal("expected non-UUID JTI to be rejected by MintAt")
	}

	// Excessive TTL (>15m) must be rejected
	if _, err := auth.MintAt(CapabilityClaims{
		TenantID:            id.DemoTenantFjordBankID,
		AgentExecutionID:    id.DemoAgentExec701ID,
		MCPToolName:         "argocd.rollbackToRevision",
		ApprovedInputSHA256: "deadbeef",
		ExpiresAtUnix:       now.Add(2 * time.Hour).Unix(),
	}, now); err == nil {
		t.Fatal("expected excessive capability TTL to be rejected")
	}

	jti := id.NewV7()
	tok, err := auth.MintAt(CapabilityClaims{
		JTI:                 jti,
		TenantID:            id.DemoTenantFjordBankID,
		ConnectorBindingID:  id.DemoConnectorFjordBankArgoID,
		AgentExecutionID:    id.DemoAgentExec701ID,
		MCPToolName:         "argocd.rollbackToRevision",
		ApprovedInputSHA256: "deadbeef",
		ExpiresAtUnix:       now.Add(5 * time.Minute).Unix(),
	}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Wrong agent_execution_id must fail BEFORE burning the JTI!
	if _, err := auth.VerifyAndConsumeIdempotent(tok, id.DemoTenantFjordBankID, id.NewV7(), id.DemoConnectorFjordBankArgoID, "argocd.rollbackToRevision", "deadbeef", now); err == nil {
		t.Fatal("expected wrong agent_execution_id to be rejected")
	}
	// Legitimate execution still succeeds because JTI was not prematurely burned!
	if _, err := auth.VerifyAndConsumeIdempotent(tok, id.DemoTenantFjordBankID, id.DemoAgentExec701ID, id.DemoConnectorFjordBankArgoID, "argocd.rollbackToRevision", "deadbeef", now); err != nil {
		t.Fatalf("expected legitimate execution to consume JTI after wrong-exec probe: %v", err)
	}
	// Same agent_execution_id Temporal retry succeeds idempotently!
	if _, err := auth.VerifyAndConsumeIdempotent(tok, id.DemoTenantFjordBankID, id.DemoAgentExec701ID, id.DemoConnectorFjordBankArgoID, "argocd.rollbackToRevision", "deadbeef", now); err != nil {
		t.Fatalf("expected same agent_execution_id retry to succeed idempotently: %v", err)
	}
	// Replay under strict single-use or different execution fails!
	if _, err := auth.VerifyAndConsumeSingleUse(tok, id.DemoTenantFjordBankID, "argocd.rollbackToRevision", "deadbeef", now); err == nil {
		t.Fatal("expected strict single-use replay rejection")
	}

	// Customer-VPC Edge Worker verification via parsed `kid` public-key ring
	ringStr := "cap-ed25519-v1:" + oldAuth.Ed25519PublicKeyBase64URL() + ",cap-ed25519-v2:" + auth.Ed25519PublicKeyBase64URL()
	parsedRing, err := ParseEd25519PublicKeyRing(ringStr)
	if err != nil {
		t.Fatalf("ParseEd25519PublicKeyRing: %v", err)
	}
	claims, err := VerifyEd25519CapabilityTokenWithRing(parsedRing, nil, tok, id.DemoTenantFjordBankID, "argocd.rollbackToRevision", "deadbeef", now)
	if err != nil || claims.KID != "cap-ed25519-v2" || claims.ConnectorBindingID != id.DemoConnectorFjordBankArgoID {
		t.Fatalf("expected kid-ring Ed25519 verification to succeed, got err=%v claims=%+v", err, claims)
	}
}

func TestInlinePIITokenizationFailsClosedOnKMSError(t *testing.T) {
	tokenized := TokenizeInlinePII("Alert reported by alice@acme.no on checkout", func(email string) (string, []byte, error) {
		return "subj-uuid-1", []byte("alice-dek"), nil
	})
	if strings.Contains(tokenized, "alice@acme.no") || !strings.Contains(tokenized, "{{pii:subj-uuid-1:") {
		t.Fatalf("expected inline PII token, got: %s", tokenized)
	}

	// KMS failure MUST NOT leak raw email!
	failed := TokenizeInlinePII("Customer bob.secret@fjordbank.no hit 503", func(email string) (string, []byte, error) {
		return "", nil, errors.New("openbao transit timeout")
	})
	if strings.Contains(failed, "bob.secret@fjordbank.no") || !strings.Contains(failed, RedactedEmailPIIErrorSentinel) {
		t.Fatalf("expected fail-closed redaction sentinel on KMS error, got: %s", failed)
	}
}

func TestTokenAuthorityJWKSDiscoveryInternalWorkerAndEdgeSpiffeTLS(t *testing.T) {
	jwksPub, jwksPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "OKP",
					"crv": "Ed25519",
					"use": "sig",
					"kid": "zitadel-key-2026",
					"x":   base64.RawURLEncoding.EncodeToString(jwksPub),
				},
			},
		})
	}))
	defer jwksSrv.Close()

	ta, err := NewOIDCTokenAuthorityFromJWKS("https://auth.openmsp.local", "openmsp-api", jwksSrv.URL, nil, jwksSrv.Client())
	if err != nil {
		t.Fatalf("NewOIDCTokenAuthorityFromJWKS: %v", err)
	}
	now := time.Now().UTC()
	hdrB, _ := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "JWT", Kid: "zitadel-key-2026"})
	clmB, _ := json.Marshal(JWTClaims{
		Issuer:    "https://auth.openmsp.local",
		Audience:  "openmsp-api",
		Subject:   "system:openmsp-worker-ts",
		Role:      "system_temporal_worker",
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(time.Hour).Unix(),
	})
	signingInput := base64.RawURLEncoding.EncodeToString(hdrB) + "." + base64.RawURLEncoding.EncodeToString(clmB)
	sig := ed25519.Sign(jwksPriv, []byte(signingInput))
	workerJWT := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	verifiedClaims, err := ta.VerifyBearerHeader("Bearer "+workerJWT, now)
	if err != nil || verifiedClaims.Role != "system_temporal_worker" {
		t.Fatalf("JWKS VerifyBearerHeader failed: err=%v claims=%+v", err, verifiedClaims)
	}

	// Real TLS 1.3 SPIFFE X.509 handshake verification for both Customer Edge (:8444) and Internal Worker (:8443)
	spiffe, err := NewEphemeralSpiffeBundle("openmsp.local")
	if err != nil {
		t.Fatal(err)
	}
	const fjordUUID = "624f6d2b-912d-5e5b-ac07-d6be9e182433"
	if _, err := spiffe.IssueEdgeWorkerClientTLS("not-a-uuid-slug", "no-oslo-dc1"); err == nil {
		t.Fatal("expected non-UUID tenant slug to be rejected by IssueEdgeWorkerClientTLS")
	}

	edgeClientCfg, err := spiffe.IssueEdgeWorkerClientTLS(fjordUUID, "no-oslo-dc1")
	if err != nil {
		t.Fatal(err)
	}
	edgeClientCfg.ServerName = "localhost"

	internalClientCfg, err := spiffe.IssueInternalWorkerClientTLS("openmsp", "openmsp-worker-ts")
	if err != nil {
		t.Fatal(err)
	}
	internalClientCfg.ServerName = "localhost"

	ln, err := tls.Listen("tcp", "127.0.0.1:0", spiffe.ServerTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// 1. Edge Worker handshake
	errCh := make(chan error, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			errCh <- aErr
			return
		}
		defer conn.Close()
		tlsConn := conn.(*tls.Conn)
		if hErr := tlsConn.Handshake(); hErr != nil {
			errCh <- hErr
			return
		}
		cs := tlsConn.ConnectionState()
		tid, zone, sErr := ExtractSpiffeIdentityFromTLS(&cs, "openmsp.local")
		if sErr != nil {
			errCh <- sErr
			return
		}
		if tid != fjordUUID || zone != "no-oslo-dc1" {
			errCh <- errors.New("unexpected edge SPIFFE SAN")
			return
		}
		errCh <- nil
	}()
	cConn, err := tls.Dial("tcp", ln.Addr().String(), edgeClientCfg)
	if err != nil {
		t.Fatalf("mTLS edge dial failed: %v", err)
	}
	_ = cConn.Close()
	if sErr := <-errCh; sErr != nil {
		t.Fatalf("mTLS edge verification failed: %v", sErr)
	}

	// 2. Internal Worker (:8443) handshake
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			errCh <- aErr
			return
		}
		defer conn.Close()
		tlsConn := conn.(*tls.Conn)
		if hErr := tlsConn.Handshake(); hErr != nil {
			errCh <- hErr
			return
		}
		cs := tlsConn.ConnectionState()
		spiffeID, sErr := ExtractInternalWorkerSpiffeFromTLS(&cs, "openmsp.local", "openmsp-worker-ts")
		if sErr != nil {
			errCh <- sErr
			return
		}
		if spiffeID != "spiffe://openmsp.local/ns/openmsp/sa/openmsp-worker-ts" {
			errCh <- errors.New("unexpected internal worker SPIFFE ID: " + spiffeID)
			return
		}
		errCh <- nil
	}()
	iConn, err := tls.Dial("tcp", ln.Addr().String(), internalClientCfg)
	if err != nil {
		t.Fatalf("mTLS internal worker dial failed: %v", err)
	}
	_ = iConn.Close()
	if sErr := <-errCh; sErr != nil {
		t.Fatalf("mTLS internal worker verification failed: %v", sErr)
	}
}
