package crypto

import (
	"crypto/tls"
	"strings"
	"testing"
	"time"
)

func TestEdgeTokenSealerRejectsCrossTenantHijackAndExpiredToken(t *testing.T) {
	sealer, err := NewEdgeTokenSealer([]byte("32-byte-secret-key-for-edge-gw!!"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	sealed, err := sealer.SealAt("tenant-acme", "eu-north-1", []byte("temporal-raw-token-99"), now)
	if err != nil {
		t.Fatal(err)
	}

	got, err := sealer.OpenAt("tenant-acme", "eu-north-1", sealed, now.Add(5*time.Minute), 15*time.Minute)
	if err != nil || string(got.RawTemporalToken) != "temporal-raw-token-99" {
		t.Fatalf("expected valid open, got err=%v payload=%+v", err, got)
	}

	if _, err := sealer.OpenAt("tenant-victim", "eu-north-1", sealed, now, 15*time.Minute); err == nil {
		t.Fatal("expected AEAD authentication failure when opened by sibling tenant")
	}

	// Verify delimiter-shift AAD collision defense ("a|b" + "c" vs "a" + "b|c")
	shifted, err := sealer.SealAt("tenant|a", "zone", []byte("tok"), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sealer.OpenAt("tenant", "a|zone", shifted, now, 15*time.Minute); err == nil {
		t.Fatal("expected length-prefixed AAD to reject shifted pipe boundary")
	}

	// Verify TTL expiration
	if _, err := sealer.OpenAt("tenant-acme", "eu-north-1", sealed, now.Add(16*time.Minute), 15*time.Minute); err == nil {
		t.Fatal("expected expired edge task token to be rejected")
	}
}

func TestSingleUseCapabilityTokenRejectsReplay(t *testing.T) {
	auth := NewCapabilityAuthority([]byte("cap-signing-key"))
	now := time.Now().UTC()
	tok, err := auth.Mint(CapabilityClaims{
		JTI:                 "jti-123",
		TenantID:            "tenant-acme",
		AgentExecutionID:    "exec-1",
		MCPToolName:         "argocd.rollbackToRevision",
		ApprovedInputSHA256: "deadbeef",
		ExpiresAtUnix:       now.Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := auth.VerifyAndConsumeSingleUse(tok, "tenant-acme", "argocd.rollbackToRevision", "deadbeef", now); err != nil {
		t.Fatalf("first consumption failed: %v", err)
	}
	if _, err := auth.VerifyAndConsumeSingleUse(tok, "tenant-acme", "argocd.rollbackToRevision", "deadbeef", now); err == nil {
		t.Fatal("expected replay rejection on second JTI consumption")
	}
}

func TestInlinePIITokenization(t *testing.T) {
	tokenized := TokenizeInlinePII("Alert reported by alice@acme.no on checkout", func(email string) (string, []byte, error) {
		return "subj-uuid-1", []byte("alice-dek"), nil
	})
	if strings.Contains(tokenized, "alice@acme.no") || !strings.Contains(tokenized, "{{pii:subj-uuid-1:") {
		t.Fatalf("expected inline PII token, got: %s", tokenized)
	}
}

func TestTokenAuthorityEdDSAAndSpiffeTLSExtraction(t *testing.T) {
	ta, err := NewDevTokenAuthority("https://auth.openmsp.local", "openmsp-api")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const astridUUID = "e416eb9b-6c54-598b-9f1a-4144b94a17be"
	const fjordUUID = "624f6d2b-912d-5e5b-ac07-d6be9e182433"
	jwt, err := ta.MintDevToken(astridUUID, "msp_operator", "", time.Hour, now)
	if err != nil {
		t.Fatalf("MintDevToken: %v", err)
	}
	claims, err := ta.VerifyBearerHeader("Bearer "+jwt, now)
	if err != nil || claims.Subject != astridUUID || claims.Role != "msp_operator" {
		t.Fatalf("VerifyBearerHeader failed: err=%v claims=%+v", err, claims)
	}
	if _, err := ta.VerifyBearerHeader("Bearer "+jwt, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expected expired JWT rejection")
	}
	if _, err := ta.MintDevToken("c27ec844-413e-5626-8bb8-7f98850d169a", "client_requester", "", time.Hour, now); err == nil {
		t.Fatal("expected client_requester without bound tenant_id to fail")
	}

	// Real TLS 1.3 SPIFFE X.509 handshake verification
	spiffe, err := NewEphemeralSpiffeBundle("openmsp.local")
	if err != nil {
		t.Fatal(err)
	}
	clientCfg, err := spiffe.IssueEdgeWorkerClientTLS(fjordUUID, "no-oslo-dc1")
	if err != nil {
		t.Fatal(err)
	}
	clientCfg.ServerName = "localhost"

	ln, err := tls.Listen("tcp", "127.0.0.1:0", spiffe.ServerTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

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
			t.Errorf("unexpected SPIFFE SAN: %s / %s", tid, zone)
		}
		errCh <- nil
	}()

	cConn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("mTLS client dial failed: %v", err)
	}
	_ = cConn.Close()
	if sErr := <-errCh; sErr != nil {
		t.Fatalf("mTLS server SPIFFE verification failed: %v", sErr)
	}
}
