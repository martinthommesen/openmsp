package crypto

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
)

// AllowedRoles defines the canonical OpenMSP OIDC & internal service role claims aligned with `schema.zed`.
var AllowedRoles = map[string]bool{
	"msp_operator":           true,
	"msp_lead":               true,
	"client_admin":           true,
	"client_it_staff":        true,
	"client_approver":        true,
	"client_requester":       true,
	"compliance_auditor":     true,
	"agent_worker":           true,
	"system_temporal_worker": true,
}

var spiffeSegmentPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

type JWTClaims struct {
	Issuer        string `json:"iss"`
	Audience      string `json:"aud"`
	Subject       string `json:"sub"`
	Role          string `json:"role"`
	BoundTenantID string `json:"tenant_id,omitempty"`
	IssuedAt      int64  `json:"iat"`
	ExpiresAt     int64  `json:"exp"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

type jwksDocument struct {
	Keys []struct {
		Kty string `json:"kty"`
		Kid string `json:"kid"`
		Alg string `json:"alg"`
		Use string `json:"use"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

// TokenAuthority verifies signed OIDC Bearer JWTs (EdDSA / RS256 >= 2048-bit) from static PEM
// or live OIDC JWKS discovery (`bundled-zitadel`) and, strictly when constructed with an
// Ed25519 signing key in `k3d-dev` / tests, mints short-lived signed dev persona tokens.
type TokenAuthority struct {
	expectedAudience string
	expectedIssuer   string
	edPublicKeys     []ed25519.PublicKey
	rsaPublicKeys    []*rsa.PublicKey
	devSigningKey    ed25519.PrivateKey // nil in production-ha!

	jwksMu          sync.RWMutex
	jwksURL         string
	jwksClient      *http.Client
	jwksEDByKID     map[string]ed25519.PublicKey
	jwksRSAByKID    map[string]*rsa.PublicKey
	jwksAllED       []ed25519.PublicKey
	jwksAllRSA      []*rsa.PublicKey
	jwksLastFetched time.Time
}

func NewDevTokenAuthority(issuer, audience string) (*TokenAuthority, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &TokenAuthority{
		expectedIssuer:   issuer,
		expectedAudience: audience,
		edPublicKeys:     []ed25519.PublicKey{pub},
		devSigningKey:    priv,
	}, nil
}

func NewOIDCTokenAuthorityFromPEM(issuer, audience string, publicKeyPEM []byte) (*TokenAuthority, error) {
	ta := &TokenAuthority{
		expectedIssuer:   issuer,
		expectedAudience: audience,
	}
	rest := publicKeyPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		var parsed any
		var err error
		if block.Type == "CERTIFICATE" {
			cert, cErr := x509.ParseCertificate(block.Bytes)
			if cErr != nil {
				return nil, fmt.Errorf("parse OIDC certificate PEM: %w", cErr)
			}
			parsed = cert.PublicKey
		} else {
			parsed, err = x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse OIDC public key PEM: %w", err)
			}
		}
		switch k := parsed.(type) {
		case ed25519.PublicKey:
			ta.edPublicKeys = append(ta.edPublicKeys, k)
		case *rsa.PublicKey:
			if k.N == nil || k.N.BitLen() < 2048 {
				return nil, fmt.Errorf("RSA OIDC public key size %d bits is below 2048-bit minimum", k.N.BitLen())
			}
			ta.rsaPublicKeys = append(ta.rsaPublicKeys, k)
		default:
			return nil, fmt.Errorf("unsupported OIDC public key type %T (expected Ed25519 or RSA)", parsed)
		}
	}
	if len(ta.edPublicKeys) == 0 && len(ta.rsaPublicKeys) == 0 {
		return nil, errors.New("no valid Ed25519 or >=2048-bit RSA OIDC public keys found in PEM")
	}
	return ta, nil
}

// NewOIDCTokenAuthorityFromJWKS constructs a production OIDC verifier backed by live JWKS
// discovery & rotation caching (`bundled-zitadel` or external OIDC IdP), optionally combined
// with static fallback PEM keys.
func NewOIDCTokenAuthorityFromJWKS(issuer, audience, jwksURL string, optionalPEM []byte, hc *http.Client) (*TokenAuthority, error) {
	trimmedJWKS := strings.TrimSpace(jwksURL)
	if trimmedJWKS == "" && len(bytesTrimSpace(optionalPEM)) == 0 {
		return nil, errors.New("either OPENMSP_OIDC_JWKS_URL or OPENMSP_OIDC_PUBLIC_KEY_PEM is required in production-ha")
	}
	var ta *TokenAuthority
	if len(bytesTrimSpace(optionalPEM)) > 0 {
		var err error
		ta, err = NewOIDCTokenAuthorityFromPEM(issuer, audience, optionalPEM)
		if err != nil {
			return nil, err
		}
	} else {
		ta = &TokenAuthority{
			expectedIssuer:   issuer,
			expectedAudience: audience,
		}
	}
	if trimmedJWKS != "" {
		if err := ta.ConfigureJWKS(trimmedJWKS, hc); err != nil {
			return nil, err
		}
	}
	return ta, nil
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func (a *TokenAuthority) ConfigureJWKS(jwksURL string, hc *http.Client) error {
	u, err := url.Parse(strings.TrimSpace(jwksURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("invalid OIDC JWKS URL %q", jwksURL)
	}
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	a.jwksMu.Lock()
	a.jwksURL = strings.TrimSpace(jwksURL)
	a.jwksClient = hc
	a.jwksEDByKID = make(map[string]ed25519.PublicKey)
	a.jwksRSAByKID = make(map[string]*rsa.PublicKey)
	a.jwksMu.Unlock()
	return nil
}

func (a *TokenAuthority) refreshJWKSIfStale(forceOnUnknownKID bool, now time.Time) {
	a.jwksMu.RLock()
	jwksURL := a.jwksURL
	hc := a.jwksClient
	last := a.jwksLastFetched
	a.jwksMu.RUnlock()
	if jwksURL == "" || hc == nil {
		return
	}
	if !last.IsZero() {
		age := now.Sub(last)
		if forceOnUnknownKID && age < 10*time.Second {
			return
		}
		if !forceOnUnknownKID && age < 5*time.Minute {
			return
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return
	}
	resp, err := hc.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return
	}
	var doc jwksDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}
	edByKID := make(map[string]ed25519.PublicKey)
	rsaByKID := make(map[string]*rsa.PublicKey)
	var allED []ed25519.PublicKey
	var allRSA []*rsa.PublicKey

	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "OKP":
			if k.Crv == "Ed25519" && k.X != "" {
				if pubBytes, dErr := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.X, "=")); dErr == nil && len(pubBytes) == ed25519.PublicKeySize {
					pub := ed25519.PublicKey(pubBytes)
					allED = append(allED, pub)
					if k.Kid != "" {
						edByKID[k.Kid] = pub
					}
				}
			}
		case "RSA":
			if k.N != "" && k.E != "" {
				nBytes, nErr := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.N, "="))
				eBytes, eErr := base64.RawURLEncoding.DecodeString(strings.TrimRight(k.E, "="))
				if nErr == nil && eErr == nil && len(nBytes) > 0 && len(eBytes) > 0 && len(eBytes) <= 8 {
					nBig := new(big.Int).SetBytes(nBytes)
					eBig := new(big.Int).SetBytes(eBytes)
					if nBig.BitLen() >= 2048 && eBig.IsInt64() && eBig.Int64() >= 3 {
						pub := &rsa.PublicKey{N: nBig, E: int(eBig.Int64())}
						allRSA = append(allRSA, pub)
						if k.Kid != "" {
							rsaByKID[k.Kid] = pub
						}
					}
				}
			}
		}
	}

	a.jwksMu.Lock()
	a.jwksEDByKID = edByKID
	a.jwksRSAByKID = rsaByKID
	a.jwksAllED = allED
	a.jwksAllRSA = allRSA
	a.jwksLastFetched = now
	a.jwksMu.Unlock()
}

func (a *TokenAuthority) CanMintDevTokens() bool {
	return len(a.devSigningKey) == ed25519.PrivateKeySize
}

func (a *TokenAuthority) MintDevToken(subject, role, boundTenantID string, ttl time.Duration, now time.Time) (string, error) {
	if !a.CanMintDevTokens() {
		return "", errors.New("dev token minting is disabled in production-ha")
	}
	subject = strings.TrimSpace(subject)
	role = strings.TrimSpace(role)
	boundTenantID = strings.TrimSpace(boundTenantID)
	if subject == "" || !AllowedRoles[role] {
		return "", fmt.Errorf("invalid subject %q or role %q", subject, role)
	}
	if (role == "client_admin" || role == "client_it_staff" || role == "client_approver" || role == "client_requester" || role == "agent_worker") && boundTenantID == "" {
		return "", fmt.Errorf("role %q requires a non-empty bound tenant_id", role)
	}
	if ttl <= 0 || ttl > 24*time.Hour {
		ttl = 1 * time.Hour
	}

	hdrBytes, _ := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "JWT"})
	claimsBytes, err := json.Marshal(JWTClaims{
		Issuer:        a.expectedIssuer,
		Audience:      a.expectedAudience,
		Subject:       subject,
		Role:          role,
		BoundTenantID: boundTenantID,
		IssuedAt:      now.UTC().Unix(),
		ExpiresAt:     now.UTC().Add(ttl).Unix(),
	})
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(claimsBytes)
	sig := ed25519.Sign(a.devSigningKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (a *TokenAuthority) VerifyBearerHeader(authHeader string, now time.Time) (JWTClaims, error) {
	trimmed := strings.TrimSpace(authHeader)
	if len(trimmed) < 8 || !strings.EqualFold(trimmed[:7], "Bearer ") {
		return JWTClaims{}, errors.New("missing Authorization: Bearer token")
	}
	return a.VerifyToken(strings.TrimSpace(trimmed[7:]), now)
}

func (a *TokenAuthority) verifySignatureWithCurrentKeys(alg, kid string, signingInput, sig []byte) (verified bool, kidKnown bool) {
	switch alg {
	case "EdDSA":
		for _, pub := range a.edPublicKeys {
			if ed25519.Verify(pub, signingInput, sig) {
				return true, true
			}
		}
		a.jwksMu.RLock()
		defer a.jwksMu.RUnlock()
		if kid != "" {
			if pub, ok := a.jwksEDByKID[kid]; ok {
				return ed25519.Verify(pub, signingInput, sig), true
			}
			return false, false
		}
		for _, pub := range a.jwksAllED {
			if ed25519.Verify(pub, signingInput, sig) {
				return true, true
			}
		}
	case "RS256":
		digest := sha256.Sum256(signingInput)
		for _, pub := range a.rsaPublicKeys {
			if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil {
				return true, true
			}
		}
		a.jwksMu.RLock()
		defer a.jwksMu.RUnlock()
		if kid != "" {
			if pub, ok := a.jwksRSAByKID[kid]; ok {
				return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil, true
			}
			return false, false
		}
		for _, pub := range a.jwksAllRSA {
			if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil {
				return true, true
			}
		}
	}
	return false, false
}

func (a *TokenAuthority) VerifyToken(rawJWT string, now time.Time) (JWTClaims, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return JWTClaims{}, errors.New("malformed JWT structure")
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return JWTClaims{}, errors.New("invalid JWT header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return JWTClaims{}, errors.New("invalid JWT header JSON")
	}
	if hdr.Alg != "EdDSA" && hdr.Alg != "RS256" {
		return JWTClaims{}, fmt.Errorf("disallowed JWT alg %q", hdr.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return JWTClaims{}, errors.New("invalid JWT signature encoding")
	}
	signingInput := []byte(parts[0] + "." + parts[1])

	a.refreshJWKSIfStale(false, now)
	verified, kidKnown := a.verifySignatureWithCurrentKeys(hdr.Alg, hdr.Kid, signingInput, sig)
	if !verified && !kidKnown {
		a.refreshJWKSIfStale(true, now)
		verified, _ = a.verifySignatureWithCurrentKeys(hdr.Alg, hdr.Kid, signingInput, sig)
	}
	if !verified {
		return JWTClaims{}, errors.New("JWT cryptographic signature verification failed")
	}

	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return JWTClaims{}, errors.New("invalid JWT payload encoding")
	}
	var claims JWTClaims
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return JWTClaims{}, errors.New("invalid JWT payload JSON")
	}
	nowUnix := now.UTC().Unix()
	if claims.ExpiresAt <= nowUnix {
		return JWTClaims{}, errors.New("JWT expired")
	}
	if claims.IssuedAt > nowUnix+60 {
		return JWTClaims{}, errors.New("JWT issued in the future")
	}
	if a.expectedAudience != "" && claims.Audience != a.expectedAudience {
		return JWTClaims{}, errors.New("JWT audience mismatch")
	}
	if a.expectedIssuer != "" && claims.Issuer != a.expectedIssuer {
		return JWTClaims{}, errors.New("JWT issuer mismatch")
	}
	if claims.Subject == "" || !AllowedRoles[claims.Role] {
		return JWTClaims{}, errors.New("JWT missing valid subject or role claim")
	}
	if (claims.Role == "client_admin" || claims.Role == "client_it_staff" || claims.Role == "client_approver" || claims.Role == "client_requester" || claims.Role == "agent_worker") && claims.BoundTenantID == "" {
		return JWTClaims{}, fmt.Errorf("JWT role %q requires non-empty tenant_id claim", claims.Role)
	}
	return claims, nil
}

// =============================================================================
// SPIFFE X.509 mTLS 1.3 PKI & Strict Single-SAN Extractor (`:8444` & `:8443`)
// =============================================================================

type EphemeralSpiffeBundle struct {
	TrustDomain string
	caCert      *x509.Certificate
	caKey       ed25519.PrivateKey
	caPool      *x509.CertPool
	ServerTLS   *tls.Config
}

func NewEphemeralSpiffeBundle(trustDomain string) (*EphemeralSpiffeBundle, error) {
	if trustDomain == "" {
		trustDomain = "openmsp.local"
	}
	now := time.Now().UTC()
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "OpenMSP Ephemeral SPIFFE Root CA (" + trustDomain + ")"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	srvURI, _ := url.Parse(fmt.Sprintf("spiffe://%s/ns/openmsp/sa/openmsp-control-plane", trustDomain))
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "openmsp-control-plane"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "openmsp-control-plane", "openmsp-edge-gateway", "edge." + trustDomain},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		URIs:         []*url.URL{srvURI},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, srvPub, caPriv)
	if err != nil {
		return nil, err
	}

	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER, caDER}, PrivateKey: srvPriv}},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		NextProtos:   []string{"h2", "http/1.1"},
	}

	return &EphemeralSpiffeBundle{
		TrustDomain: trustDomain,
		caCert:      caCert,
		caKey:       caPriv,
		caPool:      pool,
		ServerTLS:   serverTLS,
	}, nil
}

func validateEdgeSpiffeTarget(tenantID, edgeZone string) error {
	if !id.IsUUID(tenantID) {
		return fmt.Errorf("SPIFFE tenantID %q must be a canonical UUID", tenantID)
	}
	if !spiffeSegmentPattern.MatchString(edgeZone) || edgeZone == "." || edgeZone == ".." {
		return fmt.Errorf("SPIFFE edgeZone %q contains disallowed characters", edgeZone)
	}
	return nil
}

func (b *EphemeralSpiffeBundle) IssueEdgeWorkerClientTLS(tenantID, edgeZone string) (*tls.Config, error) {
	if err := validateEdgeSpiffeTarget(tenantID, edgeZone); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	cliPub, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	spiffeURI, err := url.Parse(fmt.Sprintf("spiffe://%s/tenant/%s/zone/%s", b.TrustDomain, tenantID, edgeZone))
	if err != nil {
		return nil, err
	}
	serialBytes := make([]byte, 8)
	_, _ = rand.Read(serialBytes)
	serial := new(big.Int).SetBytes(serialBytes)
	if serial.Sign() <= 0 {
		serial = big.NewInt(100)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: fmt.Sprintf("openmsp-edge-%s-%s", tenantID, edgeZone)},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{spiffeURI},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, b.caCert, cliPub, b.caKey)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{cliDER}, PrivateKey: cliPriv}},
		RootCAs:      b.caPool,
		NextProtos:   []string{"h2", "http/1.1"},
	}, nil
}

// IssueEdgeWorkerClientPEM mints PEM-encoded `(certPEM, keyPEM, caPEM)` for external
// Node.js `@openmsp/edge-worker` processes connecting over HTTP/2 SPIFFE mTLS 1.3.
func (b *EphemeralSpiffeBundle) IssueEdgeWorkerClientPEM(tenantID, edgeZone string) ([]byte, []byte, []byte, error) {
	if err := validateEdgeSpiffeTarget(tenantID, edgeZone); err != nil {
		return nil, nil, nil, err
	}
	return b.issueClientPEMWithURI(
		fmt.Sprintf("spiffe://%s/tenant/%s/zone/%s", b.TrustDomain, tenantID, edgeZone),
		fmt.Sprintf("openmsp-edge-%s-%s", tenantID, edgeZone),
	)
}

// IssueInternalWorkerClientPEM mints PEM-encoded `(certPEM, keyPEM, caPEM)` for cluster-internal
// `@openmsp/worker-ts` pods authenticating to the `:8443` internal worker mTLS listener.
func (b *EphemeralSpiffeBundle) IssueInternalWorkerClientPEM(namespace, serviceAccount string) ([]byte, []byte, []byte, error) {
	ns := strings.TrimSpace(namespace)
	sa := strings.TrimSpace(serviceAccount)
	if !spiffeSegmentPattern.MatchString(ns) || !spiffeSegmentPattern.MatchString(sa) {
		return nil, nil, nil, errors.New("valid namespace and serviceAccount required for internal worker SPIFFE SVID")
	}
	return b.issueClientPEMWithURI(
		fmt.Sprintf("spiffe://%s/ns/%s/sa/%s", b.TrustDomain, ns, sa),
		fmt.Sprintf("openmsp-internal-%s-%s", ns, sa),
	)
}

func (b *EphemeralSpiffeBundle) IssueInternalWorkerClientTLS(namespace, serviceAccount string) (*tls.Config, error) {
	certPEM, keyPEM, _, err := b.IssueInternalWorkerClientPEM(namespace, serviceAccount)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		RootCAs:      b.caPool,
		NextProtos:   []string{"h2", "http/1.1"},
	}, nil
}

func (b *EphemeralSpiffeBundle) issueClientPEMWithURI(rawSpiffeURI, commonName string) ([]byte, []byte, []byte, error) {
	now := time.Now().UTC()
	cliPub, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	spiffeURI, err := url.Parse(rawSpiffeURI)
	if err != nil {
		return nil, nil, nil, err
	}
	serialBytes := make([]byte, 8)
	_, _ = rand.Read(serialBytes)
	serial := new(big.Int).SetBytes(serialBytes)
	if serial.Sign() <= 0 {
		serial = big.NewInt(100)
	}
	cliTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(12 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{spiffeURI},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, b.caCert, cliPub, b.caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	pkcs8Key, err := x509.MarshalPKCS8PrivateKey(cliPriv)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Key})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.caCert.Raw})
	return certPEM, keyPEM, caPEM, nil
}

type spiffeServerTLSReloader struct {
	certFile string
	keyFile  string
	caFile   string

	mu          sync.RWMutex
	lastModKey  string
	lastChecked time.Time
	cachedCfg   *tls.Config
}

func (r *spiffeServerTLSReloader) loadSnapshot() (*tls.Config, string, error) {
	cStat, err := os.Stat(r.certFile)
	if err != nil {
		return nil, "", fmt.Errorf("stat SPIFFE cert file: %w", err)
	}
	kStat, err := os.Stat(r.keyFile)
	if err != nil {
		return nil, "", fmt.Errorf("stat SPIFFE key file: %w", err)
	}
	caStat, err := os.Stat(r.caFile)
	if err != nil {
		return nil, "", fmt.Errorf("stat SPIFFE CA file: %w", err)
	}
	modKey := fmt.Sprintf("%d:%d|%d:%d|%d:%d",
		cStat.ModTime().UnixNano(), cStat.Size(),
		kStat.ModTime().UnixNano(), kStat.Size(),
		caStat.ModTime().UnixNano(), caStat.Size(),
	)
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return nil, "", fmt.Errorf("load SPIFFE server X.509 keypair: %w", err)
	}
	caPEM, err := os.ReadFile(r.caFile)
	if err != nil {
		return nil, "", fmt.Errorf("read SPIFFE CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, "", errors.New("failed to parse any X.509 certificates from SPIFFE CA bundle")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		NextProtos:   []string{"h2", "http/1.1"},
	}, modKey, nil
}

func (r *spiffeServerTLSReloader) getConfig(_ *tls.ClientHelloInfo) (*tls.Config, error) {
	now := time.Now()
	r.mu.RLock()
	cached := r.cachedCfg
	lastChecked := r.lastChecked
	lastKey := r.lastModKey
	r.mu.RUnlock()

	if cached != nil && now.Sub(lastChecked) < 2*time.Second {
		return cached, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cachedCfg != nil && now.Sub(r.lastChecked) < 2*time.Second {
		return r.cachedCfg, nil
	}
	r.lastChecked = now

	cStat, err1 := os.Stat(r.certFile)
	kStat, err2 := os.Stat(r.keyFile)
	caStat, err3 := os.Stat(r.caFile)
	if err1 == nil && err2 == nil && err3 == nil {
		curKey := fmt.Sprintf("%d:%d|%d:%d|%d:%d",
			cStat.ModTime().UnixNano(), cStat.Size(),
			kStat.ModTime().UnixNano(), kStat.Size(),
			caStat.ModTime().UnixNano(), caStat.Size(),
		)
		if curKey == lastKey && r.cachedCfg != nil {
			return r.cachedCfg, nil
		}
	}
	freshCfg, modKey, err := r.loadSnapshot()
	if err != nil {
		// Fall back cleanly to last valid keypair during non-atomic symlink rotation
		if r.cachedCfg != nil {
			return r.cachedCfg, nil
		}
		return nil, err
	}
	r.cachedCfg = freshCfg
	r.lastModKey = modKey
	return freshCfg, nil
}

// LoadSpiffeServerTLSFromFiles constructs a hot-reloading TLS 1.3 mTLS server config
// (`GetConfigForClient`) that automatically picks up rotated X.509 server certificates
// and SPIFFE CA bundles on disk without restarting Control Plane pods.
func LoadSpiffeServerTLSFromFiles(certFile, keyFile, caFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, errors.New("SPIFFE TLS cert, key, and CA files are required in production-ha")
	}
	reloader := &spiffeServerTLSReloader{
		certFile: certFile,
		keyFile:  keyFile,
		caFile:   caFile,
	}
	initial, modKey, err := reloader.loadSnapshot()
	if err != nil {
		return nil, err
	}
	reloader.cachedCfg = initial
	reloader.lastModKey = modKey
	reloader.lastChecked = time.Now()

	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ClientAuth:         tls.RequireAndVerifyClientCert,
		ClientCAs:          initial.ClientCAs,
		Certificates:       initial.Certificates,
		NextProtos:         []string{"h2", "http/1.1"},
		GetConfigForClient: reloader.getConfig,
	}, nil
}

func extractSingleVerifiedSpiffeURI(cs *tls.ConnectionState, expectedTrustDomain string) (*url.URL, error) {
	if cs == nil || len(cs.PeerCertificates) == 0 || len(cs.VerifiedChains) == 0 {
		return nil, errors.New("verified mTLS X.509 client certificate required")
	}
	if cs.Version < tls.VersionTLS13 {
		return nil, errors.New("TLS 1.3 is required for SPIFFE mTLS")
	}
	leaf := cs.PeerCertificates[0]
	// SPIFFE X.509-SVID §3.1 / §4.1: an X.509-SVID MUST contain exactly ONE URI SAN.
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return nil, fmt.Errorf("SPIFFE X.509-SVID must contain exactly 1 URI SAN, found %d", len(leaf.URIs))
	}
	uri := leaf.URIs[0]
	if uri.Scheme != "spiffe" || uri.User != nil || uri.RawQuery != "" || uri.Fragment != "" || uri.Opaque != "" || uri.Host == "" {
		return nil, errors.New("malformed SPIFFE URI SAN (scheme must be spiffe without userinfo, query, or fragment)")
	}
	if expectedTrustDomain != "" && !strings.EqualFold(uri.Host, expectedTrustDomain) {
		return nil, fmt.Errorf("untrusted SPIFFE trust domain %q (expected %q)", uri.Host, expectedTrustDomain)
	}
	return uri, nil
}

// ExtractSpiffeIdentityFromTLS extracts `(tenant_id, edge_zone)` strictly from a
// verified TLS 1.3 peer certificate's single X.509 URI SAN (`spiffe://<trust_domain>/tenant/<uuid>/zone/<zone>`).
func ExtractSpiffeIdentityFromTLS(cs *tls.ConnectionState, expectedTrustDomain string) (string, string, error) {
	uri, err := extractSingleVerifiedSpiffeURI(cs, expectedTrustDomain)
	if err != nil {
		return "", "", err
	}
	if !strings.HasPrefix(uri.Path, "/") || strings.Contains(uri.Path, "//") {
		return "", "", errors.New("malformed SPIFFE path")
	}
	segs := strings.Split(strings.TrimPrefix(uri.Path, "/"), "/")
	if len(segs) == 4 && segs[0] == "tenant" && (segs[2] == "zone" || segs[2] == "edge") {
		if !id.IsUUID(segs[1]) {
			return "", "", fmt.Errorf("SPIFFE tenant segment %q must be a canonical UUID", segs[1])
		}
		if !spiffeSegmentPattern.MatchString(segs[3]) || segs[3] == "." || segs[3] == ".." {
			return "", "", fmt.Errorf("SPIFFE edge zone segment %q is invalid", segs[3])
		}
		return segs[1], segs[3], nil
	}
	return "", "", errors.New("X.509 client certificate lacks spiffe://<domain>/tenant/<uuid>/zone/<zone> URI SAN")
}

// ExtractInternalWorkerSpiffeFromTLS verifies a cluster-internal `@openmsp/worker-ts` peer
// certificate on `:8443` (`spiffe://<trust_domain>/ns/<namespace>/sa/<service_account>`).
func ExtractInternalWorkerSpiffeFromTLS(cs *tls.ConnectionState, expectedTrustDomain, expectedServiceAccount string) (string, error) {
	uri, err := extractSingleVerifiedSpiffeURI(cs, expectedTrustDomain)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(uri.Path, "/") || strings.Contains(uri.Path, "//") {
		return "", errors.New("malformed internal worker SPIFFE path")
	}
	segs := strings.Split(strings.TrimPrefix(uri.Path, "/"), "/")
	if len(segs) != 4 || segs[0] != "ns" || segs[2] != "sa" || !spiffeSegmentPattern.MatchString(segs[1]) || !spiffeSegmentPattern.MatchString(segs[3]) {
		return "", errors.New("X.509 client certificate lacks spiffe://<domain>/ns/<namespace>/sa/<service_account> URI SAN")
	}
	if expectedServiceAccount != "" && segs[3] != expectedServiceAccount {
		return "", fmt.Errorf("untrusted internal worker service account %q (expected %q)", segs[3], expectedServiceAccount)
	}
	return uri.String(), nil
}
