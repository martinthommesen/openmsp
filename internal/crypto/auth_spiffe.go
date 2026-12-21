package crypto

import (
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
	"math/big"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// AllowedRoles defines the canonical OpenMSP OIDC role claims aligned with `schema.zed`.
var AllowedRoles = map[string]bool{
	"msp_operator":       true,
	"msp_lead":           true,
	"client_admin":       true,
	"client_it_staff":    true,
	"client_approver":    true,
	"client_requester":   true,
	"compliance_auditor": true,
	"agent_worker":       true,
}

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

// TokenAuthority verifies signed OIDC Bearer JWTs (EdDSA / RS256) and, strictly
// when constructed with an Ed25519 signing key in `k3d-dev` / tests, mints
// short-lived signed dev persona tokens.
type TokenAuthority struct {
	expectedAudience string
	expectedIssuer   string
	edPublicKeys     []ed25519.PublicKey
	rsaPublicKeys    []*rsa.PublicKey
	devSigningKey    ed25519.PrivateKey // nil in production-ha!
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
			ta.rsaPublicKeys = append(ta.rsaPublicKeys, k)
		default:
			return nil, fmt.Errorf("unsupported OIDC public key type %T (expected Ed25519 or RSA)", parsed)
		}
	}
	if len(ta.edPublicKeys) == 0 && len(ta.rsaPublicKeys) == 0 {
		return nil, errors.New("no valid Ed25519 or RSA OIDC public keys found in PEM")
	}
	return ta, nil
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
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return JWTClaims{}, errors.New("invalid JWT signature encoding")
	}
	signingInput := []byte(parts[0] + "." + parts[1])

	verified := false
	switch hdr.Alg {
	case "EdDSA":
		for _, pub := range a.edPublicKeys {
			if ed25519.Verify(pub, signingInput, sig) {
				verified = true
				break
			}
		}
	case "RS256":
		digest := sha256.Sum256(signingInput)
		for _, pub := range a.rsaPublicKeys {
			if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) == nil {
				verified = true
				break
			}
		}
	default:
		return JWTClaims{}, fmt.Errorf("disallowed JWT alg %q", hdr.Alg)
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
// SPIFFE X.509 mTLS 1.3 PKI & Strict URI SAN Extractor (`EdgeGateway` :8444)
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
		Subject:      pkix.Name{CommonName: "openmsp-edge-gateway"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "openmsp-edge-gateway", "edge." + trustDomain},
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

func (b *EphemeralSpiffeBundle) IssueEdgeWorkerClientTLS(tenantID, edgeZone string) (*tls.Config, error) {
	if tenantID == "" || edgeZone == "" {
		return nil, errors.New("tenantID and edgeZone required")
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

func LoadSpiffeServerTLSFromFiles(certFile, keyFile, caFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, errors.New("edge TLS cert, key, and SPIFFE CA files are required in production-ha")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load edge server X.509 keypair: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read edge SPIFFE CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("failed to parse any X.509 certificates from edge SPIFFE CA bundle")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		NextProtos:   []string{"h2", "http/1.1"},
	}, nil
}

// ExtractSpiffeIdentityFromTLS extracts `(tenant_id, edge_zone)` strictly from a
// verified TLS 1.3 peer certificate's X.509 URI SAN (`spiffe://<trust_domain>/tenant/<id>/zone/<zone>`).
func ExtractSpiffeIdentityFromTLS(cs *tls.ConnectionState, expectedTrustDomain string) (string, string, error) {
	if cs == nil || len(cs.PeerCertificates) == 0 || len(cs.VerifiedChains) == 0 {
		return "", "", errors.New("verified mTLS X.509 client certificate required on EdgeGateway")
	}
	if cs.Version < tls.VersionTLS13 {
		return "", "", errors.New("TLS 1.3 is required on EdgeGateway")
	}
	leaf := cs.PeerCertificates[0]
	for _, uri := range leaf.URIs {
		if uri == nil || uri.Scheme != "spiffe" {
			continue
		}
		if expectedTrustDomain != "" && !strings.EqualFold(uri.Host, expectedTrustDomain) {
			return "", "", fmt.Errorf("untrusted SPIFFE trust domain %q (expected %q)", uri.Host, expectedTrustDomain)
		}
		// Path format: /tenant/<tenant_id>/zone/<edge_zone>
		segs := strings.Split(strings.Trim(uri.Path, "/"), "/")
		if len(segs) == 4 && segs[0] == "tenant" && segs[2] == "zone" && segs[1] != "" && segs[3] != "" {
			return segs[1], segs[3], nil
		}
	}
	return "", "", errors.New("X.509 client certificate lacks spiffe://<domain>/tenant/<id>/zone/<zone> URI SAN")
}
