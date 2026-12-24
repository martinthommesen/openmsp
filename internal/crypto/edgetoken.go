package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
)

const (
	DefaultEdgeTokenMaxAge = 15 * time.Minute
	MaxCapabilityTokenTTL  = 15 * time.Minute
	DefaultCapabilityKID   = "cap-ed25519-v1"
)

func lpField(v string) string {
	return strconv.Itoa(len(v)) + ":" + v + ";"
}

// SealedEdgeTaskPayload binds Temporal's raw task_token and monotonic `lease_epoch`
// strictly to the SPIFFE X.509 SAN `(tenant_id, edge_zone)` so a compromised Edge Worker
// in Tenant A can never forge or complete an activity in Tenant B and stale lease holders
// cannot overwrite heartbeats or completions.
type SealedEdgeTaskPayload struct {
	TenantID         string `json:"tenant_id"`
	EdgeZone         string `json:"edge_zone"`
	RawTemporalToken []byte `json:"raw_temporal_token"`
	LeaseEpoch       uint64 `json:"lease_epoch,omitempty"`
	IssuedAtUnix     int64  `json:"issued_at_unix"`
}

type EdgeTokenSealer struct {
	aead cipher.AEAD
}

func NewEdgeTokenSealer(rawKey []byte) (*EdgeTokenSealer, error) {
	if len(rawKey) < 16 {
		return nil, errors.New("edge token AEAD master seed must be at least 16 bytes")
	}
	sum := sha256.Sum256(rawKey)
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &EdgeTokenSealer{aead: aead}, nil
}

func (s *EdgeTokenSealer) Seal(tenantID, edgeZone string, rawTemporalToken []byte) ([]byte, error) {
	return s.SealWithEpochAt(tenantID, edgeZone, rawTemporalToken, 0, time.Now().UTC())
}

func (s *EdgeTokenSealer) SealAt(tenantID, edgeZone string, rawTemporalToken []byte, now time.Time) ([]byte, error) {
	return s.SealWithEpochAt(tenantID, edgeZone, rawTemporalToken, 0, now)
}

func (s *EdgeTokenSealer) SealWithEpoch(tenantID, edgeZone string, rawTemporalToken []byte, leaseEpoch uint64) ([]byte, error) {
	return s.SealWithEpochAt(tenantID, edgeZone, rawTemporalToken, leaseEpoch, time.Now().UTC())
}

func (s *EdgeTokenSealer) SealWithEpochAt(tenantID, edgeZone string, rawTemporalToken []byte, leaseEpoch uint64, now time.Time) ([]byte, error) {
	if tenantID == "" || edgeZone == "" {
		return nil, errors.New("tenant_id and edge_zone required")
	}
	body, err := json.Marshal(SealedEdgeTaskPayload{
		TenantID:         tenantID,
		EdgeZone:         edgeZone,
		RawTemporalToken: rawTemporalToken,
		LeaseEpoch:       leaseEpoch,
		IssuedAtUnix:     now.UTC().Unix(),
	})
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	aad := []byte(lpField(tenantID) + lpField(edgeZone))
	return s.aead.Seal(nonce, nonce, body, aad), nil
}

func (s *EdgeTokenSealer) Open(expectedTenantID, expectedEdgeZone string, sealed []byte) (SealedEdgeTaskPayload, error) {
	return s.OpenAt(expectedTenantID, expectedEdgeZone, sealed, time.Now().UTC(), DefaultEdgeTokenMaxAge)
}

func (s *EdgeTokenSealer) OpenAt(expectedTenantID, expectedEdgeZone string, sealed []byte, now time.Time, maxAge time.Duration) (SealedEdgeTaskPayload, error) {
	ns := s.aead.NonceSize()
	if len(sealed) < ns {
		return SealedEdgeTaskPayload{}, errors.New("ciphertext truncated")
	}
	aad := []byte(lpField(expectedTenantID) + lpField(expectedEdgeZone))
	plain, err := s.aead.Open(nil, sealed[:ns], sealed[ns:], aad)
	if err != nil {
		return SealedEdgeTaskPayload{}, fmt.Errorf("edge task token AEAD verification failed: %w", err)
	}
	var out SealedEdgeTaskPayload
	if err := json.Unmarshal(plain, &out); err != nil {
		return SealedEdgeTaskPayload{}, err
	}
	if out.TenantID != expectedTenantID || out.EdgeZone != expectedEdgeZone {
		return SealedEdgeTaskPayload{}, errors.New("edge task token SAN mismatch")
	}
	if maxAge <= 0 {
		maxAge = DefaultEdgeTokenMaxAge
	}
	issued := time.Unix(out.IssuedAtUnix, 0).UTC()
	if now.UTC().Sub(issued) > maxAge || issued.After(now.UTC().Add(1*time.Minute)) {
		return SealedEdgeTaskPayload{}, errors.New("edge task token expired")
	}
	return out, nil
}

// CapabilityClaims backs execution-bound single-use JTI Action Capability Tokens (`consumed_capability_tokens`).
type CapabilityClaims struct {
	KID                     string `json:"kid,omitempty"`
	JTI                     string `json:"jti"`
	TenantID                string `json:"tenant_id"`
	ConnectorBindingID      string `json:"connector_binding_id,omitempty"`
	ConnectorBindingVersion int64  `json:"connector_binding_version,omitempty"`
	AgentExecutionID        string `json:"agent_execution_id"`
	MCPToolName             string `json:"mcp_tool_name"`
	ApprovedInputSHA256     string `json:"approved_input_sha256"`
	IssuedAtUnix            int64  `json:"issued_at_unix,omitempty"`
	ExpiresAtUnix           int64  `json:"expires_at_unix"`
}

const ed25519CapabilityDomainPrefix = "openmsp.cap.ed25519.v1."

type consumedCapabilityEntry struct {
	ExpiresAtUnix    int64
	AgentExecutionID string
}

type CapabilityAuthority struct {
	secret    []byte
	activeKID string
	edPriv    ed25519.PrivateKey
	edPub     ed25519.PublicKey
	edPubRing map[string]ed25519.PublicKey
	mu        sync.Mutex
	consumed  map[string]consumedCapabilityEntry // lpField(tenant_id)+lpField(jti) -> entry
}

func deriveCapabilityEd25519Key(secret []byte) (ed25519.PrivateKey, ed25519.PublicKey) {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("openmsp.cap.ed25519.seed.v1"))
	seed := mac.Sum(nil) // 32 bytes
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return priv, pub
}

// ParseEd25519PrivateKeySeedOrB64 parses a 32-byte seed or 64-byte Ed25519 private key
// encoded as hex, base64url, or standard base64 for `OPENMSP_CAPABILITY_ED25519_PRIVATE_KEY`.
func ParseEd25519PrivateKeySeedOrB64(raw string) (ed25519.PrivateKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty Ed25519 private key material")
	}
	var decoded []byte
	if b, err := hex.DecodeString(trimmed); err == nil && (len(b) == ed25519.SeedSize || len(b) == ed25519.PrivateKeySize) {
		decoded = b
	} else if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(trimmed, "=")); err == nil && (len(b) == ed25519.SeedSize || len(b) == ed25519.PrivateKeySize) {
		decoded = b
	} else if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && (len(b) == ed25519.SeedSize || len(b) == ed25519.PrivateKeySize) {
		decoded = b
	} else {
		return nil, errors.New("Ed25519 private key must be 32-byte seed or 64-byte key in hex or base64/base64url")
	}
	if len(decoded) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(decoded), nil
	}
	return append(ed25519.PrivateKey(nil), decoded...), nil
}

// ParseEd25519PublicKeyRing parses a comma-separated `kid=b64_or_hex` (or bare single key)
// into a `kid -> ed25519.PublicKey` verification ring.
func ParseEd25519PublicKeyRing(raw string) (map[string]ed25519.PublicKey, error) {
	ring := make(map[string]ed25519.PublicKey)
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ring, nil
	}
	for _, entry := range strings.Split(trimmed, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		kid := DefaultCapabilityKID
		val := entry
		if idx := strings.IndexByte(entry, ':'); idx > 0 {
			kid = strings.TrimSpace(entry[:idx])
			val = strings.TrimSpace(entry[idx+1:])
		} else if idx := strings.IndexByte(entry, '='); idx > 0 && idx < len(entry)-2 {
			// Only treat `=` as `kid=key` when `kid` looks like a key identifier rather than base64 padding.
			cand := strings.TrimSpace(entry[:idx])
			if len(cand) <= 32 && !strings.ContainsAny(cand, "+/") {
				kid = cand
				val = strings.TrimSpace(entry[idx+1:])
			}
		}
		pub, err := decodeEd25519PublicKey(val)
		if err != nil {
			return nil, fmt.Errorf("parse Ed25519 public key %q: %w", kid, err)
		}
		ring[kid] = pub
	}
	return ring, nil
}

func decodeEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if b, err := hex.DecodeString(trimmed); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(trimmed, "=")); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, errors.New("expected 32-byte Ed25519 public key in base64url, base64, or hex")
}

func NewCapabilityAuthority(secret []byte) *CapabilityAuthority {
	if len(secret) == 0 {
		panic("crypto.NewCapabilityAuthority: non-empty secret is required")
	}
	edPriv, edPub := deriveCapabilityEd25519Key(secret)
	return &CapabilityAuthority{
		secret:    append([]byte(nil), secret...),
		activeKID: DefaultCapabilityKID,
		edPriv:    edPriv,
		edPub:     edPub,
		edPubRing: map[string]ed25519.PublicKey{DefaultCapabilityKID: edPub},
		consumed:  make(map[string]consumedCapabilityEntry),
	}
}

func NewCapabilityAuthorityWithEd25519(secret []byte, edPriv ed25519.PrivateKey) (*CapabilityAuthority, error) {
	return NewCapabilityAuthorityWithKeyRing(secret, DefaultCapabilityKID, edPriv, nil)
}

func NewCapabilityAuthorityWithKeyRing(
	secret []byte,
	activeKID string,
	edPriv ed25519.PrivateKey,
	extraPubKeys map[string]ed25519.PublicKey,
) (*CapabilityAuthority, error) {
	if len(secret) == 0 {
		return nil, errors.New("non-empty capability HMAC secret is required")
	}
	if len(edPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(edPriv))
	}
	kid := strings.TrimSpace(activeKID)
	if kid == "" {
		kid = DefaultCapabilityKID
	}
	privCopy := append(ed25519.PrivateKey(nil), edPriv...)
	pub := privCopy.Public().(ed25519.PublicKey)
	ring := make(map[string]ed25519.PublicKey, len(extraPubKeys)+1)
	for k, v := range extraPubKeys {
		if strings.TrimSpace(k) != "" && len(v) == ed25519.PublicKeySize {
			ring[strings.TrimSpace(k)] = append(ed25519.PublicKey(nil), v...)
		}
	}
	ring[kid] = append(ed25519.PublicKey(nil), pub...)
	return &CapabilityAuthority{
		secret:    append([]byte(nil), secret...),
		activeKID: kid,
		edPriv:    privCopy,
		edPub:     pub,
		edPubRing: ring,
		consumed:  make(map[string]consumedCapabilityEntry),
	}, nil
}

func (a *CapabilityAuthority) ActiveKID() string {
	return a.activeKID
}

// Ed25519PublicKey returns a copy of the active 32-byte Ed25519 public key used by
// zero-trust customer-VPC Edge Workers (`@openmsp/edge-worker`) to verify capability tokens.
func (a *CapabilityAuthority) Ed25519PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), a.edPub...)
}

func (a *CapabilityAuthority) Ed25519PublicKeyBase64URL() string {
	return base64.RawURLEncoding.EncodeToString(a.edPub)
}

func (a *CapabilityAuthority) Ed25519PublicKeyRingBase64URL() map[string]string {
	out := make(map[string]string, len(a.edPubRing))
	for k, pub := range a.edPubRing {
		out[k] = base64.RawURLEncoding.EncodeToString(pub)
	}
	return out
}

func RandomHexID(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Mint produces a dual-signed `<b64url_claims>.<b64url_hmac_sha256>.<b64url_ed25519>`
// single-use JTI Action Capability Token with strict UUID JTI and `<= 15m` TTL validation.
func (a *CapabilityAuthority) Mint(claims CapabilityClaims) (string, error) {
	return a.MintAt(claims, time.Now().UTC())
}

func (a *CapabilityAuthority) MintAt(claims CapabilityClaims, now time.Time) (string, error) {
	if claims.TenantID == "" || claims.MCPToolName == "" || claims.ApprovedInputSHA256 == "" {
		return "", errors.New("tenant_id, mcp_tool_name, and approved_input_sha256 are required")
	}
	if claims.JTI == "" {
		claims.JTI = id.NewV7()
	} else if !id.IsUUID(claims.JTI) {
		return "", fmt.Errorf("capability JTI %q must be a canonical UUID", claims.JTI)
	}
	nowUnix := now.UTC().Unix()
	if claims.IssuedAtUnix <= 0 {
		claims.IssuedAtUnix = nowUnix
	}
	maxTTLSecs := int64(MaxCapabilityTokenTTL.Seconds())
	if claims.ExpiresAtUnix <= 0 {
		claims.ExpiresAtUnix = nowUnix + maxTTLSecs
	}
	if claims.ExpiresAtUnix <= nowUnix {
		return "", errors.New("capability token expires_at_unix must be in the future")
	}
	if claims.ExpiresAtUnix-nowUnix > maxTTLSecs+60 {
		return "", fmt.Errorf("capability token TTL exceeds %v maximum ceiling", MaxCapabilityTokenTTL)
	}
	if strings.TrimSpace(claims.KID) == "" {
		claims.KID = a.activeKID
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(b64))
	hmacSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	edSig := ed25519.Sign(a.edPriv, []byte(ed25519CapabilityDomainPrefix+b64))
	edSigB64 := base64.RawURLEncoding.EncodeToString(edSig)
	return b64 + "." + hmacSig + "." + edSigB64, nil
}

// VerifyEd25519CapabilityToken verifies the asymmetric Ed25519 signature, scope,
// payload JCS SHA-256, and expiry of a capability token using ONLY a 32-byte Ed25519 public key.
func VerifyEd25519CapabilityToken(edPub ed25519.PublicKey, token, tenantID, mcpTool, inputSHA256 string, now time.Time) (CapabilityClaims, error) {
	return VerifyEd25519CapabilityTokenWithRing(nil, edPub, token, tenantID, mcpTool, inputSHA256, now)
}

// VerifyEd25519CapabilityTokenWithRing verifies the Ed25519 signature against a `kid`-indexed
// public-key ring (falling back to `defaultPub` when `claims.KID == ""` or `pubRing` is empty).
func VerifyEd25519CapabilityTokenWithRing(
	pubRing map[string]ed25519.PublicKey,
	defaultPub ed25519.PublicKey,
	token, tenantID, mcpTool, inputSHA256 string,
	now time.Time,
) (CapabilityClaims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return CapabilityClaims{}, errors.New("malformed Ed25519 capability token (expected 3 non-empty segments)")
	}
	edSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(edSig) != ed25519.SignatureSize {
		return CapabilityClaims{}, errors.New("invalid Ed25519 capability signature encoding")
	}
	claims, cErr := parseAndValidateCapabilityClaims(parts[0], tenantID, mcpTool, inputSHA256, now)
	if cErr != nil {
		return CapabilityClaims{}, cErr
	}
	var edPub ed25519.PublicKey
	if len(pubRing) > 0 && claims.KID != "" {
		edPub = pubRing[claims.KID]
	}
	if len(edPub) != ed25519.PublicKeySize {
		edPub = defaultPub
	}
	if len(edPub) != ed25519.PublicKeySize {
		return CapabilityClaims{}, fmt.Errorf("unknown or invalid Ed25519 capability public key for kid %q", claims.KID)
	}
	if !ed25519.Verify(edPub, []byte(ed25519CapabilityDomainPrefix+parts[0]), edSig) {
		return CapabilityClaims{}, errors.New("invalid capability token Ed25519 signature")
	}
	return claims, nil
}

func parseAndValidateCapabilityClaims(payloadB64, tenantID, mcpTool, inputSHA256 string, now time.Time) (CapabilityClaims, error) {
	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return CapabilityClaims{}, err
	}
	var claims CapabilityClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return CapabilityClaims{}, err
	}
	if !id.IsUUID(claims.JTI) || claims.TenantID != tenantID || claims.MCPToolName != mcpTool || claims.ApprovedInputSHA256 != inputSHA256 {
		return CapabilityClaims{}, errors.New("capability token scope or payload digest mismatch")
	}
	nowUnix := now.UTC().Unix()
	if nowUnix > claims.ExpiresAtUnix {
		return CapabilityClaims{}, errors.New("capability token expired")
	}
	maxTTLSecs := int64(MaxCapabilityTokenTTL.Seconds()) + 60
	if claims.ExpiresAtUnix-nowUnix > maxTTLSecs {
		return CapabilityClaims{}, errors.New("capability token exceeds maximum allowed lifetime")
	}
	if claims.IssuedAtUnix > 0 && claims.IssuedAtUnix > nowUnix+60 {
		return CapabilityClaims{}, errors.New("capability token issued in the future")
	}
	return claims, nil
}

// VerifySignatureAndClaims validates the HMAC-SHA256 + Ed25519 signatures, scope, payload JCS SHA-256,
// and expiry of a capability token without mutating the in-memory JTI cache.
func (a *CapabilityAuthority) VerifySignatureAndClaims(token, tenantID, mcpTool, inputSHA256 string, now time.Time) (CapabilityClaims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return CapabilityClaims{}, errors.New("malformed capability token")
	}
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(parts[0]))
	expectedSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(mac.Sum(nil), expectedSig) {
		return CapabilityClaims{}, errors.New("invalid capability token HMAC signature")
	}
	claims, cErr := parseAndValidateCapabilityClaims(parts[0], tenantID, mcpTool, inputSHA256, now)
	if cErr != nil {
		return CapabilityClaims{}, cErr
	}
	edPub := a.edPub
	if claims.KID != "" {
		if ringed, ok := a.edPubRing[claims.KID]; ok {
			edPub = ringed
		} else {
			return CapabilityClaims{}, fmt.Errorf("unknown capability token kid %q", claims.KID)
		}
	}
	edSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(edSig) != ed25519.SignatureSize || !ed25519.Verify(edPub, []byte(ed25519CapabilityDomainPrefix+parts[0]), edSig) {
		return CapabilityClaims{}, errors.New("invalid capability token Ed25519 signature")
	}
	return claims, nil
}

// VerifySignatureAndExecutionClaims validates signatures and also enforces `agent_execution_id`
// and optional `connector_binding_id` binding BEFORE any single-use JTI burn occurs.
func (a *CapabilityAuthority) VerifySignatureAndExecutionClaims(
	token, tenantID, expectedAgentExecID, expectedConnectorID, mcpTool, inputSHA256 string,
	now time.Time,
) (CapabilityClaims, error) {
	claims, err := a.VerifySignatureAndClaims(token, tenantID, mcpTool, inputSHA256, now)
	if err != nil {
		return CapabilityClaims{}, err
	}
	expExec := strings.TrimSpace(expectedAgentExecID)
	if claims.AgentExecutionID != "" && claims.AgentExecutionID != expExec {
		return CapabilityClaims{}, errors.New("capability token agent_execution_id mismatch")
	}
	expConn := strings.TrimSpace(expectedConnectorID)
	if claims.ConnectorBindingID != "" && expConn != "" && claims.ConnectorBindingID != expConn {
		return CapabilityClaims{}, errors.New("capability token connector_binding_id mismatch")
	}
	return claims, nil
}

// VerifyAndConsumeSingleUse enforces signature, expiry, tool/input binding, and
// strict single-use JTI consumption in memory mode.
func (a *CapabilityAuthority) VerifyAndConsumeSingleUse(token, tenantID, mcpTool, inputSHA256 string, now time.Time) (CapabilityClaims, error) {
	return a.verifyAndConsumeInternal(token, tenantID, "", "", mcpTool, inputSHA256, now, false)
}

// VerifyAndConsumeIdempotent validates execution & connector claims BEFORE recording the JTI,
// allowing idempotent Temporal retries strictly when `(tenant_id, jti, non-empty agent_execution_id)` matches.
func (a *CapabilityAuthority) VerifyAndConsumeIdempotent(
	token, tenantID, expectedAgentExecID, expectedConnectorID, mcpTool, inputSHA256 string,
	now time.Time,
) (CapabilityClaims, error) {
	return a.verifyAndConsumeInternal(token, tenantID, expectedAgentExecID, expectedConnectorID, mcpTool, inputSHA256, now, true)
}

func (a *CapabilityAuthority) verifyAndConsumeInternal(
	token, tenantID, expectedAgentExecID, expectedConnectorID, mcpTool, inputSHA256 string,
	now time.Time,
	allowSameExecutionIdempotent bool,
) (CapabilityClaims, error) {
	var (
		claims CapabilityClaims
		err    error
	)
	if allowSameExecutionIdempotent {
		claims, err = a.VerifySignatureAndExecutionClaims(token, tenantID, expectedAgentExecID, expectedConnectorID, mcpTool, inputSHA256, now)
	} else {
		claims, err = a.VerifySignatureAndClaims(token, tenantID, mcpTool, inputSHA256, now)
	}
	if err != nil {
		return CapabilityClaims{}, err
	}
	nowUnix := now.UTC().Unix()
	execID := strings.TrimSpace(expectedAgentExecID)
	if execID == "" {
		execID = strings.TrimSpace(claims.AgentExecutionID)
	}
	key := lpField(tenantID) + lpField(claims.JTI)
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, entry := range a.consumed {
		if entry.ExpiresAtUnix < nowUnix {
			delete(a.consumed, k)
		}
	}
	if prev, already := a.consumed[key]; already {
		if allowSameExecutionIdempotent && execID != "" && prev.AgentExecutionID == execID {
			return claims, nil
		}
		return CapabilityClaims{}, errors.New("capability token JTI already consumed (replay rejected)")
	}
	a.consumed[key] = consumedCapabilityEntry{
		ExpiresAtUnix:    claims.ExpiresAtUnix,
		AgentExecutionID: execID,
	}
	return claims, nil
}

// BlindEmailHMAC computes a tenant-peppered length-prefixed blind index for O(1)
// email lookup without exposing plaintext emails in Postgres.
func BlindEmailHMAC(pepper []byte, tenantID, email string) string {
	normalized := strings.ToLower(strings.TrimSpace(email))
	mac := hmac.New(sha256.New, pepper)
	mac.Write([]byte(lpField(tenantID) + lpField(normalized)))
	return hex.EncodeToString(mac.Sum(nil))
}

var emailRegex = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)

const RedactedEmailPIIErrorSentinel = "[REDACTED_EMAIL_PII_ERROR]"

// TokenizeInlinePII replaces inline email addresses with `{{pii:<pseudonym>:<b64>}}`
// envelopes encrypted under the subject's DEK before writing to DB/NATS/Neo4j/bge-m3.
// Fails closed to `[REDACTED_EMAIL_PII_ERROR]` if KMS/DB subject resolution fails so
// raw personal email addresses never leak into durable streams or databases.
func TokenizeInlinePII(text string, resolveSubject func(email string) (pseudonymID string, subjectDEK []byte, err error)) string {
	return emailRegex.ReplaceAllStringFunc(text, func(matchedEmail string) string {
		if resolveSubject == nil {
			return RedactedEmailPIIErrorSentinel
		}
		pseudonymID, dek, err := resolveSubject(matchedEmail)
		if err != nil || len(dek) == 0 || strings.TrimSpace(pseudonymID) == "" {
			return RedactedEmailPIIErrorSentinel
		}
		sum := sha256.Sum256(dek)
		block, err := aes.NewCipher(sum[:])
		if err != nil {
			return RedactedEmailPIIErrorSentinel
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return RedactedEmailPIIErrorSentinel
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return RedactedEmailPIIErrorSentinel
		}
		sealed := gcm.Seal(nonce, nonce, []byte(matchedEmail), []byte(pseudonymID))
		return fmt.Sprintf("{{pii:%s:%s}}", pseudonymID, base64.RawURLEncoding.EncodeToString(sealed))
	})
}
