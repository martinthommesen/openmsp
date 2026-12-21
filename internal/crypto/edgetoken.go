package crypto

import (
	"crypto/aes"
	"crypto/cipher"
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

const DefaultEdgeTokenMaxAge = 15 * time.Minute

func lpField(v string) string {
	return strconv.Itoa(len(v)) + ":" + v + ";"
}

// SealedEdgeTaskPayload binds Temporal's raw task_token strictly to the SPIFFE
// X.509 SAN `(tenant_id, edge_zone)` so a compromised Edge Worker in Tenant A
// can never forge or complete an activity in Tenant B.
type SealedEdgeTaskPayload struct {
	TenantID         string `json:"tenant_id"`
	EdgeZone         string `json:"edge_zone"`
	RawTemporalToken []byte `json:"raw_temporal_token"`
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
	return s.SealAt(tenantID, edgeZone, rawTemporalToken, time.Now().UTC())
}

func (s *EdgeTokenSealer) SealAt(tenantID, edgeZone string, rawTemporalToken []byte, now time.Time) ([]byte, error) {
	if tenantID == "" || edgeZone == "" {
		return nil, errors.New("tenant_id and edge_zone required")
	}
	body, err := json.Marshal(SealedEdgeTaskPayload{
		TenantID:         tenantID,
		EdgeZone:         edgeZone,
		RawTemporalToken: rawTemporalToken,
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

// CapabilityClaims backs single-use JTI Action Capability Tokens (`consumed_capability_tokens`).
type CapabilityClaims struct {
	JTI                 string `json:"jti"`
	TenantID            string `json:"tenant_id"`
	AgentExecutionID    string `json:"agent_execution_id"`
	MCPToolName         string `json:"mcp_tool_name"`
	ApprovedInputSHA256 string `json:"approved_input_sha256"`
	ExpiresAtUnix       int64  `json:"expires_at_unix"`
}

type CapabilityAuthority struct {
	secret   []byte
	mu       sync.Mutex
	consumed map[string]int64 // lpField(tenant_id)+lpField(jti) -> expires_at_unix
}

func NewCapabilityAuthority(secret []byte) *CapabilityAuthority {
	if len(secret) == 0 {
		panic("crypto.NewCapabilityAuthority: non-empty secret is required")
	}
	return &CapabilityAuthority{
		secret:   append([]byte(nil), secret...),
		consumed: make(map[string]int64),
	}
}

func RandomHexID(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (a *CapabilityAuthority) Mint(claims CapabilityClaims) (string, error) {
	if claims.TenantID == "" || claims.MCPToolName == "" || claims.ApprovedInputSHA256 == "" {
		return "", errors.New("tenant_id, mcp_tool_name, and approved_input_sha256 are required")
	}
	if claims.JTI == "" || !id.IsUUID(claims.JTI) {
		claims.JTI = id.NewV7()
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(b64))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return b64 + "." + sig, nil
}

// VerifySignatureAndClaims validates the HMAC-SHA256 signature, scope, payload JCS SHA-256,
// and expiry of a capability token without mutating the in-memory JTI cache (used when
// multi-replica single-use consumption is enforced atomically in PostgreSQL `consumed_capability_tokens`).
func (a *CapabilityAuthority) VerifySignatureAndClaims(token, tenantID, mcpTool, inputSHA256 string, now time.Time) (CapabilityClaims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 {
		return CapabilityClaims{}, errors.New("malformed capability token")
	}
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(parts[0]))
	expectedSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(mac.Sum(nil), expectedSig) {
		return CapabilityClaims{}, errors.New("invalid capability token signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return CapabilityClaims{}, err
	}
	var claims CapabilityClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return CapabilityClaims{}, err
	}
	if claims.JTI == "" || claims.TenantID != tenantID || claims.MCPToolName != mcpTool || claims.ApprovedInputSHA256 != inputSHA256 {
		return CapabilityClaims{}, errors.New("capability token scope or payload digest mismatch")
	}
	if now.UTC().Unix() > claims.ExpiresAtUnix {
		return CapabilityClaims{}, errors.New("capability token expired")
	}
	return claims, nil
}

// VerifyAndConsumeSingleUse enforces signature, expiry, tool/input binding, and
// atomic single-use JTI consumption to defeat capability replay attacks in memory mode.
func (a *CapabilityAuthority) VerifyAndConsumeSingleUse(token, tenantID, mcpTool, inputSHA256 string, now time.Time) (CapabilityClaims, error) {
	claims, err := a.VerifySignatureAndClaims(token, tenantID, mcpTool, inputSHA256, now)
	if err != nil {
		return CapabilityClaims{}, err
	}
	nowUnix := now.UTC().Unix()
	key := lpField(tenantID) + lpField(claims.JTI)
	a.mu.Lock()
	defer a.mu.Unlock()
	// Sweep expired JTI tombstones opportunistically to bound memory usage
	for k, exp := range a.consumed {
		if exp < nowUnix {
			delete(a.consumed, k)
		}
	}
	if _, already := a.consumed[key]; already {
		return CapabilityClaims{}, errors.New("capability token JTI already consumed (replay rejected)")
	}
	a.consumed[key] = claims.ExpiresAtUnix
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

// TokenizeInlinePII replaces inline email addresses with `{{pii:<pseudonym>:<b64>}}`
// envelopes encrypted under the subject's DEK before writing to DB/NATS/Neo4j/bge-m3.
func TokenizeInlinePII(text string, resolveSubject func(email string) (pseudonymID string, subjectDEK []byte, err error)) string {
	return emailRegex.ReplaceAllStringFunc(text, func(matchedEmail string) string {
		pseudonymID, dek, err := resolveSubject(matchedEmail)
		if err != nil || len(dek) == 0 {
			return matchedEmail
		}
		sum := sha256.Sum256(dek)
		block, err := aes.NewCipher(sum[:])
		if err != nil {
			return matchedEmail
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return matchedEmail
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return matchedEmail
		}
		sealed := gcm.Seal(nonce, nonce, []byte(matchedEmail), []byte(pseudonymID))
		return fmt.Sprintf("{{pii:%s:%s}}", pseudonymID, base64.RawURLEncoding.EncodeToString(sealed))
	})
}
