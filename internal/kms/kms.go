package kms

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
)

const (
	AuditRootKeyName = "openmsp-audit-root"
	DefaultDEKTTL    = 30 * time.Second
)

var (
	ErrKeyShredded = errors.New("kms: tenant transit KEK has been cryptographically shredded")
	ErrKeyNotFound = errors.New("kms: transit key not found")
)

func ValidateTenantKeyID(tenantID string) (string, error) {
	tid := strings.TrimSpace(tenantID)
	if !id.IsUUID(tid) {
		return "", fmt.Errorf("kms: tenant_id %q must be a canonical UUID (raw slugs are forbidden)", tenantID)
	}
	return tid, nil
}

func TenantKEKName(tenantID string) string {
	return "tenant-kek-" + strings.TrimSpace(tenantID)
}

// SealWithSubjectDEK encrypts per-subject personal data (e.g. `encrypted_profile_jwe`)
// directly under the 32-byte Subject DEK with domain-separated AAD, so GDPR Art. 17
// `EraseSubjectPersonalData` (wiping `wrapped_dek_ciphertext` + evicting the Subject DEK)
// permanently shreds the subject's profile without touching the Tenant KEK.
func SealWithSubjectDEK(dek, plaintext, aad []byte) (string, error) {
	if len(dek) != 32 {
		return "", fmt.Errorf("kms: invalid subject DEK length %d (expected 32)", len(dek))
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, aad)
	return "subdek:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

// OpenWithSubjectDEK decrypts an envelope produced by `SealWithSubjectDEK`.
func OpenWithSubjectDEK(dek []byte, ciphertext string, aad []byte) ([]byte, error) {
	if len(dek) != 32 {
		return nil, fmt.Errorf("kms: invalid subject DEK length %d (expected 32)", len(dek))
	}
	if !strings.HasPrefix(ciphertext, "subdek:v1:") {
		return nil, errors.New("kms: malformed subject DEK envelope prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, "subdek:v1:"))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("kms: truncated subject DEK ciphertext")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, aad)
}

// Provider abstracts OpenBao Transit (`/v1/transit`) and the fast in-memory
// `LocalProvider` used for `<2s` unit tests and bare single-binary dev.
type Provider interface {
	// EnsureBootstrapKeys idempotently ensures `/v1/transit` and creates
	// the `openmsp-audit-root` HMAC/AES256 key.
	EnsureBootstrapKeys(ctx context.Context) error

	// EnsureTenantKEK idempotently creates a deletable `tenant-kek-<uuid>` AES256-GCM96 key.
	EnsureTenantKEK(ctx context.Context, tenantID string) error

	// SignAuditFrame computes an OpenBao Transit HMAC-SHA256 signature (`vault:v1:...` or hex)
	// under `openmsp-audit-root`.
	SignAuditFrame(ctx context.Context, frame []byte) (string, error)

	// VerifyAuditFrame verifies an audit HMAC signature produced by `SignAuditFrame`.
	VerifyAuditFrame(ctx context.Context, frame []byte, signature string) (bool, error)

	// SealTenantEnvelope encrypts plaintext bytes under `tenant-kek-<tenantID>` bound to `aad`.
	// Never auto-creates a missing or shredded tenant KEK.
	SealTenantEnvelope(ctx context.Context, tenantID string, plaintext, aad []byte) (string, error)

	// OpenTenantEnvelope decrypts a ciphertext envelope under `tenant-kek-<tenantID>` bound to `aad`.
	OpenTenantEnvelope(ctx context.Context, tenantID string, ciphertext string, aad []byte) ([]byte, error)

	// GenerateSubjectDEK generates a fresh 32-byte AES-256 subject DEK and returns both
	// the wrapped ciphertext (encrypted under `tenant-kek-<tenantID>` with subject AAD)
	// and the plaintext DEK (cached in bounded 30s RAM).
	GenerateSubjectDEK(ctx context.Context, tenantID, subjectPseudonymID string) (wrappedCiphertext string, dek []byte, err error)

	// UnwrapSubjectDEK unwraps a subject's wrapped DEK (using the bounded 30s RAM cache on hot path).
	UnwrapSubjectDEK(ctx context.Context, tenantID, subjectPseudonymID, wrappedCiphertext string) ([]byte, error)

	// EvictSubjectDEK immediately zeroes and purges a subject's DEK from the 30s RAM cache
	// upon GDPR Art. 17 `ErasePersonalData`.
	EvictSubjectDEK(tenantID, subjectPseudonymID string)

	// ShredTenantKEK permanently deletes `tenant-kek-<tenantID>` in OpenBao Transit
	// and purges every cached Subject DEK belonging to `tenantID` from RAM.
	ShredTenantKEK(ctx context.Context, tenantID string) error

	// ReadTenantKVSecret reads a tenant-scoped OpenBao KV v2 secret (`openbao://tenants/<tenant_id>/<subpath>`)
	// strictly enforcing path traversal and cross-tenant isolation.
	ReadTenantKVSecret(ctx context.Context, kvMount, tenantID, secretRefURI string) (map[string]string, error)

	// WriteTenantKVSecret writes a tenant-scoped OpenBao KV v2 secret (`openbao://tenants/<tenant_id>/<subpath>`).
	WriteTenantKVSecret(ctx context.Context, kvMount, tenantID, secretRefURI string, data map[string]string) error
}

// ParseTenantOpenBaoSecretRef validates `openbao://tenants/<tenantID>/<subpath>` (or `openbao://kv/<tenantID>/<subpath>`)
// against `expectedTenantID`, rejecting path traversal (`..`, `.`, `%`, `\`) and cross-tenant URIs.
func ParseTenantOpenBaoSecretRef(expectedTenantID, secretRefURI string) (string, error) {
	tid := strings.TrimSpace(expectedTenantID)
	uri := strings.TrimSpace(secretRefURI)
	if tid == "" || uri == "" {
		return "", errors.New("kms: tenant_id and secret_ref_uri are required")
	}
	if strings.Contains(uri, "..") || strings.Contains(uri, "%") || strings.Contains(uri, "\\") {
		return "", errors.New("kms: forbidden traversal or percent-encoding in secret_ref_uri")
	}
	const prefix = "openbao://"
	if !strings.HasPrefix(strings.ToLower(uri), prefix) {
		return "", fmt.Errorf("kms: unsupported secret scheme in %q (expected openbao://)", uri)
	}
	rest := strings.TrimLeft(uri[len(prefix):], "/")
	parts := strings.Split(rest, "/")
	var clean []string
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." {
			return "", errors.New("kms: path traversal segment in secret_ref_uri")
		}
		clean = append(clean, seg)
	}
	var tenantSeg string
	var subSegs []string
	if len(clean) >= 3 && (clean[0] == "tenants" || clean[0] == "kv") {
		tenantSeg = clean[1]
		subSegs = clean[2:]
	} else if len(clean) >= 2 {
		tenantSeg = clean[0]
		subSegs = clean[1:]
	} else {
		return "", fmt.Errorf("kms: malformed openbao secret_ref_uri %q", uri)
	}
	shortSlug := strings.TrimPrefix(tid, "tenant-")
	if tenantSeg != tid && tenantSeg != shortSlug {
		return "", fmt.Errorf("kms: cross-tenant secret lease denied (%q does not belong to %q)", tenantSeg, tid)
	}
	return "tenants/" + tid + "/" + strings.Join(subSegs, "/"), nil
}

type cachedDEK struct {
	key       []byte
	wrapped   string
	expiresAt time.Time
}

type dekCache struct {
	mu       sync.Mutex
	ttl      time.Duration
	maxSize  int
	evictGen uint64
	entries  map[string]cachedDEK // "tenantID|subjectPseudonymID" -> entry
}

func newDEKCache(ttl time.Duration, maxSize int) *dekCache {
	if ttl <= 0 {
		ttl = DefaultDEKTTL
	}
	if maxSize <= 0 {
		maxSize = 4096
	}
	return &dekCache{
		ttl:      ttl,
		maxSize:  maxSize,
		evictGen: 1,
		entries:  make(map[string]cachedDEK),
	}
}

func dekCacheKey(tenantID, subjectID string) string {
	return tenantID + "|" + subjectID
}

func (c *dekCache) getOrGen(tenantID, subjectID, wrapped string, now time.Time) ([]byte, bool, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	gen := c.evictGen
	k := dekCacheKey(tenantID, subjectID)
	e, ok := c.entries[k]
	if !ok {
		return nil, false, gen
	}
	if now.After(e.expiresAt) || e.wrapped != wrapped {
		zeroBytes(e.key)
		delete(c.entries, k)
		return nil, false, gen
	}
	out := make([]byte, len(e.key))
	copy(out, e.key)
	return out, true, gen
}

func (c *dekCache) currentGen() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evictGen
}

// putIfGen inserts the unwrapped DEK into the 30s RAM cache ONLY if no subject or
// tenant eviction occurred while the caller was unwrapping over the network!
func (c *dekCache) putIfGen(tenantID, subjectID, wrapped string, key []byte, now time.Time, expectedGen uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.evictGen != expectedGen {
		return
	}
	if len(c.entries) >= c.maxSize {
		for k, e := range c.entries {
			if now.After(e.expiresAt) {
				zeroBytes(e.key)
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxSize {
			for k, e := range c.entries {
				zeroBytes(e.key)
				delete(c.entries, k)
				break
			}
		}
	}
	k := dekCacheKey(tenantID, subjectID)
	if old, ok := c.entries[k]; ok {
		zeroBytes(old.key)
	}
	stored := make([]byte, len(key))
	copy(stored, key)
	c.entries[k] = cachedDEK{
		key:       stored,
		wrapped:   wrapped,
		expiresAt: now.Add(c.ttl),
	}
}

func (c *dekCache) evictSubject(tenantID, subjectID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evictGen++
	k := dekCacheKey(tenantID, subjectID)
	if old, ok := c.entries[k]; ok {
		zeroBytes(old.key)
		delete(c.entries, k)
	}
}

func (c *dekCache) evictTenant(tenantID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evictGen++
	prefix := tenantID + "|"
	for k, e := range c.entries {
		if strings.HasPrefix(k, prefix) {
			zeroBytes(e.key)
			delete(c.entries, k)
		}
	}
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func subjectDEKAAD(tenantID, subjectPseudonymID string) []byte {
	return []byte("openmsp.subject.dek.v1|" + tenantID + "|" + subjectPseudonymID)
}

// =============================================================================
// LocalProvider (In-Memory AES-256-GCM + HMAC-SHA256 for Unit Tests & Bare Dev)
// =============================================================================

type LocalProvider struct {
	mu         sync.RWMutex
	auditKey   []byte
	tenantKEKs map[string][]byte            // tenantID -> 32-byte AES-256 KEK
	kvSecrets  map[string]map[string]string // canonicalPath -> key/value map
	shredded   map[string]bool
	cache      *dekCache
}

func NewLocalProvider(auditHMACSecret []byte) *LocalProvider {
	secret := append([]byte(nil), auditHMACSecret...)
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = io.ReadFull(rand.Reader, secret)
	}
	return &LocalProvider{
		auditKey:   secret,
		tenantKEKs: make(map[string][]byte),
		kvSecrets:  make(map[string]map[string]string),
		shredded:   make(map[string]bool),
		cache:      newDEKCache(DefaultDEKTTL, 4096),
	}
}

func (p *LocalProvider) EnsureBootstrapKeys(_ context.Context) error {
	return nil
}

func (p *LocalProvider) EnsureTenantKEK(_ context.Context, tenantID string) error {
	tid, err := ValidateTenantKeyID(tenantID)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.shredded[tid] {
		return ErrKeyShredded
	}
	if _, ok := p.tenantKEKs[tid]; !ok {
		k := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, k); err != nil {
			return err
		}
		p.tenantKEKs[tid] = k
	}
	return nil
}

func (p *LocalProvider) getOrCreateTenantKEK(tenantID string) ([]byte, error) {
	tid, err := ValidateTenantKeyID(tenantID)
	if err != nil {
		return nil, err
	}
	p.mu.RLock()
	if p.shredded[tid] {
		p.mu.RUnlock()
		return nil, ErrKeyShredded
	}
	if k, ok := p.tenantKEKs[tid]; ok {
		cp := append([]byte(nil), k...)
		p.mu.RUnlock()
		return cp, nil
	}
	p.mu.RUnlock()

	if err := p.EnsureTenantKEK(context.Background(), tid); err != nil {
		return nil, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.shredded[tid] {
		return nil, ErrKeyShredded
	}
	return append([]byte(nil), p.tenantKEKs[tid]...), nil
}

func (p *LocalProvider) SignAuditFrame(_ context.Context, frame []byte) (string, error) {
	mac := hmac.New(sha256.New, p.auditKey)
	mac.Write(frame)
	return "local:v1:" + hex.EncodeToString(mac.Sum(nil)), nil
}

func (p *LocalProvider) VerifyAuditFrame(ctx context.Context, frame []byte, signature string) (bool, error) {
	expected, err := p.SignAuditFrame(ctx, frame)
	if err != nil {
		return false, err
	}
	return hmac.Equal([]byte(expected), []byte(signature)), nil
}

func (p *LocalProvider) SealTenantEnvelope(_ context.Context, tenantID string, plaintext, aad []byte) (string, error) {
	kek, err := p.getOrCreateTenantKEK(tenantID)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, aad)
	return "local:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func (p *LocalProvider) OpenTenantEnvelope(_ context.Context, tenantID string, ciphertext string, aad []byte) ([]byte, error) {
	tid, err := ValidateTenantKeyID(tenantID)
	if err != nil {
		return nil, err
	}
	p.mu.RLock()
	if p.shredded[tid] {
		p.mu.RUnlock()
		return nil, ErrKeyShredded
	}
	kek, ok := p.tenantKEKs[tid]
	if !ok {
		p.mu.RUnlock()
		return nil, ErrKeyNotFound
	}
	kekCopy := append([]byte(nil), kek...)
	p.mu.RUnlock()

	if !strings.HasPrefix(ciphertext, "local:v1:") {
		return nil, errors.New("kms: malformed local envelope prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, "local:v1:"))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(kekCopy)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("kms: truncated ciphertext")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, aad)
}

func (p *LocalProvider) GenerateSubjectDEK(ctx context.Context, tenantID, subjectPseudonymID string) (string, []byte, error) {
	gen := p.cache.currentGen()
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return "", nil, err
	}
	wrapped, err := p.SealTenantEnvelope(ctx, tenantID, dek, subjectDEKAAD(tenantID, subjectPseudonymID))
	if err != nil {
		return "", nil, err
	}
	p.cache.putIfGen(tenantID, subjectPseudonymID, wrapped, dek, time.Now().UTC(), gen)
	return wrapped, dek, nil
}

func (p *LocalProvider) UnwrapSubjectDEK(ctx context.Context, tenantID, subjectPseudonymID, wrappedCiphertext string) ([]byte, error) {
	p.mu.RLock()
	shredded := p.shredded[tenantID]
	p.mu.RUnlock()
	if shredded {
		p.cache.evictTenant(tenantID)
		return nil, ErrKeyShredded
	}
	now := time.Now().UTC()
	cached, ok, gen := p.cache.getOrGen(tenantID, subjectPseudonymID, wrappedCiphertext, now)
	if ok {
		return cached, nil
	}
	dek, err := p.OpenTenantEnvelope(ctx, tenantID, wrappedCiphertext, subjectDEKAAD(tenantID, subjectPseudonymID))
	if err != nil {
		return nil, fmt.Errorf("unwrap subject DEK: %w", err)
	}
	p.cache.putIfGen(tenantID, subjectPseudonymID, wrappedCiphertext, dek, now, gen)
	return dek, nil
}

func (p *LocalProvider) EvictSubjectDEK(tenantID, subjectPseudonymID string) {
	p.cache.evictSubject(tenantID, subjectPseudonymID)
}

func (p *LocalProvider) ShredTenantKEK(_ context.Context, tenantID string) error {
	p.mu.Lock()
	if kek, ok := p.tenantKEKs[tenantID]; ok {
		zeroBytes(kek)
		delete(p.tenantKEKs, tenantID)
	}
	prefix := "tenants/" + strings.TrimSpace(tenantID) + "/"
	for k := range p.kvSecrets {
		if strings.HasPrefix(k, prefix) {
			delete(p.kvSecrets, k)
		}
	}
	p.shredded[tenantID] = true
	p.mu.Unlock()
	p.cache.evictTenant(tenantID)
	return nil
}

func (p *LocalProvider) ReadTenantKVSecret(_ context.Context, _, tenantID, secretRefURI string) (map[string]string, error) {
	canonicalPath, err := ParseTenantOpenBaoSecretRef(tenantID, secretRefURI)
	if err != nil {
		return nil, err
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.shredded[strings.TrimSpace(tenantID)] {
		return nil, ErrKeyShredded
	}
	entry, ok := p.kvSecrets[canonicalPath]
	if !ok {
		return nil, ErrKeyNotFound
	}
	out := make(map[string]string, len(entry))
	for k, v := range entry {
		out[k] = v
	}
	return out, nil
}

func (p *LocalProvider) WriteTenantKVSecret(_ context.Context, _, tenantID, secretRefURI string, data map[string]string) error {
	canonicalPath, err := ParseTenantOpenBaoSecretRef(tenantID, secretRefURI)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.shredded[strings.TrimSpace(tenantID)] {
		return ErrKeyShredded
	}
	cp := make(map[string]string, len(data))
	for k, v := range data {
		cp[k] = v
	}
	p.kvSecrets[canonicalPath] = cp
	return nil
}
