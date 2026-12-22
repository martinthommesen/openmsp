package kms

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type OpenBaoConfig struct {
	Addr          string
	Token         string
	Namespace     string
	TransitMount  string
	TLSCACertFile string
	HTTPClient    *http.Client
	DEKCacheTTL   time.Duration
}

// OpenBaoTransitProvider implements `Provider` against OpenBao 2.1+ `/v1/transit`
// for hardware/KMS-backed audit HMAC signing, per-tenant AEAD forensic envelopes,
// Subject DEK wrapping, and irreversible tenant crypto-shredding.
type OpenBaoTransitProvider struct {
	baseURL      string
	token        string
	namespace    string
	transitMount string
	httpClient   *http.Client
	cache        *dekCache

	mu           sync.RWMutex
	activeKeys   map[string]bool // tenantID -> verified active KEK
	shreddedKeys map[string]bool // tenantID -> verified shredded KEK
	unwrapHook   func()          // test-only hook to simulate concurrent eviction during network unwrap
}

func NewOpenBaoTransitProvider(cfg OpenBaoConfig) (*OpenBaoTransitProvider, error) {
	addr := strings.TrimRight(strings.TrimSpace(cfg.Addr), "/")
	if addr == "" {
		return nil, errors.New("kms: OpenBao Addr is required")
	}
	tok := strings.TrimSpace(cfg.Token)
	if tok == "" {
		return nil, errors.New("kms: OpenBao Token is required")
	}
	mount := strings.Trim(strings.TrimSpace(cfg.TransitMount), "/")
	if mount == "" {
		mount = "transit"
	}
	hc := cfg.HTTPClient
	if hc == nil {
		var transport http.RoundTripper
		if caFile := strings.TrimSpace(cfg.TLSCACertFile); caFile != "" {
			pemBytes, err := os.ReadFile(caFile)
			if err != nil {
				return nil, fmt.Errorf("kms: read OpenBao TLS CA cert %q: %w", caFile, err)
			}
			pool, sysErr := x509.SystemCertPool()
			if sysErr != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, fmt.Errorf("kms: no valid PEM certificates in OpenBao TLS CA file %q", caFile)
			}
			transport = &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					RootCAs:    pool,
				},
			}
		}
		hc = &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
		}
	}
	return &OpenBaoTransitProvider{
		baseURL:      addr,
		token:        tok,
		namespace:    strings.TrimSpace(cfg.Namespace),
		transitMount: mount,
		httpClient:   hc,
		cache:        newDEKCache(cfg.DEKCacheTTL, 4096),
		activeKeys:   make(map[string]bool),
		shreddedKeys: make(map[string]bool),
	}, nil
}

func (p *OpenBaoTransitProvider) doJSON(ctx context.Context, method, apiPath string, reqBody any, respOut any) (int, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return 0, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+apiPath, bodyReader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("X-Vault-Token", p.token)
	if p.namespace != "" {
		req.Header.Set("X-Vault-Namespace", p.namespace)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if respOut != nil && len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, respOut); err != nil {
				return resp.StatusCode, fmt.Errorf("decode OpenBao response: %w", err)
			}
		}
		return resp.StatusCode, nil
	}
	return resp.StatusCode, fmt.Errorf("openbao %s %s failed with HTTP %d: %s", method, apiPath, resp.StatusCode, strings.TrimSpace(string(raw)))
}

func isOpenBaoKeyMissingErr(status int, err error) bool {
	if status == http.StatusNotFound {
		return true
	}
	if status == http.StatusBadRequest && err != nil {
		lower := strings.ToLower(err.Error())
		return strings.Contains(lower, "encryption key not found") || strings.Contains(lower, "key not found")
	}
	return false
}

// EnsureBootstrapKeys supports least-privilege `transit/*`-scoped OpenBao tokens in
// `production-ha` by attempting to read or create `openmsp-audit-root` directly FIRST,
// falling back to `/v1/sys/mounts` ONLY when the `transit` engine itself is not yet mounted.
func (p *OpenBaoTransitProvider) EnsureBootstrapKeys(ctx context.Context) error {
	auditKeyPath := fmt.Sprintf("/v1/%s/keys/%s", url.PathEscape(p.transitMount), url.PathEscape(AuditRootKeyName))
	if status, err := p.doJSON(ctx, http.MethodGet, auditKeyPath, nil, nil); err == nil && status >= 200 && status < 300 {
		return nil
	}

	createPayload := map[string]any{
		"type":       "aes256-gcm96",
		"exportable": false,
	}
	if _, err := p.doJSON(ctx, http.MethodPost, auditKeyPath, createPayload, nil); err == nil {
		return nil
	}

	// Fallback for fresh unmounted dev/bootstrap OpenBao servers: ensure `/v1/sys/mounts/<mount>`
	var mounts struct {
		Data map[string]any `json:"data"`
	}
	status, err := p.doJSON(ctx, http.MethodGet, "/v1/sys/mounts", nil, &mounts)
	if err != nil && status == 0 {
		return err
	}
	mountKey := p.transitMount + "/"
	hasMount := false
	if mounts.Data != nil {
		_, hasMount = mounts.Data[mountKey]
	}
	if !hasMount {
		_, mountErr := p.doJSON(ctx, http.MethodPost, "/v1/sys/mounts/"+url.PathEscape(p.transitMount), map[string]any{
			"type": "transit",
		}, nil)
		if mountErr != nil && !strings.Contains(mountErr.Error(), "path is already in use") {
			return mountErr
		}
	}

	_, err = p.doJSON(ctx, http.MethodPost, auditKeyPath, createPayload, nil)
	return err
}

func (p *OpenBaoTransitProvider) EnsureTenantKEK(ctx context.Context, tenantID string) error {
	tenantID = strings.TrimSpace(tenantID)
	p.mu.RLock()
	if p.shreddedKeys[tenantID] {
		p.mu.RUnlock()
		return ErrKeyShredded
	}
	p.mu.RUnlock()

	keyName := TenantKEKName(tenantID)
	// Derived context key (`derived: true`) binds AEAD subkeys directly to per-envelope AAD context!
	_, err := p.doJSON(
		ctx,
		http.MethodPost,
		fmt.Sprintf("/v1/%s/keys/%s", url.PathEscape(p.transitMount), url.PathEscape(keyName)),
		map[string]any{
			"type":       "aes256-gcm96",
			"derived":    true,
			"exportable": false,
		},
		nil,
	)
	if err != nil {
		return err
	}
	// Enable `deletion_allowed: true` on per-tenant KEKs so `ShredTenantKEK` can permanently destroy the key!
	_, err = p.doJSON(
		ctx,
		http.MethodPost,
		fmt.Sprintf("/v1/%s/keys/%s/config", url.PathEscape(p.transitMount), url.PathEscape(keyName)),
		map[string]any{
			"deletion_allowed": true,
		},
		nil,
	)
	if err != nil {
		return err
	}
	p.mu.Lock()
	if !p.shreddedKeys[tenantID] {
		p.activeKeys[tenantID] = true
	}
	p.mu.Unlock()
	return nil
}

func (p *OpenBaoTransitProvider) verifyTenantKeyExists(ctx context.Context, tenantID string) error {
	p.mu.RLock()
	if p.shreddedKeys[tenantID] {
		p.mu.RUnlock()
		return ErrKeyShredded
	}
	if p.activeKeys[tenantID] {
		p.mu.RUnlock()
		return nil
	}
	p.mu.RUnlock()

	keyName := TenantKEKName(tenantID)
	status, err := p.doJSON(
		ctx,
		http.MethodGet,
		fmt.Sprintf("/v1/%s/keys/%s", url.PathEscape(p.transitMount), url.PathEscape(keyName)),
		nil,
		nil,
	)
	if err != nil {
		if status == http.StatusNotFound {
			return fmt.Errorf("%w: %s", ErrKeyShredded, keyName)
		}
		return err
	}
	p.mu.Lock()
	if !p.shreddedKeys[tenantID] {
		p.activeKeys[tenantID] = true
	}
	p.mu.Unlock()
	return nil
}

func (p *OpenBaoTransitProvider) SignAuditFrame(ctx context.Context, frame []byte) (string, error) {
	var out struct {
		Data struct {
			HMAC string `json:"hmac"`
		} `json:"data"`
	}
	_, err := p.doJSON(
		ctx,
		http.MethodPost,
		fmt.Sprintf("/v1/%s/hmac/%s/sha2-256", url.PathEscape(p.transitMount), url.PathEscape(AuditRootKeyName)),
		map[string]any{
			"input": base64.StdEncoding.EncodeToString(frame),
		},
		&out,
	)
	if err != nil {
		return "", err
	}
	if out.Data.HMAC == "" {
		return "", errors.New("openbao transit returned empty hmac")
	}
	return out.Data.HMAC, nil
}

func (p *OpenBaoTransitProvider) VerifyAuditFrame(ctx context.Context, frame []byte, signature string) (bool, error) {
	if strings.TrimSpace(signature) == "" {
		return false, nil
	}
	var out struct {
		Data struct {
			Valid bool `json:"valid"`
		} `json:"data"`
	}
	_, err := p.doJSON(
		ctx,
		http.MethodPost,
		fmt.Sprintf("/v1/%s/verify/%s/sha2-256", url.PathEscape(p.transitMount), url.PathEscape(AuditRootKeyName)),
		map[string]any{
			"input": base64.StdEncoding.EncodeToString(frame),
			"hmac":  signature,
		},
		&out,
	)
	if err != nil {
		return false, err
	}
	return out.Data.Valid, nil
}

func (p *OpenBaoTransitProvider) SealTenantEnvelope(ctx context.Context, tenantID string, plaintext, aad []byte) (string, error) {
	tenantID = strings.TrimSpace(tenantID)
	// CRITICAL: OpenBao `/v1/transit/encrypt/<key>` auto-creates missing keys by default!
	// Always verify key existence via `GET /v1/transit/keys/<key>` first so a shredded or
	// nonexistent tenant KEK is NEVER resurrected on any replica!
	if err := p.verifyTenantKeyExists(ctx, tenantID); err != nil {
		return "", err
	}

	keyName := TenantKEKName(tenantID)
	ctxB64 := base64.StdEncoding.EncodeToString(nonEmptyContext(tenantID, aad))
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	status, err := p.doJSON(
		ctx,
		http.MethodPost,
		fmt.Sprintf("/v1/%s/encrypt/%s", url.PathEscape(p.transitMount), url.PathEscape(keyName)),
		map[string]any{
			"plaintext": base64.StdEncoding.EncodeToString(plaintext),
			"context":   ctxB64,
		},
		&out,
	)
	if err != nil {
		if isOpenBaoKeyMissingErr(status, err) {
			p.mu.Lock()
			delete(p.activeKeys, tenantID)
			p.mu.Unlock()
			return "", fmt.Errorf("%w: %v", ErrKeyShredded, err)
		}
		return "", err
	}
	return out.Data.Ciphertext, nil
}

func (p *OpenBaoTransitProvider) OpenTenantEnvelope(ctx context.Context, tenantID string, ciphertext string, aad []byte) ([]byte, error) {
	tenantID = strings.TrimSpace(tenantID)
	p.mu.RLock()
	if p.shreddedKeys[tenantID] {
		p.mu.RUnlock()
		return nil, ErrKeyShredded
	}
	p.mu.RUnlock()

	keyName := TenantKEKName(tenantID)
	ctxB64 := base64.StdEncoding.EncodeToString(nonEmptyContext(tenantID, aad))
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	status, err := p.doJSON(
		ctx,
		http.MethodPost,
		fmt.Sprintf("/v1/%s/decrypt/%s", url.PathEscape(p.transitMount), url.PathEscape(keyName)),
		map[string]any{
			"ciphertext": ciphertext,
			"context":    ctxB64,
		},
		&out,
	)
	if err != nil {
		if isOpenBaoKeyMissingErr(status, err) {
			p.mu.Lock()
			delete(p.activeKeys, tenantID)
			p.mu.Unlock()
			return nil, fmt.Errorf("%w: %v", ErrKeyShredded, err)
		}
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Data.Plaintext)
}

func (p *OpenBaoTransitProvider) GenerateSubjectDEK(ctx context.Context, tenantID, subjectPseudonymID string) (string, []byte, error) {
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

func (p *OpenBaoTransitProvider) UnwrapSubjectDEK(ctx context.Context, tenantID, subjectPseudonymID, wrappedCiphertext string) ([]byte, error) {
	now := time.Now().UTC()
	cached, ok, gen := p.cache.getOrGen(tenantID, subjectPseudonymID, wrappedCiphertext, now)
	if ok {
		return cached, nil
	}
	dek, err := p.OpenTenantEnvelope(ctx, tenantID, wrappedCiphertext, subjectDEKAAD(tenantID, subjectPseudonymID))
	if p.unwrapHook != nil {
		p.unwrapHook()
	}
	if err != nil {
		return nil, err
	}
	p.cache.putIfGen(tenantID, subjectPseudonymID, wrappedCiphertext, dek, now, gen)
	return dek, nil
}

func (p *OpenBaoTransitProvider) EvictSubjectDEK(tenantID, subjectPseudonymID string) {
	p.cache.evictSubject(tenantID, subjectPseudonymID)
}

func (p *OpenBaoTransitProvider) ShredTenantKEK(ctx context.Context, tenantID string) error {
	tid, vErr := ValidateTenantKeyID(tenantID)
	if vErr != nil {
		return vErr
	}
	p.mu.Lock()
	delete(p.activeKeys, tid)
	p.shreddedKeys[tid] = true
	p.mu.Unlock()
	p.cache.evictTenant(tid)

	// Recursively destroy all OpenBao KV v2 secret metadata & versions under `tenants/<tid>/*`
	if kvErr := p.deleteTenantKVMetadataRecursive(ctx, "secret", "tenants/"+tid); kvErr != nil {
		return kvErr
	}

	keyName := TenantKEKName(tid)
	// Ensure `deletion_allowed` is set before issuing `DELETE /v1/transit/keys/<keyName>`
	_, _ = p.doJSON(
		ctx,
		http.MethodPost,
		fmt.Sprintf("/v1/%s/keys/%s/config", url.PathEscape(p.transitMount), url.PathEscape(keyName)),
		map[string]any{"deletion_allowed": true},
		nil,
	)
	status, err := p.doJSON(
		ctx,
		http.MethodDelete,
		fmt.Sprintf("/v1/%s/keys/%s", url.PathEscape(p.transitMount), url.PathEscape(keyName)),
		nil,
		nil,
	)
	if status == http.StatusNotFound {
		return nil
	}
	return err
}

func (p *OpenBaoTransitProvider) deleteTenantKVMetadataRecursive(ctx context.Context, kvMount, relPrefix string) error {
	mount := normalizeKVMount(kvMount)
	escaped := escapeKVPathSegments(relPrefix)
	listPath := fmt.Sprintf("/v1/%s/metadata/%s?list=true", url.PathEscape(mount), escaped)
	var listOut struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	status, err := p.doJSON(ctx, http.MethodGet, listPath, nil, &listOut)
	if err != nil {
		if status == http.StatusNotFound || status == http.StatusForbidden {
			return nil
		}
		return err
	}
	for _, k := range listOut.Data.Keys {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" {
			continue
		}
		if strings.HasSuffix(trimmed, "/") {
			sub := strings.TrimSuffix(trimmed, "/")
			if sub != "" && sub != "." && sub != ".." {
				if rErr := p.deleteTenantKVMetadataRecursive(ctx, mount, relPrefix+"/"+sub); rErr != nil {
					return rErr
				}
			}
			continue
		}
		delPath := fmt.Sprintf("/v1/%s/metadata/%s/%s", url.PathEscape(mount), escaped, url.PathEscape(trimmed))
		dStatus, dErr := p.doJSON(ctx, http.MethodDelete, delPath, nil, nil)
		if dErr != nil && dStatus != http.StatusNotFound {
			return dErr
		}
	}
	return nil
}

func nonEmptyContext(tenantID string, aad []byte) []byte {
	if len(aad) > 0 {
		return aad
	}
	return []byte("openmsp.tenant.v1|" + tenantID)
}

func normalizeKVMount(kvMount string) string {
	m := strings.Trim(strings.TrimSpace(kvMount), "/")
	if m == "" {
		return "secret"
	}
	return m
}

func escapeKVPathSegments(canonicalPath string) string {
	segs := strings.Split(canonicalPath, "/")
	out := make([]string, 0, len(segs))
	for _, s := range segs {
		if s != "" {
			out = append(out, url.PathEscape(s))
		}
	}
	return strings.Join(out, "/")
}

func (p *OpenBaoTransitProvider) ReadTenantKVSecret(ctx context.Context, kvMount, tenantID, secretRefURI string) (map[string]string, error) {
	tid, vErr := ValidateTenantKeyID(tenantID)
	if vErr != nil {
		return nil, vErr
	}
	canonicalPath, err := ParseTenantOpenBaoSecretRef(tid, secretRefURI)
	if err != nil {
		return nil, err
	}
	if err := p.verifyTenantKeyExists(ctx, tid); err != nil {
		return nil, err
	}

	mount := normalizeKVMount(kvMount)
	apiPath := fmt.Sprintf("/v1/%s/data/%s", url.PathEscape(mount), escapeKVPathSegments(canonicalPath))
	var out struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	status, err := p.doJSON(ctx, http.MethodGet, apiPath, nil, &out)
	if err != nil {
		if status == http.StatusNotFound {
			return nil, ErrKeyNotFound
		}
		return nil, err
	}
	if out.Data.Data == nil {
		return nil, ErrKeyNotFound
	}
	res := make(map[string]string, len(out.Data.Data))
	for k, v := range out.Data.Data {
		if str, ok := v.(string); ok {
			res[k] = str
		} else {
			b, _ := json.Marshal(v)
			res[k] = string(b)
		}
	}
	return res, nil
}

func (p *OpenBaoTransitProvider) WriteTenantKVSecret(ctx context.Context, kvMount, tenantID, secretRefURI string, data map[string]string) error {
	tid, vErr := ValidateTenantKeyID(tenantID)
	if vErr != nil {
		return vErr
	}
	canonicalPath, err := ParseTenantOpenBaoSecretRef(tid, secretRefURI)
	if err != nil {
		return err
	}
	if err := p.verifyTenantKeyExists(ctx, tid); err != nil {
		return err
	}

	mount := normalizeKVMount(kvMount)
	apiPath := fmt.Sprintf("/v1/%s/data/%s", url.PathEscape(mount), escapeKVPathSegments(canonicalPath))
	payload := map[string]any{"data": data}
	status, err := p.doJSON(ctx, http.MethodPost, apiPath, payload, nil)
	if err == nil {
		return nil
	}
	// Best-effort dev mount initialization when running against an unconfigured OpenBao dev server
	if status == http.StatusNotFound || (status == http.StatusBadRequest && strings.Contains(strings.ToLower(err.Error()), "no handler for route")) {
		_, mountErr := p.doJSON(ctx, http.MethodPost, "/v1/sys/mounts/"+url.PathEscape(mount), map[string]any{
			"type":    "kv",
			"options": map[string]string{"version": "2"},
		}, nil)
		if mountErr != nil && !strings.Contains(mountErr.Error(), "path is already in use") {
			return err
		}
		_, err = p.doJSON(ctx, http.MethodPost, apiPath, payload, nil)
	}
	return err
}
