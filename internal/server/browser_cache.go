package server

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/nats-io/nats.go/jetstream"
)

func freshCacheNonce() string {
	var raw [16]byte
	rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

func sharedCacheNonce(ctx context.Context, kv jetstream.KeyValue, key string) (string, error) {
	read := func() (string, error) {
		entry, err := kv.Get(ctx, key)
		if err != nil {
			return "", err
		}
		if entry == nil || len(entry.Value()) == 0 {
			return "", errors.New("empty browser cache nonce")
		}
		return string(entry.Value()), nil
	}
	current, err := read()
	if !errors.Is(err, jetstream.ErrKeyNotFound) {
		return current, err
	}
	candidate := freshCacheNonce()
	if _, err := kv.Create(ctx, key, []byte(candidate)); err == nil {
		return candidate, nil
	}
	// Another pod can win the create, or the acknowledgement can be lost.
	// Only use the value the shared store confirms.
	return read()
}

func (s *State) GetOrCreateBrowserCacheNonce(ctx context.Context, subjectID string) (string, error) {
	canonSub := id.CanonicalOrV5("actor", subjectID)
	if s.StreamBus != nil {
		if s.StreamBus.BrowserCacheKV == nil {
			return "", errors.New("shared browser cache unavailable")
		}
		return sharedCacheNonce(ctx, s.StreamBus.BrowserCacheKV, "nonce."+canonSub)
	}
	now := time.Now().UTC()
	s.browserCacheMu.Lock()
	defer s.browserCacheMu.Unlock()
	if cur, ok := s.browserCacheNonces[canonSub]; ok && now.Before(cur.expiresAt) && cur.nonce != "" {
		return cur.nonce, nil
	}
	cand := freshCacheNonce()
	if s.browserCacheNonces == nil {
		s.browserCacheNonces = make(map[string]browserCacheNonceEntry)
	}
	s.browserCacheNonces[canonSub] = browserCacheNonceEntry{
		nonce:     cand,
		expiresAt: now.Add(bootstrap.BrowserCacheNonceTTL),
	}
	return cand, nil
}

func (s *State) RotateBrowserCacheNonce(ctx context.Context, subjectID string) error {
	canonSub := id.CanonicalOrV5("actor", subjectID)
	if s.StreamBus != nil {
		if s.StreamBus.BrowserCacheKV == nil {
			return errors.New("shared browser cache unavailable")
		}
		return s.StreamBus.BrowserCacheKV.Delete(ctx, "nonce."+canonSub)
	}
	s.browserCacheMu.Lock()
	delete(s.browserCacheNonces, canonSub)
	s.browserCacheMu.Unlock()
	return nil
}

// DeriveBrowserCacheKey scopes each key to an authenticated session profile.
// The nonce is subject-wide so one logout retires every role and tenant binding.
func (s *State) DeriveBrowserCacheKey(ctx context.Context, caller CallerPrincipal) ([]byte, error) {
	canonSub := id.CanonicalOrV5("actor", caller.SubjectID)
	nonce, err := s.GetOrCreateBrowserCacheNonce(ctx, canonSub)
	if err != nil {
		return nil, err
	}
	ikmFrame := fmt.Sprintf("openmsp.browser-cache-ikm.v1|%s|%s|%s", s.storeEpochID, canonSub, nonce)
	var ikm []byte
	if s.KMS != nil {
		sig, kErr := s.KMS.SignAuditFrame(ctx, []byte(ikmFrame))
		if kErr != nil {
			return nil, kErr
		}
		ikm = []byte(sig)
	} else {
		ikm = []byte(ikmFrame)
	}
	info, err := json.Marshal([]string{"openmsp.browser-cache-aes256gcm", canonSub, caller.Role, caller.BoundTenantID})
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, ikm, []byte("openmsp.browser-cache-salt.v1|"+s.storeEpochID), string(info), 32)
}
