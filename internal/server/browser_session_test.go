package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/martinthommesen/openmsp/internal/streaming"
	"github.com/nats-io/nats.go/jetstream"
)

type offlineNonceStore struct{ jetstream.KeyValue }

func (offlineNonceStore) Get(context.Context, string) (jetstream.KeyValueEntry, error) {
	return nil, jetstream.ErrKeyNotFound
}
func (offlineNonceStore) Create(context.Context, string, []byte, ...jetstream.KVCreateOpt) (uint64, error) {
	return 0, errors.New("shared nonce not committed")
}
func (offlineNonceStore) Delete(context.Context, string, ...jetstream.KVDeleteOpt) error {
	return errors.New("shared nonce unavailable")
}

func TestBrowserSessionRequiresDurableNonce(t *testing.T) {
	mem, _, _, token, _ := v101StartMemServer(t)
	st := &State{TokenAuth: mem.TokenAuth, Config: mem.Config, StreamBus: &streaming.NATSStreamBus{BrowserCacheKV: offlineNonceStore{}}}
	if val, err := st.GetOrCreateBrowserCacheNonce(t.Context(), "alice"); err == nil || val != "" {
		t.Error("returned a nonce that was never stored")
	}
	logout := func(state *State, want int) {
		t.Helper()
		mux := http.NewServeMux()
		NewControlPlaneServer(state).mountAuthEndpoints(mux)
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/logout", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Clear-Site-Data") != `"storage", "cache"` {
			t.Errorf("logout got %d, headers %v, want %d and local storage clearance", w.Code, w.Header(), want)
		}
	}
	logout(st, http.StatusServiceUnavailable)
	logout(mem, http.StatusOK)
}

func TestBrowserSessionBindsActorRoleAndTenant(t *testing.T) {
	st, _, _, _, _ := v101StartMemServer(t)
	actor := CallerPrincipal{SubjectID: "alice", Role: "client_admin", BoundTenantID: "tenant-a"}
	issue := func(p CallerPrincipal) []byte {
		t.Helper()
		key, err := st.DeriveBrowserCacheKey(t.Context(), p)
		if err != nil || len(key) != 32 {
			t.Fatalf("issue key for %v: %v", p, err)
		}
		return key
	}
	otherTenant, otherRole := actor, actor
	otherTenant.BoundTenantID = "tenant-b"
	otherRole.Role = "client_it_staff"
	initial := issue(actor)
	if !bytes.Equal(initial, issue(actor)) || bytes.Equal(initial, issue(otherTenant)) || bytes.Equal(initial, issue(otherRole)) {
		t.Fatal("shared cache key did not follow the active role and tenant")
	}
	previous := issue(otherRole)
	if err := st.RotateBrowserCacheNonce(t.Context(), actor.SubjectID); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(previous, issue(otherRole)) || bytes.Equal(initial, issue(actor)) {
		t.Fatal("subject logout must retire every role's key")
	}
}
