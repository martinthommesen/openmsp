package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestWebhookSlowReceiver(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s, err := NewState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(t.Context())
	s.AllowLoopbackWebhooksForTest = true
	blocked, fast := make(chan struct{}), make(chan struct{})
	started := sync.OnceFunc(func() { close(blocked) })
	done := sync.OnceFunc(func() { close(fast) })
	release := make(chan struct{})
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			started()
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		} else {
			done()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer receiver.Close()
	s.mu.Lock()
	for _, sub := range []struct {
		tenant, path string
		count        int
	}{
		{id.DemoTenantOsloLogisticsID, "/slow", 4},
		{id.DemoTenantFjordBankID, "/fast", 1},
	} {
		key := id.NewV7()
		s.hubSubscriptions[key] = &v1.HubSubscription{TenantId: sub.tenant, Id: key, Active: true, TmfApiCode: "TMF621", CallbackUrl: receiver.URL + sub.path}
		for i := range sub.count {
			s.enqueueMemoryWebhookLocked(sub.tenant, "TMF621", "io.openmsp.v1.work_item.upserted", uint64(i+1), []byte("{}"))
		}
	}
	s.mu.Unlock()
	type counts struct {
		attempted, delivered int
		err                  error
	}
	result := make(chan counts, 1)
	go func() {
		n, d, err := s.ProcessPendingWebhooksAt(ctx, time.Now().UTC())
		result <- counts{n, d, err}
	}()
	for _, ch := range []chan struct{}{blocked, fast} {
		select {
		case <-ch:
		case <-ctx.Done():
			t.Error("a blocked receiver consumed the other tenant's deadline")
		}
	}
	close(release)
	got := <-result
	if got.attempted != 5 || got.delivered != 5 || got.err != nil {
		t.Fatalf("wanted 5 completed deliveries, got %+v", got)
	}
}

func TestTenantCursorResumesAfterInterruptedSweep(t *testing.T) {
	var cursor tenantCursor
	work := []string{"e", "h", "d", "b", "c", "f", "a", "i", "g"}
	for _, want := range [][]string{{"a", "b", "c", "d"}, {"e", "f", "g", "h"}, {"i", "a", "b", "c"}} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		var started atomic.Int32
		got, err := runTenantSweep(ctx, &cursor, work, func(tenant string, slots int) (string, error) {
			if slots != 1 {
				t.Errorf("expected one slot per tenant under load, got %d", slots)
			}
			if started.Add(1) == 4 {
				cancel()
			}
			<-ctx.Done()
			return tenant, nil
		})
		cancel()
		if !errors.Is(err, context.Canceled) || !slices.Equal(got, want) {
			t.Fatalf("started %v, want %v, error %v", got, want, err)
		}
	}
	// Cursor tenant c and its successor d drained elsewhere.
	failed := errors.New("one tenant failed")
	got, err := runTenantSweep(t.Context(), &cursor, []string{"b", "e"}, func(tenant string, slots int) (string, error) {
		if slots != 2 {
			t.Errorf("expected two slots per tenant, got %d", slots)
		}
		if tenant == "e" {
			return tenant, failed
		}
		return tenant, nil
	})
	if !errors.Is(err, failed) || !slices.Equal(got, []string{"e", "b"}) {
		t.Fatalf("remaining queues: %v %v", got, err)
	}
}
