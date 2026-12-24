package server

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func TestPostgresReplayDeadLettersCommitsBeforeSending(t *testing.T) {
	s, sess, actor := postgresCommandState(t)
	ctx, tenant := t.Context(), sess.WriteTenantID
	var err error
	s.TokenAuth, err = crypto.NewDevTokenAuthority("test", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, token := bearerOption(t, s, actor.SubjectID, actor.Role, tenant)
	s.AllowLoopbackWebhooksForTest = true
	cp := NewControlPlaneServer(s)
	var calls atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		pending, _, err := s.PGStore.ListWebhookDeliveries(r.Context(), sess, tenant, r.Header.Get("X-OpenMSP-Subscription-Id"), "dead_letter", postgres.DeliveryWindow{BeforeID: math.MaxInt64, Limit: 50})
		if err != nil || len(pending) != 0 {
			t.Errorf("callback before replay committed, remaining dead letters: %d, %v", len(pending), err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	sub, err := s.PGStore.UpsertHubSubscription(ctx, sess, &v1.HubSubscription{TenantId: tenant, TmfApiCode: "TMF621", CallbackUrl: receiver.URL, Active: true}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	const total = 4
	for seq := 1; seq <= total; seq++ {
		n, err := s.PGStore.EnqueueMatchingHubWebhooks(ctx, sess, tenant, "TMF621", "io.openmsp.ticket", uint64(seq), []byte("{}"))
		if err != nil || n != 1 {
			t.Fatalf("enqueue: %d, %v", n, err)
		}
	}
	if err := s.PGStore.WithTx(ctx, s.pagingSession(tenant), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE public.tmf_webhook_deliveries SET status='dead_letter', attempt_count=3 WHERE tenant_id=$1::UUID`, tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	other, err := s.PGStore.UpsertHubSubscription(ctx, sess, &v1.HubSubscription{TenantId: tenant, TmfApiCode: "TMF641", CallbackUrl: receiver.URL + "/orders", Active: true}, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.PGStore.EnqueueMatchingHubWebhooks(ctx, sess, tenant, "TMF641", "io.openmsp.order", 10, []byte("{}")); err != nil || n != 1 {
		t.Fatalf("enqueue other subscription: %d, %v", n, err)
	}
	for range 2 {
		res, err := cp.ReplayDeadLetterDeliveries(ctx, v101AuthReq(&v1.ReplayDeadLetterDeliveriesRequest{TenantId: tenant, SubscriptionId: sub.Id, IdempotencyKey: "replay"}, token))
		if err != nil || res.Msg.RequeuedCount != total {
			t.Fatalf("replay: %v, %v", res, err)
		}
	}
	pending, _, err := s.PGStore.ListWebhookDeliveries(ctx, sess, tenant, other.Id, "pending", postgres.DeliveryWindow{BeforeID: math.MaxInt64, Limit: 50})
	if err != nil || len(pending) != 1 || pending[0].AttemptCount != 0 {
		t.Fatalf("unrelated subscription changed during replay: %v, %v", pending, err)
	}
	delivered, _, err := s.PGStore.ListWebhookDeliveries(ctx, sess, tenant, sub.Id, "delivered", postgres.DeliveryWindow{BeforeID: math.MaxInt64, Limit: 50})
	if err != nil || len(delivered) != total || calls.Load() != total {
		t.Fatalf("delivered %d of %d, callbacks: %d, %v", len(delivered), total, calls.Load(), err)
	}
}

func TestWebhookTakeoverKeepsSuccessfulReceipt(t *testing.T) {
	for _, mode := range []string{"memory", "postgres"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			first := make(chan string, 1)
			second := make(chan string, 1)
			release := make(chan struct{})
			var calls atomic.Int32
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var ce struct {
					ID string `json:"id"`
				}
				if err := json.NewDecoder(r.Body).Decode(&ce); err != nil {
					t.Error(err)
				}
				if r.Header.Get("Idempotency-Key") != ce.ID {
					t.Error("idempotency key must match CloudEvent ID")
				}
				if calls.Add(1) == 1 {
					first <- ce.ID
					select {
					case <-release:
					case <-ctx.Done():
					}
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				select {
				case second <- ce.ID:
				default:
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer receiver.Close()
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			sub := &v1.HubSubscription{Id: id.NewV7(), TenantId: id.NewV7(), TmfApiCode: "TMF621", CallbackUrl: receiver.URL, Active: true}
			s := &State{hubSubscriptions: map[string]*v1.HubSubscription{sub.Id: sub}, webhookDeliveries: map[string][]*v1.WebhookDeliveryRecord{}}
			records := func() []*v1.WebhookDeliveryRecord { return s.webhookDeliveries[sub.Id] }
			if mode == "postgres" {
				state, sess, _ := postgresCommandState(t)
				s = state
				sub.TenantId = sess.WriteTenantID
				if _, err := s.PGStore.UpsertHubSubscription(ctx, sess, sub, "", 0); err != nil {
					t.Fatal(err)
				}
				if n, err := s.PGStore.EnqueueMatchingHubWebhooks(ctx, sess, sub.TenantId, sub.TmfApiCode, "test", 0, nil); err != nil || n != 1 {
					t.Fatalf("enqueue: %d, %v", n, err)
				}
				records = func() []*v1.WebhookDeliveryRecord {
					rows, _, err := s.PGStore.ListWebhookDeliveries(ctx, sess, sub.TenantId, sub.Id, "", postgres.DeliveryWindow{BeforeID: math.MaxInt64, Limit: 50})
					if err != nil {
						t.Fatal(err)
					}
					return rows
				}
			} else {
				s.enqueueMemoryWebhookTriggerLocked(sub.TenantId, sub.TmfApiCode, "test", 0, nil)
			}
			s.AllowLoopbackWebhooksForTest = true
			now := time.Now().UTC().Add(time.Second)
			result := make(chan error, 1)
			go func() { _, _, err := s.processPendingWebhooksScopedAt(ctx, sub.TenantId, sub.Id, now); result <- err }()
			var oldID string
			select {
			case oldID = <-first:
			case err := <-result:
				t.Fatalf("first worker never sent: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if n, d, err := s.processPendingWebhooksScopedAt(ctx, sub.TenantId, sub.Id, now.Add(31*time.Second)); err != nil || n != 1 || d != 1 {
				t.Fatalf("second worker: attempts %d delivered %d err %v", n, d, err)
			}
			unblock()
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			rows := records()
			if len(rows) != 1 || rows[0].Status != "delivered" || rows[0].LastHttpStatus != http.StatusNoContent || rows[0].AttemptCount != 1 {
				t.Errorf("stale attempt overwrote new receipt: %v", rows)
			}
			if newID := <-second; oldID == "" || newID != oldID {
				t.Errorf("retry changed CloudEvent ID: %q -> %q", oldID, newID)
			}
		})
	}
}
