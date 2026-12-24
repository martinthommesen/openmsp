package server

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/crypto"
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
		pending, err := s.PGStore.ListWebhookDeliveries(r.Context(), sess, tenant, r.Header.Get("X-OpenMSP-Subscription-Id"), "dead_letter")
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
	for range 2 {
		res, err := cp.ReplayDeadLetterDeliveries(ctx, v101AuthReq(&v1.ReplayDeadLetterDeliveriesRequest{TenantId: tenant, SubscriptionId: sub.Id, IdempotencyKey: "replay"}, token))
		if err != nil || res.Msg.RequeuedCount != total {
			t.Fatalf("replay: %v, %v", res, err)
		}
	}
	delivered, err := s.PGStore.ListWebhookDeliveries(ctx, sess, tenant, sub.Id, "delivered")
	if err != nil || len(delivered) != total || calls.Load() != total {
		t.Fatalf("delivered %d of %d, callbacks: %d, %v", len(delivered), total, calls.Load(), err)
	}
}
