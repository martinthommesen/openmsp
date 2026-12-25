package postgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestWebhookExcludesRegistrationWatermark(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	subscribe := func(api, filter string, created uint64) string {
		t.Helper()
		sub, err := st.UpsertHubSubscription(ctx, sess, &v1.HubSubscription{TenantId: tenant, TmfApiCode: api, CallbackUrl: "https://example.test/events", Active: true, QueryFilter: filter}, "", created)
		if err != nil {
			t.Fatal(err)
		}
		return sub.Id
	}
	all := subscribe("TMF638", "", 0)
	late := subscribe("TMF638", "", 500)
	filtered := subscribe("TMF638", "eventType=io.openmsp.v1.topology.assertion&contains=CHECKOUT", 500)
	resources := subscribe("TMF639", "", 0)
	checkDue := func(at time.Time, want bool) {
		t.Helper()
		due, err := st.ListTenantsWithDueWebhooks(ctx, sess.ProviderID, at)
		if err != nil || slices.Contains(due, tenant) != want {
			t.Fatalf("due webhooks for tenant %s at %s: got %v want due=%t err=%v", tenant, at, due, want, err)
		}
	}
	var receipts []WALReceipt
	var ids []string
	for i := range 514 {
		event := id.NewV7()
		ids = append(ids, event)
		receipts = append(receipts, WALReceipt{EventID: event, Sequence: uint64(i + 1)})
	}
	if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
    INSERT INTO public.wal_relay_events(event_id,tenant_id,nats_subject,visibility,entity_type,entity_id,entity_version,operation,ce_type,tokenized_payload)
    SELECT event,$1::uuid,'openmsp.'||$1::text||'.graph_assertions',
           (CASE WHEN n=514 THEN 'msp_internal' ELSE 'tenant_internal' END)::visibility_tier,
           'graph_assertion',n::text,n,'upsert','io.openmsp.v1.topology.assertion',
           jsonb_build_object('SubjectLayer','customer_facing_service',
                              'name',CASE WHEN n=501 THEN 'Checkout' ELSE 'resource' END,
                              'notes',CASE WHEN n=502 THEN repeat('a',800000) ELSE '' END)
    FROM unnest($2::uuid[]) WITH ORDINALITY AS batch(event,n)
  `, tenant, ids)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	check := func(subscription string, count int, position int64) {
		t.Helper()
		var got int
		var last int64
		if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(d.id),s.last_dispatched_seq FROM public.tmf_hub_subscriptions s LEFT JOIN public.tmf_webhook_deliveries d ON d.subscription_id=s.id WHERE s.id=$1::uuid GROUP BY s.id`, subscription).Scan(&got, &last)
		}); err != nil || got != count || last != position {
			t.Fatalf("subscription %s: %d queued at %d, want %d at %d: %v", subscription, got, last, count, position, err)
		}
	}
	// No part of the handoff may survive a transaction rollback.
	abort := errors.New("relay shutdown")
	_, err := st.WithDeliveries(ctx, SessionContext{ScopeMode: "system_projector"}, func(command context.Context) error {
		if err := st.AcknowledgeWAL(command, receipts); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	check(all, 0, 0)
	checkDue(time.Now().Add(time.Hour), false)
	if pending, err := st.PendingWALIDs(ctx, ids); err != nil || len(pending) != 514 {
		t.Fatalf("lost pending events after rollback: %d, %v", len(pending), err)
	}
	for _, seq := range []uint64{0, math.MaxUint64} {
		if err := st.AcknowledgeWAL(ctx, []WALReceipt{{EventID: ids[0], Sequence: seq}}); err == nil {
			t.Errorf("accepted invalid sequence %d", seq)
		}
	}
	for range 2 {
		if err := st.AcknowledgeWAL(ctx, receipts); err != nil {
			t.Fatal(err)
		}
		check(all, 513, 513)
		check(late, 13, 513)
		check(filtered, 1, 513)
		check(resources, 0, 0)
	}
	if pending, err := st.PendingWALIDs(ctx, ids); err != nil || len(pending) != 0 {
		t.Fatalf("receipts were not released: %d, %v", len(pending), err)
	}
	var size int
	if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT length(event_payload->>'notes') FROM public.tmf_webhook_deliveries WHERE subscription_id=$1 AND jetstream_seq=502`, late).Scan(&size)
	}); err != nil || size != 800000 {
		t.Errorf("expected original large payload, got %d bytes: %v", size, err)
	}
	checkDue(time.Unix(0, 0), false)
	checkDue(time.Now().Add(time.Hour), true)
	for _, sub := range []string{all, late, filtered, resources} {
		if _, err := st.DeleteHubSubscription(ctx, sess, tenant, sub); err != nil {
			t.Fatal(err)
		}
	}
	checkDue(time.Now().Add(time.Hour), false)
}
