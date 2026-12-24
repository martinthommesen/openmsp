package postgres

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestDispatchEventRetainsReceiptsAcrossConsumers(t *testing.T) {
	db, _, tid, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	ev := id.NewV7()
	var calls atomic.Int32
	dispatch := func(ctx context.Context, send func(context.Context) (string, error)) (string, error) {
		return db.DispatchEvent(ctx, tid, ev, "incident_triage", "wf", send)
	}
	if _, err := dispatch(ctx, func(context.Context) (string, error) { return "", context.DeadlineExceeded }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("provider error lost: %v", err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			run, err := dispatch(ctx, func(context.Context) (string, error) {
				calls.Add(1)
				return "fast-run", nil
			})
			if err != nil || run != "fast-run" {
				t.Errorf("delivery %q: %v", run, err)
			}
		})
	}
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("dispatched %d times", n)
	}
	var retained bool
	sess.ScopeMode = "system_projector"
	err := db.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT status_code='COMPLETED' AND expires_at-created_at>interval '7 days' FROM public.command_idempotency_ledger WHERE tenant_id=$1 AND idempotency_key=$2`, tid, ev).Scan(&retained)
	})
	if err != nil || !retained {
		t.Fatalf("missing stream lifetime receipt: %v", err)
	}
	if run, err := dispatch(ctx, func(context.Context) (string, error) { t.Fatal("started completed workflow again"); return "", nil }); run != "fast-run" || err != nil {
		t.Fatalf("late redelivery %q %v", run, err)
	}
}
