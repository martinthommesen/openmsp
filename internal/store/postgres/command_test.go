package postgres

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"google.golang.org/protobuf/proto"
)

func TestCommandCancellationAndConcurrentRetries(t *testing.T) {
	db, _, tenant, actor, writer := openHardeningTestStore(t)
	ledger := writer
	ledger.ScopeMode = "system_projector"
	cmd := Command{TenantID: tenant, ActorID: actor, Method: "tenant.update", Key: "attempt", RequestSHA256: "one"}
	change := func(ctx context.Context) (proto.Message, error) {
		response := &v1.Tenant{Id: tenant}
		err := db.WithTx(ctx, writer, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `UPDATE public.tenants SET version=version+1 WHERE id=$1 RETURNING version,current_setting('app.current_scope_mode')`, tenant).Scan(&response.Version, &response.DisplayName)
		})
		return response, err
	}
	assertVersion := func(want int64) {
		t.Helper()
		got, err := db.GetTenant(t.Context(), writer, tenant)
		if err != nil || got.Version != want {
			t.Fatalf("version after command: %v %v, want %d", got, err, want)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err := db.ExecuteCommand(cancelled, ledger, cmd, func(ctx context.Context) (proto.Message, error) {
		msg, err := change(ctx)
		if err != nil {
			return nil, err
		}
		cancel()
		return msg, nil
	}, &v1.Tenant{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled after write: %v", err)
	}
	assertVersion(1)
	// Simulate a client losing a reply, followed by retries on different connections.
	var wg sync.WaitGroup
	results := make(chan bool, 8)
	for range cap(results) {
		wg.Go(func() {
			var got v1.Tenant
			replay, err := db.ExecuteCommand(t.Context(), ledger, cmd, change, &got)
			if err != nil || got.Version != 2 || got.DisplayName != writer.ScopeMode {
				t.Errorf("result: %v %v", &got, err)
			}
			results <- replay.Replayed
		})
	}
	wg.Wait()
	close(results)
	firsts := 0
	for replayed := range results {
		if !replayed {
			firsts++
		}
	}
	if firsts != 1 {
		t.Fatalf("executed %d times", firsts)
	}
	cmd.RequestSHA256 = "two"
	if _, err := db.ExecuteCommand(t.Context(), ledger, cmd, change, &v1.Tenant{}); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("conflict: %v", err)
	}
	assertVersion(2)
}

func TestCommandRestoresRLSAndRollsBackFailedScopes(t *testing.T) {
	db, _, tenant, actor, writer := openHardeningTestStore(t)
	ctx := t.Context()
	cmd := Command{TenantID: tenant, ActorID: actor, Method: "tenant.inspect", Key: "attempt", RequestSHA256: "one"}
	denied := SessionContext{ScopeMode: "deny"}
	var out v1.Tenant
	_, err := db.ExecuteCommand(ctx, writer, cmd, func(ctx context.Context) (proto.Message, error) {
		err := db.WithTx(ctx, writer, func(tx pgx.Tx) error {
			check := func() error {
				var scope string
				if err := tx.QueryRow(ctx, `SELECT current_setting('app.current_scope_mode')`).Scan(&scope); err != nil {
					return err
				}
				if scope != writer.ScopeMode {
					return fmt.Errorf("leaked scope %q", scope)
				}
				return nil
			}
			if err := db.WithTx(ctx, denied, func(inner pgx.Tx) error {
				var n int
				if err := inner.QueryRow(ctx, `SELECT count(*) FROM public.tenants WHERE id=$1`, tenant).Scan(&n); err != nil {
					return err
				}
				if n != 0 {
					return fmt.Errorf("denied scope saw %d tenants", n)
				}
				return nil
			}); err != nil {
				return err
			}
			if err := check(); err != nil {
				return err
			}
			if err := db.WithTx(ctx, denied, func(inner pgx.Tx) error { _, err := inner.Exec(ctx, "SELECT 1/0"); return err }); err == nil {
				return errors.New("expected nested failure")
			}
			return check()
		})
		return &v1.Tenant{Id: tenant}, err
	}, &out)
	if err != nil || out.Id != tenant {
		t.Fatalf("command: %v %v", &out, err)
	}
}

func TestRedactedReceiptProtectsCommandUntilExpiry(t *testing.T) {
	db, _, tenant, actor, session := openHardeningTestStore(t)
	session.ScopeMode = "system_projector"
	ctx := t.Context()
	cmd := Command{TenantID: tenant, ActorID: actor, Method: "/openmsp.v1.PartyService/UpsertSubject", Key: "removed", RequestSHA256: "original"}
	if err := db.WithTx(ctx, session, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO public.command_idempotency_ledger
          (tenant_id,actor_id,rpc_method,idempotency_key,request_sha256,status_code)
          VALUES ($1,$2,$3,$4,$5,'REDACTED')`, tenant, actor, cmd.Method, cmd.Key, cmd.RequestSHA256)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	write := func(context.Context) (proto.Message, error) {
		calls++
		return &v1.UpsertSubjectResponse{SubjectPseudonymId: "new"}, nil
	}
	out := &v1.UpsertSubjectResponse{}
	if _, err := db.ExecuteCommand(ctx, session, cmd, write, out); !errors.Is(err, ErrReceiptRedacted) {
		t.Fatalf("same request: %v", err)
	}
	cmd.RequestSHA256 = "changed"
	if _, err := db.ExecuteCommand(ctx, session, cmd, write, out); !errors.Is(err, ErrIdempotencyConflict) || calls != 0 {
		t.Fatalf("conflicting request: %v, writes %d", err, calls)
	}
	if err := db.WithTx(ctx, session, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE public.command_idempotency_ledger SET expires_at=now()-interval '1 hour' WHERE tenant_id=$1 AND idempotency_key=$2`, tenant, cmd.Key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecuteCommand(ctx, session, cmd, write, out); err != nil || calls != 1 || out.SubjectPseudonymId != "new" {
		t.Fatalf("expired receipt: %v, writes %d", err, calls)
	}
}
