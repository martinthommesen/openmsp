package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/streaming"
)

func TestLiveRelayRecoveryPreservesCommitOrder(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL and JetStream")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("Docker unavailable: %v", err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	tag := id.NewV7()
	pg := startContainer(t, "openmsp-order-pg-"+tag, "5432", "pgvector/pgvector:pg17", []string{"POSTGRES_PASSWORD=test", "POSTGRES_DB=openmsp"}, []string{"postgres", "-c", "wal_level=logical"})
	js := startContainer(t, "openmsp-order-js-"+tag, "4222", "nats:2.10.24-alpine", nil, []string{"-js"})
	dsn := func(user, pass string) string {
		return fmt.Sprintf("postgres://%s:%s@%s/openmsp?sslmode=disable", user, pass, pg.HostPort)
	}
	owner := dsn("postgres", "test")
	var a *pgx.Conn
	for {
		var err error
		a, err = pgx.Connect(ctx, owner)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(err)
		case <-time.After(200 * time.Millisecond):
		}
	}
	defer a.Close(ctx)
	const slot = "order_events"
	must(postgres.ApplyMigrations(ctx, owner, "app", "relay", true, slot))
	b, err := pgx.Connect(ctx, owner)
	must(err)
	defer b.Close(ctx)
	local := kms.NewLocalProvider(nil)
	st, err := postgres.NewStore(ctx, dsn("openmsp_app", "app"), local)
	must(err)
	defer st.Close()
	provider, tid := id.NewV7(), id.NewV7()
	sess := postgres.SessionContext{ScopeMode: "platform_admin", ActorPseudonymID: id.NewV7(), ProviderID: provider, WriteTenantID: tid, AuthorizedTenantIDs: []string{tid}}
	must(st.UpsertProviderAndRootTenant(ctx, sess, &v1.Provider{Id: provider, RootInfraTenantId: tid, Slug: "ordering", DisplayName: "Operations"}, &v1.Tenant{Id: tid, ProviderId: provider, Slug: "root", DisplayName: "Root", IsProviderRootInfra: true, Status: v1.TenantStatus_TENANT_STATUS_ACTIVE}))
	bus, err := streaming.ConnectNATSStreamBus(ctx, "nats://"+js.HostPort, "", "")
	must(err)
	defer bus.Close()
	stream, err := bus.JS.Stream(ctx, "OPENMSP_WAL")
	must(err)

	// A lost slot excludes all these commits from the replacement's WAL.
	_, err = a.Exec(ctx, "SELECT pg_drop_replication_slot($1)", slot)
	must(err)
	const insert = `INSERT INTO public.wal_relay_events(tenant_id,nats_subject,entity_type,entity_id,entity_version,operation,tokenized_payload,ce_type)
 SELECT $1::uuid,'openmsp.' || $1::uuid::text || '.work_items','work_item',$2::text||n::text,1,'upsert','{}','fixture' FROM generate_series(1,$3::int) n`
	tx, err := a.Begin(ctx)
	must(err)
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, insert, tid, "late", 1)
	must(err)
	_, err = b.Exec(ctx, insert, tid, "first", 1)
	must(err)
	must(tx.Commit(ctx))
	_, err = a.Exec(ctx, insert, tid, "same_time", 1250)
	must(err)
	relay, err := streaming.NewWALRelay(streaming.WALRelayConfig{Bus: bus, AppStore: st, SlotName: slot, ReplicationDSN: dsn("openmsp_wal_replicator", "relay")})
	must(err)
	leaderCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- relay.Run(leaderCtx) }()
	waitForCount := func(want int) {
		t.Helper()
		deadline := time.Now().Add(40 * time.Second)
		for {
			info, err := stream.Info(ctx)
			must(err)
			if int(info.State.Msgs) == want {
				return
			}
			if int(info.State.Msgs) > want || time.Now().After(deadline) {
				t.Fatalf("got %d messages, want %d", info.State.Msgs, want)
			}
			select {
			case err := <-done:
				t.Fatalf("relay stopped early: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	waitForCount(1252)
	_, err = a.Exec(ctx, insert, tid, "live", 1)
	must(err)
	waitForCount(1253)
	for i, name := range map[uint64]string{1: "first1", 2: "late1", 3: "same_time1", 502: "same_time500", 503: "same_time501", 1252: "same_time1250", 1253: "live1"} {
		raw, err := stream.GetMsg(ctx, i)
		must(err)
		var event streaming.RelayedWALEvent
		must(json.Unmarshal(raw.Data, &event))
		if event.EntityID != name {
			t.Fatalf("at %d, got %q, want %q", i, event.EntityID, name)
		}
		if name == "live1" && event.CommitLSN == "" {
			t.Fatal("live insert did not arrive via the replication slot")
		}
	}
	stop()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
