package postgres

import (
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/martinthommesen/openmsp/schemas"
)

func TestMigrationTransactions(t *testing.T) {
	var last string
	for _, m := range schemas.OrderedPostgresMigrations() {
		if m.Version <= last {
			t.Fatalf("unordered migration %s after %s", m.Version, last)
		}
		last = m.Version
		if _, err := migrationBody(m); err != nil {
			t.Fatal(err)
		}
	}
	for _, sql := range []string{"BEGIN; CREATE TABLE a();", "BEGIN; SELECT 1; COMMIT; BEGIN; SELECT 2; COMMIT;", "BEGIN; COMMIT;"} {
		if _, err := migrationBody(schemas.SQLMigration{SQL: sql}); err == nil {
			t.Errorf("accepted incomplete or split migration %q", sql)
		}
	}
}

func TestMigrationLedgerFailureRollsBackDDL(t *testing.T) {
	dsn := os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN")
	if dsn == "" {
		t.Skip("OPENMSP_TEST_PG_ADMIN_DSN not set")
	}
	ctx := t.Context()
	if err := ApplyMigrations(ctx, dsn, "", "", true, ""); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "SET app.current_scope_mode='system_projector'"); err != nil {
		t.Fatal(err)
	}
	// Force a duplicate ledger entry after successful DDL.
	duplicate := schemas.OrderedPostgresMigrations()[0]
	duplicate.SQL = "BEGIN; CREATE TEMP TABLE migration_probe (n int); COMMIT;"
	err = applyMigrationBatch(ctx, conn, []schemas.SQLMigration{duplicate})
	if err == nil || !strings.Contains(err.Error(), "23505") {
		t.Fatalf("expected a duplicate ledger entry, got %v", err)
	}
	var exists bool
	if err := conn.QueryRow(ctx, "SELECT to_regclass('pg_temp.migration_probe') IS NOT NULL").Scan(&exists); err != nil || exists {
		t.Fatalf("DDL survived a failed ledger insert: exists=%v err=%v", exists, err)
	}
}

func TestWorkloadAliasMigrationLeavesExternalNamesAndUnscopedTargetsIntact(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	sql, err := migrationBody(schemas.SQLMigration{SQL: schemas.PostgresWorkloadAliases})
	if err != nil {
		t.Fatal(err)
	}
	err = st.WithTx(ctx, sess, func(tx pgx.Tx) error {
		type row struct{ alias, old, want string }
		rows := []row{
			{"prom://alert/pay", "sid:resource:k8s:prod:payments/deployment/pay", "sid:resource:k8s:prod:payments/deploy/pay"},
			{"argocd://state", "sid:resource:k8s:prod:payments/statefulset/db", "sid:resource:k8s:prod:payments/sts/db"},
			{"argocd://agent", "sid:resource:k8s:stage:edge/daemonset/log", "sid:resource:k8s:stage:edge/ds/log"},
			{"unscoped", "sid:resource:k8s:deployment/pay", "sid:resource:k8s:deployment/pay"},
			{"other", "sid:resource:example:prod:payments/deployment/pay", "sid:resource:example:prod:payments/deployment/pay"},
		}
		for _, r := range rows {
			if _, err := tx.Exec(ctx, "INSERT INTO public.graph_entity_aliases(tenant_id,alias_uri,canonical_sid_uri,source_connector) VALUES($1,$2,$3,'test')", tenant, r.alias, r.old); err != nil {
				return err
			}
		}
		for range 2 {
			if _, err := tx.Exec(ctx, sql); err != nil {
				return err
			}
		}
		for _, r := range rows {
			got, err := resolveAliasURITx(ctx, tx, tenant, r.alias)
			if err != nil {
				return err
			}
			if got != r.want {
				t.Errorf("%q resolves to %q, want %q", r.alias, got, r.want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Run upgrades on private tables so the API and migration suites can share a database.
func migrationTestConn(t *testing.T) *pgx.Conn {
	t.Helper()
	dsn := os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN")
	if dsn == "" {
		t.Skip("OPENMSP_TEST_PG_ADMIN_DSN not set")
	}
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func tempTableUpgrade(t *testing.T, scripts ...string) string {
	t.Helper()
	var upgrade strings.Builder
	for _, script := range scripts {
		body, err := migrationBody(schemas.SQLMigration{SQL: script})
		if err != nil {
			t.Fatal(err)
		}
		upgrade.WriteString(strings.ReplaceAll(body, "public.", "pg_temp."))
		upgrade.WriteByte('\n')
	}
	return upgrade.String()
}

func TestMaintenanceMigrationRequiresReviewOfRecurringOrUntargetedWindows(t *testing.T) {
	ctx := t.Context()
	conn := migrationTestConn(t)
	defer conn.Close(ctx)
	body := tempTableUpgrade(t, schemas.PostgresMaintenanceWindows)
	if _, err := conn.Exec(ctx, `
        CREATE TEMP TABLE maintenance_windows(
          tenant_id uuid, title text, window_kind text, affected_sid_uris text[],
          starts_at timestamptz, ends_at timestamptz, ical_rrule text,
          UNIQUE(tenant_id,title,starts_at)
        );
        INSERT INTO pg_temp.maintenance_windows VALUES
          (gen_random_uuid(),'Review scope','maintenance_suppress_alarms','{}',now(),now()+interval '1 hour','FREQ=MONTHLY');`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ expect, review string }{
		{"recurrences", `UPDATE pg_temp.maintenance_windows SET ical_rrule=NULL`},
		{"explicit targets", `UPDATE pg_temp.maintenance_windows SET affected_sid_uris=ARRAY['sid:resource:db:pay']`},
	} {
		if _, err := conn.Exec(ctx, body); err == nil || !strings.Contains(err.Error(), tc.expect) {
			t.Fatalf("expected review of %s, got %v", tc.expect, err)
		}
		if _, err := conn.Exec(ctx, tc.review); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Exec(ctx, body); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := conn.QueryRow(ctx, `
         SELECT count(*) FROM pg_temp.maintenance_windows
          WHERE version=1 AND cancelled_at IS NULL AND title='Review scope'
            AND affected_sid_uris=ARRAY['sid:resource:db:pay']`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("reviewed window lost: count=%d err=%v", n, err)
	}
}

func TestTeamMigrationRejectsAmbiguousRoutes(t *testing.T) {
	ctx := t.Context()
	conn := migrationTestConn(t)
	defer conn.Close(ctx)
	upgrade := tempTableUpgrade(t, schemas.PostgresTeamRevisions)
	if _, err := conn.Exec(ctx, `CREATE TEMP TABLE teams(tenant_id int,slug text, UNIQUE(tenant_id,slug));
        INSERT INTO pg_temp.teams VALUES (1,' Ops '),(1,'ops'),(2,'OPS');`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, upgrade); err == nil || !strings.Contains(err.Error(), "duplicate team slugs") {
		t.Fatalf("ambiguous routes: %v", err)
	}
	if _, err := conn.Exec(ctx, `DELETE FROM pg_temp.teams WHERE slug='ops'`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, upgrade); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_temp.teams WHERE slug='ops' AND version=1`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("team revisions %d: %v", count, err)
	}
	for _, slug := range []string{"UPPER", "space here", "-ops", "ops-", "00000000-0000-0000-0000-000000000000", strings.Repeat("a", 64)} {
		if _, err := conn.Exec(ctx, `INSERT INTO pg_temp.teams(tenant_id,slug) VALUES(3,$1)`, slug); err == nil || !strings.Contains(err.Error(), "teams_routing_key_check") {
			t.Fatalf("bad slug %q: %v", slug, err)
		}
	}
}

func TestRelationshipMigrationPreservesDistinctPairs(t *testing.T) {
	ctx := t.Context()
	conn := migrationTestConn(t)
	defer conn.Close(ctx)
	upgrade := tempTableUpgrade(t, schemas.PostgresTicketRelationships)
	if _, err := conn.Exec(ctx, `CREATE TEMP TABLE work_item_links(tenant_id int,source_work_item_id int,target_work_item_id int);
    CREATE TEMP TABLE cross_tenant_incident_swarms(master_work_item_id int,child_work_item_id int);
    INSERT INTO pg_temp.work_item_links VALUES(1,1,1),(1,2,3),(1,3,2);
    INSERT INTO pg_temp.cross_tenant_incident_swarms VALUES(4,4),(4,5),(4,6);`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, upgrade); err == nil || !strings.Contains(err.Error(), "different_link_endpoints") {
		t.Fatalf("self link: %v", err)
	}
	if _, err := conn.Exec(ctx, `DELETE FROM pg_temp.work_item_links WHERE source_work_item_id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, upgrade); err == nil || !strings.Contains(err.Error(), "distinct_swarm_tickets") {
		t.Fatalf("self membership: %v", err)
	}
	if _, err := conn.Exec(ctx, `DELETE FROM pg_temp.cross_tenant_incident_swarms WHERE child_work_item_id=4`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, upgrade); err != nil {
		t.Fatal(err)
	}
	var links, members int
	err := conn.QueryRow(ctx, `SELECT count(DISTINCT id),(SELECT count(DISTINCT membership_id) FROM pg_temp.cross_tenant_incident_swarms) FROM pg_temp.work_item_links`).Scan(&links, &members)
	if err != nil || links != 2 || members != 2 {
		t.Fatalf("backfill: %d, %d: %v", links, members, err)
	}
}

func TestAlarmSourceMigrationKeepsRetiredAttribution(t *testing.T) {
	ctx := t.Context()
	conn := migrationTestConn(t)
	defer conn.Close(ctx)
	upgrade := strings.ReplaceAll(tempTableUpgrade(t, schemas.PostgresAlarmSources), "app.", "pg_temp.")
	run := func(sql string) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	reject := func(sql, code string) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql); err == nil || !strings.Contains(err.Error(), code) {
			t.Fatalf("want %s for %s, got %v", code, sql, err)
		}
	}
	run(`CREATE TEMP TABLE connector_bindings(tenant_id int,id int,enabled boolean,primary key(tenant_id,id));
         CREATE TEMP TABLE signals_alarms(tenant_id int NOT NULL,source_connector_binding_id int,dedup_fingerprint text,alarm_state text,
           CONSTRAINT signals_alarms_source_binding FOREIGN KEY(tenant_id,source_connector_binding_id)
            REFERENCES pg_temp.connector_bindings(tenant_id,id) ON DELETE SET NULL (source_connector_binding_id));
         CREATE UNIQUE INDEX uidx_signals_alarms_active_dedup ON pg_temp.signals_alarms(tenant_id,dedup_fingerprint)
           WHERE alarm_state IN ('raised','updated');
         INSERT INTO pg_temp.connector_bindings VALUES(1,1,true),(1,2,true),(1,3,false),(2,4,true);
         INSERT INTO pg_temp.signals_alarms VALUES(1,1,'low','raised');`)
	run(upgrade)
	run(`INSERT INTO pg_temp.signals_alarms VALUES(1,2,'low','updated'),(1,NULL,'low','raised'),(2,4,'low','raised');`)
	reject(`INSERT INTO pg_temp.signals_alarms VALUES(1,NULL,'low','updated')`, "23505")
	reject(`INSERT INTO pg_temp.signals_alarms VALUES(1,1,'low','raised')`, "23505")
	reject(`INSERT INTO pg_temp.signals_alarms VALUES(1,3,'high','raised')`, "23503")
	reject(`INSERT INTO pg_temp.signals_alarms VALUES(1,4,'high','raised')`, "23503")
	reject(`UPDATE pg_temp.signals_alarms SET source_connector_binding_id=NULL WHERE source_connector_binding_id=1`, "23514")
	run(`DELETE FROM pg_temp.connector_bindings WHERE id=1`)
	reject(`UPDATE pg_temp.signals_alarms SET source_connector_binding_id=1 WHERE source_connector_binding_id=1`, "23503")
	if tag, err := conn.Exec(ctx, `UPDATE pg_temp.signals_alarms SET alarm_state='cleared' WHERE source_connector_binding_id=1`); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("manual clear: %v %v", tag, err)
	}
}

func TestAlarmPageMigrationRequiresOneActivePagePerPolicy(t *testing.T) {
	ctx := t.Context()
	conn := migrationTestConn(t)
	defer conn.Close(ctx)
	upgrade := tempTableUpgrade(t, schemas.PostgresAlarmPages)
	if _, err := conn.Exec(ctx, `CREATE TEMP TABLE incident_pages(tenant_id int,alarm_id int,work_item_id int,escalation_policy_id int,status text);
      INSERT INTO pg_temp.incident_pages VALUES
        (1,2,NULL,1,'ACKNOWLEDGED'),(1,2,8,1,'TRIGGERED'),
        (2,2,NULL,1,'TRIGGERED'),(1,2,NULL,2,'TRIGGERED'),
        (1,NULL,NULL,1,'TRIGGERED'),(1,NULL,NULL,1,'TRIGGERED');`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, upgrade); err == nil || !strings.Contains(err.Error(), "uidx_incident_pages_alarm") {
		t.Fatalf("duplicate active pages: %v", err)
	}
	if _, err := conn.Exec(ctx, `UPDATE pg_temp.incident_pages SET status='RESOLVED' WHERE work_item_id=8`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, upgrade); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_temp.incident_pages`).Scan(&count); err != nil || count != 6 {
		t.Fatalf("pages after upgrade: %d, %v", count, err)
	}
}

func TestGraphObservationMigration(t *testing.T) {
	ctx := t.Context()
	conn := migrationTestConn(t)
	defer conn.Close(ctx)
	upgrade := tempTableUpgrade(t, schemas.PostgresGraphObservationMS)
	if _, err := conn.Exec(ctx, `CREATE TEMP TABLE graph_snapshots (merged_state jsonb);
        INSERT INTO graph_snapshots VALUES
          ('{"last_observed_unix":1796900119,"attributes":{"occurred_at_epoch_ms":1796900100123}}'),
          ('{"last_observed_epoch_ms":1796900119981}');`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := conn.Exec(ctx, upgrade); err != nil {
			t.Fatal(err)
		}
	}
	var correct bool
	if err := conn.QueryRow(ctx, `SELECT jsonb_agg(merged_state ORDER BY merged_state->'last_observed_epoch_ms') =
         '[{"last_observed_epoch_ms":1796900119000,"attributes":{"occurred_at_epoch_ms":1796900100123}},
           {"last_observed_epoch_ms":1796900119981}]'::jsonb FROM pg_temp.graph_snapshots`).Scan(&correct); err != nil || !correct {
		t.Fatalf("migration changed an event, duplicated its clock or lost precision: %v", err)
	}
}
