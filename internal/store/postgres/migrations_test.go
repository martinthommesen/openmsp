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
