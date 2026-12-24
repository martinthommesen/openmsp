package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/schemas"
)

var validPGIdentRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$`)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func quoteSQLLiteral(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func quoteSQLIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// EnsureDatabaseExists idempotently provisions `dbName` on the target PostgreSQL cluster
// (connecting to the `postgres` maintenance database derived from `adminDSN`). Used during
// bootstrap upgrades (`D23`) to ensure `temporal` and `temporal_visibility` exist on existing
// platform clusters that never re-run `initdb`.
func EnsureDatabaseExists(ctx context.Context, adminDSN, dbName, ownerRole string) error {
	cleanDSN := strings.TrimSpace(adminDSN)
	cleanDB := strings.TrimSpace(dbName)
	cleanOwner := strings.TrimSpace(ownerRole)
	if cleanDSN == "" {
		return errors.New("postgres: adminDSN is required for EnsureDatabaseExists")
	}
	if !validPGIdentRe.MatchString(cleanDB) {
		return fmt.Errorf("postgres: invalid database identifier %q", dbName)
	}
	if cleanOwner != "" && !validPGIdentRe.MatchString(cleanOwner) {
		return fmt.Errorf("postgres: invalid owner role identifier %q", ownerRole)
	}

	cfg, err := pgx.ParseConfig(cleanDSN)
	if err != nil {
		return fmt.Errorf("postgres: parse admin DSN: %w", err)
	}
	origDB := cfg.Database
	cfg.Database = "postgres"
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil && origDB != "" && origDB != "postgres" {
		cfg.Database = origDB
		conn, err = pgx.ConnectConfig(ctx, cfg)
	}
	if err != nil {
		return fmt.Errorf("postgres: connect maintenance database for %s: %w", cleanDB, err)
	}
	defer func() {
		_ = conn.Close(ctx)
	}()

	var exists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, cleanDB).Scan(&exists); err != nil {
		return fmt.Errorf("postgres: inspect database %s: %w", cleanDB, err)
	}
	if exists {
		return nil
	}

	stmt := "CREATE DATABASE " + quoteSQLIdent(cleanDB)
	if cleanOwner != "" {
		var ownerExists bool
		if qErr := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, cleanOwner).Scan(&ownerExists); qErr == nil && ownerExists {
			stmt += " OWNER " + quoteSQLIdent(cleanOwner)
		}
	}
	if _, err := conn.Exec(ctx, stmt); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && (pgErr.Code == "42P04" || pgErr.Code == "23505") {
			return nil
		}
		return fmt.Errorf("postgres: create database %s: %w", cleanDB, err)
	}
	return nil
}

func recordAppliedMigrations(ctx context.Context, conn *pgx.Conn, entries []schemas.SQLMigration) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_scope_mode', 'system_projector', true)`); err != nil {
		return err
	}
	for _, mig := range entries {
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.schema_migrations (version, checksum_sha256)
			VALUES ($1, $2)
			ON CONFLICT (version) DO NOTHING
		`, mig.Version, sha256Hex(mig.SQL)); err != nil {
			return fmt.Errorf("record schema_migration %s: %w", mig.Version, err)
		}
	}
	return tx.Commit(ctx)
}

// ApplyMigrations verifies the migration ledger, applies pending SQL and
// provisions the same logical replication slot consumed by the relay.
func ApplyMigrations(ctx context.Context, bootstrapDSN, appPassword, walPassword string, requireLogicalWAL bool, slotName string) error {
	slotName, err := drivers.ResolveWALSlot(slotName)
	if err != nil {
		return err
	}
	conn, err := pgx.Connect(ctx, bootstrapDSN)
	if err != nil {
		return fmt.Errorf("postgres bootstrap connect: %w", err)
	}
	defer func() {
		_ = conn.Close(ctx)
	}()

	var hasProviders, hasMigrationsTable bool
	if err := conn.QueryRow(ctx, `
		SELECT
			EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'providers'),
			EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'schema_migrations')
	`).Scan(&hasProviders, &hasMigrationsTable); err != nil {
		return fmt.Errorf("postgres inspect existing schema: %w", err)
	}

	applied := make(map[string]string)
	if hasMigrationsTable {
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('app.current_scope_mode', 'system_projector', true)`); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		rows, err := tx.Query(ctx, `SELECT version, checksum_sha256 FROM public.schema_migrations`)
		if err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("postgres read schema_migrations: %w", err)
		}
		for rows.Next() {
			var ver, sum string
			if err := rows.Scan(&ver, &sum); err != nil {
				rows.Close()
				_ = tx.Rollback(ctx)
				return err
			}
			applied[ver] = sum
		}
		rowsErr := rows.Err()
		rows.Close()
		_ = tx.Commit(ctx)
		if rowsErr != nil {
			return fmt.Errorf("postgres iterate schema_migrations: %w", rowsErr)
		}
	}

	var pendingRecord []schemas.SQLMigration
	for _, mig := range schemas.OrderedPostgresMigrations() {
		expectedSum := sha256Hex(mig.SQL)
		if existingSum, ok := applied[mig.Version]; ok {
			if existingSum != expectedSum && !slices.Contains(mig.AcceptedLegacyChecksums, existingSum) {
				return fmt.Errorf("postgres migration %s checksum mismatch: db=%s embedded=%s", mig.Version, existingSum, expectedSum)
			}
			continue
		}
		if mig.Version == "001_core_tenancy_and_rls.sql" && hasProviders && !hasMigrationsTable {
			applied[mig.Version] = expectedSum
			pendingRecord = append(pendingRecord, mig)
			continue
		}
		if _, err := conn.Exec(ctx, mig.SQL); err != nil {
			return fmt.Errorf("postgres execute migration %s: %w", mig.Version, err)
		}
		applied[mig.Version] = expectedSum
		pendingRecord = append(pendingRecord, mig)
		if mig.Version == "002_milestone2_wal_and_quorum.sql" {
			hasMigrationsTable = true
		}
		// Persist each migration immediately once `schema_migrations` exists so partial runs never replay!
		if hasMigrationsTable && len(pendingRecord) > 0 {
			if err := recordAppliedMigrations(ctx, conn, pendingRecord); err != nil {
				return err
			}
			pendingRecord = nil
		}
	}
	if hasMigrationsTable && len(pendingRecord) > 0 {
		if err := recordAppliedMigrations(ctx, conn, pendingRecord); err != nil {
			return err
		}
	}

	if strings.TrimSpace(appPassword) != "" {
		if _, err := conn.Exec(ctx, "ALTER ROLE openmsp_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD "+quoteSQLLiteral(appPassword)); err != nil {
			return fmt.Errorf("configure openmsp_app password: %w", err)
		}
	}
	if strings.TrimSpace(walPassword) != "" {
		if _, err := conn.Exec(ctx, "ALTER ROLE openmsp_wal_replicator WITH LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD "+quoteSQLLiteral(walPassword)); err != nil {
			return fmt.Errorf("configure openmsp_wal_replicator password: %w", err)
		}
	}

	var walLevel string
	if err := conn.QueryRow(ctx, `SHOW wal_level`).Scan(&walLevel); err != nil {
		return fmt.Errorf("inspect PostgreSQL wal_level: %w", err)
	}
	if walLevel != "logical" {
		if requireLogicalWAL {
			return fmt.Errorf("postgres: wal_level=%q (must be 'logical' in production-ha for WAL->JetStream replication)", walLevel)
		}
		return nil
	}

	// Slot names are cluster-wide. Never take over another database's slot.
	var exists, matches, failover bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_replication_slots WHERE slot_name=$1),
		 EXISTS(SELECT FROM pg_replication_slots WHERE slot_name=$1 AND database=current_database() AND plugin='pgoutput'),
		 current_setting('server_version_num')::INT >= 170000`, slotName).Scan(&exists, &matches, &failover); err != nil {
		return fmt.Errorf("check logical slot: %w", err)
	}
	if exists {
		if !matches {
			return fmt.Errorf("logical slot %q is used by a different database or plugin", slotName)
		}
		return nil
	}
	// Persist intent before creation. A crash at any later point leaves a
	// recoverable marker even if the new slot already exists on restart.
	if _, err := conn.Exec(ctx, `SET app.current_scope_mode='system_projector'; UPDATE public.store_metadata SET wal_recovery_required=true WHERE singleton_key`); err != nil {
		return err
	}
	createSlot := `SELECT pg_create_logical_replication_slot($1, 'pgoutput')`
	if failover {
		createSlot = `SELECT pg_create_logical_replication_slot($1, 'pgoutput', false, false, true)`
	}
	if _, err := conn.Exec(ctx, createSlot, slotName); err != nil {
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42710" {
			return fmt.Errorf("create logical replication slot %s: %w", slotName, err)
		}
	}
	// On a fresh database the slot covers all future writes.
	_, err = conn.Exec(ctx, `UPDATE public.store_metadata SET wal_recovery_required=false WHERE singleton_key AND NOT EXISTS (SELECT FROM public.wal_relay_pending)`)
	return err
}
