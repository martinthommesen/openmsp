package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/martinthommesen/openmsp/schemas"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func quoteSQLLiteral(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// ApplyMigrations connects using `bootstrapDSN` (the database owner / migration role),
// applies all unapplied `schemas.OrderedPostgresMigrations()` idempotently with SHA-256
// checksum verification, and configures passwords for `openmsp_app` and `openmsp_wal_replicator`.
func ApplyMigrations(ctx context.Context, bootstrapDSN, appPassword, walPassword string) error {
	conn, err := pgx.Connect(ctx, bootstrapDSN)
	if err != nil {
		return fmt.Errorf("postgres bootstrap connect: %w", err)
	}
	defer func() {
		_ = conn.Close(ctx)
	}()

	// Pre-check whether `001_core_tenancy_and_rls.sql` was already applied before `schema_migrations` existed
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
		rows, err := conn.Query(ctx, `SELECT version, checksum_sha256 FROM public.schema_migrations`)
		if err != nil {
			return fmt.Errorf("postgres read schema_migrations: %w", err)
		}
		for rows.Next() {
			var ver, sum string
			if err := rows.Scan(&ver, &sum); err != nil {
				rows.Close()
				return err
			}
			applied[ver] = sum
		}
		rows.Close()
	}

	for _, mig := range schemas.OrderedPostgresMigrations() {
		expectedSum := sha256Hex(mig.SQL)
		if existingSum, ok := applied[mig.Version]; ok {
			if existingSum != expectedSum {
				return fmt.Errorf("postgres migration %s checksum mismatch: db=%s embedded=%s", mig.Version, existingSum, expectedSum)
			}
			continue
		}
		// If 001 was already applied prior to 002 creating `schema_migrations`, skip re-running 001 and backfill its checksum after 002 runs.
		if mig.Version == "001_core_tenancy_and_rls.sql" && hasProviders && !hasMigrationsTable {
			applied[mig.Version] = expectedSum
			continue
		}
		if _, err := conn.Exec(ctx, mig.SQL); err != nil {
			return fmt.Errorf("postgres execute migration %s: %w", mig.Version, err)
		}
		applied[mig.Version] = expectedSum
	}

	// Record all applied migrations inside `schema_migrations` under `system_projector` scope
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
	for _, mig := range schemas.OrderedPostgresMigrations() {
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.schema_migrations (version, checksum_sha256)
			VALUES ($1, $2)
			ON CONFLICT (version) DO NOTHING
		`, mig.Version, sha256Hex(mig.SQL)); err != nil {
			return fmt.Errorf("record schema_migration %s: %w", mig.Version, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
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

	// Idempotently provision the durable `openmsp_jetstream_slot` logical replication slot
	// BEFORE Stage 6 inserts baseline/demo `wal_relay_events` so zero initial events are missed!
	var walLevel string
	if err := conn.QueryRow(ctx, `SHOW wal_level`).Scan(&walLevel); err == nil && walLevel == "logical" {
		if _, err := conn.Exec(ctx, `
			DO $$
			BEGIN
				IF NOT EXISTS (SELECT 1 FROM pg_replication_slots WHERE slot_name = 'openmsp_jetstream_slot') THEN
					PERFORM pg_create_logical_replication_slot('openmsp_jetstream_slot', 'pgoutput');
				END IF;
			END;
			$$;
		`); err != nil {
			return fmt.Errorf("create logical replication slot openmsp_jetstream_slot: %w", err)
		}
	}

	return nil
}
