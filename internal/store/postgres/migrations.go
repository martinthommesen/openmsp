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

// Keep standalone SQL files usable by operators. Bootstrap owns the outer
// transaction so its ledger insert and the DDL have one commit point.
var migrationEnvelope = regexp.MustCompile(`(?s)\A(?:\s*--[^\n]*\n)*\s*BEGIN;\s*(.*?)\s*COMMIT;\s*\z`)
var transactionBoundary = regexp.MustCompile(`(?im)(?:^|;)\s*(?:BEGIN|COMMIT|ROLLBACK)\s*;`)

func migrationBody(mig schemas.SQLMigration) (string, error) {
	parts := migrationEnvelope.FindStringSubmatch(mig.SQL)
	if parts == nil || parts[1] == "" || transactionBoundary.MatchString(parts[1]) {
		return "", fmt.Errorf("postgres migration %s must wrap its statements in a single BEGIN and COMMIT", mig.Version)
	}
	return parts[1], nil
}

func applyMigrationBatch(ctx context.Context, conn *pgx.Conn, batch []schemas.SQLMigration) error {
	return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		for _, mig := range batch {
			body, err := migrationBody(mig)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, body); err != nil {
				return fmt.Errorf("postgres execute migration %s: %w", mig.Version, err)
			}
		}
		for _, mig := range batch {
			if _, err := tx.Exec(ctx, `
				INSERT INTO public.schema_migrations (version, checksum_sha256) VALUES ($1, $2)
			`, mig.Version, sha256Hex(mig.SQL)); err != nil {
				return fmt.Errorf("record schema_migration %s: %w", mig.Version, err)
			}
		}
		return nil
	})
}

func migrateSchema(ctx context.Context, conn *pgx.Conn) error {
	// This connection is dedicated to bootstrap. Serialize inspection through
	// slot creation. Closing the session releases the lock on all exit paths.
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended('openmsp.bootstrap', 0));
		SET app.current_scope_mode = 'system_projector'`); err != nil {
		return fmt.Errorf("postgres lock bootstrap: %w", err)
	}
	var hasProviders, hasLedger bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('public.providers') IS NOT NULL,
		to_regclass('public.schema_migrations') IS NOT NULL`).Scan(&hasProviders, &hasLedger); err != nil {
		return fmt.Errorf("postgres inspect existing schema: %w", err)
	}
	migrations := schemas.OrderedPostgresMigrations()
	pending := migrations
	if !hasLedger {
		if hasProviders {
			return errors.New("postgres: providers exist without schema_migrations, restore a consistent database before bootstrapping")
		}
		// The second migration creates the ledger for both initial files.
		if err := applyMigrationBatch(ctx, conn, pending[:2]); err != nil {
			return err
		}
		pending = pending[2:]
	} else {
		rows, err := conn.Query(ctx, `SELECT version, checksum_sha256 FROM public.schema_migrations ORDER BY version COLLATE "C"`)
		if err != nil {
			return fmt.Errorf("postgres read schema_migrations: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var version, sum string
			if err := rows.Scan(&version, &sum); err != nil {
				return err
			}
			if len(pending) == 0 || pending[0].Version != version {
				return fmt.Errorf("postgres: unknown or out-of-order migration %s, check database and bootstrap versions", version)
			}
			mig := pending[0]
			if sum != sha256Hex(mig.SQL) && !slices.Contains(mig.AcceptedLegacyChecksums, sum) {
				return fmt.Errorf("postgres migration %s checksum mismatch: db=%s embedded=%s", version, sum, sha256Hex(mig.SQL))
			}
			pending = pending[1:]
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("postgres iterate schema_migrations: %w", err)
		}
		if len(pending) > len(migrations)-2 {
			return errors.New("postgres: schema_migrations is missing its initial entries, restore a consistent database before bootstrapping")
		}
	}
	for i := range pending {
		if err := applyMigrationBatch(ctx, conn, pending[i:i+1]); err != nil {
			return err
		}
	}
	return nil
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

	if err := migrateSchema(ctx, conn); err != nil {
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
	if _, err := conn.Exec(ctx, `UPDATE public.store_metadata SET wal_recovery_required=true WHERE singleton_key`); err != nil {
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
