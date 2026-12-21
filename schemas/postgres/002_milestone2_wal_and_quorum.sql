-- =============================================================================
-- OpenMSP Milestone 2 PostgreSQL 17 Migration (v0.3.1)
--   1. `schema_migrations` version & SHA-256 ledger for idempotent bootstrap.
--   2. Least-privilege `openmsp_wal_replicator` (`LOGIN REPLICATION NOBYPASSRLS`)
--      with `publish_via_partition_root = true` on `openmsp_wal_pub` and
--      `SECURITY DEFINER` monthly partition creation & post-relay pruning helpers.
--   3. `approval_requests.last_modifier_pseudonym_id` + automatic vote-reset
--      trigger on "Modify & Re-Validate" + Four-Eyes modifier self-vote guard.
--   4. `work_items_select` requester self-visibility (`requester_pseudonym_id`)
--      so `client_requester` `INSERT ... RETURNING` and own-ticket queries work
--      under `FORCE ROW LEVEL SECURITY` without bypassing `visibility` fences.
-- =============================================================================

BEGIN;

-- -----------------------------------------------------------------------------
-- 1. Idempotent Schema Migration Ledger
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS schema_migrations (
    version         TEXT PRIMARY KEY,
    checksum_sha256 TEXT NOT NULL,
    applied_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE schema_migrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE schema_migrations FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS schema_migrations_select ON schema_migrations;
CREATE POLICY schema_migrations_select ON schema_migrations FOR SELECT USING (true);

DROP POLICY IF EXISTS schema_migrations_insert ON schema_migrations;
CREATE POLICY schema_migrations_insert ON schema_migrations FOR INSERT
    WITH CHECK (app.current_scope_mode() IN ('platform_admin', 'system_projector'));

-- -----------------------------------------------------------------------------
-- 2. Dedicated Logical WAL Replicator Role & Partition Root Publication
-- -----------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openmsp_wal_replicator') THEN
        CREATE ROLE openmsp_wal_replicator LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END;
$$;

ALTER ROLE openmsp_wal_replicator SET app.current_scope_mode = 'system_projector';

ALTER PUBLICATION openmsp_wal_pub SET (publish_via_partition_root = true);

DROP POLICY IF EXISTS wal_relay_boot_select ON wal_relay_events_boot;
CREATE POLICY wal_relay_boot_select ON wal_relay_events_boot FOR SELECT
    USING (app.current_scope_mode() = 'system_projector');

GRANT USAGE ON SCHEMA public, app TO openmsp_app, openmsp_wal_replicator;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA app TO openmsp_app, openmsp_wal_replicator;
GRANT SELECT ON TABLE schema_migrations TO openmsp_app;
GRANT SELECT ON TABLE wal_relay_events, wal_relay_events_boot TO openmsp_wal_replicator;

-- Creates a monthly `wal_relay_events_YYYY_MM` partition when `p_target` falls outside
-- existing partitions (e.g. >= 2028-01-01), applying `FORCE ROW LEVEL SECURITY` and
-- `openmsp_wal_replicator` SELECT grants automatically.
CREATE OR REPLACE FUNCTION app.ensure_wal_relay_monthly_partition(p_target TIMESTAMPTZ) RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_month_start TIMESTAMPTZ;
    v_month_end   TIMESTAMPTZ;
    v_part_name   TEXT;
    v_covered     BOOLEAN;
BEGIN
    IF app.current_scope_mode() NOT IN ('system_projector', 'platform_admin') THEN
        RAISE EXCEPTION 'only system_projector or platform_admin may manage wal_relay_events partitions';
    END IF;

    v_month_start := date_trunc('month', p_target AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
    v_month_end   := v_month_start + INTERVAL '1 month';
    v_part_name   := format('wal_relay_events_%s', to_char(v_month_start AT TIME ZONE 'UTC', 'YYYY_MM'));

    -- Check if `wal_relay_events_boot` (2026-01-01..2028-01-01) or an existing monthly partition covers `v_month_start`
    SELECT EXISTS (
        SELECT 1
          FROM pg_inherits i
          JOIN pg_class c ON c.oid = i.inhrelid
         WHERE i.inhparent = 'public.wal_relay_events'::regclass
           AND (
               c.relname = v_part_name
               OR (c.relname = 'wal_relay_events_boot'
                   AND v_month_start >= TIMESTAMPTZ '2026-01-01 00:00:00+00'
                   AND v_month_start <  TIMESTAMPTZ '2028-01-01 00:00:00+00')
           )
    ) INTO v_covered;

    IF v_covered THEN
        RETURN v_part_name;
    END IF;

    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS public.%I PARTITION OF public.wal_relay_events FOR VALUES FROM (%L) TO (%L);',
        v_part_name, v_month_start, v_month_end
    );
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY;', v_part_name);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY;', v_part_name);
    EXECUTE format('DROP POLICY IF EXISTS wal_relay_part_select ON public.%I;', v_part_name);
    EXECUTE format(
        'CREATE POLICY wal_relay_part_select ON public.%I FOR SELECT USING (app.current_scope_mode() = ''system_projector'');',
        v_part_name
    );
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM openmsp_app;', v_part_name);
    EXECUTE format('GRANT SELECT ON TABLE public.%I TO openmsp_wal_replicator;', v_part_name);
    RETURN v_part_name;
END;
$$;

-- Prunes already-relayed `wal_relay_events` rows older than `p_before`.
CREATE OR REPLACE FUNCTION app.prune_relayed_wal_events(p_before TIMESTAMPTZ) RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_deleted BIGINT;
BEGIN
    IF app.current_scope_mode() NOT IN ('system_projector', 'platform_admin') THEN
        RAISE EXCEPTION 'only system_projector or platform_admin may prune relayed wal_relay_events';
    END IF;

    DELETE FROM public.wal_relay_events
     WHERE created_at < p_before;
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END;
$$;

GRANT EXECUTE ON FUNCTION app.ensure_wal_relay_monthly_partition(TIMESTAMPTZ) TO openmsp_app, openmsp_wal_replicator;
GRANT EXECUTE ON FUNCTION app.prune_relayed_wal_events(TIMESTAMPTZ) TO openmsp_app, openmsp_wal_replicator;

-- -----------------------------------------------------------------------------
-- 3. Four-Eyes "Modify & Re-Validate" Co-Author Enforcement in SQL
-- -----------------------------------------------------------------------------
ALTER TABLE approval_requests
    ADD COLUMN IF NOT EXISTS last_modifier_pseudonym_id UUID;

CREATE OR REPLACE FUNCTION app.reset_decisions_on_payload_modification() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
BEGIN
    IF NEW.current_payload_jcs_sha256 IS DISTINCT FROM OLD.current_payload_jcs_sha256 THEN
        DELETE FROM public.approval_decisions
         WHERE tenant_id = OLD.tenant_id
           AND approval_request_id = OLD.id;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_reset_decisions_on_payload_mod ON approval_requests;
CREATE TRIGGER trg_reset_decisions_on_payload_mod
    BEFORE UPDATE OF current_payload_jcs_sha256 ON approval_requests
    FOR EACH ROW EXECUTE FUNCTION app.reset_decisions_on_payload_modification();

CREATE OR REPLACE FUNCTION app.enforce_four_eyes_modifier_separation() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_last_modifier UUID;
BEGIN
    SELECT last_modifier_pseudonym_id
      INTO v_last_modifier
      FROM public.approval_requests
     WHERE tenant_id = NEW.tenant_id
       AND id = NEW.approval_request_id;

    IF NEW.approved AND v_last_modifier IS NOT NULL AND NEW.approver_pseudonym_id = v_last_modifier THEN
        RAISE EXCEPTION 'four-eyes violation: payload modifier (%) cannot approve their own modification', NEW.approver_pseudonym_id;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_enforce_four_eyes_modifier ON approval_decisions;
CREATE TRIGGER trg_enforce_four_eyes_modifier
    BEFORE INSERT ON approval_decisions
    FOR EACH ROW EXECUTE FUNCTION app.enforce_four_eyes_modifier_separation();

DROP POLICY IF EXISTS decisions_select ON approval_decisions;
CREATE POLICY decisions_select ON approval_decisions FOR SELECT
    USING (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'compliance_auditor')
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

-- -----------------------------------------------------------------------------
-- 4. Requester Own-Ticket & Client-Approver Visibility Alignment on work_items
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS work_items_select ON work_items;
CREATE POLICY work_items_select ON work_items FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (app.current_scope_mode() IN ('client_it', 'client_approver') AND visibility IN ('tenant_internal', 'public_requester'))
            OR (
                app.current_scope_mode() = 'client_requester'
                AND visibility = 'public_requester'
                AND (
                    requester_pseudonym_id = NULLIF(current_setting('app.current_actor_pseudonym', true), '')::UUID
                    OR id = ANY(app.requester_visible_work_item_ids())
                )
            )
        )
    );

DROP POLICY IF EXISTS providers_select ON providers;
CREATE POLICY providers_select ON providers FOR SELECT
    USING (id = app.current_provider_id() OR app.current_scope_mode() = 'system_projector');

UPDATE store_metadata SET schema_version = '0.3.1', updated_at = now() WHERE singleton_key = true;

COMMIT;
