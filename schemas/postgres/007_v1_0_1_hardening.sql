-- =============================================================================
-- OpenMSP v1.0.1 GA Hardening Migration:
--   1. Immutable Blueprint Minor Revisions (`blueprints_provider_tenant_key_major_minor_uniq`),
--      Deterministic `is_latest_in_major` Head Pointer & WorkItem/OrderItem Version Pinning (`B07`, `B23`, `B28`)
--   2. Durable RLS-Protected `command_idempotency_ledger` (`B01`)
--   3. Distinct Work Item, Service Order Item & Agent Execution Lifecycle States (`B06`, `K09`, `K11`, `K15`)
--   4. Column-Targeted `ON DELETE SET NULL (<optional_col>)` on ALL 13 Composite Tenant FKs (`B05`)
--   5. Soft-Archived `escalation_policies`, `ON DELETE RESTRICT` on `incident_pages`,
--      Pinned Policy Snapshots & Durable `oncall_notification_outbox` (`B25–B27`, `K25–K28`)
--   6. Temporal `resource_presence_intervals` (Backfilled from `graph_snapshots`) &
--      Append-Only `tenant_usage_statements.statement_revision` (`B24`, `W28`, `W31`)
--   7. Two-Phase Storage Intents (`work_item_attachments` `PENDING_DELETE`,
--      `audit_merkle_anchors` `PENDING_SEAL` -> `SEALED`), Webhook Cursors on
--      `tmf_hub_subscriptions`, & `agent_trace_frames.frame_id` Deduplication (`B13`, `B17`, `B19`)
-- =============================================================================
-- Idempotent across BOTH fresh/pre-006 upgraded databases AND legacy v1.0.0 databases.

BEGIN;

-- Ensure backfills see all rows across all providers/tenants even when executed by a
-- non-superuser table owner (CloudNativePG / RDS / CloudSQL). `FORCE ROW LEVEL SECURITY`
-- is unconditionally restored before `COMMIT` inside this single atomic transaction.
SELECT set_config('app.current_scope_mode', 'system_projector', true);

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'blueprints',
        'work_items',
        'service_order_items',
        'escalation_policies',
        'incident_pages',
        'graph_snapshots',
        'graph_assertions',
        'audit_merkle_anchors',
        'agent_executions',
        'agent_trace_frames',
        'store_metadata'
    ] LOOP
        EXECUTE format('ALTER TABLE public.%I NO FORCE ROW LEVEL SECURITY;', tbl);
    END LOOP;
END $$;

-- -----------------------------------------------------------------------------
-- 1. Immutable Blueprint Minor Revisions, Head Pointer & Pinning (`B07`, `B23`, `B28`)
-- -----------------------------------------------------------------------------
DO $$
DECLARE
    c_rec RECORD;
BEGIN
    FOR c_rec IN
        SELECT conname
          FROM pg_constraint
         WHERE conrelid = 'public.blueprints'::regclass
           AND contype = 'u'
           AND conname <> 'blueprints_provider_tenant_key_major_minor_uniq'
    LOOP
        EXECUTE format('ALTER TABLE public.blueprints DROP CONSTRAINT IF EXISTS %I;', c_rec.conname);
    END LOOP;

    IF NOT EXISTS (
        SELECT 1
          FROM pg_constraint
         WHERE conrelid = 'public.blueprints'::regclass
           AND conname = 'blueprints_provider_tenant_key_major_minor_uniq'
    ) THEN
        ALTER TABLE public.blueprints
            ADD CONSTRAINT blueprints_provider_tenant_key_major_minor_uniq
            UNIQUE NULLS NOT DISTINCT (provider_id, owner_tenant_id, key, major_version, minor_version);
    END IF;
END $$;

ALTER TABLE public.blueprints
    ADD COLUMN IF NOT EXISTS is_latest_in_major BOOLEAN NOT NULL DEFAULT false;

-- Deterministically mark the highest `minor_version` per `(provider_id, owner_tenant_id, key, major_version)`
-- as `is_latest_in_major = true` before creating the partial unique head index.
WITH ranked AS (
    SELECT id,
           ROW_NUMBER() OVER (
               PARTITION BY provider_id, owner_tenant_id, key, major_version
               ORDER BY minor_version DESC, created_at DESC, id DESC
           ) AS rn
      FROM public.blueprints
)
UPDATE public.blueprints b
   SET is_latest_in_major = (ranked.rn = 1)
  FROM ranked
 WHERE b.id = ranked.id
   AND b.is_latest_in_major IS DISTINCT FROM (ranked.rn = 1);

CREATE UNIQUE INDEX IF NOT EXISTS uidx_blueprints_latest_in_major
    ON public.blueprints (provider_id, owner_tenant_id, key, major_version)
    NULLS NOT DISTINCT
    WHERE is_latest_in_major;

ALTER TABLE public.work_items
    ADD COLUMN IF NOT EXISTS blueprint_major_version INTEGER,
    ADD COLUMN IF NOT EXISTS blueprint_minor_version INTEGER,
    ADD COLUMN IF NOT EXISTS tenant_override_version BIGINT,
    ADD COLUMN IF NOT EXISTS pinned_effective_schema JSONB;

UPDATE public.work_items w
   SET blueprint_major_version = COALESCE(w.blueprint_major_version, b.major_version),
       blueprint_minor_version = COALESCE(w.blueprint_minor_version, b.minor_version)
  FROM public.blueprints b
 WHERE w.blueprint_id = b.id
   AND (w.blueprint_major_version IS NULL OR w.blueprint_minor_version IS NULL);

UPDATE public.work_items
   SET tenant_override_version = pinned_override_version::BIGINT
 WHERE pinned_override_version IS NOT NULL
   AND tenant_override_version IS NULL;

ALTER TABLE public.service_order_items
    ADD COLUMN IF NOT EXISTS blueprint_major_version INTEGER,
    ADD COLUMN IF NOT EXISTS blueprint_minor_version INTEGER,
    ADD COLUMN IF NOT EXISTS tenant_override_version BIGINT,
    ADD COLUMN IF NOT EXISTS pinned_effective_schema JSONB;

UPDATE public.service_order_items soi
   SET blueprint_major_version = COALESCE(soi.blueprint_major_version, b.major_version),
       blueprint_minor_version = COALESCE(soi.blueprint_minor_version, b.minor_version)
  FROM public.blueprints b
 WHERE soi.blueprint_id = b.id
   AND (soi.blueprint_major_version IS NULL OR soi.blueprint_minor_version IS NULL);

-- -----------------------------------------------------------------------------
-- 2. Durable Command Idempotency Ledger (`B01`) under FORCE RLS
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.command_idempotency_ledger (
    tenant_id       UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    actor_id        TEXT NOT NULL,
    rpc_method      TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_sha256  TEXT NOT NULL,
    response_bytes  BYTEA,
    status_code     TEXT NOT NULL DEFAULT 'PENDING',
    expires_at      TIMESTAMPTZ NOT NULL DEFAULT (now() + INTERVAL '72 hours'),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, actor_id, rpc_method, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_command_idempotency_ledger_expires
    ON public.command_idempotency_ledger (expires_at);

ALTER TABLE public.command_idempotency_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.command_idempotency_ledger FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS command_idempotency_ledger_select ON public.command_idempotency_ledger;
CREATE POLICY command_idempotency_ledger_select ON public.command_idempotency_ledger FOR SELECT
    USING (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'client_requester')
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS command_idempotency_ledger_insert ON public.command_idempotency_ledger;
CREATE POLICY command_idempotency_ledger_insert ON public.command_idempotency_ledger FOR INSERT
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'client_requester')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS command_idempotency_ledger_update ON public.command_idempotency_ledger;
CREATE POLICY command_idempotency_ledger_update ON public.command_idempotency_ledger FOR UPDATE
    USING (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'client_requester')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    )
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'client_requester')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS command_idempotency_ledger_delete ON public.command_idempotency_ledger;
CREATE POLICY command_idempotency_ledger_delete ON public.command_idempotency_ledger FOR DELETE
    USING (
        app.current_scope_mode() IN ('system_projector', 'platform_admin')
        OR (
            app.current_scope_mode() IN ('triage_operator', 'client_it', 'client_approver', 'client_requester')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.command_idempotency_ledger TO openmsp_app;

-- -----------------------------------------------------------------------------
-- 3. Distinct Work Item, Service Order Item & Agent Execution States (`B06`, `K09`, `K11`, `K15`)
-- -----------------------------------------------------------------------------
DO $$
DECLARE
    c_rec RECORD;
BEGIN
    FOR c_rec IN
        SELECT conname
          FROM pg_constraint
         WHERE conrelid = 'public.work_items'::regclass
           AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%lifecycle_state%'
    LOOP
        EXECUTE format('ALTER TABLE public.work_items DROP CONSTRAINT IF EXISTS %I;', c_rec.conname);
    END LOOP;
END $$;

ALTER TABLE public.work_items
    ADD CONSTRAINT work_items_lifecycle_state_check
    CHECK (
        (
            kind IN ('trouble_ticket', 'problem')
            AND lifecycle_state IN (
                'acknowledged', 'rejected', 'inProgress', 'held', 'pending',
                'resolved', 'closed', 'cancelled',
                'awaiting_client_info', 'awaiting_client_sign_off',
                'waiting_customer', 'waiting_vendor', 'waiting_change',
                'AWAITING_CLIENT_INFO', 'AWAITING_CLIENT_SIGN_OFF',
                'WAITING_CUSTOMER', 'WAITING_VENDOR', 'WAITING_CHANGE'
            )
        )
        OR
        (
            kind = 'service_order'
            AND lifecycle_state IN (
                'acknowledged', 'rejected', 'pending', 'held', 'inProgress',
                'cancelled', 'completed', 'failed', 'partial',
                'assessingCancellation', 'pendingCancellation',
                'awaiting_client_info', 'awaiting_client_sign_off',
                'waiting_customer', 'waiting_vendor', 'waiting_change',
                'compensation_failed',
                'AWAITING_CLIENT_INFO', 'AWAITING_CLIENT_SIGN_OFF',
                'WAITING_CUSTOMER', 'WAITING_VENDOR', 'WAITING_CHANGE',
                'COMPENSATION_FAILED'
            )
        )
        OR
        (
            kind = 'change'
            AND lifecycle_state IN (
                'scheduled', 'inProgress', 'completed', 'aborted', 'cancelled', 'closed',
                'waiting_customer', 'waiting_vendor', 'waiting_change',
                'WAITING_CUSTOMER', 'WAITING_VENDOR', 'WAITING_CHANGE'
            )
        )
    );

DO $$
DECLARE
    c_rec RECORD;
BEGIN
    FOR c_rec IN
        SELECT conname
          FROM pg_constraint
         WHERE conrelid = 'public.service_order_items'::regclass
           AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%item_state%'
    LOOP
        EXECUTE format('ALTER TABLE public.service_order_items DROP CONSTRAINT IF EXISTS %I;', c_rec.conname);
    END LOOP;
END $$;

ALTER TABLE public.service_order_items
    ADD CONSTRAINT service_order_items_item_state_check
    CHECK (
        item_state IN (
            'acknowledged', 'pending', 'held', 'inProgress', 'completed',
            'failed', 'cancelled', 'assessingCancellation', 'pendingCancellation',
            'compensation_failed', 'COMPENSATION_FAILED'
        )
    );

DO $$
DECLARE
    c_rec RECORD;
BEGIN
    FOR c_rec IN
        SELECT conname
          FROM pg_constraint
         WHERE conrelid = 'public.agent_executions'::regclass
           AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%status%'
    LOOP
        EXECUTE format('ALTER TABLE public.agent_executions DROP CONSTRAINT IF EXISTS %I;', c_rec.conname);
    END LOOP;
END $$;

ALTER TABLE public.agent_executions
    ADD CONSTRAINT agent_executions_status_check
    CHECK (
        status IN (
            'running', 'awaiting_approval', 'completed', 'denied', 'failed', 'cancelled',
            'observed_no_action', 'approval_rejected', 'approval_expired',
            'OBSERVED_NO_ACTION', 'APPROVAL_REJECTED', 'APPROVAL_EXPIRED'
        )
    );

-- -----------------------------------------------------------------------------
-- 4. Column-Targeted `ON DELETE SET NULL (<optional_col>)` on ALL 13 Composite FKs (`B05`)
--    Prevents `SQLSTATE 23502` (NULLing `tenant_id`) and cross-tenant NULL leaks!
-- -----------------------------------------------------------------------------
DO $$
DECLARE
    spec  RECORD;
    c_rec RECORD;
BEGIN
    FOR spec IN
        SELECT * FROM (VALUES
            ('sla_policies',      'calendar_id',          'business_calendars',         'sla_policies_tenant_calendar_fkey'),
            ('graph_assertions',  'source_binding_id',    'connector_bindings',         'graph_assertions_tenant_source_binding_fkey'),
            ('work_items',        'sub_unit_id',          'sub_units',                  'work_items_tenant_sub_unit_fkey'),
            ('work_items',        'assigned_team_id',     'teams',                      'work_items_tenant_assigned_team_fkey'),
            ('work_items',        'pinned_override_id',   'tenant_blueprint_overrides', 'work_items_tenant_pinned_override_fkey'),
            ('work_items',        'sla_policy_id',        'sla_policies',               'work_items_tenant_sla_policy_fkey'),
            ('signals_alarms',    'connector_binding_id', 'connector_bindings',         'signals_alarms_tenant_connector_binding_fkey'),
            ('signals_alarms',    'suppressed_by_maint',  'maintenance_windows',        'signals_alarms_tenant_suppressed_by_maint_fkey'),
            ('signals_alarms',    'work_item_id',         'work_items',                 'signals_alarms_tenant_work_item_fkey'),
            ('knowledge_entries', 'source_work_item',     'work_items',                 'knowledge_entries_tenant_source_work_item_fkey'),
            ('edge_tasks',        'agent_execution_id',   'agent_executions',           'edge_tasks_tenant_agent_execution_fkey'),
            ('incident_pages',    'work_item_id',         'work_items',                 'incident_pages_tenant_work_item_fkey'),
            ('incident_pages',    'alarm_id',             'signals_alarms',             'incident_pages_tenant_alarm_fkey')
        ) AS t(tbl, opt_col, ref_tbl, new_name)
    LOOP
        FOR c_rec IN
            SELECT c.conname
              FROM pg_constraint c
             WHERE c.conrelid = format('public.%I', spec.tbl)::regclass
               AND c.contype = 'f'
               AND (
                   SELECT array_agg(a.attname::TEXT ORDER BY u.ord)
                     FROM unnest(c.conkey) WITH ORDINALITY AS u(attnum, ord)
                     JOIN pg_attribute a
                       ON a.attrelid = c.conrelid
                      AND a.attnum = u.attnum
               ) = ARRAY['tenant_id', spec.opt_col]
        LOOP
            EXECUTE format('ALTER TABLE public.%I DROP CONSTRAINT IF EXISTS %I;', spec.tbl, c_rec.conname);
        END LOOP;

        EXECUTE format(
            'ALTER TABLE public.%I ADD CONSTRAINT %I FOREIGN KEY (tenant_id, %I) REFERENCES public.%I (tenant_id, id) ON DELETE SET NULL (%I);',
            spec.tbl, spec.new_name, spec.opt_col, spec.ref_tbl, spec.opt_col
        );
    END LOOP;
END $$;

-- -----------------------------------------------------------------------------
-- 5. Escalation Policy Soft-Archive, `ON DELETE RESTRICT` on Pages &
--    Durable On-Call Notification Outbox (`B25–B27`, `K25–K28`)
-- -----------------------------------------------------------------------------
DO $$
DECLARE
    c_rec RECORD;
BEGIN
    FOR c_rec IN
        SELECT c.conname
          FROM pg_constraint c
         WHERE c.conrelid = 'public.incident_pages'::regclass
           AND c.contype = 'f'
           AND (
               SELECT array_agg(a.attname::TEXT ORDER BY u.ord)
                 FROM unnest(c.conkey) WITH ORDINALITY AS u(attnum, ord)
                 JOIN pg_attribute a
                   ON a.attrelid = c.conrelid
                  AND a.attnum = u.attnum
           ) = ARRAY['tenant_id', 'escalation_policy_id']
    LOOP
        EXECUTE format('ALTER TABLE public.incident_pages DROP CONSTRAINT IF EXISTS %I;', c_rec.conname);
    END LOOP;
END $$;

ALTER TABLE public.incident_pages
    ADD CONSTRAINT incident_pages_escalation_policy_fkey
    FOREIGN KEY (tenant_id, escalation_policy_id)
    REFERENCES public.escalation_policies (tenant_id, id)
    ON DELETE RESTRICT;

ALTER TABLE public.escalation_policies
    ADD COLUMN IF NOT EXISTS archived_at                TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS final_step_timeout_seconds INTEGER NOT NULL DEFAULT 300;

ALTER TABLE public.escalation_policies
    DROP CONSTRAINT IF EXISTS escalation_policies_final_step_timeout_check;

ALTER TABLE public.escalation_policies
    ADD CONSTRAINT escalation_policies_final_step_timeout_check
    CHECK (final_step_timeout_seconds >= 0);

-- Scope policy name uniqueness to active (non-archived) policies so retired policies
-- retain historical rows while permitting a replacement policy with the same name.
DO $$
DECLARE
    c_rec RECORD;
BEGIN
    FOR c_rec IN
        SELECT c.conname
          FROM pg_constraint c
         WHERE c.conrelid = 'public.escalation_policies'::regclass
           AND c.contype = 'u'
           AND (
               SELECT array_agg(a.attname::TEXT ORDER BY u.ord)
                 FROM unnest(c.conkey) WITH ORDINALITY AS u(attnum, ord)
                 JOIN pg_attribute a
                   ON a.attrelid = c.conrelid
                  AND a.attnum = u.attnum
           ) = ARRAY['tenant_id', 'name']
    LOOP
        EXECUTE format('ALTER TABLE public.escalation_policies DROP CONSTRAINT IF EXISTS %I;', c_rec.conname);
    END LOOP;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uidx_escalation_policies_active_name
    ON public.escalation_policies (tenant_id, name)
    WHERE archived_at IS NULL;

ALTER TABLE public.incident_pages
    ADD COLUMN IF NOT EXISTS pinned_policy_version BIGINT,
    ADD COLUMN IF NOT EXISTS pinned_steps_json     JSONB,
    ADD COLUMN IF NOT EXISTS current_cycle         INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS delivery_status       TEXT NOT NULL DEFAULT 'PENDING',
    ADD COLUMN IF NOT EXISTS last_operation_id     TEXT;

ALTER TABLE public.incident_pages
    DROP CONSTRAINT IF EXISTS incident_pages_current_cycle_check;

ALTER TABLE public.incident_pages
    ADD CONSTRAINT incident_pages_current_cycle_check
    CHECK (current_cycle >= 0);

ALTER TABLE public.incident_pages
    DROP CONSTRAINT IF EXISTS incident_pages_delivery_status_check;

ALTER TABLE public.incident_pages
    ADD CONSTRAINT incident_pages_delivery_status_check
    CHECK (
        upper(delivery_status) IN (
            'PENDING', 'QUEUED', 'SAVED_QUEUED', 'DELIVERY_PENDING',
            'DELIVERED', 'FAILED', 'DELIVERY_FAILED', 'SKIPPED'
        )
    );

UPDATE public.incident_pages p
   SET pinned_policy_version = COALESCE(p.pinned_policy_version, ep.version),
       pinned_steps_json     = COALESCE(p.pinned_steps_json, ep.steps_json)
  FROM public.escalation_policies ep
 WHERE ep.tenant_id = p.tenant_id
   AND ep.id = p.escalation_policy_id
   AND (p.pinned_policy_version IS NULL OR p.pinned_steps_json IS NULL);

CREATE TABLE IF NOT EXISTS public.oncall_notification_outbox (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    page_id             UUID NOT NULL,
    cycle_index         INTEGER NOT NULL DEFAULT 0 CHECK (cycle_index >= 0),
    step_number         INTEGER NOT NULL CHECK (step_number >= 1),
    operation_id        TEXT NOT NULL DEFAULT '',
    webhook_url         TEXT NOT NULL DEFAULT '',
    payload_json        JSONB NOT NULL DEFAULT '{}'::JSONB,
    status              TEXT NOT NULL DEFAULT 'PENDING' CHECK (
        upper(status) IN ('PENDING', 'DELIVERED', 'FAILED', 'DEAD_LETTER', 'CANCELLED')
    ),
    attempts            INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_http_status    INTEGER,
    last_error          TEXT,
    next_attempt_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, page_id, cycle_index, step_number),
    FOREIGN KEY (tenant_id, page_id) REFERENCES public.incident_pages(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_oncall_notification_outbox_due
    ON public.oncall_notification_outbox (tenant_id, next_attempt_at ASC, created_at ASC)
    WHERE upper(status) = 'PENDING';

ALTER TABLE public.oncall_notification_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.oncall_notification_outbox FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS oncall_notification_outbox_select ON public.oncall_notification_outbox;
CREATE POLICY oncall_notification_outbox_select ON public.oncall_notification_outbox FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'system_projector')
    );

DROP POLICY IF EXISTS oncall_notification_outbox_insert ON public.oncall_notification_outbox;
CREATE POLICY oncall_notification_outbox_insert ON public.oncall_notification_outbox FOR INSERT
    WITH CHECK (
        (app.current_scope_mode() = 'system_projector' AND tenant_id = ANY(app.authorized_tenant_ids()))
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it')
        )
    );

DROP POLICY IF EXISTS oncall_notification_outbox_update ON public.oncall_notification_outbox;
CREATE POLICY oncall_notification_outbox_update ON public.oncall_notification_outbox FOR UPDATE
    USING (
        (app.current_scope_mode() = 'system_projector' AND tenant_id = ANY(app.authorized_tenant_ids()))
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it')
        )
    )
    WITH CHECK (
        (app.current_scope_mode() = 'system_projector' AND tenant_id = ANY(app.authorized_tenant_ids()))
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it')
        )
    );

DROP POLICY IF EXISTS oncall_notification_outbox_delete ON public.oncall_notification_outbox;
CREATE POLICY oncall_notification_outbox_delete ON public.oncall_notification_outbox FOR DELETE
    USING (
        (app.current_scope_mode() = 'system_projector' AND tenant_id = ANY(app.authorized_tenant_ids()))
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it')
        )
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.oncall_notification_outbox TO openmsp_app;

-- -----------------------------------------------------------------------------
-- 6. Temporal Resource Presence Intervals & Append-Only Usage Statement Revisions (`B24`, `W28`, `W31`)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.resource_presence_intervals (
    tenant_id           UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    canonical_uri       TEXT NOT NULL,
    resource_kind       TEXT NOT NULL,
    first_observed_at   TIMESTAMPTZ NOT NULL,
    last_seen_at        TIMESTAMPTZ NOT NULL,
    retired_at          TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, canonical_uri, first_observed_at),
    CHECK (last_seen_at >= first_observed_at),
    CHECK (retired_at IS NULL OR retired_at >= first_observed_at)
);

CREATE INDEX IF NOT EXISTS idx_resource_presence_intervals_period
    ON public.resource_presence_intervals (tenant_id, first_observed_at, retired_at);

CREATE UNIQUE INDEX IF NOT EXISTS uidx_resource_presence_intervals_active
    ON public.resource_presence_intervals (tenant_id, canonical_uri)
    WHERE retired_at IS NULL;

-- Idempotently backfill active non-edge `graph_snapshots` into `resource_presence_intervals`
INSERT INTO public.resource_presence_intervals (
    tenant_id,
    canonical_uri,
    resource_kind,
    first_observed_at,
    last_seen_at,
    retired_at
)
SELECT DISTINCT ON (gs.tenant_id, gs.sid_uri)
    gs.tenant_id,
    gs.sid_uri,
    COALESCE(NULLIF(gs.subtype, ''), gs.sid_layer::TEXT),
    COALESCE(earliest.min_recorded_at, gs.updated_at),
    GREATEST(gs.updated_at, COALESCE(earliest.min_recorded_at, gs.updated_at)),
    NULL
  FROM public.graph_snapshots gs
  LEFT JOIN LATERAL (
      SELECT MIN(ga.recorded_at) AS min_recorded_at
        FROM public.graph_assertions ga
       WHERE ga.tenant_id = gs.tenant_id
         AND ga.subject_uri = gs.sid_uri
         AND ga.assertion_kind = 'node_upsert'
  ) earliest ON TRUE
 WHERE gs.is_edge = false
   AND NOT EXISTS (
       SELECT 1
         FROM public.resource_presence_intervals rpi
        WHERE rpi.tenant_id = gs.tenant_id
          AND rpi.canonical_uri = gs.sid_uri
          AND rpi.retired_at IS NULL
   )
 ORDER BY gs.tenant_id, gs.sid_uri, gs.updated_at DESC
ON CONFLICT (tenant_id, canonical_uri, first_observed_at) DO NOTHING;

ALTER TABLE public.resource_presence_intervals ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.resource_presence_intervals FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS resource_presence_intervals_select ON public.resource_presence_intervals;
CREATE POLICY resource_presence_intervals_select ON public.resource_presence_intervals FOR SELECT
    USING (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'compliance_auditor')
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS resource_presence_intervals_insert ON public.resource_presence_intervals;
CREATE POLICY resource_presence_intervals_insert ON public.resource_presence_intervals FOR INSERT
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS resource_presence_intervals_update ON public.resource_presence_intervals;
CREATE POLICY resource_presence_intervals_update ON public.resource_presence_intervals FOR UPDATE
    USING (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    )
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS resource_presence_intervals_delete ON public.resource_presence_intervals;
CREATE POLICY resource_presence_intervals_delete ON public.resource_presence_intervals FOR DELETE
    USING (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() = 'platform_admin'
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.resource_presence_intervals TO openmsp_app;

-- Append-only `tenant_usage_statements` revisions keyed by `(tenant_id, billing_period, statement_revision)`
ALTER TABLE public.tenant_usage_statements
    ADD COLUMN IF NOT EXISTS statement_revision BIGINT NOT NULL DEFAULT 1;

ALTER TABLE public.tenant_usage_statements
    DROP CONSTRAINT IF EXISTS tenant_usage_statements_revision_check;

ALTER TABLE public.tenant_usage_statements
    ADD CONSTRAINT tenant_usage_statements_revision_check
    CHECK (statement_revision >= 1);

DO $$
DECLARE
    c_rec RECORD;
BEGIN
    FOR c_rec IN
        SELECT c.conname
          FROM pg_constraint c
         WHERE c.conrelid = 'public.tenant_usage_statements'::regclass
           AND c.contype = 'u'
           AND (
               SELECT array_agg(a.attname::TEXT ORDER BY u.ord)
                 FROM unnest(c.conkey) WITH ORDINALITY AS u(attnum, ord)
                 JOIN pg_attribute a
                   ON a.attrelid = c.conrelid
                  AND a.attnum = u.attnum
           ) = ARRAY['tenant_id', 'billing_period']
    LOOP
        EXECUTE format('ALTER TABLE public.tenant_usage_statements DROP CONSTRAINT IF EXISTS %I;', c_rec.conname);
    END LOOP;

    IF NOT EXISTS (
        SELECT 1
          FROM pg_constraint
         WHERE conrelid = 'public.tenant_usage_statements'::regclass
           AND conname = 'tenant_usage_statements_tenant_period_rev_uniq'
    ) THEN
        ALTER TABLE public.tenant_usage_statements
            ADD CONSTRAINT tenant_usage_statements_tenant_period_rev_uniq
            UNIQUE (tenant_id, billing_period, statement_revision);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_tenant_usage_statements_period_rev
    ON public.tenant_usage_statements (tenant_id, billing_period DESC, statement_revision DESC);

-- -----------------------------------------------------------------------------
-- 7. Two-Phase Storage Intents (`B19`), Webhook Subscription Cursors (`B13`) &
--    Agent Trace Frame Deduplication (`B17`)
-- -----------------------------------------------------------------------------

-- 7a. `work_item_attachments`: `PENDING_DELETE` support + reaper index + aligned UPDATE RLS
DO $$
DECLARE
    c_rec RECORD;
BEGIN
    FOR c_rec IN
        SELECT conname
          FROM pg_constraint
         WHERE conrelid = 'public.work_item_attachments'::regclass
           AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%upload_status%'
    LOOP
        EXECUTE format('ALTER TABLE public.work_item_attachments DROP CONSTRAINT IF EXISTS %I;', c_rec.conname);
    END LOOP;
END $$;

ALTER TABLE public.work_item_attachments
    ADD CONSTRAINT work_item_attachments_upload_status_check
    CHECK (upload_status IN ('pending_upload', 'verified', 'quarantined', 'pending_delete', 'PENDING_DELETE'));

CREATE INDEX IF NOT EXISTS idx_attachments_pending_delete_reaper
    ON public.work_item_attachments (created_at ASC, id ASC)
    WHERE upload_status IN ('pending_delete', 'PENDING_DELETE');

-- Allow `client_it` to transition visible tenant attachments to `pending_delete` (aligned with `attachments_delete`)
DROP POLICY IF EXISTS attachments_update ON public.work_item_attachments;
CREATE POLICY attachments_update ON public.work_item_attachments FOR UPDATE
    USING (
        (
            app.current_scope_mode() = 'system_projector'
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND (
                app.current_scope_mode() IN ('platform_admin', 'triage_operator')
                OR (
                    app.current_scope_mode() = 'client_it'
                    AND visibility IN ('tenant_internal', 'public_requester')
                    AND EXISTS (
                        SELECT 1
                          FROM public.work_items w
                         WHERE w.tenant_id = work_item_attachments.tenant_id
                           AND w.id = work_item_attachments.work_item_id
                    )
                )
                OR (
                    app.current_scope_mode() IN ('client_approver', 'client_requester')
                    AND uploaded_by_pseudonym = NULLIF(current_setting('app.current_actor_pseudonym', true), '')::UUID
                    AND EXISTS (
                        SELECT 1
                          FROM public.work_items w
                         WHERE w.tenant_id = work_item_attachments.tenant_id
                           AND w.id = work_item_attachments.work_item_id
                    )
                )
            )
        )
    )
    WITH CHECK (
        (
            app.current_scope_mode() = 'system_projector'
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND (
                app.current_scope_mode() IN ('platform_admin', 'triage_operator')
                OR (
                    app.current_scope_mode() = 'client_it'
                    AND visibility IN ('tenant_internal', 'public_requester')
                    AND (
                        uploaded_by_pseudonym = NULLIF(current_setting('app.current_actor_pseudonym', true), '')::UUID
                        OR upload_status IN ('pending_delete', 'PENDING_DELETE')
                    )
                )
                OR (
                    app.current_scope_mode() IN ('client_approver', 'client_requester')
                    AND uploaded_by_pseudonym = NULLIF(current_setting('app.current_actor_pseudonym', true), '')::UUID
                )
            )
        )
    );

-- 7b. `audit_merkle_anchors`: Two-phase `PENDING_SEAL` -> `SEALED` immutability guard & RLS
ALTER TABLE public.audit_merkle_anchors
    ADD COLUMN IF NOT EXISTS seal_status           TEXT NOT NULL DEFAULT 'SEALED',
    ADD COLUMN IF NOT EXISTS sealed_at             TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS pending_seal_from_seq BIGINT,
    ADD COLUMN IF NOT EXISTS pending_seal_to_seq   BIGINT;

ALTER TABLE public.audit_merkle_anchors
    DROP CONSTRAINT IF EXISTS audit_merkle_anchors_seal_status_check;

ALTER TABLE public.audit_merkle_anchors
    ADD CONSTRAINT audit_merkle_anchors_seal_status_check
    CHECK (upper(seal_status) IN ('PENDING_SEAL', 'SEALED'));

-- Drop prior append-only trigger inside this atomic migration tx before backfilling `sealed_at`
-- on pre-existing `SEALED` rows, then immediately install `app.guard_merkle_anchor_mutation()`.
DROP TRIGGER IF EXISTS trg_merkle_anchors_immutable ON public.audit_merkle_anchors;

UPDATE public.audit_merkle_anchors
   SET sealed_at = anchored_at
 WHERE upper(seal_status) = 'SEALED'
   AND sealed_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_audit_merkle_anchors_pending_seal
    ON public.audit_merkle_anchors (tenant_id, from_seq ASC)
    WHERE upper(seal_status) = 'PENDING_SEAL';

CREATE OR REPLACE FUNCTION app.guard_merkle_anchor_mutation() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_caller_scope TEXT;
    v_is_shredded  BOOLEAN;
BEGIN
    v_caller_scope := app.current_scope_mode();
    IF TG_OP = 'DELETE' AND v_caller_scope = 'platform_admin' THEN
        PERFORM set_config('app.current_scope_mode', 'system_projector', true);
        SELECT EXISTS (SELECT 1 FROM public.tenants WHERE id = OLD.tenant_id AND status = 'shredded')
          INTO v_is_shredded;
        PERFORM set_config('app.current_scope_mode', v_caller_scope, true);
        IF v_is_shredded THEN
            RETURN OLD;
        END IF;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF upper(OLD.seal_status) = 'PENDING_SEAL'
           AND upper(NEW.seal_status) IN ('PENDING_SEAL', 'SEALED')
           AND NEW.tenant_id = OLD.tenant_id
           AND NEW.from_seq = OLD.from_seq
           AND NEW.to_seq = OLD.to_seq
           AND NEW.merkle_root_sha256 = OLD.merkle_root_sha256 THEN
            IF upper(NEW.seal_status) = 'SEALED' AND NEW.sealed_at IS NULL THEN
                NEW.sealed_at := now();
            END IF;
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'audit_merkle_anchors is strictly append-only once SEALED; UPDATE and non-shredded DELETE are prohibited';
    END IF;

    RAISE EXCEPTION '% is strictly append-only; UPDATE and non-shredded DELETE are prohibited', TG_TABLE_NAME;
END;
$$;

GRANT EXECUTE ON FUNCTION app.guard_merkle_anchor_mutation() TO openmsp_app;

CREATE TRIGGER trg_merkle_anchors_immutable
    BEFORE UPDATE OR DELETE ON public.audit_merkle_anchors
    FOR EACH ROW EXECUTE FUNCTION app.guard_merkle_anchor_mutation();

DROP POLICY IF EXISTS merkle_update ON public.audit_merkle_anchors;
CREATE POLICY merkle_update ON public.audit_merkle_anchors FOR UPDATE
    USING (
        upper(seal_status) = 'PENDING_SEAL'
        AND (
            app.current_scope_mode() = 'system_projector'
            OR (
                app.current_scope_mode() = 'platform_admin'
                AND tenant_id = app.write_tenant_id()
                AND tenant_id = ANY(app.authorized_tenant_ids())
            )
        )
    )
    WITH CHECK (
        upper(seal_status) IN ('PENDING_SEAL', 'SEALED')
        AND (
            app.current_scope_mode() = 'system_projector'
            OR (
                app.current_scope_mode() = 'platform_admin'
                AND tenant_id = app.write_tenant_id()
                AND tenant_id = ANY(app.authorized_tenant_ids())
            )
        )
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.audit_merkle_anchors TO openmsp_app;

-- 7c. `tmf_hub_subscriptions`: Durable start/dispatched JetStream sequence cursors (`B13`)
ALTER TABLE public.tmf_hub_subscriptions
    ADD COLUMN IF NOT EXISTS created_seq         BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_dispatched_seq BIGINT NOT NULL DEFAULT 0;

ALTER TABLE public.tmf_hub_subscriptions
    DROP CONSTRAINT IF EXISTS tmf_hub_subscriptions_seq_check;

ALTER TABLE public.tmf_hub_subscriptions
    ADD CONSTRAINT tmf_hub_subscriptions_seq_check
    CHECK (created_seq >= 0 AND last_dispatched_seq >= 0);

CREATE INDEX IF NOT EXISTS idx_tmf_hub_subscriptions_active_cursor
    ON public.tmf_hub_subscriptions (tenant_id, last_dispatched_seq ASC)
    WHERE active = true;

-- 7d. `agent_executions` monotonic trace counter + `agent_trace_frames.frame_id` dedup (`B17`)
ALTER TABLE public.agent_executions
    ADD COLUMN IF NOT EXISTS last_trace_step_index BIGINT NOT NULL DEFAULT 0;

ALTER TABLE public.agent_executions
    DROP CONSTRAINT IF EXISTS agent_executions_last_trace_step_index_check;

ALTER TABLE public.agent_executions
    ADD CONSTRAINT agent_executions_last_trace_step_index_check
    CHECK (last_trace_step_index >= 0);

UPDATE public.agent_executions ae
   SET last_trace_step_index = tf.max_step
  FROM (
      SELECT tenant_id, agent_execution_id, MAX(step_index) AS max_step
        FROM public.agent_trace_frames
       GROUP BY tenant_id, agent_execution_id
  ) tf
 WHERE ae.tenant_id = tf.tenant_id
   AND ae.id = tf.agent_execution_id
   AND ae.last_trace_step_index < tf.max_step;

ALTER TABLE public.agent_trace_frames
    ADD COLUMN IF NOT EXISTS frame_id TEXT;

ALTER TABLE public.agent_trace_frames
    DROP CONSTRAINT IF EXISTS agent_trace_frames_frame_id_nonempty_check;

ALTER TABLE public.agent_trace_frames
    ADD CONSTRAINT agent_trace_frames_frame_id_nonempty_check
    CHECK (frame_id IS NULL OR btrim(frame_id) <> '');

CREATE UNIQUE INDEX IF NOT EXISTS uidx_agent_trace_frames_frame_id
    ON public.agent_trace_frames (tenant_id, agent_execution_id, frame_id)
    WHERE frame_id IS NOT NULL;

CREATE OR REPLACE FUNCTION app.emit_agent_trace_frame_wal() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO public.wal_relay_events (
        tenant_id,
        nats_subject,
        visibility,
        entity_type,
        entity_id,
        entity_version,
        operation,
        tokenized_payload,
        ce_type
    ) VALUES (
        NEW.tenant_id,
        'openmsp.' || NEW.tenant_id::TEXT || '.agent_traces',
        'msp_internal'::public.visibility_tier,
        'agent_trace_frame',
        NEW.agent_execution_id::TEXT,
        GREATEST(1, NEW.step_index),
        'upsert',
        jsonb_build_object(
            'tenant_id', NEW.tenant_id::TEXT,
            'agent_execution_id', NEW.agent_execution_id::TEXT,
            'step_index', NEW.step_index,
            'frame_id', COALESCE(NEW.frame_id, ''),
            'phase', NEW.phase,
            'summary', NEW.summary,
            'tokenized_detail_json', COALESCE(NEW.tokenized_detail_json::TEXT, '{}'),
            'created_at_unix_ms', (EXTRACT(EPOCH FROM NEW.created_at) * 1000)::BIGINT
        ),
        'io.openmsp.v1.intelligence.agent_trace_frame'
    );
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.emit_agent_execution_wal() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.status IS NOT DISTINCT FROM NEW.status AND OLD.completed_at IS NOT DISTINCT FROM NEW.completed_at THEN
        RETURN NEW;
    END IF;
    INSERT INTO public.wal_relay_events (
        tenant_id,
        nats_subject,
        visibility,
        entity_type,
        entity_id,
        entity_version,
        operation,
        tokenized_payload,
        ce_type
    ) VALUES (
        NEW.tenant_id,
        'openmsp.' || NEW.tenant_id::TEXT || '.agent_traces',
        'msp_internal'::public.visibility_tier,
        'agent_execution',
        NEW.id::TEXT,
        1,
        CASE WHEN TG_OP = 'INSERT' THEN 'upsert' ELSE 'state_change' END,
        jsonb_build_object(
            'tenant_id', NEW.tenant_id::TEXT,
            'agent_execution_id', NEW.id::TEXT,
            'work_item_id', COALESCE(NEW.work_item_id::TEXT, ''),
            'status', NEW.status,
            'terminal', (lower(NEW.status) IN ('completed', 'denied', 'failed', 'cancelled', 'observed_no_action', 'approval_rejected', 'approval_expired'))
        ),
        'io.openmsp.v1.intelligence.agent_execution'
    );
    RETURN NEW;
END;
$$;

UPDATE public.store_metadata
   SET schema_version = '1.0.1',
       updated_at     = now()
 WHERE singleton_key = true;

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'blueprints',
        'work_items',
        'service_order_items',
        'escalation_policies',
        'incident_pages',
        'graph_snapshots',
        'graph_assertions',
        'audit_merkle_anchors',
        'agent_executions',
        'agent_trace_frames',
        'store_metadata'
    ] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY;', tbl);
    END LOOP;
END $$;

COMMIT;
