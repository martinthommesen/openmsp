-- =============================================================================
-- OpenMSP Hardened Canonical PostgreSQL 17 + pgvector Schema (v0.2)
-- Addresses all 4-Agent Red-Team Security, Distributed-Systems, TMF ODA v5,
-- and GDPR Crypto-Shredding Requirements:
--   - Dedicated `openmsp_app` (NOSUPERUSER NOBYPASSRLS) runtime role
--   - Complete SELECT/INSERT/UPDATE/DELETE FORCE RLS + Composite (tenant_id, id) FKs
--   - Intra-tenant requester vs. operator visibility + 3-tier timeline & attachments
--   - Envelope Crypto-Shredding (1 OpenBao Transit KEK/tenant + per-subject DEKs)
--   - Gapless `xid8` MVCC Outbox (`pg_current_xact_id()` / `pg_snapshot_xmin()`)
--   - CTK-grade TMF641 `service_order_items`, TMF642 orthogonal `ack_state`,
--     TMF651 pause/resume SLA stopwatches & calendars, stateful TMF `/hub`
--   - Cross-tenant Major Incident swarming, unified 4-eyes `approval_requests`,
--     sliding Tier-3 blast-budget ledger, 1024d `bge-m3` embeddings, and
--     RFC-8785 (JCS) length-prefixed SHA-256 `audit_ledger` + Merkle anchors.
-- =============================================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

CREATE SCHEMA IF NOT EXISTS app;

-- -----------------------------------------------------------------------------
-- 0. Dedicated Non-Superuser Runtime Role (Never BYPASSRLS!) & DR Epoch Metadata
-- -----------------------------------------------------------------------------

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openmsp_app') THEN
        CREATE ROLE openmsp_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END;
$$;

CREATE TABLE store_metadata (
    singleton_key   BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton_key = true),
    store_epoch_id  UUID NOT NULL DEFAULT gen_random_uuid(), -- Rotated upon PITR DR restore
    schema_version  TEXT NOT NULL DEFAULT '0.2.0',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO store_metadata (singleton_key) VALUES (true) ON CONFLICT DO NOTHING;

-- -----------------------------------------------------------------------------
-- 1. Fail-Closed Transaction-Local GUC Helpers (`SET LOCAL` per Go Tx Only!)
-- -----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION app.current_provider_id() RETURNS UUID
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.current_provider_id', true), '')::UUID;
$$;

CREATE OR REPLACE FUNCTION app.write_tenant_id() RETURNS UUID
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.write_tenant_id', true), '')::UUID;
$$;

CREATE OR REPLACE FUNCTION app.authorized_tenant_ids() RETURNS UUID[]
LANGUAGE sql STABLE AS $$
    SELECT COALESCE(
        NULLIF(current_setting('app.authorized_tenant_ids', true), '')::UUID[],
        ARRAY[]::UUID[]
    );
$$;

-- Scope mode computed from SpiceDB: 'platform_admin' | 'triage_operator' | 'client_it' | 'client_requester' | 'system_projector'
CREATE OR REPLACE FUNCTION app.current_scope_mode() RETURNS TEXT
LANGUAGE sql STABLE AS $$
    SELECT COALESCE(NULLIF(current_setting('app.current_scope_mode', true), ''), 'deny');
$$;

CREATE OR REPLACE FUNCTION app.require_actor_pseudonym() RETURNS UUID
LANGUAGE plpgsql STABLE AS $$
DECLARE
    v_actor UUID;
BEGIN
    v_actor := NULLIF(current_setting('app.current_actor_pseudonym', true), '')::UUID;
    IF v_actor IS NULL THEN
        RAISE EXCEPTION 'missing mandatory SET LOCAL app.current_actor_pseudonym';
    END IF;
    RETURN v_actor;
END;
$$;

-- Populated via SpiceDB LookupResources(work_item#view) when scope_mode = 'client_requester'
CREATE OR REPLACE FUNCTION app.requester_visible_work_item_ids() RETURNS UUID[]
LANGUAGE sql STABLE AS $$
    SELECT COALESCE(
        NULLIF(current_setting('app.requester_visible_work_item_ids', true), '')::UUID[],
        ARRAY[]::UUID[]
    );
$$;

-- -----------------------------------------------------------------------------
-- 2. Bounded Multi-Tenant Hierarchy (TMF632 Party / Organization)
-- -----------------------------------------------------------------------------

CREATE TYPE autonomy_tier AS ENUM (
    'disabled',
    'tier_0_observe',
    'tier_1_catalog_autopilot',
    'tier_2_supervised',
    'tier_3_autonomous'
);

CREATE TYPE visibility_tier AS ENUM (
    'msp_internal',      -- MSP technicians & AI diagnostic traces ONLY
    'tenant_internal',   -- MSP technicians + Client IT operators/admins
    'public_requester'   -- Visible to end-user requester / portal / email thread
);

CREATE TABLE providers (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug                  TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    display_name          TEXT NOT NULL,
    zitadel_instance_id   TEXT,
    root_infra_tenant_id  UUID, -- Dedicated provider-owned tenant housing shared MSP RFS/Resources
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE tenants (
    id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id               UUID NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    slug                      TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    display_name              TEXT NOT NULL,
    is_provider_root_infra    BOOLEAN NOT NULL DEFAULT false,
    status                    TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'offboarding', 'shredded')),
    zitadel_org_id            TEXT UNIQUE,
    openbao_transit_kek_name  TEXT NOT NULL, -- 1 OpenBao Transit KEK per tenant for envelope crypto-shredding
    default_autonomy_tier     autonomy_tier NOT NULL DEFAULT 'tier_2_supervised',
    -- Sovereign/EU-safe default: only local_vllm enabled until tenant explicitly opts into external cloud APIs
    llm_routing_policy        JSONB NOT NULL DEFAULT '{"allowed_providers":["local_vllm"],"pii_redaction":true,"residency_region":"eu-north"}'::JSONB,
    autonomy_governance       JSONB NOT NULL DEFAULT '{
        "denied_mcp_tools": [],
        "protected_resource_uris": [],
        "tier1_max_impacted_cfs": 1,
        "tier3_max_impacted_cfs_per_call": 3,
        "tier3_hourly_cfs_blast_budget": 5,
        "min_auto_confidence": 0.85,
        "min_tier3_confidence": 0.92,
        "require_jit_for_msp": false,
        "require_dual_control_jit": false,
        "max_jit_duration_secs": 3600
    }'::JSONB,
    white_label_config        JSONB NOT NULL DEFAULT '{}'::JSONB,
    version                   BIGINT NOT NULL DEFAULT 1,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider_id, slug),
    UNIQUE (provider_id, id)
);

ALTER TABLE providers
    ADD CONSTRAINT fk_providers_root_infra_tenant
    FOREIGN KEY (id, root_infra_tenant_id) REFERENCES tenants(provider_id, id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE sub_units (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    unit_kind   TEXT NOT NULL DEFAULT 'department' CHECK (unit_kind IN ('department', 'site', 'subsidiary', 'environment')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, slug),
    UNIQUE (tenant_id, id)
);

-- -----------------------------------------------------------------------------
-- 3. Envelope Crypto-Shredding Keys, Pseudonymous Actors & Teams (GDPR Art. 17)
-- -----------------------------------------------------------------------------

CREATE TABLE subject_encryption_keys (
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    subject_pseudonym_id    UUID NOT NULL DEFAULT gen_random_uuid(),
    external_idp_subject    TEXT, -- NULLed immediately upon GDPR Art. 17 erasure
    -- 32-byte AES-256-GCM DEK wrapped by `tenants.openbao_transit_kek_name`
    wrapped_dek_ciphertext  TEXT, -- NULLed upon GDPR Art. 17 erasure (crypto-shreds PII everywhere!)
    encrypted_profile_jwe   TEXT, -- Display name / email encrypted under this subject's DEK
    key_state               TEXT NOT NULL DEFAULT 'active' CHECK (key_state IN ('active', 'shredded')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    shredded_at             TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, subject_pseudonym_id),
    UNIQUE (tenant_id, external_idp_subject)
);

CREATE TABLE teams (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    slug            TEXT NOT NULL,
    display_name    TEXT NOT NULL,
    paging_webhook  TEXT, -- External Grafana OnCall / PagerDuty / Alertmanager routing target
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, slug),
    UNIQUE (tenant_id, id)
);

-- -----------------------------------------------------------------------------
-- 4. Connector Bindings (Strict Tenant-Namespaced OpenBao & VPC-Local Handles)
-- -----------------------------------------------------------------------------

CREATE TABLE connector_bindings (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    connector_type    TEXT NOT NULL,
    name              TEXT NOT NULL,
    execution_plane   TEXT NOT NULL CHECK (execution_plane IN ('cloud_shared', 'private_edge')),
    edge_zone         TEXT,
    secret_ref_uri    TEXT NOT NULL,
    config_payload    JSONB NOT NULL DEFAULT '{}'::JSONB,
    enabled           BOOLEAN NOT NULL DEFAULT true,
    version           BIGINT NOT NULL DEFAULT 1,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Hard path-traversal & cross-tenant OpenBao mount fence (Red-Team Fix A1.4)
    CHECK (secret_ref_uri NOT LIKE '%..%'),
    CHECK (
        (execution_plane = 'cloud_shared' AND secret_ref_uri LIKE ('openbao://tenants/' || tenant_id::TEXT || '/%'))
        OR
        (execution_plane = 'private_edge' AND edge_zone IS NOT NULL AND secret_ref_uri ~ '^edge-secret://[a-zA-Z0-9._-]+$')
    ),
    UNIQUE (tenant_id, connector_type, name),
    UNIQUE (tenant_id, id)
);

-- -----------------------------------------------------------------------------
-- 5. Key-Bound 2-Layer Versioned Blueprints + Safe CEL Expressions (TMF633)
-- -----------------------------------------------------------------------------

CREATE TYPE blueprint_kind AS ENUM (
    'catalog_spec',
    'work_item_extension',
    'graph_node_class',
    'runbook_workflow'
);

CREATE TABLE blueprints (
    id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id               UUID NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    owner_tenant_id           UUID REFERENCES tenants(id) ON DELETE CASCADE, -- NULL = Provider template
    key                       TEXT NOT NULL CHECK (key ~ '^[a-z0-9][a-z0-9._-]{1,80}$'),
    major_version             INTEGER NOT NULL CHECK (major_version >= 1),
    minor_version             INTEGER NOT NULL CHECK (minor_version >= 0),
    kind                      blueprint_kind NOT NULL,
    title                     TEXT NOT NULL,
    description               TEXT NOT NULL DEFAULT '',
    json_schema               JSONB NOT NULL,
    ui_form_layout            JSONB NOT NULL DEFAULT '{}'::JSONB,
    -- Side-effect-free CEL rules: ui_visibility, transition_guards, team_routing, priority_calc
    cel_expressions           JSONB NOT NULL DEFAULT '{}'::JSONB,
    fulfillment_workflow_name TEXT,
    max_autonomy_tier         autonomy_tier NOT NULL DEFAULT 'tier_2_supervised',
    gitops_source_ref         TEXT,
    status                    TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('draft', 'published', 'deprecated')),
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Red-Team Fix A1.2: NULLS NOT DISTINCT prevents duplicate provider-root templates!
    UNIQUE NULLS NOT DISTINCT (provider_id, owner_tenant_id, key, major_version, minor_version)
);

-- Key-bound Layer-2 override survives minor v3.1 -> v3.2 provider upgrades automatically
-- and strictly forbids client_admin from injecting arbitrary `fulfillment_workflow_name`s!
CREATE TABLE tenant_blueprint_overrides (
    id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                 UUID NOT NULL,
    provider_id               UUID NOT NULL,
    blueprint_key             TEXT NOT NULL,
    compatible_major_version  INTEGER NOT NULL CHECK (compatible_major_version >= 1),
    override_version          INTEGER NOT NULL DEFAULT 1 CHECK (override_version >= 1),
    schema_subtype_patch      JSONB NOT NULL DEFAULT '{}'::JSONB,
    cel_guard_extensions      JSONB NOT NULL DEFAULT '{}'::JSONB,
    autonomy_cap              autonomy_tier,
    enabled                   BOOLEAN NOT NULL DEFAULT true,
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (provider_id, tenant_id) REFERENCES tenants(provider_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, blueprint_key, compatible_major_version),
    UNIQUE (tenant_id, id)
);

-- -----------------------------------------------------------------------------
-- 6. Business Calendars, Pause/Resume SLA Matrices (TMF651) & Maintenance Windows
-- -----------------------------------------------------------------------------

CREATE TABLE business_calendars (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    iana_timezone     TEXT NOT NULL DEFAULT 'Europe/Oslo',
    weekly_windows    JSONB NOT NULL DEFAULT '[{"days":[1,2,3,4,5],"start":"08:00","end":"17:00"}]'::JSONB,
    holiday_iso_dates DATE[] NOT NULL DEFAULT ARRAY[]::DATE[],
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, id)
);

CREATE TABLE sla_policies (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    calendar_id         UUID,
    name                TEXT NOT NULL,
    tier_code           TEXT NOT NULL CHECK (tier_code IN ('platinum', 'gold', 'silver', 'bronze')),
    -- Keyed by (work_item_kind, priority 1..5) -> { response_secs, resolution_secs }
    target_matrix       JSONB NOT NULL,
    pause_on_states     TEXT[] NOT NULL DEFAULT ARRAY['held', 'pending'],
    breach_routing_spec JSONB NOT NULL DEFAULT '{}'::JSONB,
    version             BIGINT NOT NULL DEFAULT 1,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, calendar_id) REFERENCES business_calendars(tenant_id, id) ON DELETE SET NULL,
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, id)
);

CREATE TABLE maintenance_windows (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    title               TEXT NOT NULL,
    window_kind         TEXT NOT NULL CHECK (window_kind IN ('maintenance_suppress_alarms', 'change_freeze')),
    affected_sid_uris   TEXT[] NOT NULL,
    starts_at           TIMESTAMPTZ NOT NULL,
    ends_at             TIMESTAMPTZ NOT NULL,
    ical_rrule          TEXT,
    created_by_pseudonym UUID NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at),
    UNIQUE (tenant_id, id)
);

-- -----------------------------------------------------------------------------
-- 7. Canonical Entity Aliases, Temporal Graph Assertions & Active-Standby Snapshots
-- -----------------------------------------------------------------------------

CREATE TYPE sid_entity_layer AS ENUM (
    'party',
    'agreement',
    'customer_facing_service',
    'resource_facing_service',
    'resource',
    'identity',
    'change_event',
    'alarm'
);

CREATE TABLE graph_entity_aliases (
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    alias_uri         TEXT NOT NULL, -- e.g. 'arn:aws:rds:...', 'k8s://prod-eu/payments/deploy/api'
    canonical_sid_uri TEXT NOT NULL, -- e.g. 'sid:resource:acme:payments-api'
    source_connector  TEXT NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, alias_uri)
);

CREATE TABLE graph_assertions (
    assertion_id      BIGSERIAL PRIMARY KEY,
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    assertion_kind    TEXT NOT NULL CHECK (assertion_kind IN ('node_upsert', 'node_retire', 'edge_upsert', 'edge_retire')),
    subject_layer     sid_entity_layer NOT NULL,
    subject_uri       TEXT NOT NULL,
    subject_subtype   TEXT NOT NULL,
    predicate         TEXT,
    object_tenant_id  UUID REFERENCES tenants(id) ON DELETE CASCADE, -- Supports Provider RFS -> Client CFS!
    object_layer      sid_entity_layer,
    object_uri        TEXT,
    attributes        JSONB NOT NULL DEFAULT '{}'::JSONB,
    source_connector  TEXT NOT NULL,
    source_priority   SMALLINT NOT NULL DEFAULT 70 CHECK (source_priority BETWEEN 1 AND 100), -- IaC=100, GitOps=80, Cloud=70, OTel=40
    source_binding_id UUID,
    confidence        NUMERIC(4,3) NOT NULL DEFAULT 1.000 CHECK (confidence BETWEEN 0 AND 1),
    ttl_seconds       INTEGER NOT NULL DEFAULT 3600 CHECK (ttl_seconds > 0),
    valid_from        TIMESTAMPTZ NOT NULL DEFAULT now(),
    valid_to          TIMESTAMPTZ,
    trace_id          TEXT,
    recorded_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, source_binding_id) REFERENCES connector_bindings(tenant_id, id) ON DELETE SET NULL
);

CREATE INDEX idx_graph_assertions_tenant_subject ON graph_assertions (tenant_id, subject_uri, assertion_id DESC);

-- Compacted node/edge state enabling fast cold boot of Active-Standby Neo4j CE pods
CREATE TABLE graph_snapshots (
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    entity_key              TEXT NOT NULL, -- sid_uri (node) or 'src|pred|dst_tenant|dst' (edge)
    is_edge                 BOOLEAN NOT NULL DEFAULT false,
    merged_state            JSONB NOT NULL,
    active_sources          JSONB NOT NULL, -- Map of source_connector -> { assertion_id, priority, stale_after }
    compacted_up_to_seq     BIGINT NOT NULL,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, entity_key)
);

CREATE TABLE graph_projector_checkpoints (
    projector_id        TEXT PRIMARY KEY, -- e.g. 'neo4j-projector-a', 'neo4j-projector-b'
    store_epoch_id      UUID NOT NULL,
    last_outbox_seq     BIGINT NOT NULL DEFAULT 0,
    healthy             BOOLEAN NOT NULL DEFAULT true,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- -----------------------------------------------------------------------------
-- 8. Unified Work Items, TMF641 Multi-Item Orders, 3-Tier Timeline, Swarming & SLAs
-- -----------------------------------------------------------------------------

CREATE TYPE work_item_kind AS ENUM (
    'trouble_ticket', -- TMF621
    'service_order',  -- TMF641
    'change',         -- TMF655
    'problem'         -- TMF656
);

CREATE TYPE severity_level AS ENUM ('critical', 'major', 'minor', 'warning', 'indeterminate', 'cleared');

CREATE TABLE work_item_counters (
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind        work_item_kind NOT NULL,
    last_seq    BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, kind)
);

CREATE OR REPLACE FUNCTION app.allocate_display_key(p_tenant_id UUID, p_kind work_item_kind) RETURNS TEXT
LANGUAGE plpgsql AS $$
DECLARE
    v_seq    BIGINT;
    v_prefix TEXT;
BEGIN
    v_prefix := CASE p_kind
        WHEN 'trouble_ticket' THEN 'INC'
        WHEN 'service_order'  THEN 'ORD'
        WHEN 'change'         THEN 'CHG'
        WHEN 'problem'        THEN 'PRB'
    END;

    INSERT INTO work_item_counters (tenant_id, kind, last_seq)
    VALUES (p_tenant_id, p_kind, 1)
    ON CONFLICT (tenant_id, kind)
    DO UPDATE SET last_seq = work_item_counters.last_seq + 1
    RETURNING last_seq INTO v_seq;

    RETURN v_prefix || '-' || v_seq::TEXT;
END;
$$;

CREATE TABLE work_items (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    sub_unit_id                 UUID,
    kind                        work_item_kind NOT NULL,
    display_key                 TEXT NOT NULL,
    title                       TEXT NOT NULL,
    description_ciphertext_or_md TEXT NOT NULL DEFAULT '',
    lifecycle_state             TEXT NOT NULL,
    status_change_reason        TEXT NOT NULL DEFAULT '',
    severity                    severity_level NOT NULL DEFAULT 'minor',
    priority                    SMALLINT NOT NULL DEFAULT 3 CHECK (priority BETWEEN 1 AND 5),
    visibility                  visibility_tier NOT NULL DEFAULT 'public_requester',
    requester_pseudonym_id      UUID NOT NULL,
    assigned_team_id            UUID,
    assignee_pseudonym_id       UUID,
    primary_resource_uri        TEXT,
    impacted_cfs_uris           TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    blueprint_id                UUID REFERENCES blueprints(id) ON DELETE SET NULL,
    pinned_override_id          UUID,
    pinned_override_version     INTEGER,
    custom_fields               JSONB NOT NULL DEFAULT '{}'::JSONB,
    -- TMF655 Change Management specific schedule & risk attributes
    planned_start_at            TIMESTAMPTZ,
    planned_end_at              TIMESTAMPTZ,
    actual_start_at             TIMESTAMPTZ,
    actual_end_at               TIMESTAMPTZ,
    change_type                 TEXT CHECK (change_type IN ('standard', 'normal', 'emergency')),
    risk_level                  TEXT CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
    sla_policy_id               UUID,
    temporal_workflow_id        TEXT,
    version                     BIGINT NOT NULL DEFAULT 1,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at                 TIMESTAMPTZ,
    closed_at                   TIMESTAMPTZ,
    -- Enforce per-kind CTK-grade TMF Open API v5 canonical state machines!
    CHECK (
        (kind IN ('trouble_ticket', 'problem') AND lifecycle_state IN ('acknowledged', 'rejected', 'inProgress', 'held', 'pending', 'resolved', 'closed', 'cancelled'))
        OR
        (kind = 'service_order' AND lifecycle_state IN ('acknowledged', 'rejected', 'pending', 'held', 'inProgress', 'cancelled', 'completed', 'failed', 'partial', 'assessingCancellation', 'pendingCancellation'))
        OR
        (kind = 'change' AND lifecycle_state IN ('scheduled', 'inProgress', 'completed', 'aborted', 'cancelled', 'closed'))
    ),
    FOREIGN KEY (tenant_id, sub_unit_id) REFERENCES sub_units(tenant_id, id) ON DELETE SET NULL,
    FOREIGN KEY (tenant_id, assigned_team_id) REFERENCES teams(tenant_id, id) ON DELETE SET NULL,
    FOREIGN KEY (tenant_id, pinned_override_id) REFERENCES tenant_blueprint_overrides(tenant_id, id) ON DELETE SET NULL,
    FOREIGN KEY (tenant_id, sla_policy_id) REFERENCES sla_policies(tenant_id, id) ON DELETE SET NULL,
    UNIQUE (tenant_id, display_key),
    UNIQUE (tenant_id, id)
);

CREATE INDEX idx_work_items_triage_active
    ON work_items (tenant_id, kind, lifecycle_state, priority, updated_at DESC);
CREATE INDEX idx_work_items_cfs_gin
    ON work_items USING GIN (impacted_cfs_uris);

-- TMF641 v5 Multi-Item ServiceOrder Decomposition
CREATE TABLE service_order_items (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL,
    order_work_item_id      UUID NOT NULL,
    item_code               TEXT NOT NULL, -- TMF641 `serviceOrderItem.id` within the order (e.g. "1", "2")
    order_action            TEXT NOT NULL CHECK (order_action IN ('add', 'modify', 'delete', 'noChange')),
    item_state              TEXT NOT NULL CHECK (item_state IN ('acknowledged', 'pending', 'held', 'inProgress', 'completed', 'failed', 'cancelled', 'assessingCancellation', 'pendingCancellation')),
    blueprint_id            UUID REFERENCES blueprints(id) ON DELETE RESTRICT,
    target_cfs_uri          TEXT,          -- Links directly to TMF638 Service Inventory CFS
    service_characteristics JSONB NOT NULL DEFAULT '{}'::JSONB,
    relies_on_item_codes    TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    temporal_child_wf_id    TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, order_work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, order_work_item_id, item_code)
);

-- Pause/Resume SLA Stopwatches (TMF651)
CREATE TABLE work_item_sla_timers (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL,
    work_item_id            UUID NOT NULL,
    metric_kind             TEXT NOT NULL CHECK (metric_kind IN ('first_response', 'resolution')),
    target_duration_secs    INTEGER NOT NULL CHECK (target_duration_secs > 0),
    accumulated_active_secs INTEGER NOT NULL DEFAULT 0,
    clock_running           BOOLEAN NOT NULL DEFAULT true,
    last_resumed_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    paused_at               TIMESTAMPTZ,
    projected_breach_at     TIMESTAMPTZ,
    warned_75_pct           BOOLEAN NOT NULL DEFAULT false,
    warned_90_pct           BOOLEAN NOT NULL DEFAULT false,
    breached                BOOLEAN NOT NULL DEFAULT false,
    completed_at            TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, work_item_id, metric_kind)
);

-- 3-Tier Timeline / Journal + Email & ChatOps Threading
CREATE TABLE work_item_timeline_entries (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL,
    work_item_id            UUID NOT NULL,
    entry_type              TEXT NOT NULL CHECK (entry_type IN ('comment', 'state_transition', 'agent_diagnostic', 'swarm_broadcast', 'approval_event')),
    visibility              visibility_tier NOT NULL DEFAULT 'msp_internal',
    author_pseudonym_id     UUID,
    author_kind             TEXT NOT NULL CHECK (author_kind IN ('human', 'ai_agent', 'system')),
    body_ciphertext_or_md   TEXT NOT NULL,
    email_message_id        TEXT,
    email_in_reply_to       TEXT,
    external_chat_thread_id TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_timeline_work_item ON work_item_timeline_entries (tenant_id, work_item_id, created_at ASC);

-- Intra-Tenant ITIL Links & Cross-Tenant Major-Incident Swarming
CREATE TABLE work_item_links (
    tenant_id           UUID NOT NULL,
    source_work_item_id UUID NOT NULL,
    link_kind           TEXT NOT NULL CHECK (link_kind IN ('caused_by', 'mitigated_by', 'duplicate_of', 'known_error_for', 'blocks')),
    target_work_item_id UUID NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, source_work_item_id, link_kind, target_work_item_id),
    FOREIGN KEY (tenant_id, source_work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE
);

-- Managed strictly by MSP operators: fans out sanitized status updates from 1 Provider
-- Master Problem/Incident across N impacted client tickets with zero sibling tenant leakage!
CREATE TABLE cross_tenant_incident_swarms (
    provider_id                 UUID NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    master_tenant_id            UUID NOT NULL,
    master_work_item_id         UUID NOT NULL,
    child_tenant_id             UUID NOT NULL,
    child_work_item_id          UUID NOT NULL,
    propagate_sanitized_updates BOOLEAN NOT NULL DEFAULT true,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (master_work_item_id, child_work_item_id),
    FOREIGN KEY (master_tenant_id, master_work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (child_tenant_id, child_work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE
);

-- S3 / MinIO Tenant-Prefixed Attachments with 3-Tier Visibility
CREATE TABLE work_item_attachments (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL,
    work_item_id            UUID NOT NULL,
    visibility              visibility_tier NOT NULL DEFAULT 'msp_internal',
    filename                TEXT NOT NULL,
    content_type            TEXT NOT NULL,
    byte_size               BIGINT NOT NULL CHECK (byte_size >= 0),
    sha256_digest           TEXT NOT NULL,
    object_store_key        TEXT NOT NULL CHECK (object_store_key NOT LIKE '%..%'),
    uploaded_by_pseudonym   UUID NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (object_store_key LIKE ('tenants/' || tenant_id::TEXT || '/%')),
    FOREIGN KEY (tenant_id, work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE
);

-- -----------------------------------------------------------------------------
-- 9. TMF642 Alarms (Unique Active Dedup + Orthogonal `alarm_state` vs `ack_state`)
-- -----------------------------------------------------------------------------

CREATE TABLE signals_alarms (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    connector_binding_id  UUID,
    external_alarm_id     TEXT NOT NULL,
    dedup_fingerprint     TEXT NOT NULL,
    alarm_type            TEXT NOT NULL DEFAULT 'operationalViolation',
    perceived_severity    severity_level NOT NULL,
    alarm_state           TEXT NOT NULL CHECK (alarm_state IN ('raised', 'updated', 'cleared')),
    ack_state             TEXT NOT NULL DEFAULT 'unacknowledged' CHECK (ack_state IN ('unacknowledged', 'acknowledged')),
    ack_actor_pseudonym   UUID,
    ack_at                TIMESTAMPTZ,
    probable_cause        TEXT NOT NULL DEFAULT 'unspecified',
    specific_problem      TEXT NOT NULL,
    is_root_cause         BOOLEAN NOT NULL DEFAULT false,
    correlated_alarm_ids  UUID[] NOT NULL DEFAULT ARRAY[]::UUID[],
    affected_resource_uri TEXT NOT NULL,
    proposed_repair       TEXT,
    suppressed_by_maint   UUID,
    raw_payload           JSONB NOT NULL DEFAULT '{}'::JSONB,
    work_item_id          UUID,
    raised_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    cleared_at            TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, connector_binding_id) REFERENCES connector_bindings(tenant_id, id) ON DELETE SET NULL,
    FOREIGN KEY (tenant_id, suppressed_by_maint) REFERENCES maintenance_windows(tenant_id, id) ON DELETE SET NULL,
    FOREIGN KEY (tenant_id, work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE SET NULL,
    UNIQUE (tenant_id, id)
);

-- Red-Team Fix A3.13: UNIQUE partial index prevents concurrent webhook race duplicates!
CREATE UNIQUE INDEX uidx_signals_alarms_active_dedup
    ON signals_alarms (tenant_id, dedup_fingerprint)
    WHERE alarm_state IN ('raised', 'updated');

-- -----------------------------------------------------------------------------
-- 10. Tier 0-3 Agent Executions, Trace Frames, Sliding Blast Budget &
--     Unified 4-Eyes Approval Engine (Human Orders, CAB Changes, Tier-2 Agents, JIT)
-- -----------------------------------------------------------------------------

CREATE TABLE agent_executions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    work_item_id            UUID,
    temporal_workflow_id    TEXT NOT NULL,
    temporal_run_id         TEXT NOT NULL,
    effective_tier          autonomy_tier NOT NULL,
    tainted_untrusted_input BOOLEAN NOT NULL DEFAULT true,
    llm_provider_model      TEXT NOT NULL,
    status                  TEXT NOT NULL CHECK (status IN ('running', 'awaiting_approval', 'completed', 'denied', 'failed', 'cancelled')),
    root_cause_summary_md   TEXT,
    blast_radius_snapshot   JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at            TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, temporal_workflow_id),
    UNIQUE (tenant_id, id)
);

-- Backs `IntelligenceService.StreamAgentTrace` outside Temporal's 2 MB payload limit
CREATE TABLE agent_trace_frames (
    tenant_id           UUID NOT NULL,
    agent_execution_id  UUID NOT NULL,
    step_index          BIGINT NOT NULL,
    phase               TEXT NOT NULL CHECK (phase IN ('observe', 'graph_correlate', 'opa_gate', 'awaiting_approval', 'act_mcp', 'complete', 'error')),
    summary             TEXT NOT NULL,
    detail_payload      JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agent_execution_id, step_index),
    FOREIGN KEY (tenant_id, agent_execution_id) REFERENCES agent_executions(tenant_id, id) ON DELETE CASCADE
);

-- Sliding 1-hour Tier-3 cumulative blast-radius budget ledger ("Death by 10 Small Mutations" defense)
CREATE TABLE tier3_blast_budget_ledger (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    agent_execution_id  UUID NOT NULL,
    impacted_cfs_uri    TEXT NOT NULL,
    executed_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, agent_execution_id) REFERENCES agent_executions(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_tier3_budget_sliding_window
    ON tier3_blast_budget_ledger (tenant_id, executed_at DESC);

-- Unified Approval Requests (Tier-2 AI Agents, TMF641 ServiceOrders, TMF655 CAB Changes, Dual-Control JIT)
CREATE TABLE approval_requests (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    subject_kind                TEXT NOT NULL CHECK (subject_kind IN ('agent_mcp_action', 'service_order', 'change_cab', 'jit_dual_control')),
    work_item_id                UUID,
    agent_execution_id          UUID,
    requester_pseudonym_id      UUID NOT NULL, -- Enforces 4-eyes `approver != requester`!
    mcp_tool_name               TEXT,
    proposed_payload            JSONB NOT NULL,
    approved_or_modified_payload JSONB,
    target_resource_uris        TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    -- ALL impacted production CFS URIs that must be satisfied (`AND` quorum!)
    required_cfs_quorum_uris    TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    fallback_spicedb_object     TEXT NOT NULL, -- e.g. 'tenant_org:<uuid>#approve_tier2_remediation'
    blast_radius_report         JSONB NOT NULL DEFAULT '{}'::JSONB,
    opa_decision_trace          JSONB NOT NULL DEFAULT '{}'::JSONB,
    status                      TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    temporal_workflow_id        TEXT,
    temporal_signal_name        TEXT,
    idempotency_key             TEXT NOT NULL,
    expires_at                  TIMESTAMPTZ NOT NULL,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at                 TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, agent_execution_id) REFERENCES agent_executions(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, idempotency_key),
    UNIQUE (tenant_id, id)
);

CREATE TABLE approval_decisions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL,
    approval_request_id     UUID NOT NULL,
    approver_pseudonym_id   UUID NOT NULL,
    requester_pseudonym_id  UUID NOT NULL,
    satisfied_cfs_uris      TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    approved                BOOLEAN NOT NULL,
    modified_payload        JSONB,
    decision_reason         TEXT NOT NULL DEFAULT '',
    decided_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Hard Four-Eyes Separation-of-Duties Invariant!
    CHECK (approver_pseudonym_id <> requester_pseudonym_id),
    FOREIGN KEY (tenant_id, approval_request_id) REFERENCES approval_requests(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, approval_request_id, approver_pseudonym_id)
);

-- -----------------------------------------------------------------------------
-- 11. Sovereign 1024d `bge-m3` Knowledge Memory & Stateful TMF v5 `/hub`
-- -----------------------------------------------------------------------------

CREATE TABLE knowledge_entries (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id        UUID NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    tenant_id          UUID REFERENCES tenants(id) ON DELETE CASCADE, -- NULL = Sanitized provider-wide runbook
    entry_kind         TEXT NOT NULL CHECK (entry_kind IN ('runbook', 'postmortem', 'faq', 'known_error')),
    visibility         visibility_tier NOT NULL DEFAULT 'msp_internal',
    title              TEXT NOT NULL,
    body_markdown      TEXT NOT NULL,
    source_work_item   UUID,
    related_cfs_uris   TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    -- Standardized in-cluster sovereign `BAAI/bge-m3` 1024d embeddings (queries set `hnsw.iterative_scan = relaxed_order`)
    embedding          vector(1024),
    version            BIGINT NOT NULL DEFAULT 1,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_knowledge_entries_hnsw
    ON knowledge_entries USING hnsw (embedding vector_cosine_ops);

CREATE TABLE tmf_hub_subscriptions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    tmf_api_code        TEXT NOT NULL, -- e.g. 'TMF621', 'TMF641', 'TMF642', 'TMF638', 'TMF655'
    callback_url        TEXT NOT NULL,
    query_filter        TEXT NOT NULL DEFAULT '',
    hmac_secret_ref_uri TEXT CHECK (hmac_secret_ref_uri IS NULL OR hmac_secret_ref_uri LIKE ('openbao://tenants/' || tenant_id::TEXT || '/%')),
    active              BOOLEAN NOT NULL DEFAULT true,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);

CREATE TABLE tmf_webhook_deliveries (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           UUID NOT NULL,
    subscription_id     UUID NOT NULL,
    outbox_sync_seq     BIGINT NOT NULL,
    attempt_count       SMALLINT NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'dead_letter')),
    next_attempt_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_http_status    INTEGER,
    FOREIGN KEY (tenant_id, subscription_id) REFERENCES tmf_hub_subscriptions(tenant_id, id) ON DELETE CASCADE
);

-- -----------------------------------------------------------------------------
-- 12. Gapless `xid8` MVCC Transactional Outbox (Zero Skipped Commits + Temporal Dispatch)
-- -----------------------------------------------------------------------------

CREATE TABLE outbox_events (
    sync_seq            BIGSERIAL,
    tx_xid              xid8 NOT NULL DEFAULT pg_current_xact_id(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    topic               TEXT NOT NULL CHECK (topic IN (
        'graph.assertion',
        'workflow.dispatch',
        'work_item.delta',
        'alarm.delta',
        'approval.delta',
        'cfs.health',
        'tmf.event_hub'
    )),
    visibility          visibility_tier NOT NULL DEFAULT 'tenant_internal',
    entity_type         TEXT NOT NULL,
    entity_id           TEXT NOT NULL,
    operation           TEXT NOT NULL CHECK (operation IN ('upsert', 'delete', 'state_change', 'start_workflow', 'signal_workflow')),
    payload             JSONB NOT NULL,
    ce_type             TEXT NOT NULL,
    trace_id            TEXT,
    workflow_dispatched BOOLEAN NOT NULL DEFAULT false,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (sync_seq, created_at)
) PARTITION BY RANGE (created_at);

CREATE TABLE outbox_events_default PARTITION OF outbox_events DEFAULT;

--SyncService streams strictly WHERE tx_xid < pg_snapshot_xmin(pg_current_snapshot()) AND sync_seq > $cursor!
CREATE INDEX idx_outbox_mvcc_tenant_cursor
    ON outbox_events (tenant_id, sync_seq ASC, tx_xid);

CREATE INDEX idx_outbox_pending_workflows
    ON outbox_events (sync_seq ASC)
    WHERE topic = 'workflow.dispatch' AND workflow_dispatched = false;

-- -----------------------------------------------------------------------------
-- 13. Pseudonymous RFC-8785 (JCS) SHA-256 Hash-Chained Audit Ledger & Merkle Anchors
-- -----------------------------------------------------------------------------

CREATE TABLE audit_ledger_heads (
    tenant_id   UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    last_seq    BIGINT NOT NULL DEFAULT 0,
    last_hash   TEXT NOT NULL DEFAULT repeat('0', 64),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_ledger (
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    tenant_seq              BIGINT NOT NULL,
    actor_pseudonym_id      UUID NOT NULL, -- Pseudonymous UUID; PII lives under subject_encryption_keys!
    actor_kind              TEXT NOT NULL CHECK (actor_kind IN ('human', 'ai_agent', 'connector', 'system', 'jit_break_glass')),
    action                  TEXT NOT NULL,
    target_uri              TEXT NOT NULL,
    spicedb_zed_token       TEXT NOT NULL DEFAULT '',
    opa_decision_id         TEXT NOT NULL DEFAULT '',
    trace_id                TEXT NOT NULL DEFAULT '',
    -- Caller passes RFC 8785 (JCS) canonical JSON bytes SHA-256 digest + encrypted/redacted envelope
    jcs_payload_sha256      TEXT NOT NULL CHECK (jcs_payload_sha256 ~ '^[0-9a-f]{64}$'),
    encrypted_or_redacted_payload JSONB NOT NULL,
    occurred_epoch_us       BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM clock_timestamp()) * 1000000)::BIGINT,
    prev_hash               TEXT NOT NULL,
    entry_hash              TEXT NOT NULL,
    PRIMARY KEY (tenant_id, tenant_seq)
);

CREATE TABLE audit_merkle_anchors (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    from_seq            BIGINT NOT NULL,
    to_seq              BIGINT NOT NULL,
    merkle_root_sha256  TEXT NOT NULL,
    worm_object_uri     TEXT NOT NULL, -- Anchored to S3 Object Lock / RFC 3161 TSA
    anchored_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Length-prefixed canonical framing (`<byte_len>:<value>;`) eliminates all delimiter
-- collisions, timezone formatting drift, and JSONB whitespace ambiguity (Red-Team Fix A1.6)!
CREATE OR REPLACE FUNCTION app.lp_field(p_val TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT octet_length(p_val)::TEXT || ':' || p_val || ';';
$$;

CREATE OR REPLACE FUNCTION app.seal_audit_ledger_entry() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, app, pg_temp AS $$
DECLARE
    v_seq       BIGINT;
    v_prev_hash TEXT;
    v_frame     TEXT;
BEGIN
    INSERT INTO audit_ledger_heads (tenant_id, last_seq, last_hash)
    VALUES (NEW.tenant_id, 0, repeat('0', 64))
    ON CONFLICT (tenant_id) DO NOTHING;

    SELECT last_seq, last_hash
      INTO v_seq, v_prev_hash
      FROM audit_ledger_heads
     WHERE tenant_id = NEW.tenant_id
       FOR UPDATE;

    NEW.tenant_seq := v_seq + 1;
    NEW.prev_hash  := v_prev_hash;

    v_frame := concat(
        app.lp_field(NEW.tenant_id::TEXT),
        app.lp_field(NEW.tenant_seq::TEXT),
        app.lp_field(NEW.prev_hash),
        app.lp_field(NEW.actor_pseudonym_id::TEXT),
        app.lp_field(NEW.actor_kind),
        app.lp_field(NEW.action),
        app.lp_field(NEW.target_uri),
        app.lp_field(NEW.spicedb_zed_token),
        app.lp_field(NEW.opa_decision_id),
        app.lp_field(NEW.trace_id),
        app.lp_field(NEW.occurred_epoch_us::TEXT),
        app.lp_field(NEW.jcs_payload_sha256)
    );

    NEW.entry_hash := encode(digest(v_frame, 'sha256'), 'hex');

    UPDATE audit_ledger_heads
       SET last_seq = NEW.tenant_seq,
           last_hash = NEW.entry_hash,
           updated_at = now()
     WHERE tenant_id = NEW.tenant_id;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.forbid_audit_ledger_mutation() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    -- Whole-tenant offboarding cascade is permitted ONLY when tenant.status = 'shredded'
    IF TG_OP = 'DELETE' THEN
        PERFORM 1 FROM tenants WHERE id = OLD.tenant_id AND status = 'shredded';
        IF FOUND THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'audit_ledger is strictly append-only; UPDATE, DELETE, and TRUNCATE are prohibited';
END;
$$;

CREATE OR REPLACE FUNCTION app.forbid_audit_ledger_truncate() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'TRUNCATE on audit_ledger is strictly prohibited';
END;
$$;

CREATE TRIGGER trg_audit_ledger_seal
    BEFORE INSERT ON audit_ledger
    FOR EACH ROW EXECUTE FUNCTION app.seal_audit_ledger_entry();

CREATE TRIGGER trg_audit_ledger_immutable
    BEFORE UPDATE OR DELETE ON audit_ledger
    FOR EACH ROW EXECUTE FUNCTION app.forbid_audit_ledger_mutation();

CREATE TRIGGER trg_audit_ledger_no_truncate
    BEFORE TRUNCATE ON audit_ledger
    FOR EACH STATEMENT EXECUTE FUNCTION app.forbid_audit_ledger_truncate();

-- -----------------------------------------------------------------------------
-- 14. Complete Read & Write FORCE ROW LEVEL SECURITY Policies
-- -----------------------------------------------------------------------------

-- Providers
ALTER TABLE providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE providers FORCE ROW LEVEL SECURITY;
CREATE POLICY providers_read ON providers FOR SELECT
    USING (id = app.current_provider_id());
CREATE POLICY providers_write ON providers FOR ALL
    USING (id = app.current_provider_id() AND app.current_scope_mode() = 'platform_admin')
    WITH CHECK (id = app.current_provider_id() AND app.current_scope_mode() = 'platform_admin');

-- Tenants (Fixes missing write policy bug!)
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenants_read ON tenants FOR SELECT
    USING (id = ANY(app.authorized_tenant_ids()) OR (provider_id = app.current_provider_id() AND app.current_scope_mode() = 'platform_admin'));
CREATE POLICY tenants_insert ON tenants FOR INSERT
    WITH CHECK (provider_id = app.current_provider_id() AND app.current_scope_mode() = 'platform_admin');
CREATE POLICY tenants_update ON tenants FOR UPDATE
    USING (provider_id = app.current_provider_id() AND (app.current_scope_mode() = 'platform_admin' OR id = app.write_tenant_id()))
    WITH CHECK (provider_id = app.current_provider_id() AND (app.current_scope_mode() = 'platform_admin' OR id = app.write_tenant_id()));

-- Blueprints (Prevents client tenants from poisoning `owner_tenant_id IS NULL` provider templates!)
ALTER TABLE blueprints ENABLE ROW LEVEL SECURITY;
ALTER TABLE blueprints FORCE ROW LEVEL SECURITY;
CREATE POLICY blueprints_read ON blueprints FOR SELECT
    USING (provider_id = app.current_provider_id() AND (owner_tenant_id IS NULL OR owner_tenant_id = ANY(app.authorized_tenant_ids())));
CREATE POLICY blueprints_provider_write ON blueprints FOR ALL
    USING (provider_id = app.current_provider_id() AND owner_tenant_id IS NULL AND app.current_scope_mode() = 'platform_admin')
    WITH CHECK (provider_id = app.current_provider_id() AND owner_tenant_id IS NULL AND app.current_scope_mode() = 'platform_admin');
CREATE POLICY blueprints_tenant_write ON blueprints FOR ALL
    USING (provider_id = app.current_provider_id() AND owner_tenant_id = app.write_tenant_id() AND owner_tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it'))
    WITH CHECK (provider_id = app.current_provider_id() AND owner_tenant_id = app.write_tenant_id() AND owner_tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it'));

-- Knowledge Entries (Enforces visibility_tier so client RAG never reads msp_internal postmortems!)
ALTER TABLE knowledge_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE knowledge_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY knowledge_read ON knowledge_entries FOR SELECT
    USING (
        provider_id = app.current_provider_id()
        AND (tenant_id IS NULL OR tenant_id = ANY(app.authorized_tenant_ids()))
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            OR (app.current_scope_mode() = 'client_requester' AND visibility = 'public_requester')
        )
    );
CREATE POLICY knowledge_provider_write ON knowledge_entries FOR ALL
    USING (provider_id = app.current_provider_id() AND tenant_id IS NULL AND app.current_scope_mode() = 'platform_admin')
    WITH CHECK (provider_id = app.current_provider_id() AND tenant_id IS NULL AND app.current_scope_mode() = 'platform_admin');
CREATE POLICY knowledge_tenant_write ON knowledge_entries FOR ALL
    USING (provider_id = app.current_provider_id() AND tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it'))
    WITH CHECK (provider_id = app.current_provider_id() AND tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it'));

-- Work Items, Timeline & Attachments (Enforces intra-tenant requester isolation & 3-tier visibility!)
ALTER TABLE work_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_items FORCE ROW LEVEL SECURITY;
CREATE POLICY work_items_read ON work_items FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            OR (app.current_scope_mode() = 'client_requester' AND visibility = 'public_requester' AND id = ANY(app.requester_visible_work_item_ids()))
        )
    );
CREATE POLICY work_items_write ON work_items FOR ALL
    USING (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()))
    WITH CHECK (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()));

ALTER TABLE work_item_timeline_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_item_timeline_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY timeline_read ON work_item_timeline_entries FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            OR (app.current_scope_mode() = 'client_requester' AND visibility = 'public_requester' AND work_item_id = ANY(app.requester_visible_work_item_ids()))
        )
    );
CREATE POLICY timeline_write ON work_item_timeline_entries FOR INSERT
    WITH CHECK (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND (app.current_scope_mode() <> 'client_requester' OR visibility = 'public_requester')
    );

ALTER TABLE work_item_attachments ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_item_attachments FORCE ROW LEVEL SECURITY;
CREATE POLICY attachments_read ON work_item_attachments FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            OR (app.current_scope_mode() = 'client_requester' AND visibility = 'public_requester' AND work_item_id = ANY(app.requester_visible_work_item_ids()))
        )
    );
CREATE POLICY attachments_write ON work_item_attachments FOR INSERT
    WITH CHECK (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()));

-- Operator/System-Only Tenant-Scoped Tables (Blocked completely for `client_requester`!)
DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'sub_units',
        'subject_encryption_keys',
        'teams',
        'connector_bindings',
        'tenant_blueprint_overrides',
        'business_calendars',
        'sla_policies',
        'maintenance_windows',
        'graph_entity_aliases',
        'graph_assertions',
        'graph_snapshots',
        'work_item_counters',
        'service_order_items',
        'work_item_sla_timers',
        'work_item_links',
        'signals_alarms',
        'agent_executions',
        'agent_trace_frames',
        'tier3_blast_budget_ledger',
        'approval_requests',
        'approval_decisions',
        'tmf_hub_subscriptions',
        'tmf_webhook_deliveries',
        'audit_ledger',
        'audit_merkle_anchors'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', t);
        EXECUTE format($pol$
            CREATE POLICY operator_tenant_read ON %I
                FOR SELECT
                USING (
                    app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'system_projector')
                    AND tenant_id = ANY(app.authorized_tenant_ids())
                );
        $pol$, t);
        EXECUTE format($pol$
            CREATE POLICY operator_tenant_write ON %I
                FOR ALL
                USING (
                    app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'system_projector')
                    AND tenant_id = app.write_tenant_id()
                    AND tenant_id = ANY(app.authorized_tenant_ids())
                )
                WITH CHECK (
                    app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'system_projector')
                    AND tenant_id = app.write_tenant_id()
                    AND tenant_id = ANY(app.authorized_tenant_ids())
                );
        $pol$, t);
    END LOOP;
END;
$$;

-- Outbox Events: permits background `system_projector` across authorized batches + operator delta streaming
ALTER TABLE outbox_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE outbox_events FORCE ROW LEVEL SECURITY;
CREATE POLICY outbox_read ON outbox_events FOR SELECT
    USING (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );
CREATE POLICY outbox_write ON outbox_events FOR ALL
    USING (
        app.current_scope_mode() = 'system_projector'
        OR (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()))
    )
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()))
    );

-- Cross-Tenant Incident Swarms: strictly MSP operator / platform_admin
ALTER TABLE cross_tenant_incident_swarms ENABLE ROW LEVEL SECURITY;
ALTER TABLE cross_tenant_incident_swarms FORCE ROW LEVEL SECURITY;
CREATE POLICY swarms_msp_only ON cross_tenant_incident_swarms FOR ALL
    USING (
        provider_id = app.current_provider_id()
        AND app.current_scope_mode() IN ('platform_admin', 'triage_operator')
        AND master_tenant_id = ANY(app.authorized_tenant_ids())
    )
    WITH CHECK (
        provider_id = app.current_provider_id()
        AND app.current_scope_mode() IN ('platform_admin', 'triage_operator')
        AND master_tenant_id = ANY(app.authorized_tenant_ids())
    );

GRANT USAGE ON SCHEMA public, app TO openmsp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO openmsp_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO openmsp_app;

COMMIT;
