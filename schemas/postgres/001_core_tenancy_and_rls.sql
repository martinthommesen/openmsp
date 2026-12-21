-- =============================================================================
-- OpenMSP Hardened Canonical PostgreSQL 17 + pgvector Schema (v0.3)
-- Round-2 Zero-Trust Audit Hardening:
--   - Zero `FOR ALL` + `FOR SELECT` RLS OR-collisions: explicit per-command
--     SELECT / INSERT / UPDATE / DELETE policies across 7 least-privilege scopes
--   - PostgreSQL Logical Replication (`PUBLICATION openmsp_wal_pub`) feeding
--     NATS JetStream in true physical WAL commit-LSN order
--   - Strictly monotonic `autonomy_tier` (Tier 1 = 100% Supervised, Tier 2 =
--     Catalog Autopilot, Tier 3 = Bounded Autonomous)
--   - Blind `email_hmac_sha256` index + NIS2/DORA insider forensic erasure hold
--   - Dual CMDB freshness (`connector_heartbeat_ttl` vs `human_attested`) &
--     cross-tenant `object_tenant_id` root-infra-only SQL trigger fence
--   - `idempotency_records`, single-use `consumed_capability_tokens`, `party_roles`
--     (TMF669), 2-phase verified attachments, payload-hash-bound 4-eyes quorums,
--     and payload-bound + OpenBao-HMAC-ready RFC-8785 JCS `audit_ledger`.
-- =============================================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

CREATE SCHEMA IF NOT EXISTS app;

-- -----------------------------------------------------------------------------
-- 0. Non-Superuser Runtime Role (`NOBYPASSRLS`) & DR Store Epoch Metadata
-- -----------------------------------------------------------------------------

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openmsp_app') THEN
        CREATE ROLE openmsp_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END;
$$;

CREATE TABLE store_metadata (
    singleton_key               BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton_key = true),
    store_epoch_id              UUID NOT NULL DEFAULT gen_random_uuid(),
    compacted_graph_wal_lsn     PG_LSN NOT NULL DEFAULT '0/0',
    schema_version              TEXT NOT NULL DEFAULT '0.3.0',
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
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

-- Scope modes: 'platform_admin' | 'triage_operator' | 'client_it' | 'client_approver'
--            | 'client_requester' | 'compliance_auditor' | 'system_projector'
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

CREATE OR REPLACE FUNCTION app.requester_visible_work_item_ids() RETURNS UUID[]
LANGUAGE sql STABLE AS $$
    SELECT COALESCE(
        NULLIF(current_setting('app.requester_visible_work_item_ids', true), '')::UUID[],
        ARRAY[]::UUID[]
    );
$$;

-- -----------------------------------------------------------------------------
-- 2. Bounded Multi-Tenant Hierarchy & Monotonic Autonomy Ladder (TMF632)
-- -----------------------------------------------------------------------------

CREATE TYPE autonomy_tier AS ENUM (
    'disabled',
    'tier_0_observe',           -- Read-only enrichment, zero mutating proposals
    'tier_1_supervised',        -- 100% Human-Supervised Proposals (zero ALLOW_AUTO)
    'tier_2_catalog_autopilot', -- Untainted low-risk catalog auto-exec; supervised mutations
    'tier_3_autonomous'         -- Bounded end-to-end auto-remediation within sliding budget
);

CREATE TYPE visibility_tier AS ENUM (
    'msp_internal',
    'tenant_internal',
    'public_requester'
);

CREATE TABLE providers (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug                  TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    display_name          TEXT NOT NULL,
    zitadel_instance_id   TEXT,
    root_infra_tenant_id  UUID,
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
    openbao_transit_kek_name  TEXT NOT NULL,
    default_autonomy_tier     autonomy_tier NOT NULL DEFAULT 'tier_1_supervised',
    llm_routing_policy        JSONB NOT NULL DEFAULT '{"allowed_providers":["local_vllm"],"pii_redaction":true,"residency_region":"eu-north"}'::JSONB,
    autonomy_governance       JSONB NOT NULL DEFAULT '{
        "denied_mcp_tools": [],
        "protected_resource_uris": [],
        "tier2_max_impacted_cfs": 1,
        "tier3_max_impacted_cfs_per_call": 3,
        "tier3_hourly_cfs_blast_budget": 5,
        "min_auto_confidence": 0.85,
        "min_tier3_confidence": 0.92,
        "require_client_production_signoff": false,
        "require_jit_for_msp": false,
        "jit_approval_mode": "self_service_ticket_verified",
        "max_jit_duration_secs": 3600
    }'::JSONB,
    white_label_config        JSONB NOT NULL DEFAULT '{}'::JSONB,
    version                   BIGINT NOT NULL DEFAULT 1,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Red-Team Fix: Tie OpenBao KEK strictly to this tenant's immutable UUID
    CHECK (openbao_transit_kek_name = ('tenant-kek-' || id::TEXT)),
    UNIQUE (provider_id, slug),
    UNIQUE (provider_id, id)
);

ALTER TABLE providers
    ADD CONSTRAINT fk_providers_root_infra_tenant
    FOREIGN KEY (id, root_infra_tenant_id) REFERENCES tenants(provider_id, id)
    DEFERRABLE INITIALLY DEFERRED;

-- Enforces one-way terminal `'shredded'` lifecycle & blocks non-platform_admin privilege tampering
CREATE OR REPLACE FUNCTION app.guard_tenant_lifecycle() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status = 'shredded' THEN
        RAISE EXCEPTION 'shredded tenant state is terminal and cannot be modified';
    END IF;
    IF app.current_scope_mode() <> 'platform_admin' THEN
        IF NEW.status <> OLD.status
           OR NEW.is_provider_root_infra <> OLD.is_provider_root_infra
           OR NEW.zitadel_org_id IS DISTINCT FROM OLD.zitadel_org_id
           OR NEW.openbao_transit_kek_name <> OLD.openbao_transit_kek_name THEN
            RAISE EXCEPTION 'only platform_admin may modify tenant lifecycle or security anchors';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_guard_tenant_lifecycle
    BEFORE UPDATE ON tenants
    FOR EACH ROW EXECUTE FUNCTION app.guard_tenant_lifecycle();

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
-- 3. Envelope Crypto-Shredding, Blind Email Index, NIS2 Holds, Teams & TMF669 Roles
-- -----------------------------------------------------------------------------

CREATE TABLE subject_encryption_keys (
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    subject_pseudonym_id    UUID NOT NULL DEFAULT gen_random_uuid(),
    external_idp_subject    TEXT, -- Wiped to NULL on GDPR Art. 17 erasure
    email_hmac_sha256       TEXT, -- Tenant-peppered blind index for O(1) email/TMF632 lookup; wiped on erasure!
    is_external_guest       BOOLEAN NOT NULL DEFAULT false,
    erasure_hold_until      TIMESTAMPTZ, -- NIS2/DORA forensic hold window for privileged admins/operators
    wrapped_dek_ciphertext  TEXT, -- Wiped to NULL on GDPR Art. 17 erasure (shreds personal PII tokens!)
    encrypted_profile_jwe   TEXT,
    key_state               TEXT NOT NULL DEFAULT 'active' CHECK (key_state IN ('active', 'shredded')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    shredded_at             TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, subject_pseudonym_id),
    UNIQUE (tenant_id, external_idp_subject),
    UNIQUE (tenant_id, email_hmac_sha256)
);

CREATE TABLE teams (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    slug            TEXT NOT NULL,
    display_name    TEXT NOT NULL,
    paging_webhook  TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, slug),
    UNIQUE (tenant_id, id)
);

-- TMF669 PartyRole persistence synchronized 1:1 with SpiceDB tuples for ODA Canvas `secon`
CREATE TABLE party_roles (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    role_name               TEXT NOT NULL, -- e.g. 'OpenMSPPlatformAdmin', 'ClientAdmin', 'ServiceOwner'
    engaged_subject_id      UUID NOT NULL,
    spicedb_relation        TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'approved' CHECK (status IN ('approved', 'revoked')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, engaged_subject_id) REFERENCES subject_encryption_keys(tenant_id, subject_pseudonym_id) ON DELETE CASCADE,
    UNIQUE (tenant_id, id)
);

-- Transactional RPC Idempotency Ledger (24h-72h retention)
CREATE TABLE idempotency_records (
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_pseudonym_id  UUID NOT NULL,
    rpc_procedure       TEXT NOT NULL,
    idempotency_key     TEXT NOT NULL,
    request_sha256      TEXT NOT NULL,
    response_protobuf   BYTEA NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at          TIMESTAMPTZ NOT NULL DEFAULT (now() + INTERVAL '48 hours'),
    PRIMARY KEY (tenant_id, actor_pseudonym_id, rpc_procedure, idempotency_key)
);

-- Single-Use JTI Replay Ledger for Signed Action Capability Tokens
CREATE TABLE consumed_capability_tokens (
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    jti         UUID NOT NULL,
    consumed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, jti)
);

-- -----------------------------------------------------------------------------
-- 4. Connector Bindings (Strict Regex Preventing `..` and `%` Encoding Traversal)
-- -----------------------------------------------------------------------------

CREATE TABLE connector_bindings (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    connector_type    TEXT NOT NULL,
    name              TEXT NOT NULL,
    max_source_prio   SMALLINT NOT NULL DEFAULT 70 CHECK (max_source_prio BETWEEN 1 AND 100),
    execution_plane   TEXT NOT NULL CHECK (execution_plane IN ('cloud_shared', 'private_edge')),
    edge_zone         TEXT,
    secret_ref_uri    TEXT NOT NULL,
    inbound_hmac_ref  TEXT,
    config_payload    JSONB NOT NULL DEFAULT '{}'::JSONB,
    enabled           BOOLEAN NOT NULL DEFAULT true,
    version           BIGINT NOT NULL DEFAULT 1,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (secret_ref_uri NOT LIKE '%..%' AND secret_ref_uri NOT LIKE '%\%%'),
    CHECK (inbound_hmac_ref IS NULL OR (inbound_hmac_ref NOT LIKE '%..%' AND inbound_hmac_ref NOT LIKE '%\%%' AND inbound_hmac_ref LIKE ('openbao://tenants/' || tenant_id::TEXT || '/%'))),
    CHECK (
        (execution_plane = 'cloud_shared' AND secret_ref_uri LIKE ('openbao://tenants/' || tenant_id::TEXT || '/%'))
        OR
        (execution_plane = 'private_edge' AND edge_zone IS NOT NULL AND secret_ref_uri ~ '^edge-secret://[a-zA-Z0-9._-]+$')
    ),
    UNIQUE (tenant_id, connector_type, name),
    UNIQUE (tenant_id, id)
);

-- -----------------------------------------------------------------------------
-- 5. Key-Bound 2-Layer Versioned Blueprints + Typed CEL Rules (TMF633 / TMF634)
-- -----------------------------------------------------------------------------

CREATE TYPE blueprint_kind AS ENUM (
    'catalog_spec',
    'resource_spec',
    'work_item_extension',
    'graph_node_class',
    'runbook_workflow'
);

CREATE TABLE blueprints (
    id                        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id               UUID NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    owner_tenant_id           UUID,
    key                       TEXT NOT NULL CHECK (key ~ '^[a-z0-9][a-z0-9._-]{1,80}$'),
    major_version             INTEGER NOT NULL CHECK (major_version >= 1),
    minor_version             INTEGER NOT NULL CHECK (minor_version >= 0),
    kind                      blueprint_kind NOT NULL,
    title                     TEXT NOT NULL,
    description               TEXT NOT NULL DEFAULT '',
    json_schema               JSONB NOT NULL,
    ui_form_layout            JSONB NOT NULL DEFAULT '{}'::JSONB,
    -- Canonical keys: ui_visibility_expr, transition_guard_expr, team_routing_expr, priority_calc_expr
    cel_expressions           JSONB NOT NULL DEFAULT '{}'::JSONB,
    fulfillment_workflow_name TEXT,
    max_autonomy_tier         autonomy_tier NOT NULL DEFAULT 'tier_1_supervised',
    gitops_source_ref         TEXT,
    status                    TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('draft', 'published', 'deprecated')),
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (provider_id, owner_tenant_id) REFERENCES tenants(provider_id, id) ON DELETE CASCADE,
    UNIQUE NULLS NOT DISTINCT (provider_id, owner_tenant_id, key, major_version, minor_version)
);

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
    valid_from          TIMESTAMPTZ NOT NULL DEFAULT now(),
    valid_until         TIMESTAMPTZ,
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
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id            UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    title                TEXT NOT NULL,
    window_kind          TEXT NOT NULL CHECK (window_kind IN ('maintenance_suppress_alarms', 'change_freeze')),
    affected_sid_uris    TEXT[] NOT NULL,
    starts_at            TIMESTAMPTZ NOT NULL,
    ends_at              TIMESTAMPTZ NOT NULL,
    ical_rrule           TEXT,
    created_by_pseudonym UUID NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at),
    UNIQUE (tenant_id, title, starts_at),
    UNIQUE (tenant_id, id)
);

-- -----------------------------------------------------------------------------
-- 7. Dual-Freshness SID Graph Assertions, Cross-Tenant Root Fence & Snapshots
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
    alias_uri         TEXT NOT NULL,
    canonical_sid_uri TEXT NOT NULL,
    source_connector  TEXT NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, alias_uri)
);

CREATE TABLE graph_assertions (
    assertion_id        BIGSERIAL PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    assertion_kind      TEXT NOT NULL CHECK (assertion_kind IN ('node_upsert', 'node_retire', 'edge_upsert', 'edge_retire')),
    subject_layer       sid_entity_layer NOT NULL,
    subject_uri         TEXT NOT NULL,
    subject_subtype     TEXT NOT NULL,
    predicate           TEXT,
    object_tenant_id    UUID REFERENCES tenants(id) ON DELETE CASCADE,
    object_layer        sid_entity_layer,
    object_uri          TEXT,
    -- Inline PII tokenized as `{{pii:<subject_pseudonym_id>:<jwe>}}` before persistence
    attributes          JSONB NOT NULL DEFAULT '{}'::JSONB,
    source_connector    TEXT NOT NULL,
    source_priority     SMALLINT NOT NULL DEFAULT 70 CHECK (source_priority BETWEEN 1 AND 110), -- ManualOverride=110, IaC=100, GitOps=80, Cloud=70, OTel=40
    source_binding_id   UUID,
    confidence          NUMERIC(4,3) NOT NULL DEFAULT 1.000 CHECK (confidence BETWEEN 0 AND 1),
    -- Dual Freshness: short heartbeat TTL for discovered infra vs 90-day attestation window for business/manual nodes
    freshness_policy    TEXT NOT NULL DEFAULT 'connector_heartbeat_ttl' CHECK (freshness_policy IN ('connector_heartbeat_ttl', 'human_attested')),
    ttl_seconds         INTEGER NOT NULL DEFAULT 3600 CHECK (ttl_seconds > 0),
    valid_from          TIMESTAMPTZ NOT NULL DEFAULT now(),
    valid_to            TIMESTAMPTZ,
    trace_id            TEXT,
    recorded_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, source_binding_id) REFERENCES connector_bindings(tenant_id, id) ON DELETE SET NULL
);

CREATE INDEX idx_graph_assertions_tenant_subject ON graph_assertions (tenant_id, subject_uri, assertion_id DESC);

-- Red-Team Fix A1.6 / A3.14: Forbids sibling-client-to-sibling-client cross-tenant
-- graph poisoning! Cross-tenant edges may ONLY target the same provider's `root_infra_tenant_id`.
CREATE OR REPLACE FUNCTION app.enforce_cross_tenant_graph_edge() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_src_provider UUID;
    v_dst_provider UUID;
    v_root_infra   UUID;
BEGIN
    IF NEW.object_tenant_id IS NULL OR NEW.object_tenant_id = NEW.tenant_id THEN
        RETURN NEW;
    END IF;

    IF app.current_scope_mode() NOT IN ('platform_admin', 'triage_operator') THEN
        RAISE EXCEPTION 'only MSP operators may assert shared-infrastructure cross-tenant edges';
    END IF;

    SELECT t.provider_id, p.root_infra_tenant_id
      INTO v_src_provider, v_root_infra
      FROM tenants t
      JOIN providers p ON p.id = t.provider_id
     WHERE t.id = NEW.tenant_id;

    SELECT provider_id INTO v_dst_provider FROM tenants WHERE id = NEW.object_tenant_id;

    IF v_src_provider IS DISTINCT FROM v_dst_provider
       OR (NEW.tenant_id <> v_root_infra AND NEW.object_tenant_id <> v_root_infra) THEN
        RAISE EXCEPTION 'cross-tenant graph edges are restricted strictly to provider root_infra_tenant_id';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_enforce_cross_tenant_graph_edge
    BEFORE INSERT OR UPDATE ON graph_assertions
    FOR EACH ROW EXECUTE FUNCTION app.enforce_cross_tenant_graph_edge();

-- Authoritative single-entity TMF638/639 read store + cold-boot Neo4j snapshot
CREATE TABLE graph_snapshots (
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    entity_key_sha256       TEXT NOT NULL,
    sid_uri                 TEXT NOT NULL,
    is_edge                 BOOLEAN NOT NULL DEFAULT false,
    sid_layer               sid_entity_layer NOT NULL,
    subtype                 TEXT NOT NULL,
    require_client_prod_cosign BOOLEAN NOT NULL DEFAULT false,
    merged_state            JSONB NOT NULL,
    active_sources          JSONB NOT NULL,
    compacted_jetstream_seq BIGINT NOT NULL,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, entity_key_sha256)
);

CREATE INDEX idx_graph_snapshots_uri ON graph_snapshots (tenant_id, sid_uri) WHERE is_edge = false;

CREATE TABLE graph_projector_checkpoints (
    projector_id            TEXT PRIMARY KEY,
    store_epoch_id          UUID NOT NULL,
    last_jetstream_seq      BIGINT NOT NULL DEFAULT 0,
    healthy                 BOOLEAN NOT NULL DEFAULT true,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- -----------------------------------------------------------------------------
-- 8. Unified Work Items, TMF641 Items, 3-Tier Timeline, Swarming & Attachments
-- -----------------------------------------------------------------------------

CREATE TYPE work_item_kind AS ENUM (
    'trouble_ticket',
    'service_order',
    'change',
    'problem'
);

CREATE TYPE severity_level AS ENUM ('critical', 'major', 'minor', 'warning', 'indeterminate', 'cleared');

CREATE TABLE work_item_counters (
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind        work_item_kind NOT NULL,
    last_seq    BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, kind)
);

-- Red-Team Fix A3.1: SECURITY DEFINER allows `client_requester` to allocate INC/ORD keys safely!
CREATE OR REPLACE FUNCTION app.allocate_display_key(p_tenant_id UUID, p_kind work_item_kind) RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_seq    BIGINT;
    v_prefix TEXT;
BEGIN
    IF p_tenant_id IS DISTINCT FROM app.write_tenant_id() OR NOT (p_tenant_id = ANY(app.authorized_tenant_ids())) THEN
        RAISE EXCEPTION 'unauthorized tenant_id for display_key allocation';
    END IF;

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
    id                           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                    UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    sub_unit_id                  UUID,
    kind                         work_item_kind NOT NULL,
    display_key                  TEXT NOT NULL,
    title                        TEXT NOT NULL,
    description_tokenized_md     TEXT NOT NULL DEFAULT '',
    lifecycle_state              TEXT NOT NULL,
    status_change_reason         TEXT NOT NULL DEFAULT '',
    severity                     severity_level NOT NULL DEFAULT 'minor',
    priority                     SMALLINT NOT NULL DEFAULT 3 CHECK (priority BETWEEN 1 AND 5),
    visibility                   visibility_tier NOT NULL DEFAULT 'public_requester',
    requester_pseudonym_id       UUID NOT NULL,
    assigned_team_id             UUID,
    assignee_pseudonym_id        UUID,
    primary_resource_uri         TEXT,
    impacted_cfs_uris            TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    blueprint_id                 UUID REFERENCES blueprints(id) ON DELETE SET NULL,
    pinned_override_id           UUID,
    pinned_override_version      INTEGER,
    custom_fields                JSONB NOT NULL DEFAULT '{}'::JSONB,
    planned_start_at             TIMESTAMPTZ,
    planned_end_at               TIMESTAMPTZ,
    actual_start_at              TIMESTAMPTZ,
    actual_end_at                TIMESTAMPTZ,
    change_type                  TEXT CHECK (change_type IN ('standard', 'normal', 'emergency')),
    risk_level                   TEXT CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
    sla_policy_id                UUID,
    temporal_workflow_id         TEXT,
    version                      BIGINT NOT NULL DEFAULT 1,
    created_at                   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                   TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at                  TIMESTAMPTZ,
    closed_at                    TIMESTAMPTZ,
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

-- Prevents Tenant A from referencing Tenant B's private `owner_tenant_id` blueprint!
CREATE OR REPLACE FUNCTION app.verify_blueprint_tenant_scope() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_bp_provider UUID;
    v_bp_owner    UUID;
    v_t_provider  UUID;
BEGIN
    IF NEW.blueprint_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT provider_id, owner_tenant_id INTO v_bp_provider, v_bp_owner FROM blueprints WHERE id = NEW.blueprint_id;
    SELECT provider_id INTO v_t_provider FROM tenants WHERE id = NEW.tenant_id;
    IF v_bp_provider IS DISTINCT FROM v_t_provider OR (v_bp_owner IS NOT NULL AND v_bp_owner <> NEW.tenant_id) THEN
        RAISE EXCEPTION 'blueprint_id does not belong to caller provider or tenant';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_work_items_blueprint_scope
    BEFORE INSERT OR UPDATE ON work_items
    FOR EACH ROW EXECUTE FUNCTION app.verify_blueprint_tenant_scope();

-- Pre-JIT Open WorkItem Verification (Solves pre-JIT RLS catch-22 without leaking fields!)
CREATE OR REPLACE FUNCTION app.verify_open_work_item_for_jit(
    p_provider_id  UUID,
    p_tenant_id    UUID,
    p_work_item_id UUID
) RETURNS BOOLEAN
LANGUAGE sql SECURITY DEFINER STABLE SET search_path = pg_catalog, public, app AS $$
    SELECT EXISTS (
        SELECT 1
          FROM work_items w
          JOIN tenants t ON t.id = w.tenant_id
         WHERE t.provider_id = p_provider_id
           AND w.tenant_id = p_tenant_id
           AND w.id = p_work_item_id
           AND w.lifecycle_state NOT IN ('closed', 'cancelled', 'rejected', 'completed')
    );
$$;

CREATE TABLE service_order_items (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL,
    order_work_item_id      UUID NOT NULL,
    item_code               TEXT NOT NULL,
    order_action            TEXT NOT NULL CHECK (order_action IN ('add', 'modify', 'delete', 'noChange')),
    item_state              TEXT NOT NULL CHECK (item_state IN ('acknowledged', 'pending', 'held', 'inProgress', 'completed', 'failed', 'cancelled', 'assessingCancellation', 'pendingCancellation')),
    blueprint_id            UUID REFERENCES blueprints(id) ON DELETE SET NULL,
    target_cfs_uri          TEXT,
    service_characteristics JSONB NOT NULL DEFAULT '{}'::JSONB,
    relies_on_item_codes    TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    temporal_child_wf_id    TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, order_work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, order_work_item_id, item_code)
);

CREATE TRIGGER trg_order_items_blueprint_scope
    BEFORE INSERT OR UPDATE ON service_order_items
    FOR EACH ROW EXECUTE FUNCTION app.verify_blueprint_tenant_scope();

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

CREATE TABLE work_item_timeline_entries (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL,
    work_item_id            UUID NOT NULL,
    entry_type              TEXT NOT NULL CHECK (entry_type IN ('comment', 'state_transition', 'agent_diagnostic', 'swarm_broadcast', 'approval_event')),
    visibility              visibility_tier NOT NULL DEFAULT 'msp_internal',
    author_pseudonym_id     UUID NOT NULL,
    author_kind             TEXT NOT NULL CHECK (author_kind IN ('human', 'ai_agent', 'system')),
    from_lifecycle_state    TEXT,
    to_lifecycle_state      TEXT,
    status_change_reason    TEXT,
    body_tokenized_md       TEXT NOT NULL,
    email_message_id        TEXT,
    email_in_reply_to       TEXT,
    external_chat_thread_id TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, email_message_id)
);

CREATE INDEX idx_timeline_work_item ON work_item_timeline_entries (tenant_id, work_item_id, created_at ASC);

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

CREATE TABLE cross_tenant_incident_swarms (
    provider_id                 UUID NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    master_tenant_id            UUID NOT NULL,
    master_work_item_id         UUID NOT NULL,
    child_tenant_id             UUID NOT NULL,
    child_work_item_id          UUID NOT NULL,
    propagate_sanitized_updates BOOLEAN NOT NULL DEFAULT true,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (master_work_item_id, child_work_item_id),
    FOREIGN KEY (provider_id, master_tenant_id) REFERENCES tenants(provider_id, id) ON DELETE CASCADE,
    FOREIGN KEY (provider_id, child_tenant_id) REFERENCES tenants(provider_id, id) ON DELETE CASCADE,
    FOREIGN KEY (master_tenant_id, master_work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (child_tenant_id, child_work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE work_item_attachments (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL,
    work_item_id            UUID NOT NULL,
    visibility              visibility_tier NOT NULL DEFAULT 'msp_internal',
    upload_status           TEXT NOT NULL DEFAULT 'pending_upload' CHECK (upload_status IN ('pending_upload', 'verified', 'quarantined')),
    filename                TEXT NOT NULL,
    content_type            TEXT NOT NULL,
    byte_size               BIGINT NOT NULL CHECK (byte_size >= 0),
    sha256_digest           TEXT NOT NULL,
    object_store_key        TEXT NOT NULL CHECK (object_store_key NOT LIKE '%..%' AND object_store_key NOT LIKE '%\%%'),
    encrypted_by_subject_id UUID, -- When requester personal attachment, encrypted under their Subject DEK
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
    tokenized_payload     JSONB NOT NULL DEFAULT '{}'::JSONB,
    work_item_id          UUID,
    raised_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    cleared_at            TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, connector_binding_id) REFERENCES connector_bindings(tenant_id, id) ON DELETE SET NULL,
    FOREIGN KEY (tenant_id, suppressed_by_maint) REFERENCES maintenance_windows(tenant_id, id) ON DELETE SET NULL,
    FOREIGN KEY (tenant_id, work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE SET NULL,
    UNIQUE (tenant_id, id)
);

CREATE UNIQUE INDEX uidx_signals_alarms_active_dedup
    ON signals_alarms (tenant_id, dedup_fingerprint)
    WHERE alarm_state IN ('raised', 'updated');

-- -----------------------------------------------------------------------------
-- 10. Tier 0-3 Agent Executions, Sliding Blast Budget & Payload-Bound 4-Eyes Approvals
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
    root_cause_tokenized_md TEXT,
    blast_radius_snapshot   JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at            TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, temporal_workflow_id),
    UNIQUE (tenant_id, id)
);

CREATE TABLE agent_trace_frames (
    tenant_id               UUID NOT NULL,
    agent_execution_id      UUID NOT NULL,
    step_index              BIGINT NOT NULL,
    phase                   TEXT NOT NULL CHECK (phase IN ('observe', 'graph_correlate', 'opa_gate', 'awaiting_approval', 'act_mcp', 'complete', 'error')),
    summary                 TEXT NOT NULL,
    tokenized_detail_json   JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agent_execution_id, step_index),
    FOREIGN KEY (tenant_id, agent_execution_id) REFERENCES agent_executions(tenant_id, id) ON DELETE CASCADE
);

-- Charges `max(1, impacted_cfs_count)` units per mutation (blocks 0-CFS infinite loops!)
CREATE TABLE tier3_blast_budget_ledger (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    agent_execution_id  UUID NOT NULL,
    target_or_cfs_uri   TEXT NOT NULL,
    blast_units_charged SMALLINT NOT NULL DEFAULT 1 CHECK (blast_units_charged >= 1),
    executed_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, agent_execution_id) REFERENCES agent_executions(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_tier3_budget_sliding_window
    ON tier3_blast_budget_ledger (tenant_id, executed_at DESC);

CREATE TABLE approval_requests (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    subject_kind                TEXT NOT NULL CHECK (subject_kind IN ('agent_mcp_action', 'service_order', 'change_cab', 'jit_msp_peer', 'jit_customer_lockbox')),
    work_item_id                UUID,
    agent_execution_id          UUID,
    requester_pseudonym_id      UUID NOT NULL,
    mcp_tool_name               TEXT,
    current_payload             JSONB NOT NULL,
    current_payload_jcs_sha256  TEXT NOT NULL CHECK (current_payload_jcs_sha256 ~ '^[0-9a-f]{64}$'),
    target_resource_uris        TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    required_cfs_quorum_uris    TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    require_client_prod_cosign  BOOLEAN NOT NULL DEFAULT false,
    fallback_spicedb_object     TEXT NOT NULL,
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
    UNIQUE (tenant_id, id),
    -- Enables composite FK binding `requester_pseudonym_id` + `current_payload_jcs_sha256` on decisions!
    UNIQUE (tenant_id, id, requester_pseudonym_id, current_payload_jcs_sha256)
);

CREATE TABLE approval_decisions (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                   UUID NOT NULL,
    approval_request_id         UUID NOT NULL,
    approver_pseudonym_id       UUID NOT NULL,
    requester_pseudonym_id      UUID NOT NULL,
    approved_payload_jcs_sha256 TEXT NOT NULL,
    approver_is_client_role     BOOLEAN NOT NULL DEFAULT false,
    satisfied_cfs_uris          TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    approved                    BOOLEAN NOT NULL,
    decision_reason             TEXT NOT NULL DEFAULT '',
    decided_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Cryptographically & relationally enforces Four-Eyes AND payload-hash binding!
    CHECK (approver_pseudonym_id <> requester_pseudonym_id),
    FOREIGN KEY (tenant_id, approval_request_id, requester_pseudonym_id, approved_payload_jcs_sha256)
        REFERENCES approval_requests(tenant_id, id, requester_pseudonym_id, current_payload_jcs_sha256)
        ON DELETE CASCADE,
    UNIQUE (tenant_id, approval_request_id, approved_payload_jcs_sha256, approver_pseudonym_id)
);

-- -----------------------------------------------------------------------------
-- 11. Sovereign 1024d `bge-m3` Knowledge Memory & Stateful TMF v5 `/hub`
-- -----------------------------------------------------------------------------

CREATE TABLE knowledge_entries (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id             UUID NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    tenant_id               UUID,
    entry_kind              TEXT NOT NULL CHECK (entry_kind IN ('runbook', 'postmortem', 'faq', 'known_error')),
    visibility              visibility_tier NOT NULL DEFAULT 'msp_internal',
    title                   TEXT NOT NULL,
    body_tokenized_markdown TEXT NOT NULL,
    referenced_subjects     UUID[] NOT NULL DEFAULT ARRAY[]::UUID[], -- Triggers re-embedding on GDPR Art. 17 erasure
    source_work_item        UUID,
    related_cfs_uris        TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    embedding               vector(1024),
    version                 BIGINT NOT NULL DEFAULT 1,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (provider_id, tenant_id) REFERENCES tenants(provider_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, source_work_item) REFERENCES work_items(tenant_id, id) ON DELETE SET NULL
);

CREATE INDEX idx_knowledge_entries_hnsw
    ON knowledge_entries USING hnsw (embedding vector_cosine_ops);

CREATE TABLE tmf_hub_subscriptions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    tmf_api_code        TEXT NOT NULL,
    callback_url        TEXT NOT NULL,
    query_filter        TEXT NOT NULL DEFAULT '',
    hmac_secret_ref_uri TEXT CHECK (
        hmac_secret_ref_uri IS NULL OR (
            hmac_secret_ref_uri NOT LIKE '%..%'
            AND hmac_secret_ref_uri NOT LIKE '%\%%'
            AND hmac_secret_ref_uri LIKE ('openbao://tenants/' || tenant_id::TEXT || '/%')
        )
    ),
    active              BOOLEAN NOT NULL DEFAULT true,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);

CREATE TABLE tmf_webhook_deliveries (
    id                  BIGSERIAL PRIMARY KEY,
    tenant_id           UUID NOT NULL,
    subscription_id     UUID NOT NULL,
    jetstream_seq       BIGINT NOT NULL,
    attempt_count       SMALLINT NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'dead_letter')),
    next_attempt_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_http_status    INTEGER,
    FOREIGN KEY (tenant_id, subscription_id) REFERENCES tmf_hub_subscriptions(tenant_id, id) ON DELETE CASCADE
);

-- -----------------------------------------------------------------------------
-- 12. PostgreSQL Logical WAL -> NATS JetStream Relay Table & Publication
--     (True physical WAL commit-LSN ordering; zero `xid8`/`BIGSERIAL` skips!)
-- -----------------------------------------------------------------------------

CREATE TABLE wal_relay_events (
    event_id            UUID NOT NULL DEFAULT gen_random_uuid(),
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    nats_subject        TEXT NOT NULL, -- e.g. 'openmsp.<tenant_id>.work_items'
    visibility          visibility_tier NOT NULL DEFAULT 'tenant_internal',
    previous_visibility visibility_tier,
    entity_type         TEXT NOT NULL,
    entity_id           TEXT NOT NULL,
    entity_version      BIGINT NOT NULL DEFAULT 1,
    operation           TEXT NOT NULL CHECK (operation IN ('upsert', 'delete', 'state_change', 'start_workflow', 'signal_workflow')),
    tokenized_payload   JSONB NOT NULL,
    ce_type             TEXT NOT NULL,
    trace_id            TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (event_id, created_at)
) PARTITION BY RANGE (created_at);

-- Pre-created rolling partition (never a catch-all DEFAULT trap!)
CREATE TABLE wal_relay_events_boot PARTITION OF wal_relay_events
    FOR VALUES FROM ('2026-01-01 00:00:00+00') TO ('2028-01-01 00:00:00+00');

ALTER TABLE wal_relay_events REPLICA IDENTITY FULL;
CREATE PUBLICATION openmsp_wal_pub FOR TABLE wal_relay_events;

-- -----------------------------------------------------------------------------
-- 13. Payload-Bound, OpenBao-HMAC-Signed RFC-8785 (JCS) Audit Ledger & WORM Anchors
-- -----------------------------------------------------------------------------

CREATE TABLE audit_ledger_heads (
    tenant_id   UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    last_seq    BIGINT NOT NULL DEFAULT 0,
    last_hash   TEXT NOT NULL DEFAULT repeat('0', 64),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_ledger (
    tenant_id                     UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    tenant_seq                    BIGINT NOT NULL,
    actor_pseudonym_id            UUID NOT NULL,
    actor_kind                    TEXT NOT NULL CHECK (actor_kind IN ('human', 'ai_agent', 'connector', 'system', 'jit_break_glass')),
    action                        TEXT NOT NULL,
    target_uri                    TEXT NOT NULL,
    spicedb_zed_token             TEXT NOT NULL DEFAULT '',
    opa_decision_id               TEXT NOT NULL DEFAULT '',
    trace_id                      TEXT NOT NULL DEFAULT '',
    jcs_payload_sha256            TEXT NOT NULL CHECK (jcs_payload_sha256 ~ '^[0-9a-f]{64}$'),
    stored_payload_sha256         TEXT NOT NULL,
    -- Technical forensic diffs encrypted under Tenant Transit KEK (NIS2-safe across subject erasure!)
    tenant_kek_forensic_envelope  JSONB NOT NULL,
    openbao_transit_hmac          TEXT NOT NULL DEFAULT '',
    occurred_epoch_us             BIGINT NOT NULL,
    prev_hash                     TEXT NOT NULL,
    entry_hash                    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, tenant_seq)
);

CREATE TABLE audit_merkle_anchors (
    id                      BIGSERIAL PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    from_seq                BIGINT NOT NULL,
    to_seq                  BIGINT NOT NULL,
    merkle_root_sha256      TEXT NOT NULL,
    openbao_transit_sig     TEXT NOT NULL,
    worm_object_uri         TEXT NOT NULL,
    anchored_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION app.lp_field(p_val TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT octet_length(p_val)::TEXT || ':' || p_val || ';';
$$;

CREATE OR REPLACE FUNCTION app.seal_audit_ledger_entry() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_seq       BIGINT;
    v_prev_hash TEXT;
    v_frame     TEXT;
BEGIN
    IF app.current_scope_mode() <> 'system_projector' THEN
        IF NEW.actor_pseudonym_id IS DISTINCT FROM app.require_actor_pseudonym() THEN
            RAISE EXCEPTION 'audit_ledger actor_pseudonym_id must match authenticated session actor';
        END IF;
    END IF;

    -- Overwrite timestamp & hash actual stored JSONB text to prevent unbound payload substitution!
    NEW.occurred_epoch_us     := (EXTRACT(EPOCH FROM clock_timestamp()) * 1000000)::BIGINT;
    NEW.stored_payload_sha256 := encode(digest(NEW.tenant_kek_forensic_envelope::TEXT, 'sha256'), 'hex');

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
        app.lp_field(NEW.jcs_payload_sha256),
        app.lp_field(NEW.stored_payload_sha256),
        app.lp_field(NEW.openbao_transit_hmac)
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

CREATE OR REPLACE FUNCTION app.forbid_append_only_mutation() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
BEGIN
    IF TG_OP = 'DELETE' AND app.current_scope_mode() = 'platform_admin' THEN
        PERFORM 1 FROM tenants WHERE id = OLD.tenant_id AND status = 'shredded';
        IF FOUND THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION '% is strictly append-only; UPDATE and non-shredded DELETE are prohibited', TG_TABLE_NAME;
END;
$$;

CREATE OR REPLACE FUNCTION app.forbid_table_truncate() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'TRUNCATE on % is strictly prohibited', TG_TABLE_NAME;
END;
$$;

CREATE TRIGGER trg_audit_ledger_seal
    BEFORE INSERT ON audit_ledger
    FOR EACH ROW EXECUTE FUNCTION app.seal_audit_ledger_entry();

CREATE TRIGGER trg_audit_ledger_immutable
    BEFORE UPDATE OR DELETE ON audit_ledger
    FOR EACH ROW EXECUTE FUNCTION app.forbid_append_only_mutation();

CREATE TRIGGER trg_audit_ledger_no_truncate
    BEFORE TRUNCATE ON audit_ledger
    FOR EACH STATEMENT EXECUTE FUNCTION app.forbid_table_truncate();

CREATE TRIGGER trg_merkle_anchors_immutable
    BEFORE UPDATE OR DELETE ON audit_merkle_anchors
    FOR EACH ROW EXECUTE FUNCTION app.forbid_append_only_mutation();

CREATE TRIGGER trg_merkle_anchors_no_truncate
    BEFORE TRUNCATE ON audit_merkle_anchors
    FOR EACH STATEMENT EXECUTE FUNCTION app.forbid_table_truncate();

-- -----------------------------------------------------------------------------
-- 14. Per-Command (`SELECT` / `INSERT` / `UPDATE` / `DELETE`) FORCE RLS Policies
--     (ZERO `FOR ALL` + `FOR SELECT` OR-Collisions!)
-- -----------------------------------------------------------------------------

-- System Metadata & Internal Heads
ALTER TABLE store_metadata ENABLE ROW LEVEL SECURITY;
ALTER TABLE store_metadata FORCE ROW LEVEL SECURITY;
CREATE POLICY store_meta_select ON store_metadata FOR SELECT USING (true);
CREATE POLICY store_meta_update ON store_metadata FOR UPDATE
    USING (app.current_scope_mode() IN ('platform_admin', 'system_projector'))
    WITH CHECK (app.current_scope_mode() IN ('platform_admin', 'system_projector'));

ALTER TABLE graph_projector_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE graph_projector_checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY proj_ckpt_select ON graph_projector_checkpoints FOR SELECT
    USING (app.current_scope_mode() IN ('platform_admin', 'system_projector', 'triage_operator'));
CREATE POLICY proj_ckpt_insert ON graph_projector_checkpoints FOR INSERT
    WITH CHECK (app.current_scope_mode() IN ('platform_admin', 'system_projector'));
CREATE POLICY proj_ckpt_update ON graph_projector_checkpoints FOR UPDATE
    USING (app.current_scope_mode() IN ('platform_admin', 'system_projector'))
    WITH CHECK (app.current_scope_mode() IN ('platform_admin', 'system_projector'));

ALTER TABLE audit_ledger_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_ledger_heads FORCE ROW LEVEL SECURITY;

-- Providers & Tenants
ALTER TABLE providers ENABLE ROW LEVEL SECURITY;
ALTER TABLE providers FORCE ROW LEVEL SECURITY;
CREATE POLICY providers_select ON providers FOR SELECT USING (id = app.current_provider_id());
CREATE POLICY providers_insert ON providers FOR INSERT WITH CHECK (id = app.current_provider_id() AND app.current_scope_mode() = 'platform_admin');
CREATE POLICY providers_update ON providers FOR UPDATE
    USING (id = app.current_provider_id() AND app.current_scope_mode() = 'platform_admin')
    WITH CHECK (id = app.current_provider_id() AND app.current_scope_mode() = 'platform_admin');

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenants_select ON tenants FOR SELECT
    USING (id = ANY(app.authorized_tenant_ids()) OR (provider_id = app.current_provider_id() AND app.current_scope_mode() IN ('platform_admin', 'compliance_auditor', 'system_projector')));
CREATE POLICY tenants_insert ON tenants FOR INSERT
    WITH CHECK (provider_id = app.current_provider_id() AND app.current_scope_mode() = 'platform_admin');
CREATE POLICY tenants_update ON tenants FOR UPDATE
    USING (provider_id = app.current_provider_id() AND (app.current_scope_mode() = 'platform_admin' OR (app.current_scope_mode() = 'client_it' AND id = app.write_tenant_id() AND id = ANY(app.authorized_tenant_ids()))))
    WITH CHECK (provider_id = app.current_provider_id() AND (app.current_scope_mode() = 'platform_admin' OR (app.current_scope_mode() = 'client_it' AND id = app.write_tenant_id() AND id = ANY(app.authorized_tenant_ids()))));
CREATE POLICY tenants_delete ON tenants FOR DELETE
    USING (provider_id = app.current_provider_id() AND app.current_scope_mode() = 'platform_admin' AND status = 'shredded');

-- Blueprints (Layer-1 strictly MSP `platform_admin` / `triage_operator`; `client_it` uses Layer-2 overrides!)
ALTER TABLE blueprints ENABLE ROW LEVEL SECURITY;
ALTER TABLE blueprints FORCE ROW LEVEL SECURITY;
CREATE POLICY blueprints_select ON blueprints FOR SELECT
    USING (provider_id = app.current_provider_id() AND (owner_tenant_id IS NULL OR owner_tenant_id = ANY(app.authorized_tenant_ids())));
CREATE POLICY blueprints_insert ON blueprints FOR INSERT
    WITH CHECK (
        provider_id = app.current_provider_id()
        AND (
            (owner_tenant_id IS NULL AND app.current_scope_mode() = 'platform_admin')
            OR (owner_tenant_id = app.write_tenant_id() AND owner_tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator'))
        )
    );
CREATE POLICY blueprints_update ON blueprints FOR UPDATE
    USING (
        provider_id = app.current_provider_id()
        AND (
            (owner_tenant_id IS NULL AND app.current_scope_mode() = 'platform_admin')
            OR (owner_tenant_id = app.write_tenant_id() AND owner_tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator'))
        )
    )
    WITH CHECK (
        provider_id = app.current_provider_id()
        AND (
            (owner_tenant_id IS NULL AND app.current_scope_mode() = 'platform_admin')
            OR (owner_tenant_id = app.write_tenant_id() AND owner_tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator'))
        )
    );
CREATE POLICY blueprints_delete ON blueprints FOR DELETE
    USING (provider_id = app.current_provider_id() AND app.current_scope_mode() = 'platform_admin');

-- Knowledge Entries (Per-command visibility fence prevents `client_it` reading/poisoning `msp_internal`!)
ALTER TABLE knowledge_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE knowledge_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY knowledge_select ON knowledge_entries FOR SELECT
    USING (
        provider_id = app.current_provider_id()
        AND (tenant_id IS NULL OR tenant_id = ANY(app.authorized_tenant_ids()))
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            OR (app.current_scope_mode() IN ('client_requester', 'client_approver') AND visibility = 'public_requester')
        )
    );
CREATE POLICY knowledge_insert ON knowledge_entries FOR INSERT
    WITH CHECK (
        provider_id = app.current_provider_id()
        AND (
            (tenant_id IS NULL AND app.current_scope_mode() = 'platform_admin')
            OR (
                tenant_id = app.write_tenant_id()
                AND tenant_id = ANY(app.authorized_tenant_ids())
                AND (
                    app.current_scope_mode() IN ('platform_admin', 'triage_operator')
                    OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
                )
            )
        )
    );
CREATE POLICY knowledge_update ON knowledge_entries FOR UPDATE
    USING (
        provider_id = app.current_provider_id()
        AND tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
        )
    )
    WITH CHECK (
        provider_id = app.current_provider_id()
        AND tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
        )
    );
CREATE POLICY knowledge_delete ON knowledge_entries FOR DELETE
    USING (provider_id = app.current_provider_id() AND app.current_scope_mode() IN ('platform_admin', 'triage_operator'));

-- Work Items, Order Items, SLA Timers, Timeline & Attachments (Requester-Safe Per-Command RLS!)
ALTER TABLE work_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_items FORCE ROW LEVEL SECURITY;
CREATE POLICY work_items_select ON work_items FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            OR (app.current_scope_mode() IN ('client_requester', 'client_approver') AND visibility = 'public_requester' AND id = ANY(app.requester_visible_work_item_ids()))
        )
    );
CREATE POLICY work_items_insert ON work_items FOR INSERT
    WITH CHECK (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            OR (
                app.current_scope_mode() IN ('client_requester', 'client_approver')
                AND visibility = 'public_requester'
                AND requester_pseudonym_id = app.require_actor_pseudonym()
                AND assignee_pseudonym_id IS NULL
                AND lifecycle_state = 'acknowledged'
            )
        )
    );
CREATE POLICY work_items_update ON work_items FOR UPDATE
    USING (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
        )
    )
    WITH CHECK (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
        )
    );
CREATE POLICY work_items_delete ON work_items FOR DELETE
    USING (app.current_scope_mode() = 'platform_admin' AND tenant_id = ANY(app.authorized_tenant_ids()));

ALTER TABLE service_order_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_order_items FORCE ROW LEVEL SECURITY;
CREATE POLICY order_items_select ON service_order_items FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'system_projector')
            OR (app.current_scope_mode() IN ('client_requester', 'client_approver') AND order_work_item_id = ANY(app.requester_visible_work_item_ids()))
        )
    );
CREATE POLICY order_items_insert ON service_order_items FOR INSERT
    WITH CHECK (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'system_projector')
            OR (app.current_scope_mode() IN ('client_requester', 'client_approver') AND item_state = 'acknowledged')
        )
    );
CREATE POLICY order_items_update ON service_order_items FOR UPDATE
    USING (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'system_projector'))
    WITH CHECK (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'system_projector'));
CREATE POLICY order_items_delete ON service_order_items FOR DELETE
    USING (app.current_scope_mode() = 'platform_admin' AND tenant_id = ANY(app.authorized_tenant_ids()));

ALTER TABLE work_item_sla_timers ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_item_sla_timers FORCE ROW LEVEL SECURITY;
CREATE POLICY sla_timers_select ON work_item_sla_timers FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'system_projector')
            OR (app.current_scope_mode() IN ('client_requester', 'client_approver') AND work_item_id = ANY(app.requester_visible_work_item_ids()))
        )
    );
CREATE POLICY sla_timers_insert ON work_item_sla_timers FOR INSERT
    WITH CHECK (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()));
CREATE POLICY sla_timers_update ON work_item_sla_timers FOR UPDATE
    USING (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'system_projector'))
    WITH CHECK (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'system_projector'));
CREATE POLICY sla_timers_delete ON work_item_sla_timers FOR DELETE
    USING (app.current_scope_mode() = 'platform_admin' AND tenant_id = ANY(app.authorized_tenant_ids()));

ALTER TABLE work_item_timeline_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_item_timeline_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY timeline_select ON work_item_timeline_entries FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            OR (app.current_scope_mode() IN ('client_requester', 'client_approver') AND visibility = 'public_requester' AND work_item_id = ANY(app.requester_visible_work_item_ids()))
        )
    );
CREATE POLICY timeline_insert ON work_item_timeline_entries FOR INSERT
    WITH CHECK (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester') AND author_kind = 'human' AND author_pseudonym_id = app.require_actor_pseudonym())
            OR (
                app.current_scope_mode() IN ('client_requester', 'client_approver')
                AND work_item_id = ANY(app.requester_visible_work_item_ids())
                AND visibility = 'public_requester'
                AND entry_type = 'comment'
                AND author_kind = 'human'
                AND author_pseudonym_id = app.require_actor_pseudonym()
            )
        )
    );
CREATE POLICY timeline_delete ON work_item_timeline_entries FOR DELETE
    USING (app.current_scope_mode() = 'platform_admin' AND tenant_id = ANY(app.authorized_tenant_ids()));

ALTER TABLE work_item_attachments ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_item_attachments FORCE ROW LEVEL SECURITY;
CREATE POLICY attachments_select ON work_item_attachments FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            OR (app.current_scope_mode() IN ('client_requester', 'client_approver') AND visibility = 'public_requester' AND work_item_id = ANY(app.requester_visible_work_item_ids()))
        )
    );
CREATE POLICY attachments_insert ON work_item_attachments FOR INSERT
    WITH CHECK (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND uploaded_by_pseudonym = app.require_actor_pseudonym()
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            OR (app.current_scope_mode() IN ('client_requester', 'client_approver') AND work_item_id = ANY(app.requester_visible_work_item_ids()) AND visibility = 'public_requester')
        )
    );
CREATE POLICY attachments_update ON work_item_attachments FOR UPDATE
    USING (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector'))
    WITH CHECK (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()) AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector'));
CREATE POLICY attachments_delete ON work_item_attachments FOR DELETE
    USING (app.current_scope_mode() IN ('platform_admin', 'triage_operator') AND tenant_id = ANY(app.authorized_tenant_ids()));

-- MSP-Internal Only AI Trace Tables (`client_it` excluded so `msp_internal` traces never leak!)
DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['agent_executions', 'agent_trace_frames']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', t);
        EXECUTE format($p$
            CREATE POLICY msp_trace_select ON %I FOR SELECT
                USING (app.current_scope_mode() = 'system_projector' OR (app.current_scope_mode() IN ('platform_admin', 'triage_operator') AND tenant_id = ANY(app.authorized_tenant_ids())));
            CREATE POLICY msp_trace_insert ON %I FOR INSERT
                WITH CHECK (app.current_scope_mode() = 'system_projector' OR (app.current_scope_mode() IN ('platform_admin', 'triage_operator') AND tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids())));
            CREATE POLICY msp_trace_update ON %I FOR UPDATE
                USING (app.current_scope_mode() = 'system_projector' OR (app.current_scope_mode() IN ('platform_admin', 'triage_operator') AND tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids())))
                WITH CHECK (app.current_scope_mode() = 'system_projector' OR (app.current_scope_mode() IN ('platform_admin', 'triage_operator') AND tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids())));
            CREATE POLICY msp_trace_delete ON %I FOR DELETE
                USING (app.current_scope_mode() = 'platform_admin' AND tenant_id = ANY(app.authorized_tenant_ids()));
        $p$, t, t, t, t);
    END LOOP;
END;
$$;

-- Approvals (Accessible to `client_approver` as well; `approval_decisions` is strictly INSERT-only!)
ALTER TABLE approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY approvals_select ON approval_requests FOR SELECT
    USING (app.current_scope_mode() = 'system_projector' OR (app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver') AND tenant_id = ANY(app.authorized_tenant_ids())));
CREATE POLICY approvals_insert ON approval_requests FOR INSERT
    WITH CHECK (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()));
CREATE POLICY approvals_update ON approval_requests FOR UPDATE
    USING (app.current_scope_mode() = 'system_projector' OR (app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver') AND tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids())))
    WITH CHECK (app.current_scope_mode() = 'system_projector' OR (app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver') AND tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids())));
CREATE POLICY approvals_delete ON approval_requests FOR DELETE
    USING (app.current_scope_mode() = 'platform_admin' AND tenant_id = ANY(app.authorized_tenant_ids()));

ALTER TABLE approval_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_decisions FORCE ROW LEVEL SECURITY;
CREATE POLICY decisions_select ON approval_decisions FOR SELECT
    USING (app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'compliance_auditor') AND tenant_id = ANY(app.authorized_tenant_ids()));
CREATE POLICY decisions_insert ON approval_decisions FOR INSERT
    WITH CHECK (
        app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver')
        AND tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND approver_pseudonym_id = app.require_actor_pseudonym()
    );
CREATE POLICY decisions_delete ON approval_decisions FOR DELETE
    USING (app.current_scope_mode() = 'platform_admin' AND tenant_id = ANY(app.authorized_tenant_ids()));

-- Append-Only Security Ledgers (`tier3_blast_budget_ledger`, `consumed_capability_tokens`, `audit_ledger`, `audit_merkle_anchors`)
DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['tier3_blast_budget_ledger', 'consumed_capability_tokens']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', t);
        EXECUTE format($p$
            CREATE POLICY append_ledger_select ON %I FOR SELECT
                USING (app.current_scope_mode() = 'system_projector' OR (app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'compliance_auditor') AND tenant_id = ANY(app.authorized_tenant_ids())));
            CREATE POLICY append_ledger_insert ON %I FOR INSERT
                WITH CHECK (app.current_scope_mode() = 'system_projector' OR (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids())));
            CREATE POLICY append_ledger_delete ON %I FOR DELETE
                USING (app.current_scope_mode() = 'platform_admin' AND tenant_id = ANY(app.authorized_tenant_ids()));
        $p$, t, t, t);
    END LOOP;
END;
$$;

ALTER TABLE audit_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_ledger FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_select ON audit_ledger FOR SELECT
    USING (app.current_scope_mode() = 'system_projector' OR (app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'compliance_auditor') AND tenant_id = ANY(app.authorized_tenant_ids())));
CREATE POLICY audit_insert ON audit_ledger FOR INSERT
    WITH CHECK (app.current_scope_mode() = 'system_projector' OR (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids())));
CREATE POLICY audit_delete_shredded ON audit_ledger FOR DELETE
    USING (app.current_scope_mode() = 'platform_admin' AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = audit_ledger.tenant_id AND t.status = 'shredded'));

ALTER TABLE audit_merkle_anchors ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_merkle_anchors FORCE ROW LEVEL SECURITY;
CREATE POLICY merkle_select ON audit_merkle_anchors FOR SELECT
    USING (app.current_scope_mode() IN ('system_projector', 'compliance_auditor') OR (app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it') AND tenant_id = ANY(app.authorized_tenant_ids())));
CREATE POLICY merkle_insert ON audit_merkle_anchors FOR INSERT
    WITH CHECK (app.current_scope_mode() IN ('system_projector', 'platform_admin'));
CREATE POLICY merkle_delete_shredded ON audit_merkle_anchors FOR DELETE
    USING (app.current_scope_mode() = 'platform_admin' AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = audit_merkle_anchors.tenant_id AND t.status = 'shredded'));

-- WAL Relay Events & Partitions (Strict `INSERT`-only for callers; partition direct access denied!)
ALTER TABLE wal_relay_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE wal_relay_events FORCE ROW LEVEL SECURITY;
CREATE POLICY wal_relay_select ON wal_relay_events FOR SELECT
    USING (app.current_scope_mode() = 'system_projector');
CREATE POLICY wal_relay_insert ON wal_relay_events FOR INSERT
    WITH CHECK (app.current_scope_mode() = 'system_projector' OR (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids())));
CREATE POLICY wal_relay_delete ON wal_relay_events FOR DELETE
    USING (app.current_scope_mode() IN ('system_projector', 'platform_admin'));

ALTER TABLE wal_relay_events_boot ENABLE ROW LEVEL SECURITY;
ALTER TABLE wal_relay_events_boot FORCE ROW LEVEL SECURITY;

-- Standard Operator/Projector Tenant Tables (Explicit Per-Command Policies + `system_projector` global read!)
DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'sub_units',
        'subject_encryption_keys',
        'teams',
        'party_roles',
        'idempotency_records',
        'connector_bindings',
        'tenant_blueprint_overrides',
        'business_calendars',
        'sla_policies',
        'maintenance_windows',
        'graph_entity_aliases',
        'graph_assertions',
        'graph_snapshots',
        'work_item_counters',
        'work_item_links',
        'signals_alarms',
        'tmf_hub_subscriptions',
        'tmf_webhook_deliveries'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', t);
        EXECUTE format($p$
            CREATE POLICY std_op_select ON %I FOR SELECT
                USING (
                    app.current_scope_mode() = 'system_projector'
                    OR (
                        app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it')
                        AND tenant_id = ANY(app.authorized_tenant_ids())
                    )
                );
            CREATE POLICY std_op_insert ON %I FOR INSERT
                WITH CHECK (
                    app.current_scope_mode() = 'system_projector'
                    OR (
                        app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_requester', 'client_approver')
                        AND (%L = 'idempotency_records' OR app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it'))
                        AND tenant_id = app.write_tenant_id()
                        AND tenant_id = ANY(app.authorized_tenant_ids())
                    )
                );
            CREATE POLICY std_op_update ON %I FOR UPDATE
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
            CREATE POLICY std_op_delete ON %I FOR DELETE
                USING (
                    app.current_scope_mode() IN ('system_projector', 'platform_admin')
                    OR (
                        app.current_scope_mode() IN ('triage_operator', 'client_it')
                        AND tenant_id = app.write_tenant_id()
                        AND tenant_id = ANY(app.authorized_tenant_ids())
                    )
                );
        $p$, t, t, t, t, t);
    END LOOP;
END;
$$;

-- Cross-Tenant Incident Swarms: Requires BOTH `master_tenant_id` AND `child_tenant_id` in `authorized_tenant_ids()`!
ALTER TABLE cross_tenant_incident_swarms ENABLE ROW LEVEL SECURITY;
ALTER TABLE cross_tenant_incident_swarms FORCE ROW LEVEL SECURITY;
CREATE POLICY swarms_select ON cross_tenant_incident_swarms FOR SELECT
    USING (
        provider_id = app.current_provider_id()
        AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
        AND master_tenant_id = ANY(app.authorized_tenant_ids())
        AND child_tenant_id = ANY(app.authorized_tenant_ids())
    );
CREATE POLICY swarms_insert ON cross_tenant_incident_swarms FOR INSERT
    WITH CHECK (
        provider_id = app.current_provider_id()
        AND app.current_scope_mode() IN ('platform_admin', 'triage_operator')
        AND master_tenant_id = ANY(app.authorized_tenant_ids())
        AND child_tenant_id = ANY(app.authorized_tenant_ids())
    );
CREATE POLICY swarms_delete ON cross_tenant_incident_swarms FOR DELETE
    USING (
        provider_id = app.current_provider_id()
        AND app.current_scope_mode() IN ('platform_admin', 'triage_operator')
        AND master_tenant_id = ANY(app.authorized_tenant_ids())
        AND child_tenant_id = ANY(app.authorized_tenant_ids())
    );

-- Least-Privilege Grants (Explicitly revoke direct access to internal heads & partitions!)
GRANT USAGE ON SCHEMA public, app TO openmsp_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO openmsp_app;
REVOKE ALL ON TABLE audit_ledger_heads FROM openmsp_app;
REVOKE ALL ON TABLE wal_relay_events_boot FROM openmsp_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO openmsp_app;

COMMIT;
