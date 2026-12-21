-- =============================================================================
-- OpenMSP Canonical PostgreSQL 17 + pgvector Schema
-- Covers: Multi-Tenancy (Provider -> Tenant -> Sub-Unit), Row-Level Security,
--         2-Layer Blueprints, Temporal Graph Assertions, Transactional Outbox,
--         TMF642 Alarms, Unified Work Items (TMF621/641/655/656), TMF651 SLAs,
--         Tier 0-3 Agent Executions, pgvector Knowledge Memory, and
--         Immutable SHA-256 Hash-Chained Audit Ledger.
-- =============================================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

CREATE SCHEMA IF NOT EXISTS app;

-- -----------------------------------------------------------------------------
-- 1. RLS Session Context Helpers (Populated per-tx by Go Control Plane after
--    verifying Zitadel JWT + SpiceDB LookupResources @ ZedToken)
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

CREATE OR REPLACE FUNCTION app.current_actor_uri() RETURNS TEXT
LANGUAGE sql STABLE AS $$
    SELECT COALESCE(NULLIF(current_setting('app.current_actor_uri', true), ''), 'system:anonymous');
$$;

-- -----------------------------------------------------------------------------
-- 2. Bounded Multi-Tenant Hierarchy (TMF632 Party / Organization)
-- -----------------------------------------------------------------------------

CREATE TABLE providers (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug                TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    display_name        TEXT NOT NULL,
    zitadel_instance_id TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TYPE autonomy_tier AS ENUM (
    'disabled',
    'tier_0_observe',
    'tier_1_catalog_autopilot',
    'tier_2_supervised',
    'tier_3_autonomous'
);

CREATE TABLE tenants (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id           UUID NOT NULL REFERENCES providers(id) ON DELETE RESTRICT,
    slug                  TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    display_name          TEXT NOT NULL,
    status                TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'offboarded')),
    zitadel_org_id        TEXT UNIQUE,
    default_autonomy_tier autonomy_tier NOT NULL DEFAULT 'tier_2_supervised',
    llm_routing_policy    JSONB NOT NULL DEFAULT '{"allowed_providers":["local_vllm","openai","anthropic","gemini"],"pii_redaction":true}'::JSONB,
    white_label_config    JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider_id, slug)
);

CREATE TABLE sub_units (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    unit_kind   TEXT NOT NULL DEFAULT 'department' CHECK (unit_kind IN ('department', 'site', 'subsidiary', 'environment')),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, slug)
);

-- -----------------------------------------------------------------------------
-- 3. Connector Bindings (OpenBao Lease Paths & Edge-Local VPC Secret Handles)
-- -----------------------------------------------------------------------------

CREATE TABLE connector_bindings (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    connector_type    TEXT NOT NULL, -- e.g. 'prometheus', 'argocd', 'github', 'opentofu', 'datadog', 'grafana_otel'
    name              TEXT NOT NULL,
    execution_plane   TEXT NOT NULL CHECK (execution_plane IN ('cloud_shared', 'private_edge')),
    edge_zone         TEXT,          -- Maps to Temporal task queue: tenant.<tenant_id>.edge.<edge_zone>
    -- Secret URI MUST be 'openbao://...' (cloud) or 'edge-secret://...' (stays inside client VPC); never raw secrets!
    secret_ref_uri    TEXT NOT NULL CHECK (secret_ref_uri ~ '^(openbao|edge-secret)://[a-zA-Z0-9._/-]+$'),
    config_payload    JSONB NOT NULL DEFAULT '{}'::JSONB,
    enabled           BOOLEAN NOT NULL DEFAULT true,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (execution_plane = 'cloud_shared' OR edge_zone IS NOT NULL),
    UNIQUE (tenant_id, connector_type, name)
);

-- -----------------------------------------------------------------------------
-- 4. 2-Layer Versioned Blueprints (TMF633 Catalog Specs & Custom Extensions)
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
    owner_tenant_id           UUID REFERENCES tenants(id) ON DELETE CASCADE, -- NULL = Provider-level shared template
    key                       TEXT NOT NULL,
    version                   INTEGER NOT NULL CHECK (version >= 1),
    kind                      blueprint_kind NOT NULL,
    title                     TEXT NOT NULL,
    description               TEXT NOT NULL DEFAULT '',
    -- JSON Schema Draft 2020-12 compiled deterministically from effect/Schema
    json_schema               JSONB NOT NULL,
    ui_form_layout            JSONB NOT NULL DEFAULT '{}'::JSONB,
    fulfillment_workflow_name TEXT,
    max_autonomy_tier         autonomy_tier NOT NULL DEFAULT 'tier_2_supervised',
    gitops_source_ref         TEXT, -- e.g. 'git://github.com/org/ops-blueprints#sha'
    status                    TEXT NOT NULL DEFAULT 'published' CHECK (status IN ('draft', 'published', 'deprecated')),
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider_id, owner_tenant_id, key, version)
);

CREATE TABLE tenant_blueprint_overrides (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    base_blueprint_id UUID NOT NULL REFERENCES blueprints(id) ON DELETE CASCADE,
    -- Bounded Layer-2 patch: enum restrictions, default values, SLA binding, autonomy cap
    schema_patch      JSONB NOT NULL DEFAULT '{}'::JSONB,
    autonomy_cap      autonomy_tier,
    enabled           BOOLEAN NOT NULL DEFAULT true,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, base_blueprint_id)
);

-- -----------------------------------------------------------------------------
-- 5. SLA Agreements & Policies (TMF651 Agreement / SLA)
-- -----------------------------------------------------------------------------

CREATE TABLE sla_policies (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                    TEXT NOT NULL,
    tier_code               TEXT NOT NULL CHECK (tier_code IN ('platinum', 'gold', 'silver', 'bronze')),
    response_target_secs    INTEGER NOT NULL CHECK (response_target_secs > 0),
    resolution_target_secs  INTEGER NOT NULL CHECK (resolution_target_secs > 0),
    business_hours_calendar TEXT NOT NULL DEFAULT '24x7',
    breach_escalation_spec  JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

-- -----------------------------------------------------------------------------
-- 6. Temporal Graph Assertion Log (TMF638 Service & TMF639 Resource Provenance)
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

CREATE TABLE graph_assertions (
    assertion_id      BIGSERIAL PRIMARY KEY,
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    assertion_kind    TEXT NOT NULL CHECK (assertion_kind IN ('node_upsert', 'node_retire', 'edge_upsert', 'edge_retire')),
    subject_layer     sid_entity_layer NOT NULL,
    subject_uri       TEXT NOT NULL, -- e.g. 'sid:resource:k8s:prod-eu:deployment/checkout'
    subject_subtype   TEXT NOT NULL, -- e.g. 'KubernetesDeployment', 'ArgoApplication', 'GitRepository'
    predicate         TEXT,          -- e.g. 'REALIZED_BY', 'DEPENDS_ON', 'MODIFIED', 'SUBSCRIBES_TO'
    object_layer      sid_entity_layer,
    object_uri        TEXT,
    attributes        JSONB NOT NULL DEFAULT '{}'::JSONB,
    source_connector  TEXT NOT NULL,
    source_binding_id UUID REFERENCES connector_bindings(id) ON DELETE SET NULL,
    confidence        NUMERIC(4,3) NOT NULL DEFAULT 1.000 CHECK (confidence BETWEEN 0 AND 1),
    ttl_seconds       INTEGER NOT NULL DEFAULT 3600 CHECK (ttl_seconds > 0),
    valid_from        TIMESTAMPTZ NOT NULL DEFAULT now(),
    valid_to          TIMESTAMPTZ,
    trace_id          TEXT,
    recorded_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_graph_assertions_tenant_subject ON graph_assertions (tenant_id, subject_uri, recorded_at DESC);
CREATE INDEX idx_graph_assertions_tenant_valid ON graph_assertions (tenant_id, valid_from DESC) WHERE valid_to IS NULL;

-- -----------------------------------------------------------------------------
-- 7. Unified Work Items (TMF621 TroubleTicket, TMF641 ServiceOrder,
--    TMF655 Change, TMF656 ServiceProblem) & TMF642 Normalized Alarms
-- -----------------------------------------------------------------------------

CREATE TYPE work_item_kind AS ENUM (
    'trouble_ticket',
    'service_order',
    'change',
    'problem'
);

CREATE TYPE severity_level AS ENUM ('critical', 'major', 'minor', 'warning', 'indeterminate');

CREATE TABLE work_items (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    sub_unit_id           UUID REFERENCES sub_units(id) ON DELETE SET NULL,
    kind                  work_item_kind NOT NULL,
    display_key           TEXT NOT NULL, -- e.g. 'INC-1042', 'ORD-883', 'CHG-219', 'PRB-044'
    title                 TEXT NOT NULL,
    description_md        TEXT NOT NULL DEFAULT '',
    lifecycle_state       TEXT NOT NULL, -- e.g. 'acknowledged', 'in_progress', 'pending_approval', 'resolved', 'closed'
    severity              severity_level NOT NULL DEFAULT 'minor',
    priority              SMALLINT NOT NULL DEFAULT 3 CHECK (priority BETWEEN 1 AND 5),
    requester_actor_uri   TEXT NOT NULL,
    assignee_actor_uri    TEXT,
    primary_resource_uri  TEXT,
    impacted_cfs_uris     TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    blueprint_id          UUID REFERENCES blueprints(id) ON DELETE SET NULL,
    custom_fields         JSONB NOT NULL DEFAULT '{}'::JSONB,
    sla_policy_id         UUID REFERENCES sla_policies(id) ON DELETE SET NULL,
    response_due_at       TIMESTAMPTZ,
    resolution_due_at     TIMESTAMPTZ,
    sla_breached          BOOLEAN NOT NULL DEFAULT false,
    temporal_workflow_id  TEXT,
    version               BIGINT NOT NULL DEFAULT 1,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at           TIMESTAMPTZ,
    UNIQUE (tenant_id, display_key)
);

CREATE INDEX idx_work_items_triage_queue
    ON work_items (tenant_id, kind, lifecycle_state, priority, updated_at DESC);
CREATE INDEX idx_work_items_cfs_gin
    ON work_items USING GIN (impacted_cfs_uris);

CREATE TABLE signals_alarms (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id             UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    connector_binding_id  UUID REFERENCES connector_bindings(id) ON DELETE SET NULL,
    external_alarm_id     TEXT NOT NULL,
    dedup_fingerprint     TEXT NOT NULL,
    alarm_type            TEXT NOT NULL DEFAULT 'operationalViolation',
    perceived_severity    severity_level NOT NULL,
    alarm_state           TEXT NOT NULL CHECK (alarm_state IN ('raised', 'updated', 'acknowledged', 'cleared')),
    affected_resource_uri TEXT NOT NULL,
    specific_problem      TEXT NOT NULL,
    proposed_repair       TEXT,
    raw_payload           JSONB NOT NULL DEFAULT '{}'::JSONB,
    work_item_id          UUID REFERENCES work_items(id) ON DELETE SET NULL,
    raised_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    cleared_at            TIMESTAMPTZ,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_signals_alarms_active_dedup
    ON signals_alarms (tenant_id, dedup_fingerprint)
    WHERE alarm_state IN ('raised', 'updated', 'acknowledged');

-- -----------------------------------------------------------------------------
-- 8. Tier 0-3 AI Agent Executions, Blast-Radius Snapshots & Tier-2 Approvals
-- -----------------------------------------------------------------------------

CREATE TABLE agent_executions (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id              UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    work_item_id           UUID REFERENCES work_items(id) ON DELETE CASCADE,
    temporal_workflow_id   TEXT NOT NULL UNIQUE,
    temporal_run_id        TEXT NOT NULL,
    effective_tier         autonomy_tier NOT NULL,
    llm_provider_model     TEXT NOT NULL,
    status                 TEXT NOT NULL CHECK (status IN ('running', 'awaiting_approval', 'completed', 'denied', 'failed')),
    root_cause_summary_md  TEXT,
    blast_radius_snapshot  JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at           TIMESTAMPTZ
);

CREATE TABLE agent_approval_requests (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id              UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    agent_execution_id     UUID NOT NULL REFERENCES agent_executions(id) ON DELETE CASCADE,
    work_item_id           UUID REFERENCES work_items(id) ON DELETE CASCADE,
    mcp_tool_name          TEXT NOT NULL,
    proposed_tool_input    JSONB NOT NULL,
    target_resource_uris   TEXT[] NOT NULL,
    blast_radius_report    JSONB NOT NULL,
    opa_decision_trace     JSONB NOT NULL,
    required_spicedb_perm  TEXT NOT NULL DEFAULT 'approve_remediation',
    status                 TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    decided_by_actor_uri   TEXT,
    decision_reason        TEXT,
    temporal_signal_name   TEXT NOT NULL,
    expires_at             TIMESTAMPTZ NOT NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at             TIMESTAMPTZ
);

-- -----------------------------------------------------------------------------
-- 9. Vector Knowledge Memory (pgvector Postmortems & Runbooks)
-- -----------------------------------------------------------------------------

CREATE TABLE knowledge_entries (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider_id        UUID NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
    tenant_id          UUID REFERENCES tenants(id) ON DELETE CASCADE, -- NULL = Provider-wide shared runbook
    entry_kind         TEXT NOT NULL CHECK (entry_kind IN ('runbook', 'postmortem', 'faq', 'known_error')),
    title              TEXT NOT NULL,
    body_markdown      TEXT NOT NULL,
    source_work_item   UUID REFERENCES work_items(id) ON DELETE SET NULL,
    related_cfs_uris   TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    embedding          vector(1536),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_knowledge_entries_hnsw
    ON knowledge_entries USING hnsw (embedding vector_cosine_ops);

-- -----------------------------------------------------------------------------
-- 10. Transactional Outbox (Drives Neo4j GraphProjector + TanStack DB Delta Sync
--     + TMF Open API v5 Event Hub CloudEvents)
-- -----------------------------------------------------------------------------

CREATE TABLE outbox_events (
    sync_seq            BIGSERIAL PRIMARY KEY,
    tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    topic               TEXT NOT NULL CHECK (topic IN ('graph.assertion', 'work_item.delta', 'alarm.delta', 'approval.delta', 'cfs.health', 'tmf.event_hub')),
    entity_type         TEXT NOT NULL,
    entity_id           TEXT NOT NULL,
    operation           TEXT NOT NULL CHECK (operation IN ('upsert', 'delete', 'state_change')),
    payload             JSONB NOT NULL,
    ce_type             TEXT NOT NULL, -- CloudEvents / TMF EventType e.g. 'org.tmforum.TroubleTicketStateChangeEvent.v5'
    trace_id            TEXT,
    graph_projected_at  TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_outbox_unprojected_graph
    ON outbox_events (sync_seq ASC)
    WHERE topic = 'graph.assertion' AND graph_projected_at IS NULL;

CREATE INDEX idx_outbox_tenant_sync_cursor
    ON outbox_events (tenant_id, sync_seq ASC);

-- -----------------------------------------------------------------------------
-- 11. Immutable SHA-256 Hash-Chained Audit Ledger (ADR 0006)
-- -----------------------------------------------------------------------------

CREATE TABLE audit_ledger (
    tenant_id          UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
    tenant_seq         BIGINT NOT NULL,
    actor_uri          TEXT NOT NULL,
    actor_kind         TEXT NOT NULL CHECK (actor_kind IN ('human', 'ai_agent', 'connector', 'system', 'jit_break_glass')),
    action             TEXT NOT NULL,
    target_uri         TEXT NOT NULL,
    spicedb_zed_token  TEXT,
    opa_decision_id    TEXT,
    trace_id           TEXT,
    canonical_payload  JSONB NOT NULL,
    occurred_at        TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    prev_hash          TEXT NOT NULL,
    entry_hash         TEXT NOT NULL,
    PRIMARY KEY (tenant_id, tenant_seq)
);

CREATE OR REPLACE FUNCTION app.seal_audit_ledger_entry() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
    v_last_seq  BIGINT;
    v_prev_hash TEXT;
    v_material  TEXT;
BEGIN
    -- Serialize per-tenant hash-chain appends safely via transaction-scoped advisory lock
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::TEXT, 20261221));

    SELECT tenant_seq, entry_hash
      INTO v_last_seq, v_prev_hash
      FROM audit_ledger
     WHERE tenant_id = NEW.tenant_id
     ORDER BY tenant_seq DESC
     LIMIT 1;

    NEW.tenant_seq := COALESCE(v_last_seq, 0) + 1;
    NEW.prev_hash  := COALESCE(v_prev_hash, repeat('0', 64));

    v_material := concat_ws('|',
        NEW.tenant_id::TEXT,
        NEW.tenant_seq::TEXT,
        NEW.prev_hash,
        NEW.actor_uri,
        NEW.actor_kind,
        NEW.action,
        NEW.target_uri,
        COALESCE(NEW.spicedb_zed_token, ''),
        COALESCE(NEW.opa_decision_id, ''),
        NEW.occurred_at::TEXT,
        NEW.canonical_payload::TEXT
    );

    NEW.entry_hash := encode(digest(v_material, 'sha256'), 'hex');
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.forbid_audit_ledger_mutation() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_ledger is strictly append-only; UPDATE and DELETE are prohibited';
END;
$$;

CREATE TRIGGER trg_audit_ledger_seal
    BEFORE INSERT ON audit_ledger
    FOR EACH ROW EXECUTE FUNCTION app.seal_audit_ledger_entry();

CREATE TRIGGER trg_audit_ledger_immutable
    BEFORE UPDATE OR DELETE ON audit_ledger
    FOR EACH ROW EXECUTE FUNCTION app.forbid_audit_ledger_mutation();

-- -----------------------------------------------------------------------------
-- 12. Enforce Row-Level Security (FORCE RLS) Across Every Tenant-Scoped Table
-- -----------------------------------------------------------------------------

DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'sub_units',
        'connector_bindings',
        'tenant_blueprint_overrides',
        'sla_policies',
        'graph_assertions',
        'work_items',
        'signals_alarms',
        'agent_executions',
        'agent_approval_requests',
        'outbox_events',
        'audit_ledger'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', t);
        EXECUTE format($pol$
            CREATE POLICY tenant_isolation_read ON %I
                FOR SELECT
                USING (tenant_id = ANY(app.authorized_tenant_ids()));
        $pol$, t);
        EXECUTE format($pol$
            CREATE POLICY tenant_isolation_write ON %I
                FOR ALL
                USING (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()))
                WITH CHECK (tenant_id = app.write_tenant_id() AND tenant_id = ANY(app.authorized_tenant_ids()));
        $pol$, t);
    END LOOP;
END;
$$;

-- Tenants, Blueprints, and Knowledge Entries support Provider-shared templates + Tenant-scoped rows
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenants_read_policy ON tenants
    FOR SELECT USING (id = ANY(app.authorized_tenant_ids()));

ALTER TABLE blueprints ENABLE ROW LEVEL SECURITY;
ALTER TABLE blueprints FORCE ROW LEVEL SECURITY;
CREATE POLICY blueprints_read_policy ON blueprints
    FOR SELECT USING (
        provider_id = app.current_provider_id()
        AND (owner_tenant_id IS NULL OR owner_tenant_id = ANY(app.authorized_tenant_ids()))
    );

ALTER TABLE knowledge_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE knowledge_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY knowledge_read_policy ON knowledge_entries
    FOR SELECT USING (
        provider_id = app.current_provider_id()
        AND (tenant_id IS NULL OR tenant_id = ANY(app.authorized_tenant_ids()))
    );

COMMIT;
