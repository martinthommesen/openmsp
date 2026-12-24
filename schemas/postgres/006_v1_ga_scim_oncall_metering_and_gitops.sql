-- =============================================================================
-- OpenMSP Milestone 5 Migration (v1.0.0 Production GA):
--   1. Zero-Touch Zitadel OIDC Metadata on `providers`, GitOps Drift Lock & Single-Major Uniqueness on `blueprints`
--   2. Actor-Role RLS Helper, Team Paging Webhook Secret Refs, Approval Connector Binding Pinning & Edge Secret Schemes
--   3. Tenant-Scoped SCIM 2.0 Bearer Tokens, External Identity Links & Group-Role Mappings (`client_admin` RLS Fenced)
--   4. Durable On-Call Schedules, Time-Boxed Overrides, Escalation Policies & Visibility-Fenced Incident Pages
--   5. OpenBao-HMAC-Signed `TMF635` Canonical Monthly Tenant Usage & SLA Metering Statements (MSP-Write Only)
-- =============================================================================

BEGIN;

-- 0. Transaction-local authenticated actor role GUC helper (`app.current_actor_role()`)
CREATE OR REPLACE FUNCTION app.current_actor_role() RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
    SELECT COALESCE(NULLIF(current_setting('app.current_actor_role', true), ''), '');
$$;
GRANT EXECUTE ON FUNCTION app.current_actor_role() TO openmsp_app;

-- 1. Zero-Touch Bootstrapped OIDC Client Metadata, Blueprint GitOps Drift Lock & Team Webhook Secret Ref
ALTER TABLE public.providers
    ADD COLUMN IF NOT EXISTS oidc_web_client_id TEXT,
    ADD COLUMN IF NOT EXISTS zitadel_project_id TEXT;

ALTER TABLE public.teams
    ADD COLUMN IF NOT EXISTS paging_webhook_secret_ref_uri TEXT;

ALTER TABLE public.teams
    DROP CONSTRAINT IF EXISTS teams_paging_webhook_secret_ref_check;

ALTER TABLE public.teams
    ADD CONSTRAINT teams_paging_webhook_secret_ref_check
    CHECK (
        paging_webhook_secret_ref_uri IS NULL
        OR (
            paging_webhook_secret_ref_uri NOT LIKE '%..%'
            AND paging_webhook_secret_ref_uri NOT LIKE '%\%%'
            AND paging_webhook_secret_ref_uri LIKE ('openbao://tenants/' || tenant_id::TEXT || '/%')
        )
    );

ALTER TABLE public.blueprints
    ADD COLUMN IF NOT EXISTS gitops_managed         BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS gitops_manifest_sha256 TEXT;

-- Preserve immutable 5-column `(provider_id, owner_tenant_id, key, major_version, minor_version)` uniqueness
-- under canonical constraint name `blueprints_provider_tenant_key_major_minor_uniq` so pre-006 catalogs
-- containing multiple minor versions (e.g. `1.0` and `1.1`) upgrade cleanly without crashing (`B23`).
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

-- Expand `connector_bindings` private_edge secret schemes (`edge-secret://`, `k8s-secret://`, `edge-openbao://`, `openbao://`, or empty for `cloud.kubernetes` in-cluster SA)
DO $$
DECLARE
    c_rec RECORD;
BEGIN
    FOR c_rec IN
        SELECT conname
          FROM pg_constraint
         WHERE conrelid = 'public.connector_bindings'::regclass
           AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%edge-secret://%'
    LOOP
        EXECUTE format('ALTER TABLE public.connector_bindings DROP CONSTRAINT IF EXISTS %I;', c_rec.conname);
    END LOOP;
END $$;

ALTER TABLE public.connector_bindings
    DROP CONSTRAINT IF EXISTS connector_bindings_plane_secret_check;

ALTER TABLE public.connector_bindings
    ADD CONSTRAINT connector_bindings_plane_secret_check
    CHECK (
        (execution_plane = 'cloud_shared' AND secret_ref_uri LIKE ('openbao://tenants/' || tenant_id::TEXT || '/%'))
        OR
        (
            execution_plane = 'private_edge'
            AND edge_zone IS NOT NULL
            AND (
                secret_ref_uri ~ '^edge-secret://[a-zA-Z0-9._-]+$'
                OR secret_ref_uri ~ '^k8s-secret://[a-zA-Z0-9._/-]+$'
                OR secret_ref_uri ~ '^edge-openbao://[a-zA-Z0-9._/-]+$'
                OR secret_ref_uri LIKE ('openbao://tenants/' || tenant_id::TEXT || '/%')
                OR (secret_ref_uri = '' AND connector_type = 'cloud.kubernetes')
            )
        )
    );

-- Pin `connector_binding_id` and `expected_target_precondition_revision` on `approval_requests` (`M5-P0-06`)
ALTER TABLE public.approval_requests
    ADD COLUMN IF NOT EXISTS connector_binding_id UUID,
    ADD COLUMN IF NOT EXISTS expected_target_precondition_revision TEXT;

CREATE OR REPLACE FUNCTION app.reset_decisions_on_payload_modification() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_caller_scope TEXT;
    v_modifier     UUID;
BEGIN
    v_caller_scope := app.current_scope_mode();

    IF v_caller_scope <> 'system_projector' THEN
        IF OLD.status <> 'pending' THEN
            RAISE EXCEPTION 'only pending approval_requests may be updated (current status: %)', OLD.status;
        END IF;
        IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
           OR NEW.subject_kind IS DISTINCT FROM OLD.subject_kind
           OR NEW.work_item_id IS DISTINCT FROM OLD.work_item_id
           OR NEW.agent_execution_id IS DISTINCT FROM OLD.agent_execution_id
           OR NEW.requester_pseudonym_id IS DISTINCT FROM OLD.requester_pseudonym_id
           OR NEW.mcp_tool_name IS DISTINCT FROM OLD.mcp_tool_name
           OR NEW.connector_binding_id IS DISTINCT FROM OLD.connector_binding_id
           OR NEW.target_resource_uris IS DISTINCT FROM OLD.target_resource_uris
           OR NEW.required_cfs_quorum_uris IS DISTINCT FROM OLD.required_cfs_quorum_uris
           OR NEW.require_client_prod_cosign IS DISTINCT FROM OLD.require_client_prod_cosign
           OR NEW.fallback_spicedb_object IS DISTINCT FROM OLD.fallback_spicedb_object
           OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
           OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
            RAISE EXCEPTION 'immutable quorum and target columns on approval_requests cannot be altered';
        END IF;
    END IF;

    IF NEW.current_payload IS DISTINCT FROM OLD.current_payload
       OR NEW.current_payload_jcs_sha256 IS DISTINCT FROM OLD.current_payload_jcs_sha256 THEN
        IF v_caller_scope = 'system_projector' THEN
            v_modifier := COALESCE(NEW.last_modifier_pseudonym_id, OLD.last_modifier_pseudonym_id);
        ELSE
            v_modifier := app.require_actor_pseudonym();
            IF NEW.last_modifier_pseudonym_id IS NOT NULL AND NEW.last_modifier_pseudonym_id <> v_modifier THEN
                RAISE EXCEPTION 'last_modifier_pseudonym_id must match authenticated session actor';
            END IF;
            NEW.last_modifier_pseudonym_id := v_modifier;
        END IF;

        NEW.modifier_pseudonym_ids := COALESCE(OLD.modifier_pseudonym_ids, ARRAY[]::UUID[]);
        IF v_modifier IS NOT NULL AND NOT (v_modifier = ANY(NEW.modifier_pseudonym_ids)) THEN
            NEW.modifier_pseudonym_ids := array_append(NEW.modifier_pseudonym_ids, v_modifier);
        END IF;

        PERFORM set_config('app.current_scope_mode', 'system_projector', true);
        DELETE FROM public.approval_decisions
         WHERE tenant_id = OLD.tenant_id
           AND approval_request_id = OLD.id;
        PERFORM set_config('app.current_scope_mode', v_caller_scope, true);
    ELSE
        NEW.modifier_pseudonym_ids := COALESCE(OLD.modifier_pseudonym_ids, ARRAY[]::UUID[]);
    END IF;

    RETURN NEW;
END;
$$;

ALTER TABLE public.agent_executions
    ADD COLUMN IF NOT EXISTS prompt_tokens     BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS completion_tokens BIGINT NOT NULL DEFAULT 0;

-- 2. Tenant-Scoped SCIM 2.0 Provisioning Tables (`FORCE ROW LEVEL SECURITY`)
CREATE TABLE IF NOT EXISTS public.scim_tokens (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    description             TEXT NOT NULL,
    token_prefix            TEXT NOT NULL,
    token_sha256            TEXT NOT NULL CHECK (token_sha256 ~ '^[0-9a-fA-F]{64}$'),
    created_by_pseudonym    UUID NOT NULL,
    expires_at              TIMESTAMPTZ,
    last_used_at            TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, token_sha256)
);

CREATE INDEX IF NOT EXISTS idx_scim_tokens_lookup
    ON public.scim_tokens (tenant_id, token_sha256)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS public.scim_external_identities (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    resource_kind           TEXT NOT NULL CHECK (resource_kind IN ('User', 'Group')),
    scim_external_id        TEXT NOT NULL,
    internal_entity_id      UUID NOT NULL,
    display_label           TEXT NOT NULL DEFAULT '',
    active                  BOOLEAN NOT NULL DEFAULT true,
    raw_groups_json         JSONB NOT NULL DEFAULT '[]'::JSONB,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, resource_kind, scim_external_id),
    UNIQUE (tenant_id, resource_kind, internal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_scim_ext_identities_entity
    ON public.scim_external_identities (internal_entity_id, resource_kind)
    WHERE active = true;

CREATE TABLE IF NOT EXISTS public.scim_group_role_mappings (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    scim_group_key          TEXT NOT NULL,
    spicedb_relation        TEXT NOT NULL CHECK (spicedb_relation IN ('client_admin', 'client_operator', 'client_approver', 'client_requester', 'client_lockbox_approver')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, scim_group_key, spicedb_relation),
    UNIQUE (tenant_id, id)
);

-- 3. Durable On-Call Schedules, Overrides, Escalation Policies & Visibility-Fenced Incident Pages
CREATE TABLE IF NOT EXISTS public.oncall_schedules (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    team_id                 UUID NOT NULL,
    name                    TEXT NOT NULL,
    iana_timezone           TEXT NOT NULL DEFAULT 'UTC',
    layers_json             JSONB NOT NULL DEFAULT '[]'::JSONB,
    version                 BIGINT NOT NULL DEFAULT 1,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name),
    FOREIGN KEY (tenant_id, team_id) REFERENCES public.teams(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public.oncall_overrides (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    schedule_id             UUID NOT NULL,
    responder_pseudonym_id  UUID NOT NULL,
    reason                  TEXT NOT NULL DEFAULT '',
    starts_at               TIMESTAMPTZ NOT NULL,
    ends_at                 TIMESTAMPTZ NOT NULL,
    created_by_pseudonym    UUID NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, schedule_id) REFERENCES public.oncall_schedules(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_oncall_overrides_window
    ON public.oncall_overrides (tenant_id, schedule_id, starts_at, ends_at);

CREATE TABLE IF NOT EXISTS public.escalation_policies (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                   UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    team_id                     UUID NOT NULL,
    name                        TEXT NOT NULL,
    steps_json                  JSONB NOT NULL DEFAULT '[]'::JSONB,
    repeat_cycles               INTEGER NOT NULL DEFAULT 1 CHECK (repeat_cycles BETWEEN 0 AND 5),
    auto_trigger_max_priority   INTEGER NOT NULL DEFAULT 2 CHECK (auto_trigger_max_priority BETWEEN 0 AND 5),
    trigger_on_sla_warning      BOOLEAN NOT NULL DEFAULT true,
    version                     BIGINT NOT NULL DEFAULT 1,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name),
    FOREIGN KEY (tenant_id, team_id) REFERENCES public.teams(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public.incident_pages (
    id                              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                       UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    work_item_id                    UUID,
    alarm_id                        UUID,
    escalation_policy_id            UUID NOT NULL,
    team_id                         UUID NOT NULL,
    status                          TEXT NOT NULL DEFAULT 'TRIGGERED' CHECK (status IN ('TRIGGERED', 'ACKNOWLEDGED', 'RESOLVED', 'EXHAUSTED')),
    current_step                    INTEGER NOT NULL DEFAULT 1,
    current_responder_pseudonym_id  UUID,
    temporal_workflow_id            TEXT NOT NULL DEFAULT '',
    summary                         TEXT NOT NULL,
    trigger_reason                  TEXT NOT NULL DEFAULT '',
    visibility                      visibility_tier NOT NULL DEFAULT 'tenant_internal',
    acknowledged_by_pseudonym_id    UUID,
    acknowledged_at                 TIMESTAMPTZ,
    resolved_at                     TIMESTAMPTZ,
    triggered_at                    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, work_item_id) REFERENCES public.work_items(tenant_id, id) ON DELETE SET NULL,
    FOREIGN KEY (tenant_id, alarm_id) REFERENCES public.signals_alarms(tenant_id, id) ON DELETE SET NULL,
    FOREIGN KEY (tenant_id, escalation_policy_id) REFERENCES public.escalation_policies(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, team_id) REFERENCES public.teams(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_incident_pages_active
    ON public.incident_pages (tenant_id, status, triggered_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uidx_incident_pages_active_work_item
    ON public.incident_pages (tenant_id, work_item_id, escalation_policy_id)
    WHERE work_item_id IS NOT NULL AND status IN ('TRIGGERED', 'ACKNOWLEDGED');

-- 4. OpenBao-HMAC-Signed `TMF635` Tenant Usage & SLA Breach Metering Statements
CREATE TABLE IF NOT EXISTS public.tenant_usage_statements (
    id                                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id                           UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    provider_id                         UUID NOT NULL REFERENCES public.providers(id) ON DELETE CASCADE,
    billing_period                      TEXT NOT NULL CHECK (billing_period ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
    period_start                        TIMESTAMPTZ NOT NULL,
    period_end                          TIMESTAMPTZ NOT NULL,
    active_subject_seats                BIGINT NOT NULL DEFAULT 0,
    work_items_total                    BIGINT NOT NULL DEFAULT 0,
    trouble_tickets_count               BIGINT NOT NULL DEFAULT 0,
    service_orders_count                BIGINT NOT NULL DEFAULT 0,
    changes_count                       BIGINT NOT NULL DEFAULT 0,
    problems_count                      BIGINT NOT NULL DEFAULT 0,
    p1_p2_incidents_count               BIGINT NOT NULL DEFAULT 0,
    sla_evaluated_count                 BIGINT NOT NULL DEFAULT 0,
    sla_met_count                       BIGINT NOT NULL DEFAULT 0,
    sla_breached_count                  BIGINT NOT NULL DEFAULT 0,
    sla_compliance_basis_points         INTEGER NOT NULL DEFAULT 10000 CHECK (sla_compliance_basis_points BETWEEN 0 AND 10000),
    sla_breached_minutes_total          BIGINT NOT NULL DEFAULT 0,
    agent_executions_total              BIGINT NOT NULL DEFAULT 0,
    agent_tier0_tier1_count             BIGINT NOT NULL DEFAULT 0,
    agent_tier2_tier3_autonomous_count  BIGINT NOT NULL DEFAULT 0,
    llm_prompt_tokens_total             BIGINT NOT NULL DEFAULT 0,
    llm_completion_tokens_total         BIGINT NOT NULL DEFAULT 0,
    discovered_sid_resources_count      BIGINT NOT NULL DEFAULT 0,
    jcs_statement_sha256                TEXT NOT NULL CHECK (jcs_statement_sha256 ~ '^[0-9a-fA-F]{64}$'),
    openbao_transit_hmac                TEXT NOT NULL,
    generated_at                        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (period_end > period_start),
    UNIQUE (tenant_id, billing_period),
    UNIQUE (tenant_id, id)
);

-- 5. Enable & Force Per-Command Row-Level Security on All New Tenant Tables
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'scim_tokens',
        'scim_external_identities',
        'scim_group_role_mappings',
        'oncall_schedules',
        'oncall_overrides',
        'escalation_policies',
        'incident_pages',
        'tenant_usage_statements'
    ] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY;', tbl);
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO openmsp_app;', tbl);
    END LOOP;
END $$;

-- SCIM provisioning tables: strictly human MSP admins/operators, client_admin (`app.current_actor_role() = 'client_admin'`), or system_projector
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['scim_tokens', 'scim_external_identities', 'scim_group_role_mappings'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I;', tbl || '_select', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I FOR SELECT USING (
                tenant_id = ANY(app.authorized_tenant_ids())
                AND (
                    app.current_scope_mode() IN (''platform_admin'', ''system_projector'')
                    OR (app.current_scope_mode() = ''triage_operator'' AND app.current_actor_role() NOT IN (''agent_worker'', ''system_temporal_worker''))
                    OR (app.current_scope_mode() = ''client_it'' AND app.current_actor_role() = ''client_admin'')
                )
            );',
            tbl || '_select', tbl
        );

        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I;', tbl || '_insert', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I FOR INSERT WITH CHECK (
                (app.current_scope_mode() = ''system_projector'' AND tenant_id = ANY(app.authorized_tenant_ids()))
                OR (
                    tenant_id = app.write_tenant_id()
                    AND tenant_id = ANY(app.authorized_tenant_ids())
                    AND (
                        app.current_scope_mode() = ''platform_admin''
                        OR (app.current_scope_mode() = ''triage_operator'' AND app.current_actor_role() NOT IN (''agent_worker'', ''system_temporal_worker''))
                        OR (app.current_scope_mode() = ''client_it'' AND app.current_actor_role() = ''client_admin'')
                    )
                )
            );',
            tbl || '_insert', tbl
        );

        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I;', tbl || '_update', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I FOR UPDATE USING (
                (app.current_scope_mode() = ''system_projector'' AND tenant_id = ANY(app.authorized_tenant_ids()))
                OR (
                    tenant_id = app.write_tenant_id()
                    AND tenant_id = ANY(app.authorized_tenant_ids())
                    AND (
                        app.current_scope_mode() = ''platform_admin''
                        OR (app.current_scope_mode() = ''triage_operator'' AND app.current_actor_role() NOT IN (''agent_worker'', ''system_temporal_worker''))
                        OR (app.current_scope_mode() = ''client_it'' AND app.current_actor_role() = ''client_admin'')
                    )
                )
            ) WITH CHECK (
                (app.current_scope_mode() = ''system_projector'' AND tenant_id = ANY(app.authorized_tenant_ids()))
                OR (
                    tenant_id = app.write_tenant_id()
                    AND tenant_id = ANY(app.authorized_tenant_ids())
                    AND (
                        app.current_scope_mode() = ''platform_admin''
                        OR (app.current_scope_mode() = ''triage_operator'' AND app.current_actor_role() NOT IN (''agent_worker'', ''system_temporal_worker''))
                        OR (app.current_scope_mode() = ''client_it'' AND app.current_actor_role() = ''client_admin'')
                    )
                )
            );',
            tbl || '_update', tbl
        );

        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I;', tbl || '_delete', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I FOR DELETE USING (
                (app.current_scope_mode() = ''system_projector'' AND tenant_id = ANY(app.authorized_tenant_ids()))
                OR (
                    tenant_id = app.write_tenant_id()
                    AND tenant_id = ANY(app.authorized_tenant_ids())
                    AND (
                        app.current_scope_mode() = ''platform_admin''
                        OR (app.current_scope_mode() = ''triage_operator'' AND app.current_actor_role() NOT IN (''agent_worker'', ''system_temporal_worker''))
                        OR (app.current_scope_mode() = ''client_it'' AND app.current_actor_role() = ''client_admin'')
                    )
                )
            );',
            tbl || '_delete', tbl
        );
    END LOOP;
END $$;

-- On-Call schedules, overrides & escalation policies: readable by operational scopes (never client_requester/compliance_auditor); writable strictly by MSP/client_it (never client_approver)
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['oncall_schedules', 'oncall_overrides', 'escalation_policies'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I;', tbl || '_select', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I FOR SELECT USING (
                tenant_id = ANY(app.authorized_tenant_ids())
                AND app.current_scope_mode() IN (''platform_admin'', ''triage_operator'', ''client_it'', ''client_approver'', ''system_projector'')
            );',
            tbl || '_select', tbl
        );

        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I;', tbl || '_insert', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I FOR INSERT WITH CHECK (
                (app.current_scope_mode() = ''system_projector'' AND tenant_id = ANY(app.authorized_tenant_ids()))
                OR (
                    tenant_id = app.write_tenant_id()
                    AND tenant_id = ANY(app.authorized_tenant_ids())
                    AND app.current_scope_mode() IN (''platform_admin'', ''triage_operator'', ''client_it'')
                )
            );',
            tbl || '_insert', tbl
        );

        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I;', tbl || '_update', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I FOR UPDATE USING (
                (app.current_scope_mode() = ''system_projector'' AND tenant_id = ANY(app.authorized_tenant_ids()))
                OR (
                    tenant_id = app.write_tenant_id()
                    AND tenant_id = ANY(app.authorized_tenant_ids())
                    AND app.current_scope_mode() IN (''platform_admin'', ''triage_operator'', ''client_it'')
                )
            ) WITH CHECK (
                (app.current_scope_mode() = ''system_projector'' AND tenant_id = ANY(app.authorized_tenant_ids()))
                OR (
                    tenant_id = app.write_tenant_id()
                    AND tenant_id = ANY(app.authorized_tenant_ids())
                    AND app.current_scope_mode() IN (''platform_admin'', ''triage_operator'', ''client_it'')
                )
            );',
            tbl || '_update', tbl
        );

        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I;', tbl || '_delete', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I FOR DELETE USING (
                (app.current_scope_mode() = ''system_projector'' AND tenant_id = ANY(app.authorized_tenant_ids()))
                OR (
                    tenant_id = app.write_tenant_id()
                    AND tenant_id = ANY(app.authorized_tenant_ids())
                    AND app.current_scope_mode() IN (''platform_admin'', ''triage_operator'', ''client_it'')
                )
            );',
            tbl || '_delete', tbl
        );
    END LOOP;
END $$;

-- Incident Pages: visibility-fenced so `client_it` and `client_approver` NEVER read or mutate `msp_internal` pages (`M5-P1-09`)
DROP POLICY IF EXISTS incident_pages_select ON public.incident_pages;
CREATE POLICY incident_pages_select ON public.incident_pages FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (app.current_scope_mode() IN ('client_it', 'client_approver') AND visibility IN ('tenant_internal', 'public_requester'))
        )
    );

DROP POLICY IF EXISTS incident_pages_insert ON public.incident_pages;
CREATE POLICY incident_pages_insert ON public.incident_pages FOR INSERT
    WITH CHECK (
        (app.current_scope_mode() = 'system_projector' AND tenant_id = ANY(app.authorized_tenant_ids()))
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND (
                app.current_scope_mode() IN ('platform_admin', 'triage_operator')
                OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            )
        )
    );

DROP POLICY IF EXISTS incident_pages_update ON public.incident_pages;
CREATE POLICY incident_pages_update ON public.incident_pages FOR UPDATE
    USING (
        (app.current_scope_mode() = 'system_projector' AND tenant_id = ANY(app.authorized_tenant_ids()))
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND (
                app.current_scope_mode() IN ('platform_admin', 'triage_operator')
                OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            )
        )
    )
    WITH CHECK (
        (app.current_scope_mode() = 'system_projector' AND tenant_id = ANY(app.authorized_tenant_ids()))
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND (
                app.current_scope_mode() IN ('platform_admin', 'triage_operator')
                OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            )
        )
    );

DROP POLICY IF EXISTS incident_pages_delete ON public.incident_pages;
CREATE POLICY incident_pages_delete ON public.incident_pages FOR DELETE
    USING (
        (app.current_scope_mode() = 'system_projector' AND tenant_id = ANY(app.authorized_tenant_ids()))
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND (
                app.current_scope_mode() IN ('platform_admin', 'triage_operator')
                OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
            )
        )
    );

-- TMF635 Usage & SLA Metering Statements: readable by MSP, client_it, client_approver, compliance_auditor, system_projector (never client_requester); writable STRICTLY by human MSP operators or system_projector (`M5-P0-10`)
DROP POLICY IF EXISTS tenant_usage_statements_select ON public.tenant_usage_statements;
CREATE POLICY tenant_usage_statements_select ON public.tenant_usage_statements FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'compliance_auditor', 'system_projector')
    );

DROP POLICY IF EXISTS tenant_usage_statements_insert ON public.tenant_usage_statements;
CREATE POLICY tenant_usage_statements_insert ON public.tenant_usage_statements FOR INSERT
    WITH CHECK (
        (app.current_scope_mode() = 'system_projector' AND tenant_id = ANY(app.authorized_tenant_ids()))
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND (
                app.current_scope_mode() = 'platform_admin'
                OR (app.current_scope_mode() = 'triage_operator' AND app.current_actor_role() NOT IN ('agent_worker', 'system_temporal_worker'))
            )
        )
    );

DROP POLICY IF EXISTS tenant_usage_statements_update ON public.tenant_usage_statements;
CREATE POLICY tenant_usage_statements_update ON public.tenant_usage_statements FOR UPDATE
    USING (
        (app.current_scope_mode() = 'system_projector' AND tenant_id = ANY(app.authorized_tenant_ids()))
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND (
                app.current_scope_mode() = 'platform_admin'
                OR (app.current_scope_mode() = 'triage_operator' AND app.current_actor_role() NOT IN ('agent_worker', 'system_temporal_worker'))
            )
        )
    )
    WITH CHECK (
        (app.current_scope_mode() = 'system_projector' AND tenant_id = ANY(app.authorized_tenant_ids()))
        OR (
            tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
            AND (
                app.current_scope_mode() = 'platform_admin'
                OR (app.current_scope_mode() = 'triage_operator' AND app.current_actor_role() NOT IN ('agent_worker', 'system_temporal_worker'))
            )
        )
    );

DROP POLICY IF EXISTS tenant_usage_statements_delete ON public.tenant_usage_statements;
CREATE POLICY tenant_usage_statements_delete ON public.tenant_usage_statements FOR DELETE
    USING (
        app.current_scope_mode() = 'system_projector'
        AND tenant_id = ANY(app.authorized_tenant_ids())
    );

UPDATE public.store_metadata
   SET schema_version = '1.0.0',
       updated_at     = now()
 WHERE singleton_key = true;

COMMIT;
