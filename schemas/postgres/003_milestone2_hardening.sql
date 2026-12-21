-- =============================================================================
-- OpenMSP Milestone 2 Adversarial Hardening Migration (v0.3.2)
--   1. CloudNativePG / RDS / CloudSQL non-superuser table-owner safety:
--      - `NO FORCE ROW LEVEL SECURITY` + `REVOKE ALL FROM openmsp_app` on
--        internal definer-only counters/heads (`audit_ledger_heads`, `work_item_counters`).
--      - Explicit caller-guard validation followed by scoped `system_projector`
--        elevation inside audited `SECURITY DEFINER` triggers & helpers.
--   2. Chain-bound OpenBao Transit HMAC (`app.compute_audit_entry_hash`,
--      `app.reserve_audit_chain_slot`, `app.get_audit_head_seq`) binding
--      `tenant_seq`, `prev_hash`, `occurred_epoch_us`, `spicedb_zed_token`,
--      `opa_decision_id`, `trace_id`, `jcs_payload_sha256`, and `stored_payload_sha256`.
--   3. Cross-tenant graph trigger 3-valued `NULL` guard + downward `root_infra`
--      authorization fence + `is_provider_root_infra` shred/delete protection.
--   4. Explicit scope-mode allowlists on all `FOR INSERT` RLS policies,
--      tenant-scoped `audit_merkle_anchors`, and `work_items` child-table
--      RLS alignment (`client_requester` own/watched vs `client_approver`).
--   5. Four-Eyes `modifier_pseudonym_ids UUID[]` co-author history, immutable
--      approval quorum columns, pending/expiry & `approver_is_client_role` guards.
--   6. DST-safe `ensure_wal_relay_monthly_partition`, `publish = 'insert'`,
--      `REPLICA IDENTITY DEFAULT`, `(created_at)` index, and `openmsp_wal_replicator`
--      least-privilege function execution grants.
--   7. Stateless multi-replica `edge_tasks` queue table under `FORCE ROW LEVEL SECURITY`.
-- =============================================================================

BEGIN;

-- -----------------------------------------------------------------------------
-- 1. Non-Superuser Owner Safety for Internal Definer-Only Tables
-- -----------------------------------------------------------------------------
ALTER TABLE public.audit_ledger_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_ledger_heads NO FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.audit_ledger_heads FROM PUBLIC, openmsp_app, openmsp_wal_replicator;

DROP POLICY IF EXISTS std_op_select ON public.work_item_counters;
DROP POLICY IF EXISTS std_op_insert ON public.work_item_counters;
DROP POLICY IF EXISTS std_op_update ON public.work_item_counters;
DROP POLICY IF EXISTS std_op_delete ON public.work_item_counters;
ALTER TABLE public.work_item_counters ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.work_item_counters NO FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.work_item_counters FROM PUBLIC, openmsp_app, openmsp_wal_replicator;

CREATE OR REPLACE FUNCTION app.allocate_display_key(p_tenant_id UUID, p_kind work_item_kind) RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_seq    BIGINT;
    v_prefix TEXT;
    v_scope  TEXT;
BEGIN
    v_scope := app.current_scope_mode();
    IF v_scope NOT IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'client_requester', 'system_projector') THEN
        RAISE EXCEPTION 'scope % is not permitted to allocate work_item display keys', v_scope;
    END IF;
    IF v_scope <> 'system_projector' THEN
        IF p_tenant_id IS NULL OR p_tenant_id IS DISTINCT FROM app.write_tenant_id() OR NOT (p_tenant_id = ANY(app.authorized_tenant_ids())) THEN
            RAISE EXCEPTION 'unauthorized tenant_id for display_key allocation';
        END IF;
    END IF;

    v_prefix := CASE p_kind
        WHEN 'trouble_ticket' THEN 'INC'
        WHEN 'service_order'  THEN 'ORD'
        WHEN 'change'         THEN 'CHG'
        WHEN 'problem'        THEN 'PRB'
    END;

    INSERT INTO public.work_item_counters (tenant_id, kind, last_seq)
    VALUES (p_tenant_id, p_kind, 1)
    ON CONFLICT (tenant_id, kind)
    DO UPDATE SET last_seq = public.work_item_counters.last_seq + 1
    RETURNING last_seq INTO v_seq;

    RETURN v_prefix || '-' || v_seq::TEXT;
END;
$$;

-- -----------------------------------------------------------------------------
-- 2. Root-Infra Tenant Protection & Cross-Tenant Graph Edge NULL/Direction Guard
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app.guard_tenant_lifecycle() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.is_provider_root_infra THEN
            RAISE EXCEPTION 'provider root_infra tenant cannot be deleted';
        END IF;
        IF OLD.status <> 'shredded' THEN
            RAISE EXCEPTION 'only shredded tenants may be deleted';
        END IF;
        RETURN OLD;
    END IF;

    IF OLD.status = 'shredded' THEN
        RAISE EXCEPTION 'shredded tenant state is terminal and cannot be modified';
    END IF;
    IF OLD.is_provider_root_infra AND (NEW.status IN ('offboarding', 'shredded') OR NOT NEW.is_provider_root_infra) THEN
        RAISE EXCEPTION 'provider root_infra tenant cannot be demoted, offboarded, or shredded';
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

DROP TRIGGER IF EXISTS trg_guard_tenant_lifecycle ON public.tenants;
CREATE TRIGGER trg_guard_tenant_lifecycle
    BEFORE UPDATE OR DELETE ON public.tenants
    FOR EACH ROW EXECUTE FUNCTION app.guard_tenant_lifecycle();

CREATE OR REPLACE FUNCTION app.enforce_cross_tenant_graph_edge() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_caller_scope   TEXT;
    v_caller_tenants UUID[];
    v_src_provider   UUID;
    v_dst_provider   UUID;
    v_root_infra     UUID;
BEGIN
    IF NEW.object_tenant_id IS NULL OR NEW.object_tenant_id = NEW.tenant_id THEN
        RETURN NEW;
    END IF;

    v_caller_scope   := app.current_scope_mode();
    v_caller_tenants := app.authorized_tenant_ids();

    IF v_caller_scope NOT IN ('platform_admin', 'triage_operator', 'system_projector') THEN
        RAISE EXCEPTION 'only MSP operators may assert shared-infrastructure cross-tenant edges';
    END IF;

    PERFORM set_config('app.current_scope_mode', 'system_projector', true);

    SELECT t.provider_id, p.root_infra_tenant_id
      INTO v_src_provider, v_root_infra
      FROM public.tenants t
      JOIN public.providers p ON p.id = t.provider_id
     WHERE t.id = NEW.tenant_id;

    SELECT provider_id
      INTO v_dst_provider
      FROM public.tenants
     WHERE id = NEW.object_tenant_id;

    PERFORM set_config('app.current_scope_mode', v_caller_scope, true);

    IF v_src_provider IS NULL OR v_dst_provider IS NULL OR v_root_infra IS NULL THEN
        RAISE EXCEPTION 'invalid source, target, or root_infra tenant for cross-tenant graph edge';
    END IF;

    IF v_src_provider IS DISTINCT FROM v_dst_provider
       OR (NEW.tenant_id <> v_root_infra AND NEW.object_tenant_id <> v_root_infra) THEN
        RAISE EXCEPTION 'cross-tenant graph edges are restricted strictly to provider root_infra_tenant_id';
    END IF;

    -- Downward edges from `root_infra` into a client tenant require explicit authorization for that client tenant!
    IF v_caller_scope <> 'system_projector'
       AND NEW.tenant_id = v_root_infra
       AND NEW.object_tenant_id <> v_root_infra
       AND NOT (NEW.object_tenant_id = ANY(v_caller_tenants)) THEN
        RAISE EXCEPTION 'downward root_infra -> client_tenant edge requires authorization on target client tenant';
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.verify_blueprint_tenant_scope() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_caller_scope TEXT;
    v_bp_provider  UUID;
    v_bp_owner     UUID;
    v_t_provider   UUID;
BEGIN
    IF NEW.blueprint_id IS NULL THEN
        RETURN NEW;
    END IF;
    v_caller_scope := app.current_scope_mode();
    PERFORM set_config('app.current_scope_mode', 'system_projector', true);

    SELECT provider_id, owner_tenant_id INTO v_bp_provider, v_bp_owner FROM public.blueprints WHERE id = NEW.blueprint_id;
    SELECT provider_id INTO v_t_provider FROM public.tenants WHERE id = NEW.tenant_id;

    PERFORM set_config('app.current_scope_mode', v_caller_scope, true);

    IF v_bp_provider IS NULL OR v_t_provider IS NULL OR v_bp_provider IS DISTINCT FROM v_t_provider OR (v_bp_owner IS NOT NULL AND v_bp_owner <> NEW.tenant_id) THEN
        RAISE EXCEPTION 'blueprint_id does not belong to caller provider or tenant';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.verify_open_work_item_for_jit(
    p_provider_id  UUID,
    p_tenant_id    UUID,
    p_work_item_id UUID
) RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_caller_scope TEXT;
    v_exists       BOOLEAN;
BEGIN
    v_caller_scope := app.current_scope_mode();
    IF v_caller_scope NOT IN ('platform_admin', 'triage_operator', 'system_projector') THEN
        RAISE EXCEPTION 'only MSP operators may verify open work items for JIT elevation';
    END IF;
    IF p_provider_id IS NULL OR p_tenant_id IS NULL OR p_work_item_id IS NULL THEN
        RETURN false;
    END IF;

    PERFORM set_config('app.current_scope_mode', 'system_projector', true);

    SELECT EXISTS (
        SELECT 1
          FROM public.work_items w
          JOIN public.tenants t ON t.id = w.tenant_id
         WHERE t.provider_id = p_provider_id
           AND t.status = 'active'
           AND w.tenant_id = p_tenant_id
           AND w.id = p_work_item_id
           AND w.lifecycle_state NOT IN ('closed', 'cancelled', 'rejected', 'completed')
    ) INTO v_exists;

    PERFORM set_config('app.current_scope_mode', v_caller_scope, true);
    RETURN v_exists;
END;
$$;

-- -----------------------------------------------------------------------------
-- 3. Chain-Bound OpenBao Transit Audit Ledger Helpers & Trigger
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION app.compute_audit_entry_hash(
    p_tenant_id             UUID,
    p_tenant_seq            BIGINT,
    p_prev_hash             TEXT,
    p_actor_pseudonym_id    UUID,
    p_actor_kind            TEXT,
    p_action                TEXT,
    p_target_uri            TEXT,
    p_spicedb_zed_token     TEXT,
    p_opa_decision_id       TEXT,
    p_trace_id              TEXT,
    p_occurred_epoch_us     BIGINT,
    p_jcs_payload_sha256    TEXT,
    p_stored_payload_sha256 TEXT
) RETURNS TEXT
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, public, app AS $$
    SELECT encode(
        digest(
            concat(
                app.lp_field(p_tenant_id::TEXT),
                app.lp_field(p_tenant_seq::TEXT),
                app.lp_field(p_prev_hash),
                app.lp_field(p_actor_pseudonym_id::TEXT),
                app.lp_field(p_actor_kind),
                app.lp_field(p_action),
                app.lp_field(p_target_uri),
                app.lp_field(p_spicedb_zed_token),
                app.lp_field(p_opa_decision_id),
                app.lp_field(p_trace_id),
                app.lp_field(p_occurred_epoch_us::TEXT),
                app.lp_field(p_jcs_payload_sha256),
                app.lp_field(p_stored_payload_sha256)
            ),
            'sha256'
        ),
        'hex'
    );
$$;

CREATE OR REPLACE FUNCTION app.reserve_audit_chain_slot(
    p_tenant_id          UUID,
    p_actor_pseudonym_id UUID,
    p_actor_kind         TEXT,
    p_action             TEXT,
    p_target_uri         TEXT,
    p_spicedb_zed_token  TEXT,
    p_opa_decision_id    TEXT,
    p_trace_id           TEXT,
    p_jcs_payload_sha256 TEXT,
    p_forensic_envelope  JSONB
) RETURNS TABLE (
    out_seq               BIGINT,
    out_prev_hash         TEXT,
    out_occurred_epoch_us BIGINT,
    out_stored_sha256     TEXT,
    out_entry_hash        TEXT
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_scope       TEXT;
    v_seq         BIGINT;
    v_prev_hash   TEXT;
    v_occurred_us BIGINT;
    v_stored_sha  TEXT;
    v_entry_hash  TEXT;
BEGIN
    v_scope := app.current_scope_mode();
    IF v_scope NOT IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'client_requester', 'system_projector') THEN
        RAISE EXCEPTION 'scope % is not permitted to append audit_ledger entries', v_scope;
    END IF;
    IF v_scope <> 'system_projector' THEN
        IF p_tenant_id IS NULL OR p_tenant_id IS DISTINCT FROM app.write_tenant_id() OR NOT (p_tenant_id = ANY(app.authorized_tenant_ids())) THEN
            RAISE EXCEPTION 'unauthorized tenant_id for audit_ledger append';
        END IF;
        IF p_actor_pseudonym_id IS DISTINCT FROM app.require_actor_pseudonym() THEN
            RAISE EXCEPTION 'audit_ledger actor_pseudonym_id must match authenticated session actor';
        END IF;
    END IF;

    INSERT INTO public.audit_ledger_heads (tenant_id, last_seq, last_hash)
    VALUES (p_tenant_id, 0, repeat('0', 64))
    ON CONFLICT (tenant_id) DO NOTHING;

    SELECT last_seq, last_hash
      INTO v_seq, v_prev_hash
      FROM public.audit_ledger_heads
     WHERE tenant_id = p_tenant_id
       FOR UPDATE;

    v_seq         := v_seq + 1;
    v_occurred_us := (EXTRACT(EPOCH FROM clock_timestamp()) * 1000000)::BIGINT;
    v_stored_sha  := encode(digest(p_forensic_envelope::TEXT, 'sha256'), 'hex');
    v_entry_hash  := app.compute_audit_entry_hash(
        p_tenant_id,
        v_seq,
        v_prev_hash,
        p_actor_pseudonym_id,
        p_actor_kind,
        p_action,
        p_target_uri,
        COALESCE(p_spicedb_zed_token, ''),
        COALESCE(p_opa_decision_id, ''),
        COALESCE(p_trace_id, ''),
        v_occurred_us,
        p_jcs_payload_sha256,
        v_stored_sha
    );

    UPDATE public.audit_ledger_heads
       SET last_seq = v_seq,
           last_hash = v_entry_hash,
           updated_at = now()
     WHERE tenant_id = p_tenant_id;

    RETURN QUERY SELECT v_seq, v_prev_hash, v_occurred_us, v_stored_sha, v_entry_hash;
END;
$$;

CREATE OR REPLACE FUNCTION app.get_audit_head_seq(p_tenant_id UUID) RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_scope TEXT;
    v_seq   BIGINT;
BEGIN
    v_scope := app.current_scope_mode();
    IF v_scope NOT IN ('platform_admin', 'triage_operator', 'client_it', 'compliance_auditor', 'system_projector') THEN
        RAISE EXCEPTION 'scope % is not permitted to inspect audit_ledger_heads', v_scope;
    END IF;
    IF v_scope <> 'system_projector' AND NOT (p_tenant_id = ANY(app.authorized_tenant_ids())) THEN
        RAISE EXCEPTION 'unauthorized tenant_id for audit_ledger_heads inspection';
    END IF;

    SELECT COALESCE((SELECT last_seq FROM public.audit_ledger_heads WHERE tenant_id = p_tenant_id), 0)
      INTO v_seq;
    RETURN v_seq;
END;
$$;

CREATE OR REPLACE FUNCTION app.seal_audit_ledger_entry() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_scope         TEXT;
    v_seq           BIGINT;
    v_prev_hash     TEXT;
    v_expected_hash TEXT;
BEGIN
    v_scope := app.current_scope_mode();
    IF v_scope NOT IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'client_requester', 'system_projector') THEN
        RAISE EXCEPTION 'scope % is not permitted to insert audit_ledger rows', v_scope;
    END IF;
    IF v_scope <> 'system_projector' THEN
        IF NEW.actor_pseudonym_id IS DISTINCT FROM app.require_actor_pseudonym() THEN
            RAISE EXCEPTION 'audit_ledger actor_pseudonym_id must match authenticated session actor';
        END IF;
    END IF;

    NEW.spicedb_zed_token := COALESCE(NEW.spicedb_zed_token, '');
    NEW.opa_decision_id   := COALESCE(NEW.opa_decision_id, '');
    NEW.trace_id          := COALESCE(NEW.trace_id, '');

    -- Path A: Pre-reserved via `app.reserve_audit_chain_slot(...)` with OpenBao HMAC signing `entry_hash`
    IF NEW.tenant_seq > 0 AND NEW.entry_hash <> '' THEN
        IF COALESCE(NEW.openbao_transit_hmac, '') = '' THEN
            RAISE EXCEPTION 'reserved audit_ledger entry requires non-empty openbao_transit_hmac signing entry_hash';
        END IF;
        NEW.stored_payload_sha256 := encode(digest(NEW.tenant_kek_forensic_envelope::TEXT, 'sha256'), 'hex');
        v_expected_hash := app.compute_audit_entry_hash(
            NEW.tenant_id,
            NEW.tenant_seq,
            NEW.prev_hash,
            NEW.actor_pseudonym_id,
            NEW.actor_kind,
            NEW.action,
            NEW.target_uri,
            NEW.spicedb_zed_token,
            NEW.opa_decision_id,
            NEW.trace_id,
            NEW.occurred_epoch_us,
            NEW.jcs_payload_sha256,
            NEW.stored_payload_sha256
        );
        IF NEW.entry_hash <> v_expected_hash THEN
            RAISE EXCEPTION 'reserved audit_ledger entry_hash mismatch (expected %, got %)', v_expected_hash, NEW.entry_hash;
        END IF;

        SELECT last_seq, last_hash
          INTO v_seq, v_prev_hash
          FROM public.audit_ledger_heads
         WHERE tenant_id = NEW.tenant_id
           FOR UPDATE;

        IF v_seq IS DISTINCT FROM NEW.tenant_seq OR v_prev_hash IS DISTINCT FROM NEW.entry_hash THEN
            RAISE EXCEPTION 'reserved audit_ledger slot does not match current audit_ledger_heads state';
        END IF;
        RETURN NEW;
    END IF;

    -- Path B: Direct SQL `INSERT` fallback (allocates chain head in-trigger)
    NEW.occurred_epoch_us     := (EXTRACT(EPOCH FROM clock_timestamp()) * 1000000)::BIGINT;
    NEW.stored_payload_sha256 := encode(digest(NEW.tenant_kek_forensic_envelope::TEXT, 'sha256'), 'hex');

    INSERT INTO public.audit_ledger_heads (tenant_id, last_seq, last_hash)
    VALUES (NEW.tenant_id, 0, repeat('0', 64))
    ON CONFLICT (tenant_id) DO NOTHING;

    SELECT last_seq, last_hash
      INTO v_seq, v_prev_hash
      FROM public.audit_ledger_heads
     WHERE tenant_id = NEW.tenant_id
       FOR UPDATE;

    NEW.tenant_seq := v_seq + 1;
    NEW.prev_hash  := v_prev_hash;
    NEW.entry_hash := app.compute_audit_entry_hash(
        NEW.tenant_id,
        NEW.tenant_seq,
        NEW.prev_hash,
        NEW.actor_pseudonym_id,
        NEW.actor_kind,
        NEW.action,
        NEW.target_uri,
        NEW.spicedb_zed_token,
        NEW.opa_decision_id,
        NEW.trace_id,
        NEW.occurred_epoch_us,
        NEW.jcs_payload_sha256,
        NEW.stored_payload_sha256
    );

    UPDATE public.audit_ledger_heads
       SET last_seq = NEW.tenant_seq,
           last_hash = NEW.entry_hash,
           updated_at = now()
     WHERE tenant_id = NEW.tenant_id;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION app.forbid_append_only_mutation() RETURNS TRIGGER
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
    RAISE EXCEPTION '% is strictly append-only; UPDATE and non-shredded DELETE are prohibited', TG_TABLE_NAME;
END;
$$;

-- -----------------------------------------------------------------------------
-- 4. Four-Eyes Co-Author Array, Immutable Quorum Columns & Expiry Guards
-- -----------------------------------------------------------------------------
ALTER TABLE public.approval_requests
    ADD COLUMN IF NOT EXISTS modifier_pseudonym_ids UUID[] NOT NULL DEFAULT ARRAY[]::UUID[];

UPDATE public.approval_requests
   SET modifier_pseudonym_ids = ARRAY[last_modifier_pseudonym_id]
 WHERE last_modifier_pseudonym_id IS NOT NULL
   AND NOT (last_modifier_pseudonym_id = ANY(modifier_pseudonym_ids));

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
        -- Preserve cumulative modifier history across non-payload status updates
        NEW.modifier_pseudonym_ids := COALESCE(OLD.modifier_pseudonym_ids, ARRAY[]::UUID[]);
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_reset_decisions_on_payload_mod ON public.approval_requests;
CREATE TRIGGER trg_reset_decisions_on_payload_mod
    BEFORE UPDATE ON public.approval_requests
    FOR EACH ROW EXECUTE FUNCTION app.reset_decisions_on_payload_modification();

CREATE OR REPLACE FUNCTION app.enforce_four_eyes_modifier_separation() RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_caller_scope  TEXT;
    v_status        TEXT;
    v_expires_at    TIMESTAMPTZ;
    v_requester     UUID;
    v_last_modifier UUID;
    v_modifiers     UUID[];
    v_expected_cli  BOOLEAN;
BEGIN
    v_caller_scope := app.current_scope_mode();

    PERFORM set_config('app.current_scope_mode', 'system_projector', true);
    SELECT status, expires_at, requester_pseudonym_id, last_modifier_pseudonym_id, modifier_pseudonym_ids
      INTO v_status, v_expires_at, v_requester, v_last_modifier, v_modifiers
      FROM public.approval_requests
     WHERE tenant_id = NEW.tenant_id
       AND id = NEW.approval_request_id
       FOR NO KEY UPDATE;
    PERFORM set_config('app.current_scope_mode', v_caller_scope, true);

    IF v_status IS NULL THEN
        RAISE EXCEPTION 'approval_request % not found in tenant %', NEW.approval_request_id, NEW.tenant_id;
    END IF;
    IF v_status <> 'pending' THEN
        RAISE EXCEPTION 'approval_request % is no longer pending (status: %)', NEW.approval_request_id, v_status;
    END IF;
    IF v_expires_at <= now() THEN
        RAISE EXCEPTION 'approval_request % has expired at %', NEW.approval_request_id, v_expires_at;
    END IF;

    IF v_caller_scope <> 'system_projector' THEN
        v_expected_cli := v_caller_scope IN ('client_it', 'client_approver');
        IF NEW.approver_is_client_role IS DISTINCT FROM v_expected_cli THEN
            RAISE EXCEPTION 'approver_is_client_role (%) does not match caller scope (%)', NEW.approver_is_client_role, v_caller_scope;
        END IF;
    END IF;

    IF NEW.approved THEN
        IF NEW.approver_pseudonym_id = v_requester THEN
            RAISE EXCEPTION 'four-eyes violation: requester (%) cannot approve their own request', NEW.approver_pseudonym_id;
        END IF;
        IF (v_last_modifier IS NOT NULL AND NEW.approver_pseudonym_id = v_last_modifier)
           OR (v_modifiers IS NOT NULL AND NEW.approver_pseudonym_id = ANY(v_modifiers)) THEN
            RAISE EXCEPTION 'four-eyes violation: payload modifier (%) cannot approve a modified payload', NEW.approver_pseudonym_id;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- -----------------------------------------------------------------------------
-- 5. RLS Policy Hardening (Explicit Scope Allowlists & Child-Table Alignment)
-- -----------------------------------------------------------------------------
DROP POLICY IF EXISTS store_meta_select ON public.store_metadata;
CREATE POLICY store_meta_select ON public.store_metadata FOR SELECT
    USING (app.current_scope_mode() <> 'deny');

DROP POLICY IF EXISTS schema_migrations_select ON public.schema_migrations;
CREATE POLICY schema_migrations_select ON public.schema_migrations FOR SELECT
    USING (app.current_scope_mode() <> 'deny');

DROP POLICY IF EXISTS providers_select ON public.providers;
CREATE POLICY providers_select ON public.providers FOR SELECT
    USING (
        app.current_scope_mode() <> 'deny'
        AND (id = app.current_provider_id() OR app.current_scope_mode() = 'system_projector')
    );

DROP POLICY IF EXISTS sla_timers_insert ON public.work_item_sla_timers;
CREATE POLICY sla_timers_insert ON public.work_item_sla_timers FOR INSERT
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'client_requester')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS approvals_insert ON public.approval_requests;
CREATE POLICY approvals_insert ON public.approval_requests FOR INSERT
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['tier3_blast_budget_ledger', 'consumed_capability_tokens']
    LOOP
        EXECUTE format('DROP POLICY IF EXISTS append_ledger_insert ON public.%I;', t);
        EXECUTE format($p$
            CREATE POLICY append_ledger_insert ON public.%I FOR INSERT
                WITH CHECK (
                    app.current_scope_mode() = 'system_projector'
                    OR (
                        app.current_scope_mode() IN ('platform_admin', 'triage_operator')
                        AND tenant_id = app.write_tenant_id()
                        AND tenant_id = ANY(app.authorized_tenant_ids())
                    )
                );
        $p$, t);
    END LOOP;
END;
$$;

DROP POLICY IF EXISTS audit_insert ON public.audit_ledger;
CREATE POLICY audit_insert ON public.audit_ledger FOR INSERT
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'client_requester')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS merkle_select ON public.audit_merkle_anchors;
CREATE POLICY merkle_select ON public.audit_merkle_anchors FOR SELECT
    USING (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'compliance_auditor')
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS merkle_insert ON public.audit_merkle_anchors;
CREATE POLICY merkle_insert ON public.audit_merkle_anchors FOR INSERT
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() = 'platform_admin'
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS wal_relay_insert ON public.wal_relay_events;
CREATE POLICY wal_relay_insert ON public.wal_relay_events FOR INSERT
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'client_requester')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

-- Align `service_order_items`, `work_item_sla_timers`, `work_item_timeline_entries`,
-- and `work_item_attachments` with `work_items_select` parent visibility & requester scoping!
DROP POLICY IF EXISTS order_items_select ON public.service_order_items;
CREATE POLICY order_items_select ON public.service_order_items FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR EXISTS (
                SELECT 1
                  FROM public.work_items w
                 WHERE w.tenant_id = service_order_items.tenant_id
                   AND w.id = service_order_items.order_work_item_id
            )
        )
    );

DROP POLICY IF EXISTS sla_timers_select ON public.work_item_sla_timers;
CREATE POLICY sla_timers_select ON public.work_item_sla_timers FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR EXISTS (
                SELECT 1
                  FROM public.work_items w
                 WHERE w.tenant_id = work_item_sla_timers.tenant_id
                   AND w.id = work_item_sla_timers.work_item_id
            )
        )
    );

DROP POLICY IF EXISTS timeline_select ON public.work_item_timeline_entries;
CREATE POLICY timeline_select ON public.work_item_timeline_entries FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (
                app.current_scope_mode() IN ('client_it', 'client_approver')
                AND visibility IN ('tenant_internal', 'public_requester')
                AND EXISTS (
                    SELECT 1
                      FROM public.work_items w
                     WHERE w.tenant_id = work_item_timeline_entries.tenant_id
                       AND w.id = work_item_timeline_entries.work_item_id
                )
            )
            OR (
                app.current_scope_mode() = 'client_requester'
                AND visibility = 'public_requester'
                AND EXISTS (
                    SELECT 1
                      FROM public.work_items w
                     WHERE w.tenant_id = work_item_timeline_entries.tenant_id
                       AND w.id = work_item_timeline_entries.work_item_id
                )
            )
        )
    );

DROP POLICY IF EXISTS timeline_insert ON public.work_item_timeline_entries;
CREATE POLICY timeline_insert ON public.work_item_timeline_entries FOR INSERT
    WITH CHECK (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (
                app.current_scope_mode() IN ('client_it', 'client_approver')
                AND visibility IN ('tenant_internal', 'public_requester')
                AND author_kind = 'human'
                AND author_pseudonym_id = app.require_actor_pseudonym()
                AND EXISTS (
                    SELECT 1
                      FROM public.work_items w
                     WHERE w.tenant_id = work_item_timeline_entries.tenant_id
                       AND w.id = work_item_timeline_entries.work_item_id
                )
            )
            OR (
                app.current_scope_mode() = 'client_requester'
                AND visibility = 'public_requester'
                AND entry_type = 'comment'
                AND author_kind = 'human'
                AND author_pseudonym_id = app.require_actor_pseudonym()
                AND EXISTS (
                    SELECT 1
                      FROM public.work_items w
                     WHERE w.tenant_id = work_item_timeline_entries.tenant_id
                       AND w.id = work_item_timeline_entries.work_item_id
                )
            )
        )
    );

DROP POLICY IF EXISTS attachments_select ON public.work_item_attachments;
CREATE POLICY attachments_select ON public.work_item_attachments FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (
                app.current_scope_mode() IN ('client_it', 'client_approver')
                AND visibility IN ('tenant_internal', 'public_requester')
                AND EXISTS (
                    SELECT 1
                      FROM public.work_items w
                     WHERE w.tenant_id = work_item_attachments.tenant_id
                       AND w.id = work_item_attachments.work_item_id
                )
            )
            OR (
                app.current_scope_mode() = 'client_requester'
                AND visibility = 'public_requester'
                AND EXISTS (
                    SELECT 1
                      FROM public.work_items w
                     WHERE w.tenant_id = work_item_attachments.tenant_id
                       AND w.id = work_item_attachments.work_item_id
                )
            )
        )
    );

DROP POLICY IF EXISTS attachments_insert ON public.work_item_attachments;
CREATE POLICY attachments_insert ON public.work_item_attachments FOR INSERT
    WITH CHECK (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND uploaded_by_pseudonym = app.require_actor_pseudonym()
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            OR (
                app.current_scope_mode() IN ('client_it', 'client_approver')
                AND visibility IN ('tenant_internal', 'public_requester')
                AND EXISTS (
                    SELECT 1
                      FROM public.work_items w
                     WHERE w.tenant_id = work_item_attachments.tenant_id
                       AND w.id = work_item_attachments.work_item_id
                )
            )
            OR (
                app.current_scope_mode() = 'client_requester'
                AND visibility = 'public_requester'
                AND EXISTS (
                    SELECT 1
                      FROM public.work_items w
                     WHERE w.tenant_id = work_item_attachments.tenant_id
                       AND w.id = work_item_attachments.work_item_id
                )
            )
        )
    );

DROP POLICY IF EXISTS attachments_update ON public.work_item_attachments;
CREATE POLICY attachments_update ON public.work_item_attachments FOR UPDATE
    USING (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (
                app.current_scope_mode() IN ('client_it', 'client_approver', 'client_requester')
                AND uploaded_by_pseudonym = app.require_actor_pseudonym()
                AND EXISTS (
                    SELECT 1
                      FROM public.work_items w
                     WHERE w.tenant_id = work_item_attachments.tenant_id
                       AND w.id = work_item_attachments.work_item_id
                )
            )
        )
    )
    WITH CHECK (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (
                app.current_scope_mode() IN ('client_it', 'client_approver', 'client_requester')
                AND uploaded_by_pseudonym = app.require_actor_pseudonym()
            )
        )
    );

-- Allow `client_requester` and `client_approver` to self-register inline PII tokens in `subject_encryption_keys`
-- for their own authorized tenant during ticket/comment submission without reading other subjects' vault rows!
DROP POLICY IF EXISTS std_op_insert ON public.subject_encryption_keys;
CREATE POLICY std_op_insert ON public.subject_encryption_keys FOR INSERT
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it', 'client_approver', 'client_requester')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

-- -----------------------------------------------------------------------------
-- 6. WAL Relay DST-Safe Partitions, Insert-Only Publication & Replicator Grants
-- -----------------------------------------------------------------------------
ALTER TABLE public.wal_relay_events REPLICA IDENTITY DEFAULT;
ALTER PUBLICATION openmsp_wal_pub SET (publish = 'insert', publish_via_partition_root = true);

CREATE INDEX IF NOT EXISTS idx_wal_relay_events_created_at
    ON public.wal_relay_events (created_at);

CREATE OR REPLACE FUNCTION app.ensure_wal_relay_monthly_partition(p_target TIMESTAMPTZ) RETURNS TEXT
LANGUAGE plpgsql STRICT SECURITY DEFINER SET search_path = pg_catalog, public, app AS $$
DECLARE
    v_month_start_utc TIMESTAMP;
    v_month_start     TIMESTAMPTZ;
    v_month_end       TIMESTAMPTZ;
    v_part_name       TEXT;
    v_covered         BOOLEAN;
BEGIN
    IF app.current_scope_mode() NOT IN ('system_projector', 'platform_admin') THEN
        RAISE EXCEPTION 'only system_projector or platform_admin may manage wal_relay_events partitions';
    END IF;

    v_month_start_utc := date_trunc('month', p_target AT TIME ZONE 'UTC');
    v_month_start     := v_month_start_utc AT TIME ZONE 'UTC';
    v_month_end       := (v_month_start_utc + INTERVAL '1 month') AT TIME ZONE 'UTC';
    v_part_name       := format('wal_relay_events_%s', to_char(v_month_start_utc, 'YYYY_MM'));

    PERFORM pg_advisory_xact_lock(hashtext('openmsp_wal_part_' || v_part_name));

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

-- Restrict `openmsp_wal_replicator` function execution strictly to GUC readers & partition helpers
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA app FROM openmsp_wal_replicator;
GRANT EXECUTE ON FUNCTION
    app.current_provider_id(),
    app.write_tenant_id(),
    app.authorized_tenant_ids(),
    app.current_scope_mode(),
    app.requester_visible_work_item_ids(),
    app.ensure_wal_relay_monthly_partition(TIMESTAMPTZ),
    app.prune_relayed_wal_events(TIMESTAMPTZ)
TO openmsp_wal_replicator;

GRANT EXECUTE ON FUNCTION
    app.compute_audit_entry_hash(UUID, BIGINT, TEXT, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, BIGINT, TEXT, TEXT),
    app.reserve_audit_chain_slot(UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB),
    app.get_audit_head_seq(UUID)
TO openmsp_app;

-- -----------------------------------------------------------------------------
-- 7. Stateless Multi-Replica Edge Task Queue (`edge_tasks`) under FORCE RLS
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.edge_tasks (
    tenant_id           UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    raw_token_id        TEXT NOT NULL,
    edge_zone           TEXT NOT NULL,
    agent_execution_id  UUID,
    mcp_tool_name       TEXT NOT NULL,
    envelope_json       JSONB NOT NULL,
    status              TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'leased', 'completed', 'cancelled')),
    leased_until        TIMESTAMPTZ,
    expire_execution_at TIMESTAMPTZ NOT NULL,
    last_heartbeat_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at        TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, raw_token_id),
    FOREIGN KEY (tenant_id, agent_execution_id) REFERENCES public.agent_executions(tenant_id, id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_edge_tasks_zone_poll
    ON public.edge_tasks (tenant_id, edge_zone, status, leased_until, created_at);

ALTER TABLE public.edge_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.edge_tasks FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS edge_tasks_select ON public.edge_tasks;
CREATE POLICY edge_tasks_select ON public.edge_tasks FOR SELECT
    USING (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS edge_tasks_insert ON public.edge_tasks;
CREATE POLICY edge_tasks_insert ON public.edge_tasks FOR INSERT
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS edge_tasks_update ON public.edge_tasks;
CREATE POLICY edge_tasks_update ON public.edge_tasks FOR UPDATE
    USING (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    )
    WITH CHECK (
        app.current_scope_mode() = 'system_projector'
        OR (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator')
            AND tenant_id = app.write_tenant_id()
            AND tenant_id = ANY(app.authorized_tenant_ids())
        )
    );

DROP POLICY IF EXISTS edge_tasks_delete ON public.edge_tasks;
CREATE POLICY edge_tasks_delete ON public.edge_tasks FOR DELETE
    USING (
        app.current_scope_mode() IN ('system_projector', 'platform_admin')
        AND (app.current_scope_mode() = 'system_projector' OR tenant_id = ANY(app.authorized_tenant_ids()))
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.edge_tasks TO openmsp_app;

UPDATE public.store_metadata SET schema_version = '0.3.2', updated_at = now() WHERE singleton_key = true;

COMMIT;
