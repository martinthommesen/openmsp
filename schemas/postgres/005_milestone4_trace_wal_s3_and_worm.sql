-- =============================================================================
-- OpenMSP Milestone 4 Migration (v0.5.0):
--   1. Transactional WAL Relay Triggers on `agent_trace_frames` & `agent_executions`
--      for Multi-Pod Commit-LSN Live `StreamAgentTrace` Tailing
--   2. Verified S3 Attachment Metadata, 30m Orphan Reaper Index & Hardened DELETE RLS
--   3. Contiguous RFC-6962 WORM Merkle Anchor Constraints, Trigger & `worm_bundle_sha256`
-- =============================================================================

BEGIN;

-- 1. Verified S3 Attachment Metadata, Reaper Index & Hardened DELETE RLS
ALTER TABLE public.work_item_attachments
    ADD COLUMN IF NOT EXISTS verified_at           TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS verified_content_type TEXT,
    ADD COLUMN IF NOT EXISTS quarantine_reason     TEXT;

CREATE INDEX IF NOT EXISTS idx_attachments_pending_reaper
    ON public.work_item_attachments (created_at ASC, id ASC)
    WHERE upload_status = 'pending_upload';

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
                    app.current_scope_mode() IN ('client_it', 'client_approver', 'client_requester')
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
                    app.current_scope_mode() IN ('client_it', 'client_approver', 'client_requester')
                    AND uploaded_by_pseudonym = NULLIF(current_setting('app.current_actor_pseudonym', true), '')::UUID
                )
            )
        )
    );

DROP POLICY IF EXISTS attachments_delete ON public.work_item_attachments;
CREATE POLICY attachments_delete ON public.work_item_attachments FOR DELETE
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
    );

-- 2. Contiguous Non-Overlapping RFC-6962 WORM Merkle Anchor Constraints & Bundle Digest
ALTER TABLE public.audit_merkle_anchors
    ADD COLUMN IF NOT EXISTS worm_bundle_sha256 TEXT;

UPDATE public.audit_merkle_anchors
   SET worm_bundle_sha256 = repeat('0', 64)
 WHERE worm_bundle_sha256 IS NULL OR worm_bundle_sha256 !~ '^[0-9a-fA-F]{64}$';

ALTER TABLE public.audit_merkle_anchors
    ALTER COLUMN worm_bundle_sha256 SET NOT NULL;

ALTER TABLE public.audit_merkle_anchors
    DROP CONSTRAINT IF EXISTS audit_merkle_anchors_worm_bundle_sha256_check;

ALTER TABLE public.audit_merkle_anchors
    ADD CONSTRAINT audit_merkle_anchors_worm_bundle_sha256_check
    CHECK (worm_bundle_sha256 ~ '^[0-9a-fA-F]{64}$');

ALTER TABLE public.audit_merkle_anchors
    DROP CONSTRAINT IF EXISTS audit_merkle_anchors_seq_range_check;

ALTER TABLE public.audit_merkle_anchors
    ADD CONSTRAINT audit_merkle_anchors_seq_range_check
    CHECK (from_seq >= 1 AND to_seq >= from_seq);

CREATE UNIQUE INDEX IF NOT EXISTS uidx_audit_merkle_anchors_from_seq
    ON public.audit_merkle_anchors (tenant_id, from_seq);

CREATE INDEX IF NOT EXISTS idx_audit_merkle_anchors_tenant_to_seq
    ON public.audit_merkle_anchors (tenant_id, to_seq DESC);

CREATE OR REPLACE FUNCTION app.enforce_merkle_anchor_contiguity() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
    v_last_to_seq BIGINT;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('merkle_anchor:' || NEW.tenant_id::TEXT));
    SELECT COALESCE(MAX(to_seq), 0)
      INTO v_last_to_seq
      FROM public.audit_merkle_anchors
     WHERE tenant_id = NEW.tenant_id;

    IF NEW.from_seq <> v_last_to_seq + 1 THEN
        RAISE EXCEPTION 'non-contiguous audit_merkle_anchors range: expected from_seq=%, got %',
            v_last_to_seq + 1, NEW.from_seq
            USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_merkle_anchors_contiguity ON public.audit_merkle_anchors;
CREATE TRIGGER trg_audit_merkle_anchors_contiguity
    BEFORE INSERT ON public.audit_merkle_anchors
    FOR EACH ROW EXECUTE FUNCTION app.enforce_merkle_anchor_contiguity();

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

-- 3. Transactional WAL Relay Emission for Multi-Pod Live `StreamAgentTrace`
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

DROP TRIGGER IF EXISTS trg_agent_trace_frames_wal ON public.agent_trace_frames;
CREATE TRIGGER trg_agent_trace_frames_wal
    AFTER INSERT OR UPDATE ON public.agent_trace_frames
    FOR EACH ROW EXECUTE FUNCTION app.emit_agent_trace_frame_wal();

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
            'terminal', (NEW.status IN ('completed', 'denied', 'failed', 'cancelled'))
        ),
        'io.openmsp.v1.intelligence.agent_execution'
    );
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_agent_executions_wal ON public.agent_executions;
CREATE TRIGGER trg_agent_executions_wal
    AFTER INSERT OR UPDATE ON public.agent_executions
    FOR EACH ROW EXECUTE FUNCTION app.emit_agent_execution_wal();

UPDATE public.store_metadata
   SET schema_version = '0.5.0',
       updated_at     = now()
 WHERE singleton_key = true;

COMMIT;
