-- =============================================================================
-- OpenMSP Milestone 3 Migration (v0.4.0 Hardened):
--   1. Hybrid RRF FTS/GDPR Indexes & Hardened Knowledge RLS (`client_approver` & tenant-scoped DELETE)
--   2. Fair Paginated SLA Ticker Index (`last_resumed_at ASC, id ASC`)
--   3. Deduplicated TMF `/hub` CloudEvents Webhook Deliveries (`uidx_webhook_deliveries_sub_seq`)
--   4. Sealed Approval Capability Envelopes, Idempotent Execution-Bound JTIs &
--      Monotonic `lease_epoch` At-Most-Once Edge Task Fencing
-- =============================================================================

BEGIN;

-- 1. Outbound TMF `/hub` CloudEvents Webhook Deliveries
ALTER TABLE public.tmf_webhook_deliveries
    ADD COLUMN IF NOT EXISTS ce_type       TEXT NOT NULL DEFAULT 'io.openmsp.v1.event',
    ADD COLUMN IF NOT EXISTS event_payload JSONB NOT NULL DEFAULT '{}'::JSONB,
    ADD COLUMN IF NOT EXISTS last_error    TEXT;

DROP INDEX IF EXISTS public.idx_webhook_deliveries_due;
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due
    ON public.tmf_webhook_deliveries (tenant_id, next_attempt_at ASC, id ASC)
    WHERE status = 'pending';

CREATE UNIQUE INDEX IF NOT EXISTS uidx_webhook_deliveries_sub_seq
    ON public.tmf_webhook_deliveries (tenant_id, subscription_id, jetstream_seq)
    WHERE jetstream_seq > 0;

-- 2. Fair Multi-Pod Business-Calendar SLA Ticker Index
DROP INDEX IF EXISTS public.idx_sla_timers_running;
CREATE INDEX IF NOT EXISTS idx_sla_timers_running
    ON public.work_item_sla_timers (tenant_id, last_resumed_at ASC, id ASC)
    WHERE completed_at IS NULL;

-- 3. Knowledge Base Hybrid RRF & GDPR Indexes + Hardened RLS Policies
CREATE INDEX IF NOT EXISTS idx_knowledge_entries_fts
    ON public.knowledge_entries
    USING gin (to_tsvector('simple', coalesce(title, '') || ' ' || coalesce(body_tokenized_markdown, '')));

CREATE INDEX IF NOT EXISTS idx_knowledge_entries_ref_subjects
    ON public.knowledge_entries
    USING gin (referenced_subjects);

ALTER TABLE public.knowledge_entries
    DROP CONSTRAINT IF EXISTS knowledge_entries_entry_kind_check;

ALTER TABLE public.knowledge_entries
    ADD CONSTRAINT knowledge_entries_entry_kind_check
    CHECK (entry_kind IN ('runbook', 'postmortem', 'faq', 'known_error', 'provider_shared_runbook'));

DROP POLICY IF EXISTS knowledge_select ON public.knowledge_entries;
CREATE POLICY knowledge_select ON public.knowledge_entries FOR SELECT
    USING (
        provider_id = app.current_provider_id()
        AND (tenant_id IS NULL OR tenant_id = ANY(app.authorized_tenant_ids()))
        AND (
            app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
            OR (app.current_scope_mode() IN ('client_it', 'client_approver') AND visibility IN ('tenant_internal', 'public_requester'))
            OR (app.current_scope_mode() = 'client_requester' AND visibility = 'public_requester')
        )
    );

DROP POLICY IF EXISTS knowledge_delete ON public.knowledge_entries;
CREATE POLICY knowledge_delete ON public.knowledge_entries FOR DELETE
    USING (
        provider_id = app.current_provider_id()
        AND (
            (tenant_id IS NULL AND app.current_scope_mode() = 'platform_admin')
            OR (
                tenant_id = app.write_tenant_id()
                AND tenant_id = ANY(app.authorized_tenant_ids())
                AND (
                    app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'system_projector')
                    OR (app.current_scope_mode() = 'client_it' AND visibility IN ('tenant_internal', 'public_requester'))
                )
            )
        )
    );

-- 4. Execution-Bound Idempotent Single-Use Capability JTI Ledger
ALTER TABLE public.consumed_capability_tokens
    ADD COLUMN IF NOT EXISTS agent_execution_id UUID;

-- 5. Sealed Post-Quorum Capability Envelope Storage (Zero Bearer Tokens on WAL/NATS!)
ALTER TABLE public.approval_requests
    ADD COLUMN IF NOT EXISTS sealed_capability_token TEXT,
    ADD COLUMN IF NOT EXISTS dispatched_edge_task_id TEXT;

-- 6. Monotonic `lease_epoch` Fencing & Idempotent Enqueue on `edge_tasks`
ALTER TABLE public.edge_tasks
    ADD COLUMN IF NOT EXISTS lease_epoch     BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS mutation_class  TEXT NOT NULL DEFAULT 'state_mutation',
    ADD COLUMN IF NOT EXISTS idempotency_key TEXT;

ALTER TABLE public.edge_tasks
    DROP CONSTRAINT IF EXISTS edge_tasks_status_check;

ALTER TABLE public.edge_tasks
    ADD CONSTRAINT edge_tasks_status_check
    CHECK (status IN ('queued', 'leased', 'completed', 'cancelled', 'failed'));

CREATE UNIQUE INDEX IF NOT EXISTS uidx_edge_tasks_idempotency
    ON public.edge_tasks (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL AND idempotency_key <> '';

UPDATE public.store_metadata
   SET schema_version = '0.4.0',
       updated_at     = now()
 WHERE singleton_key = true;

COMMIT;
