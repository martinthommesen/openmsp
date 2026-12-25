BEGIN;

-- Seek within a ticket or across a tenant without reading each run's diagnostics.
CREATE INDEX agent_executions_by_ticket
    ON public.agent_executions (tenant_id, work_item_id, created_at DESC, id DESC)
    WHERE work_item_id IS NOT NULL;

CREATE INDEX agent_executions_by_tenant
    ON public.agent_executions (tenant_id, created_at DESC, id DESC);

COMMIT;
