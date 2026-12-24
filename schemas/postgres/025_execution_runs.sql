BEGIN;

-- A Temporal workflow ID may be reused. Keep each run's trace and receipts
-- under an immutable execution ID, including after the workflow restarts.
ALTER TABLE public.agent_executions
    DROP CONSTRAINT agent_executions_tenant_id_temporal_workflow_id_key,
    ADD CONSTRAINT agent_executions_temporal_run_key
        UNIQUE (tenant_id, temporal_workflow_id, temporal_run_id);

COMMIT;
