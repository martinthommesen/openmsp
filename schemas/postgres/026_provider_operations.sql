BEGIN;

-- A reservation never expires into permission to resubmit. A lost response
-- leaves an operation to reconcile by ID, even after a worker is replaced.
CREATE TABLE public.provider_operations (
    tenant_id UUID NOT NULL,
    agent_execution_id UUID NOT NULL,
    operation_id UUID NOT NULL UNIQUE,
    attempt_id UUID NOT NULL,
    operation_name TEXT NOT NULL,
    connector_binding_id UUID NOT NULL,
    connector_binding_version BIGINT NOT NULL CHECK (connector_binding_version > 0),
    intent_digest TEXT NOT NULL,
    provider_output TEXT CHECK (jsonb_typeof(provider_output::jsonb) = 'object'),
    reserved_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    recorded_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, agent_execution_id),
    FOREIGN KEY (tenant_id, agent_execution_id)
        REFERENCES public.agent_executions (tenant_id, id) ON DELETE CASCADE,
    CHECK ((provider_output IS NULL) = (recorded_at IS NULL))
);

ALTER TABLE public.provider_operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.provider_operations FORCE ROW LEVEL SECURITY;
CREATE POLICY provider_worker ON public.provider_operations FOR ALL
    USING (tenant_id = ANY(app.authorized_tenant_ids())
        AND app.current_actor_role() IN ('agent_worker', 'system_temporal_worker'))
    WITH CHECK (tenant_id = ANY(app.authorized_tenant_ids())
        AND tenant_id = app.write_tenant_id()
        AND app.current_actor_role() IN ('agent_worker', 'system_temporal_worker'));
REVOKE ALL ON public.provider_operations FROM PUBLIC, openmsp_app;
GRANT SELECT, INSERT, UPDATE (provider_output, recorded_at)
    ON public.provider_operations TO openmsp_app;

COMMIT;
