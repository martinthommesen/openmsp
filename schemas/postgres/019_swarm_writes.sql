BEGIN;

-- Updating propagation and locking a membership for a child write require
-- the same visibility as attaching the two tickets.
CREATE POLICY swarms_update ON public.cross_tenant_incident_swarms FOR UPDATE
    USING (
        provider_id = app.current_provider_id()
        AND app.current_scope_mode() IN ('platform_admin', 'triage_operator')
        AND master_tenant_id = ANY(app.authorized_tenant_ids())
        AND child_tenant_id = ANY(app.authorized_tenant_ids())
    );

COMMIT;
