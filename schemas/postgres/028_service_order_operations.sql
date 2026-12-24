BEGIN;

-- Only newly accepted items have authoritative plans. Drain older order
-- histories before rollout. Never infer a provider for a historical item.
CREATE INDEX service_order_target ON public.service_order_items (tenant_id, target_cfs_uri);

CREATE TABLE public.service_order_operations (
    tenant_id UUID NOT NULL,
    order_work_item_id UUID NOT NULL,
    item_code TEXT NOT NULL,
    plan JSONB NOT NULL CHECK (jsonb_typeof(plan) = 'object'),
    journal JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(journal) = 'object'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, order_work_item_id, item_code),
    FOREIGN KEY (tenant_id, order_work_item_id, item_code)
        REFERENCES public.service_order_items (tenant_id, order_work_item_id, item_code) ON DELETE CASCADE
);
ALTER TABLE public.service_order_operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.service_order_operations FORCE ROW LEVEL SECURITY;

CREATE POLICY order_accept ON public.service_order_operations FOR INSERT
    WITH CHECK (tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND journal = '{}'::jsonb);

CREATE POLICY order_worker_read ON public.service_order_operations FOR SELECT
    USING (tenant_id = ANY(app.authorized_tenant_ids())
        AND app.current_actor_role() IN ('agent_worker','system_temporal_worker'));

CREATE POLICY order_worker_write ON public.service_order_operations FOR UPDATE
    USING (tenant_id = ANY(app.authorized_tenant_ids())
        AND app.current_actor_role() IN ('agent_worker','system_temporal_worker'))
    WITH CHECK (tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND app.current_actor_role() IN ('agent_worker','system_temporal_worker'));

REVOKE ALL ON public.service_order_operations FROM PUBLIC, openmsp_app;
GRANT SELECT, INSERT (tenant_id, order_work_item_id, item_code, plan),
      UPDATE (journal, updated_at)
    ON public.service_order_operations TO openmsp_app;
COMMIT;
