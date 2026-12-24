BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

ALTER TABLE public.signals_alarms
    ADD COLUMN source_connector_binding_id uuid,
    ADD CONSTRAINT signals_alarms_source_binding
    FOREIGN KEY (tenant_id, source_connector_binding_id)
    REFERENCES public.connector_bindings (tenant_id, id)
    ON DELETE SET NULL (source_connector_binding_id);

UPDATE public.signals_alarms a
   SET source_connector_binding_id = a.connector_binding_id,
       connector_binding_id = NULL
  FROM public.connector_bindings b
 WHERE (b.tenant_id, b.id) = (a.tenant_id, a.connector_binding_id)
   AND b.connector_type LIKE 'observability.%';

COMMIT;
