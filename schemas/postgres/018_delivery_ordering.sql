BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';
-- Grant and revoke operations share a tenant ordering key. Page evaluations
-- use independent operation keys because they read current state under lock.
ALTER TABLE public.command_deliveries ADD COLUMN ordering_key uuid;
UPDATE public.command_deliveries SET ordering_key=tenant_id;
ALTER TABLE public.command_deliveries ALTER COLUMN ordering_key SET NOT NULL;
DROP INDEX public.command_deliveries_order;
CREATE INDEX command_deliveries_order ON public.command_deliveries(tenant_id,ordering_key,id);
COMMIT;
