BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';
SET LOCAL row_security = off;

ALTER TABLE public.business_calendars
    ADD COLUMN version bigint NOT NULL DEFAULT 1 CHECK (version > 0);

-- Sunday is ISO day seven. Preserve the order of both arrays and all
-- other window properties while converting old zero-based Sundays.
UPDATE public.business_calendars c
   SET weekly_windows = (
       SELECT jsonb_agg(
           CASE WHEN w @> '{"days":[0]}' THEN
               jsonb_set(w, '{days}', (
                   SELECT jsonb_agg(CASE WHEN day = '0'::jsonb THEN '7'::jsonb ELSE day END ORDER BY pos)
                     FROM jsonb_array_elements(w->'days') WITH ORDINALITY AS d(day,pos)
               ))
           ELSE w END ORDER BY idx)
         FROM jsonb_array_elements(c.weekly_windows) WITH ORDINALITY AS windows(w,idx)
   )
 WHERE c.weekly_windows @> '[{"days":[0]}]';

-- Removing a referenced calendar or policy would otherwise turn active
-- obligations into continuous clocks without changing their ticket versions.
ALTER TABLE public.sla_policies
    DROP CONSTRAINT sla_policies_tenant_calendar_fkey,
    ADD CONSTRAINT sla_policies_tenant_calendar_fkey
        FOREIGN KEY (tenant_id, calendar_id) REFERENCES public.business_calendars(tenant_id, id),
    ADD CONSTRAINT sla_policy_validity CHECK (valid_until IS NULL OR valid_until > valid_from),
    ADD CONSTRAINT sla_policy_version CHECK (version > 0);

ALTER TABLE public.work_items
    DROP CONSTRAINT work_items_tenant_sla_policy_fkey,
    ADD CONSTRAINT work_items_tenant_sla_policy_fkey
        FOREIGN KEY (tenant_id, sla_policy_id) REFERENCES public.sla_policies(tenant_id, id);

COMMIT;
