BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- Empty target lists have no matching rules and use the default timer.
UPDATE public.sla_policies SET target_matrix='[]'::jsonb WHERE target_matrix='{}'::jsonb;
ALTER TABLE public.sla_policies ADD CONSTRAINT sla_targets_are_a_list
    CHECK (jsonb_typeof(target_matrix)='array');

COMMIT;
