BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- Keep the original observation instant. Replacing it with the row's last
-- write time would make old events look recent during a cold projection.
UPDATE public.graph_snapshots
   SET merged_state = (merged_state - 'last_observed_unix') ||
       jsonb_build_object('last_observed_epoch_ms', (merged_state->>'last_observed_unix')::bigint * 1000)
 WHERE merged_state ? 'last_observed_unix';

COMMIT;
