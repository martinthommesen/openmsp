BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- A zero origin on a pre-existing subscription cannot distinguish an empty
-- stream at registration from a subscription created without a watermark.
DO $$
DECLARE
    cutoff BIGINT;
BEGIN
    IF EXISTS (SELECT FROM public.tmf_hub_subscriptions WHERE created_seq=0) THEN
        cutoff := NULLIF(current_setting('app.hub_cutover_seq', true), '')::bigint;
        IF cutoff IS NULL OR cutoff < 0 OR EXISTS (
            SELECT FROM public.tmf_hub_subscriptions WHERE created_seq=0 AND last_dispatched_seq > cutoff
        ) THEN
            RAISE EXCEPTION 'Set app.hub_cutover_seq to the drained OPENMSP_WAL last sequence. See docs/operations/stateful-services.md.';
        END IF;
        UPDATE public.tmf_hub_subscriptions
           SET created_seq=cutoff, last_dispatched_seq=cutoff WHERE created_seq=0;
    END IF;
END;
$$;
COMMIT;
