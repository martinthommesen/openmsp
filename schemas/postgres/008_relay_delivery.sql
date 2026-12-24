BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- No timestamp scan can establish commit order for existing rows. Require
-- operators to account for every delivery before switching the relay over.
LOCK TABLE public.wal_relay_events IN SHARE ROW EXCLUSIVE MODE;
DO $$
BEGIN
    IF to_regclass('public.wal_relay_pending') IS NULL
       AND EXISTS (SELECT FROM public.wal_relay_events) THEN
        IF current_setting('app.relay_drained', true) IS DISTINCT FROM 'on' THEN
            RAISE EXCEPTION 'Drain the existing WAL relay before migration 008. Follow docs/operations/stateful-services.md and set app.relay_drained=on for the migration session.';
        END IF;
        UPDATE public.store_metadata SET store_epoch_id=gen_random_uuid(), updated_at=now() WHERE singleton_key;
    END IF;
END;
$$;

-- A recreated logical slot cannot decode transactions that committed before
-- its consistent point. Retain only undelivered event references, with an
-- ordering independent of transaction start time and UUID generation.
CREATE TABLE IF NOT EXISTS public.wal_relay_pending (
    position   BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id   UUID NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (event_id, created_at) REFERENCES public.wal_relay_events(event_id, created_at) ON DELETE CASCADE
);
ALTER TABLE public.wal_relay_pending ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.wal_relay_pending FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS relay_pending_read ON public.wal_relay_pending;
CREATE POLICY relay_pending_read ON public.wal_relay_pending FOR SELECT
    USING (app.current_scope_mode() = 'system_projector');
DROP POLICY IF EXISTS relay_pending_ack ON public.wal_relay_pending;
CREATE POLICY relay_pending_ack ON public.wal_relay_pending FOR DELETE
    USING (app.current_scope_mode() = 'system_projector');
DROP POLICY IF EXISTS relay_pending_enqueue ON public.wal_relay_pending;
CREATE POLICY relay_pending_enqueue ON public.wal_relay_pending FOR INSERT WITH CHECK (true);
REVOKE ALL ON public.wal_relay_pending FROM PUBLIC, openmsp_app;
GRANT SELECT, DELETE ON public.wal_relay_pending TO openmsp_app;

CREATE OR REPLACE FUNCTION app.queue_relay_delivery() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    -- Only serialize the final commit phase. The transaction lock is held
    -- through commit, so a later position cannot become visible first.
    PERFORM pg_advisory_xact_lock(177446, 1);
    INSERT INTO public.wal_relay_pending(event_id, created_at)
    VALUES (NEW.event_id, NEW.created_at);
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION app.queue_relay_delivery() FROM PUBLIC;

DROP TRIGGER IF EXISTS queue_relay_delivery ON public.wal_relay_events;
CREATE CONSTRAINT TRIGGER queue_relay_delivery AFTER INSERT ON public.wal_relay_events
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION app.queue_relay_delivery();

-- A crash between slot creation and the final publish must resume recovery.
ALTER TABLE public.store_metadata ADD COLUMN IF NOT EXISTS wal_recovery_required BOOLEAN NOT NULL DEFAULT false;

CREATE OR REPLACE FUNCTION app.prune_relayed_wal_events(p_before TIMESTAMPTZ) RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    removed BIGINT;
BEGIN
    IF app.current_scope_mode() NOT IN ('system_projector', 'platform_admin') THEN
        RAISE EXCEPTION 'only relay maintenance may prune the outbox';
    END IF;
    DELETE FROM public.wal_relay_events e
     WHERE e.created_at < p_before
       AND NOT EXISTS (SELECT FROM public.wal_relay_pending p WHERE p.event_id = e.event_id);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END;
$$;
COMMIT;
