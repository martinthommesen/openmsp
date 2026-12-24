BEGIN;

-- A priority edit must not reclassify the original incident. A later version
-- provides no evidence of the original priority, so leave it unknown.
ALTER TABLE public.work_items ADD COLUMN opening_priority SMALLINT CHECK (opening_priority BETWEEN 1 AND 5);
UPDATE public.work_items SET opening_priority = priority WHERE version = 1;

CREATE FUNCTION app.capture_opening_priority() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.opening_priority := NEW.priority;
    ELSIF NEW.opening_priority IS DISTINCT FROM OLD.opening_priority THEN
        RAISE EXCEPTION 'opening priority is immutable';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER work_item_opening_priority BEFORE INSERT OR UPDATE OF opening_priority
    ON public.work_items FOR EACH ROW EXECUTE FUNCTION app.capture_opening_priority();

-- The two independent conditions for a billable seat can each change more
-- than once. Keep only pseudonymous state transitions, never user profiles.
CREATE TABLE public.usage_seat_events (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES public.tenants(id) ON DELETE CASCADE,
    subject_id UUID NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('key', 'directory')),
    effective_at TIMESTAMPTZ NOT NULL,
    active BOOLEAN NOT NULL
);
CREATE INDEX usage_seat_latest ON public.usage_seat_events
    (tenant_id, subject_id, source, effective_at DESC, id DESC) INCLUDE (active);

INSERT INTO public.usage_seat_events (tenant_id, subject_id, source, effective_at, active)
    SELECT tenant_id, subject_pseudonym_id, 'key', created_at, true
      FROM public.subject_encryption_keys
    UNION ALL
    SELECT tenant_id, subject_pseudonym_id, 'key', COALESCE(shredded_at, created_at), false
      FROM public.subject_encryption_keys WHERE key_state = 'shredded'
    UNION ALL
    SELECT tenant_id, internal_entity_id, 'directory', updated_at, active
      FROM public.scim_external_identities WHERE resource_kind = 'User';

ALTER TABLE public.usage_seat_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_seat_events FORCE ROW LEVEL SECURITY;
CREATE POLICY seat_events_read ON public.usage_seat_events FOR SELECT
    USING (tenant_id = ANY(app.authorized_tenant_ids())
        AND app.current_scope_mode() IN ('system_projector', 'platform_admin'));
CREATE POLICY seat_events_record ON public.usage_seat_events FOR INSERT
    WITH CHECK (pg_trigger_depth() > 0 AND tenant_id = ANY(app.authorized_tenant_ids()));
GRANT SELECT, INSERT ON public.usage_seat_events TO openmsp_app;

CREATE FUNCTION app.record_metered_key() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.key_state = NEW.key_state THEN
        RETURN NULL;
    END IF;
    INSERT INTO public.usage_seat_events (tenant_id, subject_id, source, effective_at, active)
    VALUES (NEW.tenant_id, NEW.subject_pseudonym_id, 'key',
            CASE WHEN TG_OP = 'INSERT' THEN NEW.created_at
                 WHEN NEW.key_state = 'shredded' THEN COALESCE(NEW.shredded_at, clock_timestamp())
                 ELSE clock_timestamp() END,
            NEW.key_state = 'active');
    RETURN NULL;
END;
$$;
CREATE TRIGGER usage_key_event AFTER INSERT OR UPDATE OF key_state
    ON public.subject_encryption_keys FOR EACH ROW EXECUTE FUNCTION app.record_metered_key();

CREATE FUNCTION app.record_metered_directory() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.resource_kind = 'User' AND OLD.active THEN
            INSERT INTO public.usage_seat_events (tenant_id, subject_id, source, effective_at, active)
            VALUES (OLD.tenant_id, OLD.internal_entity_id, 'directory', clock_timestamp(), false);
        END IF;
    ELSIF NEW.resource_kind = 'User' AND (TG_OP = 'INSERT' OR OLD.active IS DISTINCT FROM NEW.active) THEN
        INSERT INTO public.usage_seat_events (tenant_id, subject_id, source, effective_at, active)
        VALUES (NEW.tenant_id, NEW.internal_entity_id, 'directory', NEW.updated_at, NEW.active);
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER usage_directory_event AFTER INSERT OR DELETE OR UPDATE OF active
    ON public.scim_external_identities FOR EACH ROW EXECUTE FUNCTION app.record_metered_directory();

CREATE INDEX usage_timer_completion ON public.work_item_sla_timers (tenant_id, completed_at)
    WHERE completed_at IS NOT NULL;
CREATE INDEX usage_frame_period ON public.agent_trace_frames (tenant_id, created_at);

COMMIT;
