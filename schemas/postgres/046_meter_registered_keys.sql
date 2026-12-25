BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';
SET LOCAL row_security = off;

-- A grant can reserve a pseudonym long before a profile has a key.
-- Block enrollment while switching the trigger and correcting old events.
LOCK TABLE public.subject_encryption_keys IN SHARE ROW EXCLUSIVE MODE;

CREATE OR REPLACE FUNCTION app.record_metered_key() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    was_active boolean := false;
    is_active boolean := NEW.key_state = 'active' AND COALESCE(NEW.wrapped_dek_ciphertext, '') <> '';
BEGIN
    IF TG_OP = 'UPDATE' THEN
        was_active := OLD.key_state = 'active' AND COALESCE(OLD.wrapped_dek_ciphertext, '') <> '';
    END IF;
    IF is_active = was_active THEN
        RETURN NULL;
    END IF;
    INSERT INTO public.usage_seat_events (tenant_id, subject_id, source, effective_at, active)
    VALUES (NEW.tenant_id, NEW.subject_pseudonym_id, 'key',
            CASE WHEN TG_OP = 'INSERT' THEN NEW.created_at
                 WHEN NEW.key_state = 'shredded' THEN COALESCE(NEW.shredded_at, clock_timestamp())
                 ELSE clock_timestamp() END,
            is_active);
    RETURN NULL;
END;
$$;

DROP TRIGGER usage_key_event ON public.subject_encryption_keys;
CREATE TRIGGER usage_key_event AFTER INSERT OR UPDATE OF key_state, wrapped_dek_ciphertext
    ON public.subject_encryption_keys FOR EACH ROW EXECUTE FUNCTION app.record_metered_key();

-- A higher event ID resolves a tie at the original creation instant.
-- Leave signed statements and the original seat history intact.
INSERT INTO public.usage_seat_events (tenant_id, subject_id, source, effective_at, active)
    SELECT tenant_id, subject_pseudonym_id, 'key', created_at, false
      FROM public.subject_encryption_keys
     WHERE key_state = 'active' AND COALESCE(wrapped_dek_ciphertext, '') = '';

COMMIT;
