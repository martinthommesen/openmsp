BEGIN;

-- The reporting binding identifies where the evidence came from, even after
-- retirement. Check ownership at ingestion without nulling historical IDs on
-- deletion. The independent remediation target still has a live foreign key.
ALTER TABLE public.signals_alarms DROP CONSTRAINT signals_alarms_source_binding;
CREATE FUNCTION app.guard_alarm_source() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND
       (NEW.tenant_id, NEW.source_connector_binding_id) IS DISTINCT FROM
       (OLD.tenant_id, OLD.source_connector_binding_id) THEN
        RAISE EXCEPTION 'alarm origin is immutable' USING ERRCODE = '23514';
    END IF;

    IF NEW.source_connector_binding_id IS NOT NULL THEN
        PERFORM 1 FROM public.connector_bindings
         WHERE tenant_id = NEW.tenant_id AND id = NEW.source_connector_binding_id
           AND enabled
         FOR SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'alarm source is missing or disabled'
                USING ERRCODE = '23503', CONSTRAINT = 'alarm_source_required';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER guard_alarm_source
BEFORE INSERT OR UPDATE OF tenant_id, source_connector_binding_id
ON public.signals_alarms FOR EACH ROW EXECUTE FUNCTION app.guard_alarm_source();

DROP INDEX public.uidx_signals_alarms_active_dedup;
CREATE UNIQUE INDEX uidx_signals_alarms_active_dedup
    ON public.signals_alarms (tenant_id, source_connector_binding_id, dedup_fingerprint)
    NULLS NOT DISTINCT WHERE alarm_state IN ('raised', 'updated');

COMMIT;
