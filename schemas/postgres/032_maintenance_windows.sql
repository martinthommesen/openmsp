BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- A stored recurrence was never executed. The operator must decide which
-- dates to schedule. Activating it could suppress real incidents.
LOCK TABLE public.maintenance_windows IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (SELECT FROM public.maintenance_windows
               WHERE NULLIF(btrim(ical_rrule),'') IS NOT NULL) THEN
        RAISE EXCEPTION 'Review and export maintenance recurrences before clearing ical_rrule and applying migration 032';
    END IF;
    IF EXISTS (SELECT FROM public.maintenance_windows
               WHERE window_kind='maintenance_suppress_alarms'
                 AND cardinality(affected_sid_uris)=0) THEN
        RAISE EXCEPTION 'Assign explicit targets to maintenance suppression windows before applying migration 032';
    END IF;
END $$;

ALTER TABLE public.maintenance_windows
    DROP COLUMN ical_rrule,
    ADD COLUMN version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    ADD COLUMN cancelled_at timestamptz,
    ADD CONSTRAINT maintenance_window_scope CHECK (
        window_kind='change_freeze' OR cardinality(affected_sid_uris)>0
    ),
    DROP CONSTRAINT maintenance_windows_tenant_id_title_starts_at_key;

-- Keep the original window for alarm references. A cancelled slot can be reused.
CREATE UNIQUE INDEX scheduled_maintenance_title
    ON public.maintenance_windows(tenant_id,title,starts_at) WHERE cancelled_at IS NULL;
CREATE INDEX scheduled_maintenance_ends
    ON public.maintenance_windows(tenant_id,ends_at) WHERE cancelled_at IS NULL;

COMMIT;
