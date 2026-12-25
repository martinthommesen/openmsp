BEGIN;

-- A maintenance alarm may already have a manual page when the first
-- post-maintenance event links it to a ticket. Keep its active slot.
CREATE UNIQUE INDEX uidx_incident_pages_alarm
    ON public.incident_pages (tenant_id, alarm_id, escalation_policy_id)
    WHERE alarm_id IS NOT NULL AND status IN ('TRIGGERED', 'ACKNOWLEDGED');

COMMIT;
