BEGIN;

ALTER TABLE public.agent_executions DROP CONSTRAINT agent_executions_status_check;
ALTER TABLE public.agent_executions ADD CONSTRAINT agent_executions_status_check
    CHECK (status IN ('running','awaiting_approval','waiting_change','dispatched_to_edge',
                     'approved_ready_for_worker','completed','denied','failed','cancelled',
                     'observed_no_action','approval_rejected','approval_expired','remediation_failed',
                     'reconciliation_required'));

CREATE INDEX incident_alarm_membership ON public.signals_alarms (tenant_id,work_item_id,id)
    WHERE work_item_id IS NOT NULL;

COMMIT;
