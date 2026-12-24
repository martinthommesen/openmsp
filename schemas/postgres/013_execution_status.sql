BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

ALTER TABLE public.agent_executions DROP CONSTRAINT agent_executions_status_check;
UPDATE public.agent_executions SET status=lower(status) WHERE status<>lower(status);
ALTER TABLE public.agent_executions ADD CONSTRAINT agent_executions_status_check
    CHECK (status IN ('running','awaiting_approval','waiting_change','dispatched_to_edge',
                     'approved_ready_for_worker','completed','denied','failed','cancelled',
                     'observed_no_action','approval_rejected','approval_expired','remediation_failed'));

-- Edge reports may have appended steps without moving the parent counter.
UPDATE public.agent_executions e
   SET last_trace_step_index=f.last_step
  FROM (SELECT tenant_id, agent_execution_id, max(step_index) AS last_step
          FROM public.agent_trace_frames
         GROUP BY tenant_id, agent_execution_id) f
 WHERE e.tenant_id=f.tenant_id AND e.id=f.agent_execution_id
   AND e.last_trace_step_index<f.last_step;

CREATE OR REPLACE FUNCTION app.emit_agent_execution_wal() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.status IS NOT DISTINCT FROM NEW.status AND OLD.completed_at IS NOT DISTINCT FROM NEW.completed_at THEN
        RETURN NEW;
    END IF;
    INSERT INTO public.wal_relay_events (
        tenant_id,
        nats_subject,
        visibility,
        entity_type,
        entity_id,
        entity_version,
        operation,
        tokenized_payload,
        ce_type
    ) VALUES (
        NEW.tenant_id,
        'openmsp.' || NEW.tenant_id::TEXT || '.agent_traces',
        'msp_internal'::public.visibility_tier,
        'agent_execution',
        NEW.id::TEXT,
        1,
        CASE WHEN TG_OP = 'INSERT' THEN 'upsert' ELSE 'state_change' END,
        jsonb_build_object(
            'tenant_id', NEW.tenant_id::TEXT,
            'agent_execution_id', NEW.id::TEXT,
            'work_item_id', COALESCE(NEW.work_item_id::TEXT, ''),
            'status', NEW.status,
            'terminal', (NEW.completed_at IS NOT NULL)
        ),
        'io.openmsp.v1.intelligence.agent_execution'
    );
    RETURN NEW;
END;
$$;

COMMIT;
