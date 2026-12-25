BEGIN;

-- Writers allocate steps and advance the execution in the same transaction.
-- One small notification covers a batch, including status-only changes.
DROP TRIGGER trg_agent_trace_frames_wal ON public.agent_trace_frames;
DROP FUNCTION app.emit_agent_trace_frame_wal();

CREATE OR REPLACE FUNCTION app.emit_agent_execution_wal() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE'
        AND OLD.status IS NOT DISTINCT FROM NEW.status
        AND OLD.completed_at IS NOT DISTINCT FROM NEW.completed_at
        AND OLD.last_trace_step_index = NEW.last_trace_step_index THEN
        RETURN NEW;
    END IF;

    INSERT INTO public.wal_relay_events (
        tenant_id, nats_subject, visibility, entity_type, entity_id,
        entity_version, operation, tokenized_payload, ce_type
    ) VALUES (
        NEW.tenant_id,
        'openmsp.' || NEW.tenant_id::text || '.agent_traces',
        'msp_internal', 'agent_execution', NEW.id::text,
        GREATEST(1, NEW.last_trace_step_index),
        CASE WHEN TG_OP = 'INSERT' THEN 'upsert' ELSE 'state_change' END,
        jsonb_build_object('last_step_index', NEW.last_trace_step_index),
        'io.openmsp.v1.intelligence.agent_execution'
    );
    RETURN NEW;
END;
$$;

COMMIT;
