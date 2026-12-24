BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- The last responder and exhaustion share a step but have distinct receipts.
ALTER TABLE public.oncall_notification_outbox
    DROP CONSTRAINT oncall_notification_outbox_tenant_id_page_id_cycle_index_st_key,
    ADD COLUMN page_status text NOT NULL DEFAULT 'TRIGGERED'
        CHECK (page_status IN ('TRIGGERED', 'EXHAUSTED', 'ACKNOWLEDGED', 'RESOLVED')),
    ADD COLUMN claim_id uuid,
    ADD COLUMN claimed_until timestamptz,
    ADD CONSTRAINT oncall_notification_claim CHECK (
        (claim_id IS NULL AND claimed_until IS NULL) OR
        (claim_id IS NOT NULL AND claimed_until IS NOT NULL AND status = 'PENDING')
    );

-- The original trigger did not record its initial operation on the page.
-- Retain all receipts, including abandoned deliveries for superseded steps.
UPDATE public.oncall_notification_outbox
   SET operation_id = page_id::text || ':c' || cycle_index || ':s' || step_number
 WHERE btrim(operation_id) = '';

ALTER TABLE public.oncall_notification_outbox
    ALTER COLUMN operation_id DROP DEFAULT,
    ALTER COLUMN page_status DROP DEFAULT,
    ADD CONSTRAINT oncall_notification_operation CHECK (btrim(operation_id) <> ''),
    ADD CONSTRAINT oncall_notification_unique_op UNIQUE (tenant_id, page_id, operation_id);

UPDATE public.incident_pages p
   SET last_operation_id = o.operation_id
  FROM public.oncall_notification_outbox o
 WHERE p.tenant_id = o.tenant_id AND p.id = o.page_id
   AND p.status = o.page_status AND p.current_cycle = o.cycle_index AND p.current_step = o.step_number
   AND coalesce(p.last_operation_id, '') = '';

UPDATE public.oncall_notification_outbox o
   SET status = 'CANCELLED', updated_at = now()
  FROM public.incident_pages p
 WHERE p.tenant_id = o.tenant_id AND p.id = o.page_id AND o.status = 'PENDING'
   AND (p.status, p.current_cycle, p.current_step, p.last_operation_id)
       IS DISTINCT FROM (o.page_status, o.cycle_index, o.step_number, o.operation_id);

-- All page writers, including work item transitions, hold the page lock
-- before touching the outbox. Fence in-flight claims in the same transaction.
CREATE FUNCTION app.cancel_superseded_pages() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.oncall_notification_outbox
       SET status = 'CANCELLED', claim_id = NULL, claimed_until = NULL, updated_at = now()
     WHERE tenant_id = NEW.tenant_id AND page_id = NEW.id AND status = 'PENDING'
       AND (page_status, cycle_index, step_number, operation_id)
           IS DISTINCT FROM (NEW.status, NEW.current_cycle, NEW.current_step, NEW.last_operation_id);
    RETURN NEW;
END
$$;

CREATE TRIGGER cancel_superseded_pages
    AFTER UPDATE OF status, current_cycle, current_step, last_operation_id ON public.incident_pages
    FOR EACH ROW EXECUTE FUNCTION app.cancel_superseded_pages();
COMMIT;
