BEGIN;

-- Attempts share an event identity. Only the current lease holder can update
-- its receipt. Existing queued events use the cutover as their enqueue time.
ALTER TABLE public.tmf_webhook_deliveries
    ADD COLUMN claim_id UUID,
    ADD COLUMN queued_at TIMESTAMPTZ NOT NULL DEFAULT now();

COMMIT;
