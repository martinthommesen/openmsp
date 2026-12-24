BEGIN;

CREATE INDEX tmf_webhook_deliveries_history
    ON public.tmf_webhook_deliveries (tenant_id, subscription_id, id DESC);

COMMIT;
