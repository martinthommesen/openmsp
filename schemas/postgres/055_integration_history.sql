BEGIN;

CREATE INDEX IF NOT EXISTS idx_connector_bindings_history
    ON public.connector_bindings (tenant_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_tmf_hub_subscriptions_history
    ON public.tmf_hub_subscriptions (tenant_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_tmf_hub_subscriptions_api_history
    ON public.tmf_hub_subscriptions (tenant_id, tmf_api_code, created_at DESC, id DESC);

COMMIT;
