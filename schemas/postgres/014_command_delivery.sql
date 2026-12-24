BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

ALTER TABLE public.command_idempotency_ledger
    ADD COLUMN operation_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    ADD COLUMN delivery_token text;

-- CreateWorkItemResponse field 1 is a length-delimited WorkItem. Wrap the
-- saved bytes once, preserving the exact work item and all existing keys.
DO $$
DECLARE
    receipt record;
    n integer;
    prefix bytea;
BEGIN
    FOR receipt IN
        SELECT operation_id, octet_length(response_bytes) AS size
          FROM public.command_idempotency_ledger
         WHERE rpc_method = '/openmsp.v1.OperationsService/CreateWorkItem'
           AND status_code = 'COMPLETED' AND response_bytes IS NOT NULL
    LOOP
        n := receipt.size;
        prefix := decode('0a','hex');
        WHILE n >= 128 LOOP
            prefix := prefix || set_byte(decode('00','hex'), 0, 128 | (n & 127));
            n := n >> 7;
        END LOOP;
        UPDATE public.command_idempotency_ledger
           SET response_bytes = prefix || set_byte(decode('00','hex'), 0, n) || response_bytes
         WHERE operation_id = receipt.operation_id;
    END LOOP;
END
$$;

-- Only the dispatcher may read these requests. A command may have several
-- independent, idempotent deliveries and each is acknowledged separately.
CREATE TABLE public.command_deliveries (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    operation_id uuid NOT NULL,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload)='object'),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX command_deliveries_operation ON public.command_deliveries(operation_id);
CREATE INDEX command_deliveries_order ON public.command_deliveries(tenant_id,id);
ALTER TABLE public.command_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.command_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY command_dispatch ON public.command_deliveries
    USING (app.current_scope_mode()='system_projector')
    WITH CHECK (app.current_scope_mode()='system_projector');
GRANT SELECT, INSERT, DELETE ON public.command_deliveries TO openmsp_app;
-- Row-level locks require an UPDATE grant. Only the generated column is eligible.
GRANT UPDATE (id) ON public.command_deliveries TO openmsp_app;
GRANT USAGE ON SEQUENCE public.command_deliveries_id_seq TO openmsp_app;

COMMIT;
