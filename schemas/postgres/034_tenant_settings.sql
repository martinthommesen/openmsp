BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- The original column default encoded this enum as a string. Go and
-- the JIT evidence query use a numeric enum. Leave terminal records alone.
UPDATE public.tenants
   SET autonomy_governance = jsonb_set(autonomy_governance, '{jit_approval_mode}', '1'::jsonb),
       version = version + 1, updated_at = now()
 WHERE status <> 'shredded'
   AND autonomy_governance->>'jit_approval_mode' = 'self_service_ticket_verified';

-- Only CreateTenant supplies automatic-action limits. A SQL insert with no
-- explicit policy requires supervision.
ALTER TABLE public.tenants
    ALTER COLUMN autonomy_governance SET DEFAULT '{}'::jsonb,
    ADD CONSTRAINT tenant_governance_object CHECK (
        status = 'shredded' OR (
            jsonb_typeof(autonomy_governance) = 'object'
            AND (NOT (autonomy_governance ? 'jit_approval_mode')
                 OR autonomy_governance->'jit_approval_mode' IN ('0', '1', '2', '3'))
        )
    );

-- Match the case-insensitive tenant lookup used for RPCs and TMF links.
CREATE UNIQUE INDEX tenant_provider_slug_lower ON public.tenants (provider_id, lower(slug));

COMMIT;
