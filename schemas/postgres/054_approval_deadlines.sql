BEGIN;

-- A peer access request has no execution to close it at its deadline.
CREATE INDEX approval_deadlines
    ON public.approval_requests (expires_at, id) WHERE status = 'pending';

CREATE INDEX approval_history_by_tenant
    ON public.approval_requests (tenant_id, created_at DESC, id DESC);

COMMIT;
