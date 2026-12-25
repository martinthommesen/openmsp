BEGIN;

-- The dispatcher uses the exact stored status for both discovery and claims.
CREATE INDEX paging_queue_pending
    ON public.oncall_notification_outbox(tenant_id, next_attempt_at, created_at, id)
    WHERE status = 'PENDING';

DROP INDEX public.idx_oncall_notification_outbox_due;

COMMIT;
