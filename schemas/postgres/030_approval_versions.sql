BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- Editing a proposal clears its votes. The vote count cannot also be the
-- ordering key for snapshots, command responses and stream deltas.
ALTER TABLE public.approval_requests
    ADD COLUMN version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0);

UPDATE public.approval_requests a
   SET version = 1 + counts.votes
  FROM (SELECT tenant_id, approval_request_id, count(*) AS votes
          FROM public.approval_decisions
         GROUP BY tenant_id, approval_request_id) counts
 WHERE a.tenant_id = counts.tenant_id AND a.id = counts.approval_request_id;

CREATE INDEX approval_peer_queue ON public.approval_requests
    (tenant_id, created_at DESC, id DESC)
    WHERE status = 'pending' AND subject_kind = 'jit_msp_peer';

COMMIT;
