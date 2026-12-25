BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';
-- Backfills must see all tenants. Refuse a partial migration under RLS.
SET LOCAL row_security = off;

DO $$
BEGIN
    IF EXISTS (
        SELECT FROM public.command_deliveries
        WHERE payload->>'action' IN ('upsert_relationships', 'delete_relationships', 'withdraw_directory_access')
    ) THEN
        RAISE EXCEPTION 'Drain prior relationship deliveries before migration 043';
    END IF;
END
$$;

-- A deleted directory user has no current SCIM row. Remember the withdrawal
-- until the directory provisions that subject again.
ALTER TABLE public.subject_encryption_keys
    ADD COLUMN directory_disabled boolean NOT NULL DEFAULT false;
UPDATE public.subject_encryption_keys k
   SET directory_disabled = true
  FROM (
       SELECT DISTINCT ON (tenant_id, subject_id) tenant_id, subject_id, active
         FROM public.usage_seat_events
        WHERE source = 'directory'
        ORDER BY tenant_id, subject_id, effective_at DESC, id DESC
  ) d
 WHERE k.tenant_id = d.tenant_id AND k.subject_pseudonym_id = d.subject_id
   AND NOT d.active;

-- One approved role owns one direct relationship. An explicit re-grant
-- creates a fresh ID so a stale revocation cannot touch the new grant.
CREATE UNIQUE INDEX party_role_approved_relation
    ON public.party_roles(tenant_id, engaged_subject_id, spicedb_relation)
    WHERE status = 'approved';
SET LOCAL row_security TO DEFAULT;
COMMIT;
