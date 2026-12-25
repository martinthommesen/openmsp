BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';
SET LOCAL row_security = off;

-- Erasure leaves an assignment history keyed by pseudonym and relation.
UPDATE public.party_roles AS r
   SET role_name = ''
  FROM public.subject_encryption_keys AS s
 WHERE r.tenant_id = s.tenant_id
   AND r.engaged_subject_id = s.subject_pseudonym_id
   AND s.key_state = 'shredded'
   AND r.role_name <> '';

-- Previous role receipts included the full label. Retain the command
-- reservations so that replay cannot grant the role a second time.
UPDATE public.command_idempotency_ledger
   SET status_code = 'REDACTED', response_bytes = NULL, updated_at = clock_timestamp()
 WHERE status_code = 'COMPLETED'
   AND rpc_method = '/openmsp.v1.PartyService/UpsertPartyRole';

COMMIT;
