BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- Previous write replies included entire subject profiles or articles.
-- Keep the reservation and expiry to prevent an old retry writing twice.
UPDATE public.command_idempotency_ledger
   SET status_code = 'REDACTED', response_bytes = NULL, updated_at = clock_timestamp()
 WHERE status_code = 'COMPLETED'
   AND rpc_method IN (
       '/openmsp.v1.PartyService/UpsertSubject',
       '/openmsp.v1.CatalogService/UpsertKnowledgeEntry',
       '/openmsp.v1.CatalogService/PromoteKnowledgeEntry'
   );

COMMIT;
