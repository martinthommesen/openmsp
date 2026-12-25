BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- Keep the reservation so an old retry cannot issue another credential.
UPDATE public.command_idempotency_ledger
   SET status_code = 'REDACTED', response_bytes = NULL, updated_at = clock_timestamp()
 WHERE status_code = 'COMPLETED'
   AND rpc_method = '/openmsp.v1.PartyService/CreateScimToken';

COMMIT;
