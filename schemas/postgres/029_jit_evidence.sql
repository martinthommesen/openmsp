BEGIN;

-- Grant decisions now lock the evidence and policy in the command transaction.
-- Retire the unlocked copy of the ticket lifecycle rules.
DROP FUNCTION app.verify_open_work_item_for_jit(uuid, uuid, uuid);

COMMIT;
