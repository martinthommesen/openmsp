BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- The endpoint and secret reference are properties of one binding version.
-- Historical approvals have no recorded revision. Never infer one from a
-- binding that may have been edited after the request was created.
DO $$
BEGIN
    IF EXISTS (SELECT FROM public.approval_requests
               WHERE status='pending' AND connector_binding_id IS NOT NULL) THEN
        RAISE EXCEPTION 'Resolve or expire pending connector approvals before applying 031_approval_binding_revision.sql';
    END IF;
END $$;

ALTER TABLE public.approval_requests
    ADD COLUMN connector_binding_version bigint NOT NULL DEFAULT 0,
    ADD CONSTRAINT approved_binding_revision CHECK (
        connector_binding_version >= 0 AND
        (status <> 'pending' OR (connector_binding_id IS NULL) = (connector_binding_version = 0))
    );

CREATE FUNCTION app.guard_approval_revisions() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.connector_binding_id IS DISTINCT FROM OLD.connector_binding_id
       OR NEW.connector_binding_version IS DISTINCT FROM OLD.connector_binding_version
       OR NEW.expected_target_precondition_revision IS DISTINCT FROM OLD.expected_target_precondition_revision THEN
        RAISE EXCEPTION 'The approved connector and resource revisions cannot change';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER guard_approval_revisions
BEFORE UPDATE OF connector_binding_id, connector_binding_version, expected_target_precondition_revision
ON public.approval_requests
FOR EACH ROW EXECUTE FUNCTION app.guard_approval_revisions();

COMMIT;
