BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- Normalize the one alternate value previously accepted by the constraint.
-- The constraint validates all rows and fails the migration if an owner
-- without access to these rows attempts a partial conversion.
UPDATE public.work_item_attachments SET upload_status = 'pending_delete'
 WHERE upload_status = 'PENDING_DELETE';

ALTER TABLE public.work_item_attachments
    DROP CONSTRAINT work_item_attachments_upload_status_check,
    ADD CONSTRAINT work_item_attachments_upload_status_check
        CHECK (upload_status IN ('pending_upload', 'verified', 'quarantined', 'pending_delete')),
    ADD COLUMN cleanup_retry_at timestamptz;

CREATE INDEX pending_upload_quota ON public.work_item_attachments(tenant_id, uploaded_by_pseudonym)
    WHERE upload_status = 'pending_upload';

-- A previously issued PUT may finish after the synchronous DELETE. Schedule
-- one final delete outside the reservation window, including on erasure.
-- No path, user, name, digest or URL survives here.
CREATE TABLE public.attachment_cleanup (
    tenant_id uuid NOT NULL,
    attachment_id uuid PRIMARY KEY,
    due_at timestamptz NOT NULL
);
CREATE INDEX attachment_cleanup_due ON public.attachment_cleanup(due_at, attachment_id);
ALTER TABLE public.attachment_cleanup ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.attachment_cleanup FORCE ROW LEVEL SECURITY;
CREATE POLICY cleanup_from_delete ON public.attachment_cleanup FOR INSERT
    WITH CHECK (pg_trigger_depth() > 0 AND tenant_id = ANY(app.authorized_tenant_ids()));
CREATE POLICY cleanup_reaper ON public.attachment_cleanup FOR ALL
    USING (app.current_scope_mode() = 'system_projector'
        AND EXISTS (SELECT 1 FROM public.tenants t
                    WHERE t.id = tenant_id AND t.provider_id = app.current_provider_id()))
    WITH CHECK (app.current_scope_mode() = 'system_projector'
        AND EXISTS (SELECT 1 FROM public.tenants t
                    WHERE t.id = tenant_id AND t.provider_id = app.current_provider_id()));
REVOKE ALL ON public.attachment_cleanup FROM PUBLIC, openmsp_app;
GRANT INSERT, SELECT, DELETE, UPDATE(due_at) ON public.attachment_cleanup TO openmsp_app;

CREATE FUNCTION app.schedule_attachment_cleanup() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.created_at + interval '1 hour' > now()
       AND OLD.object_store_key = 'tenants/' || OLD.tenant_id || '/attachments/' || OLD.id THEN
        INSERT INTO public.attachment_cleanup(tenant_id, attachment_id, due_at)
        VALUES (OLD.tenant_id, OLD.id, OLD.created_at + interval '1 hour');
    END IF;
    RETURN OLD;
END $$;
CREATE TRIGGER attachment_cleanup_after_delete
    AFTER DELETE ON public.work_item_attachments
    FOR EACH ROW EXECUTE FUNCTION app.schedule_attachment_cleanup();

COMMIT;
