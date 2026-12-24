BEGIN;

-- Only reviewed MSP runbooks are shared between tenants. A provider copy
-- cannot point back to a customer ticket or its service identifiers.
ALTER TABLE public.knowledge_entries
    ADD CONSTRAINT knowledge_owner_kind CHECK (
        (tenant_id IS NOT NULL AND entry_kind <> 'provider_shared_runbook')
        OR (tenant_id IS NULL AND entry_kind = 'provider_shared_runbook'
            AND visibility = 'msp_internal' AND source_work_item IS NULL
            AND cardinality(related_cfs_uris) = 0)
    );

CREATE INDEX knowledge_recent
    ON public.knowledge_entries (tenant_id, updated_at DESC, id);

-- The erasure command runs after the subject key has been shredded in the
-- same transaction. Constrain the projector to rows referencing that subject.
CREATE FUNCTION app.erasing_subject_id() RETURNS uuid
LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.erasing_subject_id', true), '')::uuid
$$;

-- Include articles written before subject references were indexed. A bare
-- UUID in sample code does not confer permission to modify an article.
CREATE FUNCTION app.knowledge_references_subject(title text, body text, refs uuid[], subject_id uuid)
RETURNS boolean LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT subject_id = ANY(refs) OR
        lower(title || ' ' || body) ~ ('\{\{(subject:' || subject_id::text ||
            '\}\}|pii:' || subject_id::text || ':[^}]+\}\})')
$$;

CREATE POLICY knowledge_erase_subject ON public.knowledge_entries FOR UPDATE
USING (
    app.current_scope_mode() = 'system_projector'
    AND provider_id = app.current_provider_id()
    AND app.write_tenant_id() = ANY(app.authorized_tenant_ids())
    AND (tenant_id = app.write_tenant_id() OR tenant_id IS NULL)
    AND EXISTS (
        SELECT FROM public.subject_encryption_keys k
        WHERE k.tenant_id = app.write_tenant_id()
          AND k.subject_pseudonym_id = app.erasing_subject_id()
          AND k.key_state = 'shredded'
    )
    AND app.knowledge_references_subject(title, body_tokenized_markdown, referenced_subjects, app.erasing_subject_id())
)
WITH CHECK (
    app.current_scope_mode() = 'system_projector'
    AND provider_id = app.current_provider_id()
    AND (tenant_id = app.write_tenant_id() OR (tenant_id IS NULL AND visibility = 'msp_internal'))
    AND app.erasing_subject_id() IS NOT NULL
    AND NOT app.knowledge_references_subject(title, body_tokenized_markdown, referenced_subjects, app.erasing_subject_id())
);

COMMIT;
