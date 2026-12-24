BEGIN;

-- Prior signed documents have no unambiguous format identifier. Preserve all
-- evidence for offline reconciliation. New revisions start at 1 in each period.
ALTER TABLE public.tenant_usage_statements RENAME TO tenant_usage_statement_archive;
REVOKE ALL ON public.tenant_usage_statement_archive FROM PUBLIC, openmsp_app;
CREATE POLICY usage_archive_offline ON public.tenant_usage_statement_archive
    AS RESTRICTIVE FOR ALL USING (false) WITH CHECK (false);

CREATE TABLE public.tenant_usage_statements (
    LIKE public.tenant_usage_statement_archive INCLUDING ALL,
    statement_schema TEXT NOT NULL CHECK (statement_schema = 'openmsp.tmf635.usage_statement.v2'),
    FOREIGN KEY (tenant_id) REFERENCES public.tenants(id) ON DELETE CASCADE,
    FOREIGN KEY (provider_id) REFERENCES public.providers(id) ON DELETE CASCADE
);
ALTER TABLE public.tenant_usage_statements ALTER COLUMN id DROP DEFAULT;
ALTER TABLE public.tenant_usage_statements ALTER COLUMN generated_at DROP DEFAULT;
ALTER TABLE public.tenant_usage_statements ALTER COLUMN statement_revision DROP DEFAULT;

ALTER TABLE public.tenant_usage_statements ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_usage_statements FORCE ROW LEVEL SECURITY;
CREATE POLICY usage_documents_read ON public.tenant_usage_statements FOR SELECT
    USING (
        tenant_id = ANY(app.authorized_tenant_ids())
        AND app.current_scope_mode() IN ('platform_admin', 'triage_operator', 'client_it',
                                        'client_approver', 'compliance_auditor', 'system_projector')
    );
CREATE POLICY usage_documents_issue ON public.tenant_usage_statements FOR INSERT
    WITH CHECK (
        tenant_id = app.write_tenant_id()
        AND tenant_id = ANY(app.authorized_tenant_ids())
        AND provider_id = app.current_provider_id()
        AND (app.current_scope_mode() IN ('platform_admin', 'system_projector')
             OR (app.current_scope_mode() = 'triage_operator'
                 AND app.current_actor_role() NOT IN ('agent_worker', 'system_temporal_worker')))
    );
REVOKE ALL ON public.tenant_usage_statements FROM PUBLIC, openmsp_app;
GRANT SELECT, INSERT ON public.tenant_usage_statements TO openmsp_app;

COMMIT;
