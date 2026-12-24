BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- Start the refresh for existing active bindings on upgrade. Subsequent
-- registration and configuration changes emit their own committed events.
INSERT INTO public.wal_relay_events (
    tenant_id, nats_subject, visibility, entity_type, entity_id,
    entity_version, operation, tokenized_payload, ce_type
)
SELECT b.tenant_id, 'openmsp.' || b.tenant_id || '.temporal', 'msp_internal',
       'temporal_dispatch', 'wf-disc-' || b.tenant_id || '-' || b.id,
       b.version, 'start_workflow',
       jsonb_build_object(
           'dispatchKind', 'connector_discovery',
           'tenantId', b.tenant_id,
           'workflowId', 'wf-disc-' || b.tenant_id || '-' || b.id,
           'discoveryInput', jsonb_build_object('tenantId', b.tenant_id, 'connectorBindingId', b.id)
       ),
       'io.openmsp.v1.temporal.start_workflow'
  FROM public.connector_bindings b
  JOIN public.tenants t ON t.id = b.tenant_id
 WHERE b.enabled AND t.status = 'active'
   AND b.connector_type IN ('cloud.kubernetes', 'gitops.argocd');
COMMIT;
