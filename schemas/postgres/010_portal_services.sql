BEGIN;
-- Expose only the two fields needed to select a service in the portal.
-- The caller's authorized tenant list remains in effect inside the function.
CREATE OR REPLACE FUNCTION app.portal_services(p_tenant UUID)
RETURNS TABLE(sid_uri TEXT, display_name TEXT)
LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path = pg_catalog
SET app.current_scope_mode = 'system_projector'
AS $$
    SELECT service.sid_uri,
           COALESCE(NULLIF(service.merged_state #>> '{attributes,display_name}', ''), service.sid_uri)
      FROM public.graph_snapshots service
     WHERE p_tenant = ANY(app.authorized_tenant_ids())
       AND service.tenant_id = p_tenant
       AND NOT service.is_edge
       AND service.sid_layer = 'customer_facing_service'
       AND EXISTS (
           SELECT FROM public.graph_snapshots edge
           JOIN public.graph_snapshots party
             ON party.tenant_id = edge.tenant_id AND party.sid_uri = edge.sid_uri
            AND NOT party.is_edge AND party.sid_layer = 'party'
          WHERE edge.tenant_id = p_tenant AND edge.is_edge
            AND edge.merged_state->>'predicate' = 'SUBSCRIBES_TO'
            AND edge.merged_state->>'object_tenant_id' = p_tenant::text
            AND edge.merged_state->>'object_uri' = service.sid_uri
       )
     ORDER BY service.sid_uri;
$$;
REVOKE ALL ON FUNCTION app.portal_services(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.portal_services(UUID) TO openmsp_app;
COMMIT;
