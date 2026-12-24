BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- A stored validation snapshot is historical evidence. A version number on
-- its own cannot identify the contents of a formerly writable revision.
UPDATE public.work_items w
   SET pinned_effective_schema = w.pinned_effective_schema || jsonb_build_object(
       'blueprint_id',w.blueprint_id,
       'major_version',w.blueprint_major_version,
       'minor_version',w.blueprint_minor_version,
       'override_id',COALESCE(w.pinned_override_id::text,''),
       'override_version',COALESCE(w.pinned_override_version,0),
       'base_transition_guard',COALESCE(w.pinned_effective_schema->>'base_transition_guard',''),
       'ext_transition_guard',COALESCE(w.pinned_effective_schema->>'ext_transition_guard',''))
  FROM public.blueprints b
 WHERE w.blueprint_id=b.id AND w.blueprint_major_version=b.major_version
   AND w.blueprint_minor_version=b.minor_version
   AND w.pinned_effective_schema->>'blueprint_key'=b.key
   AND jsonb_typeof(w.pinned_effective_schema->'json_schema')='string'
   AND w.pinned_effective_schema->>'json_schema'<>''
   AND NOT (w.pinned_effective_schema ? 'blueprint_id')
   AND COALESCE(w.tenant_override_version,0)=COALESCE(w.pinned_override_version,0)
   AND ((w.pinned_override_id IS NULL AND COALESCE(w.pinned_override_version,0)=0)
        OR (w.pinned_override_id IS NOT NULL AND w.pinned_override_version>0));

-- A parent snapshot only applies to a line that selected that exact offering.
UPDATE public.service_order_items line
   SET pinned_effective_schema=w.pinned_effective_schema,
       blueprint_major_version=w.blueprint_major_version,
       blueprint_minor_version=w.blueprint_minor_version,
       tenant_override_version=w.tenant_override_version
  FROM public.work_items w
 WHERE line.tenant_id=w.tenant_id AND line.order_work_item_id=w.id
   AND line.blueprint_id=w.blueprint_id
   AND w.pinned_effective_schema->>'blueprint_id'=w.blueprint_id::text
   AND (line.pinned_effective_schema IS NULL OR NOT (line.pinned_effective_schema ? 'blueprint_id'));

CREATE VIEW app.unresolved_blueprint_pins WITH (security_invoker=true) AS
WITH pins AS (
    SELECT tenant_id,id AS work_item_id,NULL::uuid AS order_item_id,
           blueprint_id,blueprint_major_version,blueprint_minor_version,
           tenant_override_version,pinned_effective_schema AS rules,
           (COALESCE(pinned_effective_schema->>'override_id','')=COALESCE(pinned_override_id::text,'')
            AND COALESCE(pinned_override_version,0)=COALESCE(tenant_override_version,0)) AS override_matches
      FROM public.work_items
    UNION ALL
    SELECT tenant_id,order_work_item_id,id,blueprint_id,blueprint_major_version,
           blueprint_minor_version,tenant_override_version,pinned_effective_schema,true
      FROM public.service_order_items
)
SELECT tenant_id,work_item_id,order_item_id,blueprint_id,
       blueprint_major_version,blueprint_minor_version,tenant_override_version
  FROM pins
 WHERE blueprint_id IS NOT NULL AND (
       rules->>'blueprint_id' IS DISTINCT FROM blueprint_id::text
       OR COALESCE(rules->>'blueprint_key','')=''
       OR COALESCE(rules->>'json_schema','')=''
       OR rules->>'major_version' IS DISTINCT FROM blueprint_major_version::text
       OR rules->>'minor_version' IS DISTINCT FROM blueprint_minor_version::text
       OR COALESCE(rules->>'override_version','0') IS DISTINCT FROM COALESCE(tenant_override_version,0)::text
       OR (COALESCE(rules->>'override_id','')='')<>(COALESCE(tenant_override_version,0)=0)
       OR NOT override_matches
       OR jsonb_typeof(rules->'base_transition_guard') IS DISTINCT FROM 'string'
       OR jsonb_typeof(rules->'ext_transition_guard') IS DISTINCT FROM 'string'
       OR jsonb_typeof(rules->'minor_version') IS DISTINCT FROM 'number'
 );

COMMIT;
