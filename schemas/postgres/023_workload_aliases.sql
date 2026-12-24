BEGIN;

-- Only rewrite fully scoped targets. The alias itself is an external identifier.
-- Existing assertion history and signed payloads retain their original spelling.
WITH kinds(full_name, sid_segment) AS (
    VALUES ('deployment', 'deploy'), ('statefulset', 'sts'), ('daemonset', 'ds')
)
UPDATE public.graph_entity_aliases a
   SET canonical_sid_uri = replace(a.canonical_sid_uri, '/' || k.full_name || '/', '/' || k.sid_segment || '/'),
       updated_at = now()
  FROM kinds k
 WHERE a.canonical_sid_uri ~ ('^sid:resource:k8s:[A-Za-z0-9._-]{1,64}:[a-z0-9-]{1,63}/' || k.full_name || '/[A-Za-z0-9._-]{1,64}$');

COMMIT;
