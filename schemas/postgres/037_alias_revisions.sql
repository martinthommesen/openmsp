BEGIN;

-- Recreating an alias must not make a stale edit valid again.
ALTER TABLE public.graph_entity_aliases
    ADD COLUMN revision UUID NOT NULL DEFAULT gen_random_uuid();

CREATE INDEX graph_entity_aliases_target
    ON public.graph_entity_aliases(tenant_id, canonical_sid_uri);

COMMIT;
