BEGIN;

-- URI cursors use UTF-8 byte order regardless of database collation.
CREATE INDEX graph_node_uri_order
    ON public.graph_snapshots(tenant_id, sid_uri COLLATE "C") WHERE NOT is_edge;
CREATE INDEX graph_alias_uri_order
    ON public.graph_entity_aliases(tenant_id, alias_uri COLLATE "C");

COMMIT;
