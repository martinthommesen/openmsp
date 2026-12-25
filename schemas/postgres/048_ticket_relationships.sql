BEGIN;

-- Keep each relationship's identity independent of its endpoints. An old
-- removal or interrupted broadcast must never apply to a new relationship.
ALTER TABLE public.work_item_links
    ADD COLUMN id UUID NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    ADD CONSTRAINT different_link_endpoints CHECK (source_work_item_id <> target_work_item_id);

CREATE INDEX work_item_links_incoming ON public.work_item_links (tenant_id, target_work_item_id);

ALTER TABLE public.cross_tenant_incident_swarms
    ADD COLUMN membership_id UUID NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    ADD CONSTRAINT distinct_swarm_tickets CHECK (master_work_item_id <> child_work_item_id);

COMMIT;
