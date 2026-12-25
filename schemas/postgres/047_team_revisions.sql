BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';
SET LOCAL row_security = off;

-- Work item routes accept either a team UUID or a case-insensitive slug.
-- Keep that namespace unambiguous without reassigning existing tickets.
LOCK TABLE public.teams IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.teams
        GROUP BY tenant_id, lower(btrim(slug) COLLATE "C")
        HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION 'Resolve duplicate team slugs within each tenant and review blueprint routes before retrying';
    END IF;
END $$;
UPDATE public.teams SET slug = lower(btrim(slug) COLLATE "C")
    WHERE slug <> lower(btrim(slug) COLLATE "C");
ALTER TABLE public.teams
    ADD COLUMN version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    ADD CONSTRAINT teams_routing_key_check CHECK (
        slug COLLATE "C" ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
        AND slug COLLATE "C" !~ '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
    );
COMMIT;
