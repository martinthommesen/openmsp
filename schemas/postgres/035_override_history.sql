BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

-- The ticket's composite foreign key protects tenant ownership. Retain an
-- identity for it after removal without keeping a second copy of the rules.
ALTER TABLE public.tenant_blueprint_overrides
    DROP CONSTRAINT tenant_blueprint_overrides_tenant_id_blueprint_key_compatib_key,
    ADD COLUMN removed boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT removed_override_has_no_rules CHECK (
        NOT removed OR (
            NOT enabled AND schema_subtype_patch = '{}'::jsonb
            AND cel_guard_extensions = '{}'::jsonb AND autonomy_cap IS NULL
        )
    );

CREATE UNIQUE INDEX tenant_current_override
    ON public.tenant_blueprint_overrides (tenant_id, blueprint_key, compatible_major_version)
    WHERE NOT removed;

-- An earlier deletion may have cleared the foreign key. Relink only
-- unambiguous identities supported by the actual creation-time snapshot.
WITH identities AS (
    SELECT w.pinned_effective_schema->>'override_id' AS original_id,
           w.tenant_id, b.provider_id, b.key, b.major_version,
           max(w.pinned_override_version) AS last_seen_version
      FROM public.work_items w
      JOIN public.tenants t ON t.id = w.tenant_id
      JOIN public.blueprints b ON b.id = w.blueprint_id AND b.provider_id = t.provider_id
     WHERE w.pinned_override_id IS NULL AND w.pinned_override_version > 0
       AND t.status <> 'shredded'
       AND w.pinned_effective_schema->>'override_id' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
       AND w.pinned_effective_schema->>'blueprint_key' = b.key
       AND w.pinned_effective_schema->>'blueprint_id' = b.id::text
       AND w.pinned_effective_schema->>'override_version' = w.pinned_override_version::text
       AND w.pinned_override_version = w.tenant_override_version
       AND w.blueprint_major_version = b.major_version
       AND w.blueprint_minor_version = b.minor_version
     GROUP BY original_id, w.tenant_id, b.provider_id, b.key, b.major_version
), restored AS (
    INSERT INTO public.tenant_blueprint_overrides
        (id, tenant_id, provider_id, blueprint_key, compatible_major_version,
         override_version, enabled, removed)
    SELECT original_id::uuid, tenant_id, provider_id, key, major_version, last_seen_version, false, true
      FROM identities
     WHERE original_id IN (SELECT original_id FROM identities GROUP BY original_id HAVING count(*) = 1)
    ON CONFLICT (id) DO NOTHING
    RETURNING id, tenant_id, blueprint_key, compatible_major_version
)
UPDATE public.work_items w SET pinned_override_id = r.id
  FROM restored r
 WHERE w.pinned_override_id IS NULL AND w.tenant_id = r.tenant_id
   AND w.pinned_effective_schema->>'override_id' = r.id::text
   AND w.pinned_effective_schema->>'blueprint_key' = r.blueprint_key
   AND w.pinned_effective_schema->>'blueprint_id' = w.blueprint_id::text
   AND w.pinned_effective_schema->>'override_version' = w.pinned_override_version::text
   AND w.pinned_override_version = w.tenant_override_version
   AND w.blueprint_major_version = r.compatible_major_version;

COMMIT;
