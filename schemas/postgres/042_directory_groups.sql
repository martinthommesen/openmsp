BEGIN;
SET LOCAL app.current_scope_mode = 'system_projector';

SET LOCAL row_security = off;

-- Group IDs are team IDs. A historical group can have non-directory
-- subjects or a missing team after an independent manual edit.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.scim_external_identities g
        LEFT JOIN public.teams t
          ON t.tenant_id = g.tenant_id AND t.id = g.internal_entity_id
        WHERE g.resource_kind = 'Group' AND (
            t.id IS NULL OR NOT g.active
            OR EXISTS (
                SELECT FROM jsonb_array_elements_text(g.raw_groups_json) member(user_id)
                WHERE NOT EXISTS (
                    SELECT FROM public.scim_external_identities u
                     WHERE u.tenant_id = g.tenant_id AND u.resource_kind = 'User'
                       AND u.active AND u.internal_entity_id = member.user_id::uuid
                       AND member.user_id = u.internal_entity_id::text
                )
            )
        )
    ) THEN
        RAISE EXCEPTION 'Reconcile SCIM teams and active user memberships before migration 042';
    END IF;
END
$$;

-- A role follows one provisioned group through renames. A reused name
-- must never transfer authorization to a different group.
ALTER TABLE public.scim_group_role_mappings
    ADD COLUMN group_id uuid,
    ADD COLUMN group_kind text GENERATED ALWAYS AS ('Group'::text) STORED;

-- A missing match fails NOT NULL, multiple matches fail the scalar subquery
-- and overlapping rules fail the unique key. Review these cases before cutover.
UPDATE public.scim_group_role_mappings m
   SET group_id = (
       SELECT g.internal_entity_id FROM public.scim_external_identities g
         JOIN public.teams t ON t.tenant_id = g.tenant_id AND t.id = g.internal_entity_id
        WHERE g.tenant_id = m.tenant_id AND g.resource_kind = 'Group' AND g.active
          AND lower(btrim(m.scim_group_key)) IN
              (lower(btrim(g.scim_external_id)), lower(btrim(g.display_label)))
   );

ALTER TABLE public.scim_group_role_mappings
    ALTER COLUMN group_id SET NOT NULL,
    DROP COLUMN scim_group_key,
    ADD UNIQUE (tenant_id, group_id, spicedb_relation),
    ADD FOREIGN KEY (tenant_id, group_kind, group_id)
        REFERENCES public.scim_external_identities(tenant_id, resource_kind, internal_entity_id)
        ON DELETE CASCADE;

-- A retry from a name-based client must never reassign a role.
UPDATE public.command_idempotency_ledger
   SET status_code = 'REDACTED', response_bytes = NULL, updated_at = clock_timestamp()
 WHERE status_code = 'COMPLETED'
   AND rpc_method = '/openmsp.v1.PartyService/UpsertScimGroupRoleMapping';

-- Removing a team must not remove incident history or paging configuration.
ALTER TABLE public.oncall_schedules
    DROP CONSTRAINT oncall_schedules_tenant_id_team_id_fkey,
    ADD FOREIGN KEY (tenant_id,team_id) REFERENCES public.teams(tenant_id,id) ON DELETE RESTRICT;
ALTER TABLE public.escalation_policies
    DROP CONSTRAINT escalation_policies_tenant_id_team_id_fkey,
    ADD FOREIGN KEY (tenant_id,team_id) REFERENCES public.teams(tenant_id,id) ON DELETE RESTRICT;
ALTER TABLE public.incident_pages
    DROP CONSTRAINT incident_pages_tenant_id_team_id_fkey,
    ADD FOREIGN KEY (tenant_id,team_id) REFERENCES public.teams(tenant_id,id) ON DELETE RESTRICT;
SET LOCAL row_security TO DEFAULT;
COMMIT;
