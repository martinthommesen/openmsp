package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *Store) UpsertScimGroupRoleMapping(ctx context.Context, sess SessionContext, m *v1.ScimGroupRoleMapping) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, m.TenantId); err != nil {
			return err
		}
		var created, updated time.Time
		// Serialize role assignment with group deletion. A missing or inactive
		// group cannot leave an unbound rule waiting for another directory sync.
		if err := tx.QueryRow(ctx, `SELECT internal_entity_id FROM public.scim_external_identities
       WHERE tenant_id=$1 AND resource_kind='Group' AND active AND internal_entity_id=$2 FOR UPDATE`, m.TenantId, m.GroupId).Scan(nil); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO public.scim_group_role_mappings(id,tenant_id,group_id,spicedb_relation)
        VALUES ($1,$2,$3,$4)
        ON CONFLICT (tenant_id,group_id,spicedb_relation) DO UPDATE SET updated_at=clock_timestamp()
        RETURNING id::text,created_at,updated_at`, m.Id, m.TenantId, m.GroupId, m.SpicedbRelation).Scan(&m.Id, &created, &updated); err != nil {
			return err
		}
		m.CreatedAt = timestamppb.New(created)
		m.UpdatedAt = timestamppb.New(updated)
		return nil
	})
}

// Read the group picker and existing assignments from one snapshot without
// fetching or disclosing any of the group's members.
func (s *Store) ListScimGroupRoleMappings(ctx context.Context, sess SessionContext, tenantID string) (*v1.ListScimGroupRoleMappingsResponse, error) {
	result := &v1.ListScimGroupRoleMappingsResponse{}
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT g.internal_entity_id::text,g.display_label,g.scim_external_id,
        m.id::text,m.spicedb_relation,m.created_at,m.updated_at
      FROM public.scim_external_identities g
      LEFT JOIN public.scim_group_role_mappings m ON m.tenant_id=g.tenant_id AND m.group_id=g.internal_entity_id
      WHERE g.tenant_id=$1 AND g.resource_kind='Group' AND g.active
      ORDER BY g.display_label,g.internal_entity_id,m.spicedb_relation`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		last := ""
		for rows.Next() {
			var group v1.ScimGroupOption
			var mappingID, relation *string
			var created, updated *time.Time
			if err := rows.Scan(&group.Id, &group.DisplayName, &group.ExternalId, &mappingID, &relation, &created, &updated); err != nil {
				return err
			}
			if group.Id != last {
				result.Groups = append(result.Groups, &group)
				last = group.Id
			}
			if mappingID != nil {
				result.Mappings = append(result.Mappings, &v1.ScimGroupRoleMapping{Id: *mappingID, TenantId: tenantID, GroupId: group.Id, SpicedbRelation: *relation, CreatedAt: timestamppb.New(*created), UpdatedAt: timestamppb.New(*updated)})
			}
		}
		return rows.Err()
	})
	return result, err
}

func (s *Store) DeleteScimGroupRoleMapping(ctx context.Context, sess SessionContext, tenantID, mappingID string) (*v1.ScimGroupRoleMapping, error) {
	m := &v1.ScimGroupRoleMapping{Id: mappingID, TenantId: tenantID}
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, tenantID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `DELETE FROM public.scim_group_role_mappings
    WHERE tenant_id=$1 AND id=$2 RETURNING group_id::text,spicedb_relation`, tenantID, mappingID).Scan(&m.GroupId, &m.SpicedbRelation)
	})
	return m, err
}
