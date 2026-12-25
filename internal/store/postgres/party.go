package postgres

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	ErrPartyRoleExists = errors.New("this subject already has the selected direct role")
	ErrManagedTeam     = errors.New("this team is managed by the SCIM directory")
	ErrTeamReferenced  = errors.New("the team is referenced by paging configuration or incident history")
	ErrInactiveSubject = errors.New("cannot grant access to a disabled or erased subject")
)

func (s *Store) UpsertTeam(ctx context.Context, sess SessionContext, tm *v1.Team) error {
	if tm.Id == "" || !id.IsUUID(tm.Id) {
		tm.Id = id.NewV7()
	}
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, tm.TenantId); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `
			INSERT INTO public.teams (id, tenant_id, slug, display_name, paging_webhook, paging_webhook_secret_ref_uri)
			VALUES ($1::UUID, $2::UUID, $3, $4, $5, $6)
			ON CONFLICT (tenant_id, slug) DO UPDATE
			   SET display_name = EXCLUDED.display_name,
			       paging_webhook = EXCLUDED.paging_webhook,
			       paging_webhook_secret_ref_uri = EXCLUDED.paging_webhook_secret_ref_uri
			RETURNING id::TEXT, created_at
		`,
			tm.Id,
			tm.TenantId,
			tm.Slug,
			tm.DisplayName,
			nullableString(tm.PagingWebhook),
			nullableString(tm.PagingWebhookSecretRefUri),
		).Scan(&tm.Id, &createdAt)
		if err != nil {
			return err
		}
		return checkManualTeam(ctx, tx, tm.TenantId, tm.Id)
	})
	if err == nil {
		tm.CreatedAt = timestamppb.New(createdAt)
	}
	return err
}

func (s *Store) ListTeams(ctx context.Context, sess SessionContext) ([]*v1.Team, error) {
	return s.ListTeamsByTenant(ctx, sess, "")
}

func (s *Store) ListTeamsByTenant(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.Team, error) {
	var out []*v1.Team
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, slug, display_name,
			       COALESCE(paging_webhook, ''), COALESCE(paging_webhook_secret_ref_uri, ''), created_at
			  FROM public.teams
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			 ORDER BY slug ASC
		`, strings.TrimSpace(tenantID))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var tm v1.Team
			var createdAt time.Time
			if err := rows.Scan(
				&tm.Id, &tm.TenantId, &tm.Slug, &tm.DisplayName,
				&tm.PagingWebhook, &tm.PagingWebhookSecretRefUri, &createdAt,
			); err != nil {
				return err
			}
			tm.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &tm)
		}
		return rows.Err()
	})
	return out, err
}

// Check the directory after locking the team row. A concurrent SCIM create
// may have committed while an upsert waited on the unique slug index.
func checkManualTeam(ctx context.Context, tx pgx.Tx, tenant, team string) error {
	var managed bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.scim_external_identities
         WHERE tenant_id=$1 AND resource_kind='Group' AND internal_entity_id=$2)`, tenant, team).Scan(&managed); err != nil {
		return err
	}
	if managed {
		return ErrManagedTeam
	}
	return nil
}

func lockManualTeam(ctx context.Context, tx pgx.Tx, tenant, team string) error {
	var found bool
	if err := tx.QueryRow(ctx, `SELECT true FROM public.teams WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenant, team).Scan(&found); err != nil {
		return err
	}
	return checkManualTeam(ctx, tx, tenant, team)
}

func (s *Store) DeleteTeam(ctx context.Context, sess SessionContext, tenant, team string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, tenant); err != nil {
			return err
		}
		if err := lockManualTeam(ctx, tx, tenant, team); err != nil {
			return err
		}
		used, err := pagingReferences(ctx, tx, tenant, "team_lead", team)
		if err != nil {
			return err
		}
		if used {
			return ErrTeamReferenced
		}
		if err := clearAssignmentTx(ctx, tx, sess, tenant, "assigned_team_id", team); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM public.teams WHERE tenant_id=$1 AND id=$2`, tenant, team)
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23503" {
			return ErrTeamReferenced
		}
		if err == nil && tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		return err
	})
}

// Provider staff can join teams before enrolling in a client directory.
// Serialize that first enrollment with the grant without creating a billable
// subject key solely for a team membership.
func lockEnrollment(ctx context.Context, tx pgx.Tx, tenant, subject string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('enroll:'||$1::uuid::text||':'||$2::uuid::text,0))`, tenant, subject)
	return err
}

func checkGrantSubject(ctx context.Context, tx pgx.Tx, tenant, subject string) error {
	var enabled bool
	err := tx.QueryRow(ctx, `SELECT key_state='active' AND NOT directory_disabled
      FROM public.subject_encryption_keys WHERE tenant_id=$1 AND subject_pseudonym_id=$2 FOR UPDATE`, tenant, subject).Scan(&enabled)
	if err != nil {
		return err
	}
	if !enabled {
		return ErrInactiveSubject
	}
	return nil
}

func (s *Store) LockTeamMemberChange(ctx context.Context, sess SessionContext, tenant, team, member string, remove bool) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, tenant); err != nil {
			return err
		}
		if !remove {
			if err := lockEnrollment(ctx, tx, tenant, member); err != nil {
				return err
			}
			if err := checkGrantSubject(ctx, tx, tenant, member); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		return lockManualTeam(ctx, tx, tenant, team)
	})
}

func (s *Store) UpsertPartyRole(ctx context.Context, sess SessionContext, pr *v1.PartyRole, createOnly bool) error {
	if pr.Id == "" {
		pr.Id = id.NewV7()
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, pr.TenantId); err != nil {
			return err
		}
		if err := lockEnrollment(ctx, tx, pr.TenantId, pr.EngagedSubjectId); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.subject_encryption_keys (tenant_id, subject_pseudonym_id)
             VALUES ($1,$2) ON CONFLICT (tenant_id,subject_pseudonym_id) DO NOTHING`, pr.TenantId, pr.EngagedSubjectId); err != nil {
			return err
		}
		if err := checkGrantSubject(ctx, tx, pr.TenantId, pr.EngagedSubjectId); err != nil {
			return err
		}
		var created time.Time
		if err := tx.QueryRow(ctx, `
            INSERT INTO public.party_roles (id,tenant_id,role_name,engaged_subject_id,spicedb_relation,status)
            VALUES ($1,$2,$3,$4,$5,'approved')
            ON CONFLICT (tenant_id,engaged_subject_id,spicedb_relation) WHERE status='approved'
            DO UPDATE SET role_name=EXCLUDED.role_name WHERE NOT $6::boolean
            RETURNING id::text,status,created_at`, pr.Id, pr.TenantId, pr.RoleName, pr.EngagedSubjectId, pr.SpicedbRelation, createOnly).Scan(&pr.Id, &pr.Status, &created); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrPartyRoleExists
			}
			return err
		}
		pr.CreatedAt = timestamppb.New(created)
		return nil
	})
}

// ActiveAgentTenants returns explicit worker assignments within the candidate set.
// Embedded authorization still requires tenant opt-in on restricted tenants.
func (s *Store) ActiveAgentTenants(ctx context.Context, sess SessionContext, tenantIDs []string, subjectID string) ([]string, error) {
	var out []string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
            SELECT DISTINCT tenant_id::text FROM public.party_roles
             WHERE tenant_id = ANY($1::uuid[]) AND engaged_subject_id=$2::uuid
               AND spicedb_relation='active_agent' AND status='approved'
        `, tenantIDs, id.CanonicalOrV5("actor", subjectID))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

func (s *Store) ListPartyRoles(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.PartyRole, error) {
	var out []*v1.PartyRole
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, role_name, engaged_subject_id::TEXT, spicedb_relation, status, created_at
			  FROM public.party_roles
			 WHERE tenant_id = $1::UUID
			 ORDER BY created_at ASC, id ASC
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pr v1.PartyRole
			var createdAt time.Time
			if err := rows.Scan(&pr.Id, &pr.TenantId, &pr.RoleName, &pr.EngagedSubjectId, &pr.SpicedbRelation, &pr.Status, &createdAt); err != nil {
				return err
			}
			pr.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &pr)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) RevokePartyRole(ctx context.Context, sess SessionContext, tenantID, partyRoleID string) (*v1.PartyRole, error) {
	var pr v1.PartyRole
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, tenantID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			UPDATE public.party_roles
			   SET status = 'revoked'
			 WHERE tenant_id = $1::UUID AND id = $2::UUID AND status='approved'
			 RETURNING id::TEXT, tenant_id::TEXT, role_name, engaged_subject_id::TEXT, spicedb_relation, status, created_at
		`, tenantID, partyRoleID).Scan(&pr.Id, &pr.TenantId, &pr.RoleName, &pr.EngagedSubjectId, &pr.SpicedbRelation, &pr.Status, &createdAt)
	})
	if err != nil {
		return nil, err
	}
	pr.CreatedAt = timestamppb.New(createdAt)
	return &pr, nil
}

// ClientGrants reads a single client's explicit directory assignments in
// one snapshot, including the absence of all grants after revocation.
// An unmanaged test identity has no row and uses the embedded JWT scope.
func (s *Store) ClientGrants(ctx context.Context, sess SessionContext, tenant, actor string) (relations []string, managed bool, err error) {
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
          WITH direct AS (
            SELECT status,spicedb_relation FROM public.party_roles
            WHERE tenant_id=$1 AND engaged_subject_id=$2
          ), directory AS (
            SELECT active FROM public.scim_external_identities
            WHERE tenant_id=$1 AND resource_kind='User' AND internal_entity_id=$2
          )
          SELECT CASE WHEN k.directory_disabled OR k.key_state <> 'active'
                  THEN ARRAY[]::text[] ELSE ARRAY(
               SELECT spicedb_relation FROM direct WHERE status='approved'
               UNION
               SELECT m.spicedb_relation
                 FROM public.scim_external_identities g
                 JOIN public.scim_group_role_mappings m
                   ON m.tenant_id=g.tenant_id AND m.group_id=g.internal_entity_id
                WHERE g.tenant_id=$1 AND g.resource_kind='Group' AND g.active
                  AND g.raw_groups_json ? $2::uuid::text AND EXISTS(SELECT 1 FROM directory WHERE active)
            ) END
            FROM public.subject_encryption_keys k
           WHERE k.tenant_id=$1 AND k.subject_pseudonym_id=$2
             AND (k.directory_disabled OR k.key_state <> 'active'
                  OR EXISTS(SELECT 1 FROM directory)
                  OR EXISTS(SELECT 1 FROM direct))`, tenant, actor).Scan(&relations)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		managed = err == nil
		return err
	})
	return
}

func (s *Store) UpsertSubUnit(ctx context.Context, sess SessionContext, su *v1.SubUnit) (*v1.SubUnit, error) {
	if su.Id == "" || !id.IsUUID(su.Id) {
		su.Id = id.NewV7()
	}
	kind := strings.TrimSpace(su.UnitKind)
	if kind == "" {
		kind = "department"
	}
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, su.TenantId); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			INSERT INTO public.sub_units (id, tenant_id, slug, name, unit_kind)
			VALUES ($1::UUID, $2::UUID, $3, $4, $5)
			ON CONFLICT (tenant_id, slug) DO UPDATE
			   SET name = EXCLUDED.name,
			       unit_kind = EXCLUDED.unit_kind
			RETURNING id::TEXT, created_at
		`, su.Id, su.TenantId, su.Slug, su.Name, kind).Scan(&su.Id, &createdAt)
	})
	if err != nil {
		return nil, err
	}
	su.UnitKind = kind
	su.CreatedAt = timestamppb.New(createdAt)
	return su, nil
}

func (s *Store) ListSubUnits(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.SubUnit, error) {
	var out []*v1.SubUnit
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, slug, name, unit_kind, created_at
			  FROM public.sub_units
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			 ORDER BY slug ASC
		`, strings.TrimSpace(tenantID))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var su v1.SubUnit
			var createdAt time.Time
			if err := rows.Scan(&su.Id, &su.TenantId, &su.Slug, &su.Name, &su.UnitKind, &createdAt); err != nil {
				return err
			}
			su.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &su)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteSubUnit(ctx context.Context, sess SessionContext, tenant, unit string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, tenant); err != nil {
			return err
		}
		var found bool
		if err := tx.QueryRow(ctx, `SELECT true FROM public.sub_units WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenant, unit).Scan(&found); err != nil {
			return err
		}
		if err := clearAssignmentTx(ctx, tx, sess, tenant, "sub_unit_id", unit); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM public.sub_units WHERE tenant_id=$1 AND id=$2`, tenant, unit)
		if err == nil && tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		return err
	})
}

// The caller has locked the parent under its own RLS policy. Clear every
// reference, including staff-only tickets, before deleting it. A plain FK
// cascade would silently change assignments without updating versions,
// informing subscribers or preventing an edit based on the previous row.
func clearAssignmentTx(ctx context.Context, tx pgx.Tx, sess SessionContext, tenant, column, entity string) error {
	if sess.WriteTenantID != tenant || !slices.Contains(sess.AuthorizedTenantIDs, tenant) {
		return pgx.ErrNoRows
	}
	scope := SessionContext{ScopeMode: "system_projector", ProviderID: sess.ProviderID, AuthorizedTenantIDs: []string{tenant}, WriteTenantID: tenant}
	if err := applySession(ctx, tx, scope); err != nil {
		return err
	}
	field := pgx.Identifier{column}.Sanitize()
	const batch = 100
	for {
		rows, err := tx.Query(ctx, `WITH affected AS (
   SELECT id FROM public.work_items WHERE tenant_id=$1 AND `+field+`=$2
    ORDER BY id LIMIT $3 FOR UPDATE
  ) UPDATE public.work_items SET `+field+`=NULL, version=version+1, updated_at=now()
    WHERE tenant_id=$1 AND id IN (SELECT id FROM affected)
    RETURNING `+workItemSelectCols, tenant, entity, batch)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*v1.WorkItem, error) { return scanWorkItemBaseRow(row.Scan) })
		if err != nil {
			return err
		}
		if err := hydrateWorkItemChildrenTx(ctx, tx, items); err != nil {
			return err
		}
		for _, wi := range items {
			if err := emitWorkItemWALTx(ctx, tx, wi, nil); err != nil {
				return err
			}
		}
		if len(items) < batch {
			break
		}
	}
	return applySession(ctx, tx, sess)
}
