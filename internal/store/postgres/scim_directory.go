package postgres

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/scim"
	"github.com/martinthommesen/openmsp/internal/subject"
)

func (s *Store) SaveSCIMUser(ctx context.Context, sess SessionContext, rec scim.Identity, r subject.Registration, expected int64) (scim.Identity, *v1.ResolvedSubject, error) {
	var profile *v1.ResolvedSubject
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		profile, err = s.registerSubjectTx(ctx, tx, rec.TenantID, r, expected)
		if err != nil {
			return err
		}
		if rec.Active {
			if _, err := tx.Exec(ctx, `UPDATE public.subject_encryption_keys SET directory_disabled=false
             WHERE tenant_id=$1 AND subject_pseudonym_id=$2 AND directory_disabled`, rec.TenantID, profile.SubjectPseudonymId); err != nil {
				return err
			}
		}
		// Keep the display name solely in the encrypted profile.
		rec.DisplayLabel = ""
		if rec.ID == "" {
			return tx.QueryRow(ctx, `INSERT INTO public.scim_external_identities
                (tenant_id,resource_kind,scim_external_id,internal_entity_id,active)
                VALUES ($1,'User',$2,$3,$4)
                RETURNING id::text,created_at,updated_at`, rec.TenantID, rec.ScimExternalID, profile.SubjectPseudonymId, rec.Active).Scan(&rec.ID, &rec.CreatedAt, &rec.UpdatedAt)
		}
		err = tx.QueryRow(ctx, `UPDATE public.scim_external_identities
            SET scim_external_id=$4,display_label='',active=$5,updated_at=GREATEST(clock_timestamp(),updated_at+interval '1 microsecond')
            WHERE tenant_id=$1 AND id=$2 AND internal_entity_id=$3 AND resource_kind='User' AND updated_at=$6
            RETURNING updated_at`, rec.TenantID, rec.ID, profile.SubjectPseudonymId, rec.ScimExternalID, rec.Active, rec.UpdatedAt).Scan(&rec.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVersionConflict
		}
		return err
	})
	if err != nil {
		return scim.Identity{}, nil, err
	}
	rec.InternalEntityID = profile.SubjectPseudonymId
	return rec, profile, nil
}

func (s *Store) SaveSCIMGroup(ctx context.Context, sess SessionContext, rec scim.Identity) (scim.Identity, error) {
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, rec.TenantID); err != nil {
			return err
		}
		if len(rec.MemberIDs) > 0 {
			// Deactivation and erasure both take the subject lock before
			// removing group members. Read the directory after taking it.
			rows, err := tx.Query(ctx, `SELECT subject_pseudonym_id FROM public.subject_encryption_keys
               WHERE tenant_id=$1 AND subject_pseudonym_id=ANY($2::uuid[]) AND key_state='active'
               ORDER BY subject_pseudonym_id FOR SHARE`, rec.TenantID, rec.MemberIDs)
			if err != nil {
				return err
			}
			n := 0
			for rows.Next() {
				n++
			}
			if rows.Err() != nil {
				return rows.Err()
			}
			if n != len(rec.MemberIDs) {
				return scim.ErrUnknownMember
			}
			rows, err = tx.Query(ctx, `SELECT internal_entity_id::text,active FROM public.scim_external_identities
           WHERE tenant_id=$1 AND resource_kind='User' AND internal_entity_id=ANY($2::uuid[])`, rec.TenantID, rec.MemberIDs)
			if err != nil {
				return err
			}
			defer rows.Close()
			active := make(map[string]bool, len(rec.MemberIDs))
			for rows.Next() {
				var pid string
				var enabled bool
				if err := rows.Scan(&pid, &enabled); err != nil {
					return err
				}
				active[pid] = enabled
			}
			if rows.Err() != nil {
				return rows.Err()
			}
			rec.MemberIDs, err = scim.ActiveMembers(rec.MemberIDs, active)
			if err != nil {
				return err
			}
		}
		if rec.ID == "" {
			base, fallback := rec.TeamSlugs()
			if _, err := tx.Exec(ctx, `INSERT INTO public.teams(id,tenant_id,slug,display_name)
                VALUES ($1,$2,CASE WHEN EXISTS(SELECT 1 FROM public.teams WHERE tenant_id=$2 AND slug=$3)
                    THEN $4 ELSE $3 END,$5)`, rec.InternalEntityID, rec.TenantID, base, fallback, rec.DisplayLabel); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `INSERT INTO public.scim_external_identities
                   (tenant_id, resource_kind, scim_external_id, internal_entity_id, display_label, active, raw_groups_json)
                   VALUES ($1,'Group',$2,$3,$4,$5,$6)
                   RETURNING id::text,created_at,updated_at`,
				rec.TenantID, rec.ScimExternalID, rec.InternalEntityID, rec.DisplayLabel, rec.Active, rec.MemberIDs).Scan(&rec.ID, &rec.CreatedAt, &rec.UpdatedAt)
		}
		// Directory display names may change without retargeting blueprint routes.
		tag, err := tx.Exec(ctx, `UPDATE public.teams SET display_name=$3,version=version+1 WHERE tenant_id=$1 AND id=$2`, rec.TenantID, rec.InternalEntityID, rec.DisplayLabel)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrVersionConflict
		}
		err = tx.QueryRow(ctx, `UPDATE public.scim_external_identities SET scim_external_id=$4,
                display_label=$5,active=$6,raw_groups_json=$7,updated_at=GREATEST(clock_timestamp(),updated_at+interval '1 microsecond')
                WHERE tenant_id=$1 AND id=$2 AND internal_entity_id=$3 AND resource_kind='Group' AND updated_at=$8
                RETURNING updated_at`, rec.TenantID, rec.ID, rec.InternalEntityID, rec.ScimExternalID, rec.DisplayLabel, rec.Active, rec.MemberIDs, rec.UpdatedAt).Scan(&rec.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrVersionConflict
		}
		return err
	})
	return rec, err
}

const directoryColumns = `id::text, tenant_id::text, resource_kind, scim_external_id,
   internal_entity_id::text, display_label, active, raw_groups_json, created_at, updated_at`

func scanSCIMIdentity(row pgx.Row) (scim.Identity, error) {
	var rec scim.Identity
	err := row.Scan(&rec.ID, &rec.TenantID, &rec.ResourceKind, &rec.ScimExternalID, &rec.InternalEntityID, &rec.DisplayLabel, &rec.Active, &rec.MemberIDs, &rec.CreatedAt, &rec.UpdatedAt)
	return rec, err
}

func (s *Store) GetScimExternalIdentity(ctx context.Context, sess SessionContext, tenantID, kind, entityID string) (*scim.Identity, error) {
	if !id.IsUUID(entityID) {
		return nil, pgx.ErrNoRows
	}
	var rec scim.Identity
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+directoryColumns+` FROM public.scim_external_identities
     WHERE tenant_id=$1 AND resource_kind=$2 AND internal_entity_id=$3`, tenantID, kind, entityID)
		var err error
		rec, err = scanSCIMIdentity(row)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) ListScimExternalIdentities(ctx context.Context, sess SessionContext, tenantID, kind string) ([]scim.Identity, error) {
	var out []scim.Identity
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+directoryColumns+` FROM public.scim_external_identities
     WHERE tenant_id=$1 AND resource_kind=$2 ORDER BY created_at,id`, tenantID, kind)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (scim.Identity, error) { return scanSCIMIdentity(row) })
		return err
	})
	return out, err
}

// Delete the directory link and its mappings. Retain the unstaffed team if
// operations still reference it, including a historical page.
func (s *Store) DeleteSCIMGroup(ctx context.Context, sess SessionContext, rec scim.Identity) (bool, error) {
	retained := false
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tenant, team := rec.TenantID, rec.InternalEntityID
		if err := lockDirectoryWriter(ctx, tx, tenant); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `UPDATE public.teams SET version=version+1 WHERE tenant_id=$1 AND id=$2 RETURNING id`, tenant, team).Scan(nil); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM public.scim_external_identities WHERE tenant_id=$1 AND internal_entity_id=$2
    AND resource_kind='Group' AND id=$3 AND updated_at=$4`, tenant, team, rec.ID, rec.UpdatedAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrVersionConflict
		}
		used, err := pagingReferences(ctx, tx, tenant, "team_lead", team)
		if err != nil {
			return err
		}
		if used {
			retained = true
			return nil
		}
		tag, err = tx.Exec(ctx, `DELETE FROM public.teams WHERE tenant_id=$1 AND id=$2
    AND NOT EXISTS(SELECT 1 FROM public.oncall_schedules WHERE tenant_id=$1 AND team_id=$2)
    AND NOT EXISTS(SELECT 1 FROM public.escalation_policies WHERE tenant_id=$1 AND team_id=$2)
    AND NOT EXISTS(SELECT 1 FROM public.incident_pages WHERE tenant_id=$1 AND team_id=$2)
    AND NOT EXISTS(SELECT 1 FROM public.work_items WHERE tenant_id=$1 AND assigned_team_id=$2)`, tenant, team)
		retained = tag.RowsAffected() == 0
		return err
	})
	return retained, err
}

// WithdrawDirectoryAccess removes team memberships and user grants together.
// Ordinary deprovisioning leaves the inactive User available to the IdP.
// Erasure also withdraws direct grants from subjects without a SCIM link.
func (s *Store) WithdrawDirectoryAccess(ctx context.Context, sess SessionContext, tenantID, pid string, change scim.Withdrawal) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, tenantID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE public.subject_encryption_keys SET directory_disabled=true
            WHERE tenant_id=$1 AND subject_pseudonym_id=$2`, tenantID, pid)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		if change.RemoveUser {
			var reviewedID, reviewedAt any
			if rec := change.Reviewed; rec != nil {
				reviewedID, reviewedAt = rec.ID, rec.UpdatedAt
			}
			users, err := tx.Exec(ctx, `DELETE FROM public.scim_external_identities
            WHERE tenant_id=$1 AND resource_kind='User' AND internal_entity_id=$2
              AND ($3::uuid IS NULL OR (id=$3 AND updated_at=$4))`, tenantID, pid, reviewedID, reviewedAt)
			if err != nil {
				return err
			}
			if users.RowsAffected() != 1 && change.Reviewed != nil {
				return ErrVersionConflict
			}
		}
		_, err = tx.Exec(ctx, `UPDATE public.scim_external_identities
            SET raw_groups_json=raw_groups_json-$2::text,updated_at=GREATEST(clock_timestamp(),updated_at+interval '1 microsecond')
            WHERE tenant_id=$1 AND resource_kind='Group' AND raw_groups_json ? $2::text`, tenantID, pid)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE public.party_roles SET status='revoked'
            WHERE tenant_id=$1 AND engaged_subject_id=$2 AND spicedb_relation<>'active_agent'`, tenantID, pid)
		return err
	})
}
