package postgres

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// =============================================================================
// 1. SCIM 2.0 Bearer Tokens, External Identity Links & Group-Role Mappings
// =============================================================================

func (s *Store) InsertScimToken(ctx context.Context, sess SessionContext, tok *v1.ScimToken, tokenSHA256 string) (*v1.ScimToken, error) {
	if tok.Id == "" || !id.IsUUID(tok.Id) {
		tok.Id = id.NewV7()
	}
	var expPtr *time.Time
	if tok.ExpiresAt != nil && tok.ExpiresAt.IsValid() {
		t := tok.ExpiresAt.AsTime().UTC()
		expPtr = &t
	}
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.scim_tokens (
				id, tenant_id, description, token_prefix, token_sha256,
				created_by_pseudonym, expires_at
			) VALUES ($1::UUID, $2::UUID, $3, $4, $5, $6::UUID, $7)
			RETURNING created_at
		`,
			tok.Id, tok.TenantId, strings.TrimSpace(tok.Description), tok.TokenPrefix,
			strings.ToLower(strings.TrimSpace(tokenSHA256)), tok.CreatedByPseudonymId, expPtr,
		).Scan(&createdAt)
	})
	if err != nil {
		return nil, err
	}
	tok.CreatedAt = timestamppb.New(createdAt)
	return tok, nil
}

func (s *Store) ListScimTokens(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.ScimToken, error) {
	var out []*v1.ScimToken
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, description, token_prefix,
			       created_by_pseudonym::TEXT, expires_at, last_used_at, revoked_at, created_at
			  FROM public.scim_tokens
			 WHERE tenant_id = $1::UUID
			 ORDER BY created_at DESC
		`, tenantID)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var tok v1.ScimToken
			var expAt, usedAt, revAt *time.Time
			var createdAt time.Time
			if sErr := rows.Scan(
				&tok.Id, &tok.TenantId, &tok.Description, &tok.TokenPrefix,
				&tok.CreatedByPseudonymId, &expAt, &usedAt, &revAt, &createdAt,
			); sErr != nil {
				return sErr
			}
			if expAt != nil {
				tok.ExpiresAt = timestamppb.New(*expAt)
			}
			if usedAt != nil {
				tok.LastUsedAt = timestamppb.New(*usedAt)
			}
			if revAt != nil {
				tok.RevokedAt = timestamppb.New(*revAt)
			}
			tok.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &tok)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) RevokeScimToken(ctx context.Context, sess SessionContext, tenantID, tokenID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE public.scim_tokens
			   SET revoked_at = COALESCE(revoked_at, now())
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, tokenID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// VerifyAndTouchScimToken authenticates an inbound SCIM 2.0 bearer digest inside a
// strictly tenant-fenced RLS transaction (`AuthorizedTenantIDs: []string{tenantID}`),
// verifying constant-time SHA-256 equality, non-revocation, and expiration.
func (s *Store) VerifyAndTouchScimToken(ctx context.Context, providerID, tenantID, expectedSHA256Hex string, now time.Time) (*v1.ScimToken, error) {
	cleanHex := strings.ToLower(strings.TrimSpace(expectedSHA256Hex))
	if len(cleanHex) != 64 || !id.IsUUID(tenantID) {
		return nil, errors.New("invalid SCIM token credentials")
	}
	sess := SessionContext{
		ProviderID:          providerID,
		ScopeMode:           "system_projector",
		AuthorizedTenantIDs: []string{tenantID},
		WriteTenantID:       tenantID,
	}
	var tok v1.ScimToken
	var storedHex string
	var expAt, revAt *time.Time
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var tenantStatus string
		if tErr := tx.QueryRow(ctx, `SELECT status FROM public.tenants WHERE id = $1::UUID`, tenantID).Scan(&tenantStatus); tErr != nil {
			return tErr
		}
		if tenantStatus != "active" {
			return errors.New("tenant is not active")
		}
		qErr := tx.QueryRow(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, description, token_prefix, token_sha256,
			       created_by_pseudonym::TEXT, expires_at, revoked_at, created_at
			  FROM public.scim_tokens
			 WHERE tenant_id = $1::UUID AND token_sha256 = $2
		`, tenantID, cleanHex).Scan(
			&tok.Id, &tok.TenantId, &tok.Description, &tok.TokenPrefix, &storedHex,
			&tok.CreatedByPseudonymId, &expAt, &revAt, &createdAt,
		)
		if qErr != nil {
			return qErr
		}
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(storedHex)), []byte(cleanHex)) != 1 {
			return errors.New("SCIM token hash mismatch")
		}
		if revAt != nil {
			return errors.New("SCIM token revoked")
		}
		if expAt != nil && !now.Before(expAt.UTC()) {
			return errors.New("SCIM token expired")
		}
		if _, uErr := tx.Exec(ctx, `
			UPDATE public.scim_tokens
			   SET last_used_at = $3::TIMESTAMPTZ
			 WHERE tenant_id = $1::UUID
			   AND id = $2::UUID
			   AND (last_used_at IS NULL OR last_used_at < $3::TIMESTAMPTZ - INTERVAL '60 seconds')
		`, tenantID, tok.Id, now.UTC()); uErr != nil {
			return uErr
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	tok.CreatedAt = timestamppb.New(createdAt)
	tok.LastUsedAt = timestamppb.New(now.UTC())
	return &tok, nil
}

func (s *Store) UpsertScimGroupRoleMapping(ctx context.Context, sess SessionContext, m *v1.ScimGroupRoleMapping) (*v1.ScimGroupRoleMapping, error) {
	if m.Id == "" || !id.IsUUID(m.Id) {
		m.Id = id.NewV7()
	}
	var createdAt, updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.scim_group_role_mappings (id, tenant_id, scim_group_key, spicedb_relation)
			VALUES ($1::UUID, $2::UUID, $3, $4)
			ON CONFLICT (tenant_id, scim_group_key, spicedb_relation) DO UPDATE
			   SET updated_at = now()
			RETURNING id::TEXT, created_at, updated_at
		`, m.Id, m.TenantId, strings.TrimSpace(m.ScimGroupKey), strings.TrimSpace(m.SpicedbRelation)).Scan(&m.Id, &createdAt, &updatedAt)
	})
	if err != nil {
		return nil, err
	}
	m.CreatedAt = timestamppb.New(createdAt)
	m.UpdatedAt = timestamppb.New(updatedAt)
	return m, nil
}

func (s *Store) ListScimGroupRoleMappings(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.ScimGroupRoleMapping, error) {
	var out []*v1.ScimGroupRoleMapping
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, scim_group_key, spicedb_relation, created_at, updated_at
			  FROM public.scim_group_role_mappings
			 WHERE tenant_id = $1::UUID
			 ORDER BY scim_group_key ASC, spicedb_relation ASC
		`, tenantID)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var m v1.ScimGroupRoleMapping
			var createdAt, updatedAt time.Time
			if sErr := rows.Scan(&m.Id, &m.TenantId, &m.ScimGroupKey, &m.SpicedbRelation, &createdAt, &updatedAt); sErr != nil {
				return sErr
			}
			m.CreatedAt = timestamppb.New(createdAt)
			m.UpdatedAt = timestamppb.New(updatedAt)
			out = append(out, &m)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteScimGroupRoleMapping(ctx context.Context, sess SessionContext, tenantID, mappingID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			DELETE FROM public.scim_group_role_mappings
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, mappingID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

type ScimExternalIdentityRecord struct {
	ID               string
	TenantID         string
	ResourceKind     string // "User" | "Group"
	ScimExternalID   string
	InternalEntityID string
	DisplayLabel     string
	Active           bool
	MemberIDs        []string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

func (s *Store) UpsertScimExternalIdentity(ctx context.Context, sess SessionContext, rec ScimExternalIdentityRecord) (ScimExternalIdentityRecord, error) {
	if rec.ID == "" || !id.IsUUID(rec.ID) {
		rec.ID = id.NewV7()
	}
	membersJSON, _ := json.Marshal(rec.MemberIDs)
	if len(membersJSON) == 0 || string(membersJSON) == "null" {
		membersJSON = []byte("[]")
	}
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.scim_external_identities (
				id, tenant_id, resource_kind, scim_external_id, internal_entity_id,
				display_label, active, raw_groups_json, updated_at
			) VALUES ($1::UUID, $2::UUID, $3, $4, $5::UUID, $6, $7, $8::JSONB, now())
			ON CONFLICT (tenant_id, resource_kind, internal_entity_id) DO UPDATE
			   SET scim_external_id = EXCLUDED.scim_external_id,
			       display_label = EXCLUDED.display_label,
			       active = EXCLUDED.active,
			       raw_groups_json = EXCLUDED.raw_groups_json,
			       updated_at = now()
			RETURNING id::TEXT, created_at, updated_at
		`,
			rec.ID, rec.TenantID, rec.ResourceKind, rec.ScimExternalID, rec.InternalEntityID,
			rec.DisplayLabel, rec.Active, string(membersJSON),
		).Scan(&rec.ID, &rec.CreatedAt, &rec.UpdatedAt)
	})
	return rec, err
}

func (s *Store) GetScimExternalIdentityByIDOrEntity(ctx context.Context, sess SessionContext, tenantID, resourceKind, lookupID string) (*ScimExternalIdentityRecord, error) {
	cleanID := strings.TrimSpace(lookupID)
	if !id.IsUUID(cleanID) {
		return nil, pgx.ErrNoRows
	}
	var r ScimExternalIdentityRecord
	var rawMembers []byte
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, resource_kind, scim_external_id,
			       internal_entity_id::TEXT, display_label, active, raw_groups_json,
			       created_at, updated_at
			  FROM public.scim_external_identities
			 WHERE tenant_id = $1::UUID
			   AND resource_kind = $2
			   AND (internal_entity_id = $3::UUID OR id = $3::UUID)
			 LIMIT 1
		`, tenantID, resourceKind, cleanID).Scan(
			&r.ID, &r.TenantID, &r.ResourceKind, &r.ScimExternalID,
			&r.InternalEntityID, &r.DisplayLabel, &r.Active, &rawMembers,
			&r.CreatedAt, &r.UpdatedAt,
		)
	})
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(rawMembers, &r.MemberIDs)
	return &r, nil
}

func (s *Store) GetScimExternalIdentityByExternalID(ctx context.Context, sess SessionContext, tenantID, resourceKind, externalID string) (*ScimExternalIdentityRecord, error) {
	cleanExt := strings.TrimSpace(externalID)
	if cleanExt == "" {
		return nil, pgx.ErrNoRows
	}
	var r ScimExternalIdentityRecord
	var rawMembers []byte
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, resource_kind, scim_external_id,
			       internal_entity_id::TEXT, display_label, active, raw_groups_json,
			       created_at, updated_at
			  FROM public.scim_external_identities
			 WHERE tenant_id = $1::UUID
			   AND resource_kind = $2
			   AND LOWER(scim_external_id) = LOWER($3)
			 LIMIT 1
		`, tenantID, resourceKind, cleanExt).Scan(
			&r.ID, &r.TenantID, &r.ResourceKind, &r.ScimExternalID,
			&r.InternalEntityID, &r.DisplayLabel, &r.Active, &rawMembers,
			&r.CreatedAt, &r.UpdatedAt,
		)
	})
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(rawMembers, &r.MemberIDs)
	return &r, nil
}

func (s *Store) FindSubjectPseudonymByEmailHMAC(ctx context.Context, sess SessionContext, tenantID, emailHMAC string) (string, error) {
	cleanHMAC := strings.TrimSpace(emailHMAC)
	if cleanHMAC == "" {
		return "", pgx.ErrNoRows
	}
	var subjID string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT subject_pseudonym_id::TEXT
			  FROM public.subject_encryption_keys
			 WHERE tenant_id = $1::UUID
			   AND email_hmac_sha256 = $2
			   AND key_state = 'active'
			 LIMIT 1
		`, tenantID, cleanHMAC).Scan(&subjID)
	})
	return subjID, err
}

func (s *Store) ListScimExternalIdentities(ctx context.Context, sess SessionContext, tenantID, resourceKind string) ([]ScimExternalIdentityRecord, error) {
	var out []ScimExternalIdentityRecord
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, resource_kind, scim_external_id,
			       internal_entity_id::TEXT, display_label, active, raw_groups_json,
			       created_at, updated_at
			  FROM public.scim_external_identities
			 WHERE tenant_id = $1::UUID AND resource_kind = $2
			 ORDER BY created_at ASC
		`, tenantID, resourceKind)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var r ScimExternalIdentityRecord
			var rawMembers []byte
			if sErr := rows.Scan(
				&r.ID, &r.TenantID, &r.ResourceKind, &r.ScimExternalID,
				&r.InternalEntityID, &r.DisplayLabel, &r.Active, &rawMembers,
				&r.CreatedAt, &r.UpdatedAt,
			); sErr != nil {
				return sErr
			}
			_ = json.Unmarshal(rawMembers, &r.MemberIDs)
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteScimExternalIdentity(ctx context.Context, sess SessionContext, tenantID, resourceKind, internalEntityID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			DELETE FROM public.scim_external_identities
			 WHERE tenant_id = $1::UUID AND resource_kind = $2 AND internal_entity_id = $3::UUID
		`, tenantID, resourceKind, internalEntityID)
		return err
	})
}

func (s *Store) DeprovisionTenantSubjectAccess(ctx context.Context, sess SessionContext, tenantID, subjectPseudonymID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			UPDATE public.party_roles
			   SET status = 'revoked'
			 WHERE tenant_id = $1::UUID AND engaged_subject_id = $2::UUID
		`, tenantID, subjectPseudonymID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE public.scim_external_identities
			   SET raw_groups_json = raw_groups_json - $2::TEXT,
			       updated_at = now()
			 WHERE tenant_id = $1::UUID
			   AND resource_kind = 'Group'
			   AND raw_groups_json ? $2::TEXT
		`, tenantID, subjectPseudonymID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE public.scim_external_identities
			   SET active = false,
			       updated_at = now()
			 WHERE tenant_id = $1::UUID AND resource_kind = 'User' AND internal_entity_id = $2::UUID
		`, tenantID, subjectPseudonymID); err != nil {
			return err
		}
		return nil
	})
}

// =============================================================================
// 2. Durable On-Call Schedules, Time-Boxed Overrides, Escalations & Pages
// =============================================================================

func (s *Store) UpsertOnCallSchedule(ctx context.Context, sess SessionContext, sched *v1.OnCallSchedule) (*v1.OnCallSchedule, error) {
	if sched.Id == "" || !id.IsUUID(sched.Id) {
		sched.Id = id.NewV7()
	}
	tz := strings.TrimSpace(sched.IanaTimezone)
	if tz == "" {
		tz = "UTC"
	}
	layersJSON, _ := json.Marshal(sched.Layers)
	if len(layersJSON) == 0 || string(layersJSON) == "null" {
		layersJSON = []byte("[]")
	}
	var updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.oncall_schedules (
				id, tenant_id, team_id, name, iana_timezone, layers_json, version
			) VALUES ($1::UUID, $2::UUID, $3::UUID, $4, $5, $6::JSONB, 1)
			ON CONFLICT (tenant_id, id) DO UPDATE
			   SET team_id = EXCLUDED.team_id,
			       name = EXCLUDED.name,
			       iana_timezone = EXCLUDED.iana_timezone,
			       layers_json = EXCLUDED.layers_json,
			       version = public.oncall_schedules.version + 1,
			       updated_at = now()
			RETURNING id::TEXT, version, updated_at
		`, sched.Id, sched.TenantId, sched.TeamId, strings.TrimSpace(sched.Name), tz, string(layersJSON)).Scan(&sched.Id, &sched.Version, &updatedAt)
	})
	if err != nil {
		return nil, err
	}
	sched.IanaTimezone = tz
	sched.UpdatedAt = timestamppb.New(updatedAt)
	return sched, nil
}

func (s *Store) ListOnCallSchedules(ctx context.Context, sess SessionContext, tenantID, teamID string) ([]*v1.OnCallSchedule, error) {
	var out []*v1.OnCallSchedule
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, team_id::TEXT, name, iana_timezone,
			       layers_json, version, updated_at
			  FROM public.oncall_schedules
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND ($2::TEXT = '' OR team_id = NULLIF($2::TEXT, '')::UUID)
			 ORDER BY name ASC
		`, strings.TrimSpace(tenantID), strings.TrimSpace(teamID))
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var sc v1.OnCallSchedule
			var rawLayers []byte
			var updatedAt time.Time
			if sErr := rows.Scan(
				&sc.Id, &sc.TenantId, &sc.TeamId, &sc.Name, &sc.IanaTimezone,
				&rawLayers, &sc.Version, &updatedAt,
			); sErr != nil {
				return sErr
			}
			_ = json.Unmarshal(rawLayers, &sc.Layers)
			sc.UpdatedAt = timestamppb.New(updatedAt)
			out = append(out, &sc)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteOnCallSchedule(ctx context.Context, sess SessionContext, tenantID, scheduleID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM public.oncall_schedules WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, scheduleID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

func (s *Store) InsertOnCallOverride(ctx context.Context, sess SessionContext, ov *v1.OnCallOverride) (*v1.OnCallOverride, error) {
	if ov.Id == "" || !id.IsUUID(ov.Id) {
		ov.Id = id.NewV7()
	}
	var createdAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.oncall_overrides (
				id, tenant_id, schedule_id, responder_pseudonym_id, reason,
				starts_at, ends_at, created_by_pseudonym
			) VALUES ($1::UUID, $2::UUID, $3::UUID, $4::UUID, $5, $6, $7, $8::UUID)
			RETURNING created_at
		`,
			ov.Id, ov.TenantId, ov.ScheduleId, ov.ResponderPseudonymId, ov.Reason,
			ov.StartsAt.AsTime().UTC(), ov.EndsAt.AsTime().UTC(), ov.CreatedByPseudonymId,
		).Scan(&createdAt)
	})
	if err != nil {
		return nil, err
	}
	ov.CreatedAt = timestamppb.New(createdAt)
	return ov, nil
}

func (s *Store) ListOnCallOverrides(ctx context.Context, sess SessionContext, tenantID, scheduleID string) ([]*v1.OnCallOverride, error) {
	var out []*v1.OnCallOverride
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, schedule_id::TEXT, responder_pseudonym_id::TEXT,
			       reason, starts_at, ends_at, created_by_pseudonym::TEXT, created_at
			  FROM public.oncall_overrides
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND ($2::TEXT = '' OR schedule_id = NULLIF($2::TEXT, '')::UUID)
			 ORDER BY starts_at DESC
		`, strings.TrimSpace(tenantID), strings.TrimSpace(scheduleID))
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var ov v1.OnCallOverride
			var startsAt, endsAt, createdAt time.Time
			if sErr := rows.Scan(
				&ov.Id, &ov.TenantId, &ov.ScheduleId, &ov.ResponderPseudonymId,
				&ov.Reason, &startsAt, &endsAt, &ov.CreatedByPseudonymId, &createdAt,
			); sErr != nil {
				return sErr
			}
			ov.StartsAt = timestamppb.New(startsAt)
			ov.EndsAt = timestamppb.New(endsAt)
			ov.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &ov)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteOnCallOverride(ctx context.Context, sess SessionContext, tenantID, overrideID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM public.oncall_overrides WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, overrideID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

func (s *Store) UpsertEscalationPolicy(ctx context.Context, sess SessionContext, pol *v1.EscalationPolicy) (*v1.EscalationPolicy, error) {
	if pol.Id == "" || !id.IsUUID(pol.Id) {
		pol.Id = id.NewV7()
	}
	stepsJSON, _ := json.Marshal(pol.Steps)
	if len(stepsJSON) == 0 || string(stepsJSON) == "null" {
		stepsJSON = []byte("[]")
	}
	finalTimeout := pol.FinalStepTimeoutSeconds
	if finalTimeout < 0 {
		finalTimeout = 0
	}
	var updatedAt time.Time
	var archivedAt *time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		qErr := tx.QueryRow(ctx, `
			INSERT INTO public.escalation_policies (
				id, tenant_id, team_id, name, steps_json, repeat_cycles,
				auto_trigger_max_priority, trigger_on_sla_warning, final_step_timeout_seconds, version
			) VALUES ($1::UUID, $2::UUID, $3::UUID, $4, $5::JSONB, $6, $7, $8, $9, 1)
			ON CONFLICT (tenant_id, id) DO UPDATE
			   SET team_id = EXCLUDED.team_id,
			       name = EXCLUDED.name,
			       steps_json = EXCLUDED.steps_json,
			       repeat_cycles = EXCLUDED.repeat_cycles,
			       auto_trigger_max_priority = EXCLUDED.auto_trigger_max_priority,
			       trigger_on_sla_warning = EXCLUDED.trigger_on_sla_warning,
			       final_step_timeout_seconds = EXCLUDED.final_step_timeout_seconds,
			       version = public.escalation_policies.version + 1,
			       updated_at = now()
			 WHERE public.escalation_policies.archived_at IS NULL
			RETURNING id::TEXT, version, final_step_timeout_seconds, archived_at, updated_at
		`,
			pol.Id, pol.TenantId, pol.TeamId, strings.TrimSpace(pol.Name),
			string(stepsJSON), pol.RepeatCycles, pol.AutoTriggerMaxPriority, pol.TriggerOnSlaWarning, finalTimeout,
		).Scan(&pol.Id, &pol.Version, &pol.FinalStepTimeoutSeconds, &archivedAt, &updatedAt)
		if errors.Is(qErr, pgx.ErrNoRows) {
			return ErrPolicyArchived
		}
		return qErr
	})
	if err != nil {
		return nil, err
	}
	if archivedAt != nil {
		pol.ArchivedAt = timestamppb.New(*archivedAt)
	}
	pol.UpdatedAt = timestamppb.New(updatedAt)
	return pol, nil
}

func scanEscalationPolicy(sc rowScanner) (*v1.EscalationPolicy, error) {
	var pol v1.EscalationPolicy
	var rawSteps []byte
	var archivedAt *time.Time
	var updatedAt time.Time
	if err := sc.Scan(
		&pol.Id, &pol.TenantId, &pol.TeamId, &pol.Name, &rawSteps,
		&pol.RepeatCycles, &pol.AutoTriggerMaxPriority, &pol.TriggerOnSlaWarning,
		&pol.FinalStepTimeoutSeconds, &archivedAt, &pol.Version, &updatedAt,
	); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(rawSteps, &pol.Steps)
	if archivedAt != nil {
		pol.ArchivedAt = timestamppb.New(*archivedAt)
	}
	pol.UpdatedAt = timestamppb.New(updatedAt)
	return &pol, nil
}

const escalationPolicySelectCols = `
	id::TEXT, tenant_id::TEXT, team_id::TEXT, name, steps_json,
	repeat_cycles, auto_trigger_max_priority, trigger_on_sla_warning,
	final_step_timeout_seconds, archived_at, version, updated_at
`

// GetEscalationPolicy reads a single escalation policy by ID (including archived policies so
// historical incident pages remain interpretable `B27`).
func (s *Store) GetEscalationPolicy(ctx context.Context, sess SessionContext, tenantID, policyID string) (*v1.EscalationPolicy, error) {
	var out *v1.EscalationPolicy
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		pol, sErr := scanEscalationPolicy(tx.QueryRow(ctx, `
			SELECT `+escalationPolicySelectCols+`
			  FROM public.escalation_policies
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, policyID))
		if sErr != nil {
			return sErr
		}
		out = pol
		return nil
	})
	return out, err
}

func (s *Store) ListEscalationPolicies(ctx context.Context, sess SessionContext, tenantID, teamID string) ([]*v1.EscalationPolicy, error) {
	return s.ListEscalationPoliciesWithArchived(ctx, sess, tenantID, teamID, false)
}

// ListEscalationPoliciesWithArchived lists active (or active+archived) escalation policies (`B27`).
func (s *Store) ListEscalationPoliciesWithArchived(ctx context.Context, sess SessionContext, tenantID, teamID string, includeArchived bool) ([]*v1.EscalationPolicy, error) {
	var out []*v1.EscalationPolicy
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT `+escalationPolicySelectCols+`
			  FROM public.escalation_policies
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND ($2::TEXT = '' OR team_id = NULLIF($2::TEXT, '')::UUID)
			   AND ($3::BOOLEAN OR archived_at IS NULL)
			 ORDER BY name ASC
		`, strings.TrimSpace(tenantID), strings.TrimSpace(teamID), includeArchived)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			pol, sErr := scanEscalationPolicy(rows)
			if sErr != nil {
				return sErr
			}
			out = append(out, pol)
		}
		return rows.Err()
	})
	return out, err
}

// ArchiveEscalationPolicy soft-retires an escalation policy (`archived_at = now()`) while
// retaining historical `incident_pages`. When `blockIfActivePages` is true, returns
// `ErrPolicyReferencedByPages` if any `TRIGGERED` or `ACKNOWLEDGED` page still uses it (`B27`).
func (s *Store) ArchiveEscalationPolicy(ctx context.Context, sess SessionContext, tenantID, policyID string, blockIfActivePages bool) (*v1.EscalationPolicy, error) {
	var out *v1.EscalationPolicy
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var existingID string
		if qErr := tx.QueryRow(ctx, `
			SELECT id::TEXT
			  FROM public.escalation_policies
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 FOR UPDATE
		`, tenantID, policyID).Scan(&existingID); qErr != nil {
			return qErr
		}
		if blockIfActivePages {
			var hasActive bool
			if cErr := tx.QueryRow(ctx, `
				SELECT EXISTS (
					SELECT 1
					  FROM public.incident_pages
					 WHERE tenant_id = $1::UUID
					   AND escalation_policy_id = $2::UUID
					   AND status IN ('TRIGGERED', 'ACKNOWLEDGED')
				)
			`, tenantID, policyID).Scan(&hasActive); cErr != nil {
				return cErr
			}
			if hasActive {
				return ErrPolicyReferencedByPages
			}
		}
		pol, uErr := scanEscalationPolicy(tx.QueryRow(ctx, `
			UPDATE public.escalation_policies
			   SET archived_at = COALESCE(archived_at, now()),
			       version = version + 1,
			       updated_at = now()
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 RETURNING `+escalationPolicySelectCols,
			tenantID, policyID,
		))
		if uErr != nil {
			return uErr
		}
		out = pol
		return nil
	})
	return out, err
}

// DeleteEscalationPolicy deletes an escalation policy ONLY when zero active or historical
// `incident_pages` reference it; otherwise returns `ErrPolicyReferencedByPages` (`B27`).
func (s *Store) DeleteEscalationPolicy(ctx context.Context, sess SessionContext, tenantID, policyID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var exists bool
		if qErr := tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM public.escalation_policies WHERE tenant_id = $1::UUID AND id = $2::UUID
			)
		`, tenantID, policyID).Scan(&exists); qErr != nil {
			return qErr
		}
		if !exists {
			return pgx.ErrNoRows
		}
		var referenced bool
		if cErr := tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				  FROM public.incident_pages
				 WHERE tenant_id = $1::UUID
				   AND escalation_policy_id = $2::UUID
			)
		`, tenantID, policyID).Scan(&referenced); cErr != nil {
			return cErr
		}
		if referenced {
			return ErrPolicyReferencedByPages
		}
		tag, err := tx.Exec(ctx, `DELETE FROM public.escalation_policies WHERE tenant_id = $1::UUID AND id = $2::UUID`, tenantID, policyID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

const incidentPageSelectCols = `
	id::TEXT, tenant_id::TEXT, COALESCE(work_item_id::TEXT, ''), COALESCE(alarm_id::TEXT, ''),
	escalation_policy_id::TEXT, team_id::TEXT, status, current_step, current_cycle,
	COALESCE(delivery_status, 'PENDING'), COALESCE(pinned_policy_version, 0),
	COALESCE(pinned_steps_json, '[]'::JSONB), COALESCE(last_operation_id, ''),
	COALESCE(current_responder_pseudonym_id::TEXT, ''), temporal_workflow_id,
	summary, trigger_reason, COALESCE(acknowledged_by_pseudonym_id::TEXT, ''),
	visibility::TEXT, acknowledged_at, resolved_at, triggered_at, updated_at
`

type rowScanner interface {
	Scan(dest ...any) error
}

// IncidentPageWithSnapshot pairs an `IncidentPage` with its immutable pinned escalation policy
// step snapshot and last applied operation ID (`K26`, `K27`).
type IncidentPageWithSnapshot struct {
	Page            *v1.IncidentPage
	PinnedSteps     []*v1.EscalationStep
	PinnedStepsJSON []byte
	LastOperationID string
}

func scanIncidentPageSnapshotFromScanner(sc rowScanner) (*IncidentPageWithSnapshot, error) {
	var pg v1.IncidentPage
	var visStr string
	var pinnedStepsRaw []byte
	var lastOpID string
	var ackAt, resAt *time.Time
	var trigAt, updAt time.Time
	if err := sc.Scan(
		&pg.Id, &pg.TenantId, &pg.WorkItemId, &pg.AlarmId,
		&pg.EscalationPolicyId, &pg.TeamId, &pg.Status, &pg.CurrentStep, &pg.CurrentCycle,
		&pg.DeliveryStatus, &pg.PinnedPolicyVersion,
		&pinnedStepsRaw, &lastOpID,
		&pg.CurrentResponderPseudonymId, &pg.TemporalWorkflowId,
		&pg.Summary, &pg.TriggerReason, &pg.AcknowledgedByPseudonymId,
		&visStr, &ackAt, &resAt, &trigAt, &updAt,
	); err != nil {
		return nil, err
	}
	pg.Visibility = FromSQLVisibility(visStr)
	if ackAt != nil {
		pg.AcknowledgedAt = timestamppb.New(*ackAt)
	}
	if resAt != nil {
		pg.ResolvedAt = timestamppb.New(*resAt)
	}
	pg.TriggeredAt = timestamppb.New(trigAt)
	pg.UpdatedAt = timestamppb.New(updAt)
	var steps []*v1.EscalationStep
	if len(pinnedStepsRaw) > 0 {
		_ = json.Unmarshal(pinnedStepsRaw, &steps)
	}
	return &IncidentPageWithSnapshot{
		Page:            &pg,
		PinnedSteps:     steps,
		PinnedStepsJSON: pinnedStepsRaw,
		LastOperationID: lastOpID,
	}, nil
}

func scanIncidentPageFromScanner(sc rowScanner) (*v1.IncidentPage, error) {
	snap, err := scanIncidentPageSnapshotFromScanner(sc)
	if err != nil {
		return nil, err
	}
	return snap.Page, nil
}

func normalizeIncidentPageSQLVisibility(v v1.VisibilityTier) string {
	if v == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		return "tenant_internal"
	}
	return ToSQLVisibility(v)
}

func normalizeDeliveryStatus(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "PENDING", "QUEUED", "SAVED_QUEUED", "DELIVERY_PENDING", "DELIVERED", "FAILED", "DELIVERY_FAILED", "SKIPPED":
		return strings.ToUpper(strings.TrimSpace(raw))
	default:
		return "PENDING"
	}
}

// OnCallNotificationRecord represents a durable row in `public.oncall_notification_outbox` (`K25`).
type OnCallNotificationRecord struct {
	ID             string
	TenantID       string
	PageID         string
	CycleIndex     int32
	StepNumber     int32
	OperationID    string
	WebhookURL     string
	PayloadJSON    []byte
	Status         string // PENDING | DELIVERED | FAILED | DEAD_LETTER | CANCELLED
	Attempts       int32
	LastHTTPStatus int32
	LastError      string
	NextAttemptAt  time.Time
	DeliveredAt    *time.Time
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

func insertOnCallNotificationTx(ctx context.Context, tx pgx.Tx, rec OnCallNotificationRecord) (*OnCallNotificationRecord, bool, error) {
	if rec.ID == "" || !id.IsUUID(rec.ID) {
		rec.ID = id.NewV7()
	}
	if rec.StepNumber < 1 {
		rec.StepNumber = 1
	}
	if rec.CycleIndex < 0 {
		rec.CycleIndex = 0
	}
	payload := rec.PayloadJSON
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	nextAt := rec.NextAttemptAt
	if nextAt.IsZero() {
		nextAt = time.Now().UTC()
	}
	var out OnCallNotificationRecord
	var lastHTTP *int32
	var lastErr *string
	qErr := tx.QueryRow(ctx, `
		INSERT INTO public.oncall_notification_outbox (
			id, tenant_id, page_id, cycle_index, step_number, operation_id,
			webhook_url, payload_json, status, next_attempt_at
		) VALUES (
			$1::UUID, $2::UUID, $3::UUID, $4, $5, $6,
			$7, $8::JSONB, 'PENDING', $9
		)
		ON CONFLICT (tenant_id, page_id, cycle_index, step_number) DO NOTHING
		RETURNING id::TEXT, tenant_id::TEXT, page_id::TEXT, cycle_index, step_number, operation_id,
		          webhook_url, payload_json, status, attempts, last_http_status, last_error,
		          next_attempt_at, delivered_at, created_at, updated_at
	`,
		rec.ID, rec.TenantID, rec.PageID, rec.CycleIndex, rec.StepNumber, strings.TrimSpace(rec.OperationID),
		strings.TrimSpace(rec.WebhookURL), payload, nextAt.UTC(),
	).Scan(
		&out.ID, &out.TenantID, &out.PageID, &out.CycleIndex, &out.StepNumber, &out.OperationID,
		&out.WebhookURL, &out.PayloadJSON, &out.Status, &out.Attempts, &lastHTTP, &lastErr,
		&out.NextAttemptAt, &out.DeliveredAt, &out.CreatedAt, &out.UpdatedAt,
	)
	if errors.Is(qErr, pgx.ErrNoRows) {
		// Already queued for `(tenant_id, page_id, cycle_index, step_number)` — return existing receipt!
		if fErr := tx.QueryRow(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, page_id::TEXT, cycle_index, step_number, operation_id,
			       webhook_url, payload_json, status, attempts, last_http_status, last_error,
			       next_attempt_at, delivered_at, created_at, updated_at
			  FROM public.oncall_notification_outbox
			 WHERE tenant_id = $1::UUID AND page_id = $2::UUID AND cycle_index = $3 AND step_number = $4
		`, rec.TenantID, rec.PageID, rec.CycleIndex, rec.StepNumber).Scan(
			&out.ID, &out.TenantID, &out.PageID, &out.CycleIndex, &out.StepNumber, &out.OperationID,
			&out.WebhookURL, &out.PayloadJSON, &out.Status, &out.Attempts, &lastHTTP, &lastErr,
			&out.NextAttemptAt, &out.DeliveredAt, &out.CreatedAt, &out.UpdatedAt,
		); fErr != nil {
			return nil, false, fErr
		}
		if lastHTTP != nil {
			out.LastHTTPStatus = *lastHTTP
		}
		if lastErr != nil {
			out.LastError = *lastErr
		}
		return &out, false, nil
	}
	if qErr != nil {
		return nil, false, qErr
	}
	if lastHTTP != nil {
		out.LastHTTPStatus = *lastHTTP
	}
	if lastErr != nil {
		out.LastError = *lastErr
	}
	return &out, true, nil
}

// EnqueueOnCallNotification idempotently persists an outbound on-call paging notification in
// `public.oncall_notification_outbox` keyed by `(tenant_id, page_id, cycle_index, step_number)` (`K25`).
func (s *Store) EnqueueOnCallNotification(ctx context.Context, sess SessionContext, rec OnCallNotificationRecord) (*OnCallNotificationRecord, bool, error) {
	var out *OnCallNotificationRecord
	var inserted bool
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var iErr error
		out, inserted, iErr = insertOnCallNotificationTx(ctx, tx, rec)
		return iErr
	})
	return out, inserted, err
}

// ClaimPendingOnCallNotifications claims due `PENDING` paging notifications using
// `FOR UPDATE SKIP LOCKED` and leases them for 30s (`K25`).
func (s *Store) ClaimPendingOnCallNotifications(ctx context.Context, sess SessionContext, tenantID string, now time.Time, batchSize int) ([]OnCallNotificationRecord, error) {
	if batchSize <= 0 || batchSize > 64 {
		batchSize = 16
	}
	nowUTC := now.UTC()
	var out []OnCallNotificationRecord
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			WITH due AS (
				SELECT id
				  FROM public.oncall_notification_outbox
				 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
				   AND upper(status) = 'PENDING'
				   AND next_attempt_at <= $2
				 ORDER BY next_attempt_at ASC, created_at ASC
				 LIMIT $3
				   FOR UPDATE SKIP LOCKED
			)
			UPDATE public.oncall_notification_outbox o
			   SET next_attempt_at = $2 + interval '30 seconds',
			       updated_at = now()
			  FROM due
			 WHERE o.id = due.id
			 RETURNING o.id::TEXT, o.tenant_id::TEXT, o.page_id::TEXT, o.cycle_index, o.step_number,
			           o.operation_id, o.webhook_url, o.payload_json, o.status, o.attempts,
			           o.last_http_status, o.last_error, o.next_attempt_at, o.delivered_at,
			           o.created_at, o.updated_at
		`, strings.TrimSpace(tenantID), nowUTC, batchSize)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var r OnCallNotificationRecord
			var lastHTTP *int32
			var lastErr *string
			if sErr := rows.Scan(
				&r.ID, &r.TenantID, &r.PageID, &r.CycleIndex, &r.StepNumber,
				&r.OperationID, &r.WebhookURL, &r.PayloadJSON, &r.Status, &r.Attempts,
				&lastHTTP, &lastErr, &r.NextAttemptAt, &r.DeliveredAt,
				&r.CreatedAt, &r.UpdatedAt,
			); sErr != nil {
				return sErr
			}
			if lastHTTP != nil {
				r.LastHTTPStatus = *lastHTTP
			}
			if lastErr != nil {
				r.LastError = *lastErr
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// MarkOnCallNotificationResult records the outcome of a webhook delivery attempt (requiring
// HTTP `2xx` for `DELIVERED`), schedules exponential retry or `DEAD_LETTER` exhaustion, and
// synchronizes `incident_pages.delivery_status` (`DELIVERED` | `DELIVERY_PENDING` | `DELIVERY_FAILED`) (`K25`, `W32`).
func (s *Store) MarkOnCallNotificationResult(
	ctx context.Context,
	sess SessionContext,
	tenantID, notificationID string,
	delivered bool,
	httpStatus int32,
	errMsg string,
	maxAttempts int32,
	nextAttemptAt time.Time,
) (*OnCallNotificationRecord, error) {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if nextAttemptAt.IsZero() {
		nextAttemptAt = time.Now().UTC().Add(5 * time.Second)
	}
	var out OnCallNotificationRecord
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var curAttempts int32
		var pageID string
		if qErr := tx.QueryRow(ctx, `
			SELECT attempts, page_id::TEXT
			  FROM public.oncall_notification_outbox
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 FOR UPDATE
		`, tenantID, notificationID).Scan(&curAttempts, &pageID); qErr != nil {
			return qErr
		}
		newAttempts := curAttempts + 1
		newStatus := "PENDING"
		pageDeliveryStatus := "DELIVERY_PENDING"
		var deliveredAt *time.Time
		if delivered {
			newStatus = "DELIVERED"
			pageDeliveryStatus = "DELIVERED"
			now := time.Now().UTC()
			deliveredAt = &now
		} else if newAttempts >= maxAttempts {
			newStatus = "DEAD_LETTER"
			pageDeliveryStatus = "DELIVERY_FAILED"
		}

		var lastHTTP *int32
		var lastErr *string
		if uErr := tx.QueryRow(ctx, `
			UPDATE public.oncall_notification_outbox
			   SET status = $3,
			       attempts = $4,
			       last_http_status = $5,
			       last_error = NULLIF($6, ''),
			       next_attempt_at = $7,
			       delivered_at = COALESCE($8, delivered_at),
			       updated_at = now()
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 RETURNING id::TEXT, tenant_id::TEXT, page_id::TEXT, cycle_index, step_number,
			           operation_id, webhook_url, payload_json, status, attempts,
			           last_http_status, last_error, next_attempt_at, delivered_at,
			           created_at, updated_at
		`, tenantID, notificationID, newStatus, newAttempts, httpStatus, strings.TrimSpace(errMsg), nextAttemptAt.UTC(), deliveredAt).Scan(
			&out.ID, &out.TenantID, &out.PageID, &out.CycleIndex, &out.StepNumber,
			&out.OperationID, &out.WebhookURL, &out.PayloadJSON, &out.Status, &out.Attempts,
			&lastHTTP, &lastErr, &out.NextAttemptAt, &out.DeliveredAt,
			&out.CreatedAt, &out.UpdatedAt,
		); uErr != nil {
			return uErr
		}
		if lastHTTP != nil {
			out.LastHTTPStatus = *lastHTTP
		}
		if lastErr != nil {
			out.LastError = *lastErr
		}
		_, pErr := tx.Exec(ctx, `
			UPDATE public.incident_pages
			   SET delivery_status = $3,
			       updated_at = now()
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, tenantID, pageID, pageDeliveryStatus)
		return pErr
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListOnCallNotificationsForPage lists durable notification outbox records for a page (`K25`).
func (s *Store) ListOnCallNotificationsForPage(ctx context.Context, sess SessionContext, tenantID, pageID string) ([]OnCallNotificationRecord, error) {
	var out []OnCallNotificationRecord
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, page_id::TEXT, cycle_index, step_number,
			       operation_id, webhook_url, payload_json, status, attempts,
			       last_http_status, last_error, next_attempt_at, delivered_at,
			       created_at, updated_at
			  FROM public.oncall_notification_outbox
			 WHERE tenant_id = $1::UUID AND page_id = $2::UUID
			 ORDER BY cycle_index ASC, step_number ASC, created_at ASC
		`, tenantID, pageID)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var r OnCallNotificationRecord
			var lastHTTP *int32
			var lastErr *string
			if sErr := rows.Scan(
				&r.ID, &r.TenantID, &r.PageID, &r.CycleIndex, &r.StepNumber,
				&r.OperationID, &r.WebhookURL, &r.PayloadJSON, &r.Status, &r.Attempts,
				&lastHTTP, &lastErr, &r.NextAttemptAt, &r.DeliveredAt,
				&r.CreatedAt, &r.UpdatedAt,
			); sErr != nil {
				return sErr
			}
			if lastHTTP != nil {
				r.LastHTTPStatus = *lastHTTP
			}
			if lastErr != nil {
				r.LastError = *lastErr
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) UpsertIncidentPage(ctx context.Context, sess SessionContext, pg *v1.IncidentPage) (*v1.IncidentPage, error) {
	if pg.Id == "" || !id.IsUUID(pg.Id) {
		pg.Id = id.NewV7()
	}
	if pg.Visibility == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		pg.Visibility = v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
	}
	delivStatus := normalizeDeliveryStatus(pg.DeliveryStatus)
	var ackAt, resAt *time.Time
	if pg.AcknowledgedAt != nil && pg.AcknowledgedAt.IsValid() {
		t := pg.AcknowledgedAt.AsTime().UTC()
		ackAt = &t
	}
	if pg.ResolvedAt != nil && pg.ResolvedAt.IsValid() {
		t := pg.ResolvedAt.AsTime().UTC()
		resAt = &t
	}
	var trigAt, updAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var pinnedVer int64
		var pinnedSteps []byte
		if qErr := tx.QueryRow(ctx, `
			SELECT version, steps_json
			  FROM public.escalation_policies
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
		`, pg.TenantId, pg.EscalationPolicyId).Scan(&pinnedVer, &pinnedSteps); qErr != nil {
			return qErr
		}
		if len(pinnedSteps) == 0 {
			pinnedSteps = []byte("[]")
		}
		if pg.PinnedPolicyVersion <= 0 {
			pg.PinnedPolicyVersion = pinnedVer
		}
		return tx.QueryRow(ctx, `
			INSERT INTO public.incident_pages (
				id, tenant_id, work_item_id, alarm_id, escalation_policy_id, team_id,
				status, current_step, current_cycle, delivery_status,
				pinned_policy_version, pinned_steps_json,
				current_responder_pseudonym_id, temporal_workflow_id,
				summary, trigger_reason, acknowledged_by_pseudonym_id, visibility, acknowledged_at, resolved_at
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID, $6::UUID,
				$7, $8, $9, $10,
				$11, $12::JSONB,
				$13::UUID, $14,
				$15, $16, $17::UUID, $18::visibility_tier, $19, $20
			)
			ON CONFLICT (tenant_id, id) DO UPDATE
			   SET status = EXCLUDED.status,
			       current_step = EXCLUDED.current_step,
			       current_cycle = EXCLUDED.current_cycle,
			       delivery_status = EXCLUDED.delivery_status,
			       current_responder_pseudonym_id = EXCLUDED.current_responder_pseudonym_id,
			       acknowledged_by_pseudonym_id = COALESCE(EXCLUDED.acknowledged_by_pseudonym_id, public.incident_pages.acknowledged_by_pseudonym_id),
			       visibility = EXCLUDED.visibility,
			       acknowledged_at = COALESCE(EXCLUDED.acknowledged_at, public.incident_pages.acknowledged_at),
			       resolved_at = COALESCE(EXCLUDED.resolved_at, public.incident_pages.resolved_at),
			       updated_at = now()
			RETURNING triggered_at, updated_at
		`,
			pg.Id, pg.TenantId, nullableUUID(pg.WorkItemId), nullableUUID(pg.AlarmId),
			pg.EscalationPolicyId, pg.TeamId, pg.Status, max(int32(1), pg.CurrentStep), max(int32(0), pg.CurrentCycle),
			delivStatus, pg.PinnedPolicyVersion, pinnedSteps,
			nullableUUID(pg.CurrentResponderPseudonymId), pg.TemporalWorkflowId,
			pg.Summary, pg.TriggerReason, nullableUUID(pg.AcknowledgedByPseudonymId),
			normalizeIncidentPageSQLVisibility(pg.Visibility), ackAt, resAt,
		).Scan(&trigAt, &updAt)
	})
	if err != nil {
		return nil, err
	}
	pg.DeliveryStatus = delivStatus
	pg.TriggeredAt = timestamppb.New(trigAt)
	pg.UpdatedAt = timestamppb.New(updAt)
	return pg, nil
}

// TriggerIncidentPageAtomic deduplicates active (`TRIGGERED`/`ACKNOWLEDGED`) work-item pages,
// pins `pinned_policy_version` and `pinned_steps_json` from the active policy (`K27`), inserts
// `public.incident_pages`, appends a transactional `wal_relay_events` row on
// `openmsp.<tenant_id>.temporal` (`start_workflow`), and seals the chain-bound `audit_ledger`
// entry inside a single PostgreSQL transaction (`M5-P0-07`).
func (s *Store) TriggerIncidentPageAtomic(
	ctx context.Context,
	sess SessionContext,
	pg *v1.IncidentPage,
	walDispatchJSON []byte,
	auditIn *AuditAppendInput,
) (*v1.IncidentPage, bool, *audit.Entry, error) {
	return s.TriggerIncidentPageAtomicWithNotification(ctx, sess, pg, walDispatchJSON, nil, auditIn)
}

// TriggerIncidentPageAtomicWithNotification executes `TriggerIncidentPageAtomic` and also
// persists an initial `oncall_notification_outbox` record inside the SAME transaction (`K25`, `K27`).
func (s *Store) TriggerIncidentPageAtomicWithNotification(
	ctx context.Context,
	sess SessionContext,
	pg *v1.IncidentPage,
	walDispatchJSON []byte,
	initialNotif *OnCallNotificationRecord,
	auditIn *AuditAppendInput,
) (*v1.IncidentPage, bool, *audit.Entry, error) {
	if pg.Id == "" || !id.IsUUID(pg.Id) {
		pg.Id = id.NewV7()
	}
	if pg.Visibility == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		pg.Visibility = v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
	}
	delivStatus := normalizeDeliveryStatus(pg.DeliveryStatus)
	if initialNotif != nil && delivStatus == "PENDING" {
		delivStatus = "SAVED_QUEUED"
	}
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, false, nil, err
	}

	var (
		stored       *v1.IncidentPage
		deduplicated bool
		sealed       *audit.Entry
	)
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if id.IsUUID(strings.TrimSpace(pg.WorkItemId)) {
			existing, qErr := scanIncidentPageFromScanner(tx.QueryRow(ctx, `
				SELECT `+incidentPageSelectCols+`
				  FROM public.incident_pages
				 WHERE tenant_id = $1::UUID
				   AND work_item_id = $2::UUID
				   AND escalation_policy_id = $3::UUID
				   AND status IN ('TRIGGERED', 'ACKNOWLEDGED')
				 ORDER BY triggered_at DESC
				 LIMIT 1
			`, pg.TenantId, strings.TrimSpace(pg.WorkItemId), pg.EscalationPolicyId))
			if qErr == nil && existing != nil {
				stored = existing
				deduplicated = true
				return nil
			}
			if qErr != nil && !errors.Is(qErr, pgx.ErrNoRows) {
				return qErr
			}
		}

		// Pin immutable policy version & steps snapshot onto the page (`K27`), rejecting archived policies (`B27`).
		var pinnedVer int64
		var pinnedSteps []byte
		var archivedAt *time.Time
		if pErr := tx.QueryRow(ctx, `
			SELECT version, steps_json, archived_at
			  FROM public.escalation_policies
			 WHERE tenant_id = $1::UUID AND id = $2::UUID FOR SHARE
		`, pg.TenantId, pg.EscalationPolicyId).Scan(&pinnedVer, &pinnedSteps, &archivedAt); pErr != nil {
			return pErr
		}
		if archivedAt != nil {
			return ErrPolicyArchived
		}
		// The WAL input and the stored snapshot must describe the same revision.
		if pg.PinnedPolicyVersion > 0 && pg.PinnedPolicyVersion != pinnedVer {
			return ErrVersionConflict
		}
		if len(pinnedSteps) == 0 {
			pinnedSteps = []byte("[]")
		}

		var trigAt, updAt time.Time
		insSQL := `
			INSERT INTO public.incident_pages (
				id, tenant_id, work_item_id, alarm_id, escalation_policy_id, team_id,
				status, current_step, current_cycle, delivery_status,
				pinned_policy_version, pinned_steps_json,
				current_responder_pseudonym_id, temporal_workflow_id,
				summary, trigger_reason, acknowledged_by_pseudonym_id, visibility
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID, $6::UUID,
				'TRIGGERED', $7, $8, $9,
				$10, $11::JSONB,
				$12::UUID, $13,
				$14, $15, NULL, $16::visibility_tier
			)
		`
		if id.IsUUID(strings.TrimSpace(pg.WorkItemId)) {
			insSQL += `
			ON CONFLICT (tenant_id, work_item_id, escalation_policy_id)
			WHERE work_item_id IS NOT NULL AND status IN ('TRIGGERED', 'ACKNOWLEDGED')
			DO NOTHING
			`
		}
		insSQL += ` RETURNING triggered_at, updated_at`

		insErr := tx.QueryRow(ctx, insSQL,
			pg.Id, pg.TenantId, nullableUUID(pg.WorkItemId), nullableUUID(pg.AlarmId),
			pg.EscalationPolicyId, pg.TeamId, max(int32(1), pg.CurrentStep), max(int32(0), pg.CurrentCycle), delivStatus,
			pinnedVer, pinnedSteps,
			nullableUUID(pg.CurrentResponderPseudonymId), pg.TemporalWorkflowId,
			pg.Summary, pg.TriggerReason, normalizeIncidentPageSQLVisibility(pg.Visibility),
		).Scan(&trigAt, &updAt)
		if errors.Is(insErr, pgx.ErrNoRows) && id.IsUUID(strings.TrimSpace(pg.WorkItemId)) {
			existing, qErr := scanIncidentPageFromScanner(tx.QueryRow(ctx, `
				SELECT `+incidentPageSelectCols+`
				  FROM public.incident_pages
				 WHERE tenant_id = $1::UUID
				   AND work_item_id = $2::UUID
				   AND escalation_policy_id = $3::UUID
				   AND status IN ('TRIGGERED', 'ACKNOWLEDGED')
				 ORDER BY triggered_at DESC
				 LIMIT 1
			`, pg.TenantId, strings.TrimSpace(pg.WorkItemId), pg.EscalationPolicyId))
			if qErr != nil {
				return qErr
			}
			stored = existing
			deduplicated = true
			return nil
		}
		if insErr != nil {
			return insErr
		}

		pg.Status = "TRIGGERED"
		pg.CurrentStep = max(int32(1), pg.CurrentStep)
		pg.CurrentCycle = max(int32(0), pg.CurrentCycle)
		pg.DeliveryStatus = delivStatus
		pg.PinnedPolicyVersion = pinnedVer
		pg.TriggeredAt = timestamppb.New(trigAt)
		pg.UpdatedAt = timestamppb.New(updAt)
		stored = pg

		if initialNotif != nil {
			nCopy := *initialNotif
			nCopy.TenantID = pg.TenantId
			nCopy.PageID = pg.Id
			if nCopy.StepNumber < 1 {
				nCopy.StepNumber = pg.CurrentStep
			}
			if _, _, nErr := insertOnCallNotificationTx(ctx, tx, nCopy); nErr != nil {
				return nErr
			}
		}

		if len(walDispatchJSON) > 0 && strings.TrimSpace(pg.TemporalWorkflowId) != "" {
			if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
				TenantID:      pg.TenantId,
				NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", pg.TenantId),
				Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
				EntityType:    "temporal_dispatch",
				EntityID:      strings.TrimSpace(pg.TemporalWorkflowId),
				EntityVersion: 1,
				Operation:     "start_workflow",
				PayloadJSON:   walDispatchJSON,
				CEType:        "io.openmsp.v1.temporal.start_workflow",
			}); wErr != nil {
				return wErr
			}
		}
		if preAudit != nil {
			e, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit)
			if aErr != nil {
				return aErr
			}
			sealed = &e
		}
		return nil
	})
	if err != nil {
		return nil, false, nil, err
	}
	return stored, deduplicated, sealed, nil
}

// AcknowledgeIncidentPageAtomic locks the target `incident_pages` row (`FOR UPDATE`), verifies
// `MSP_INTERNAL` visibility fencing, transitions to `ACKNOWLEDGED` or `RESOLVED`, emits a
// transactional `signal_workflow` WAL outbox event (`openmsp.oncall.ack`), and commits the
// chain-bound audit entry inside one transaction (`M5-P0-07`, `M5-P1-09`).
func (s *Store) AcknowledgeIncidentPageAtomic(
	ctx context.Context,
	sess SessionContext,
	tenantID, pageID, actorPseudonymID string,
	resolve bool,
	callerIsMSP bool,
	buildSignalJSON func(wfID string) []byte,
	auditIn *AuditAppendInput,
) (*v1.IncidentPage, *audit.Entry, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, nil, err
	}

	var (
		updated *v1.IncidentPage
		sealed  *audit.Entry
	)
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		cur, qErr := scanIncidentPageFromScanner(tx.QueryRow(ctx, `
			SELECT `+incidentPageSelectCols+`
			  FROM public.incident_pages
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 FOR UPDATE
		`, tenantID, pageID))
		if qErr != nil {
			return qErr
		}
		if !callerIsMSP && cur.Visibility == v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL {
			return pgx.ErrNoRows
		}

		now := time.Now().UTC()
		var ackAt, resAt *time.Time
		if cur.AcknowledgedAt != nil && cur.AcknowledgedAt.IsValid() {
			t := cur.AcknowledgedAt.AsTime().UTC()
			ackAt = &t
		} else {
			ackAt = &now
			cur.AcknowledgedAt = timestamppb.New(now)
			cur.AcknowledgedByPseudonymId = actorPseudonymID
		}
		if cur.ResolvedAt != nil && cur.ResolvedAt.IsValid() {
			t := cur.ResolvedAt.AsTime().UTC()
			resAt = &t
		}
		if resolve {
			cur.Status = "RESOLVED"
			if resAt == nil {
				resAt = &now
				cur.ResolvedAt = timestamppb.New(now)
			}
		} else if cur.Status != "RESOLVED" {
			cur.Status = "ACKNOWLEDGED"
		}

		var updAt time.Time
		if err := tx.QueryRow(ctx, `
			UPDATE public.incident_pages
			   SET status = $3,
			       acknowledged_by_pseudonym_id = $4::UUID,
			       acknowledged_at = $5,
			       resolved_at = $6,
			       updated_at = now()
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 RETURNING updated_at
		`, tenantID, pageID, cur.Status, nullableUUID(cur.AcknowledgedByPseudonymId), ackAt, resAt).Scan(&updAt); err != nil {
			return err
		}
		cur.UpdatedAt = timestamppb.New(updAt)
		updated = cur

		if buildSignalJSON != nil && strings.TrimSpace(cur.TemporalWorkflowId) != "" {
			sigPayload := buildSignalJSON(strings.TrimSpace(cur.TemporalWorkflowId))
			if len(sigPayload) > 0 {
				if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
					TenantID:      tenantID,
					NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", tenantID),
					Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
					EntityType:    "temporal_dispatch",
					EntityID:      strings.TrimSpace(cur.TemporalWorkflowId),
					EntityVersion: 1,
					Operation:     "signal_workflow",
					PayloadJSON:   sigPayload,
					CEType:        "io.openmsp.v1.temporal.signal_workflow",
				}); wErr != nil {
					return wErr
				}
			}
		}
		if preAudit != nil {
			e, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit)
			if aErr != nil {
				return aErr
			}
			sealed = &e
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return updated, sealed, nil
}

// AdvanceIncidentPageStepInput drives atomic `(current_cycle, current_step, last_operation_id)`
// CAS progression on `incident_pages` paired with durable `oncall_notification_outbox` enqueueing (`K25`, `K26`, `K27`).
type AdvanceIncidentPageStepInput struct {
	TenantID        string
	PageID          string
	CycleIndex      int32
	NextStep        int32
	Exhausted       bool
	NextResponderID string
	OperationID     string
	Notification    *OnCallNotificationRecord
	AuditIn         *AuditAppendInput
}

type AdvanceIncidentPageStepResult struct {
	Page            *v1.IncidentPage
	PinnedSteps     []*v1.EscalationStep
	AlreadyTerminal bool
	Duplicate       bool
	Notification    *OnCallNotificationRecord
}

// AdvanceIncidentPageStepCAS atomically advances a `TRIGGERED` page using `(current_cycle, current_step)`
// CAS progression:
//   - Terminal pages return `AlreadyTerminal: true` without mutating or notifying.
//   - Duplicate `(cycle_index, step_number)` or duplicate `operation_id` returns `Duplicate: true`
//     with the cached page receipt and sends ZERO duplicate notifications (`K26`).
//   - Out-of-order/stale `(cycle_index, step_number)` returns `ErrStaleEscalationStep` (`K26`).
//   - Valid forward transitions commit the page update, optional `oncall_notification_outbox` row,
//     and chain-bound audit entry inside one ACID transaction (`K25`).
func (s *Store) AdvanceIncidentPageStepCAS(ctx context.Context, sess SessionContext, in AdvanceIncidentPageStepInput) (*AdvanceIncidentPageStepResult, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, in.AuditIn)
	if err != nil {
		return nil, err
	}
	if in.CycleIndex < 0 {
		in.CycleIndex = 0
	}
	opID := strings.TrimSpace(in.OperationID)

	var res AdvanceIncidentPageStepResult
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		snap, qErr := scanIncidentPageSnapshotFromScanner(tx.QueryRow(ctx, `
			SELECT `+incidentPageSelectCols+`
			  FROM public.incident_pages
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 FOR UPDATE
		`, in.TenantID, in.PageID))
		if qErr != nil {
			return qErr
		}
		cur := snap.Page
		res.PinnedSteps = snap.PinnedSteps

		if cur.Status != "TRIGGERED" {
			res.Page = cur
			res.AlreadyTerminal = true
			return nil
		}

		// Duplicate operation_id or exact same `(current_cycle, current_step)` callback -> cached receipt (`K26`).
		if opID != "" && snap.LastOperationID == opID {
			res.Page = cur
			res.Duplicate = true
			return nil
		}
		if !in.Exhausted {
			targetStep := max(int32(1), in.NextStep)
			if in.CycleIndex == cur.CurrentCycle && targetStep == cur.CurrentStep {
				res.Page = cur
				res.Duplicate = true
				return nil
			}
			if in.CycleIndex < cur.CurrentCycle || (in.CycleIndex == cur.CurrentCycle && targetStep < cur.CurrentStep) {
				return fmt.Errorf("%w: page at (cycle=%d, step=%d) rejected (cycle=%d, step=%d)",
					ErrStaleEscalationStep, cur.CurrentCycle, cur.CurrentStep, in.CycleIndex, targetStep)
			}
		} else {
			if in.CycleIndex < cur.CurrentCycle {
				return fmt.Errorf("%w: page at cycle=%d rejected exhaustion for cycle=%d",
					ErrStaleEscalationStep, cur.CurrentCycle, in.CycleIndex)
			}
		}

		targetStatus := "TRIGGERED"
		targetCycle := cur.CurrentCycle
		targetStep := cur.CurrentStep
		targetResp := cur.CurrentResponderPseudonymId
		targetDeliv := cur.DeliveryStatus
		if in.Exhausted {
			targetStatus = "EXHAUSTED"
			targetCycle = max(cur.CurrentCycle, in.CycleIndex)
		} else {
			targetCycle = in.CycleIndex
			targetStep = max(int32(1), in.NextStep)
			targetResp = in.NextResponderID
			if in.Notification != nil {
				targetDeliv = "SAVED_QUEUED"
			}
		}

		var updAt time.Time
		uErr := tx.QueryRow(ctx, `
			UPDATE public.incident_pages
			   SET status = $3,
			       current_cycle = $4,
			       current_step = $5,
			       current_responder_pseudonym_id = $6::UUID,
			       delivery_status = $7,
			       last_operation_id = COALESCE(NULLIF($8, ''), last_operation_id),
			       updated_at = now()
			 WHERE tenant_id = $1::UUID
			   AND id = $2::UUID
			   AND status = 'TRIGGERED'
			   AND current_cycle = $9
			   AND current_step = $10
			 RETURNING updated_at
		`, in.TenantID, in.PageID, targetStatus, targetCycle, targetStep, nullableUUID(targetResp), normalizeDeliveryStatus(targetDeliv), opID, cur.CurrentCycle, cur.CurrentStep).Scan(&updAt)
		if errors.Is(uErr, pgx.ErrNoRows) {
			return ErrVersionConflict
		}
		if uErr != nil {
			return uErr
		}

		cur.Status = targetStatus
		cur.CurrentCycle = targetCycle
		cur.CurrentStep = targetStep
		cur.CurrentResponderPseudonymId = targetResp
		cur.DeliveryStatus = normalizeDeliveryStatus(targetDeliv)
		cur.UpdatedAt = timestamppb.New(updAt)
		res.Page = cur

		if !in.Exhausted && in.Notification != nil {
			nCopy := *in.Notification
			nCopy.TenantID = in.TenantID
			nCopy.PageID = in.PageID
			nCopy.CycleIndex = targetCycle
			nCopy.StepNumber = targetStep
			if nCopy.OperationID == "" {
				nCopy.OperationID = opID
			}
			savedNotif, _, nErr := insertOnCallNotificationTx(ctx, tx, nCopy)
			if nErr != nil {
				return nErr
			}
			res.Notification = savedNotif
		}

		if preAudit != nil {
			if _, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit); aErr != nil {
				return aErr
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &res, nil
}

// AdvanceIncidentPageStepConditional preserves backward compatibility while enforcing
// atomic `(current_cycle, current_step)` CAS semantics (`K26`).
func (s *Store) AdvanceIncidentPageStepConditional(
	ctx context.Context,
	sess SessionContext,
	tenantID, pageID string,
	exhausted bool,
	nextStep int32,
	nextResponderID string,
	auditIn *AuditAppendInput,
) (*v1.IncidentPage, bool, error) {
	res, err := s.AdvanceIncidentPageStepCAS(ctx, sess, AdvanceIncidentPageStepInput{
		TenantID:        tenantID,
		PageID:          pageID,
		CycleIndex:      0,
		NextStep:        nextStep,
		Exhausted:       exhausted,
		NextResponderID: nextResponderID,
		AuditIn:         auditIn,
	})
	if err != nil {
		return nil, false, err
	}
	return res.Page, res.AlreadyTerminal || res.Duplicate, nil
}

// AutoResolveIncidentPagesForTargetTx resolves active (`TRIGGERED`/`ACKNOWLEDGED`) pages inside
// an existing caller transaction so work-item resolution and page resolution commit atomically (`B33`).
func AutoResolveIncidentPagesForTargetTx(
	ctx context.Context,
	tx pgx.Tx,
	tenantID, workItemID, alarmID, actorPseudonymID string,
	buildSignalJSON func(pageID, wfID string) []byte,
) ([]*v1.IncidentPage, error) {
	cleanWI := strings.TrimSpace(workItemID)
	cleanAL := strings.TrimSpace(alarmID)
	if !id.IsUUID(cleanWI) {
		cleanWI = ""
	}
	if !id.IsUUID(cleanAL) {
		cleanAL = ""
	}
	if cleanWI == "" && cleanAL == "" {
		return nil, nil
	}

	rows, qErr := tx.Query(ctx, `
		SELECT `+incidentPageSelectCols+`
		  FROM public.incident_pages
		 WHERE tenant_id = $1::UUID
		   AND status IN ('TRIGGERED', 'ACKNOWLEDGED')
		   AND (
		       ($2::TEXT <> '' AND work_item_id = NULLIF($2::TEXT, '')::UUID)
		       OR ($3::TEXT <> '' AND alarm_id = NULLIF($3::TEXT, '')::UUID)
		   )
		 FOR UPDATE
	`, tenantID, cleanWI, cleanAL)
	if qErr != nil {
		return nil, qErr
	}
	var active []*v1.IncidentPage
	for rows.Next() {
		pg, sErr := scanIncidentPageFromScanner(rows)
		if sErr != nil {
			rows.Close()
			return nil, sErr
		}
		active = append(active, pg)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	now := time.Now().UTC()
	var resolvedPages []*v1.IncidentPage
	for _, cur := range active {
		var ackAt, resAt, updAt time.Time
		if err := tx.QueryRow(ctx, `
			UPDATE public.incident_pages
			   SET status = 'RESOLVED',
			       acknowledged_by_pseudonym_id = COALESCE(acknowledged_by_pseudonym_id, $3::UUID),
			       acknowledged_at = COALESCE(acknowledged_at, $4),
			       resolved_at = COALESCE(resolved_at, $4),
			       updated_at = now()
			 WHERE tenant_id = $1::UUID AND id = $2::UUID
			 RETURNING acknowledged_at, resolved_at, updated_at
		`, tenantID, cur.Id, nullableUUID(actorPseudonymID), now).Scan(&ackAt, &resAt, &updAt); err != nil {
			return nil, err
		}
		cur.Status = "RESOLVED"
		if cur.AcknowledgedByPseudonymId == "" {
			cur.AcknowledgedByPseudonymId = actorPseudonymID
		}
		cur.AcknowledgedAt = timestamppb.New(ackAt)
		cur.ResolvedAt = timestamppb.New(resAt)
		cur.UpdatedAt = timestamppb.New(updAt)
		resolvedPages = append(resolvedPages, cur)

		if buildSignalJSON != nil && strings.TrimSpace(cur.TemporalWorkflowId) != "" {
			sigPayload := buildSignalJSON(cur.Id, strings.TrimSpace(cur.TemporalWorkflowId))
			if len(sigPayload) > 0 {
				if _, wErr := EmitWALRelayEventTx(ctx, tx, WALEventInput{
					TenantID:      tenantID,
					NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", tenantID),
					Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
					EntityType:    "temporal_dispatch",
					EntityID:      strings.TrimSpace(cur.TemporalWorkflowId),
					EntityVersion: 1,
					Operation:     "signal_workflow",
					PayloadJSON:   sigPayload,
					CEType:        "io.openmsp.v1.temporal.signal_workflow",
				}); wErr != nil {
					return nil, wErr
				}
			}
		}
	}
	return resolvedPages, nil
}

// AutoResolveIncidentPagesForTarget resolves any active (`TRIGGERED`/`ACKNOWLEDGED`) pages linked
// to a resolved/closed WorkItem or cleared Alarm and emits durable `signal_oncall_ack` WAL events (`M5-P2-03`).
func (s *Store) AutoResolveIncidentPagesForTarget(
	ctx context.Context,
	sess SessionContext,
	tenantID, workItemID, alarmID, actorPseudonymID string,
	buildSignalJSON func(pageID, wfID string) []byte,
) ([]*v1.IncidentPage, error) {
	var resolvedPages []*v1.IncidentPage
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var txErr error
		resolvedPages, txErr = AutoResolveIncidentPagesForTargetTx(ctx, tx, tenantID, workItemID, alarmID, actorPseudonymID, buildSignalJSON)
		return txErr
	})
	return resolvedPages, err
}

func (s *Store) CountActiveIncidentPagesGlobal(ctx context.Context, sess SessionContext) (int64, error) {
	var cnt int64
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT COUNT(*)
			  FROM public.incident_pages p
			  JOIN public.tenants t ON t.id = p.tenant_id
			 WHERE p.status IN ('TRIGGERED', 'ACKNOWLEDGED')
			   AND t.status = 'active'
		`).Scan(&cnt)
	})
	return cnt, err
}

// GetIncidentPageWithSnapshot fetches an incident page together with its pinned policy step snapshot (`K27`).
func (s *Store) GetIncidentPageWithSnapshot(ctx context.Context, sess SessionContext, tenantID, pageID string) (*IncidentPageWithSnapshot, error) {
	var out *IncidentPageWithSnapshot
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		snap, sErr := scanIncidentPageSnapshotFromScanner(tx.QueryRow(ctx, `
			SELECT `+incidentPageSelectCols+`
			  FROM public.incident_pages
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND id = $2::UUID
		`, strings.TrimSpace(tenantID), strings.TrimSpace(pageID)))
		if sErr != nil {
			return sErr
		}
		out = snap
		return nil
	})
	return out, err
}

func (s *Store) GetIncidentPage(ctx context.Context, sess SessionContext, tenantID, pageID string) (*v1.IncidentPage, error) {
	pages, err := s.listIncidentPagesInternal(ctx, sess, tenantID, "", pageID)
	if err != nil {
		return nil, err
	}
	if len(pages) == 0 {
		return nil, pgx.ErrNoRows
	}
	return pages[0], nil
}

func (s *Store) ListIncidentPages(ctx context.Context, sess SessionContext, tenantID, statusFilter string) ([]*v1.IncidentPage, error) {
	return s.listIncidentPagesInternal(ctx, sess, tenantID, statusFilter, "")
}

func (s *Store) listIncidentPagesInternal(ctx context.Context, sess SessionContext, tenantID, statusFilter, pageID string) ([]*v1.IncidentPage, error) {
	var out []*v1.IncidentPage
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT `+incidentPageSelectCols+`
			  FROM public.incident_pages
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND ($2::TEXT = '' OR status = UPPER($2::TEXT))
			   AND ($3::TEXT = '' OR id = NULLIF($3::TEXT, '')::UUID)
			 ORDER BY triggered_at DESC
		`, strings.TrimSpace(tenantID), strings.TrimSpace(statusFilter), strings.TrimSpace(pageID))
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			pg, sErr := scanIncidentPageFromScanner(rows)
			if sErr != nil {
				return sErr
			}
			out = append(out, pg)
		}
		return rows.Err()
	})
	return out, err
}

// =============================================================================
// 3. OpenBao-HMAC-Signed `TMF635` Tenant Usage & SLA Breach Metering
// =============================================================================

func (s *Store) AggregateTenantUsageMetrics(ctx context.Context, sess SessionContext, tenantID, providerID, billingPeriod string, periodStart, periodEnd time.Time) (*v1.TenantUsageStatement, error) {
	stmt := &v1.TenantUsageStatement{
		TenantId:      tenantID,
		ProviderId:    providerID,
		BillingPeriod: billingPeriod,
		PeriodStart:   timestamppb.New(periodStart.UTC()),
		PeriodEnd:     timestamppb.New(periodEnd.UTC()),
	}
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	}, func(tx pgx.Tx) error {
		// 1. Active non-shredded subject seats as of periodEnd
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(*)
			  FROM public.subject_encryption_keys s
			 WHERE s.tenant_id = $1::UUID
			   AND s.created_at < $2
			   AND (s.key_state = 'active' OR (s.shredded_at IS NOT NULL AND s.shredded_at >= $2))
			   AND NOT EXISTS (
			       SELECT 1 FROM public.scim_external_identities sci
			        WHERE sci.tenant_id = s.tenant_id
			          AND sci.resource_kind = 'User'
			          AND sci.internal_entity_id = s.subject_pseudonym_id
			          AND sci.active = false
			          AND sci.updated_at < $2
			   )
		`, tenantID, periodEnd.UTC()).Scan(&stmt.ActiveSubjectSeats); err != nil {
			return err
		}

		// 2. Work items by kind & P1/P2 count inside period
		if err := tx.QueryRow(ctx, `
			SELECT
				COUNT(*),
				COUNT(*) FILTER (WHERE kind = 'trouble_ticket'),
				COUNT(*) FILTER (WHERE kind = 'service_order'),
				COUNT(*) FILTER (WHERE kind = 'change'),
				COUNT(*) FILTER (WHERE kind = 'problem'),
				COUNT(*) FILTER (WHERE kind = 'trouble_ticket' AND priority <= 2)
			  FROM public.work_items
			 WHERE tenant_id = $1::UUID
			   AND created_at >= $2 AND created_at < $3
		`, tenantID, periodStart.UTC(), periodEnd.UTC()).Scan(
			&stmt.WorkItemsTotal,
			&stmt.TroubleTicketsCount,
			&stmt.ServiceOrdersCount,
			&stmt.ChangesCount,
			&stmt.ProblemsCount,
			&stmt.P1P2IncidentsCount,
		); err != nil {
			return err
		}

		// 3. SLA compliance & breached minutes (only completed or breached timers; sum excess seconds before / 60)
		if err := tx.QueryRow(ctx, `
			SELECT
				COUNT(*),
				COUNT(*) FILTER (WHERE NOT t.breached),
				COUNT(*) FILTER (WHERE t.breached),
				(COALESCE(SUM(GREATEST(0::BIGINT, t.accumulated_active_secs::BIGINT - t.target_duration_secs::BIGINT)) FILTER (WHERE t.breached), 0) / 60)::BIGINT
			  FROM public.work_item_sla_timers t
			  JOIN public.work_items w
			    ON w.tenant_id = t.tenant_id AND w.id = t.work_item_id
			 WHERE t.tenant_id = $1::UUID
			   AND w.created_at >= $2 AND w.created_at < $3
			   AND (t.breached OR t.completed_at IS NOT NULL)
		`, tenantID, periodStart.UTC(), periodEnd.UTC()).Scan(
			&stmt.SlaEvaluatedCount,
			&stmt.SlaMetCount,
			&stmt.SlaBreachedCount,
			&stmt.SlaBreachedMinutesTotal,
		); err != nil {
			return err
		}

		// 4. Agent runs by tier & single-source per-execution LLM tokens (zero 2x double-counting, overflow-safe)
		if err := tx.QueryRow(ctx, `
			SELECT
				COUNT(*),
				COUNT(*) FILTER (WHERE ae.effective_tier IN ('tier_0_observe', 'tier_1_supervised')),
				COUNT(*) FILTER (WHERE ae.effective_tier IN ('tier_2_catalog_autopilot', 'tier_3_autonomous')),
				LEAST(9223372036854775807::NUMERIC, COALESCE(SUM(COALESCE(NULLIF(ae.prompt_tokens, 0), fr.prompt_sum, 0)), 0))::BIGINT,
				LEAST(9223372036854775807::NUMERIC, COALESCE(SUM(COALESCE(NULLIF(ae.completion_tokens, 0), fr.completion_sum, 0)), 0))::BIGINT
			  FROM public.agent_executions ae
			  LEFT JOIN LATERAL (
			      SELECT
			          LEAST(9223372036854775807::NUMERIC, COALESCE(SUM(CASE WHEN (tf.tokenized_detail_json->>'prompt_tokens') ~ '^[0-9]{1,18}$' THEN (tf.tokenized_detail_json->>'prompt_tokens')::BIGINT ELSE 0 END), 0))::BIGINT AS prompt_sum,
			          LEAST(9223372036854775807::NUMERIC, COALESCE(SUM(CASE WHEN (tf.tokenized_detail_json->>'completion_tokens') ~ '^[0-9]{1,18}$' THEN (tf.tokenized_detail_json->>'completion_tokens')::BIGINT ELSE 0 END), 0))::BIGINT AS completion_sum
			        FROM public.agent_trace_frames tf
			       WHERE tf.tenant_id = ae.tenant_id
			         AND tf.agent_execution_id = ae.id
			  ) fr ON TRUE
			 WHERE ae.tenant_id = $1::UUID
			   AND ae.created_at >= $2 AND ae.created_at < $3
		`, tenantID, periodStart.UTC(), periodEnd.UTC()).Scan(
			&stmt.AgentExecutionsTotal,
			&stmt.AgentTier0Tier1Count,
			&stmt.AgentTier2Tier3AutonomousCount,
			&stmt.LlmPromptTokensTotal,
			&stmt.LlmCompletionTokensTotal,
		); err != nil {
			return err
		}

		// 5. Active discovered SID resources overlapping `[periodStart, periodEnd)` from
		//    temporal `resource_presence_intervals` so post-period renames or retirements
		//    NEVER mutate historical billing periods (`B24`)!
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(DISTINCT canonical_uri)
			  FROM public.resource_presence_intervals
			 WHERE tenant_id = $1::UUID
			   AND first_observed_at < $3
			   AND (retired_at IS NULL OR retired_at >= $2)
		`, tenantID, periodStart.UTC(), periodEnd.UTC()).Scan(&stmt.DiscoveredSidResourcesCount); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if stmt.SlaEvaluatedCount > 0 {
		stmt.SlaComplianceBasisPoints = int32((stmt.SlaMetCount * 10000) / stmt.SlaEvaluatedCount)
	} else {
		stmt.SlaComplianceBasisPoints = 10000
	}
	return stmt, nil
}

const tenantUsageStatementSelectCols = `
	id::TEXT, tenant_id::TEXT, provider_id::TEXT, billing_period, statement_revision,
	period_start, period_end,
	active_subject_seats, work_items_total, trouble_tickets_count, service_orders_count,
	changes_count, problems_count, p1_p2_incidents_count,
	sla_evaluated_count, sla_met_count, sla_breached_count, sla_compliance_basis_points,
	sla_breached_minutes_total, agent_executions_total, agent_tier0_tier1_count,
	agent_tier2_tier3_autonomous_count, llm_prompt_tokens_total, llm_completion_tokens_total,
	discovered_sid_resources_count, jcs_statement_sha256, openbao_transit_hmac, generated_at
`

func scanTenantUsageStatement(sc rowScanner) (*v1.TenantUsageStatement, error) {
	var st v1.TenantUsageStatement
	var pStart, pEnd, genAt time.Time
	if err := sc.Scan(
		&st.Id, &st.TenantId, &st.ProviderId, &st.BillingPeriod, &st.StatementRevision,
		&pStart, &pEnd,
		&st.ActiveSubjectSeats, &st.WorkItemsTotal, &st.TroubleTicketsCount, &st.ServiceOrdersCount,
		&st.ChangesCount, &st.ProblemsCount, &st.P1P2IncidentsCount,
		&st.SlaEvaluatedCount, &st.SlaMetCount, &st.SlaBreachedCount, &st.SlaComplianceBasisPoints,
		&st.SlaBreachedMinutesTotal, &st.AgentExecutionsTotal, &st.AgentTier0Tier1Count,
		&st.AgentTier2Tier3AutonomousCount, &st.LlmPromptTokensTotal, &st.LlmCompletionTokensTotal,
		&st.DiscoveredSidResourcesCount, &st.JcsStatementSha256, &st.OpenbaoTransitHmac, &genAt,
	); err != nil {
		return nil, err
	}
	st.PeriodStart = timestamppb.New(pStart)
	st.PeriodEnd = timestamppb.New(pEnd)
	st.GeneratedAt = timestamppb.New(genAt)
	return &st, nil
}

// UpsertTenantUsageStatement appends an immutable `statement_revision` row for `(tenant_id, billing_period)`,
// preserving all prior signed revisions instead of overwriting historical statements (`B24`, `W28`).
func (s *Store) UpsertTenantUsageStatement(ctx context.Context, sess SessionContext, stmt *v1.TenantUsageStatement) (*v1.TenantUsageStatement, error) {
	saved, _, err := s.InsertTenantUsageStatementRevision(ctx, sess, stmt, true)
	return saved, err
}

// InsertTenantUsageStatementRevision atomically allocates the next append-only `statement_revision`
// for `(tenant_id, billing_period)`. When `allowNewRevision` is false and a statement already exists
// for `(tenant_id, billing_period)`, it returns the existing latest statement with `reusedExisting = true`
// without creating a duplicate (`B24`, `W28`).
func (s *Store) InsertTenantUsageStatementRevision(
	ctx context.Context,
	sess SessionContext,
	stmt *v1.TenantUsageStatement,
	allowNewRevision bool,
) (*v1.TenantUsageStatement, bool, error) {
	var (
		out            *v1.TenantUsageStatement
		reusedExisting bool
	)
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, lErr := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('usage_stmt:' || $1::TEXT || ':' || $2, 0))`,
			stmt.TenantId, stmt.BillingPeriod); lErr != nil {
			return lErr
		}

		var latestRev int64
		if qErr := tx.QueryRow(ctx, `
			SELECT COALESCE(MAX(statement_revision), 0)
			  FROM public.tenant_usage_statements
			 WHERE tenant_id = $1::UUID AND billing_period = $2
		`, stmt.TenantId, stmt.BillingPeriod).Scan(&latestRev); qErr != nil {
			return qErr
		}

		if latestRev > 0 && !allowNewRevision {
			existing, sErr := scanTenantUsageStatement(tx.QueryRow(ctx, `
				SELECT `+tenantUsageStatementSelectCols+`
				  FROM public.tenant_usage_statements
				 WHERE tenant_id = $1::UUID
				   AND billing_period = $2
				   AND statement_revision = $3
			`, stmt.TenantId, stmt.BillingPeriod, latestRev))
			if sErr != nil {
				return sErr
			}
			out = existing
			reusedExisting = true
			return nil
		}

		nextRev := latestRev + 1
		stmtID := strings.TrimSpace(stmt.Id)
		if stmtID == "" || !id.IsUUID(stmtID) || latestRev > 0 {
			// Every revision gets its own immutable UUID (or fresh UUID if existing ID is already in use) (`W28`).
			if stmtID != "" && id.IsUUID(stmtID) {
				var inUse bool
				if cErr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.tenant_usage_statements WHERE id = $1::UUID)`, stmtID).Scan(&inUse); cErr != nil {
					return cErr
				}
				if inUse {
					stmtID = id.NewV7()
				}
			} else {
				stmtID = id.NewV7()
			}
		}
		stmt.Id = stmtID
		stmt.StatementRevision = nextRev

		var genAt time.Time
		if iErr := tx.QueryRow(ctx, `
			INSERT INTO public.tenant_usage_statements (
				id, tenant_id, provider_id, billing_period, statement_revision,
				period_start, period_end,
				active_subject_seats, work_items_total, trouble_tickets_count, service_orders_count,
				changes_count, problems_count, p1_p2_incidents_count,
				sla_evaluated_count, sla_met_count, sla_breached_count, sla_compliance_basis_points,
				sla_breached_minutes_total, agent_executions_total, agent_tier0_tier1_count,
				agent_tier2_tier3_autonomous_count, llm_prompt_tokens_total, llm_completion_tokens_total,
				discovered_sid_resources_count, jcs_statement_sha256, openbao_transit_hmac, generated_at
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4, $5,
				$6, $7,
				$8, $9, $10, $11,
				$12, $13, $14,
				$15, $16, $17, $18,
				$19, $20, $21,
				$22, $23, $24,
				$25, $26, $27, $28
			)
			RETURNING id::TEXT, statement_revision, generated_at
		`,
			stmt.Id, stmt.TenantId, stmt.ProviderId, stmt.BillingPeriod, nextRev,
			stmt.PeriodStart.AsTime().UTC(), stmt.PeriodEnd.AsTime().UTC(),
			stmt.ActiveSubjectSeats, stmt.WorkItemsTotal, stmt.TroubleTicketsCount, stmt.ServiceOrdersCount,
			stmt.ChangesCount, stmt.ProblemsCount, stmt.P1P2IncidentsCount,
			stmt.SlaEvaluatedCount, stmt.SlaMetCount, stmt.SlaBreachedCount, stmt.SlaComplianceBasisPoints,
			stmt.SlaBreachedMinutesTotal, stmt.AgentExecutionsTotal, stmt.AgentTier0Tier1Count,
			stmt.AgentTier2Tier3AutonomousCount, stmt.LlmPromptTokensTotal, stmt.LlmCompletionTokensTotal,
			stmt.DiscoveredSidResourcesCount, stmt.JcsStatementSha256, stmt.OpenbaoTransitHmac,
			stmt.GeneratedAt.AsTime().UTC(),
		).Scan(&stmt.Id, &stmt.StatementRevision, &genAt); iErr != nil {
			return iErr
		}
		stmt.GeneratedAt = timestamppb.New(genAt)
		out = stmt
		return nil
	})
	return out, reusedExisting, err
}

// GetTenantUsageStatementByID loads a single immutable usage statement revision by ID (`W28`).
func (s *Store) GetTenantUsageStatementByID(ctx context.Context, sess SessionContext, tenantID, statementID string) (*v1.TenantUsageStatement, error) {
	var out *v1.TenantUsageStatement
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		st, sErr := scanTenantUsageStatement(tx.QueryRow(ctx, `
			SELECT `+tenantUsageStatementSelectCols+`
			  FROM public.tenant_usage_statements
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND id = $2::UUID
		`, strings.TrimSpace(tenantID), strings.TrimSpace(statementID)))
		if sErr != nil {
			return sErr
		}
		out = st
		return nil
	})
	return out, err
}

func (s *Store) ListTenantUsageStatements(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.TenantUsageStatement, error) {
	var out []*v1.TenantUsageStatement
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT `+tenantUsageStatementSelectCols+`
			  FROM public.tenant_usage_statements
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			 ORDER BY period_start DESC, statement_revision DESC, generated_at DESC
		`, strings.TrimSpace(tenantID))
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			st, sErr := scanTenantUsageStatement(rows)
			if sErr != nil {
				return sErr
			}
			out = append(out, st)
		}
		return rows.Err()
	})
	return out, err
}

type PrometheusFleetMetrics struct {
	TenantCount       int
	WorkItemCount     int
	AlarmCount        int
	ApprovalCount     int
	ActiveSLABreaches int
	WORMUnanchored    int64
	WALLagBytes       uint64
	SlotPresent       bool
	SlotName          string
}

// ReadPrometheusFleetMetrics computes all fleet-wide `:9090/metrics` gauges via `O(1)` SQL
// aggregate queries against real tables (`signals_alarms`, `app.get_audit_head_seq(t_id)`,
// `audit_merkle_anchors`) and slot-scoped logical WAL lag (`D15`, `D25`).
func (s *Store) ReadPrometheusFleetMetrics(ctx context.Context, providerID string) (PrometheusFleetMetrics, error) {
	return s.ReadPrometheusFleetMetricsForSlot(ctx, providerID, drivers.DefaultWALSlot)
}

// ReadPrometheusFleetMetricsForSlot computes fleet gauges and inspects logical replication lag
// scoped strictly to `(slot_name, current_database())`, exposing `SlotPresent` and propagating
// SQL errors instead of silently swallowing them (`D15`, `D25`).
func (s *Store) ReadPrometheusFleetMetricsForSlot(ctx context.Context, providerID, slotName string) (PrometheusFleetMetrics, error) {
	cleanSlot := strings.TrimSpace(slotName)
	if cleanSlot == "" {
		cleanSlot = drivers.DefaultWALSlot
	}
	m := PrometheusFleetMetrics{SlotName: cleanSlot}
	tenants, err := s.ListTenants(ctx, SessionContext{
		ScopeMode:  "system_projector",
		ProviderID: providerID,
	})
	if err != nil {
		return m, err
	}
	authIDs := make([]string, 0, len(tenants))
	for _, t := range tenants {
		if t != nil && t.Status != v1.TenantStatus_TENANT_STATUS_SHREDDED {
			authIDs = append(authIDs, t.Id)
		}
	}
	m.TenantCount = len(authIDs)

	sysSess := SessionContext{
		ScopeMode:           "system_projector",
		ProviderID:          providerID,
		AuthorizedTenantIDs: authIDs,
	}
	err = s.WithTxOptions(ctx, sysSess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if len(authIDs) > 0 {
			if qErr := tx.QueryRow(ctx, `
				SELECT
					(SELECT COUNT(*)::INT FROM public.work_items WHERE tenant_id = ANY($1::UUID[])),
					(SELECT COUNT(DISTINCT wi.id)::INT
					   FROM public.work_items wi
					   JOIN public.work_item_sla_timers tm
					     ON tm.tenant_id = wi.tenant_id AND tm.work_item_id = wi.id
					  WHERE wi.tenant_id = ANY($1::UUID[])
					    AND wi.lifecycle_state NOT IN ('resolved', 'closed', 'cancelled', 'completed', 'rejected', 'aborted', 'compensation_failed')
					    AND tm.breached = true),
					(SELECT COUNT(*)::INT FROM public.signals_alarms WHERE tenant_id = ANY($1::UUID[])),
					(SELECT COUNT(*)::INT FROM public.approval_requests WHERE tenant_id = ANY($1::UUID[])),
					(SELECT COALESCE(SUM(GREATEST(0::BIGINT, app.get_audit_head_seq(t_id) - COALESCE(a.max_to_seq, 0::BIGINT))), 0::BIGINT)
					   FROM unnest($1::UUID[]) AS t_id
					   LEFT JOIN (
					        SELECT tenant_id, MAX(to_seq) AS max_to_seq
					          FROM public.audit_merkle_anchors
					         WHERE tenant_id = ANY($1::UUID[])
					           AND upper(seal_status) = 'SEALED'
					         GROUP BY tenant_id
					   ) a ON a.tenant_id = t_id)
			`, authIDs).Scan(&m.WorkItemCount, &m.ActiveSLABreaches, &m.AlarmCount, &m.ApprovalCount, &m.WORMUnanchored); qErr != nil {
				return fmt.Errorf("read fleet aggregate metrics: %w", qErr)
			}
		}

		// Filter strictly by configured logical slot name AND current database (`D25`),
		// reporting both slot presence (`SlotPresent`) and any read failure.
		var lagSigned int64
		if lErr := tx.QueryRow(ctx, `
			SELECT COUNT(*) > 0,
			       COALESCE(MAX(GREATEST(0::BIGINT, pg_wal_lsn_diff(pg_current_wal_lsn(), COALESCE(confirmed_flush_lsn, restart_lsn, pg_current_wal_lsn()))::BIGINT)), 0::BIGINT)
			  FROM pg_replication_slots
			 WHERE slot_type = 'logical'
			   AND slot_name = $1
			   AND database = current_database()
		`, cleanSlot).Scan(&m.SlotPresent, &lagSigned); lErr != nil {
			return fmt.Errorf("read wal replication slot %q lag: %w", cleanSlot, lErr)
		}
		if lagSigned > 0 {
			m.WALLagBytes = uint64(lagSigned)
		}
		return nil
	})
	return m, err
}
