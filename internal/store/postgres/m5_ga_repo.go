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
	var updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.escalation_policies (
				id, tenant_id, team_id, name, steps_json, repeat_cycles,
				auto_trigger_max_priority, trigger_on_sla_warning, version
			) VALUES ($1::UUID, $2::UUID, $3::UUID, $4, $5::JSONB, $6, $7, $8, 1)
			ON CONFLICT (tenant_id, id) DO UPDATE
			   SET team_id = EXCLUDED.team_id,
			       name = EXCLUDED.name,
			       steps_json = EXCLUDED.steps_json,
			       repeat_cycles = EXCLUDED.repeat_cycles,
			       auto_trigger_max_priority = EXCLUDED.auto_trigger_max_priority,
			       trigger_on_sla_warning = EXCLUDED.trigger_on_sla_warning,
			       version = public.escalation_policies.version + 1,
			       updated_at = now()
			RETURNING id::TEXT, version, updated_at
		`,
			pol.Id, pol.TenantId, pol.TeamId, strings.TrimSpace(pol.Name),
			string(stepsJSON), pol.RepeatCycles, pol.AutoTriggerMaxPriority, pol.TriggerOnSlaWarning,
		).Scan(&pol.Id, &pol.Version, &updatedAt)
	})
	if err != nil {
		return nil, err
	}
	pol.UpdatedAt = timestamppb.New(updatedAt)
	return pol, nil
}

func (s *Store) ListEscalationPolicies(ctx context.Context, sess SessionContext, tenantID, teamID string) ([]*v1.EscalationPolicy, error) {
	var out []*v1.EscalationPolicy
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, team_id::TEXT, name, steps_json,
			       repeat_cycles, auto_trigger_max_priority, trigger_on_sla_warning,
			       version, updated_at
			  FROM public.escalation_policies
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			   AND ($2::TEXT = '' OR team_id = NULLIF($2::TEXT, '')::UUID)
			 ORDER BY name ASC
		`, strings.TrimSpace(tenantID), strings.TrimSpace(teamID))
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var pol v1.EscalationPolicy
			var rawSteps []byte
			var updatedAt time.Time
			if sErr := rows.Scan(
				&pol.Id, &pol.TenantId, &pol.TeamId, &pol.Name, &rawSteps,
				&pol.RepeatCycles, &pol.AutoTriggerMaxPriority, &pol.TriggerOnSlaWarning,
				&pol.Version, &updatedAt,
			); sErr != nil {
				return sErr
			}
			_ = json.Unmarshal(rawSteps, &pol.Steps)
			pol.UpdatedAt = timestamppb.New(updatedAt)
			out = append(out, &pol)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteEscalationPolicy(ctx context.Context, sess SessionContext, tenantID, policyID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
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
	escalation_policy_id::TEXT, team_id::TEXT, status, current_step,
	COALESCE(current_responder_pseudonym_id::TEXT, ''), temporal_workflow_id,
	summary, trigger_reason, COALESCE(acknowledged_by_pseudonym_id::TEXT, ''),
	visibility::TEXT, acknowledged_at, resolved_at, triggered_at, updated_at
`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanIncidentPageFromScanner(sc rowScanner) (*v1.IncidentPage, error) {
	var pg v1.IncidentPage
	var visStr string
	var ackAt, resAt *time.Time
	var trigAt, updAt time.Time
	if err := sc.Scan(
		&pg.Id, &pg.TenantId, &pg.WorkItemId, &pg.AlarmId,
		&pg.EscalationPolicyId, &pg.TeamId, &pg.Status, &pg.CurrentStep,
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
	return &pg, nil
}

func normalizeIncidentPageSQLVisibility(v v1.VisibilityTier) string {
	if v == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		return "tenant_internal"
	}
	return ToSQLVisibility(v)
}

func (s *Store) UpsertIncidentPage(ctx context.Context, sess SessionContext, pg *v1.IncidentPage) (*v1.IncidentPage, error) {
	if pg.Id == "" || !id.IsUUID(pg.Id) {
		pg.Id = id.NewV7()
	}
	if pg.Visibility == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		pg.Visibility = v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
	}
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
		return tx.QueryRow(ctx, `
			INSERT INTO public.incident_pages (
				id, tenant_id, work_item_id, alarm_id, escalation_policy_id, team_id,
				status, current_step, current_responder_pseudonym_id, temporal_workflow_id,
				summary, trigger_reason, acknowledged_by_pseudonym_id, visibility, acknowledged_at, resolved_at
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID, $6::UUID,
				$7, $8, $9::UUID, $10,
				$11, $12, $13::UUID, $14::visibility_tier, $15, $16
			)
			ON CONFLICT (tenant_id, id) DO UPDATE
			   SET status = EXCLUDED.status,
			       current_step = EXCLUDED.current_step,
			       current_responder_pseudonym_id = EXCLUDED.current_responder_pseudonym_id,
			       acknowledged_by_pseudonym_id = COALESCE(EXCLUDED.acknowledged_by_pseudonym_id, public.incident_pages.acknowledged_by_pseudonym_id),
			       visibility = EXCLUDED.visibility,
			       acknowledged_at = COALESCE(EXCLUDED.acknowledged_at, public.incident_pages.acknowledged_at),
			       resolved_at = COALESCE(EXCLUDED.resolved_at, public.incident_pages.resolved_at),
			       updated_at = now()
			RETURNING triggered_at, updated_at
		`,
			pg.Id, pg.TenantId, nullableUUID(pg.WorkItemId), nullableUUID(pg.AlarmId),
			pg.EscalationPolicyId, pg.TeamId, pg.Status, max(int32(1), pg.CurrentStep),
			nullableUUID(pg.CurrentResponderPseudonymId), pg.TemporalWorkflowId,
			pg.Summary, pg.TriggerReason, nullableUUID(pg.AcknowledgedByPseudonymId),
			normalizeIncidentPageSQLVisibility(pg.Visibility), ackAt, resAt,
		).Scan(&trigAt, &updAt)
	})
	if err != nil {
		return nil, err
	}
	pg.TriggeredAt = timestamppb.New(trigAt)
	pg.UpdatedAt = timestamppb.New(updAt)
	return pg, nil
}

// TriggerIncidentPageAtomic deduplicates active (`TRIGGERED`/`ACKNOWLEDGED`) work-item pages,
// inserts `public.incident_pages`, appends a transactional `wal_relay_events` row on
// `openmsp.<tenant_id>.temporal` (`start_workflow`), and seals the chain-bound `audit_ledger`
// entry inside a single PostgreSQL transaction (`M5-P0-07`).
func (s *Store) TriggerIncidentPageAtomic(
	ctx context.Context,
	sess SessionContext,
	pg *v1.IncidentPage,
	walDispatchJSON []byte,
	auditIn *AuditAppendInput,
) (*v1.IncidentPage, bool, *audit.Entry, error) {
	if pg.Id == "" || !id.IsUUID(pg.Id) {
		pg.Id = id.NewV7()
	}
	if pg.Visibility == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		pg.Visibility = v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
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

		var trigAt, updAt time.Time
		insSQL := `
			INSERT INTO public.incident_pages (
				id, tenant_id, work_item_id, alarm_id, escalation_policy_id, team_id,
				status, current_step, current_responder_pseudonym_id, temporal_workflow_id,
				summary, trigger_reason, acknowledged_by_pseudonym_id, visibility
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4::UUID, $5::UUID, $6::UUID,
				'TRIGGERED', $7, $8::UUID, $9,
				$10, $11, NULL, $12::visibility_tier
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
			pg.EscalationPolicyId, pg.TeamId, max(int32(1), pg.CurrentStep),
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
		pg.TriggeredAt = timestamppb.New(trigAt)
		pg.UpdatedAt = timestamppb.New(updAt)
		stored = pg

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

// AdvanceIncidentPageStepConditional atomically advances an active `TRIGGERED` page to the next
// escalation step (or `EXHAUSTED`) using `FOR UPDATE` + `WHERE status = 'TRIGGERED'`, preventing
// racing worker timer callbacks from overwriting `ACKNOWLEDGED`, `RESOLVED`, or `EXHAUSTED` pages (`M5-P1-10`).
func (s *Store) AdvanceIncidentPageStepConditional(
	ctx context.Context,
	sess SessionContext,
	tenantID, pageID string,
	exhausted bool,
	nextStep int32,
	nextResponderID string,
	auditIn *AuditAppendInput,
) (*v1.IncidentPage, bool, error) {
	preAudit, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return nil, false, err
	}

	var (
		out             *v1.IncidentPage
		alreadyTerminal bool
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
		if cur.Status != "TRIGGERED" {
			out = cur
			alreadyTerminal = true
			return nil
		}

		targetStatus := "TRIGGERED"
		targetStep := cur.CurrentStep
		targetResp := cur.CurrentResponderPseudonymId
		if exhausted {
			targetStatus = "EXHAUSTED"
		} else {
			targetStep = max(int32(1), nextStep)
			targetResp = nextResponderID
		}

		var updAt time.Time
		if err := tx.QueryRow(ctx, `
			UPDATE public.incident_pages
			   SET status = $3,
			       current_step = $4,
			       current_responder_pseudonym_id = $5::UUID,
			       updated_at = now()
			 WHERE tenant_id = $1::UUID AND id = $2::UUID AND status = 'TRIGGERED'
			 RETURNING updated_at
		`, tenantID, pageID, targetStatus, targetStep, nullableUUID(targetResp)).Scan(&updAt); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				out = cur
				alreadyTerminal = true
				return nil
			}
			return err
		}
		cur.Status = targetStatus
		cur.CurrentStep = targetStep
		cur.CurrentResponderPseudonymId = targetResp
		cur.UpdatedAt = timestamppb.New(updAt)
		out = cur

		if preAudit != nil {
			if _, aErr := s.commitChainBoundAuditTx(ctx, tx, preAudit); aErr != nil {
				return aErr
			}
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return out, alreadyTerminal, nil
}

// AutoResolveIncidentPagesForTarget resolves any active (`TRIGGERED`/`ACKNOWLEDGED`) pages linked
// to a resolved/closed WorkItem or cleared Alarm and emits durable `signal_oncall_ack` WAL events (`M5-P2-03`).
func (s *Store) AutoResolveIncidentPagesForTarget(
	ctx context.Context,
	sess SessionContext,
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

	var resolvedPages []*v1.IncidentPage
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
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
			return qErr
		}
		var active []*v1.IncidentPage
		for rows.Next() {
			pg, sErr := scanIncidentPageFromScanner(rows)
			if sErr != nil {
				rows.Close()
				return sErr
			}
			active = append(active, pg)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		now := time.Now().UTC()
		for _, cur := range active {
			var ackAt, resAt time.Time
			var updAt time.Time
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
				return err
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
						return wErr
					}
				}
			}
		}
		return nil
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

		// 5. Active discovered SID resources (non-edge nodes) as of periodEnd
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(*)
			  FROM public.graph_snapshots
			 WHERE tenant_id = $1::UUID
			   AND is_edge = false
			   AND updated_at < $2
		`, tenantID, periodEnd.UTC()).Scan(&stmt.DiscoveredSidResourcesCount); err != nil {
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

func (s *Store) UpsertTenantUsageStatement(ctx context.Context, sess SessionContext, stmt *v1.TenantUsageStatement) (*v1.TenantUsageStatement, error) {
	if stmt.Id == "" || !id.IsUUID(stmt.Id) {
		stmt.Id = id.NewV7()
	}
	var genAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO public.tenant_usage_statements (
				id, tenant_id, provider_id, billing_period, period_start, period_end,
				active_subject_seats, work_items_total, trouble_tickets_count, service_orders_count,
				changes_count, problems_count, p1_p2_incidents_count,
				sla_evaluated_count, sla_met_count, sla_breached_count, sla_compliance_basis_points,
				sla_breached_minutes_total, agent_executions_total, agent_tier0_tier1_count,
				agent_tier2_tier3_autonomous_count, llm_prompt_tokens_total, llm_completion_tokens_total,
				discovered_sid_resources_count, jcs_statement_sha256, openbao_transit_hmac, generated_at
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4, $5, $6,
				$7, $8, $9, $10,
				$11, $12, $13,
				$14, $15, $16, $17,
				$18, $19, $20,
				$21, $22, $23,
				$24, $25, $26, $27
			)
			ON CONFLICT (tenant_id, billing_period) DO UPDATE
			   SET id = EXCLUDED.id,
			       period_start = EXCLUDED.period_start,
			       period_end = EXCLUDED.period_end,
			       active_subject_seats = EXCLUDED.active_subject_seats,
			       work_items_total = EXCLUDED.work_items_total,
			       trouble_tickets_count = EXCLUDED.trouble_tickets_count,
			       service_orders_count = EXCLUDED.service_orders_count,
			       changes_count = EXCLUDED.changes_count,
			       problems_count = EXCLUDED.problems_count,
			       p1_p2_incidents_count = EXCLUDED.p1_p2_incidents_count,
			       sla_evaluated_count = EXCLUDED.sla_evaluated_count,
			       sla_met_count = EXCLUDED.sla_met_count,
			       sla_breached_count = EXCLUDED.sla_breached_count,
			       sla_compliance_basis_points = EXCLUDED.sla_compliance_basis_points,
			       sla_breached_minutes_total = EXCLUDED.sla_breached_minutes_total,
			       agent_executions_total = EXCLUDED.agent_executions_total,
			       agent_tier0_tier1_count = EXCLUDED.agent_tier0_tier1_count,
			       agent_tier2_tier3_autonomous_count = EXCLUDED.agent_tier2_tier3_autonomous_count,
			       llm_prompt_tokens_total = EXCLUDED.llm_prompt_tokens_total,
			       llm_completion_tokens_total = EXCLUDED.llm_completion_tokens_total,
			       discovered_sid_resources_count = EXCLUDED.discovered_sid_resources_count,
			       jcs_statement_sha256 = EXCLUDED.jcs_statement_sha256,
			       openbao_transit_hmac = EXCLUDED.openbao_transit_hmac,
			       generated_at = EXCLUDED.generated_at
			RETURNING id::TEXT, generated_at
		`,
			stmt.Id, stmt.TenantId, stmt.ProviderId, stmt.BillingPeriod,
			stmt.PeriodStart.AsTime().UTC(), stmt.PeriodEnd.AsTime().UTC(),
			stmt.ActiveSubjectSeats, stmt.WorkItemsTotal, stmt.TroubleTicketsCount, stmt.ServiceOrdersCount,
			stmt.ChangesCount, stmt.ProblemsCount, stmt.P1P2IncidentsCount,
			stmt.SlaEvaluatedCount, stmt.SlaMetCount, stmt.SlaBreachedCount, stmt.SlaComplianceBasisPoints,
			stmt.SlaBreachedMinutesTotal, stmt.AgentExecutionsTotal, stmt.AgentTier0Tier1Count,
			stmt.AgentTier2Tier3AutonomousCount, stmt.LlmPromptTokensTotal, stmt.LlmCompletionTokensTotal,
			stmt.DiscoveredSidResourcesCount, stmt.JcsStatementSha256, stmt.OpenbaoTransitHmac,
			stmt.GeneratedAt.AsTime().UTC(),
		).Scan(&stmt.Id, &genAt)
	})
	if err != nil {
		return nil, err
	}
	stmt.GeneratedAt = timestamppb.New(genAt)
	return stmt, nil
}

func (s *Store) ListTenantUsageStatements(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.TenantUsageStatement, error) {
	var out []*v1.TenantUsageStatement
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, provider_id::TEXT, billing_period, period_start, period_end,
			       active_subject_seats, work_items_total, trouble_tickets_count, service_orders_count,
			       changes_count, problems_count, p1_p2_incidents_count,
			       sla_evaluated_count, sla_met_count, sla_breached_count, sla_compliance_basis_points,
			       sla_breached_minutes_total, agent_executions_total, agent_tier0_tier1_count,
			       agent_tier2_tier3_autonomous_count, llm_prompt_tokens_total, llm_completion_tokens_total,
			       discovered_sid_resources_count, jcs_statement_sha256, openbao_transit_hmac, generated_at
			  FROM public.tenant_usage_statements
			 WHERE ($1::TEXT = '' OR tenant_id = NULLIF($1::TEXT, '')::UUID)
			 ORDER BY period_start DESC, generated_at DESC
		`, strings.TrimSpace(tenantID))
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var st v1.TenantUsageStatement
			var pStart, pEnd, genAt time.Time
			if sErr := rows.Scan(
				&st.Id, &st.TenantId, &st.ProviderId, &st.BillingPeriod, &pStart, &pEnd,
				&st.ActiveSubjectSeats, &st.WorkItemsTotal, &st.TroubleTicketsCount, &st.ServiceOrdersCount,
				&st.ChangesCount, &st.ProblemsCount, &st.P1P2IncidentsCount,
				&st.SlaEvaluatedCount, &st.SlaMetCount, &st.SlaBreachedCount, &st.SlaComplianceBasisPoints,
				&st.SlaBreachedMinutesTotal, &st.AgentExecutionsTotal, &st.AgentTier0Tier1Count,
				&st.AgentTier2Tier3AutonomousCount, &st.LlmPromptTokensTotal, &st.LlmCompletionTokensTotal,
				&st.DiscoveredSidResourcesCount, &st.JcsStatementSha256, &st.OpenbaoTransitHmac, &genAt,
			); sErr != nil {
				return sErr
			}
			st.PeriodStart = timestamppb.New(pStart)
			st.PeriodEnd = timestamppb.New(pEnd)
			st.GeneratedAt = timestamppb.New(genAt)
			out = append(out, &st)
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
}

// ReadPrometheusFleetMetrics computes all fleet-wide `:9090/metrics` gauges via `O(1)` SQL
// aggregate queries without deserializing full `work_items`, `alarms`, or `approval_requests` rows (`M5-P1-12`).
func (s *Store) ReadPrometheusFleetMetrics(ctx context.Context, providerID string) (PrometheusFleetMetrics, error) {
	var m PrometheusFleetMetrics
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
	if len(authIDs) == 0 {
		return m, nil
	}

	sysSess := SessionContext{
		ScopeMode:           "system_projector",
		ProviderID:          providerID,
		AuthorizedTenantIDs: authIDs,
	}
	err = s.WithTxOptions(ctx, sysSess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if qErr := tx.QueryRow(ctx, `
			SELECT
				(SELECT COUNT(*)::INT FROM public.work_items WHERE tenant_id = ANY($1::UUID[])),
				(SELECT COUNT(DISTINCT wi.id)::INT
				   FROM public.work_items wi
				   JOIN public.work_item_sla_timers tm
				     ON tm.tenant_id = wi.tenant_id AND tm.work_item_id = wi.id
				  WHERE wi.tenant_id = ANY($1::UUID[])
				    AND wi.lifecycle_state NOT IN ('resolved', 'closed', 'cancelled', 'completed', 'rejected', 'aborted')
				    AND tm.breached = true),
				(SELECT COUNT(*)::INT FROM public.alarms WHERE tenant_id = ANY($1::UUID[])),
				(SELECT COUNT(*)::INT FROM public.approval_requests WHERE tenant_id = ANY($1::UUID[])),
				(SELECT COALESCE(SUM(GREATEST(0::BIGINT, h.last_seq - COALESCE(a.max_to_seq, 0::BIGINT))), 0::BIGINT)
				   FROM public.audit_ledger_heads h
				   LEFT JOIN (
				        SELECT tenant_id, MAX(to_seq) AS max_to_seq
				          FROM public.audit_merkle_anchors
				         WHERE tenant_id = ANY($1::UUID[])
				         GROUP BY tenant_id
				   ) a ON a.tenant_id = h.tenant_id
				  WHERE h.tenant_id = ANY($1::UUID[]))
		`, authIDs).Scan(&m.WorkItemCount, &m.ActiveSLABreaches, &m.AlarmCount, &m.ApprovalCount, &m.WORMUnanchored); qErr != nil {
			return qErr
		}

		// Best-effort logical replication slot WAL lag via sub-savepoint so non-pg_monitor roles never fail the scrape.
		if _, spErr := tx.Exec(ctx, "SAVEPOINT sp_wal_lag"); spErr == nil {
			var lagSigned int64
			if lErr := tx.QueryRow(ctx, `
				SELECT COALESCE(MAX(GREATEST(0::BIGINT, pg_wal_lsn_diff(pg_current_wal_lsn(), COALESCE(confirmed_flush_lsn, restart_lsn, pg_current_wal_lsn()))::BIGINT)), 0::BIGINT)
				  FROM pg_replication_slots
				 WHERE slot_type = 'logical'
			`).Scan(&lagSigned); lErr != nil {
				_, _ = tx.Exec(ctx, "ROLLBACK TO SAVEPOINT sp_wal_lag")
			} else if lagSigned > 0 {
				m.WALLagBytes = uint64(lagSigned)
			}
			_, _ = tx.Exec(ctx, "RELEASE SAVEPOINT sp_wal_lag")
		}
		return nil
	})
	return m, err
}

