package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/subject"
)

type subjectProfile struct {
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
}

func subjectProfileAAD(tenantID, subjectID string) []byte {
	return []byte("openmsp.subject.profile.v2|" + tenantID + "|" + subjectID)
}

type subjectKey struct {
	id, externalID, state, wrapped string
	version                        int64
}

// Reserve the unique identifiers before generating any key. A concurrent
// enrollment waits for the winning insert, then uses the committed row.
// A failed first enrollment rolls back the reservation with the profile.
func lockSubject(ctx context.Context, tx pgx.Tx, tenant string, r subject.Registration) (subjectKey, bool, error) {
	if err := lockDirectoryWriter(ctx, tx, tenant); err != nil {
		return subjectKey{}, false, err
	}
	candidate := r.CandidateID()
	if err := lockEnrollment(ctx, tx, tenant, candidate); err != nil {
		return subjectKey{}, false, err
	}
	args := []any{tenant, candidate, nullableString(r.ExternalID), nullableString(r.EmailHMAC)}
	tag, err := tx.Exec(ctx, `INSERT INTO public.subject_encryption_keys
        (tenant_id,subject_pseudonym_id,external_idp_subject,email_hmac_sha256)
        VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, args...)
	if err != nil {
		return subjectKey{}, false, err
	}
	if tag.RowsAffected() == 1 {
		return subjectKey{id: candidate, state: "active", externalID: r.ExternalID, version: 1}, true, nil
	}
	rows, err := tx.Query(ctx, `
        SELECT subject_pseudonym_id::text, COALESCE(external_idp_subject,''), key_state,
               COALESCE(wrapped_dek_ciphertext,''), profile_version
        FROM public.subject_encryption_keys
        WHERE tenant_id = $1 AND (subject_pseudonym_id = $2 OR external_idp_subject = $3 OR email_hmac_sha256 = $4)
        ORDER BY subject_pseudonym_id FOR UPDATE`, args...)
	if err != nil {
		return subjectKey{}, false, err
	}
	key, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (subjectKey, error) {
		var key subjectKey
		err := row.Scan(&key.id, &key.externalID, &key.state, &key.wrapped, &key.version)
		return key, err
	})
	if errors.Is(err, pgx.ErrTooManyRows) {
		return subjectKey{}, false, subject.ErrIdentityConflict
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return subjectKey{}, false, ErrVersionConflict
	}
	if err != nil {
		return subjectKey{}, false, err
	}
	return key, false, r.CheckMatch(key.id, key.externalID, key.state == "shredded")
}

func (s *Store) saveSubjectProfile(ctx context.Context, tx pgx.Tx, tenant string, r subject.Registration, key subjectKey) ([]byte, error) {
	var dek []byte
	var err error
	if key.wrapped == "" {
		key.wrapped, dek, err = s.KMS.GenerateSubjectDEK(ctx, tenant, key.id)
	} else {
		dek, err = s.KMS.UnwrapSubjectDEK(ctx, tenant, key.id, key.wrapped)
	}
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(subjectProfile{DisplayName: r.DisplayName, Email: r.Email})
	if err != nil {
		return nil, err
	}
	sealed, err := kms.SealWithSubjectDEK(dek, plain, subjectProfileAAD(tenant, key.id))
	if err != nil {
		return nil, err
	}
	tag, err := tx.Exec(ctx, `UPDATE public.subject_encryption_keys
        SET external_idp_subject=COALESCE($3, external_idp_subject),
            email_hmac_sha256=$4, is_external_guest=$5,
            erasure_hold_until=greatest(erasure_hold_until,$6), wrapped_dek_ciphertext=$7,
            encrypted_profile_jwe=$8,profile_version=$9
        WHERE tenant_id=$1 AND subject_pseudonym_id=$2 AND key_state='active'`,
		tenant, key.id, nullableString(r.ExternalID), nullableString(r.EmailHMAC), r.Guest, r.HoldUntil, key.wrapped, sealed, key.version)
	if err != nil {
		var dbErr *pgconn.PgError
		if errors.As(err, &dbErr) && dbErr.Code == "23505" {
			return nil, subject.ErrIdentityConflict
		}
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrVersionConflict
	}
	return dek, nil
}

func (s *Store) RegisterSubject(ctx context.Context, sess SessionContext, tenant string, r subject.Registration) (*v1.ResolvedSubject, error) {
	var result *v1.ResolvedSubject
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		result, err = s.registerSubjectTx(ctx, tx, tenant, r, 0)
		return err
	})
	return result, err
}

// A directory edit must commit its profile and identity link together.
func (s *Store) registerSubjectTx(ctx context.Context, tx pgx.Tx, tenant string, r subject.Registration, expected int64) (*v1.ResolvedSubject, error) {
	key, created, err := lockSubject(ctx, tx, tenant, r)
	if err != nil {
		return nil, err
	}
	if expected > 0 && (created || expected != key.version) {
		return nil, ErrVersionConflict
	}
	if !created {
		key.version++
	}
	if _, err = s.saveSubjectProfile(ctx, tx, tenant, r, key); err != nil {
		return nil, err
	}
	return &v1.ResolvedSubject{
		SubjectPseudonymId: key.id, DisplayName: r.DisplayName, Email: r.Email,
		IsExternalGuest: r.Guest, ProfileVersion: key.version,
	}, nil
}

// Inline email tokenization may initialize a missing profile. It must
// never replace the registered name, guest status or directory binding.
func (s *Store) ResolveOrCreateSubjectDEKByEmail(ctx context.Context, sess SessionContext, tenant, emailHMAC, email string) (string, []byte, error) {
	if emailHMAC == "" || email == "" {
		return "", nil, errors.New("email and blind index required")
	}
	if sess.ScopeMode == "client_requester" || sess.ScopeMode == "client_approver" {
		sess = SessionContext{ScopeMode: "system_projector", ProviderID: sess.ProviderID, AuthorizedTenantIDs: []string{tenant}, WriteTenantID: tenant}
	}
	var subID string
	var dek []byte
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var wrapped string
		err := tx.QueryRow(ctx, `SELECT subject_pseudonym_id::text,wrapped_dek_ciphertext
            FROM public.subject_encryption_keys WHERE tenant_id=$1 AND email_hmac_sha256=$2
            AND key_state='active' AND wrapped_dek_ciphertext IS NOT NULL FOR SHARE`, tenant, emailHMAC).Scan(&subID, &wrapped)
		if err == nil {
			dek, err = s.KMS.UnwrapSubjectDEK(ctx, tenant, subID, wrapped)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		r := subject.Registration{DisplayName: email, Email: email, EmailHMAC: emailHMAC}
		key, created, err := lockSubject(ctx, tx, tenant, r)
		if err != nil {
			return err
		}
		subID = key.id
		if !created {
			if key.wrapped == "" {
				return errors.New("email record has no subject key")
			}
			dek, err = s.KMS.UnwrapSubjectDEK(ctx, tenant, key.id, key.wrapped)
			return err
		}
		dek, err = s.saveSubjectProfile(ctx, tx, tenant, r, key)
		return err
	})
	if err != nil {
		return "", nil, err
	}
	return subID, dek, nil
}

type storedSubject struct {
	id, state, wrapped, profile string
	guest                       bool
	version                     int64
}

func (s *Store) resolveProfile(ctx context.Context, tenant string, row storedSubject) (*v1.ResolvedSubject, error) {
	out := &v1.ResolvedSubject{SubjectPseudonymId: row.id, IsExternalGuest: row.guest, ProfileVersion: row.version}
	if row.state == "shredded" {
		out.DisplayName = "[GDPR-ERASED-SUBJECT]"
		out.IsShredded = true
		return out, nil
	}
	// Party roles can be assigned to a pseudonym before its profile arrives.
	if row.profile == "" {
		return out, nil
	}
	dek, err := s.KMS.UnwrapSubjectDEK(ctx, tenant, row.id, row.wrapped)
	if err != nil {
		return nil, err
	}
	plain, err := kms.OpenWithSubjectDEK(dek, row.profile, subjectProfileAAD(tenant, row.id))
	if err != nil {
		return nil, fmt.Errorf("decrypt subject profile: %w", err)
	}
	var profile subjectProfile
	if err := json.Unmarshal(plain, &profile); err != nil {
		return nil, fmt.Errorf("decode subject profile: %w", err)
	}
	out.DisplayName, out.Email = profile.DisplayName, profile.Email
	return out, nil
}

func (s *Store) ResolveSubjects(ctx context.Context, sess SessionContext, tenant string, ids []string, emailHMAC string) ([]*v1.ResolvedSubject, error) {
	var result []*v1.ResolvedSubject
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
           SELECT subject_pseudonym_id::text,key_state,COALESCE(wrapped_dek_ciphertext,''),
                  COALESCE(encrypted_profile_jwe,''),is_external_guest,profile_version
             FROM public.subject_encryption_keys
            WHERE tenant_id=$1 AND (subject_pseudonym_id=ANY($2::uuid[]) OR email_hmac_sha256=$3)
            ORDER BY array_position($2::uuid[],subject_pseudonym_id),subject_pseudonym_id`, tenant, ids, nullableString(emailHMAC))
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (storedSubject, error) {
			var item storedSubject
			err := row.Scan(&item.id, &item.state, &item.wrapped, &item.profile, &item.guest, &item.version)
			return item, err
		})
		if err != nil {
			return err
		}
		for _, item := range items {
			profile, err := s.resolveProfile(ctx, tenant, item)
			if err != nil {
				return err
			}
			result = append(result, profile)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) ResolveSubject(ctx context.Context, sess SessionContext, tenant, subjectID string) (*v1.ResolvedSubject, error) {
	found, err := s.ResolveSubjects(ctx, sess, tenant, []string{subjectID}, "")
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, pgx.ErrNoRows
	}
	return found[0], nil
}

type NIS2ForensicHoldError struct {
	HoldExpiresAt time.Time
}

func (e *NIS2ForensicHoldError) Error() string {
	return fmt.Sprintf("NIS2 forensic hold active until %s", e.HoldExpiresAt.UTC().Format(time.RFC3339))
}

func (s *Store) EraseSubjectPersonalData(ctx context.Context, sess SessionContext, tenantID, subjectID string, expectedVersion int64, now time.Time) error {
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var holdUntil *time.Time
		var version int64
		if err := tx.QueryRow(ctx, `
			SELECT erasure_hold_until,profile_version
			  FROM public.subject_encryption_keys
			 WHERE tenant_id = $1::UUID AND subject_pseudonym_id = $2::UUID
			   FOR UPDATE
		`, tenantID, subjectID).Scan(&holdUntil, &version); err != nil {
			return err
		}
		if version != expectedVersion {
			return ErrVersionConflict
		}
		if holdUntil != nil && now.Before(*holdUntil) {
			return &NIS2ForensicHoldError{HoldExpiresAt: *holdUntil}
		}
		_, err := tx.Exec(ctx, `
			UPDATE public.subject_encryption_keys
			   SET external_idp_subject = NULL,
			       email_hmac_sha256 = NULL,
			       wrapped_dek_ciphertext = NULL,
			       encrypted_profile_jwe = NULL,
                   profile_version=profile_version+CASE WHEN key_state='shredded' THEN 0 ELSE 1 END,
                   is_external_guest=false,
			       key_state = 'shredded',
			       shredded_at = COALESCE(shredded_at, now())
			 WHERE tenant_id = $1::UUID AND subject_pseudonym_id = $2::UUID
		`, tenantID, subjectID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE public.party_roles SET role_name=''
        WHERE tenant_id=$1 AND engaged_subject_id=$2 AND role_name<>''`, tenantID, subjectID); err != nil {
			return err
		}
		s.KMS.EvictSubjectDEK(tenantID, subjectID)
		return nil
	})
	return err
}
