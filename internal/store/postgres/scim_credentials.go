package postgres

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *Store) InsertScimToken(ctx context.Context, sess SessionContext, tok *v1.ScimToken, digest string) error {
	var expires *time.Time
	if tok.ExpiresAt != nil {
		if err := tok.ExpiresAt.CheckValid(); err != nil {
			return err
		}
		value := tok.ExpiresAt.AsTime()
		expires = &value
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockDirectoryWriter(ctx, tx, tok.TenantId); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO public.scim_tokens
    (id,tenant_id,description,token_prefix,token_sha256,created_by_pseudonym,created_at,expires_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			tok.Id, tok.TenantId, tok.Description, tok.TokenPrefix, digest, tok.CreatedByPseudonymId, tok.CreatedAt.AsTime(), expires)
		return err
	})
}

func (s *Store) ListScimTokens(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.ScimToken, error) {
	var out []*v1.ScimToken
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, description, token_prefix,
			       created_by_pseudonym::TEXT, expires_at, last_used_at, revoked_at, created_at
			  FROM public.scim_tokens
			 WHERE tenant_id = $1::UUID
			 ORDER BY created_at DESC, id DESC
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

// Hold the credential lock until last use is recorded. A concurrent revocation
// must either precede this check or follow it, including when the check waits.
func (s *Store) VerifyAndTouchScimToken(ctx context.Context, providerID, tenantID, digest string) (string, error) {
	if len(digest) != 64 || !id.IsUUID(tenantID) {
		return "", errors.New("invalid SCIM token credentials")
	}
	sess := SessionContext{ProviderID: providerID, ScopeMode: "system_projector", AuthorizedTenantIDs: []string{tenantID}, WriteTenantID: tenantID}
	var tokenID string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var stored string
		var expires, revoked, lastUsed *time.Time
		if err := tx.QueryRow(ctx, `SELECT id::text,token_sha256,expires_at,revoked_at,last_used_at
    FROM public.scim_tokens WHERE tenant_id=$1 AND token_sha256=$2 FOR UPDATE`, tenantID, digest).
			Scan(&tokenID, &stored, &expires, &revoked, &lastUsed); err != nil {
			return err
		}
		// Re-read tenant state after any wait on the token. Directory workers
		// have no UPDATE rights on tenants, which FOR SHARE would require.
		var status string
		if err := tx.QueryRow(ctx, `SELECT status FROM public.tenants WHERE id=$1 AND provider_id=$2`, tenantID, providerID).Scan(&status); err != nil {
			return err
		}
		if status != "active" {
			return errors.New("tenant is not active")
		}
		now := time.Now().UTC()
		if subtle.ConstantTimeCompare([]byte(stored), []byte(digest)) != 1 || revoked != nil || (expires != nil && !now.Before(*expires)) {
			return errors.New("inactive SCIM credential")
		}
		if lastUsed != nil && now.Sub(*lastUsed) < time.Minute {
			return nil
		}
		_, err := tx.Exec(ctx, `UPDATE public.scim_tokens SET last_used_at=$3 WHERE tenant_id=$1 AND id=$2`, tenantID, tokenID, now)
		return err
	})
	if err != nil {
		return "", err
	}
	return tokenID, nil
}
