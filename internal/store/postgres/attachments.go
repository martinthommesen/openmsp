package postgres

import (
	"context"
	"errors"
	"path"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/attachment"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func lockAttachmentReservations(ctx context.Context, tx pgx.Tx, tenantID string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('attachment:' || $1::uuid::text, 0))`, tenantID)
	return err
}

// ReserveAttachment serializes reservations for a tenant. The aggregate
// includes files hidden by ticket visibility. Restore the caller's scope
// before inserting so the original row policies still enforce ownership.
func (s *Store) ReserveAttachment(ctx context.Context, sess SessionContext, a *v1.Attachment) error {
	if sess.WriteTenantID != a.TenantId || !slices.Contains(sess.AuthorizedTenantIDs, a.TenantId) {
		return pgx.ErrNoRows
	}
	actor := id.CanonicalOrV5("actor", a.UploadedByPseudonymId)
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockAttachmentReservations(ctx, tx, a.TenantId); err != nil {
			return err
		}
		scope := SessionContext{ScopeMode: "system_projector", ProviderID: sess.ProviderID, AuthorizedTenantIDs: []string{a.TenantId}}
		if err := applySession(ctx, tx, scope); err != nil {
			return err
		}
		var canUpload bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.tenants WHERE id=$1 AND status='active')
            AND NOT EXISTS(SELECT 1 FROM public.subject_encryption_keys
                WHERE tenant_id=$1 AND subject_pseudonym_id=$2 AND key_state='shredded')`, a.TenantId, actor).Scan(&canUpload); err != nil {
			return err
		}
		if !canUpload {
			return pgx.ErrNoRows
		}
		var byActor, total int
		if err := tx.QueryRow(ctx, `
            SELECT count(*) FILTER (WHERE uploaded_by_pseudonym = $2), count(*)
              FROM public.work_item_attachments
             WHERE tenant_id=$1 AND upload_status='pending_upload'
        `, a.TenantId, actor).Scan(&byActor, &total); err != nil {
			return err
		}
		if err := attachment.CheckPending(byActor, total); err != nil {
			return err
		}
		if err := applySession(ctx, tx, sess); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
            INSERT INTO public.work_item_attachments (
                id, tenant_id, work_item_id, visibility, filename, content_type, byte_size, sha256_digest,
                object_store_key, uploaded_by_pseudonym
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
        `, a.Id, a.TenantId, a.WorkItemId, ToSQLVisibility(a.Visibility), a.Filename, a.ContentType, a.ByteSize, a.Sha256Digest,
			attachment.Key(a.TenantId, a.Id), actor)
		return err
	})
}

type StoredAttachment struct {
	*v1.Attachment
	ObjectKey string
}

const attachmentColumns = `id::text, tenant_id::text, work_item_id::text, visibility::text, upload_status,
    filename, COALESCE(verified_content_type, content_type), byte_size, sha256_digest,
    object_store_key, uploaded_by_pseudonym::text, created_at`

var attachmentStates = map[v1.AttachmentUploadStatus]string{
	attachment.Pending: "pending_upload", attachment.Verified: "verified",
	attachment.Quarantined: "quarantined", attachment.Deleting: "pending_delete",
}

func scanAttachment(row pgx.Row) (StoredAttachment, error) {
	var visibility, status string
	var created time.Time
	a := StoredAttachment{Attachment: &v1.Attachment{}}
	if err := row.Scan(&a.Id, &a.TenantId, &a.WorkItemId, &visibility, &status, &a.Filename, &a.ContentType,
		&a.ByteSize, &a.Sha256Digest, &a.ObjectKey, &a.UploadedByPseudonymId, &created); err != nil {
		return StoredAttachment{}, err
	}
	a.Visibility = FromSQLVisibility(visibility)
	a.CreatedAt = timestamppb.New(created)
	for state, name := range attachmentStates {
		if status == name {
			a.UploadStatus = state
			return a, nil
		}
	}
	return StoredAttachment{}, errors.New("unknown attachment state")
}

func (s *Store) GetAttachment(ctx context.Context, sess SessionContext, tenantID, attachmentID string) (StoredAttachment, error) {
	var a StoredAttachment
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		a, err = scanAttachment(tx.QueryRow(ctx, `SELECT `+attachmentColumns+` FROM public.work_item_attachments WHERE tenant_id=$1 AND id=$2`, tenantID, attachmentID))
		return err
	})
	return a, err
}

func (s *Store) ListAttachments(ctx context.Context, sess SessionContext, tenantID, workItemID string) ([]*v1.Attachment, error) {
	var out []*v1.Attachment
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+attachmentColumns+` FROM public.work_item_attachments
            WHERE tenant_id=$1 AND work_item_id=$2 AND upload_status='verified'
            ORDER BY created_at,id`, tenantID, workItemID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*v1.Attachment, error) {
			file, err := scanAttachment(row)
			return file.Attachment, err
		})
		return err
	})
	return out, err
}

// TransitionAttachment returns the object key only after both the state
// change and its audit commit. A lost race permits no external delete.
func (s *Store) TransitionAttachment(ctx context.Context, sess SessionContext, a *v1.Attachment,
	to v1.AttachmentUploadStatus, detail string, auditIn *AuditAppendInput) (StoredAttachment, *audit.Entry, error) {
	if !attachment.CanTransition(a.UploadStatus, to) || (to == attachment.Verified && detail == "") {
		return StoredAttachment{}, nil, pgx.ErrNoRows
	}
	pre, err := s.preparePreSealedAudit(ctx, auditIn)
	if err != nil {
		return StoredAttachment{}, nil, err
	}
	var updated StoredAttachment
	var sealed *audit.Entry
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		updated, err = scanAttachment(tx.QueryRow(ctx, `
            UPDATE public.work_item_attachments
               SET upload_status=$4,
                   verified_at=CASE WHEN $4='verified' THEN now() ELSE verified_at END,
                   verified_content_type=CASE WHEN $4='verified' THEN $5 ELSE verified_content_type END,
                   quarantine_reason=CASE WHEN $4='quarantined' THEN $5 END
             WHERE tenant_id=$1 AND id=$2 AND upload_status=$3
             RETURNING `+attachmentColumns, a.TenantId, a.Id, attachmentStates[a.UploadStatus], attachmentStates[to], detail))
		if err != nil {
			return err
		}
		if pre != nil {
			entry, err := s.commitChainBoundAuditTx(ctx, tx, pre)
			if err != nil {
				return err
			}
			sealed = &entry
		}
		return nil
	})
	if err != nil {
		return StoredAttachment{}, nil, err
	}
	return updated, sealed, nil
}

func (s *Store) FinalizePendingDeleteAttachment(ctx context.Context, sess SessionContext, tenantID, attachmentID string) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.work_item_attachments
             WHERE tenant_id=$1 AND id=$2 AND upload_status IN ('pending_delete','quarantined')`, tenantID, attachmentID)
		return err
	})
}

type ExpiredPendingAttachment struct {
	ID             string
	TenantID       string
	ObjectStoreKey string
}

// ClaimExpiredPendingAttachments defers retries so a storage outage for the
// oldest files cannot indefinitely starve later rows.
func (s *Store) ClaimExpiredPendingAttachments(ctx context.Context, sess SessionContext, olderThan time.Time, limit int) ([]ExpiredPendingAttachment, error) {
	if limit <= 0 {
		limit = 100
	}
	var out []ExpiredPendingAttachment
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH claimed AS (
				SELECT id
				  FROM public.work_item_attachments
				 WHERE (
				       (upload_status = 'pending_upload' AND created_at <= $1)
				       OR (upload_status IN ('quarantined', 'pending_delete') AND (cleanup_retry_at IS NULL OR cleanup_retry_at <= now()))
				 )
				 ORDER BY cleanup_retry_at ASC NULLS FIRST, created_at, id
				 LIMIT $2
				   FOR UPDATE SKIP LOCKED
			)
			UPDATE public.work_item_attachments a
			   SET cleanup_retry_at = now() + interval '2 minutes', upload_status = CASE
			                               WHEN a.upload_status = 'pending_delete' THEN 'pending_delete'
			                               ELSE 'quarantined'
			                           END,
			       quarantine_reason = CASE WHEN a.upload_status='pending_upload' THEN 'expired_pending_upload' ELSE a.quarantine_reason END
			  FROM claimed
			 WHERE a.id = claimed.id
			 RETURNING a.id::TEXT, a.tenant_id::TEXT, a.object_store_key
		`, olderThan.UTC(), limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ExpiredPendingAttachment])
		return err
	})
	return out, err
}

// DeleteSubjectAttachments runs inside the erasure command. The same command
// schedules the returned keys for deletion after commit.
func (s *Store) DeleteSubjectAttachments(ctx context.Context, sess SessionContext, tenantID, subject string) ([]string, error) {
	var keys []string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockAttachmentReservations(ctx, tx, tenantID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `DELETE FROM public.work_item_attachments
           WHERE tenant_id=$1 AND uploaded_by_pseudonym=$2 RETURNING object_store_key`, tenantID, subject)
		if err != nil {
			return err
		}
		keys, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return keys, err
}

// ClaimRetiredAttachments also covers shredded tenants, which no longer
// appear in the application's tenant selector. Only opaque IDs remain.
func (s *Store) ClaimRetiredAttachments(ctx context.Context, sess SessionContext, now time.Time) ([]string, error) {
	var keys []string
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
            WITH due AS (
                SELECT attachment_id FROM public.attachment_cleanup
                 WHERE due_at <= $1 ORDER BY due_at,attachment_id LIMIT 100 FOR UPDATE SKIP LOCKED
            )
            UPDATE public.attachment_cleanup c SET due_at=$1::timestamptz+interval '2 minutes'
              FROM due WHERE c.attachment_id=due.attachment_id
             RETURNING c.tenant_id::text,c.attachment_id::text`, now.UTC())
		if err != nil {
			return err
		}
		keys, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
			var tenantID, attachmentID string
			if err := row.Scan(&tenantID, &attachmentID); err != nil {
				return "", err
			}
			return attachment.Key(tenantID, attachmentID), nil
		})
		return err
	})
	return keys, err
}

func (s *Store) CompleteRetiredAttachments(ctx context.Context, sess SessionContext, keys []string) error {
	ids := make([]string, len(keys))
	for i, key := range keys {
		ids[i] = path.Base(key)
	}
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM public.attachment_cleanup
            WHERE attachment_id = ANY($1::text[]::uuid[])`, ids)
		return err
	})
}
