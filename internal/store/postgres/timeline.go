package postgres

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var ErrTimelineDuplicate = errors.New("a timeline entry already exists for that email message")

func (s *Store) AppendTimelineEntry(ctx context.Context, sess SessionContext, entry *v1.TimelineEntry) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return AppendTimelineEntryTx(ctx, tx, entry)
	})
}

func AppendTimelineEntryTx(ctx context.Context, tx pgx.Tx, entry *v1.TimelineEntry) error {
	if entry == nil || strings.TrimSpace(entry.WorkItemId) == "" {
		return errors.New("timeline entry must reference a work item")
	}
	if entry.Id == "" || !id.IsUUID(entry.Id) {
		entry.Id = id.NewV7()
	}
	if !id.IsUUID(entry.AuthorPseudonymId) {
		entry.AuthorPseudonymId = id.CanonicalOrV5("actor", entry.AuthorPseudonymId)
	}
	entryType := strings.ToLower(strings.TrimSpace(entry.EntryType))
	var createdAt time.Time
	if err := tx.QueryRow(ctx, `
			INSERT INTO public.work_item_timeline_entries (
				id, tenant_id, work_item_id, entry_type, visibility, author_pseudonym_id, author_kind,
				from_lifecycle_state, to_lifecycle_state, status_change_reason, body_tokenized_md,
				email_message_id, email_in_reply_to, external_chat_thread_id
			) VALUES (
				$1::UUID, $2::UUID, $3::UUID, $4, $5::visibility_tier, $6::UUID, $7,
				$8, $9, $10, $11,
				$12, $13, $14
			)
			RETURNING created_at
		`,
		entry.Id, entry.TenantId, entry.WorkItemId, entryType, ToSQLVisibility(entry.Visibility),
		entry.AuthorPseudonymId, entry.AuthorKind,
		nullableString(entry.FromLifecycleState), nullableString(entry.ToLifecycleState),
		nullableString(entry.StatusChangeReason), entry.BodyTokenizedMd,
		nullableString(entry.EmailMessageId), nullableString(entry.EmailInReplyTo), nullableString(entry.ExternalChatThreadId),
	).Scan(&createdAt); err != nil {
		var pgErr *pgconn.PgError
		if entry.EmailMessageId != "" && errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrTimelineDuplicate
		}
		return err
	}
	entry.EntryType = strings.ToUpper(entryType)
	entry.CreatedAt = timestamppb.New(createdAt)
	return nil
}

func (s *Store) ListTimelineEntries(ctx context.Context, sess SessionContext, tenantID, workItemID string, allowed []string, w EventWindow) ([]*v1.TimelineEntry, int64, error) {
	var out []*v1.TimelineEntry
	var total int64
	const from = ` FROM public.work_item_timeline_entries
			  WHERE tenant_id = $1::UUID AND work_item_id = $2::UUID AND visibility::TEXT = ANY($3::TEXT[])`
	err := s.WithTxOptions(ctx, sess, w.readOptions(), func(tx pgx.Tx) error {
		args := []any{tenantID, workItemID, allowed}
		if w.IncludeTotal {
			if err := tx.QueryRow(ctx, "SELECT count(*)"+from, args...).Scan(&total); err != nil {
				return err
			}
		}
		args = append(args, w.Before, nullableString(w.BeforeID), w.Offset, w.Limit)
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, work_item_id::TEXT, entry_type, visibility::TEXT,
			       author_pseudonym_id::TEXT, author_kind, COALESCE(from_lifecycle_state, ''),
			       COALESCE(to_lifecycle_state, ''), COALESCE(status_change_reason, ''),
			       body_tokenized_md, COALESCE(email_message_id, ''), COALESCE(email_in_reply_to, ''),
			       COALESCE(external_chat_thread_id, ''), created_at`+from+`
			   AND ($4::TIMESTAMPTZ IS NULL OR (created_at,id) < ($4,$5::UUID))
			 ORDER BY created_at DESC, id DESC OFFSET $6 LIMIT NULLIF($7::int,0)
		`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var te v1.TimelineEntry
			var et, visStr string
			var createdAt time.Time
			if err := rows.Scan(
				&te.Id, &te.TenantId, &te.WorkItemId, &et, &visStr,
				&te.AuthorPseudonymId, &te.AuthorKind, &te.FromLifecycleState,
				&te.ToLifecycleState, &te.StatusChangeReason,
				&te.BodyTokenizedMd, &te.EmailMessageId, &te.EmailInReplyTo,
				&te.ExternalChatThreadId, &createdAt,
			); err != nil {
				return err
			}
			te.EntryType = strings.ToUpper(et)
			te.Visibility = FromSQLVisibility(visStr)
			te.CreatedAt = timestamppb.New(createdAt)
			out = append(out, &te)
		}
		return rows.Err()
	})
	return out, total, err
}
