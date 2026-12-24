package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/rag"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var ErrKnowledgeReference = errors.New("an article reference is unavailable or has been erased. Reload the article and remove outdated references")

// Each edit locks its references before writing the article. If erasure
// wins, a stale form cannot reintroduce its tokens. If publication wins,
// the subsequent erasure sees this article when it scans for references.
func holdKnowledgeReferences(ctx context.Context, tx pgx.Tx, tenant string, refs []string) error {
	if len(refs) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT subject_pseudonym_id FROM public.subject_encryption_keys
   WHERE tenant_id=$1 AND subject_pseudonym_id=ANY($2::uuid[]) AND key_state='active'
   ORDER BY subject_pseudonym_id FOR SHARE`, tenant, refs)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n != len(refs) {
		return ErrKnowledgeReference
	}
	return nil
}

// A new tenant entry has no source. An edit and a publication both require
// the source version the operator reviewed. Only publication creates a
// separate entry with provider ownership.
func (s *Store) SaveKnowledgeEntry(ctx context.Context, sess SessionContext, entry, source *v1.KnowledgeEntry, vector string) error {
	refs := rag.ExtractReferencedSubjects(entry.Title + "\n" + entry.BodyTokenizedMarkdown)
	related := entry.RelatedCfsUris
	if related == nil {
		related = []string{}
	}
	var updated time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if entry.SourceWorkItemId != "" {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT true FROM public.work_items
                WHERE tenant_id=$1 AND id=$2 FOR KEY SHARE`, entry.TenantId, entry.SourceWorkItemId).Scan(&exists); err != nil {
				return err
			}
		}
		if err := holdKnowledgeReferences(ctx, tx, entry.TenantId, refs); err != nil {
			return err
		}
		params := []any{entry.Id, entry.ProviderId, nullableUUID(entry.TenantId), entry.EntryKind, ToSQLVisibility(entry.Visibility),
			entry.Title, entry.BodyTokenizedMarkdown, refs, nullableUUID(entry.SourceWorkItemId), related, vector}
		if entry.TenantId == "" {
			if source == nil || source.TenantId == "" || source.Id == entry.Id {
				return ErrVersionConflict
			}
			// Freeze the reviewed revision only across the final insert.
			var current int64
			if err := tx.QueryRow(ctx, `SELECT version FROM public.knowledge_entries
            WHERE tenant_id=$1 AND id=$2 AND version=$3 FOR SHARE`, source.TenantId, source.Id, source.Version).Scan(&current); err != nil {
				return articleWriteError(err)
			}
		} else if source != nil {
			if source.Id != entry.Id || source.TenantId != entry.TenantId {
				return ErrVersionConflict
			}
			return articleWriteError(tx.QueryRow(ctx, `UPDATE public.knowledge_entries SET
           entry_kind=$4,visibility=$5::visibility_tier,title=$6,body_tokenized_markdown=$7,
           referenced_subjects=$8::uuid[],source_work_item=$9,related_cfs_uris=$10,
           embedding=NULLIF($11::text,'')::vector(1024),version=version+1,updated_at=clock_timestamp()
          WHERE id=$1 AND provider_id=$2 AND tenant_id=$3 AND version=$12
          RETURNING version, updated_at`, append(params, source.Version)...).Scan(&entry.Version, &updated))
		}
		return tx.QueryRow(ctx, `INSERT INTO public.knowledge_entries
        (id,provider_id,tenant_id,entry_kind,visibility,title,body_tokenized_markdown,
         referenced_subjects,source_work_item,related_cfs_uris,embedding)
        VALUES ($1,$2,$3,$4,$5::visibility_tier,$6,$7,$8::uuid[],$9,$10,NULLIF($11::text,'')::vector(1024))
        RETURNING version,updated_at`, params...).Scan(&entry.Version, &updated)
	})
	if err != nil {
		return err
	}
	entry.UpdatedAt = timestamppb.New(updated)
	return nil
}

func articleWriteError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrVersionConflict
	}
	return err
}

func (s *Store) DeleteKnowledgeEntry(ctx context.Context, sess SessionContext, entry *v1.KnowledgeEntry) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM public.knowledge_entries
       WHERE tenant_id=$1 AND id=$2 AND version=$3`, entry.TenantId, entry.Id, entry.Version)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrVersionConflict
		}
		return err
	})
}

func (s *Store) GetKnowledgeEntry(ctx context.Context, sess SessionContext, entryID string) (*v1.KnowledgeEntry, error) {
	var ke v1.KnowledgeEntry
	var visStr string
	var updatedAt time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT id::TEXT, provider_id::TEXT, COALESCE(tenant_id::TEXT, ''), entry_kind, visibility::TEXT,
			       title, body_tokenized_markdown, COALESCE(source_work_item::TEXT, ''), related_cfs_uris, version, updated_at
			  FROM public.knowledge_entries
			 WHERE id = $1::UUID
		`, entryID).Scan(
			&ke.Id, &ke.ProviderId, &ke.TenantId, &ke.EntryKind, &visStr,
			&ke.Title, &ke.BodyTokenizedMarkdown, &ke.SourceWorkItemId, &ke.RelatedCfsUris, &ke.Version, &updatedAt,
		)
	})
	if err != nil {
		return nil, err
	}
	ke.Visibility = FromSQLVisibility(visStr)
	ke.UpdatedAt = timestamppb.New(updatedAt)
	return &ke, nil
}

type SubjectReferencedKnowledgeRow struct {
	Version               int64
	ID                    string
	TenantID              string
	Title                 string
	BodyTokenizedMarkdown string
}

func (s *Store) ListKnowledgeEntriesReferencingSubject(
	ctx context.Context,
	sess SessionContext,
	tenantID, subjectID string,
) ([]SubjectReferencedKnowledgeRow, error) {
	var out []SubjectReferencedKnowledgeRow
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, COALESCE(tenant_id::TEXT, ''), title, body_tokenized_markdown, version
			  FROM public.knowledge_entries
			 WHERE (tenant_id = $1::UUID OR tenant_id IS NULL)
			   AND app.knowledge_references_subject(title,body_tokenized_markdown,referenced_subjects,$2::uuid) ORDER BY id
		`, tenantID, subjectID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r SubjectReferencedKnowledgeRow
			if err := rows.Scan(&r.ID, &r.TenantID, &r.Title, &r.BodyTokenizedMarkdown, &r.Version); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// The command also owns the subject key update. A lost edit race must
// abort that transaction instead of overwriting the newer article.
func (s *Store) EraseKnowledgeReferences(ctx context.Context, sess SessionContext, subject string,
	row SubjectReferencedKnowledgeRow, title, body, vector string) error {
	refs := rag.ExtractReferencedSubjects(title + "\n" + body)
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('app.erasing_subject_id',$1,true)`, subject); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE public.knowledge_entries SET title=$3,body_tokenized_markdown=$4,
      referenced_subjects=$5::uuid[],embedding=NULLIF($6::text,'')::vector(1024),
      version=version+1,updated_at=clock_timestamp()
      WHERE tenant_id IS NOT DISTINCT FROM $1::uuid AND id=$2 AND version=$7`,
			nullableUUID(row.TenantID), row.ID, title, body, refs, vector, row.Version)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrVersionConflict
		}
		_, err = tx.Exec(ctx, `SELECT set_config('app.erasing_subject_id','',true)`)
		return err
	})
}
