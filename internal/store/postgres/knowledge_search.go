package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/rag"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Filter by visibility before either candidate limit. Keep the vector
// distance expression as the only ordering key for the HNSW scan. Rank
// those candidates deterministically before joining the article text.
const searchKnowledgeSQL = `
WITH nearest AS MATERIALIZED (
    SELECT id, embedding <=> NULLIF($2::text,'')::vector(1024) AS distance
    FROM public.knowledge_entries
    WHERE $2::text <> '' AND embedding IS NOT NULL
        AND (tenant_id IS NULL OR tenant_id=$1::uuid)
        AND visibility::text=ANY($5::text[])
    ORDER BY embedding <=> NULLIF($2::text,'')::vector(1024)
    LIMIT $6
),
semantic AS (
    SELECT id, 1.0-distance AS similarity, row_number() OVER (ORDER BY distance,id) AS rank
    FROM nearest
    WHERE distance < 0.99
),
matches AS (
    SELECT id, ts_rank_cd(
             to_tsvector('simple',coalesce(title,'')||' '||coalesce(body_tokenized_markdown,'')),
             websearch_to_tsquery('simple',$3::text)) + 0.15 AS score
    FROM public.knowledge_entries
    WHERE $3::text <> '' AND (tenant_id IS NULL OR tenant_id=$1::uuid)
        AND visibility::text=ANY($5::text[])
        AND to_tsvector('simple',coalesce(title,'')||' '||coalesce(body_tokenized_markdown,''))
            @@ websearch_to_tsquery('simple',$3::text)
    ORDER BY score DESC,id LIMIT $6
),
lexical AS (
    SELECT id,score,row_number() OVER (ORDER BY score DESC,id) AS rank FROM matches
),
ranked AS (
    SELECT id,coalesce(s.similarity,0) AS similarity,coalesce(l.score,0) AS score,
           coalesce(1.0/(60.0+s.rank),0) + coalesce(1.0/(60.0+l.rank),0) AS rrf
    FROM semantic s FULL JOIN lexical l USING (id)
),
recent AS (
    SELECT id,0::float8 AS similarity,0::float8 AS score,
           1.0/(60.0+row_number() OVER (ORDER BY updated_at DESC,id)) AS rrf
    FROM public.knowledge_entries
    WHERE $2::text='' AND $3::text=''
        AND (tenant_id IS NULL OR tenant_id=$1::uuid)
        AND visibility::text=ANY($5::text[])
    ORDER BY updated_at DESC,id LIMIT $4
),
results AS (
    SELECT * FROM ranked UNION ALL SELECT * FROM recent
)
SELECT k.id::text,coalesce(k.tenant_id::text,''),k.version,k.updated_at,
       k.entry_kind,k.visibility::text,k.title,left(k.body_tokenized_markdown,$7),
       r.similarity,r.score,r.rrf::float8
FROM results r JOIN public.knowledge_entries k USING (id)
ORDER BY r.rrf DESC, r.similarity DESC, k.id LIMIT $4`

func (s *Store) SearchKnowledgeEntriesHybridRRF(ctx context.Context, sess SessionContext,
	tenant, query, vector string, visibilities []string, limit int) ([]*v1.KnowledgeEntrySummary, error) {
	var out []*v1.KnowledgeEntrySummary
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if vector != "" {
			if _, err := tx.Exec(ctx, "SET LOCAL hnsw.iterative_scan = 'relaxed_order'"); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, searchKnowledgeSQL, tenant, vector, query, limit, visibilities, max(limit*4, 60), rag.SnippetRunes)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*v1.KnowledgeEntrySummary, error) {
			var sum v1.KnowledgeEntrySummary
			var updated time.Time
			var visibility string
			var semantic, lexical, rank float64
			if err := row.Scan(&sum.Id, &sum.TenantId, &sum.Version, &updated, &sum.EntryKind, &visibility, &sum.Title, &sum.SnippetMd, &semantic, &lexical, &rank); err != nil {
				return nil, err
			}
			sum.Visibility = FromSQLVisibility(visibility)
			sum.UpdatedAt = timestamppb.New(updated)
			sum.SimilarityScore = rag.SearchScore(semantic, lexical, rank)
			return &sum, nil
		})
		return err
	})
	return out, err
}
