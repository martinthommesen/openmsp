package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

func (s *Store) GetIncidentPage(ctx context.Context, sess SessionContext, tenantID, pageID string) (*v1.IncidentPage, error) {
	var page *v1.IncidentPage
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		page, err = scanIncidentPageFromScanner(tx.QueryRow(ctx, `SELECT `+incidentPageSelectCols+`
            FROM public.incident_pages WHERE tenant_id=$1 AND id=$2`, tenantID, pageID))
		return err
	})
	return page, err
}

type IncidentPageQuery struct {
	EventWindow
	TenantID     string
	Statuses     []string
	Visibilities []string
}

func (s *Store) QueryIncidentPages(ctx context.Context, sess SessionContext, q IncidentPageQuery) ([]*v1.IncidentPage, int64, error) {
	var out []*v1.IncidentPage
	var total int64
	const where = ` FROM public.incident_pages
        WHERE tenant_id=$1 AND visibility::text=ANY($2::text[])
          AND ($3::text[] IS NULL OR status=ANY($3))`
	err := s.WithTxOptions(ctx, sess, q.readOptions(), func(tx pgx.Tx) error {
		args := []any{q.TenantID, q.Visibilities, q.Statuses}
		if q.IncludeTotal {
			if err := tx.QueryRow(ctx, "SELECT count(*)"+where, args...).Scan(&total); err != nil {
				return err
			}
		}
		args = append(args, q.Before, nullableString(q.BeforeID), q.Offset, q.Limit)
		rows, err := tx.Query(ctx, "SELECT "+incidentPageSelectCols+where+`
          AND ($4::timestamptz IS NULL OR (triggered_at,id)<($4,$5::uuid))
          ORDER BY triggered_at DESC,id DESC OFFSET $6 LIMIT $7`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			page, err := scanIncidentPageFromScanner(rows)
			if err != nil {
				return err
			}
			out = append(out, page)
		}
		return rows.Err()
	})
	return out, total, err
}
