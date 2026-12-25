package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var ErrRelationshipExists = errors.New("this ticket relationship already exists")

// TicketRef keeps relationship commands independent of the ticket's timeline,
// SLA timers and order items. Display keys are unique only within a tenant.
type TicketRef struct {
	ID         string
	DisplayKey string
}

func (s *Store) TicketReference(ctx context.Context, sess SessionContext, tenant, key string, visible []string) (TicketRef, error) {
	var ref TicketRef
	query := `SELECT id::text, display_key FROM public.work_items
        WHERE tenant_id=$1 AND visibility::text=ANY($3::text[]) AND `
	if id.IsUUID(key) {
		query += "id=$2"
	} else {
		query += "display_key=$2"
	}
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, query, tenant, key, visible).Scan(&ref.ID, &ref.DisplayKey)
	})
	return ref, err
}

func (s *Store) InsertWorkItemLink(ctx context.Context, sess SessionContext, tenant string, link *v1.WorkItemLink) error {
	var at time.Time
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
            INSERT INTO public.work_item_links(id,tenant_id,source_work_item_id,link_kind,target_work_item_id)
            VALUES ($1,$2,$3,$4,$5)
            ON CONFLICT (tenant_id,source_work_item_id,link_kind,target_work_item_id) DO NOTHING
            RETURNING created_at`, link.Id, tenant, link.SourceWorkItemId, link.LinkKind, link.TargetWorkItemId).Scan(&at)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRelationshipExists
	}
	if err == nil {
		link.CreatedAt = timestamppb.New(at)
	}
	return err
}

// Apply the same visibility check to both directions and to removal by ID.
const linkEndpoints = `public.work_items src, public.work_items dst
    WHERE l.tenant_id=$1 AND src.tenant_id=l.tenant_id AND dst.tenant_id=l.tenant_id
      AND src.id=l.source_work_item_id AND dst.id=l.target_work_item_id
      AND src.visibility::text=ANY($3::text[]) AND dst.visibility::text=ANY($3::text[])`
const linkFields = `l.id::text, l.source_work_item_id::text, l.link_kind, l.target_work_item_id::text,
    src.display_key,dst.display_key,l.created_at`

func scanWorkItemLink(row pgx.Row) (*v1.WorkItemLink, error) {
	var link v1.WorkItemLink
	var at time.Time
	if err := row.Scan(&link.Id, &link.SourceWorkItemId, &link.LinkKind, &link.TargetWorkItemId, &link.SourceDisplayKey, &link.TargetDisplayKey, &at); err != nil {
		return nil, err
	}
	link.CreatedAt = timestamppb.New(at)
	return &link, nil
}

func (s *Store) DeleteWorkItemLink(ctx context.Context, sess SessionContext, tenant, linkID string, visible []string) (*v1.WorkItemLink, error) {
	var removed *v1.WorkItemLink
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		removed, err = scanWorkItemLink(tx.QueryRow(ctx, `
            DELETE FROM public.work_item_links l USING `+linkEndpoints+` AND l.id=$2 RETURNING `+linkFields, tenant, linkID, visible))
		return err
	})
	return removed, err
}

func (s *Store) ListWorkItemLinks(ctx context.Context, sess SessionContext, tenant, ticket string, visible []string) ([]*v1.WorkItemLink, error) {
	var links []*v1.WorkItemLink
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+linkFields+` FROM public.work_item_links l, `+linkEndpoints+`
            AND (l.source_work_item_id=$2 OR l.target_work_item_id=$2)
            ORDER BY l.created_at, l.id`, tenant, ticket, visible)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			link, err := scanWorkItemLink(rows)
			if err != nil {
				return err
			}
			links = append(links, link)
		}
		return rows.Err()
	})
	return links, err
}
