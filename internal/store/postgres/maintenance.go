package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var ErrWindowExists = errors.New("a window with this title and start time is already scheduled")

const windowColumns = `
    id::text,tenant_id::text,title,window_kind,affected_sid_uris,starts_at,ends_at,
    created_by_pseudonym::text,version,cancelled_at`

var windowKinds = map[v1.MaintenanceWindowKind]string{
	v1.MaintenanceWindowKind_MAINTENANCE_WINDOW_KIND_SUPPRESS_ALARMS: "maintenance_suppress_alarms",
	v1.MaintenanceWindowKind_MAINTENANCE_WINDOW_KIND_CHANGE_FREEZE:   "change_freeze",
}

func scanWindow(row pgx.Row) (*v1.MaintenanceWindow, error) {
	w := new(v1.MaintenanceWindow)
	var kind string
	var start, end time.Time
	var cancelled *time.Time
	if err := row.Scan(&w.Id, &w.TenantId, &w.Title, &kind, &w.AffectedSidUris, &start, &end, &w.CreatedByPseudonymId, &w.Version, &cancelled); err != nil {
		return nil, err
	}
	w.StartsAt = timestamppb.New(start)
	w.EndsAt = timestamppb.New(end)
	if cancelled != nil {
		w.CancelledAt = timestamppb.New(*cancelled)
	}
	for value, key := range windowKinds {
		if key == kind {
			w.WindowKind = value
			return w, nil
		}
	}
	return nil, fmt.Errorf("unknown maintenance kind %q", kind)
}

// ChangeMaintenanceWindow serializes edits and cancellation on the original
// row. Only creation may omit the ID. A stale edit cannot recreate a schedule.
func (s *Store) ChangeMaintenanceWindow(ctx context.Context, sess SessionContext, tenant, id string, change func(*v1.MaintenanceWindow) (*v1.MaintenanceWindow, error)) (*v1.MaintenanceWindow, error) {
	var next *v1.MaintenanceWindow
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var current *v1.MaintenanceWindow
		var err error
		if id != "" {
			current, err = scanWindow(tx.QueryRow(ctx, `SELECT `+windowColumns+` FROM public.maintenance_windows WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenant, id))
			if err != nil {
				return err
			}
		}
		next, err = change(current)
		if err != nil {
			return err
		}
		affected := next.AffectedSidUris
		if affected == nil {
			affected = []string{}
		}
		if current == nil {
			_, err = tx.Exec(ctx, `
             INSERT INTO public.maintenance_windows
                (tenant_id,id,title,window_kind,affected_sid_uris,starts_at,ends_at,created_by_pseudonym)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
				tenant, next.Id, next.Title, windowKinds[next.WindowKind], affected, next.StartsAt.AsTime(), next.EndsAt.AsTime(), next.CreatedByPseudonymId)
		} else if next.CancelledAt != nil {
			_, err = tx.Exec(ctx, `
              UPDATE public.maintenance_windows SET version=$3,cancelled_at=$4
               WHERE tenant_id=$1 AND id=$2`, tenant, id, next.Version, next.CancelledAt.AsTime())
		} else {
			_, err = tx.Exec(ctx, `
              UPDATE public.maintenance_windows
                 SET version=$3,title=$4,window_kind=$5,affected_sid_uris=$6,starts_at=$7,ends_at=$8
               WHERE tenant_id=$1 AND id=$2`, tenant, id, next.Version, next.Title, windowKinds[next.WindowKind], affected, next.StartsAt.AsTime(), next.EndsAt.AsTime())
		}
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.ConstraintName == "scheduled_maintenance_title" {
			return ErrWindowExists
		}
		return err
	})
	return next, err
}

// A zero instant returns the complete schedule for the catalog. Alarm ingestion
// and policy evaluation only need the intervals that contain their decision time.
func (s *Store) ListMaintenanceWindows(ctx context.Context, sess SessionContext, tenant string, at time.Time) ([]*v1.MaintenanceWindow, error) {
	var out []*v1.MaintenanceWindow
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		args := []any{tenant}
		sql := `SELECT ` + windowColumns + ` FROM public.maintenance_windows WHERE tenant_id=$1`
		if !at.IsZero() {
			sql += ` AND cancelled_at IS NULL AND starts_at <= $2 AND ends_at > $2`
			args = append(args, at)
		}
		rows, err := tx.Query(ctx, sql+` ORDER BY starts_at DESC,id`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			w, err := scanWindow(rows)
			if err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	return out, err
}
