package postgres

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/oncall"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *Store) ListOnCallSchedules(ctx context.Context, sess SessionContext, tenantID, teamID string) ([]*v1.OnCallSchedule, error) {
	var out []*v1.OnCallSchedule
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		out, err = listOnCallSchedules(ctx, tx, tenantID, teamID, "", false)
		return err
	})
	return out, err
}

func listOnCallSchedules(ctx context.Context, tx pgx.Tx, tenantID, teamID, scheduleID string, lock bool) ([]*v1.OnCallSchedule, error) {
	sql := `SELECT id::TEXT, tenant_id::TEXT, team_id::TEXT, name, iana_timezone,
			       layers_json, version, updated_at
			  FROM public.oncall_schedules
            WHERE tenant_id = $1
              AND ($2::text = '' OR team_id = NULLIF($2::text,'')::uuid)
              AND ($3::text = '' OR id = NULLIF($3::text,'')::uuid)
            ORDER BY name,id`
	if lock {
		sql += " FOR SHARE"
	}
	rows, err := tx.Query(ctx, sql, tenantID, teamID, scheduleID)
	if err != nil {
		return nil, err
	}
	var out []*v1.OnCallSchedule
	defer rows.Close()
	for rows.Next() {
		var sc v1.OnCallSchedule
		var rawLayers []byte
		var updatedAt time.Time
		if sErr := rows.Scan(
			&sc.Id, &sc.TenantId, &sc.TeamId, &sc.Name, &sc.IanaTimezone,
			&rawLayers, &sc.Version, &updatedAt,
		); sErr != nil {
			return nil, sErr
		}
		if err := json.Unmarshal(rawLayers, &sc.Layers); err != nil {
			return nil, err
		}
		sc.UpdatedAt = timestamppb.New(updatedAt)
		out = append(out, &sc)
	}

	return out, rows.Err()
}
func (s *Store) ListOnCallOverrides(ctx context.Context, sess SessionContext, tenantID, scheduleID string) ([]*v1.OnCallOverride, error) {
	var out []*v1.OnCallOverride
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var err error
		out, err = listOnCallOverrides(ctx, tx, tenantID, scheduleID, nil, "")
		return err
	})
	return out, err
}

func listOnCallOverrides(ctx context.Context, tx pgx.Tx, tenantID, scheduleID string, at *time.Time, teamID string) ([]*v1.OnCallOverride, error) {
	sql := `SELECT id::TEXT, tenant_id::TEXT, schedule_id::TEXT, responder_pseudonym_id::TEXT,
			       reason, starts_at, ends_at, created_by_pseudonym::TEXT, created_at
			  FROM public.oncall_overrides
            WHERE tenant_id = $1
              AND ($2::text = '' OR schedule_id = NULLIF($2::text,'')::uuid)
              AND ($3::timestamptz IS NULL OR ends_at>$3)
              AND ($4::text = '' OR schedule_id IN (SELECT id FROM public.oncall_schedules WHERE tenant_id=$1 AND team_id = NULLIF($4::text,'')::uuid))
            ORDER BY starts_at DESC,created_at DESC,id DESC`
	rows, err := tx.Query(ctx, sql, tenantID, scheduleID, at, teamID)
	if err != nil {
		return nil, err
	}
	var out []*v1.OnCallOverride
	defer rows.Close()
	for rows.Next() {
		var ov v1.OnCallOverride
		var startsAt, endsAt, createdAt time.Time
		if sErr := rows.Scan(
			&ov.Id, &ov.TenantId, &ov.ScheduleId, &ov.ResponderPseudonymId,
			&ov.Reason, &startsAt, &endsAt, &ov.CreatedByPseudonymId, &createdAt,
		); sErr != nil {
			return nil, sErr
		}
		ov.StartsAt = timestamppb.New(startsAt)
		ov.EndsAt = timestamppb.New(endsAt)
		ov.CreatedAt = timestamppb.New(createdAt)
		out = append(out, &ov)
	}

	return out, rows.Err()
}

// Directory enrollment is optional for provider staff. A persisted disable or
// erasure takes precedence over all memberships, overrides and pinned steps.
func unavailableSubjects(ctx context.Context, tx pgx.Tx, tenant string, subjects []string) (oncall.Unavailable, error) {
	if len(subjects) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT subject_pseudonym_id::text FROM public.subject_encryption_keys
 WHERE tenant_id=$1 AND subject_pseudonym_id=ANY($2::uuid[]) AND (directory_disabled OR key_state<>'active')`, tenant, subjects)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := oncall.Unavailable{}
	for rows.Next() {
		var subject string
		if err := rows.Scan(&subject); err != nil {
			return nil, err
		}
		out[subject] = true
	}
	return out, rows.Err()
}

func (s *Store) UnavailableResponders(ctx context.Context, sess SessionContext, tenant string, subjects []string) (out oncall.Unavailable, err error) {
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var e error
		out, e = unavailableSubjects(ctx, tx, tenant, subjects)
		return e
	})
	return
}

func (s *Store) ResolveRoster(ctx context.Context, sess SessionContext, tenant, team, schedule string, at time.Time) (out []*v1.ResolvedOnCallResponder, err error) {
	// A page command runs at READ COMMITTED. Hold its schedules stable until the
	// page commits. Override writers also lock the owning schedule before editing.
	_, nested := ctx.Value(commandKey{}).(*commandTx)
	opts := pgx.TxOptions{}
	if !nested {
		opts = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	}
	err = s.WithTxOptions(ctx, sess, opts, func(tx pgx.Tx) error {
		schedules, err := listOnCallSchedules(ctx, tx, tenant, team, schedule, nested)
		if err != nil || len(schedules) == 0 {
			return err
		}
		overrides, err := listOnCallOverrides(ctx, tx, tenant, schedule, &at, team)
		if err != nil {
			return err
		}
		var subjects []string
		for _, sc := range schedules {
			subjects = append(subjects, oncall.Participants(sc.Layers)...)
		}
		for _, ov := range overrides {
			subjects = append(subjects, ov.ResponderPseudonymId)
		}
		unavailable, err := unavailableSubjects(ctx, tx, tenant, subjects)
		if err != nil {
			return err
		}
		out, err = oncall.Roster(schedules, overrides, unavailable, at)
		return err
	})
	return
}
