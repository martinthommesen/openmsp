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
	"github.com/martinthommesen/openmsp/internal/sla"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func slaSaveError(err error) error {
	var constraint *pgconn.PgError
	if errors.As(err, &constraint) {
		switch constraint.Code {
		case "23505":
			return sla.ErrNameTaken
		case "23503":
			return sla.ErrCalendarNotFound
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrVersionConflict
	}
	return err
}

func slaDeleteResult(tag pgconn.CommandTag, err error) error {
	var constraint *pgconn.PgError
	if errors.As(err, &constraint) && constraint.Code == "23503" {
		return sla.ErrReferenced
	}
	if err == nil && tag.RowsAffected() != 1 {
		return ErrVersionConflict
	}
	return err
}

// Version zero only inserts. Editing an absent ID must not recreate a deleted
// calendar or change the calendar of a different policy with the same name.
func (s *Store) UpsertBusinessCalendar(ctx context.Context, sess SessionContext, cal *v1.BusinessCalendar) (*v1.BusinessCalendar, error) {
	if err := sla.PrepareCalendar(cal); err != nil {
		return nil, err
	}
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		args := []any{cal.Id, cal.TenantId, cal.Name, cal.IanaTimezone, cal.WeeklyWindowsJson, cal.HolidayIsoDates}
		if cal.Version == 0 {
			return tx.QueryRow(ctx, `
                INSERT INTO public.business_calendars(id, tenant_id, name, iana_timezone, weekly_windows, holiday_iso_dates)
                VALUES ($1,$2,$3,$4,$5::jsonb,$6::date[])
                RETURNING version`, args...).Scan(&cal.Version)
		}
		return tx.QueryRow(ctx, `
            UPDATE public.business_calendars
               SET name=$3, iana_timezone=$4, weekly_windows=$5::jsonb, holiday_iso_dates=$6::date[], version=version+1
             WHERE id=$1 AND tenant_id=$2 AND version=$7
             RETURNING version`, append(args, cal.Version)...).Scan(&cal.Version)
	})
	return cal, slaSaveError(err)
}

func (s *Store) ListBusinessCalendars(ctx context.Context, sess SessionContext, tenantID string) ([]*v1.BusinessCalendar, error) {
	var out []*v1.BusinessCalendar
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, name, iana_timezone, weekly_windows::TEXT, version,
			       ARRAY(SELECT to_char(d, 'YYYY-MM-DD') FROM unnest(holiday_iso_dates) AS d)
			  FROM public.business_calendars
			 WHERE tenant_id = $1::UUID
			 ORDER BY name COLLATE "C", id
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c v1.BusinessCalendar
			if err := rows.Scan(&c.Id, &c.TenantId, &c.Name, &c.IanaTimezone, &c.WeeklyWindowsJson, &c.Version, &c.HolidayIsoDates); err != nil {
				return err
			}
			out = append(out, &c)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteBusinessCalendar(ctx context.Context, sess SessionContext, tenant, calendar string, version int64) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return slaDeleteResult(tx.Exec(ctx, `DELETE FROM public.business_calendars WHERE tenant_id=$1 AND id=$2 AND version=$3`, tenant, calendar, version))
	})
}

func (s *Store) UpsertSlaPolicy(ctx context.Context, sess SessionContext, pol *v1.SlaPolicy) error {
	if err := sla.PreparePolicy(pol, time.Now()); err != nil {
		return err
	}
	targets, err := json.Marshal(pol.TargetRules)
	if err != nil {
		return err
	}
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		args := []any{pol.Id, pol.TenantId, nullableUUID(pol.CalendarId), pol.Name, pol.TierCode, pol.ValidFrom.AsTime(), nullableTimestamp(pol.ValidUntil), targets, pol.PauseOnStates, pol.BreachRoutingSpecJson}
		if pol.Version == 0 {
			return tx.QueryRow(ctx, `
                INSERT INTO public.sla_policies(id,tenant_id,calendar_id,name,tier_code,valid_from,valid_until,
                       target_matrix,pause_on_states,breach_routing_spec)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10::jsonb)
                RETURNING version`, args...).Scan(&pol.Version)
		}
		return tx.QueryRow(ctx, `
            UPDATE public.sla_policies
               SET calendar_id=$3,name=$4,tier_code=$5,valid_from=$6,valid_until=$7,
                   target_matrix=$8::jsonb,pause_on_states=$9,breach_routing_spec=$10::jsonb,version=version+1
             WHERE id=$1 AND tenant_id=$2 AND version=$11
             RETURNING version`, append(args, pol.Version)...).Scan(&pol.Version)
	})
	return slaSaveError(err)
}

func (s *Store) ResolveSLASchedule(ctx context.Context, sess SessionContext, tenantID, policyID string, assignAt *time.Time) (*v1.SlaPolicy, *v1.BusinessCalendar, error) {
	var pol *v1.SlaPolicy
	var cal *v1.BusinessCalendar
	err := s.WithTxOptions(ctx, sess, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		pol, cal, err = resolveSLAScheduleTx(ctx, tx, tenantID, policyID, assignAt)
		return err
	})
	return pol, cal, err
}

// A validity window gates new assignments. Existing tickets keep their chosen policy.
func resolveSLAScheduleTx(ctx context.Context, tx pgx.Tx, tenantID, policyID string, assignAt *time.Time) (*v1.SlaPolicy, *v1.BusinessCalendar, error) {
	var pol v1.SlaPolicy
	var cal v1.BusinessCalendar
	var matrix []byte
	err := tx.QueryRow(ctx, `
            SELECT p.id::text, COALESCE(p.calendar_id::text,''), p.target_matrix, p.pause_on_states,
                   COALESCE(c.id::text,''), COALESCE(c.iana_timezone,''), COALESCE(c.weekly_windows::text,''),
                   ARRAY(SELECT to_char(d,'YYYY-MM-DD') FROM unnest(c.holiday_iso_dates) AS d)
              FROM public.sla_policies p
              LEFT JOIN public.business_calendars c ON c.tenant_id=p.tenant_id AND c.id=p.calendar_id
             WHERE p.tenant_id=$1::uuid AND ($2::text='' OR p.id::text=$2)
               AND ($3::timestamptz IS NULL OR (p.valid_from <= $3 AND (p.valid_until IS NULL OR p.valid_until > $3)))
             ORDER BY p.name COLLATE "C", p.id LIMIT 1`, tenantID, policyID, assignAt).Scan(
		&pol.Id, &pol.CalendarId, &matrix, &pol.PauseOnStates, &cal.Id, &cal.IanaTimezone, &cal.WeeklyWindowsJson, &cal.HolidayIsoDates)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("resolve SLA policy: %w", err)
	}
	if err := json.Unmarshal(matrix, &pol.TargetRules); err != nil {
		return nil, nil, fmt.Errorf("decode SLA targets: %w", err)
	}
	pol.TenantId = tenantID
	if cal.Id == "" {
		return &pol, nil, nil
	}
	cal.TenantId = tenantID
	return &pol, &cal, nil
}

func (s *Store) ListSlaPolicies(ctx context.Context, sess SessionContext, tenantID, policyID string) ([]*v1.SlaPolicy, error) {
	var out []*v1.SlaPolicy
	err := s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::TEXT, tenant_id::TEXT, COALESCE(calendar_id::TEXT, ''), name, tier_code,
			       valid_from, valid_until, target_matrix, pause_on_states, breach_routing_spec::TEXT, version
			  FROM public.sla_policies
			 WHERE tenant_id = $1::UUID AND (NULLIF($2::text, '') IS NULL OR id = NULLIF($2::text, '')::uuid)
			 ORDER BY name COLLATE "C", id
		`, tenantID, policyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p v1.SlaPolicy
			var validFrom time.Time
			var validUntil *time.Time
			var matrixRaw []byte
			if err := rows.Scan(
				&p.Id, &p.TenantId, &p.CalendarId, &p.Name, &p.TierCode,
				&validFrom, &validUntil, &matrixRaw, &p.PauseOnStates, &p.BreachRoutingSpecJson, &p.Version,
			); err != nil {
				return err
			}
			p.ValidFrom = timestamppb.New(validFrom)
			if validUntil != nil {
				p.ValidUntil = timestamppb.New(*validUntil)
			}
			if err := json.Unmarshal(matrixRaw, &p.TargetRules); err != nil {
				return fmt.Errorf("decode SLA targets: %w", err)
			}
			out = append(out, &p)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) DeleteSlaPolicy(ctx context.Context, sess SessionContext, tenant, policy string, version int64) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		return slaDeleteResult(tx.Exec(ctx, `DELETE FROM public.sla_policies WHERE tenant_id=$1 AND id=$2 AND version=$3`, tenant, policy, version))
	})
}
