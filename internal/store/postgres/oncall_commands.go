package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/oncall"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func onCallWriteError(err error) error {
	var constraint *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrVersionConflict
	case errors.As(err, &constraint) && constraint.Code == "23505":
		return oncall.ErrNameTaken
	default:
		return err
	}
}

// A policy can route to another team's lead within a tenant. Team references in
// steps are JSON, so retain the target rows until the new policy is committed.
func lockOnCallTeams(ctx context.Context, tx pgx.Tx, tenant string, teams []string) error {
	if err := lockDirectoryWriter(ctx, tx, tenant); err != nil {
		return err
	}
	slices.Sort(teams)
	teams = slices.Compact(teams)
	tag, err := tx.Exec(ctx, `SELECT id FROM public.teams
 WHERE tenant_id=$1 AND id=ANY($2::uuid[]) ORDER BY id FOR KEY SHARE`, tenant, teams)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(teams)) {
		return oncall.ErrTarget
	}
	return nil
}

func checkOnCallResponders(ctx context.Context, tx pgx.Tx, tenant string, subjects []string) error {
	inactive, err := unavailableSubjects(ctx, tx, tenant, subjects)
	if err != nil {
		return err
	}
	if len(inactive) > 0 {
		return oncall.ErrUnavailable
	}
	return nil
}

// Version zero means insert only. A missing row on edit must never become an insert.
func (s *Store) UpsertOnCallSchedule(ctx context.Context, sess SessionContext, sc *v1.OnCallSchedule) (*v1.OnCallSchedule, error) {
	raw, err := json.Marshal(sc.Layers)
	if err != nil {
		return nil, err
	}
	var updated time.Time
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockOnCallTeams(ctx, tx, sc.TenantId, []string{sc.TeamId}); err != nil {
			return err
		}
		if err := checkOnCallResponders(ctx, tx, sc.TenantId, oncall.Participants(sc.Layers)); err != nil {
			return err
		}
		if sc.Version == 0 {
			return tx.QueryRow(ctx, `INSERT INTO public.oncall_schedules(id,tenant_id,team_id,name,iana_timezone,layers_json)
 VALUES($1,$2,$3,$4,$5,$6) RETURNING id::text,version,updated_at`,
				id.NewV7(), sc.TenantId, sc.TeamId, sc.Name, sc.IanaTimezone, raw).Scan(&sc.Id, &sc.Version, &updated)
		}
		return tx.QueryRow(ctx, `UPDATE public.oncall_schedules SET name=$4,iana_timezone=$5,layers_json=$6,
 version=version+1,updated_at=clock_timestamp()
 WHERE id=$1 AND tenant_id=$2 AND team_id=$3 AND version=$7 RETURNING version,updated_at`,
			sc.Id, sc.TenantId, sc.TeamId, sc.Name, sc.IanaTimezone, raw, sc.Version).Scan(&sc.Version, &updated)
	})
	if err != nil {
		return nil, onCallWriteError(err)
	}
	sc.UpdatedAt = timestamppb.New(updated)
	return sc, nil
}

// Deletion takes the referenced row lock before testing both the current
// configuration and older versions pinned by pages still being handled.
func pagingReferences(ctx context.Context, tx pgx.Tx, tenant, kind, target string) (bool, error) {
	var used bool
	err := tx.QueryRow(ctx, `
 WITH needle AS (SELECT jsonb_build_array(jsonb_build_object('target_kind',$2::text,'target_id',$3::text)) AS step)
 SELECT EXISTS(SELECT 1 FROM public.escalation_policies,needle
 WHERE tenant_id=$1 AND archived_at IS NULL AND steps_json @> needle.step)
 OR EXISTS(SELECT 1 FROM public.incident_pages,needle
 WHERE tenant_id=$1 AND status IN ('TRIGGERED','ACKNOWLEDGED') AND pinned_steps_json @> needle.step)`,
		tenant, kind, target).Scan(&used)
	return used, err
}

func (s *Store) DeleteOnCallSchedule(ctx context.Context, sess SessionContext, tenant, schedule string, version int64) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var current int64
		if err := tx.QueryRow(ctx, `SELECT version FROM public.oncall_schedules WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenant, schedule).Scan(&current); err != nil {
			return onCallWriteError(err)
		}
		if current != version {
			return ErrVersionConflict
		}
		used, err := pagingReferences(ctx, tx, tenant, "schedule", schedule)
		if err != nil {
			return err
		}
		if used {
			return oncall.ErrScheduleInUse
		}
		tag, err := tx.Exec(ctx, `DELETE FROM public.oncall_schedules WHERE tenant_id=$1 AND id=$2
 AND NOT EXISTS(SELECT 1 FROM public.oncall_overrides WHERE tenant_id=$1 AND schedule_id=$2)`, tenant, schedule)
		if err == nil && tag.RowsAffected() != 1 {
			return oncall.ErrScheduleInUse
		}
		return err
	})
}

// Every change to temporary coverage advances the reviewed schedule version.
func bumpRotation(ctx context.Context, tx pgx.Tx, tenant, schedule string, version int64) error {
	tag, err := tx.Exec(ctx, `UPDATE public.oncall_schedules SET version=version+1,updated_at=clock_timestamp()
 WHERE tenant_id=$1 AND id=$2 AND version=$3`, tenant, schedule, version)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrVersionConflict
	}
	return err
}

func (s *Store) InsertOnCallOverride(ctx context.Context, sess SessionContext, ov *v1.OnCallOverride, version int64) error {
	return s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := checkOnCallResponders(ctx, tx, ov.TenantId, []string{ov.ResponderPseudonymId}); err != nil {
			return err
		}
		if err := bumpRotation(ctx, tx, ov.TenantId, ov.ScheduleId, version); err != nil {
			return err
		}
		var created time.Time
		err := tx.QueryRow(ctx, `INSERT INTO public.oncall_overrides(id,tenant_id,schedule_id,responder_pseudonym_id,reason,
 starts_at,ends_at,created_by_pseudonym,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp())
 RETURNING created_at`, ov.Id, ov.TenantId, ov.ScheduleId, ov.ResponderPseudonymId, ov.Reason, ov.StartsAt.AsTime(), ov.EndsAt.AsTime(), ov.CreatedByPseudonymId).Scan(&created)
		if err == nil {
			ov.CreatedAt = timestamppb.New(created)
		}
		return err
	})
}

func (s *Store) DeleteOnCallOverride(ctx context.Context, sess SessionContext, tenant, override string, version int64) (schedule string, err error) {
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT schedule_id::text FROM public.oncall_overrides WHERE tenant_id=$1 AND id=$2`, tenant, override).Scan(&schedule); err != nil {
			return err
		}
		if err := bumpRotation(ctx, tx, tenant, schedule, version); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM public.oncall_overrides WHERE tenant_id=$1 AND id=$2`, tenant, override)
		if err == nil && tag.RowsAffected() != 1 {
			return ErrVersionConflict
		}
		return err
	})
	return
}

func lockPolicyTargets(ctx context.Context, tx pgx.Tx, p *v1.EscalationPolicy) error {
	teams := []string{p.TeamId}
	var schedules, subjects []string
	for _, step := range p.Steps {
		switch step.TargetKind {
		case "team_lead":
			teams = append(teams, step.TargetId)
		case "schedule":
			schedules = append(schedules, step.TargetId)
		case "subject":
			subjects = append(subjects, step.TargetId)
		default:
			return oncall.ErrTarget
		}
	}
	if err := lockOnCallTeams(ctx, tx, p.TenantId, teams); err != nil {
		return err
	}
	if err := checkOnCallResponders(ctx, tx, p.TenantId, subjects); err != nil {
		return err
	}
	if len(schedules) == 0 {
		return nil
	}
	slices.Sort(schedules)
	schedules = slices.Compact(schedules)
	tag, err := tx.Exec(ctx, `SELECT id FROM public.oncall_schedules WHERE tenant_id=$1 AND team_id=$2
 AND id=ANY($3::uuid[]) ORDER BY id FOR KEY SHARE`, p.TenantId, p.TeamId, schedules)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(schedules)) {
		return oncall.ErrTarget
	}
	return nil
}

func (s *Store) UpsertEscalationPolicy(ctx context.Context, sess SessionContext, p *v1.EscalationPolicy) (*v1.EscalationPolicy, error) {
	raw, err := json.Marshal(p.Steps)
	if err != nil {
		return nil, err
	}
	var updated time.Time
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if err := lockPolicyTargets(ctx, tx, p); err != nil {
			return err
		}
		if p.Version == 0 {
			return tx.QueryRow(ctx, `INSERT INTO public.escalation_policies(id,tenant_id,team_id,name,steps_json,repeat_cycles,
 auto_trigger_max_priority,trigger_on_sla_warning,final_step_timeout_seconds)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id::text,version,updated_at`,
				id.NewV7(), p.TenantId, p.TeamId, p.Name, raw, p.RepeatCycles, p.AutoTriggerMaxPriority, p.TriggerOnSlaWarning, p.FinalStepTimeoutSeconds).Scan(&p.Id, &p.Version, &updated)
		}
		return tx.QueryRow(ctx, `UPDATE public.escalation_policies SET name=$4,steps_json=$5,repeat_cycles=$6,
 auto_trigger_max_priority=$7,trigger_on_sla_warning=$8,final_step_timeout_seconds=$9,
 version=version+1,updated_at=clock_timestamp()
 WHERE id=$1 AND tenant_id=$2 AND team_id=$3 AND version=$10 AND archived_at IS NULL RETURNING version,updated_at`,
			p.Id, p.TenantId, p.TeamId, p.Name, raw, p.RepeatCycles, p.AutoTriggerMaxPriority, p.TriggerOnSlaWarning, p.FinalStepTimeoutSeconds, p.Version).Scan(&p.Version, &updated)
	})
	if err != nil {
		return nil, onCallWriteError(err)
	}
	p.UpdatedAt = timestamppb.New(updated)
	return p, nil
}

// The same policy lock protects triggering and retirement. Historical pages
// retain their policy, while an unused policy can be removed outright.
func (s *Store) DeleteEscalationPolicy(ctx context.Context, sess SessionContext, tenant, policy string, version int64) (archived bool, err error) {
	err = s.WithTx(ctx, sess, func(tx pgx.Tx) error {
		var current int64
		if err := tx.QueryRow(ctx, `SELECT version FROM public.escalation_policies WHERE tenant_id=$1 AND id=$2 AND archived_at IS NULL FOR UPDATE`, tenant, policy).Scan(&current); err != nil {
			return onCallWriteError(err)
		}
		if current != version {
			return ErrVersionConflict
		}
		var active bool
		if err := tx.QueryRow(ctx, `SELECT count(*)>0,coalesce(bool_or(status IN ('TRIGGERED','ACKNOWLEDGED')),false)
 FROM public.incident_pages WHERE tenant_id=$1 AND escalation_policy_id=$2`, tenant, policy).Scan(&archived, &active); err != nil {
			return err
		}
		if active {
			return ErrPolicyReferencedByPages
		}
		sql := `DELETE FROM public.escalation_policies WHERE tenant_id=$1 AND id=$2`
		if archived {
			sql = `UPDATE public.escalation_policies SET archived_at=now(),updated_at=now(),version=version+1 WHERE tenant_id=$1 AND id=$2`
		}
		_, err := tx.Exec(ctx, sql, tenant, policy)
		return err
	})
	return
}
