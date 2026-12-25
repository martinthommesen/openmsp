package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	rpc "github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/oncall"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (st *State) onCallCommandScope(ctx context.Context, h http.Header, tenant, key string) (tenantScope, error) {
	if strings.TrimSpace(key) == "" {
		return tenantScope{}, connect.NewError(connect.CodeInvalidArgument, errors.New("an idempotency key is required"))
	}
	return st.tenantScope(ctx, h, tenant, PermManageWorkItemOps, true)
}

func reviewedOnCallID(raw *string, expected int64) (string, error) {
	if raw == nil && expected == 0 {
		return "", nil
	}
	if raw != nil {
		key := strings.ToLower(strings.TrimSpace(*raw))
		if id.IsUUID(key) && expected > 0 {
			return key, nil
		}
	}
	return "", connect.NewError(connect.CodeInvalidArgument, errors.New("create without an ID or version, or provide the ID and current version to edit or remove"))
}

// PostgreSQL appends the audit within the command transaction. Memory callers
// hold the state lock and apply their change only after the audit succeeds.
func (st *State) onCallAudit(ctx context.Context, scope tenantScope, action, uri string, payload map[string]any) (*v1.AuditSeal, error) {
	if st.PGStore != nil {
		return st.AppendAuditContext(ctx, scope.session, scope.tenant, scope.caller, action, uri, payload)
	}
	seal := st.appendAuditLocked(scope.tenant, scope.caller, action, uri, payload)
	if seal == nil {
		return nil, errors.New("could not record the on-call change")
	}
	return seal, nil
}

func (st *State) onCallTeamLocked(tenant, team string) bool {
	return slices.ContainsFunc(st.teams[tenant], func(row *v1.Team) bool { return row.Id == team })
}

func (st *State) pagingReferencesLocked(tenant, kind, target string) bool {
	for _, p := range st.escalationPolicies[tenant] {
		if p.ArchivedAt == nil && oncall.References(p.Steps, kind, target) {
			return true
		}
	}
	for _, p := range st.incidentPages[tenant] {
		if (p.Status == "TRIGGERED" || p.Status == "ACKNOWLEDGED") && oncall.References(st.incidentPagePinnedSteps[p.Id], kind, target) {
			return true
		}
	}
	return false
}

func (st *State) reviewedScheduleLocked(tenant, key string, version int64) (int, error) {
	for i, sc := range st.oncallSchedules[tenant] {
		if sc.Id == key && sc.Version == version {
			return i, nil
		}
	}
	return -1, postgres.ErrVersionConflict
}

func (s *ControlPlaneServer) UpsertOnCallSchedule(ctx context.Context, req *connect.Request[v1.UpsertOnCallScheduleRequest]) (*connect.Response[v1.UpsertOnCallScheduleResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.onCallCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key, err := reviewedOnCallID(m.ScheduleId, m.ExpectedVersion)
	if err != nil {
		return nil, err
	}
	tenant, team, name := scope.tenant, strings.ToLower(strings.TrimSpace(m.TeamId)), strings.TrimSpace(m.Name)
	if name == "" || !id.IsUUID(team) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a schedule name and team UUID are required"))
	}
	zone := strings.TrimSpace(m.IanaTimezone)
	if zone == "" {
		zone = "UTC"
	}
	return runIdempotent(ctx, st, scope.caller, tenant, rpc.OperationsServiceUpsertOnCallScheduleProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UpsertOnCallScheduleResponse, error) {
		layers, err := oncall.ValidateLayers(zone, m.Layers, time.Now().UTC())
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
		sc := &v1.OnCallSchedule{Id: key, TenantId: tenant, TeamId: team, Name: name, IanaTimezone: zone, Layers: layers, Version: m.ExpectedVersion}
		idx := -1
		if st.PGStore != nil {
			if _, err := st.PGStore.UpsertOnCallSchedule(ctx, scope.session, sc); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			if err := st.checkDirectoryLocked(tenant); err != nil {
				return nil, err
			}
			if !st.onCallTeamLocked(tenant, team) {
				return nil, oncall.ErrTarget
			}
			if key != "" {
				idx, err = st.reviewedScheduleLocked(tenant, key, m.ExpectedVersion)
				if err != nil || st.oncallSchedules[tenant][idx].TeamId != team {
					return nil, postgres.ErrVersionConflict
				}
			} else {
				sc.Id = id.NewV7()
			}
			for _, existing := range st.oncallSchedules[tenant] {
				if existing.Id != key && existing.Name == name {
					return nil, oncall.ErrNameTaken
				}
			}
			for _, subject := range oncall.Participants(layers) {
				if st.checkGrantLocked(tenant, subject) != nil {
					return nil, oncall.ErrUnavailable
				}
			}
			sc.Version++
			sc.UpdatedAt = timestamppb.Now()
		}
		seal, err := st.onCallAudit(ctx, scope, "oncall.schedule_upserted", "openmsp://oncall_schedule/"+sc.Id, map[string]any{
			"name": name, "team_id": team, "timezone": zone, "version": sc.Version,
		})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			if idx < 0 {
				st.oncallSchedules[tenant] = append(st.oncallSchedules[tenant], proto.CloneOf(sc))
			} else {
				st.oncallSchedules[tenant][idx] = proto.CloneOf(sc)
			}
		}
		return &v1.UpsertOnCallScheduleResponse{Schedule: sc, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) DeleteOnCallSchedule(ctx context.Context, req *connect.Request[v1.DeleteOnCallScheduleRequest]) (*connect.Response[v1.DeleteOnCallScheduleResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.onCallCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key, err := reviewedOnCallID(&m.ScheduleId, m.ExpectedVersion)
	if err != nil {
		return nil, err
	}
	tenant := scope.tenant
	return runIdempotent(ctx, st, scope.caller, tenant, rpc.OperationsServiceDeleteOnCallScheduleProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.DeleteOnCallScheduleResponse, error) {
		idx := -1
		if st.PGStore != nil {
			if err := st.PGStore.DeleteOnCallSchedule(ctx, scope.session, tenant, key, m.ExpectedVersion); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			var err error
			idx, err = st.reviewedScheduleLocked(tenant, key, m.ExpectedVersion)
			if err != nil {
				return nil, err
			}
			if st.pagingReferencesLocked(tenant, "schedule", key) || slices.ContainsFunc(st.oncallOverrides[tenant], func(ov *v1.OnCallOverride) bool { return ov.ScheduleId == key }) {
				return nil, oncall.ErrScheduleInUse
			}
		}
		seal, err := st.onCallAudit(ctx, scope, "oncall.schedule_deleted", "openmsp://oncall_schedule/"+key, map[string]any{"version": m.ExpectedVersion})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.oncallSchedules[tenant] = slices.Delete(st.oncallSchedules[tenant], idx, idx+1)
		}
		return &v1.DeleteOnCallScheduleResponse{AuditSeal: seal}, nil
	})
}

func (st *State) bumpScheduleLocked(tenant string, idx int) {
	sc := st.oncallSchedules[tenant][idx]
	sc.Version++
	sc.UpdatedAt = timestamppb.Now()
}

func (s *ControlPlaneServer) CreateOnCallOverride(ctx context.Context, req *connect.Request[v1.CreateOnCallOverrideRequest]) (*connect.Response[v1.CreateOnCallOverrideResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.onCallCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key, err := reviewedOnCallID(&m.ScheduleId, m.ExpectedScheduleVersion)
	if err != nil {
		return nil, err
	}
	tenant, subject := scope.tenant, strings.ToLower(strings.TrimSpace(m.ResponderPseudonymId))
	if !id.IsUUID(subject) || !m.StartsAt.IsValid() || !m.EndsAt.IsValid() {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a responder UUID, start and end time are required"))
	}
	// The database stores microseconds. Validate exactly the window that will be read back.
	start, end := m.StartsAt.AsTime().Truncate(time.Microsecond), m.EndsAt.AsTime().Truncate(time.Microsecond)
	if !end.After(start) || end.Sub(start) > 31*24*time.Hour {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("override must end after its start and last at most 31 days"))
	}
	return runIdempotent(ctx, st, scope.caller, tenant, rpc.OperationsServiceCreateOnCallOverrideProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.CreateOnCallOverrideResponse, error) {
		if !end.After(time.Now()) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the override has already ended"))
		}
		ov := &v1.OnCallOverride{Id: id.NewV7(), TenantId: tenant, ScheduleId: key, ResponderPseudonymId: subject, Reason: strings.TrimSpace(m.Reason),
			StartsAt: timestamppb.New(start), EndsAt: timestamppb.New(end), CreatedByPseudonymId: scope.caller.SubjectID}
		idx := -1
		if st.PGStore != nil {
			if err := st.PGStore.InsertOnCallOverride(ctx, scope.session, ov, m.ExpectedScheduleVersion); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			var err error
			idx, err = st.reviewedScheduleLocked(tenant, key, m.ExpectedScheduleVersion)
			if err != nil {
				return nil, err
			}
			if st.checkGrantLocked(tenant, subject) != nil {
				return nil, oncall.ErrUnavailable
			}
			ov.CreatedAt = timestamppb.Now()
		}
		version := m.ExpectedScheduleVersion + 1
		seal, err := st.onCallAudit(ctx, scope, "oncall.override_created", "openmsp://oncall_override/"+ov.Id, map[string]any{
			"schedule_id": key, "schedule_version": version, "responder": subject, "starts_at": start.Format(time.RFC3339Nano), "ends_at": end.Format(time.RFC3339Nano),
		})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.bumpScheduleLocked(tenant, idx)
			st.oncallOverrides[tenant] = append(st.oncallOverrides[tenant], proto.CloneOf(ov))
		}
		return &v1.CreateOnCallOverrideResponse{Override: ov, AuditSeal: seal, ScheduleVersion: version}, nil
	})
}

func (s *ControlPlaneServer) DeleteOnCallOverride(ctx context.Context, req *connect.Request[v1.DeleteOnCallOverrideRequest]) (*connect.Response[v1.DeleteOnCallOverrideResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.onCallCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key, err := reviewedOnCallID(&m.OverrideId, m.ExpectedScheduleVersion)
	if err != nil {
		return nil, err
	}
	tenant := scope.tenant
	return runIdempotent(ctx, st, scope.caller, tenant, rpc.OperationsServiceDeleteOnCallOverrideProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.DeleteOnCallOverrideResponse, error) {
		var schedule string
		var idx, override int
		var err error
		if st.PGStore != nil {
			schedule, err = st.PGStore.DeleteOnCallOverride(ctx, scope.session, tenant, key, m.ExpectedScheduleVersion)
			if err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			override = slices.IndexFunc(st.oncallOverrides[tenant], func(ov *v1.OnCallOverride) bool { return ov.Id == key })
			if override < 0 {
				return nil, pgx.ErrNoRows
			}
			schedule = st.oncallOverrides[tenant][override].ScheduleId
			idx, err = st.reviewedScheduleLocked(tenant, schedule, m.ExpectedScheduleVersion)
			if err != nil {
				return nil, err
			}
		}
		version := m.ExpectedScheduleVersion + 1
		seal, err := st.onCallAudit(ctx, scope, "oncall.override_deleted", "openmsp://oncall_override/"+key, map[string]any{"schedule_id": schedule, "schedule_version": version})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.bumpScheduleLocked(tenant, idx)
			st.oncallOverrides[tenant] = slices.Delete(st.oncallOverrides[tenant], override, override+1)
		}
		return &v1.DeleteOnCallOverrideResponse{AuditSeal: seal, ScheduleVersion: version}, nil
	})
}

func (st *State) checkPolicyLocked(p *v1.EscalationPolicy) (int, error) {
	tenant := p.TenantId
	if err := st.checkDirectoryLocked(tenant); err != nil {
		return -1, err
	}
	if !st.onCallTeamLocked(tenant, p.TeamId) {
		return -1, oncall.ErrTarget
	}
	for _, step := range p.Steps {
		switch step.TargetKind {
		case "team_lead":
			if !st.onCallTeamLocked(tenant, step.TargetId) {
				return -1, oncall.ErrTarget
			}
		case "schedule":
			if !slices.ContainsFunc(st.oncallSchedules[tenant], func(sc *v1.OnCallSchedule) bool { return sc.Id == step.TargetId && sc.TeamId == p.TeamId }) {
				return -1, oncall.ErrTarget
			}
		case "subject":
			if st.checkGrantLocked(tenant, step.TargetId) != nil {
				return -1, oncall.ErrUnavailable
			}
		}
	}
	idx := -1
	for i, other := range st.escalationPolicies[tenant] {
		if other.ArchivedAt != nil {
			continue
		}
		if other.Id == p.Id && other.TeamId == p.TeamId && other.Version == p.Version {
			idx = i
		}
		if other.Id != p.Id && other.Name == p.Name {
			return -1, oncall.ErrNameTaken
		}
	}
	if p.Version > 0 && idx < 0 {
		return -1, postgres.ErrVersionConflict
	}
	return idx, nil
}

func (s *ControlPlaneServer) UpsertEscalationPolicy(ctx context.Context, req *connect.Request[v1.UpsertEscalationPolicyRequest]) (*connect.Response[v1.UpsertEscalationPolicyResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.onCallCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key, err := reviewedOnCallID(m.PolicyId, m.ExpectedVersion)
	if err != nil {
		return nil, err
	}
	tenant, team, name := scope.tenant, strings.ToLower(strings.TrimSpace(m.TeamId)), strings.TrimSpace(m.Name)
	if name == "" || !id.IsUUID(team) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a policy name and team UUID are required"))
	}
	steps, err := oncall.ValidateSteps(team, m.Steps)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if m.RepeatCycles < 0 || m.RepeatCycles > 5 || m.AutoTriggerMaxPriority < 0 || m.AutoTriggerMaxPriority > 5 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("repeat cycles and automatic priority threshold must each be between 0 and 5"))
	}
	timeout := m.FinalStepTimeoutSeconds
	if timeout == 0 {
		timeout = oncall.DefaultFinalStepTimeoutSeconds
	}
	if timeout < 1 || timeout > 86400 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("final step timeout must be between 1 and 86400 seconds"))
	}
	return runIdempotent(ctx, st, scope.caller, tenant, rpc.OperationsServiceUpsertEscalationPolicyProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UpsertEscalationPolicyResponse, error) {
		p := &v1.EscalationPolicy{Id: key, TenantId: tenant, TeamId: team, Name: name, Steps: steps, RepeatCycles: m.RepeatCycles, AutoTriggerMaxPriority: m.AutoTriggerMaxPriority, TriggerOnSlaWarning: m.TriggerOnSlaWarning, FinalStepTimeoutSeconds: timeout, Version: m.ExpectedVersion}
		idx := -1
		if st.PGStore != nil {
			if _, err := st.PGStore.UpsertEscalationPolicy(ctx, scope.session, p); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			var err error
			idx, err = st.checkPolicyLocked(p)
			if err != nil {
				return nil, err
			}
			if idx < 0 {
				p.Id = id.NewV7()
			}
			p.Version++
			p.UpdatedAt = timestamppb.Now()
		}
		seal, err := st.onCallAudit(ctx, scope, "oncall.escalation_policy_upserted", "openmsp://escalation_policy/"+p.Id, map[string]any{
			"name": name, "team_id": team, "steps": len(steps), "version": p.Version, "repeat_cycles": p.RepeatCycles, "auto_trigger_max_priority": p.AutoTriggerMaxPriority, "trigger_on_sla_warning": p.TriggerOnSlaWarning, "final_step_timeout_seconds": timeout,
		})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			if idx < 0 {
				st.escalationPolicies[tenant] = append(st.escalationPolicies[tenant], proto.CloneOf(p))
			} else {
				st.escalationPolicies[tenant][idx] = proto.CloneOf(p)
			}
		}
		return &v1.UpsertEscalationPolicyResponse{Policy: p, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) DeleteEscalationPolicy(ctx context.Context, req *connect.Request[v1.DeleteEscalationPolicyRequest]) (*connect.Response[v1.DeleteEscalationPolicyResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.onCallCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key, err := reviewedOnCallID(&m.PolicyId, m.ExpectedVersion)
	if err != nil {
		return nil, err
	}
	tenant := scope.tenant
	return runIdempotent(ctx, st, scope.caller, tenant, rpc.OperationsServiceDeleteEscalationPolicyProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.DeleteEscalationPolicyResponse, error) {
		var archive bool
		var idx int
		if st.PGStore != nil {
			var err error
			archive, err = st.PGStore.DeleteEscalationPolicy(ctx, scope.session, tenant, key, m.ExpectedVersion)
			if err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			idx = slices.IndexFunc(st.escalationPolicies[tenant], func(p *v1.EscalationPolicy) bool {
				return p.Id == key && p.Version == m.ExpectedVersion && p.ArchivedAt == nil
			})
			if idx < 0 {
				return nil, postgres.ErrVersionConflict
			}
			for _, page := range st.incidentPages[tenant] {
				if page.EscalationPolicyId != key {
					continue
				}
				if page.Status == "TRIGGERED" || page.Status == "ACKNOWLEDGED" {
					return nil, postgres.ErrPolicyReferencedByPages
				}
				archive = true
			}
		}
		action := "oncall.escalation_policy_deleted"
		if archive {
			action = "oncall.escalation_policy_archived"
		}
		seal, err := st.onCallAudit(ctx, scope, action, "openmsp://escalation_policy/"+key, map[string]any{"version": m.ExpectedVersion})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			if archive {
				p := proto.CloneOf(st.escalationPolicies[tenant][idx])
				p.Version++
				p.ArchivedAt = timestamppb.Now()
				p.UpdatedAt = p.ArchivedAt
				st.escalationPolicies[tenant][idx] = p
			} else {
				st.escalationPolicies[tenant] = slices.Delete(st.escalationPolicies[tenant], idx, idx+1)
			}
		}
		return &v1.DeleteEscalationPolicyResponse{AuditSeal: seal}, nil
	})
}
