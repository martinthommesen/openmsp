package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/oncall"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

func onCallFilter(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if raw != "" && !id.IsUUID(value) {
		return "", connect.NewError(connect.CodeInvalidArgument, errors.New("team and schedule filters must be UUIDs"))
	}
	return value, nil
}
func (s *ControlPlaneServer) ListOnCallSchedules(ctx context.Context, req *connect.Request[v1.ListOnCallSchedulesRequest]) (*connect.Response[v1.ListOnCallSchedulesResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	filter, err := onCallFilter(req.Msg.TeamId)
	if err != nil {
		return nil, err
	}
	var out []*v1.OnCallSchedule
	if db := s.State.PGStore; db != nil {
		out, err = db.ListOnCallSchedules(ctx, scope.session, scope.tenant, filter)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.RLock()
		defer s.State.mu.RUnlock()
		for _, row := range s.State.oncallSchedules[scope.tenant] {
			if filter != "" && filter != row.TeamId {
				continue
			}
			out = append(out, proto.CloneOf(row))
		}
		slices.SortFunc(out, func(a, b *v1.OnCallSchedule) int { return strings.Compare(a.Name, b.Name) })
	}
	return connect.NewResponse(&v1.ListOnCallSchedulesResponse{Schedules: out}), nil
}
func (s *ControlPlaneServer) ListOnCallOverrides(ctx context.Context, req *connect.Request[v1.ListOnCallOverridesRequest]) (*connect.Response[v1.ListOnCallOverridesResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	filter, err := onCallFilter(req.Msg.ScheduleId)
	if err != nil {
		return nil, err
	}
	var out []*v1.OnCallOverride
	if db := s.State.PGStore; db != nil {
		out, err = db.ListOnCallOverrides(ctx, scope.session, scope.tenant, filter)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.RLock()
		defer s.State.mu.RUnlock()
		for _, row := range s.State.oncallOverrides[scope.tenant] {
			if filter != "" && filter != row.ScheduleId {
				continue
			}
			out = append(out, proto.CloneOf(row))
		}
		slices.SortFunc(out, func(a, b *v1.OnCallOverride) int {
			if c := b.StartsAt.AsTime().Compare(a.StartsAt.AsTime()); c != 0 {
				return c
			}
			if c := b.CreatedAt.AsTime().Compare(a.CreatedAt.AsTime()); c != 0 {
				return c
			}
			return strings.Compare(b.Id, a.Id)
		})
	}
	return connect.NewResponse(&v1.ListOnCallOverridesResponse{Overrides: out}), nil
}
func (s *ControlPlaneServer) ListEscalationPolicies(ctx context.Context, req *connect.Request[v1.ListEscalationPoliciesRequest]) (*connect.Response[v1.ListEscalationPoliciesResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	filter, err := onCallFilter(req.Msg.TeamId)
	if err != nil {
		return nil, err
	}
	var out []*v1.EscalationPolicy
	if db := s.State.PGStore; db != nil {
		out, err = db.ListEscalationPolicies(ctx, scope.session, scope.tenant, filter)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.RLock()
		defer s.State.mu.RUnlock()
		for _, row := range s.State.escalationPolicies[scope.tenant] {
			if row.ArchivedAt != nil || filter != "" && filter != row.TeamId {
				continue
			}
			out = append(out, proto.CloneOf(row))
		}
		slices.SortFunc(out, func(a, b *v1.EscalationPolicy) int { return strings.Compare(a.Name, b.Name) })
	}
	return connect.NewResponse(&v1.ListEscalationPoliciesResponse{Policies: out}), nil
}

func (s *ControlPlaneServer) ResolveCurrentOnCall(ctx context.Context, req *connect.Request[v1.ResolveCurrentOnCallRequest]) (*connect.Response[v1.ResolveCurrentOnCallResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	team, err := onCallFilter(req.Msg.TeamId)
	if err != nil {
		return nil, err
	}
	schedule, err := onCallFilter(req.Msg.ScheduleId)
	if err != nil {
		return nil, err
	}
	at := time.Now().UTC()
	if t := req.Msg.AtTime; t != nil {
		if !t.IsValid() {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid at_time"))
		}
		at = t.AsTime()
	}
	out, err := s.State.resolveRoster(ctx, scope.session, scope.tenant, team, schedule, at)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	return connect.NewResponse(&v1.ResolveCurrentOnCallResponse{Responders: out}), nil
}

func (st *State) resolveRoster(ctx context.Context, sess postgres.SessionContext, tenant, team, schedule string, at time.Time) ([]*v1.ResolvedOnCallResponder, error) {
	if st.PGStore != nil {
		return st.PGStore.ResolveRoster(ctx, sess, tenant, team, schedule, at)
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	var schedules []*v1.OnCallSchedule
	for _, sc := range st.oncallSchedules[tenant] {
		if team != "" && sc.TeamId != team || schedule != "" && sc.Id != schedule {
			continue
		}
		schedules = append(schedules, sc)
	}
	slices.SortFunc(schedules, func(a, b *v1.OnCallSchedule) int { return strings.Compare(a.Name, b.Name) })
	unavailable := oncall.Unavailable{}
	for subject := range st.subjects[tenant] {
		if st.checkGrantLocked(tenant, subject) != nil {
			unavailable[subject] = true
		}
	}
	return oncall.Roster(schedules, st.oncallOverrides[tenant], unavailable, at)
}

func (st *State) firstAvailable(ctx context.Context, sess postgres.SessionContext, tenant string, candidates []string) (string, error) {
	if len(candidates) == 0 {
		return "", nil
	}
	var unavailable oncall.Unavailable
	if st.PGStore != nil {
		var err error
		unavailable, err = st.PGStore.UnavailableResponders(ctx, sess, tenant, candidates)
		if err != nil {
			return "", err
		}
	} else {
		st.mu.RLock()
		defer st.mu.RUnlock()
		unavailable = oncall.Unavailable{}
		for _, subject := range candidates {
			if st.checkGrantLocked(tenant, subject) != nil {
				unavailable[subject] = true
			}
		}
	}
	for _, subject := range candidates {
		if unavailable.Allows(subject) {
			return subject, nil
		}
	}
	return "", nil
}

func (s *ControlPlaneServer) resolveStepResponderInternal(ctx context.Context, sess postgres.SessionContext, tenant, team string, step *v1.EscalationStep, at time.Time) (string, error) {
	var schedule string
	switch step.GetTargetKind() {
	case "subject":
		if !id.IsUUID(step.TargetId) {
			return "", errors.New("invalid pinned escalation subject")
		}
		return s.State.firstAvailable(ctx, sess, tenant, []string{step.TargetId})
	case "team_lead":
		team = firstNonEmptyString(step.TargetId, team)
		// A global team relation is meaningful only after verifying tenant ownership.
		found, err := s.pagingTeam(ctx, sess, tenant, team)
		if err != nil {
			return "", err
		}
		if found == nil {
			return "", errors.New("escalation team not found in tenant")
		}
		if s.State.Authz != nil {
			leads, err := s.State.Authz.LookupRelationSubjects(ctx, authz.TypeTeam, team, "lead", authz.TypeUser)
			if err != nil {
				return "", err
			}
			slices.Sort(leads)
			lead, err := s.State.firstAvailable(ctx, sess, tenant, leads)
			if err != nil || lead != "" {
				return lead, err
			}
		}
	case "schedule":
		if !id.IsUUID(step.TargetId) {
			return "", errors.New("invalid pinned escalation schedule")
		}
		schedule = step.TargetId
	default:
		return "", errors.New("unknown escalation target")
	}
	roster, err := s.State.resolveRoster(ctx, sess, tenant, team, schedule, at)
	if err != nil {
		return "", err
	}
	for _, r := range roster {
		if step.TargetKind == "team_lead" && r.SecondaryResponderPseudonymId != "" {
			return r.SecondaryResponderPseudonymId, nil
		}
		if r.PrimaryResponderPseudonymId != "" {
			return r.PrimaryResponderPseudonymId, nil
		}
	}
	return "", nil
}
