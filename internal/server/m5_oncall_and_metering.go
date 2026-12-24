package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var billingPeriodPattern = regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])$`)

// =============================================================================
// 1. Durable On-Call Schedules, Time-Boxed Overrides & Rotation Resolution
// =============================================================================

func validateOnCallLayers(layers []*v1.OnCallRotationLayer, loc *time.Location) ([]*v1.OnCallRotationLayer, error) {
	if len(layers) == 0 {
		return nil, errors.New("at least one OnCallRotationLayer is required")
	}
	if loc == nil {
		loc = time.UTC
	}
	out := make([]*v1.OnCallRotationLayer, 0, len(layers))
	for idx, l := range layers {
		if l == nil {
			continue
		}
		cloned := proto.Clone(l).(*v1.OnCallRotationLayer)
		if strings.TrimSpace(cloned.Name) == "" {
			cloned.Name = fmt.Sprintf("Layer %d", idx+1)
		}
		if cloned.RotationIntervalHours == 0 {
			cloned.RotationIntervalHours = 168 // weekly default
		}
		if cloned.RotationIntervalHours < 1 || cloned.RotationIntervalHours > 8760 {
			return nil, fmt.Errorf("layer %q rotation_interval_hours must be between 1 and 8760", cloned.Name)
		}
		if cloned.HandoffHourLocal < 0 || cloned.HandoffHourLocal > 23 {
			return nil, fmt.Errorf("layer %q handoff_hour_local must be between 0 and 23", cloned.Name)
		}
		cleanParticipants := make([]string, 0, len(cloned.ParticipantPseudonymIds))
		for _, p := range cloned.ParticipantPseudonymIds {
			trimmed := strings.TrimSpace(p)
			if trimmed == "" {
				continue
			}
			cleanParticipants = append(cleanParticipants, id.CanonicalOrV5("actor", trimmed))
		}
		if len(cleanParticipants) == 0 {
			return nil, fmt.Errorf("layer %q must list at least one participant_pseudonym_id", cloned.Name)
		}
		cloned.ParticipantPseudonymIds = cleanParticipants
		if cloned.EffectiveFrom == nil || !cloned.EffectiveFrom.IsValid() {
			cloned.EffectiveFrom = timestamppb.New(time.Date(2026, 1, 5, int(cloned.HandoffHourLocal), 0, 0, 0, loc).UTC())
		}
		out = append(out, cloned)
	}
	if len(out) == 0 {
		return nil, errors.New("at least one valid OnCallRotationLayer is required")
	}
	return out, nil
}

func resolveLayerResponderAt(layer *v1.OnCallRotationLayer, loc *time.Location, at time.Time) (primary string, next string, boundary time.Time, active bool) {
	if layer == nil || len(layer.ParticipantPseudonymIds) == 0 {
		return "", "", at.Add(24 * time.Hour), false
	}
	if loc == nil {
		loc = time.UTC
	}
	// Clamp persisted interval to [1, 8760] hours so signed 64-bit time.Duration can never overflow (`M5-P0-09`).
	clampedHours := max(int32(1), min(int32(8760), layer.RotationIntervalHours))
	handoffHour := int(max(int32(0), min(int32(23), layer.HandoffHourLocal)))

	alignedAnchor := time.Date(2026, 1, 5, handoffHour, 0, 0, 0, loc)
	effectiveAt := alignedAnchor
	if layer.EffectiveFrom != nil && layer.EffectiveFrom.IsValid() {
		anchorLocal := layer.EffectiveFrom.AsTime().In(loc)
		effectiveAt = anchorLocal
		alignedAnchor = time.Date(
			anchorLocal.Year(),
			anchorLocal.Month(),
			anchorLocal.Day(),
			handoffHour,
			0,
			0,
			0,
			loc,
		)
	}
	atLocal := at.In(loc)
	// B26: `effective_from` is a strict activation time — skip future layers rather than returning a responder early!
	if atLocal.Before(effectiveAt) {
		return "", "", effectiveAt.UTC(), false
	}

	n := len(layer.ParticipantPseudonymIds)
	if atLocal.Before(alignedAnchor) {
		// Active after `effective_from` but before the first day's local handoff hour.
		primary = layer.ParticipantPseudonymIds[0]
		if n > 1 {
			next = layer.ParticipantPseudonymIds[1]
		}
		return primary, next, alignedAnchor.UTC(), true
	}

	var slot int64
	var shiftEnd time.Time
	if clampedHours%24 == 0 {
		// Step day-multiple rotations via local calendar dates (`AddDate`) so DST 23h/25h transitions
		// never shift `HandoffHourLocal` by +/-1h (`M5-P1-10`).
		daysPerShift := int64(clampedHours / 24)
		anchorDayUTC := time.Date(alignedAnchor.Year(), alignedAnchor.Month(), alignedAnchor.Day(), 0, 0, 0, 0, time.UTC)
		atDayUTC := time.Date(atLocal.Year(), atLocal.Month(), atLocal.Day(), 0, 0, 0, 0, time.UTC)
		calDays := int64(atDayUTC.Sub(anchorDayUTC) / (24 * time.Hour))
		todayHandoff := time.Date(atLocal.Year(), atLocal.Month(), atLocal.Day(), handoffHour, 0, 0, 0, loc)
		if atLocal.Before(todayHandoff) && calDays > 0 {
			calDays--
		}
		slot = calDays / daysPerShift
		shiftEnd = alignedAnchor.AddDate(0, 0, int((slot+1)*daysPerShift)).UTC()
	} else {
		interval := time.Duration(clampedHours) * time.Hour
		elapsed := atLocal.Sub(alignedAnchor)
		slot = int64(elapsed / interval)
		shiftEnd = alignedAnchor.Add(time.Duration(slot+1) * interval).UTC()
	}

	idx := int(((slot % int64(n)) + int64(n)) % int64(n))
	primary = layer.ParticipantPseudonymIds[idx]
	if n > 1 {
		next = layer.ParticipantPseudonymIds[(idx+1)%n]
	}
	return primary, next, shiftEnd, true
}

func computeResolvedOnCall(sched *v1.OnCallSchedule, overrides []*v1.OnCallOverride, at time.Time) *v1.ResolvedOnCallResponder {
	loc := time.UTC
	if tz := strings.TrimSpace(sched.GetIanaTimezone()); tz != "" {
		if parsed, err := time.LoadLocation(tz); err == nil && parsed != nil {
			loc = parsed
		}
	}

	var (
		primary          string
		primaryNext      string
		secondary        string
		shiftEnd         time.Time
		earliestUpcoming time.Time
	)

	// B26: Evaluate ALL layers in order, skipping layers whose `effective_from` is still in the future.
	for _, layer := range sched.GetLayers() {
		p, nextP, boundary, active := resolveLayerResponderAt(layer, loc, at)
		if !active {
			if !boundary.IsZero() && boundary.After(at) && (earliestUpcoming.IsZero() || boundary.Before(earliestUpcoming)) {
				earliestUpcoming = boundary
			}
			continue
		}
		if primary == "" && p != "" {
			primary = p
			primaryNext = nextP
			shiftEnd = boundary
		} else if secondary == "" && p != "" && p != primary {
			secondary = p
			if shiftEnd.IsZero() || (!boundary.IsZero() && boundary.Before(shiftEnd)) {
				shiftEnd = boundary
			}
		} else if !boundary.IsZero() && (shiftEnd.IsZero() || boundary.Before(shiftEnd)) {
			shiftEnd = boundary
		}
	}
	if secondary == "" && primaryNext != "" && primaryNext != primary {
		secondary = primaryNext
	}
	if !earliestUpcoming.IsZero() && (shiftEnd.IsZero() || earliestUpcoming.Before(shiftEnd)) {
		shiftEnd = earliestUpcoming
	}
	if shiftEnd.IsZero() {
		shiftEnd = at.Add(24 * time.Hour)
	}

	var winningOverride *v1.OnCallOverride
	for _, ov := range overrides {
		if ov == nil || ov.ScheduleId != sched.Id || ov.StartsAt == nil || ov.EndsAt == nil {
			continue
		}
		st := ov.StartsAt.AsTime().UTC()
		en := ov.EndsAt.AsTime().UTC()
		if !at.Before(st) && at.Before(en) {
			if winningOverride == nil || (ov.CreatedAt != nil && winningOverride.CreatedAt != nil && ov.CreatedAt.AsTime().After(winningOverride.CreatedAt.AsTime())) {
				winningOverride = ov
			}
		}
	}

	res := &v1.ResolvedOnCallResponder{
		ScheduleId:                    sched.Id,
		ScheduleName:                  sched.Name,
		TeamId:                        sched.TeamId,
		PrimaryResponderPseudonymId:   primary,
		SecondaryResponderPseudonymId: secondary,
		ShiftEndsAt:                   timestamppb.New(shiftEnd),
	}
	if winningOverride != nil {
		if primary != "" && primary != winningOverride.ResponderPseudonymId {
			res.SecondaryResponderPseudonymId = primary
		}
		res.PrimaryResponderPseudonymId = winningOverride.ResponderPseudonymId
		res.ActiveOverride = true
		res.ActiveOverrideId = winningOverride.Id
		res.ShiftEndsAt = winningOverride.EndsAt
	}
	return res
}

func (s *ControlPlaneServer) UpsertOnCallSchedule(ctx context.Context, req *connect.Request[v1.UpsertOnCallScheduleRequest]) (*connect.Response[v1.UpsertOnCallScheduleResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.Msg.Name)
	if name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("schedule name is required"))
	}
	tz := strings.TrimSpace(req.Msg.IanaTimezone)
	if tz == "" {
		tz = "UTC"
	}
	loc, tzErr := time.LoadLocation(tz)
	if tzErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("invalid iana_timezone %q: %w", tz, tzErr))
	}
	layers, lErr := validateOnCallLayers(req.Msg.Layers, loc)
	if lErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, lErr)
	}

	schedID := ""
	if req.Msg.ScheduleId != nil && strings.TrimSpace(*req.Msg.ScheduleId) != "" {
		schedID = strings.TrimSpace(*req.Msg.ScheduleId)
	}
	if schedID == "" || !id.IsUUID(schedID) {
		schedID = id.DeterministicV5("oncall-schedule:" + tenantID + ":" + strings.ToLower(name))
	}

	return runIdempotent(ctx, s.State, caller, tenantID, "UpsertOnCallSchedule", req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.UpsertOnCallScheduleResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			teamID := s.State.ResolveTeamIDContext(ctx, sess, tenantID, req.Msg.TeamId)
			if teamID == "" || !id.IsUUID(teamID) {
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid team_id is required"))
			}
			sched, uErr := s.State.PGStore.UpsertOnCallSchedule(ctx, sess, &v1.OnCallSchedule{
				Id:           schedID,
				TenantId:     tenantID,
				TeamId:       teamID,
				Name:         name,
				IanaTimezone: tz,
				Layers:       layers,
			})
			if uErr != nil {
				return nil, mapStoreErrorToConnect(uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "oncall.schedule_upserted", "openmsp://oncall_schedule/"+sched.Id, map[string]any{
				"name":     sched.Name,
				"team_id":  sched.TeamId,
				"timezone": sched.IanaTimezone,
			})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpsertOnCallScheduleResponse{Schedule: sched, AuditSeal: seal}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		teamID := s.State.ResolveTeamIDLocked(tenantID, req.Msg.TeamId)
		if teamID == "" {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid team_id is required"))
		}
		existingIdx := -1
		var ver int64 = 1
		for idx, sc := range s.State.oncallSchedules[tenantID] {
			if sc.Id == schedID {
				existingIdx = idx
				ver = sc.Version + 1
				break
			}
		}
		sched := &v1.OnCallSchedule{
			Id:           schedID,
			TenantId:     tenantID,
			TeamId:       teamID,
			Name:         name,
			IanaTimezone: tz,
			Layers:       layers,
			Version:      ver,
			UpdatedAt:    timestamppb.Now(),
		}
		// B32: Replace slice pointer under mutex rather than copying protobuf struct by value.
		if existingIdx >= 0 {
			s.State.oncallSchedules[tenantID][existingIdx] = proto.Clone(sched).(*v1.OnCallSchedule)
		} else {
			s.State.oncallSchedules[tenantID] = append(s.State.oncallSchedules[tenantID], proto.Clone(sched).(*v1.OnCallSchedule))
		}
		seal := s.State.appendAuditLocked(tenantID, caller, "oncall.schedule_upserted", "openmsp://oncall_schedule/"+sched.Id, map[string]any{
			"name":     sched.Name,
			"team_id":  sched.TeamId,
			"timezone": sched.IanaTimezone,
		})
		return &v1.UpsertOnCallScheduleResponse{Schedule: sched, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListOnCallSchedules(ctx context.Context, req *connect.Request[v1.ListOnCallSchedulesRequest]) (*connect.Response[v1.ListOnCallSchedulesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		teamID := ""
		if strings.TrimSpace(req.Msg.TeamId) != "" {
			teamID = s.State.ResolveTeamIDContext(ctx, sess, tenantID, req.Msg.TeamId)
		}
		list, lErr := s.State.PGStore.ListOnCallSchedules(ctx, sess, tenantID, teamID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListOnCallSchedulesResponse{Schedules: list}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	teamFilter := ""
	if strings.TrimSpace(req.Msg.TeamId) != "" {
		teamFilter = s.State.ResolveTeamIDLocked(tenantID, req.Msg.TeamId)
	}
	var out []*v1.OnCallSchedule
	for _, sc := range s.State.oncallSchedules[tenantID] {
		if teamFilter != "" && sc.TeamId != teamFilter {
			continue
		}
		out = append(out, proto.Clone(sc).(*v1.OnCallSchedule))
	}
	return connect.NewResponse(&v1.ListOnCallSchedulesResponse{Schedules: out}), nil
}

func (s *ControlPlaneServer) DeleteOnCallSchedule(ctx context.Context, req *connect.Request[v1.DeleteOnCallScheduleRequest]) (*connect.Response[v1.DeleteOnCallScheduleResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	schedID := strings.TrimSpace(req.Msg.ScheduleId)
	if tenantID == "" || !id.IsUUID(schedID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid tenant_id and schedule_id are required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		if dErr := s.State.PGStore.DeleteOnCallSchedule(ctx, sess, tenantID, schedID); dErr != nil {
			if errors.Is(dErr, pgx.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("schedule not found"))
			}
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "oncall.schedule_deleted", "openmsp://oncall_schedule/"+schedID, nil)
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteOnCallScheduleResponse{AuditSeal: seal}), nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	cur := s.State.oncallSchedules[tenantID]
	filtered := make([]*v1.OnCallSchedule, 0, len(cur))
	found := false
	for _, sc := range cur {
		if sc.Id == schedID {
			found = true
			continue
		}
		filtered = append(filtered, sc)
	}
	if !found {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("schedule not found"))
	}
	s.State.oncallSchedules[tenantID] = filtered
	seal := s.State.appendAuditLocked(tenantID, caller, "oncall.schedule_deleted", "openmsp://oncall_schedule/"+schedID, nil)
	return connect.NewResponse(&v1.DeleteOnCallScheduleResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) CreateOnCallOverride(ctx context.Context, req *connect.Request[v1.CreateOnCallOverrideRequest]) (*connect.Response[v1.CreateOnCallOverrideResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	schedID := strings.TrimSpace(req.Msg.ScheduleId)
	if tenantID == "" || !id.IsUUID(schedID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid tenant_id and schedule_id are required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Msg.ResponderPseudonymId) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("responder_pseudonym_id is required"))
	}
	if req.Msg.StartsAt == nil || req.Msg.EndsAt == nil || !req.Msg.StartsAt.IsValid() || !req.Msg.EndsAt.IsValid() {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("starts_at and ends_at timestamps are required"))
	}
	if !req.Msg.EndsAt.AsTime().After(req.Msg.StartsAt.AsTime()) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("ends_at must be strictly after starts_at"))
	}
	if req.Msg.EndsAt.AsTime().Sub(req.Msg.StartsAt.AsTime()) > 31*24*time.Hour {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("time-boxed on-call overrides cannot exceed 31 days"))
	}
	responderID := id.CanonicalOrV5("actor", strings.TrimSpace(req.Msg.ResponderPseudonymId))

	return runIdempotent(ctx, s.State, caller, tenantID, "CreateOnCallOverride", req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.CreateOnCallOverrideResponse, error) {
		ov := &v1.OnCallOverride{
			Id:                   id.NewV7(),
			TenantId:             tenantID,
			ScheduleId:           schedID,
			ResponderPseudonymId: responderID,
			Reason:               strings.TrimSpace(req.Msg.Reason),
			StartsAt:             req.Msg.StartsAt,
			EndsAt:               req.Msg.EndsAt,
			CreatedByPseudonymId: caller.SubjectID,
			CreatedAt:            timestamppb.Now(),
		}

		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			schedules, lErr := s.State.PGStore.ListOnCallSchedules(ctx, sess, tenantID, "")
			if lErr != nil {
				return nil, connect.NewError(connect.CodeInternal, lErr)
			}
			schedFound := false
			for _, sc := range schedules {
				if sc.Id == schedID {
					schedFound = true
					break
				}
			}
			if !schedFound {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("schedule not found"))
			}
			stored, iErr := s.State.PGStore.InsertOnCallOverride(ctx, sess, ov)
			if iErr != nil {
				return nil, mapStoreErrorToConnect(iErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "oncall.override_created", "openmsp://oncall_override/"+stored.Id, map[string]any{
				"schedule_id": stored.ScheduleId,
				"responder":   stored.ResponderPseudonymId,
				"starts_at":   stored.StartsAt.AsTime().UTC().Format(time.RFC3339),
				"ends_at":     stored.EndsAt.AsTime().UTC().Format(time.RFC3339),
			})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.CreateOnCallOverrideResponse{Override: stored, AuditSeal: seal}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		schedExists := false
		for _, sc := range s.State.oncallSchedules[tenantID] {
			if sc.Id == schedID {
				schedExists = true
				break
			}
		}
		if !schedExists {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("schedule not found"))
		}
		s.State.oncallOverrides[tenantID] = append(s.State.oncallOverrides[tenantID], proto.Clone(ov).(*v1.OnCallOverride))
		seal := s.State.appendAuditLocked(tenantID, caller, "oncall.override_created", "openmsp://oncall_override/"+ov.Id, map[string]any{
			"schedule_id": ov.ScheduleId,
			"responder":   ov.ResponderPseudonymId,
		})
		return &v1.CreateOnCallOverrideResponse{Override: ov, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListOnCallOverrides(ctx context.Context, req *connect.Request[v1.ListOnCallOverridesRequest]) (*connect.Response[v1.ListOnCallOverridesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false); err != nil {
		return nil, err
	}
	schedID := strings.TrimSpace(req.Msg.ScheduleId)
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		list, lErr := s.State.PGStore.ListOnCallOverrides(ctx, sess, tenantID, schedID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListOnCallOverridesResponse{Overrides: list}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.OnCallOverride
	for _, ov := range s.State.oncallOverrides[tenantID] {
		if schedID != "" && ov.ScheduleId != schedID {
			continue
		}
		out = append(out, proto.Clone(ov).(*v1.OnCallOverride))
	}
	return connect.NewResponse(&v1.ListOnCallOverridesResponse{Overrides: out}), nil
}

func (s *ControlPlaneServer) DeleteOnCallOverride(ctx context.Context, req *connect.Request[v1.DeleteOnCallOverrideRequest]) (*connect.Response[v1.DeleteOnCallOverrideResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	ovID := strings.TrimSpace(req.Msg.OverrideId)
	if tenantID == "" || !id.IsUUID(ovID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid tenant_id and override_id are required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		if dErr := s.State.PGStore.DeleteOnCallOverride(ctx, sess, tenantID, ovID); dErr != nil {
			if errors.Is(dErr, pgx.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("override not found"))
			}
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "oncall.override_deleted", "openmsp://oncall_override/"+ovID, nil)
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteOnCallOverrideResponse{AuditSeal: seal}), nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	cur := s.State.oncallOverrides[tenantID]
	filtered := make([]*v1.OnCallOverride, 0, len(cur))
	found := false
	for _, ov := range cur {
		if ov.Id == ovID {
			found = true
			continue
		}
		filtered = append(filtered, ov)
	}
	if !found {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("override not found"))
	}
	s.State.oncallOverrides[tenantID] = filtered
	seal := s.State.appendAuditLocked(tenantID, caller, "oncall.override_deleted", "openmsp://oncall_override/"+ovID, nil)
	return connect.NewResponse(&v1.DeleteOnCallOverrideResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) ResolveCurrentOnCall(ctx context.Context, req *connect.Request[v1.ResolveCurrentOnCallRequest]) (*connect.Response[v1.ResolveCurrentOnCallResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false); err != nil {
		return nil, err
	}
	at := time.Now().UTC()
	if req.Msg.AtTime != nil && req.Msg.AtTime.IsValid() {
		at = req.Msg.AtTime.AsTime().UTC()
	}
	schedFilter := strings.TrimSpace(req.Msg.ScheduleId)

	var schedules []*v1.OnCallSchedule
	var overrides []*v1.OnCallOverride

	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		teamFilter := ""
		if strings.TrimSpace(req.Msg.TeamId) != "" {
			teamFilter = s.State.ResolveTeamIDContext(ctx, sess, tenantID, req.Msg.TeamId)
		}
		schedules, err = s.State.PGStore.ListOnCallSchedules(ctx, sess, tenantID, teamFilter)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		overrides, err = s.State.PGStore.ListOnCallOverrides(ctx, sess, tenantID, schedFilter)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
	} else {
		s.State.mu.RLock()
		teamFilter := ""
		if strings.TrimSpace(req.Msg.TeamId) != "" {
			teamFilter = s.State.ResolveTeamIDLocked(tenantID, req.Msg.TeamId)
		}
		for _, sc := range s.State.oncallSchedules[tenantID] {
			if teamFilter != "" && sc.TeamId != teamFilter {
				continue
			}
			schedules = append(schedules, proto.Clone(sc).(*v1.OnCallSchedule))
		}
		for _, ov := range s.State.oncallOverrides[tenantID] {
			overrides = append(overrides, proto.Clone(ov).(*v1.OnCallOverride))
		}
		s.State.mu.RUnlock()
	}

	var out []*v1.ResolvedOnCallResponder
	for _, sc := range schedules {
		if schedFilter != "" && sc.Id != schedFilter {
			continue
		}
		out = append(out, computeResolvedOnCall(sc, overrides, at))
	}
	return connect.NewResponse(&v1.ResolveCurrentOnCallResponse{Responders: out}), nil
}

// =============================================================================
// 2. Multi-Step Escalation Policies, Durable Temporal Paging & CloudEvents
// =============================================================================

const DefaultFinalStepTimeoutSeconds = int32(300)

func validateEscalationSteps(steps []*v1.EscalationStep) ([]*v1.EscalationStep, error) {
	if len(steps) == 0 {
		return nil, errors.New("at least one EscalationStep is required")
	}
	out := make([]*v1.EscalationStep, 0, len(steps))
	seenSteps := make(map[int32]bool, len(steps))
	for idx, st := range steps {
		if st == nil {
			continue
		}
		cloned := proto.Clone(st).(*v1.EscalationStep)
		if cloned.StepNumber <= 0 {
			cloned.StepNumber = int32(idx + 1)
		}
		// K27: Reject duplicate step_number values so two intended recipients can never collide.
		if seenSteps[cloned.StepNumber] {
			return nil, fmt.Errorf("duplicate escalation step_number %d", cloned.StepNumber)
		}
		seenSteps[cloned.StepNumber] = true

		kind := strings.ToLower(strings.TrimSpace(cloned.TargetKind))
		switch kind {
		case "schedule", "team_lead", "subject":
			cloned.TargetKind = kind
		default:
			return nil, fmt.Errorf("escalation step %d has unsupported target_kind %q (expected schedule, team_lead, or subject)", cloned.StepNumber, st.TargetKind)
		}
		if kind == "subject" {
			if strings.TrimSpace(cloned.TargetId) == "" {
				return nil, fmt.Errorf("escalation step %d with target_kind \"subject\" requires non-empty target_id", cloned.StepNumber)
			}
			cloned.TargetId = id.CanonicalOrV5("actor", strings.TrimSpace(cloned.TargetId))
		} else {
			cloned.TargetId = strings.TrimSpace(cloned.TargetId)
		}
		out = append(out, cloned)
	}
	if len(out) == 0 {
		return nil, errors.New("at least one valid EscalationStep is required")
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].StepNumber < out[j].StepNumber
	})
	for idx, st := range out {
		if st.DelaySeconds < 0 || st.DelaySeconds > 86400 {
			return nil, fmt.Errorf("escalation step %d delay_seconds must be between 0 and 86400", st.StepNumber)
		}
		if idx > 0 && st.DelaySeconds < 1 {
			return nil, fmt.Errorf("escalation step %d delay_seconds must be between 1 and 86400", st.StepNumber)
		}
	}
	return out, nil
}

func (s *ControlPlaneServer) verifyEscalationStepTargetsPostgres(ctx context.Context, sess postgres.SessionContext, tenantID, defaultTeamID string, steps []*v1.EscalationStep) error {
	schedules, err := s.State.PGStore.ListOnCallSchedules(ctx, sess, tenantID, "")
	if err != nil {
		return connect.NewError(connect.CodeInternal, err)
	}
	schedMap := make(map[string]*v1.OnCallSchedule, len(schedules))
	for _, sc := range schedules {
		if sc != nil {
			schedMap[sc.Id] = sc
		}
	}
	for _, st := range steps {
		switch st.TargetKind {
		case "schedule":
			if st.TargetId != "" {
				sc, ok := schedMap[st.TargetId]
				if !ok {
					return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("escalation step %d schedule target_id %q does not belong to tenant", st.StepNumber, st.TargetId))
				}
				// W25: Enforce that a policy step's schedule belongs to the policy's owning team.
				if defaultTeamID != "" && sc.TeamId != "" && sc.TeamId != defaultTeamID {
					return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("escalation step %d schedule target_id %q belongs to team %q, not policy team %q", st.StepNumber, st.TargetId, sc.TeamId, defaultTeamID))
				}
			}
		case "team_lead":
			if st.TargetId == "" {
				st.TargetId = defaultTeamID
				continue
			}
			resolvedTeam := s.State.ResolveTeamIDContext(ctx, sess, tenantID, st.TargetId)
			if resolvedTeam == "" || !id.IsUUID(resolvedTeam) {
				return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("escalation step %d team_lead target_id %q does not belong to tenant", st.StepNumber, st.TargetId))
			}
			st.TargetId = resolvedTeam
		}
	}
	return nil
}

func (s *ControlPlaneServer) verifyEscalationStepTargetsLocked(tenantID, defaultTeamID string, steps []*v1.EscalationStep) error {
	schedMap := make(map[string]*v1.OnCallSchedule, len(s.State.oncallSchedules[tenantID]))
	for _, sc := range s.State.oncallSchedules[tenantID] {
		if sc != nil {
			schedMap[sc.Id] = sc
		}
	}
	for _, st := range steps {
		switch st.TargetKind {
		case "schedule":
			if st.TargetId != "" {
				sc, ok := schedMap[st.TargetId]
				if !ok {
					return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("escalation step %d schedule target_id %q does not belong to tenant", st.StepNumber, st.TargetId))
				}
				// W25: Enforce that a policy step's schedule belongs to the policy's owning team.
				if defaultTeamID != "" && sc.TeamId != "" && sc.TeamId != defaultTeamID {
					return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("escalation step %d schedule target_id %q belongs to team %q, not policy team %q", st.StepNumber, st.TargetId, sc.TeamId, defaultTeamID))
				}
			}
		case "team_lead":
			if st.TargetId == "" {
				st.TargetId = defaultTeamID
				continue
			}
			resolvedTeam := s.State.ResolveTeamIDLocked(tenantID, st.TargetId)
			if resolvedTeam == "" {
				return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("escalation step %d team_lead target_id %q does not belong to tenant", st.StepNumber, st.TargetId))
			}
			st.TargetId = resolvedTeam
		}
	}
	return nil
}

func (s *ControlPlaneServer) UpsertEscalationPolicy(ctx context.Context, req *connect.Request[v1.UpsertEscalationPolicyRequest]) (*connect.Response[v1.UpsertEscalationPolicyResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.Msg.Name)
	if name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("escalation policy name is required"))
	}
	steps, stErr := validateEscalationSteps(req.Msg.Steps)
	if stErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, stErr)
	}
	if req.Msg.RepeatCycles < 0 || req.Msg.RepeatCycles > 5 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("repeat_cycles must be between 0 and 5"))
	}
	if req.Msg.AutoTriggerMaxPriority < 0 || req.Msg.AutoTriggerMaxPriority > 5 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("auto_trigger_max_priority must be between 0 and 5"))
	}
	if req.Msg.FinalStepTimeoutSeconds < 0 || req.Msg.FinalStepTimeoutSeconds > 86400 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("final_step_timeout_seconds must be between 0 and 86400"))
	}
	finalStepTimeout := req.Msg.FinalStepTimeoutSeconds
	if finalStepTimeout == 0 {
		finalStepTimeout = DefaultFinalStepTimeoutSeconds
	}

	explicitPolicyID := false
	polID := ""
	if req.Msg.PolicyId != nil && strings.TrimSpace(*req.Msg.PolicyId) != "" {
		polID = strings.TrimSpace(*req.Msg.PolicyId)
		explicitPolicyID = true
	}
	if polID == "" || !id.IsUUID(polID) {
		polID = id.DeterministicV5("escalation-policy:" + tenantID + ":" + strings.ToLower(name))
		explicitPolicyID = false
	}

	return runIdempotent(ctx, s.State, caller, tenantID, "UpsertEscalationPolicy", req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.UpsertEscalationPolicyResponse, error) {
		if s.State.PGStore != nil {
			sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			teamID := s.State.ResolveTeamIDContext(ctx, sess, tenantID, req.Msg.TeamId)
			if teamID == "" || !id.IsUUID(teamID) {
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid team_id is required"))
			}
			if vErr := s.verifyEscalationStepTargetsPostgres(ctx, sess, tenantID, teamID, steps); vErr != nil {
				return nil, vErr
			}
			effectivePolID := polID
			if !explicitPolicyID {
				// If a prior policy with this deterministic ID was soft-archived, allocate a fresh UUID so the active name can be recreated cleanly (`B27`).
				if existing, gErr := s.State.PGStore.GetEscalationPolicy(ctx, sess, tenantID, effectivePolID); gErr == nil && existing != nil && existing.ArchivedAt != nil {
					effectivePolID = id.NewV7()
				}
			}
			pol, uErr := s.State.PGStore.UpsertEscalationPolicy(ctx, sess, &v1.EscalationPolicy{
				Id:                      effectivePolID,
				TenantId:                tenantID,
				TeamId:                  teamID,
				Name:                    name,
				Steps:                   steps,
				RepeatCycles:            req.Msg.RepeatCycles,
				AutoTriggerMaxPriority:  req.Msg.AutoTriggerMaxPriority,
				TriggerOnSlaWarning:     req.Msg.TriggerOnSlaWarning,
				FinalStepTimeoutSeconds: finalStepTimeout,
			})
			if uErr != nil {
				return nil, mapStoreErrorToConnect(uErr)
			}
			seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, "oncall.escalation_policy_upserted", "openmsp://escalation_policy/"+pol.Id, map[string]any{
				"name":                       pol.Name,
				"team_id":                    pol.TeamId,
				"steps":                      len(pol.Steps),
				"final_step_timeout_seconds": pol.FinalStepTimeoutSeconds,
			})
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			return &v1.UpsertEscalationPolicyResponse{Policy: pol, AuditSeal: seal}, nil
		}

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		teamID := s.State.ResolveTeamIDLocked(tenantID, req.Msg.TeamId)
		if teamID == "" {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid team_id is required"))
		}
		if vErr := s.verifyEscalationStepTargetsLocked(tenantID, teamID, steps); vErr != nil {
			return nil, vErr
		}
		effectivePolID := polID
		existingIdx := -1
		var ver int64 = 1
		for idx, p := range s.State.escalationPolicies[tenantID] {
			if p.Id == effectivePolID {
				if p.ArchivedAt != nil {
					if explicitPolicyID {
						return nil, connect.NewError(connect.CodeFailedPrecondition, postgres.ErrPolicyArchived)
					}
					effectivePolID = id.NewV7()
					break
				}
				existingIdx = idx
				ver = p.Version + 1
				break
			}
		}
		pol := &v1.EscalationPolicy{
			Id:                      effectivePolID,
			TenantId:                tenantID,
			TeamId:                  teamID,
			Name:                    name,
			Steps:                   steps,
			RepeatCycles:            req.Msg.RepeatCycles,
			AutoTriggerMaxPriority:  req.Msg.AutoTriggerMaxPriority,
			TriggerOnSlaWarning:     req.Msg.TriggerOnSlaWarning,
			FinalStepTimeoutSeconds: finalStepTimeout,
			Version:                 ver,
			UpdatedAt:               timestamppb.Now(),
		}
		// B32: Replace slice pointer under mutex rather than copying protobuf struct by value.
		if existingIdx >= 0 {
			s.State.escalationPolicies[tenantID][existingIdx] = proto.Clone(pol).(*v1.EscalationPolicy)
		} else {
			s.State.escalationPolicies[tenantID] = append(s.State.escalationPolicies[tenantID], proto.Clone(pol).(*v1.EscalationPolicy))
		}
		seal := s.State.appendAuditLocked(tenantID, caller, "oncall.escalation_policy_upserted", "openmsp://escalation_policy/"+pol.Id, map[string]any{
			"name":                       pol.Name,
			"team_id":                    pol.TeamId,
			"steps":                      len(pol.Steps),
			"final_step_timeout_seconds": pol.FinalStepTimeoutSeconds,
		})
		return &v1.UpsertEscalationPolicyResponse{Policy: pol, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListEscalationPolicies(ctx context.Context, req *connect.Request[v1.ListEscalationPoliciesRequest]) (*connect.Response[v1.ListEscalationPoliciesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		teamID := ""
		if strings.TrimSpace(req.Msg.TeamId) != "" {
			teamID = s.State.ResolveTeamIDContext(ctx, sess, tenantID, req.Msg.TeamId)
		}
		list, lErr := s.State.PGStore.ListEscalationPolicies(ctx, sess, tenantID, teamID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		return connect.NewResponse(&v1.ListEscalationPoliciesResponse{Policies: list}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	teamFilter := ""
	if strings.TrimSpace(req.Msg.TeamId) != "" {
		teamFilter = s.State.ResolveTeamIDLocked(tenantID, req.Msg.TeamId)
	}
	var out []*v1.EscalationPolicy
	for _, p := range s.State.escalationPolicies[tenantID] {
		// B27: Exclude soft-archived policies from active listing while keeping them available for historical pages.
		if p == nil || p.ArchivedAt != nil {
			continue
		}
		if teamFilter != "" && p.TeamId != teamFilter {
			continue
		}
		out = append(out, proto.Clone(p).(*v1.EscalationPolicy))
	}
	return connect.NewResponse(&v1.ListEscalationPoliciesResponse{Policies: out}), nil
}

func (s *ControlPlaneServer) DeleteEscalationPolicy(ctx context.Context, req *connect.Request[v1.DeleteEscalationPolicyRequest]) (*connect.Response[v1.DeleteEscalationPolicyResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	polID := strings.TrimSpace(req.Msg.PolicyId)
	if tenantID == "" || !id.IsUUID(polID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid tenant_id and policy_id are required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
		if sErr != nil {
			return nil, sErr
		}
		// B27: Never cascade-delete incident_pages! Hard-delete only when zero pages reference
		// the policy; reject active pages with FailedPrecondition; soft-archive when only historical pages exist.
		auditAction := "oncall.escalation_policy_deleted"
		if dErr := s.State.PGStore.DeleteEscalationPolicy(ctx, sess, tenantID, polID); dErr != nil {
			if errors.Is(dErr, pgx.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("escalation policy not found"))
			}
			if errors.Is(dErr, postgres.ErrPolicyReferencedByPages) {
				if _, archErr := s.State.PGStore.ArchiveEscalationPolicy(ctx, sess, tenantID, polID, true); archErr != nil {
					if errors.Is(archErr, postgres.ErrPolicyReferencedByPages) {
						return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("cannot delete or archive escalation policy while active incident pages reference it"))
					}
					return nil, mapStoreErrorToConnect(archErr)
				}
				auditAction = "oncall.escalation_policy_archived"
			} else {
				return nil, mapStoreErrorToConnect(dErr)
			}
		}
		seal, aErr := s.State.AppendAuditContext(ctx, sess, tenantID, caller, auditAction, "openmsp://escalation_policy/"+polID, nil)
		if aErr != nil {
			return nil, connect.NewError(connect.CodeInternal, aErr)
		}
		return connect.NewResponse(&v1.DeleteEscalationPolicyResponse{AuditSeal: seal}), nil
	}

	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	cur := s.State.escalationPolicies[tenantID]
	targetIdx := -1
	for idx, p := range cur {
		if p != nil && p.Id == polID {
			targetIdx = idx
			break
		}
	}
	if targetIdx < 0 {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("escalation policy not found"))
	}

	var hasActivePages, hasHistoricalPages bool
	for _, pg := range s.State.incidentPages[tenantID] {
		if pg == nil || pg.EscalationPolicyId != polID {
			continue
		}
		if pg.Status == "TRIGGERED" || pg.Status == "ACKNOWLEDGED" {
			hasActivePages = true
		} else {
			hasHistoricalPages = true
		}
	}
	if hasActivePages {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("cannot delete or archive escalation policy while active incident pages reference it"))
	}
	if hasHistoricalPages {
		archived := proto.Clone(cur[targetIdx]).(*v1.EscalationPolicy)
		nowPB := timestamppb.Now()
		if archived.ArchivedAt == nil {
			archived.ArchivedAt = nowPB
		}
		archived.Version++
		archived.UpdatedAt = nowPB
		s.State.escalationPolicies[tenantID][targetIdx] = archived
		seal := s.State.appendAuditLocked(tenantID, caller, "oncall.escalation_policy_archived", "openmsp://escalation_policy/"+polID, nil)
		return connect.NewResponse(&v1.DeleteEscalationPolicyResponse{AuditSeal: seal}), nil
	}

	filtered := make([]*v1.EscalationPolicy, 0, len(cur)-1)
	filtered = append(filtered, cur[:targetIdx]...)
	filtered = append(filtered, cur[targetIdx+1:]...)
	s.State.escalationPolicies[tenantID] = filtered
	seal := s.State.appendAuditLocked(tenantID, caller, "oncall.escalation_policy_deleted", "openmsp://escalation_policy/"+polID, nil)
	return connect.NewResponse(&v1.DeleteEscalationPolicyResponse{AuditSeal: seal}), nil
}

func (s *ControlPlaneServer) teamBelongsToTenant(ctx context.Context, sess postgres.SessionContext, tenantID, targetTeamID string) bool {
	if tenantID == "" || targetTeamID == "" {
		return false
	}
	if s.State.PGStore != nil {
		resolved := s.State.ResolveTeamIDContext(ctx, sess, tenantID, targetTeamID)
		return resolved != "" && resolved == targetTeamID
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	for _, tm := range s.State.teams[tenantID] {
		if tm.Id == targetTeamID {
			return true
		}
	}
	return false
}

func (s *ControlPlaneServer) resolveStepResponderInternal(
	ctx context.Context,
	sess postgres.SessionContext,
	tenantID string,
	teamID string,
	step *v1.EscalationStep,
	at time.Time,
) string {
	if step == nil {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(step.TargetKind)) {
	case "subject":
		if strings.TrimSpace(step.TargetId) != "" {
			return id.CanonicalOrV5("actor", strings.TrimSpace(step.TargetId))
		}
	case "schedule":
		var schedules []*v1.OnCallSchedule
		var overrides []*v1.OnCallOverride
		if s.State.PGStore != nil {
			schedules, _ = s.State.PGStore.ListOnCallSchedules(ctx, sess, tenantID, "")
			overrides, _ = s.State.PGStore.ListOnCallOverrides(ctx, sess, tenantID, step.TargetId)
		} else {
			s.State.mu.RLock()
			for _, sc := range s.State.oncallSchedules[tenantID] {
				schedules = append(schedules, proto.Clone(sc).(*v1.OnCallSchedule))
			}
			for _, ov := range s.State.oncallOverrides[tenantID] {
				overrides = append(overrides, proto.Clone(ov).(*v1.OnCallOverride))
			}
			s.State.mu.RUnlock()
		}
		for _, sc := range schedules {
			if (step.TargetId != "" && sc.Id == step.TargetId) || (step.TargetId == "" && sc.TeamId == teamID) {
				resolved := computeResolvedOnCall(sc, overrides, at)
				if resolved.PrimaryResponderPseudonymId != "" {
					return resolved.PrimaryResponderPseudonymId
				}
			}
		}
	case "team_lead":
		targetTeamID := strings.TrimSpace(step.TargetId)
		if targetTeamID == "" {
			targetTeamID = teamID
		}
		// M5-P1-08: Strictly verify `targetTeamID` belongs to `tenantID` before querying SpiceDB `team#lead`!
		if targetTeamID == "" || !s.teamBelongsToTenant(ctx, sess, tenantID, targetTeamID) {
			return ""
		}
		if s.State.Authz != nil {
			if leads, lErr := s.State.Authz.LookupRelationSubjects(ctx, authz.TypeTeam, targetTeamID, "lead", authz.TypeUser); lErr == nil && len(leads) > 0 {
				return leads[0]
			}
		}
		var schedules []*v1.OnCallSchedule
		var overrides []*v1.OnCallOverride
		if s.State.PGStore != nil {
			schedules, _ = s.State.PGStore.ListOnCallSchedules(ctx, sess, tenantID, targetTeamID)
			overrides, _ = s.State.PGStore.ListOnCallOverrides(ctx, sess, tenantID, "")
		} else {
			s.State.mu.RLock()
			for _, sc := range s.State.oncallSchedules[tenantID] {
				if sc.TeamId == targetTeamID {
					schedules = append(schedules, proto.Clone(sc).(*v1.OnCallSchedule))
				}
			}
			for _, ov := range s.State.oncallOverrides[tenantID] {
				overrides = append(overrides, proto.Clone(ov).(*v1.OnCallOverride))
			}
			s.State.mu.RUnlock()
		}
		for _, sc := range schedules {
			resolved := computeResolvedOnCall(sc, overrides, at)
			if resolved.SecondaryResponderPseudonymId != "" {
				return resolved.SecondaryResponderPseudonymId
			}
			if resolved.PrimaryResponderPseudonymId != "" {
				return resolved.PrimaryResponderPseudonymId
			}
		}
	}
	return ""
}

func selectMatchingEscalationPolicies(policies []*v1.EscalationPolicy, assignedTeamID string) []*v1.EscalationPolicy {
	if strings.TrimSpace(assignedTeamID) == "" {
		return policies
	}
	var teamMatched []*v1.EscalationPolicy
	for _, p := range policies {
		if p != nil && p.ArchivedAt == nil && p.TeamId == assignedTeamID {
			teamMatched = append(teamMatched, p)
		}
	}
	if len(teamMatched) > 0 {
		return teamMatched
	}
	return nil
}

func cloneEscalationSteps(steps []*v1.EscalationStep) []*v1.EscalationStep {
	if len(steps) == 0 {
		return nil
	}
	out := make([]*v1.EscalationStep, 0, len(steps))
	for _, st := range steps {
		if st != nil {
			out = append(out, proto.Clone(st).(*v1.EscalationStep))
		}
	}
	return out
}

func (s *ControlPlaneServer) triggerIncidentPageInternal(
	ctx context.Context,
	caller CallerPrincipal,
	tenantID string,
	pol *v1.EscalationPolicy,
	workItemID string,
	alarmID string,
	visibility v1.VisibilityTier,
	summary string,
	triggerReason string,
) (*v1.IncidentPage, *v1.AuditSeal, error) {
	if pol == nil {
		return nil, nil, errors.New("escalation policy is required")
	}
	if pol.ArchivedAt != nil {
		return nil, nil, postgres.ErrPolicyArchived
	}
	now := time.Now().UTC()
	if visibility == v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		visibility = v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
	}
	var sess postgres.SessionContext
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		sess = postgres.SessionContext{
			ScopeMode:           "system_projector",
			ActorRole:           caller.Role,
			ProviderID:          provID,
			ActorPseudonymID:    caller.SubjectID,
			AuthorizedTenantIDs: []string{tenantID},
			WriteTenantID:       tenantID,
		}
	}

	var firstStep *v1.EscalationStep
	firstStepNum := int32(1)
	if len(pol.Steps) > 0 {
		firstStep = pol.Steps[0]
		if firstStep.StepNumber > 0 {
			firstStepNum = firstStep.StepNumber
		}
	}
	responderID := s.resolveStepResponderInternal(ctx, sess, tenantID, pol.TeamId, firstStep, now)

	pageID := id.NewV7()
	wfID := temporal.OnCallEscalationWorkflowID(tenantID, pageID)
	cleanSummary := strings.TrimSpace(summary)
	if cleanSummary == "" {
		cleanSummary = "High-priority OpenMSP operational page"
	}
	cleanReason := strings.TrimSpace(triggerReason)
	if cleanReason == "" {
		cleanReason = "manual_trigger"
	}

	pinnedPolicyVer := pol.Version
	if pinnedPolicyVer <= 0 {
		pinnedPolicyVer = 1
	}

	page := &v1.IncidentPage{
		Id:                          pageID,
		TenantId:                    tenantID,
		WorkItemId:                  strings.TrimSpace(workItemID),
		AlarmId:                     strings.TrimSpace(alarmID),
		EscalationPolicyId:          pol.Id,
		TeamId:                      pol.TeamId,
		Status:                      "TRIGGERED",
		CurrentStep:                 firstStepNum,
		CurrentCycle:                0,
		PinnedPolicyVersion:         pinnedPolicyVer,
		CurrentResponderPseudonymId: responderID,
		TemporalWorkflowId:          wfID,
		Summary:                     cleanSummary,
		TriggerReason:               cleanReason,
		Visibility:                  visibility,
		TriggeredAt:                 timestamppb.New(now),
		UpdatedAt:                   timestamppb.New(now),
	}

	initialOpID := buildOnCallOperationID(page.Id, 0, firstStepNum, false)
	initialNotif, err := s.notificationForPage(ctx, sess, page, "triggered", initialOpID, now)
	if err != nil {
		return nil, nil, err
	}
	page.DeliveryStatus = "SKIPPED"
	if initialNotif != nil {
		page.DeliveryStatus = "SAVED_QUEUED"
	}
	wfEnv := onCallDispatch(page, pol)
	walBytes, err := json.Marshal(wfEnv)
	if err != nil {
		return nil, nil, err
	}

	auditPayload := map[string]any{
		"policy_id":             pol.Id,
		"pinned_policy_version": pinnedPolicyVer,
		"team_id":               pol.TeamId,
		"work_item_id":          page.WorkItemId,
		"responder":             page.CurrentResponderPseudonymId,
		"step":                  page.CurrentStep,
		"cycle":                 page.CurrentCycle,
		"reason":                page.TriggerReason,
		"visibility":            page.Visibility.String(),
	}

	var seal *v1.AuditSeal
	if s.State.PGStore != nil {
		auditIn := s.State.BuildAuditInput(tenantID, caller, "oncall.page_triggered", "openmsp://incident_page/"+page.Id, auditPayload)
		stored, deduped, sealedEntry, uErr := s.State.PGStore.TriggerIncidentPageAtomicWithNotification(ctx, sess, page, walBytes, initialNotif, &auditIn)
		if uErr != nil {
			return nil, nil, uErr
		}
		if deduped {
			return stored, nil, nil
		}
		page = stored
		if sealedEntry != nil {
			seal = auditEntryToProto(*sealedEntry)
		}
	} else {
		s.State.mu.Lock()
		if page.WorkItemId != "" {
			for _, ep := range s.State.incidentPages[tenantID] {
				if ep.WorkItemId == page.WorkItemId && ep.EscalationPolicyId == pol.Id && (ep.Status == "TRIGGERED" || ep.Status == "ACKNOWLEDGED") {
					clonedExisting := proto.Clone(ep).(*v1.IncidentPage)
					s.State.mu.Unlock()
					return clonedExisting, nil, nil
				}
			}
		}
		s.State.incidentPages[tenantID] = append([]*v1.IncidentPage{proto.Clone(page).(*v1.IncidentPage)}, s.State.incidentPages[tenantID]...)
		if s.State.incidentPagePinnedSteps == nil {
			s.State.incidentPagePinnedSteps = make(map[string][]*v1.EscalationStep)
		}
		s.State.incidentPagePinnedSteps[page.Id] = cloneEscalationSteps(pol.Steps)
		s.State.setPageNotificationLocked(s.State.pageLocked(tenantID, page.Id), initialOpID, initialNotif)
		seal = s.State.appendAuditLocked(tenantID, caller, "oncall.page_triggered", "openmsp://incident_page/"+page.Id, auditPayload)
		s.State.mu.Unlock()
	}

	if s.State.PGStore == nil && s.State.Temporal != nil {
		_ = s.State.Temporal.DispatchNow(ctx, wfEnv)
	}

	if initialNotif != nil && s.State.PGStore == nil {
		page, err = s.deliverPageOperation(ctx, page, initialOpID)
		if err != nil {
			return nil, nil, err
		}
	}
	return page, seal, nil
}

func (s *ControlPlaneServer) TriggerIncidentPage(ctx context.Context, req *connect.Request[v1.TriggerIncidentPageRequest]) (*connect.Response[v1.TriggerIncidentPageResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	polID := strings.TrimSpace(req.Msg.EscalationPolicyId)
	if tenantID == "" || !id.IsUUID(polID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid tenant_id and escalation_policy_id are required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}

	workItemID := strings.TrimSpace(req.Msg.WorkItemId)
	alarmID := strings.TrimSpace(req.Msg.AlarmId)
	pageVisibility := v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL

	var pol *v1.EscalationPolicy
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, "", false)
		if sErr != nil {
			return nil, sErr
		}
		if workItemID != "" {
			if !id.IsUUID(workItemID) {
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("work_item_id must be a canonical UUID"))
			}
			wi, gErr := s.State.PGStore.GetWorkItem(ctx, sess, tenantID, workItemID)
			if gErr != nil || wi == nil || !s.State.CanCallerViewWorkItem(ctx, caller, wi) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found in tenant"))
			}
			pageVisibility = wi.Visibility
		}
		if alarmID != "" {
			if !id.IsUUID(alarmID) {
				return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("alarm_id must be a canonical UUID"))
			}
			if al, aErr := s.State.PGStore.GetAlarm(ctx, sess, tenantID, alarmID); aErr != nil || al == nil {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("alarm not found in tenant"))
			}
		}
		fetched, pErr := s.State.PGStore.GetEscalationPolicy(ctx, sess, tenantID, polID)
		if pErr != nil {
			if errors.Is(pErr, pgx.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("escalation policy not found"))
			}
			return nil, mapStoreErrorToConnect(pErr)
		}
		pol = fetched
	} else {
		s.State.mu.RLock()
		if workItemID != "" {
			wi := s.findWorkItemLocked(tenantID, workItemID)
			if wi == nil || !CanViewVisibility(caller, wi.Visibility) {
				s.State.mu.RUnlock()
				return nil, connect.NewError(connect.CodeNotFound, errors.New("work item not found in tenant"))
			}
			workItemID = wi.Id
			pageVisibility = wi.Visibility
		}
		if alarmID != "" {
			al, ok := s.State.alarms[alarmID]
			if !ok || al == nil || al.TenantId != tenantID {
				s.State.mu.RUnlock()
				return nil, connect.NewError(connect.CodeNotFound, errors.New("alarm not found in tenant"))
			}
		}
		for _, p := range s.State.escalationPolicies[tenantID] {
			if p != nil && p.Id == polID {
				pol = proto.Clone(p).(*v1.EscalationPolicy)
				break
			}
		}
		s.State.mu.RUnlock()
	}
	if pol == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("escalation policy not found"))
	}
	if pol.ArchivedAt != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, postgres.ErrPolicyArchived)
	}

	// B01 + W27: Enforce durable command idempotency even when `work_item_id == ""` (manual page double-click!).
	resp, err := runIdempotent(ctx, s.State, caller, tenantID, "TriggerIncidentPage", req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.TriggerIncidentPageResponse, error) {
		page, seal, tErr := s.triggerIncidentPageInternal(
			ctx,
			caller,
			tenantID,
			pol,
			workItemID,
			alarmID,
			pageVisibility,
			req.Msg.Summary,
			firstNonEmptyString(req.Msg.TriggerReason, "manual_trigger"),
		)
		if tErr != nil {
			return nil, mapStoreErrorToConnect(tErr)
		}
		return &v1.TriggerIncidentPageResponse{Page: page, AuditSeal: seal}, nil
	})
	if err != nil || s.State.PGStore == nil {
		return resp, err
	}
	page := resp.Msg.Page
	if page.DeliveryStatus == "SAVED_QUEUED" {
		// The command and outbox are committed before contacting the receiver.
		op := buildOnCallOperationID(page.Id, page.CurrentCycle, page.CurrentStep, false)
		snapshot, err := s.State.PGStore.GetIncidentPageWithSnapshot(ctx, s.State.pagingSession(page.TenantId), page.TenantId, page.Id)
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, err)
		}
		page = snapshot.Page
		if snapshot.LastOperationID == op && page.DeliveryStatus == "SAVED_QUEUED" {
			page, err = s.deliverPageOperation(ctx, page, op)
		}
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, err)
		}
		resp.Msg.Page = page
	}
	return resp, nil
}

func (s *ControlPlaneServer) AcknowledgeIncidentPage(ctx context.Context, req *connect.Request[v1.AcknowledgeIncidentPageRequest]) (*connect.Response[v1.AcknowledgeIncidentPageResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	pageID := strings.TrimSpace(req.Msg.PageId)
	if tenantID == "" || !id.IsUUID(pageID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid tenant_id and page_id are required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}

	return runIdempotent(ctx, s.State, caller, tenantID, "AcknowledgeIncidentPage", req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.AcknowledgeIncidentPageResponse, error) {
		note := strings.TrimSpace(req.Msg.Note)
		action := "oncall.page_acknowledged"
		targetStatus := "ACKNOWLEDGED"
		if req.Msg.Resolve {
			action = "oncall.page_resolved"
			targetStatus = "RESOLVED"
		}

		buildAckEnvelope := func(wfID string) temporal.WALDispatchEnvelope {
			return temporal.WALDispatchEnvelope{
				DispatchKind: "signal_oncall_ack",
				TenantID:     tenantID,
				WorkflowID:   wfID,
				SignalName:   temporal.SignalOnCallAck,
				OnCallAckSignal: &temporal.OnCallAckSignalPayload{
					TenantID:            tenantID,
					PageID:              pageID,
					AcknowledgedBySubID: caller.SubjectID,
					Resolved:            req.Msg.Resolve,
					Note:                note,
				},
			}
		}

		now := timestamppb.Now()
		var updated *v1.IncidentPage
		var seal *v1.AuditSeal
		var sess postgres.SessionContext

		if s.State.PGStore != nil {
			var sErr error
			sess, sErr = s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, tenantID, true)
			if sErr != nil {
				return nil, sErr
			}
			// W32: If the page is ALREADY RESOLVED, return it cleanly WITHOUT emitting a misleading
			// active-ack Temporal signal or paging webhook!
			cur, gErr := s.State.PGStore.GetIncidentPage(ctx, sess, tenantID, pageID)
			if gErr != nil {
				if errors.Is(gErr, pgx.ErrNoRows) {
					return nil, connect.NewError(connect.CodeNotFound, errors.New("incident page not found"))
				}
				return nil, mapStoreErrorToConnect(gErr)
			}
			if !CanViewVisibility(caller, cur.Visibility) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("incident page not found"))
			}
			if cur.Status == "RESOLVED" || (!req.Msg.Resolve && cur.Status == "ACKNOWLEDGED") {
				return &v1.AcknowledgeIncidentPageResponse{Page: cur}, nil
			}

			auditIn := s.State.BuildAuditInput(tenantID, caller, action, "openmsp://incident_page/"+pageID, map[string]any{
				"status": targetStatus,
				"note":   note,
			})
			var sealedEntry *audit.Entry
			var uErr error
			updated, sealedEntry, uErr = s.State.PGStore.AcknowledgeIncidentPageAtomic(
				ctx,
				sess,
				tenantID,
				pageID,
				caller.SubjectID,
				req.Msg.Resolve,
				caller.IsMSP(),
				func(wfID string) []byte {
					b, _ := json.Marshal(buildAckEnvelope(wfID))
					return b
				},
				&auditIn,
			)
			if uErr != nil {
				if errors.Is(uErr, pgx.ErrNoRows) {
					return nil, connect.NewError(connect.CodeNotFound, errors.New("incident page not found"))
				}
				return nil, mapStoreErrorToConnect(uErr)
			}
			if sealedEntry != nil {
				seal = auditEntryToProto(*sealedEntry)
			}
		} else {
			s.State.mu.Lock()
			var alreadyResolved *v1.IncidentPage
			for _, pg := range s.State.incidentPages[tenantID] {
				if pg.Id == pageID {
					if !CanViewVisibility(caller, pg.Visibility) {
						break
					}
					// W32: Already RESOLVED -> return unchanged without emitting active-ack signal!
					if pg.Status == "RESOLVED" || (!req.Msg.Resolve && pg.Status == "ACKNOWLEDGED") {
						alreadyResolved = proto.Clone(pg).(*v1.IncidentPage)
						break
					}
					if pg.AcknowledgedAt == nil {
						pg.AcknowledgedAt = now
						pg.AcknowledgedByPseudonymId = caller.SubjectID
					}
					if req.Msg.Resolve {
						pg.Status = "RESOLVED"
						pg.ResolvedAt = now
					} else {
						pg.Status = "ACKNOWLEDGED"
					}
					s.State.setPageNotificationLocked(pg, "", nil)
					pg.UpdatedAt = now
					updated = proto.Clone(pg).(*v1.IncidentPage)
					break
				}
			}
			if alreadyResolved != nil {
				s.State.mu.Unlock()
				return &v1.AcknowledgeIncidentPageResponse{Page: alreadyResolved}, nil
			}
			if updated == nil {
				s.State.mu.Unlock()
				return nil, connect.NewError(connect.CodeNotFound, errors.New("incident page not found"))
			}
			seal = s.State.appendAuditLocked(tenantID, caller, action, "openmsp://incident_page/"+updated.Id, map[string]any{
				"status": updated.Status,
				"note":   note,
			})
			s.State.mu.Unlock()
		}

		if s.State.PGStore == nil && s.State.Temporal != nil && updated.TemporalWorkflowId != "" {
			_ = s.State.Temporal.DispatchNow(ctx, buildAckEnvelope(updated.TemporalWorkflowId))
		}

		if updated.Status == targetStatus {
			if err := s.queuePageStatus(ctx, sess, updated); err != nil {
				return nil, err
			}
		}
		return &v1.AcknowledgeIncidentPageResponse{Page: updated, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListIncidentPages(ctx context.Context, req *connect.Request[v1.ListIncidentPagesRequest]) (*connect.Response[v1.ListIncidentPagesResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false); err != nil {
		return nil, err
	}
	statusFilter := strings.ToUpper(strings.TrimSpace(req.Msg.StatusFilter))
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		list, lErr := s.State.PGStore.ListIncidentPages(ctx, sess, tenantID, statusFilter)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
		filtered := make([]*v1.IncidentPage, 0, len(list))
		for _, pg := range list {
			if CanViewVisibility(caller, pg.Visibility) {
				filtered = append(filtered, pg)
			}
		}
		return connect.NewResponse(&v1.ListIncidentPagesResponse{Pages: filtered}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	var out []*v1.IncidentPage
	for _, pg := range s.State.incidentPages[tenantID] {
		if !CanViewVisibility(caller, pg.Visibility) {
			continue
		}
		if statusFilter != "" && strings.ToUpper(pg.Status) != statusFilter {
			continue
		}
		out = append(out, proto.Clone(pg).(*v1.IncidentPage))
	}
	return connect.NewResponse(&v1.ListIncidentPagesResponse{Pages: out}), nil
}

func selectPinnedStep(steps []*v1.EscalationStep, stepNum int32) *v1.EscalationStep {
	for _, st := range steps {
		if st != nil && st.StepNumber == stepNum {
			return st
		}
	}
	return nil
}

func (s *State) pageSnapshot(ctx context.Context, sess postgres.SessionContext, tenant, pageID string) (*postgres.IncidentPageWithSnapshot, error) {
	if s.PGStore != nil {
		return s.PGStore.GetIncidentPageWithSnapshot(ctx, sess, tenant, pageID)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	page := s.pageLocked(tenant, pageID)
	if page == nil {
		return nil, pgx.ErrNoRows
	}
	return &postgres.IncidentPageWithSnapshot{
		Page:            proto.Clone(page).(*v1.IncidentPage),
		PinnedSteps:     cloneEscalationSteps(s.incidentPagePinnedSteps[pageID]),
		LastOperationID: s.incidentPageLastOpID[pageID],
	}, nil
}

func (s *State) advancePage(ctx context.Context, sess postgres.SessionContext, in postgres.AdvanceIncidentPageStepInput, caller CallerPrincipal, action string, payload map[string]any) (postgres.AdvanceIncidentPageStepResult, error) {
	target := "openmsp://incident_page/" + in.PageID
	if s.PGStore != nil {
		audit := s.BuildAuditInput(in.TenantID, caller, action, target, payload)
		in.AuditIn = &audit
		result, err := s.PGStore.AdvanceIncidentPageStepCAS(ctx, sess, in)
		if err != nil {
			return postgres.AdvanceIncidentPageStepResult{}, err
		}
		return *result, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	page := s.pageLocked(in.TenantID, in.PageID)
	if page == nil {
		return postgres.AdvanceIncidentPageStepResult{}, pgx.ErrNoRows
	}
	res, err := in.Classify(page, s.incidentPageLastOpID[in.PageID])
	if err == nil && !res.AlreadyTerminal && !res.Duplicate {
		if in.Exhausted {
			page.Status = "EXHAUSTED"
		}
		page.CurrentCycle, page.CurrentStep = in.CycleIndex, in.NextStep
		page.CurrentResponderPseudonymId = in.NextResponderID
		page.UpdatedAt = timestamppb.Now()
		s.setPageNotificationLocked(page, in.OperationID, in.Notification)
		s.appendAuditLocked(in.TenantID, caller, action, target, payload)
	}
	res.Page = proto.Clone(page).(*v1.IncidentPage)
	return res, err
}

func (s *ControlPlaneServer) handleInternalAdvanceOnCallStep(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeTMFError(w, http.StatusMethodNotAllowed, "405", "method not allowed")
		return
	}
	var req struct {
		TenantID            string `json:"tenant_id"`
		PageID              string `json:"page_id"`
		StepNumber          int32  `json:"step_number"`
		CycleIndex          int32  `json:"cycle_index"`
		OperationID         string `json:"operation_id"`
		Exhausted           bool   `json:"exhausted"`
		PinnedPolicyVersion int64  `json:"pinned_policy_version"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<18)).Decode(&req); err != nil {
		writeTMFError(w, http.StatusBadRequest, "400", "invalid JSON request")
		return
	}
	caller, tenant, code, authErr := s.authenticateInternalWorker(r, req.TenantID)
	if authErr != nil {
		writeTMFError(w, code, fmt.Sprint(code), authErr.Error())
		return
	}
	if !id.IsUUID(req.PageID) || req.CycleIndex < 0 || req.StepNumber <= 0 {
		writeTMFError(w, http.StatusBadRequest, "400", "invalid page, cycle or step")
		return
	}
	ctx := r.Context()
	sess := s.State.pagingSession(tenant)
	sess.ActorRole, sess.ActorPseudonymID = caller.Role, caller.SubjectID
	snap, err := s.State.pageSnapshot(ctx, sess, tenant, req.PageID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeTMFError(w, http.StatusNotFound, "404", "incident page not found")
		return
	}
	if err != nil {
		writeTMFError(w, http.StatusServiceUnavailable, "503", "cannot load page")
		return
	}
	page := snap.Page
	op := buildOnCallOperationID(page.Id, req.CycleIndex, req.StepNumber, req.Exhausted)
	step := selectPinnedStep(snap.PinnedSteps, req.StepNumber)
	if req.OperationID != op || req.PinnedPolicyVersion != page.PinnedPolicyVersion || step == nil {
		writeTMFError(w, http.StatusConflict, "409", "operation does not match the pinned escalation policy")
		return
	}
	in := postgres.AdvanceIncidentPageStepInput{
		TenantID: tenant, PageID: page.Id, CycleIndex: req.CycleIndex,
		NextStep: req.StepNumber, OperationID: op, Exhausted: req.Exhausted,
	}
	// Replays use the persisted receiver, responder and event. A roster or
	// policy edit cannot retarget an already queued operation.
	result, err := in.Classify(page, snap.LastOperationID)
	if err == nil && !result.Duplicate && !result.AlreadyTerminal {
		at := time.Now().UTC()
		preview := proto.Clone(page).(*v1.IncidentPage)
		preview.CurrentCycle, preview.CurrentStep = req.CycleIndex, req.StepNumber
		event := "escalated"
		if req.Exhausted {
			event, preview.Status = "exhausted", "EXHAUSTED"
		} else {
			preview.CurrentResponderPseudonymId = s.resolveStepResponderInternal(ctx, sess, tenant, page.TeamId, step, at)
		}
		in.NextResponderID = preview.CurrentResponderPseudonymId
		in.Notification, err = s.notificationForPage(ctx, sess, preview, event, op, at)
		if err == nil {
			result, err = s.State.advancePage(ctx, sess, in, caller, "oncall.page_"+event, map[string]any{
				"status": preview.Status, "step": req.StepNumber, "responder": in.NextResponderID,
				"cycle": req.CycleIndex, "operation_id": op,
			})
		}
	}
	if errors.Is(err, postgres.ErrStaleEscalationStep) || errors.Is(err, postgres.ErrVersionConflict) {
		writeTMFError(w, http.StatusConflict, "409", "stale page transition")
		return
	}
	if err != nil {
		writeTMFError(w, http.StatusServiceUnavailable, "503", "unable to persist escalation")
		return
	}
	page = result.Page
	if page.Status != "ACKNOWLEDGED" && page.Status != "RESOLVED" && page.DeliveryStatus != "SKIPPED" {
		page, err = s.deliverPageOperation(ctx, page, op)
		if err != nil {
			writeTMFError(w, http.StatusServiceUnavailable, "503", "unable to confirm delivery")
			return
		}
	}
	stopped := page.Status == "ACKNOWLEDGED" || page.Status == "RESOLVED"
	if !stopped && (page.CurrentCycle != req.CycleIndex || page.CurrentStep != req.StepNumber || (page.Status == "EXHAUSTED") != req.Exhausted) {
		writeTMFError(w, http.StatusConflict, "409", "page advanced during dispatch")
		return
	}
	pending := !stopped && page.DeliveryStatus != "DELIVERED" && page.DeliveryStatus != "SKIPPED"
	httpStatus := http.StatusOK
	if pending {
		httpStatus = http.StatusServiceUnavailable
	}
	writeTMFJSON(w, httpStatus, map[string]any{
		"operation_id": op, "status": page.Status, "delivery_status": page.DeliveryStatus,
		"delivery_failed": pending, "current_step": page.CurrentStep, "current_cycle": page.CurrentCycle,
		"already_terminal": stopped || (result.AlreadyTerminal && !pending),
		"duplicate":        result.Duplicate, "deduplicated": result.Duplicate,
	})
}

func (s *ControlPlaneServer) autoResolveOnCallForTarget(
	ctx context.Context,
	caller CallerPrincipal,
	tenantID string,
	workItemID string,
	alarmID string,
	reason string,
) error {
	if s == nil || s.State == nil || tenantID == "" || (strings.TrimSpace(workItemID) == "" && strings.TrimSpace(alarmID) == "") {
		return nil
	}
	buildSigEnv := func(pageID, wfID string) temporal.WALDispatchEnvelope {
		return temporal.WALDispatchEnvelope{
			DispatchKind: "signal_oncall_ack",
			TenantID:     tenantID,
			WorkflowID:   wfID,
			SignalName:   temporal.SignalOnCallAck,
			OnCallAckSignal: &temporal.OnCallAckSignalPayload{
				TenantID:            tenantID,
				PageID:              pageID,
				AcknowledgedBySubID: caller.SubjectID,
				Resolved:            true,
				Note:                reason,
			},
		}
	}

	var resolvedPages []*v1.IncidentPage
	var sess postgres.SessionContext
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		sess = postgres.SessionContext{
			ScopeMode:           "system_projector",
			ActorRole:           caller.Role,
			ProviderID:          provID,
			ActorPseudonymID:    caller.SubjectID,
			AuthorizedTenantIDs: []string{tenantID},
			WriteTenantID:       tenantID,
		}
		var err error
		resolvedPages, err = s.State.PGStore.AutoResolveIncidentPagesForTarget(
			ctx,
			sess,
			tenantID,
			workItemID,
			alarmID,
			caller.SubjectID,
			func(pageID, wfID string) []byte {
				b, _ := json.Marshal(buildSigEnv(pageID, wfID))
				return b
			},
		)
		if err != nil {
			return err
		}
	} else {
		now := timestamppb.Now()
		s.State.mu.Lock()
		for _, pg := range s.State.incidentPages[tenantID] {
			if pg.Status != "TRIGGERED" && pg.Status != "ACKNOWLEDGED" && pg.Status != "EXHAUSTED" {
				continue
			}
			matched := (workItemID != "" && pg.WorkItemId == workItemID) || (alarmID != "" && pg.AlarmId == alarmID)
			if !matched {
				continue
			}
			if pg.AcknowledgedAt == nil {
				pg.AcknowledgedAt = now
				pg.AcknowledgedByPseudonymId = caller.SubjectID
			}
			pg.Status = "RESOLVED"
			s.State.setPageNotificationLocked(pg, "", nil)
			pg.ResolvedAt = now
			pg.UpdatedAt = now
			resolvedPages = append(resolvedPages, proto.Clone(pg).(*v1.IncidentPage))
		}
		s.State.mu.Unlock()
	}

	for _, pg := range resolvedPages {
		if s.State.PGStore == nil && s.State.Temporal != nil && pg.TemporalWorkflowId != "" {
			_ = s.State.Temporal.DispatchNow(ctx, buildSigEnv(pg.Id, pg.TemporalWorkflowId))
		}
		if err := s.queuePageStatus(ctx, sess, pg); err != nil {
			return err
		}
	}
	return nil
}

// Auto-trigger hooks for P1/P2 Trouble Tickets (create, priority promotion, team reassignment `B25`),
// critical Alarms, and SLA Warnings.
func (s *ControlPlaneServer) autoTriggerOnCallForWorkItem(ctx context.Context, caller CallerPrincipal, wi *v1.WorkItem) {
	if wi == nil || wi.Kind != v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET || wi.Priority <= 0 || isTerminalWorkItemState(wi.LifecycleState) {
		return
	}
	if strings.TrimSpace(caller.SubjectID) == "" {
		caller = CallerPrincipal{SubjectID: id.DemoActorAgentID, Role: "msp_operator"}
	}
	var policies []*v1.EscalationPolicy
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		sess := postgres.SessionContext{
			ScopeMode:           "system_projector",
			ProviderID:          provID,
			AuthorizedTenantIDs: []string{wi.TenantId},
		}
		policies, _ = s.State.PGStore.ListEscalationPolicies(ctx, sess, wi.TenantId, "")
	} else {
		s.State.mu.RLock()
		for _, p := range s.State.escalationPolicies[wi.TenantId] {
			if p != nil && p.ArchivedAt == nil {
				policies = append(policies, proto.Clone(p).(*v1.EscalationPolicy))
			}
		}
		s.State.mu.RUnlock()
	}
	candidates := selectMatchingEscalationPolicies(policies, wi.AssignedTeamId)
	for _, pol := range candidates {
		if pol == nil || pol.ArchivedAt != nil || pol.AutoTriggerMaxPriority <= 0 || wi.Priority > pol.AutoTriggerMaxPriority {
			continue
		}
		_, _, _ = s.triggerIncidentPageInternal(
			ctx,
			caller,
			wi.TenantId,
			pol,
			wi.Id,
			"",
			wi.Visibility,
			fmt.Sprintf("[P%d %s] %s", wi.Priority, wi.DisplayKey, wi.Title),
			fmt.Sprintf("auto_priority_p%d", wi.Priority),
		)
		break
	}
}

func (s *ControlPlaneServer) autoTriggerOnCallForAlarm(ctx context.Context, caller CallerPrincipal, al *v1.Alarm) {
	if al == nil || al.SuppressedByMaintId != "" || al.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
		return
	}
	if al.PerceivedSeverity != v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL && al.PerceivedSeverity != v1.SeverityLevel_SEVERITY_LEVEL_MAJOR {
		return
	}
	effPrio := int32(1)
	if al.PerceivedSeverity == v1.SeverityLevel_SEVERITY_LEVEL_MAJOR {
		effPrio = 2
	}
	assignedTeamID := ""
	vis := v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
	var policies []*v1.EscalationPolicy
	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		sess := postgres.SessionContext{
			ScopeMode:           "system_projector",
			ProviderID:          provID,
			AuthorizedTenantIDs: []string{al.TenantId},
		}
		if al.WorkItemId != "" {
			if wi, wErr := s.State.PGStore.GetWorkItem(ctx, sess, al.TenantId, al.WorkItemId); wErr == nil && wi != nil {
				assignedTeamID = wi.AssignedTeamId
				vis = wi.Visibility
			}
		}
		policies, _ = s.State.PGStore.ListEscalationPolicies(ctx, sess, al.TenantId, "")
	} else {
		s.State.mu.RLock()
		if al.WorkItemId != "" {
			if wi := s.findWorkItemLocked(al.TenantId, al.WorkItemId); wi != nil {
				assignedTeamID = wi.AssignedTeamId
				vis = wi.Visibility
			}
		}
		for _, p := range s.State.escalationPolicies[al.TenantId] {
			if p != nil && p.ArchivedAt == nil {
				policies = append(policies, proto.Clone(p).(*v1.EscalationPolicy))
			}
		}
		s.State.mu.RUnlock()
	}
	candidates := selectMatchingEscalationPolicies(policies, assignedTeamID)
	if len(candidates) == 0 && assignedTeamID != "" {
		candidates = policies
	}
	for _, pol := range candidates {
		if pol == nil || pol.ArchivedAt != nil || pol.AutoTriggerMaxPriority <= 0 || effPrio > pol.AutoTriggerMaxPriority {
			continue
		}
		_, _, _ = s.triggerIncidentPageInternal(
			ctx,
			caller,
			al.TenantId,
			pol,
			al.WorkItemId,
			al.Id,
			vis,
			fmt.Sprintf("[Alarm %s] %s (%s)", al.PerceivedSeverity.String(), al.SpecificProblem, al.AffectedResourceUri),
			"auto_critical_alarm",
		)
		break
	}
}

func (s *State) autoTriggerOnCallForSLAEvents(ctx context.Context, events []postgres.SLATimerEscalationEvent) {
	if s == nil || len(events) == 0 {
		return
	}
	cp := &ControlPlaneServer{State: s}
	sysCaller := CallerPrincipal{SubjectID: id.DemoActorAgentID, Role: "msp_operator"}
	for _, ev := range events {
		if ev.ThresholdKind != "warned_90" && ev.ThresholdKind != "breached" {
			continue
		}
		assignedTeamID := ""
		vis := v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
		var policies []*v1.EscalationPolicy
		if s.PGStore != nil {
			provID, _ := s.ProviderIDs()
			sess := postgres.SessionContext{
				ScopeMode:           "system_projector",
				ProviderID:          provID,
				AuthorizedTenantIDs: []string{ev.TenantID},
			}
			if ev.WorkItemID != "" {
				if wi, wErr := s.PGStore.GetWorkItem(ctx, sess, ev.TenantID, ev.WorkItemID); wErr == nil && wi != nil {
					assignedTeamID = wi.AssignedTeamId
					vis = wi.Visibility
				}
			}
			policies, _ = s.PGStore.ListEscalationPolicies(ctx, sess, ev.TenantID, "")
		} else {
			s.mu.RLock()
			if ev.WorkItemID != "" {
				if wi, ok := s.workItems[ev.WorkItemID]; ok && wi != nil && wi.TenantId == ev.TenantID {
					assignedTeamID = wi.AssignedTeamId
					vis = wi.Visibility
				}
			}
			for _, p := range s.escalationPolicies[ev.TenantID] {
				if p != nil && p.ArchivedAt == nil {
					policies = append(policies, proto.Clone(p).(*v1.EscalationPolicy))
				}
			}
			s.mu.RUnlock()
		}
		candidates := selectMatchingEscalationPolicies(policies, assignedTeamID)
		if len(candidates) == 0 && assignedTeamID != "" {
			candidates = policies
		}
		for _, pol := range candidates {
			if pol == nil || pol.ArchivedAt != nil || !pol.TriggerOnSlaWarning {
				continue
			}
			_, _, _ = cp.triggerIncidentPageInternal(
				ctx,
				sysCaller,
				ev.TenantID,
				pol,
				ev.WorkItemID,
				"",
				vis,
				fmt.Sprintf("[SLA %s] %s (%s %ds/%ds)", strings.ToUpper(ev.ThresholdKind), ev.DisplayKey, ev.MetricKind, ev.ActiveSecs, ev.TargetSecs),
				"sla_"+ev.ThresholdKind,
			)
			break
		}
	}
}

// ActiveOpenIncidentPagesCount returns the count of non-resolved (`TRIGGERED` or `ACKNOWLEDGED`)
// incident pages across all active tenants for internal `:9090/metrics` Prometheus export.
func (s *State) ActiveOpenIncidentPagesCount(ctx context.Context) int64 {
	if s == nil {
		return 0
	}
	if s.PGStore != nil {
		provID, _ := s.ProviderIDs()
		cnt, err := s.PGStore.CountActiveIncidentPagesGlobal(ctx, postgres.SessionContext{
			ScopeMode:  "system_projector",
			ProviderID: provID,
		})
		if err != nil {
			return 0
		}
		return cnt
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var total int64
	for _, list := range s.incidentPages {
		for _, p := range list {
			if p.Status == "TRIGGERED" || p.Status == "ACKNOWLEDGED" {
				total++
			}
		}
	}
	return total
}

// =============================================================================
// 3. OpenBao-HMAC-Signed `TMF635` Tenant Usage & SLA Breach Metering
// =============================================================================

func formatUsageStatementSignFrame(tenantID, billingPeriod, jcsSHA256 string) []byte {
	cleanJCS := strings.ToLower(strings.TrimSpace(jcsSHA256))
	return []byte(fmt.Sprintf(
		"openmsp.metering.statement.v1|%d:%s|%d:%s|%d:%s",
		len(tenantID), tenantID,
		len(billingPeriod), billingPeriod,
		len(cleanJCS), cleanJCS,
	))
}

func computeUsageStatementJCSDigest(stmt *v1.TenantUsageStatement) (string, error) {
	if stmt == nil {
		return "", errors.New("nil TenantUsageStatement")
	}
	pStart := ""
	if stmt.PeriodStart != nil && stmt.PeriodStart.IsValid() {
		pStart = stmt.PeriodStart.AsTime().UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	pEnd := ""
	if stmt.PeriodEnd != nil && stmt.PeriodEnd.IsValid() {
		pEnd = stmt.PeriodEnd.AsTime().UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	genAt := ""
	if stmt.GeneratedAt != nil && stmt.GeneratedAt.IsValid() {
		genAt = stmt.GeneratedAt.AsTime().UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	rev := stmt.StatementRevision
	if rev <= 0 {
		rev = 1
	}
	canonicalPayload := map[string]any{
		"schema":                             "openmsp.tmf635.usage_statement.v1",
		"id":                                 stmt.Id,
		"statement_revision":                 rev,
		"tenant_id":                          stmt.TenantId,
		"provider_id":                        stmt.ProviderId,
		"billing_period":                     stmt.BillingPeriod,
		"period_start":                       pStart,
		"period_end":                         pEnd,
		"generated_at":                       genAt,
		"active_subject_seats":               stmt.ActiveSubjectSeats,
		"work_items_total":                   stmt.WorkItemsTotal,
		"trouble_tickets_count":              stmt.TroubleTicketsCount,
		"service_orders_count":               stmt.ServiceOrdersCount,
		"changes_count":                      stmt.ChangesCount,
		"problems_count":                     stmt.ProblemsCount,
		"p1_p2_incidents_count":              stmt.P1P2IncidentsCount,
		"sla_evaluated_count":                stmt.SlaEvaluatedCount,
		"sla_met_count":                      stmt.SlaMetCount,
		"sla_breached_count":                 stmt.SlaBreachedCount,
		"sla_compliance_basis_points":        stmt.SlaComplianceBasisPoints,
		"sla_breached_minutes_total":         stmt.SlaBreachedMinutesTotal,
		"agent_executions_total":             stmt.AgentExecutionsTotal,
		"agent_tier0_tier1_count":            stmt.AgentTier0Tier1Count,
		"agent_tier2_tier3_autonomous_count": stmt.AgentTier2Tier3AutonomousCount,
		"llm_prompt_tokens_total":            stmt.LlmPromptTokensTotal,
		"llm_completion_tokens_total":        stmt.LlmCompletionTokensTotal,
		"discovered_sid_resources_count":     stmt.DiscoveredSidResourcesCount,
	}
	jcsBytes, _, err := audit.CanonicalizeJCS(canonicalPayload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(jcsBytes)
	return hex.EncodeToString(sum[:]), nil
}

// resolveUsageBillingWindow enforces `YYYY-MM` unconditionally and locks `[period_start, period_end)`
// to exact UTC calendar-month boundaries (`[YYYY-MM-01T00:00:00Z, nextMonth-01T00:00:00Z)`), preventing
// sub-month / 1-second statement forgery or delimiter injection (`M5-P0-10`).
func resolveUsageBillingWindow(rawPeriod string, optStart, optEnd *timestamppb.Timestamp) (string, time.Time, time.Time, error) {
	period := strings.TrimSpace(rawPeriod)
	if period == "" && optStart != nil && optStart.IsValid() {
		period = optStart.AsTime().UTC().Format("2006-01")
	}
	if period == "" {
		period = time.Now().UTC().Format("2006-01")
	}
	if !billingPeriodPattern.MatchString(period) {
		return "", time.Time{}, time.Time{}, fmt.Errorf("billing_period %q must match YYYY-MM (e.g. 2026-12)", period)
	}
	parsedMonth, err := time.Parse("2006-01", period)
	if err != nil {
		return "", time.Time{}, time.Time{}, err
	}
	start := time.Date(parsedMonth.Year(), parsedMonth.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)

	if optStart != nil || optEnd != nil {
		if optStart == nil || optEnd == nil || !optStart.IsValid() || !optEnd.IsValid() {
			return "", time.Time{}, time.Time{}, errors.New("when custom period_start or period_end is supplied, both must be valid UTC calendar-month boundary timestamps")
		}
		st := optStart.AsTime().UTC().Truncate(time.Second)
		en := optEnd.AsTime().UTC().Truncate(time.Second)
		if !st.Equal(start) || !en.Equal(end) {
			return "", time.Time{}, time.Time{}, fmt.Errorf("period_start (%s) and period_end (%s) must match canonical UTC calendar-month boundaries [%s, %s) for %s",
				st.Format(time.RFC3339), en.Format(time.RFC3339), start.Format(time.RFC3339), end.Format(time.RFC3339), period)
		}
	}
	return period, start, end, nil
}

func (s *State) aggregateMemoryUsageMetricsLocked(tenantID, providerID, billingPeriod string, periodStart, periodEnd time.Time) *v1.TenantUsageStatement {
	stmt := &v1.TenantUsageStatement{
		TenantId:      tenantID,
		ProviderId:    providerID,
		BillingPeriod: billingPeriod,
		PeriodStart:   timestamppb.New(periodStart.UTC()),
		PeriodEnd:     timestamppb.New(periodEnd.UTC()),
	}

	deprovSet := make(map[string]bool)
	for _, rec := range s.scimExternalIds[tenantID] {
		if rec.ResourceKind == "User" && !rec.Active && (rec.UpdatedAt.IsZero() || rec.UpdatedAt.UTC().Before(periodEnd)) {
			deprovSet[rec.InternalEntityID] = true
		}
	}
	for subID, entry := range s.subjects[tenantID] {
		if entry != nil && len(entry.DEK) > 0 && !deprovSet[subID] {
			stmt.ActiveSubjectSeats++
		}
	}

	var totalBreachExcessSecs int64
	for _, wi := range s.workItems {
		if wi == nil || wi.TenantId != tenantID || wi.CreatedAt == nil {
			continue
		}
		created := wi.CreatedAt.AsTime().UTC()
		if created.Before(periodStart) || !created.Before(periodEnd) {
			continue
		}
		stmt.WorkItemsTotal++
		switch wi.Kind {
		case v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET:
			stmt.TroubleTicketsCount++
			if wi.Priority >= 1 && wi.Priority <= 2 {
				stmt.P1P2IncidentsCount++
			}
		case v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER:
			stmt.ServiceOrdersCount++
		case v1.WorkItemKind_WORK_ITEM_KIND_CHANGE:
			stmt.ChangesCount++
		case v1.WorkItemKind_WORK_ITEM_KIND_PROBLEM:
			stmt.ProblemsCount++
		}
		for _, tm := range wi.SlaTimers {
			if tm == nil || (!tm.Breached && tm.CompletedAt == nil) {
				continue
			}
			stmt.SlaEvaluatedCount++
			if tm.Breached {
				stmt.SlaBreachedCount++
				overSecs := int64(tm.AccumulatedActiveSecs) - int64(tm.TargetDurationSecs)
				if overSecs > 0 {
					totalBreachExcessSecs += overSecs
				}
			} else {
				stmt.SlaMetCount++
			}
		}
	}
	stmt.SlaBreachedMinutesTotal = totalBreachExcessSecs / 60

	for _, ex := range s.agentExecs {
		if ex == nil || ex.TenantId != tenantID || ex.CreatedAt == nil {
			continue
		}
		started := ex.CreatedAt.AsTime().UTC()
		if started.Before(periodStart) || !started.Before(periodEnd) {
			continue
		}
		stmt.AgentExecutionsTotal++
		switch ex.EffectiveTier {
		case v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT, v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS:
			stmt.AgentTier2Tier3AutonomousCount++
		default:
			stmt.AgentTier0Tier1Count++
		}
		for _, fr := range s.agentTraces[ex.Id] {
			if fr == nil || fr.TokenizedDetailJson == "" {
				continue
			}
			var meta map[string]any
			if json.Unmarshal([]byte(fr.TokenizedDetailJson), &meta) == nil {
				if pt, ok := meta["prompt_tokens"].(float64); ok && pt > 0 && pt <= 1e18 {
					stmt.LlmPromptTokensTotal += int64(pt)
				}
				if ct, ok := meta["completion_tokens"].(float64); ok && ct > 0 && ct <= 1e18 {
					stmt.LlmCompletionTokensTotal += int64(ct)
				}
			}
		}
	}

	// B24: Count distinct canonical URIs whose temporal presence interval overlaps `[periodStart, periodEnd)`
	// so post-period renames, retirements, or reactivations NEVER mutate historical billing periods!
	seenURIs := make(map[string]bool)
	for _, iv := range s.resourcePresence[tenantID] {
		if iv == nil || strings.TrimSpace(iv.CanonicalURI) == "" {
			continue
		}
		if iv.FirstObservedAt.UTC().Before(periodEnd) && (iv.RetiredAt == nil || !iv.RetiredAt.UTC().Before(periodStart)) {
			seenURIs[iv.CanonicalURI] = true
		}
	}
	stmt.DiscoveredSidResourcesCount = int64(len(seenURIs))

	if stmt.SlaEvaluatedCount > 0 {
		stmt.SlaComplianceBasisPoints = int32((stmt.SlaMetCount * 10000) / stmt.SlaEvaluatedCount)
	} else {
		stmt.SlaComplianceBasisPoints = 10000
	}
	return stmt
}

func (s *ControlPlaneServer) GenerateTenantUsageStatement(ctx context.Context, req *connect.Request[v1.GenerateTenantUsageStatementRequest]) (*connect.Response[v1.GenerateTenantUsageStatementResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	// M5-P0-10: Canonical monthly TMF635 usage statement generation is strictly MSP-only!
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may generate canonical TMF635 tenant usage statements"))
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	provID, _ := s.State.ProviderIDs()
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermAgentExecution, true); err != nil {
		return nil, err
	}
	tMeta, exists, _ := s.State.LookupTenantInternal(ctx, tenantID)
	if !exists || tMeta == nil || tMeta.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}

	billingPeriod, pStart, pEnd, wErr := resolveUsageBillingWindow(req.Msg.BillingPeriod, req.Msg.PeriodStart, req.Msg.PeriodEnd)
	if wErr != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, wErr)
	}

	return runIdempotent(ctx, s.State, caller, tenantID, "GenerateTenantUsageStatement", req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.GenerateTenantUsageStatementResponse, error) {
		genAt := timestamppb.New(time.Now().UTC().Truncate(time.Second))

		if s.State.PGStore != nil {
			readSess := postgres.SessionContext{
				ScopeMode:           "system_projector",
				ActorRole:           caller.Role,
				ProviderID:          provID,
				ActorPseudonymID:    caller.SubjectID,
				AuthorizedTenantIDs: []string{tenantID},
			}
			existingList, lErr := s.State.PGStore.ListTenantUsageStatements(ctx, readSess, tenantID)
			if lErr != nil {
				return nil, connect.NewError(connect.CodeInternal, lErr)
			}
			var latestRev int64
			for _, ex := range existingList {
				if ex != nil && ex.BillingPeriod == billingPeriod && ex.StatementRevision > latestRev {
					latestRev = ex.StatementRevision
				}
			}
			// B24 + W28: Require explicit `allow_new_revision=true` before appending a new revision for an existing billing period.
			if latestRev > 0 && !req.Msg.AllowNewRevision {
				return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("usage statement for %s already exists at revision %d (set allow_new_revision=true to append a new immutable revision)", billingPeriod, latestRev))
			}

			stmt, aErr := s.State.PGStore.AggregateTenantUsageMetrics(ctx, readSess, tenantID, provID, billingPeriod, pStart, pEnd)
			if aErr != nil {
				return nil, connect.NewError(connect.CodeInternal, aErr)
			}
			stmt.Id = id.NewV7()
			stmt.StatementRevision = latestRev + 1
			stmt.GeneratedAt = genAt
			jcsHex, dErr := computeUsageStatementJCSDigest(stmt)
			if dErr != nil {
				return nil, connect.NewError(connect.CodeInternal, dErr)
			}
			sig, sigErr := s.State.KMS.SignAuditFrame(ctx, formatUsageStatementSignFrame(tenantID, billingPeriod, jcsHex))
			if sigErr != nil {
				return nil, connect.NewError(connect.CodeInternal, sigErr)
			}
			stmt.JcsStatementSha256 = jcsHex
			stmt.OpenbaoTransitHmac = sig

			writeSess := postgres.SessionContext{
				ScopeMode:           postgres.MapRoleToScopeMode(caller.Role),
				ActorRole:           caller.Role,
				ProviderID:          provID,
				ActorPseudonymID:    caller.SubjectID,
				AuthorizedTenantIDs: []string{tenantID},
				WriteTenantID:       tenantID,
			}
			stored, reusedExisting, uErr := s.State.PGStore.InsertTenantUsageStatementRevision(ctx, writeSess, stmt, req.Msg.AllowNewRevision)
			if uErr != nil {
				return nil, mapStoreErrorToConnect(uErr)
			}
			if reusedExisting {
				return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("usage statement for %s already exists at revision %d (set allow_new_revision=true to append a new immutable revision)", billingPeriod, stored.StatementRevision))
			}
			seal, audErr := s.State.AppendAuditContext(ctx, writeSess, tenantID, caller, "metering.usage_statement_generated", "openmsp://usage_statement/"+stored.Id, map[string]any{
				"billing_period":       stored.BillingPeriod,
				"statement_revision":   stored.StatementRevision,
				"jcs_statement_sha256": stored.JcsStatementSha256,
				"active_seats":         stored.ActiveSubjectSeats,
				"work_items_total":     stored.WorkItemsTotal,
			})
			if audErr != nil {
				return nil, connect.NewError(connect.CodeInternal, audErr)
			}
			return &v1.GenerateTenantUsageStatementResponse{Statement: stored, AuditSeal: seal}, nil
		}

		s.State.mu.Lock()
		var latestRev int64
		for _, cur := range s.State.usageStatements[tenantID] {
			if cur != nil && cur.BillingPeriod == billingPeriod && cur.StatementRevision > latestRev {
				latestRev = cur.StatementRevision
			}
		}
		if latestRev > 0 && !req.Msg.AllowNewRevision {
			s.State.mu.Unlock()
			return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("usage statement for %s already exists at revision %d (set allow_new_revision=true to append a new immutable revision)", billingPeriod, latestRev))
		}
		stmt := s.State.aggregateMemoryUsageMetricsLocked(tenantID, provID, billingPeriod, pStart, pEnd)
		s.State.mu.Unlock()

		stmt.Id = id.NewV7()
		stmt.StatementRevision = latestRev + 1
		stmt.GeneratedAt = genAt
		jcsHex, dErr := computeUsageStatementJCSDigest(stmt)
		if dErr != nil {
			return nil, connect.NewError(connect.CodeInternal, dErr)
		}
		sig, sigErr := s.State.KMS.SignAuditFrame(ctx, formatUsageStatementSignFrame(tenantID, billingPeriod, jcsHex))
		if sigErr != nil {
			return nil, connect.NewError(connect.CodeInternal, sigErr)
		}
		stmt.JcsStatementSha256 = jcsHex
		stmt.OpenbaoTransitHmac = sig

		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		var curLatest int64
		for _, cur := range s.State.usageStatements[tenantID] {
			if cur != nil && cur.BillingPeriod == billingPeriod && cur.StatementRevision > curLatest {
				curLatest = cur.StatementRevision
			}
		}
		if curLatest > 0 && !req.Msg.AllowNewRevision {
			return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("usage statement for %s already exists at revision %d (set allow_new_revision=true to append a new immutable revision)", billingPeriod, curLatest))
		}
		if curLatest != latestRev {
			return nil, connect.NewError(connect.CodeAborted, errors.New("concurrent usage statement revision conflict; retry"))
		}
		// B24 + W28: Append-only immutable revision — NEVER overwrite prior revisions!
		s.State.usageStatements[tenantID] = append([]*v1.TenantUsageStatement{proto.Clone(stmt).(*v1.TenantUsageStatement)}, s.State.usageStatements[tenantID]...)
		s.State.TriggerWebhookForMemoryDeltaLocked(tenantID, v1.SyncCollection_SYNC_COLLECTION_UNSPECIFIED, 0, stmt)
		seal := s.State.appendAuditLocked(tenantID, caller, "metering.usage_statement_generated", "openmsp://usage_statement/"+stmt.Id, map[string]any{
			"billing_period":       stmt.BillingPeriod,
			"statement_revision":   stmt.StatementRevision,
			"jcs_statement_sha256": stmt.JcsStatementSha256,
			"active_seats":         stmt.ActiveSubjectSeats,
			"work_items_total":     stmt.WorkItemsTotal,
		})
		return &v1.GenerateTenantUsageStatementResponse{Statement: stmt, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) authorizeUsageStatementReadSession(ctx context.Context, caller CallerPrincipal, tenantID string) (postgres.SessionContext, error) {
	if caller.Role == "compliance_auditor" {
		_, exists, _, canMeta, err := s.canInspectAuditTenantContext(ctx, caller, tenantID, "")
		if err != nil {
			return postgres.SessionContext{}, err
		}
		if !exists || !canMeta {
			return postgres.SessionContext{}, connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor is not authorized for tenant"))
		}
		provID, _ := s.State.ProviderIDs()
		return postgres.SessionContext{
			ProviderID:          provID,
			ScopeMode:           "compliance_auditor",
			ActorRole:           caller.Role,
			ActorPseudonymID:    caller.SubjectID,
			AuthorizedTenantIDs: []string{tenantID},
		}, nil
	}
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false); err != nil {
		return postgres.SessionContext{}, err
	}
	if s.State.PGStore != nil {
		return s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
	}
	return postgres.SessionContext{}, nil
}

func sortUsageStatementsNewestFirst(list []*v1.TenantUsageStatement) {
	sort.Slice(list, func(i, j int) bool {
		pi := list[i].GetPeriodStart().AsTime()
		pj := list[j].GetPeriodStart().AsTime()
		if !pi.Equal(pj) {
			return pi.After(pj)
		}
		if list[i].StatementRevision != list[j].StatementRevision {
			return list[i].StatementRevision > list[j].StatementRevision
		}
		gi := list[i].GetGeneratedAt().AsTime()
		gj := list[j].GetGeneratedAt().AsTime()
		if !gi.Equal(gj) {
			return gi.After(gj)
		}
		return list[i].Id > list[j].Id
	})
}

func (s *ControlPlaneServer) ListTenantUsageStatements(ctx context.Context, req *connect.Request[v1.ListTenantUsageStatementsRequest]) (*connect.Response[v1.ListTenantUsageStatementsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if tenantID == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("tenant_id is required"))
	}
	sess, pErr := s.authorizeUsageStatementReadSession(ctx, caller, tenantID)
	if pErr != nil {
		return nil, pErr
	}
	var list []*v1.TenantUsageStatement
	if s.State.PGStore != nil {
		var lErr error
		list, lErr = s.State.PGStore.ListTenantUsageStatements(ctx, sess, tenantID)
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		for _, st := range s.State.usageStatements[tenantID] {
			if st != nil {
				list = append(list, proto.Clone(st).(*v1.TenantUsageStatement))
			}
		}
		s.State.mu.RUnlock()
		sortUsageStatementsNewestFirst(list)
	}
	paged, pageResp, pageErr := paginateSlice(list, req.Msg.Page)
	if pageErr != nil {
		return nil, pageErr
	}
	return connect.NewResponse(&v1.ListTenantUsageStatementsResponse{
		Statements: paged,
		Page:       pageResp,
	}), nil
}

func (s *ControlPlaneServer) verifyUsageStatementRecord(ctx context.Context, target *v1.TenantUsageStatement) (computedJCS string, digestValid bool, sigValid bool, err error) {
	computedJCS, err = computeUsageStatementJCSDigest(target)
	if err != nil {
		return "", false, false, err
	}
	digestValid = strings.EqualFold(computedJCS, strings.TrimSpace(target.JcsStatementSha256))
	if digestValid && s.State.KMS != nil {
		ok, vErr := s.State.KMS.VerifyAuditFrame(
			ctx,
			formatUsageStatementSignFrame(target.TenantId, target.BillingPeriod, target.JcsStatementSha256),
			target.OpenbaoTransitHmac,
		)
		sigValid = vErr == nil && ok
	}
	return computedJCS, digestValid, sigValid, nil
}

func (s *ControlPlaneServer) VerifyUsageStatementSignature(ctx context.Context, req *connect.Request[v1.VerifyUsageStatementSignatureRequest]) (*connect.Response[v1.VerifyUsageStatementSignatureResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	stmtID := strings.TrimSpace(req.Msg.StatementId)
	if tenantID == "" || !id.IsUUID(stmtID) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("valid tenant_id and statement_id are required"))
	}
	sess, pErr := s.authorizeUsageStatementReadSession(ctx, caller, tenantID)
	if pErr != nil {
		return nil, pErr
	}

	var target *v1.TenantUsageStatement
	if s.State.PGStore != nil {
		fetched, gErr := s.State.PGStore.GetTenantUsageStatementByID(ctx, sess, tenantID, stmtID)
		if gErr != nil {
			if errors.Is(gErr, pgx.ErrNoRows) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("usage statement not found"))
			}
			return nil, mapStoreErrorToConnect(gErr)
		}
		target = fetched
	} else {
		s.State.mu.RLock()
		for _, st := range s.State.usageStatements[tenantID] {
			if st != nil && st.Id == stmtID {
				target = proto.Clone(st).(*v1.TenantUsageStatement)
				break
			}
		}
		s.State.mu.RUnlock()
	}
	if target == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("usage statement not found"))
	}

	computedJCS, digestValid, sigValid, dErr := s.verifyUsageStatementRecord(ctx, target)
	if dErr != nil {
		return nil, connect.NewError(connect.CodeInternal, dErr)
	}

	return connect.NewResponse(&v1.VerifyUsageStatementSignatureResponse{
		SignatureValid:    sigValid,
		JcsDigestValid:    digestValid,
		ComputedJcsSha256: computedJCS,
		Statement:         target,
	}), nil
}
