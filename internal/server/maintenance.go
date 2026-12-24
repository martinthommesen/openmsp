package server

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	suppressAlarms = v1.MaintenanceWindowKind_MAINTENANCE_WINDOW_KIND_SUPPRESS_ALARMS
	freezeChanges  = v1.MaintenanceWindowKind_MAINTENANCE_WINDOW_KIND_CHANGE_FREEZE
)

func compareWindow(a, b *v1.MaintenanceWindow) int {
	if d := b.StartsAt.AsTime().Compare(a.StartsAt.AsTime()); d != 0 {
		return d
	}
	return cmp.Compare(a.Id, b.Id)
}

// Both stores order by most recent start and then ID, so overlapping windows
// always attribute a suppressed alarm to the same schedule.
func matchingWindow(windows []*v1.MaintenanceWindow, kind v1.MaintenanceWindowKind, uri string, now time.Time) string {
	for _, w := range windows {
		if w == nil || w.WindowKind != kind || w.CancelledAt != nil || w.StartsAt == nil || w.EndsAt == nil ||
			now.Before(w.StartsAt.AsTime()) || !now.Before(w.EndsAt.AsTime()) {
			continue
		}
		if (kind == freezeChanges && len(w.AffectedSidUris) == 0) || (uri != "" && slices.Contains(w.AffectedSidUris, uri)) {
			return w.Id
		}
	}
	return ""
}

func windowTargets(m *v1.UpsertMaintenanceWindowRequest) ([]string, error) {
	if m.WindowKind != suppressAlarms && m.WindowKind != freezeChanges {
		return nil, errors.New("select alarm suppression or a change freeze")
	}
	if m.TenantWide {
		if m.WindowKind != freezeChanges || len(m.AffectedSidUris) > 0 {
			return nil, errors.New("only a change freeze without individual targets can apply to the whole tenant")
		}
		return nil, nil
	}
	if len(m.AffectedSidUris) == 0 {
		return nil, errors.New("specify at least one affected SID URI")
	}
	targets := make([]string, 0, len(m.AffectedSidUris))
	for _, raw := range m.AffectedSidUris {
		target := strings.TrimSpace(raw)
		parsed, err := url.Parse(target)
		if err != nil || !strings.HasPrefix(target, "sid:") || parsed.Opaque == "" || strings.IndexFunc(target, unicode.IsSpace) >= 0 {
			return nil, errors.New("each affected resource must have a SID URI")
		}
		targets = append(targets, target)
	}
	slices.Sort(targets)
	return slices.Compact(targets), nil
}

type windowChange func(previous *v1.MaintenanceWindow) (*v1.MaintenanceWindow, error)

func scheduleWindow(m *v1.UpsertMaintenanceWindowRequest, tenant, actor string, prev *v1.MaintenanceWindow, now time.Time) (*v1.MaintenanceWindow, error) {
	if prev != nil && !now.Before(prev.StartsAt.AsTime()) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("this window has started, cancel it before scheduling a replacement"))
	}
	if strings.TrimSpace(m.Title) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a window title is required"))
	}
	if m.StartsAt.CheckValid() != nil || m.EndsAt.CheckValid() != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("provide a valid start time and end time"))
	}
	// Normalize to PostgreSQL timestamp precision before checking the interval.
	start, end := m.StartsAt.AsTime().Truncate(time.Microsecond), m.EndsAt.AsTime().Truncate(time.Microsecond)
	if !end.After(start) || !end.After(now) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the end must be after the start and in the future"))
	}
	targets, err := windowTargets(m)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	w := &v1.MaintenanceWindow{
		TenantId: tenant, Title: strings.TrimSpace(m.Title), WindowKind: m.WindowKind, AffectedSidUris: targets,
		StartsAt: timestamppb.New(start), EndsAt: timestamppb.New(end), Version: 1,
	}
	if prev == nil {
		w.Id = id.NewV7()
		w.CreatedByPseudonymId = id.CanonicalOrV5("actor", actor)
	} else {
		w.Id = prev.Id
		w.CreatedByPseudonymId = prev.CreatedByPseudonymId
		w.Version = prev.Version + 1
	}
	return w, nil
}

func (s *ControlPlaneServer) windowEditor(ctx context.Context, header http.Header, tenant, key string) (CallerPrincipal, error) {
	caller, err := s.State.AuthenticateRequest(ctx, header)
	if err != nil {
		return caller, err
	}
	if strings.TrimSpace(key) == "" {
		return caller, connect.NewError(connect.CodeInvalidArgument, errors.New("idempotency_key is required"))
	}
	return caller, s.State.CheckPermissionContext(ctx, caller, tenant, PermManageTenantAdmin, true)
}

func (s *ControlPlaneServer) UpsertMaintenanceWindow(ctx context.Context, req *connect.Request[v1.UpsertMaintenanceWindowRequest]) (*connect.Response[v1.UpsertMaintenanceWindowResponse], error) {
	m := req.Msg
	tenant := s.State.ResolveTenantIDContext(ctx, m.TenantId)
	caller, err := s.windowEditor(ctx, req.Header(), tenant, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	if m.MaintenanceWindowId != nil && !id.IsUUID(m.GetMaintenanceWindowId()) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("provide a valid window ID or omit it for creation"))
	}
	return runIdempotent(ctx, s.State, caller, tenant, openmspv1connect.CatalogServiceUpsertMaintenanceWindowProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UpsertMaintenanceWindowResponse, error) {
		win, seal, err := s.changeMaintenance(ctx, caller, tenant, m.GetMaintenanceWindowId(), m.ExpectedVersion, "maintenance_window.upserted", func(prev *v1.MaintenanceWindow, now time.Time) (*v1.MaintenanceWindow, error) {
			return scheduleWindow(m, tenant, caller.SubjectID, prev, now)
		})
		if err != nil {
			return nil, err
		}
		return &v1.UpsertMaintenanceWindowResponse{MaintenanceWindow: win, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) CancelMaintenanceWindow(ctx context.Context, req *connect.Request[v1.CancelMaintenanceWindowRequest]) (*connect.Response[v1.CancelMaintenanceWindowResponse], error) {
	m := req.Msg
	tenant := s.State.ResolveTenantIDContext(ctx, m.TenantId)
	caller, err := s.windowEditor(ctx, req.Header(), tenant, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	if !id.IsUUID(m.MaintenanceWindowId) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("provide a valid window ID"))
	}
	return runIdempotent(ctx, s.State, caller, tenant, openmspv1connect.CatalogServiceCancelMaintenanceWindowProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.CancelMaintenanceWindowResponse, error) {
		win, seal, err := s.changeMaintenance(ctx, caller, tenant, m.MaintenanceWindowId, m.ExpectedVersion, "maintenance_window.cancelled", func(prev *v1.MaintenanceWindow, now time.Time) (*v1.MaintenanceWindow, error) {
			w := proto.Clone(prev).(*v1.MaintenanceWindow)
			w.CancelledAt = timestamppb.New(now)
			w.Version++
			return w, nil
		})
		if err != nil {
			return nil, err
		}
		return &v1.CancelMaintenanceWindowResponse{MaintenanceWindow: win, AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) changeMaintenance(ctx context.Context, caller CallerPrincipal, tenant, windowID string, version int64, action string, apply func(*v1.MaintenanceWindow, time.Time) (*v1.MaintenanceWindow, error)) (*v1.MaintenanceWindow, *v1.AuditSeal, error) {
	if (windowID == "" && version != 0) || (windowID != "" && version < 1) {
		return nil, nil, connect.NewError(connect.CodeInvalidArgument, errors.New("expected_version is required for changes to an existing window only"))
	}
	change := func(prev *v1.MaintenanceWindow) (*v1.MaintenanceWindow, error) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		if windowID != "" {
			if prev == nil {
				return nil, pgx.ErrNoRows
			}
			if prev.Version != version {
				return nil, postgres.ErrVersionConflict
			}
			if prev.CancelledAt != nil || !now.Before(prev.EndsAt.AsTime()) {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("this window has ended or was cancelled"))
			}
		}
		return apply(prev, now)
	}
	var win *v1.MaintenanceWindow
	var sess postgres.SessionContext
	var err error
	state := s.State
	if db := state.PGStore; db != nil {
		sess, err = state.SessionForCallerContext(ctx, caller, PermManageTenantAdmin, tenant, true)
		if err != nil {
			return nil, nil, err
		}
		win, err = db.ChangeMaintenanceWindow(ctx, sess, tenant, windowID, change)
	} else {
		state.mu.Lock()
		defer state.mu.Unlock()
		win, err = state.changeWindowLocked(tenant, windowID, change)
	}
	if err != nil {
		return nil, nil, mapStoreErrorToConnect(err)
	}
	target := "openmsp://maint/" + win.Id
	details := map[string]any{"version": win.Version, "kind": win.WindowKind.String(), "targets": win.AffectedSidUris, "start": win.StartsAt.AsTime(), "end": win.EndsAt.AsTime()}
	if state.PGStore == nil {
		return proto.Clone(win).(*v1.MaintenanceWindow), state.appendAuditLocked(tenant, caller, action, target, details), nil
	}
	seal, err := state.AppendAuditContext(ctx, sess, tenant, caller, action, target, details)
	return win, seal, err
}

func (s *State) changeWindowLocked(tenant, key string, change windowChange) (*v1.MaintenanceWindow, error) {
	list := s.maintWindows[tenant]
	var prev *v1.MaintenanceWindow
	for _, w := range list {
		if w.Id == key {
			prev = w
			break
		}
	}
	next, err := change(prev)
	if err != nil {
		return nil, err
	}
	for _, w := range list {
		if w != prev && w.CancelledAt == nil && w.Title == next.Title && w.StartsAt.AsTime().Equal(next.StartsAt.AsTime()) {
			return nil, postgres.ErrWindowExists
		}
	}
	list = slices.DeleteFunc(list, func(w *v1.MaintenanceWindow) bool { return w == prev })
	list = append(list, next)
	slices.SortFunc(list, compareWindow)
	s.maintWindows[tenant] = list
	return next, nil
}

func (s *ControlPlaneServer) ListMaintenanceWindows(ctx context.Context, req *connect.Request[v1.ListMaintenanceWindowsRequest]) (*connect.Response[v1.ListMaintenanceWindowsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, ExtractMinZedToken(req.Header())); err != nil {
		return nil, err
	}
	var wins []*v1.MaintenanceWindow
	if s.State.PGStore != nil {
		sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false)
		if sErr != nil {
			return nil, sErr
		}
		var lErr error
		wins, lErr = s.State.PGStore.ListMaintenanceWindows(ctx, sess, tenantID, time.Time{})
		if lErr != nil {
			return nil, connect.NewError(connect.CodeInternal, lErr)
		}
	} else {
		s.State.mu.RLock()
		wins = CloneSlice(s.State.maintWindows[tenantID])
		s.State.mu.RUnlock()
	}
	paged, pageResp, pErr := paginateSlice(wins, req.Msg.Page)
	if pErr != nil {
		return nil, pErr
	}
	return connect.NewResponse(&v1.ListMaintenanceWindowsResponse{Windows: paged, Page: pageResp}), nil
}
