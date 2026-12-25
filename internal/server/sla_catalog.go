package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

func checkSLARevision(key string, version int64, createAllowed bool) error {
	if createAllowed && key == "" && version == 0 {
		return nil
	}
	if !id.IsUUID(key) || version <= 0 {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("supply the saved ID and version for this change"))
	}
	return nil
}

type slaRecord interface {
	proto.Message
	GetId() string
	GetName() string
	GetVersion() int64
}

// Stage the in-memory revision separately until the audit succeeds.
func stageSLARecord[T slaRecord](rows []T, record T) ([]T, error) {
	i := slices.IndexFunc(rows, func(r T) bool { return r.GetId() == record.GetId() })
	if record.GetVersion() != 0 && (i < 0 || rows[i].GetVersion() != record.GetVersion()) {
		return nil, postgres.ErrVersionConflict
	}
	for j, r := range rows {
		if i != j && r.GetName() == record.GetName() {
			return nil, sla.ErrNameTaken
		}
	}
	staged := slices.Clone(rows)
	if i < 0 {
		staged = append(staged, record)
	} else {
		staged[i] = record
	}
	slices.SortFunc(staged, func(a, b T) int { return strings.Compare(a.GetName(), b.GetName()) })
	return staged, nil
}

func removeSLARecord[T slaRecord](rows []T, key string, version int64) ([]T, error) {
	i := slices.IndexFunc(rows, func(r T) bool { return r.GetId() == key })
	if i < 0 || rows[i].GetVersion() != version {
		return nil, postgres.ErrVersionConflict
	}
	return slices.Delete(slices.Clone(rows), i, i+1), nil
}

func (s *ControlPlaneServer) UpsertBusinessCalendar(ctx context.Context, req *connect.Request[v1.UpsertBusinessCalendarRequest]) (*connect.Response[v1.UpsertBusinessCalendarResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.adminCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(m.CalendarId)
	if err = checkSLARevision(key, m.ExpectedVersion, true); err != nil {
		return nil, err
	}
	tenant := scope.tenant
	return runIdempotent(ctx, st, scope.caller, tenant, openmspv1connect.CatalogServiceUpsertBusinessCalendarProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UpsertBusinessCalendarResponse, error) {
		c := &v1.BusinessCalendar{Id: key, TenantId: tenant, Name: m.Name, Version: m.ExpectedVersion, IanaTimezone: m.IanaTimezone, WeeklyWindowsJson: m.WeeklyWindowsJson, HolidayIsoDates: slices.Clone(m.HolidayIsoDates)}
		var next []*v1.BusinessCalendar
		if db := st.PGStore; db != nil {
			if _, err := db.UpsertBusinessCalendar(ctx, scope.session, c); err != nil {
				return nil, err
			}
		} else {
			if err := sla.PrepareCalendar(c); err != nil {
				return nil, err
			}
			st.mu.Lock()
			defer st.mu.Unlock()
			next, err = stageSLARecord(st.calendars[tenant], c)
			if err != nil {
				return nil, err
			}
			c.Version++
		}
		seal, err := st.AppendAuditContext(ctx, scope.session, tenant, scope.caller, "calendar.upserted", "openmsp://calendar/"+c.Id, map[string]any{"name": c.Name, "version": c.Version})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.calendars[tenant] = next
		}
		return &v1.UpsertBusinessCalendarResponse{Calendar: proto.Clone(c).(*v1.BusinessCalendar), AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListBusinessCalendars(ctx context.Context, req *connect.Request[v1.ListBusinessCalendarsRequest]) (*connect.Response[v1.ListBusinessCalendarsResponse], error) {
	st := s.State
	scope, err := st.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	var rows []*v1.BusinessCalendar
	if db := st.PGStore; db != nil {
		rows, err = db.ListBusinessCalendars(ctx, scope.session, scope.tenant)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		st.mu.RLock()
		rows = CloneSlice(st.calendars[scope.tenant])
		st.mu.RUnlock()
	}
	items, page, err := paginateSlice(rows, req.Msg.Page)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.ListBusinessCalendarsResponse{Calendars: items, Page: page}), nil
}

func (s *ControlPlaneServer) DeleteBusinessCalendar(ctx context.Context, req *connect.Request[v1.DeleteBusinessCalendarRequest]) (*connect.Response[v1.DeleteBusinessCalendarResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.adminCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(m.CalendarId)
	if err = checkSLARevision(key, m.ExpectedVersion, false); err != nil {
		return nil, err
	}
	tenant := scope.tenant
	return runIdempotent(ctx, st, scope.caller, tenant, openmspv1connect.CatalogServiceDeleteBusinessCalendarProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.DeleteBusinessCalendarResponse, error) {
		var next []*v1.BusinessCalendar
		if db := st.PGStore; db != nil {
			if err := db.DeleteBusinessCalendar(ctx, scope.session, tenant, key, m.ExpectedVersion); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			next, err = removeSLARecord(st.calendars[tenant], key, m.ExpectedVersion)
			if err != nil {
				return nil, err
			}
			for _, pol := range st.slaPolicies[tenant] {
				if pol.CalendarId == key {
					return nil, sla.ErrReferenced
				}
			}
		}
		seal, err := st.AppendAuditContext(ctx, scope.session, tenant, scope.caller, "calendar.deleted", "openmsp://calendar/"+key, map[string]any{"version": m.ExpectedVersion})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.calendars[tenant] = next
		}
		return &v1.DeleteBusinessCalendarResponse{AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) UpsertSlaPolicy(ctx context.Context, req *connect.Request[v1.UpsertSlaPolicyRequest]) (*connect.Response[v1.UpsertSlaPolicyResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.adminCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(m.SlaPolicyId)
	if err = checkSLARevision(key, m.GetExpectedVersion(), true); err != nil {
		return nil, err
	}
	tenant := scope.tenant
	return runIdempotent(ctx, st, scope.caller, tenant, openmspv1connect.CatalogServiceUpsertSlaPolicyProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UpsertSlaPolicyResponse, error) {
		p := &v1.SlaPolicy{
			Id: key, TenantId: tenant, Name: m.Name, Version: m.GetExpectedVersion(), TierCode: m.TierCode,
			CalendarId: m.CalendarId, ValidFrom: m.ValidFrom, ValidUntil: m.ValidUntil,
			TargetRules: CloneSlice(m.TargetRules), PauseOnStates: slices.Clone(m.PauseOnStates), BreachRoutingSpecJson: m.BreachRoutingSpecJson,
		}
		var next []*v1.SlaPolicy
		if db := st.PGStore; db != nil {
			if err := db.UpsertSlaPolicy(ctx, scope.session, p); err != nil {
				return nil, err
			}
		} else {
			if err := sla.PreparePolicy(p, time.Now()); err != nil {
				return nil, err
			}
			st.mu.Lock()
			defer st.mu.Unlock()
			next, err = stageSLARecord(st.slaPolicies[tenant], p)
			if err != nil {
				return nil, err
			}
			if p.CalendarId != "" && !slices.ContainsFunc(st.calendars[tenant], func(c *v1.BusinessCalendar) bool { return c.Id == p.CalendarId }) {
				return nil, sla.ErrCalendarNotFound
			}
			p.Version++
		}
		seal, err := st.AppendAuditContext(ctx, scope.session, tenant, scope.caller, "sla_policy.upserted", "openmsp://sla/"+p.Id, map[string]any{"tier": p.TierCode, "version": p.Version, "calendar": p.CalendarId})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.slaPolicies[tenant] = next
		}
		return &v1.UpsertSlaPolicyResponse{SlaPolicy: proto.Clone(p).(*v1.SlaPolicy), AuditSeal: seal}, nil
	})
}

func (s *State) readSlaPolicies(ctx context.Context, scope tenantScope, key string) ([]*v1.SlaPolicy, error) {
	if s.PGStore != nil {
		rows, err := s.PGStore.ListSlaPolicies(ctx, scope.session, scope.tenant, key)
		return rows, mapStoreErrorToConnect(err)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows := s.slaPolicies[scope.tenant]
	if key == "" {
		return CloneSlice(rows), nil
	}
	for _, row := range rows {
		if row.Id == key {
			return []*v1.SlaPolicy{proto.CloneOf(row)}, nil
		}
	}
	return nil, nil
}

func (s *ControlPlaneServer) GetSlaPolicy(ctx context.Context, req *connect.Request[v1.GetSlaPolicyRequest]) (*connect.Response[v1.GetSlaPolicyResponse], error) {
	st := s.State
	scope, err := st.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(req.Msg.SlaPolicyId)
	if !id.IsUUID(key) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a valid policy ID is required"))
	}
	rows, err := st.readSlaPolicies(ctx, scope, key)
	if err != nil {
		return nil, err
	}
	if len(rows) > 0 {
		return connect.NewResponse(&v1.GetSlaPolicyResponse{SlaPolicy: rows[0]}), nil
	}
	return nil, connect.NewError(connect.CodeNotFound, errors.New("SLA policy not found"))
}

func (s *ControlPlaneServer) ListSlaPolicies(ctx context.Context, req *connect.Request[v1.ListSlaPoliciesRequest]) (*connect.Response[v1.ListSlaPoliciesResponse], error) {
	st := s.State
	scope, err := st.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	rows, err := st.readSlaPolicies(ctx, scope, "")
	if err != nil {
		return nil, err
	}
	items, page, err := paginateSlice(rows, req.Msg.Page)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.ListSlaPoliciesResponse{SlaPolicies: items, Page: page}), nil
}

func (s *ControlPlaneServer) DeleteSlaPolicy(ctx context.Context, req *connect.Request[v1.DeleteSlaPolicyRequest]) (*connect.Response[v1.DeleteSlaPolicyResponse], error) {
	m, st := req.Msg, s.State
	scope, err := st.adminCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(m.SlaPolicyId)
	if err = checkSLARevision(key, m.ExpectedVersion, false); err != nil {
		return nil, err
	}
	tenant := scope.tenant
	return runIdempotent(ctx, st, scope.caller, tenant, openmspv1connect.CatalogServiceDeleteSlaPolicyProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.DeleteSlaPolicyResponse, error) {
		var next []*v1.SlaPolicy
		if db := st.PGStore; db != nil {
			if err := db.DeleteSlaPolicy(ctx, scope.session, tenant, key, m.ExpectedVersion); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			next, err = removeSLARecord(st.slaPolicies[tenant], key, m.ExpectedVersion)
			if err != nil {
				return nil, err
			}
			for _, wi := range st.workItems {
				if wi.TenantId == tenant && wi.SlaPolicyId == key {
					return nil, sla.ErrReferenced
				}
			}
		}
		seal, err := st.AppendAuditContext(ctx, scope.session, tenant, scope.caller, "sla_policy.deleted", "openmsp://sla/"+key, map[string]any{"version": m.ExpectedVersion})
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.slaPolicies[tenant] = next
		}
		return &v1.DeleteSlaPolicyResponse{AuditSeal: seal}, nil
	})
}
