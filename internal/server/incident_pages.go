package server

import (
	"context"
	"errors"
	"slices"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func (s *ControlPlaneServer) ListIncidentPages(ctx context.Context, req *connect.Request[v1.ListIncidentPagesRequest]) (*connect.Response[v1.ListIncidentPagesResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	window, err := eventWindow(req.Msg.Page)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	var statuses []string
	for _, status := range req.Msg.Statuses {
		switch status {
		case "TRIGGERED", "ACKNOWLEDGED", "EXHAUSTED", "RESOLVED":
			if !slices.Contains(statuses, status) {
				statuses = append(statuses, status)
			}
		default:
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid incident page status"))
		}
	}
	var pages []*v1.IncidentPage
	var total int64
	if store := s.State.PGStore; store != nil {
		pages, total, err = store.QueryIncidentPages(ctx, scope.session, postgres.IncidentPageQuery{
			TenantID: scope.tenant, Statuses: statuses, Visibilities: allowedSQLVisibilities(scope.caller), EventWindow: window,
		})
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		s.State.mu.RLock()
		for _, pg := range s.State.incidentPages[scope.tenant] {
			if CanViewVisibility(scope.caller, pg.Visibility) && (len(statuses) == 0 || slices.Contains(statuses, pg.Status)) {
				pages = append(pages, pg)
			}
		}
		pages, total = memoryEvents(pages, window, (*v1.IncidentPage).GetTriggeredAt)
		s.State.mu.RUnlock()
	}
	pages, page := eventPage(pages, window, total, (*v1.IncidentPage).GetTriggeredAt)
	return connect.NewResponse(&v1.ListIncidentPagesResponse{Pages: pages, Page: page}), nil
}
