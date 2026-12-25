package server

import (
	"context"
	"errors"
	"slices"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	rpc "github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// A relationship is only available to operational roles. The scope must
// already authorize the requested operation on this endpoint's tenant.
func (s *ControlPlaneServer) ticketRef(ctx context.Context, scope tenantScope, key string) (postgres.TicketRef, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return postgres.TicketRef{}, connect.NewError(connect.CodeInvalidArgument, errors.New("ticket ID or display key is required"))
	}
	if db := s.State.PGStore; db != nil {
		ref, err := db.TicketReference(ctx, scope.session, scope.tenant, key, allowedSQLVisibilities(scope.caller))
		return ref, mapStoreErrorToConnect(err)
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	wi := s.findWorkItemLocked(scope.tenant, key)
	if !s.State.CanCallerViewWorkItem(ctx, scope.caller, wi) {
		return postgres.TicketRef{}, connect.NewError(connect.CodeNotFound, errors.New("ticket not found"))
	}
	return postgres.TicketRef{ID: wi.Id, DisplayKey: wi.DisplayKey}, nil
}

func (s *ControlPlaneServer) LinkWorkItems(ctx context.Context, req *connect.Request[v1.LinkWorkItemsRequest]) (*connect.Response[v1.LinkWorkItemsResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.operatorCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	kind := strings.ToLower(strings.TrimSpace(m.LinkKind))
	switch kind {
	case "caused_by", "mitigated_by", "duplicate_of", "known_error_for", "blocks":
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unknown ticket relationship"))
	}
	return runIdempotent(ctx, st, scope.caller, scope.tenant, rpc.OperationsServiceLinkWorkItemsProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.LinkWorkItemsResponse, error) {
		src, err := s.ticketRef(ctx, scope, m.SourceWorkItemId)
		if err != nil {
			return nil, err
		}
		dst, err := s.ticketRef(ctx, scope, m.TargetWorkItemId)
		if err != nil {
			return nil, err
		}
		if src.ID == dst.ID {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a ticket cannot link to itself"))
		}
		link := &v1.WorkItemLink{Id: id.NewV7(), SourceWorkItemId: src.ID, TargetWorkItemId: dst.ID, SourceDisplayKey: src.DisplayKey, TargetDisplayKey: dst.DisplayKey, LinkKind: kind}
		if st.PGStore != nil {
			if err := st.PGStore.InsertWorkItemLink(ctx, scope.session, scope.tenant, link); err != nil {
				return nil, err
			}
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			for _, old := range st.links[scope.tenant] {
				if old.SourceWorkItemId == src.ID && old.TargetWorkItemId == dst.ID && old.LinkKind == kind {
					return nil, postgres.ErrRelationshipExists
				}
			}
			link.CreatedAt = timestamppb.Now()
		}
		seal, err := st.auditLink(ctx, scope, "work_item.linked", link)
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.links[scope.tenant] = append(st.links[scope.tenant], proto.CloneOf(link))
		}
		return &v1.LinkWorkItemsResponse{Link: link, AuditSeal: seal}, nil
	})
}

func (st *State) auditLink(ctx context.Context, scope tenantScope, action string, link *v1.WorkItemLink) (*v1.AuditSeal, error) {
	return st.commandAudit(ctx, scope, action, "openmsp://work_item/"+link.SourceWorkItemId, map[string]any{"link_id": link.Id, "target": link.TargetWorkItemId, "kind": link.LinkKind})
}

func (st *State) linkVisibleLocked(ctx context.Context, scope tenantScope, link *v1.WorkItemLink) bool {
	for _, key := range []string{link.SourceWorkItemId, link.TargetWorkItemId} {
		wi := st.workItems[key]
		if wi == nil || wi.TenantId != scope.tenant || !st.CanCallerViewWorkItem(ctx, scope.caller, wi) {
			return false
		}
	}
	return true
}

func (s *ControlPlaneServer) UnlinkWorkItems(ctx context.Context, req *connect.Request[v1.UnlinkWorkItemsRequest]) (*connect.Response[v1.UnlinkWorkItemsResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.operatorCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	key := strings.ToLower(strings.TrimSpace(m.LinkId))
	if !id.IsUUID(key) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a link ID is required"))
	}
	return runIdempotent(ctx, st, scope.caller, scope.tenant, rpc.OperationsServiceUnlinkWorkItemsProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.UnlinkWorkItemsResponse, error) {
		var removed *v1.WorkItemLink
		var index int
		if st.PGStore != nil {
			link, err := st.PGStore.DeleteWorkItemLink(ctx, scope.session, scope.tenant, key, allowedSQLVisibilities(scope.caller))
			if err != nil {
				return nil, err
			}
			removed = link
		} else {
			st.mu.Lock()
			defer st.mu.Unlock()
			links := st.links[scope.tenant]
			index = slices.IndexFunc(links, func(l *v1.WorkItemLink) bool { return l.Id == key })
			if index < 0 || !st.linkVisibleLocked(ctx, scope, links[index]) {
				return nil, connect.NewError(connect.CodeNotFound, errors.New("ticket relationship not found"))
			}
			removed = links[index]
		}
		seal, err := st.auditLink(ctx, scope, "work_item.unlinked", removed)
		if err != nil {
			return nil, err
		}
		if st.PGStore == nil {
			st.links[scope.tenant] = slices.Delete(st.links[scope.tenant], index, index+1)
		}
		return &v1.UnlinkWorkItemsResponse{AuditSeal: seal}, nil
	})
}

func (s *ControlPlaneServer) ListWorkItemLinks(ctx context.Context, req *connect.Request[v1.ListWorkItemLinksRequest]) (*connect.Response[v1.ListWorkItemLinksResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.TenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	ref, err := s.ticketRef(ctx, scope, req.Msg.WorkItemId)
	if err != nil {
		return nil, err
	}
	var links []*v1.WorkItemLink
	st := s.State
	if st.PGStore != nil {
		links, err = st.PGStore.ListWorkItemLinks(ctx, scope.session, scope.tenant, ref.ID, allowedSQLVisibilities(scope.caller))
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
	} else {
		st.mu.RLock()
		defer st.mu.RUnlock()
		for _, l := range st.links[scope.tenant] {
			if (l.SourceWorkItemId == ref.ID || l.TargetWorkItemId == ref.ID) && st.linkVisibleLocked(ctx, scope, l) {
				links = append(links, proto.CloneOf(l))
			}
		}
	}
	return connect.NewResponse(&v1.ListWorkItemLinksResponse{Links: links}), nil
}
