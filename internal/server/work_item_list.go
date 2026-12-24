package server

import (
	"cmp"
	"context"
	"slices"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

func (s *ControlPlaneServer) ListWorkItems(ctx context.Context, req *connect.Request[v1.ListWorkItemsRequest]) (*connect.Response[v1.ListWorkItemsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, err := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if err != nil {
		return nil, err
	}
	offset, size, _, err := parsePageRequest(req.Msg.Page)
	if err != nil {
		return nil, err
	}
	f, err := postgres.NewWorkItemListFilter(req.Msg, offset, size)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	items, page, err := s.State.listWorkItems(ctx, caller, req.Msg.TenantIds, minZed, f)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.ListWorkItemsResponse{Items: items, Page: page, Consistency: s.State.currentConsistency()}), nil
}

func (s *State) SortedWorkItemsContext(ctx context.Context, caller CallerPrincipal, tenants []string, minZedTokens ...string) ([]*v1.WorkItem, error) {
	items, _, err := s.listWorkItems(ctx, caller, tenants, firstZedToken(minZedTokens), postgres.WorkItemListFilter{})
	return items, err
}

func (s *State) listWorkItems(ctx context.Context, caller CallerPrincipal, tenantIDs []string, minZed string, f postgres.WorkItemListFilter) ([]*v1.WorkItem, *v1.PageResponse, error) {
	allowed, _, err := s.workItemAccess(ctx, caller, tenantIDs, false, minZed)
	if err != nil {
		return nil, nil, err
	}
	sess, err := s.sessionFromTenants(ctx, caller, allowed, "", false, minZed)
	if err != nil {
		return nil, nil, err
	}
	return s.workItemPage(ctx, caller, sess, f)
}

func (s *State) workItemPage(ctx context.Context, caller CallerPrincipal, sess postgres.SessionContext, f postgres.WorkItemListFilter) ([]*v1.WorkItem, *v1.PageResponse, error) {
	if len(sess.AuthorizedTenantIDs) == 0 {
		return nil, &v1.PageResponse{}, nil
	}
	// Workers use the triage database scope but cannot see MSP-only records.
	f.ExcludeMSPInternal = !CanViewVisibility(caller, v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL)
	if s.PGStore != nil {
		items, total, more, err := s.PGStore.ListWorkItemsFiltered(ctx, sess, f)
		if err != nil {
			return nil, nil, connect.NewError(connect.CodeInternal, err)
		}
		page := &v1.PageResponse{TotalCount: total}
		if more {
			page.NextPageToken = encodePageToken(f.Offset + len(items))
		}
		return items, page, nil
	}
	items := s.visibleWorkItems(caller, sess, f)
	slices.SortFunc(items, func(a, b *v1.WorkItem) int {
		return cmp.Or(
			cmp.Compare(a.Priority, b.Priority),
			cmp.Compare(a.TenantId, b.TenantId),
			cmp.Compare(a.DisplayKey, b.DisplayKey),
			cmp.Compare(a.Id, b.Id),
		)
	})
	items, page := pageWindow(items, f.Offset, f.PageSize)
	return items, page, nil
}

// Match work_items_select with the same tenant and work item grants supplied
// to PostgreSQL. Never query a remote permissions service under the state lock.
func (s *State) visibleWorkItems(caller CallerPrincipal, sess postgres.SessionContext, f postgres.WorkItemListFilter) []*v1.WorkItem {
	grants := make(map[string]bool, len(sess.RequesterVisibleWorkItemIDs))
	for _, item := range sess.RequesterVisibleWorkItemIDs {
		grants[item] = true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var items []*v1.WorkItem
	for _, wi := range s.workItems {
		if _, allowed := slices.BinarySearch(sess.AuthorizedTenantIDs, wi.TenantId); !allowed || !CanViewVisibility(caller, wi.Visibility) {
			continue
		}
		if caller.Role == "client_requester" {
			owned := wi.RequesterPseudonymId != "" && id.CanonicalOrV5("actor", wi.RequesterPseudonymId) == sess.ActorPseudonymID
			if wi.Visibility != v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER || (!owned && !grants[wi.Id]) {
				continue
			}
		}
		if f.Matches(wi) {
			items = append(items, proto.Clone(wi).(*v1.WorkItem))
		}
	}
	return items
}
