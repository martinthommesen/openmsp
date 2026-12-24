package server

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

func (s *State) emitApprovalLocked(apr *v1.ApprovalRequestSummary) {
	apr.Version++
	s.emitDeltaLocked(apr.TenantId, v1.SyncCollection_SYNC_COLLECTION_APPROVALS, apr.Id, apr.Version, v1.DeltaKind_DELTA_KIND_UPSERT, apr)
}

func (s *State) expireExecutionApprovalsLocked(ex *v1.AgentExecution) {
	for _, apr := range s.approvals {
		if apr.TenantId == ex.TenantId && apr.AgentExecutionId == ex.Id && apr.Status == "PENDING" {
			apr.Status = "EXPIRED"
			apr.ResolvedAt = ex.CompletedAt
			s.emitApprovalLocked(apr)
		}
	}
}

func peerJIT(apr *v1.ApprovalRequestSummary) bool {
	return apr.SubjectKind == "JIT_BREAK_GLASS" && !apr.GetQuorum().GetRequireClientProdCosign()
}

func (s *ControlPlaneServer) ListApprovalRequests(ctx context.Context, req *connect.Request[v1.ListApprovalRequestsRequest]) (*connect.Response[v1.ListApprovalRequestsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	peerReview := req.Msg.ForJitPeerReview
	if caller.Role == "client_requester" || caller.Role == "compliance_auditor" || (peerReview && !caller.IsMSP()) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("role cannot inspect this approval queue"))
	}
	minZed, err := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if err != nil {
		return nil, err
	}
	requested := map[string]bool{}
	for _, tid := range req.Msg.TenantIds {
		requested[s.State.ResolveTenantIDContext(ctx, tid)] = true
	}
	inScope := func(tid string) bool { return len(requested) == 0 || requested[tid] }
	offset, size, _, err := parsePageRequest(req.Msg.Page)
	if err != nil {
		return nil, err
	}
	if size == 0 {
		size = 100
	}
	status := strings.ToUpper(strings.TrimSpace(req.Msg.Status))
	if peerReview {
		if status != "" && status != "PENDING" {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("peer review only lists pending requests"))
		}
		status = "PENDING"
	}
	now := time.Now().UTC()
	result := &v1.ListApprovalRequestsResponse{Page: &v1.PageResponse{}}
	if s.State.PGStore != nil {
		var q postgres.ApprovalList
		q.Status, q.Offset, q.Limit = status, offset, size
		combined := map[string]bool{}
		if peerReview {
			q.ReviewActor = caller.SubjectID
		} else {
			read, err := s.State.AuthorizedTenantMapContext(ctx, caller, PermReadOperational, false, minZed)
			if err != nil {
				return nil, err
			}
			for tid, ok := range read {
				if ok && inScope(tid) {
					combined[tid] = true
					q.Operational = append(q.Operational, tid)
				}
			}
		}
		if caller.IsMSP() {
			if s.State.Authz == nil {
				return nil, connect.NewError(connect.CodeUnavailable, errors.New("authorization service unavailable"))
			}
			ids, zed, err := s.State.Authz.LookupAuthorizedTenants(ctx, authz.TypeUser, caller.SubjectID, "approve_jit_msp_peer", authz.ConsistencyFullyConsistent, "", now)
			if err != nil {
				return nil, connect.NewError(connect.CodeUnavailable, err)
			}
			s.State.RecordZedToken(zed)
			for _, tid := range ids {
				if !combined[tid] && inScope(tid) {
					combined[tid] = true
					q.PeerOnly = append(q.PeerOnly, tid)
				}
			}
		}
		if len(combined) > 0 {
			provider, _ := s.State.ProviderIDs()
			sess := sessionFromAuthMap(caller, combined, provider, "")
			result.Items, result.Page.TotalCount, err = s.State.PGStore.ListApprovalRequests(ctx, sess, q)
			if err != nil {
				return nil, mapStoreErrorToConnect(err)
			}
		}
	} else {
		var out []*v1.ApprovalRequestSummary
		s.State.mu.RLock()
		for _, apr := range s.State.approvals {
			if !inScope(apr.TenantId) || (status != "" && apr.Status != status) || (status == "PENDING" && apr.ExpiresAt != nil && !now.Before(apr.ExpiresAt.AsTime())) {
				continue
			}
			if peerReview && (!peerJIT(apr) || apr.RequesterPseudonymId == caller.SubjectID) {
				continue
			}
			if s.State.CanAccessTenantLocked(caller, apr.TenantId) || (caller.IsMSP() && peerJIT(apr) && s.State.tenants[apr.TenantId].GetStatus() == v1.TenantStatus_TENANT_STATUS_ACTIVE) {
				out = append(out, proto.Clone(apr).(*v1.ApprovalRequestSummary))
			}
		}
		s.State.mu.RUnlock()
		sort.Slice(out, func(i, j int) bool {
			left, right := out[i].GetCreatedAt().AsTime(), out[j].GetCreatedAt().AsTime()
			if left.Equal(right) {
				return out[i].Id > out[j].Id
			}
			return left.After(right)
		})
		result.Page.TotalCount = int64(len(out))
		if offset < len(out) {
			result.Items = out[offset:min(offset+size, len(out))]
		}
	}
	if next := offset + len(result.Items); int64(next) < result.Page.TotalCount {
		result.Page.NextPageToken = encodePageToken(next)
	}
	result.Consistency = s.State.currentConsistency()
	return connect.NewResponse(result), nil
}

func (s *ControlPlaneServer) GetApprovalRequest(ctx context.Context, req *connect.Request[v1.GetApprovalRequestRequest]) (*connect.Response[v1.GetApprovalRequestResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("role cannot inspect approval requests"))
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)

	if s.State.PGStore != nil {
		provID, _ := s.State.ProviderIDs()
		apr, gErr := s.State.PGStore.GetApprovalRequest(ctx, postgres.SessionContext{
			ScopeMode:           "system_projector",
			ProviderID:          provID,
			AuthorizedTenantIDs: []string{tenantID},
		}, tenantID, req.Msg.ApprovalRequestId)
		if gErr != nil {
			return nil, mapStoreErrorToConnect(gErr)
		}
		if apr == nil {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("approval request not found"))
		}
		allowPeer := false
		if caller.IsMSP() && peerJIT(apr) {
			if s.State.Authz == nil {
				return nil, connect.NewError(connect.CodeUnavailable, errors.New("authorization service unavailable"))
			}
			tenant, found, err := s.State.LookupTenantInternal(ctx, tenantID)
			if err != nil {
				return nil, connect.NewError(connect.CodeUnavailable, err)
			}
			if found && tenant.Status == v1.TenantStatus_TENANT_STATUS_ACTIVE {
				ok, zed, checkErr := s.State.Authz.CheckPermission(ctx, authz.CheckRequest{
					ResourceType: authz.TypeTenantOrg,
					ResourceID:   tenantID,
					Permission:   "approve_jit_msp_peer",
					SubjectType:  authz.TypeUser,
					SubjectID:    caller.SubjectID,
					Consistency:  authz.ConsistencyFullyConsistent,
					MinZedToken:  minZed,
					Now:          time.Now().UTC(),
				})
				if checkErr != nil {
					return nil, connect.NewError(connect.CodeUnavailable, checkErr)
				}
				s.State.RecordZedToken(zed)
				allowPeer = ok
			}
		}
		if !allowPeer {
			if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, minZed); err != nil {
				return nil, err
			}
		}
		return connect.NewResponse(&v1.GetApprovalRequestResponse{Approval: apr}), nil
	}

	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	apr, ok := s.State.approvals[req.Msg.ApprovalRequestId]
	if !ok || apr.TenantId != tenantID {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("approval request not found"))
	}
	canSee := s.State.CanAccessTenantLocked(caller, apr.TenantId) ||
		(caller.IsMSP() && peerJIT(apr) && s.State.tenants[apr.TenantId].GetStatus() == v1.TenantStatus_TENANT_STATUS_ACTIVE)
	if !canSee {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("not authorized to inspect approval request"))
	}
	return connect.NewResponse(&v1.GetApprovalRequestResponse{Approval: proto.Clone(apr).(*v1.ApprovalRequestSummary)}), nil
}
