package server

import (
	"context"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *State) emitApprovalLocked(apr *v1.ApprovalRequestSummary) {
	apr.Version++
	s.emitDeltaLocked(apr.TenantId, v1.SyncCollection_SYNC_COLLECTION_APPROVALS, apr.Id, apr.Version, v1.DeltaKind_DELTA_KIND_UPSERT, apr)
}

func (s *State) expireExecutionApprovalsLocked(ex *v1.AgentExecution) {
	for _, apr := range s.approvals {
		if apr.TenantId == ex.TenantId && apr.AgentExecutionId == ex.Id && apr.Status == "PENDING" {
			s.expireApprovalLocked(apr, ex.CompletedAt)
		}
	}
}

func (s *State) expireApprovalLocked(apr *v1.ApprovalRequestSummary, when *timestamppb.Timestamp) {
	if apr.ExpiresAt != nil && apr.ExpiresAt.AsTime().Before(when.AsTime()) {
		when = apr.ExpiresAt
	}
	apr.Status = "EXPIRED"
	apr.ResolvedAt = when
	s.emitApprovalLocked(apr)
}

func (s *State) expireDueApprovals(ctx context.Context) error {
	if s.PGStore != nil {
		provider, _ := s.ProviderIDs()
		return s.PGStore.ExpireDueApprovals(ctx, provider)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for _, apr := range s.approvals {
		if apr.Status == "PENDING" && apr.ExpiresAt != nil && !apr.ExpiresAt.AsTime().After(now) {
			s.expireApprovalLocked(apr, apr.ExpiresAt)
		}
	}
	return nil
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
	window, err := eventWindow(req.Msg.Page)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	status := strings.ToUpper(strings.TrimSpace(req.Msg.Status))
	if peerReview {
		if status != "" && status != "PENDING" {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("peer review only lists pending requests"))
		}
		status = "PENDING"
	}
	var read, peers map[string]bool
	if !peerReview {
		read, err = s.State.AuthorizedTenantMapContext(ctx, caller, PermReadOperational, false, minZed)
		if err != nil {
			return nil, err
		}
	}
	if caller.IsMSP() && s.State.usesPeerRelations() {
		peers, err = s.State.lookupTenantPermission(ctx, caller, "approve_jit_msp_peer", true, "")
		if err != nil {
			return nil, err
		}
	}

	var out []*v1.ApprovalRequestSummary
	var total int64
	if db := s.State.PGStore; db != nil {
		q := postgres.ApprovalList{Status: status, Window: window}
		if peerReview {
			q.ReviewActor = caller.SubjectID
		}
		combined := map[string]bool{}
		for tid, ok := range read {
			if ok && inScope(tid) {
				combined[tid] = true
				q.Operational = append(q.Operational, tid)
			}
		}
		for tid, ok := range peers {
			if ok && inScope(tid) && !combined[tid] {
				combined[tid] = true
				q.PeerOnly = append(q.PeerOnly, tid)
			}
		}
		if len(combined) > 0 {
			provider, _ := s.State.ProviderIDs()
			sess := sessionFromAuthMap(caller, combined, provider, "")
			out, total, err = db.ListApprovalRequests(ctx, sess, q)
			if err != nil {
				return nil, mapStoreErrorToConnect(err)
			}
		}
	} else {
		now := time.Now().UTC()
		s.State.mu.RLock()
		for _, apr := range s.State.approvals {
			if !inScope(apr.TenantId) || (status != "" && apr.Status != status) {
				continue
			}
			if status == "PENDING" && (apr.ExpiresAt == nil || !now.Before(apr.ExpiresAt.AsTime())) {
				continue
			}
			if peerReview && apr.RequesterPseudonymId == caller.SubjectID {
				continue
			}
			peer := caller.IsMSP() && peerJIT(apr) &&
				(!s.State.usesPeerRelations() || peers[apr.TenantId]) &&
				s.State.tenants[apr.TenantId].GetStatus() == v1.TenantStatus_TENANT_STATUS_ACTIVE
			if read[apr.TenantId] || peer {
				out = append(out, apr)
			}
		}
		out, total = memoryEvents(out, window, (*v1.ApprovalRequestSummary).GetCreatedAt)
		s.State.mu.RUnlock()
	}
	out, page := eventPage(out, window, total, (*v1.ApprovalRequestSummary).GetCreatedAt)
	return connect.NewResponse(&v1.ListApprovalRequestsResponse{Items: out, Page: page, Consistency: s.State.currentConsistency()}), nil
}

// Only the in-memory development role model has no separate peer assignments.
func (s *State) usesPeerRelations() bool {
	return s.PGStore != nil || s.Drivers.Authz == drivers.AuthzSpiceDB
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
	apr, err := s.State.approvalByID(ctx, req.Msg.TenantId, req.Msg.ApprovalRequestId)
	if err != nil {
		return nil, err
	}
	if err := s.State.checkApprovalAccess(ctx, caller, apr, false, minZed); err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.GetApprovalRequestResponse{Approval: apr}), nil
}

// The subject selects the required permission. Peer reviewers can inspect an
// access proposal without a grant to read any other tenant data.
func (s *State) approvalByID(ctx context.Context, tenant, key string) (*v1.ApprovalRequestSummary, error) {
	tenant, err := requiredUUID(s.ResolveTenantIDContext(ctx, tenant), "tenant_id")
	if err != nil {
		return nil, err
	}
	key, err = requiredUUID(key, "approval_request_id")
	if err != nil {
		return nil, err
	}
	if db := s.PGStore; db != nil {
		prov, _ := s.ProviderIDs()
		apr, err := db.GetApprovalRequest(ctx, postgres.SessionContext{
			ScopeMode: "system_projector", ProviderID: prov, AuthorizedTenantIDs: []string{tenant},
		}, tenant, key)
		if err != nil {
			return nil, mapStoreErrorToConnect(err)
		}
		return apr, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	apr := s.approvals[key]
	if apr.GetTenantId() != tenant {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("approval request not found"))
	}
	return proto.CloneOf(apr), nil
}

func (s *State) checkApprovalAccess(ctx context.Context, caller CallerPrincipal, apr *v1.ApprovalRequestSummary, decide bool, minZed string) error {
	if caller.IsMSP() && peerJIT(apr) {
		tenant, found, err := s.LookupTenantInternal(ctx, apr.TenantId)
		if err != nil {
			return connect.NewError(connect.CodeUnavailable, err)
		}
		if !found || tenant.Status != v1.TenantStatus_TENANT_STATUS_ACTIVE {
			return tenantAccessDenied(apr.TenantId)
		}
		if !s.usesPeerRelations() {
			return nil
		}
		if s.Authz == nil {
			return connect.NewError(connect.CodeUnavailable, errors.New("authorization service unavailable"))
		}
		ok, zed, err := s.Authz.CheckPermission(ctx, authz.CheckRequest{
			ResourceType: authz.TypeTenantOrg, ResourceID: apr.TenantId,
			Permission: "approve_jit_msp_peer", SubjectType: authz.TypeUser, SubjectID: caller.SubjectID,
			Consistency: authz.ConsistencyFullyConsistent, Now: time.Now().UTC(),
		})
		if err != nil {
			return connect.NewError(connect.CodeUnavailable, err)
		}
		s.RecordZedToken(zed)
		if ok {
			return nil
		}
		if decide {
			return connect.NewError(connect.CodePermissionDenied, errors.New("peer review permission is required"))
		}
	}
	return s.CheckPermissionContext(ctx, caller, apr.TenantId, PermReadOperational, decide, minZed)
}
