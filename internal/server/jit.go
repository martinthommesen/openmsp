package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type jitRequest struct {
	TenantID      string `json:"tenant_id"`
	SubjectID     string `json:"requester_subject_id"`
	WorkItemID    string `json:"verified_work_item_id,omitempty"`
	ReferenceID   string `json:"verified_ticket_ref"`
	Duration      int32  `json:"duration_seconds"`
	Justification string `json:"justification"`
}

func jitAccessMode(policy *v1.AutonomyGovernancePolicy) v1.JitGrantState {
	switch policy.GetJitApprovalMode() {
	case v1.JitApprovalMode_JIT_APPROVAL_MODE_SELF_SERVICE_TICKET_VERIFIED:
		return v1.JitGrantState_JIT_GRANT_STATE_ACTIVE
	case v1.JitApprovalMode_JIT_APPROVAL_MODE_MSP_PEER_DUAL_CONTROL:
		return v1.JitGrantState_JIT_GRANT_STATE_PENDING_MSP_PEER_APPROVAL
	default:
		return v1.JitGrantState_JIT_GRANT_STATE_PENDING_CUSTOMER_LOCKBOX
	}
}

func jitDuration(policy *v1.AutonomyGovernancePolicy, seconds int32) int32 {
	if seconds == 0 {
		seconds = 1800
	}
	if limit := policy.GetMaxJitDurationSecs(); limit > 0 {
		return min(seconds, limit)
	}
	return min(seconds, 3600)
}

// Call within the command transaction or with the memory state locked.
func (s *ControlPlaneServer) jitEvidence(ctx context.Context, tenant, ref string) (postgres.JITEvidence, error) {
	var proof postgres.JITEvidence
	if db := s.State.PGStore; db != nil {
		provider, _ := s.State.ProviderIDs()
		found, err := db.LockJITEvidence(ctx, provider, tenant, ref)
		if err == nil {
			return found, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return proof, connect.NewError(connect.CodeUnavailable, fmt.Errorf("verify temporary access reference: %w", err))
		}
	} else if t := s.State.tenants[tenant]; t != nil && t.Status == v1.TenantStatus_TENANT_STATUS_ACTIVE {
		proof.Policy = t.AutonomyGovernance
		if wi := s.findWorkItemLocked(tenant, ref); wi != nil && !sla.IsTerminal(wi.LifecycleState) {
			proof.ReferenceID, proof.WorkItemID = wi.Id, wi.Id
			return proof, nil
		}
		if al := s.State.alarms[ref]; al != nil && al.TenantId == tenant && (al.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED || al.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UPDATED) {
			proof.ReferenceID, proof.WorkItemID = al.Id, al.WorkItemId
			return proof, nil
		}
	}
	return proof, connect.NewError(connect.CodeFailedPrecondition, errors.New("temporary access requires an active ticket or alarm in an active tenant"))
}

func (s *State) checkJITEligibility(ctx context.Context, tenant, subject string) error {
	if s.Drivers.Authz != drivers.AuthzSpiceDB {
		return nil
	}
	if s.Authz == nil {
		return connect.NewError(connect.CodeUnavailable, errors.New("authorization service unavailable"))
	}
	allowed, zed, err := s.Authz.CheckPermission(ctx, authz.CheckRequest{
		ResourceType: authz.TypeTenantOrg, ResourceID: tenant, Permission: "request_jit_elevation",
		SubjectType: authz.TypeUser, SubjectID: subject, Consistency: authz.ConsistencyFullyConsistent, Now: time.Now().UTC(),
	})
	if err != nil {
		return connect.NewError(connect.CodeUnavailable, fmt.Errorf("verify temporary access eligibility: %w", err))
	}
	s.RecordZedToken(zed)
	if !allowed {
		return connect.NewError(connect.CodePermissionDenied, errors.New("operator is ineligible for temporary access in this tenant"))
	}
	return nil
}

func (r jitRequest) approval(mode v1.JitGrantState, now time.Time) (*v1.ApprovalRequestSummary, error) {
	body, digest, err := audit.CanonicalizeJCS(r)
	if err != nil {
		return nil, err
	}
	customer := mode == v1.JitGrantState_JIT_GRANT_STATE_PENDING_CUSTOMER_LOCKBOX
	relation := "tenant_org#approve_jit_msp_peer"
	if customer {
		relation = "tenant_org#approve_jit_customer_lockbox"
	}
	return &v1.ApprovalRequestSummary{
		Id: id.NewV7(), TenantId: r.TenantID, SubjectKind: "JIT_BREAK_GLASS", WorkItemId: r.WorkItemID,
		RequesterPseudonymId: r.SubjectID, McpToolName: "jit.elevateMspAccess",
		CurrentPayloadJson: string(body), CurrentPayloadJcsSha256: digest,
		Quorum: &v1.RequiredApprovalQuorum{RequireClientProdCosign: customer, FallbackSpicedbRelation: relation, EnforceFourEyes: true},
		Status: "PENDING", ExpiresAt: timestamppb.New(now.Add(30 * time.Minute)), CreatedAt: timestamppb.New(now),
	}, nil
}

func (s *State) activateJIT(ctx context.Context, r jitRequest, now time.Time) error {
	expires := now.Add(time.Duration(r.Duration) * time.Second)
	if s.PGStore != nil || s.Authz != nil {
		if err := s.grantJIT(ctx, r.TenantID, r.SubjectID, r.ReferenceID, expires, expires); err != nil {
			return mapStoreErrorToConnect(err)
		}
	}
	if s.PGStore == nil {
		s.jitGrants[r.TenantID+"|"+r.SubjectID] = &jitElevationGrant{
			TenantID: r.TenantID, SubjectID: r.SubjectID, State: v1.JitGrantState_JIT_GRANT_STATE_ACTIVE, ExpiresAt: expires,
		}
	}
	return nil
}

// Authorize the exact request displayed to the approver, even when another
// request for the same operator is pending. Policy may have changed meanwhile.
func (s *ControlPlaneServer) approveJIT(ctx context.Context, apr *v1.ApprovalRequestSummary, now time.Time) error {
	var r jitRequest
	if err := json.Unmarshal([]byte(apr.CurrentPayloadJson), &r); err != nil || r.TenantID != apr.TenantId ||
		r.SubjectID != apr.RequesterPseudonymId || r.WorkItemID != apr.WorkItemId || r.ReferenceID == "" ||
		r.Duration <= 0 || strings.TrimSpace(r.Justification) == "" {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("invalid temporary access proposal"))
	}
	if err := s.State.checkJITEligibility(ctx, r.TenantID, r.SubjectID); err != nil {
		return err
	}
	proof, err := s.jitEvidence(ctx, r.TenantID, r.ReferenceID)
	if err != nil {
		return err
	}
	mode := jitAccessMode(proof.Policy)
	customer := mode == v1.JitGrantState_JIT_GRANT_STATE_PENDING_CUSTOMER_LOCKBOX
	if mode == v1.JitGrantState_JIT_GRANT_STATE_ACTIVE || customer != apr.GetQuorum().GetRequireClientProdCosign() ||
		proof.ReferenceID != r.ReferenceID || proof.WorkItemID != r.WorkItemID || r.Duration != jitDuration(proof.Policy, r.Duration) {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("temporary access policy or ticket link changed, request access again"))
	}
	return s.State.activateJIT(ctx, r, now)
}

func (s *ControlPlaneServer) RequestJitElevation(ctx context.Context, req *connect.Request[v1.RequestJitElevationRequest]) (*connect.Response[v1.RequestJitElevationResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("only MSP operators may request JIT elevation"))
	}
	ref, justification := strings.TrimSpace(req.Msg.VerifiedWorkItemId), strings.TrimSpace(req.Msg.Justification)
	if ref == "" || justification == "" || req.Msg.DurationSeconds < 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a reference, justification and nonnegative duration are required"))
	}
	t, found, err := s.State.LookupTenantInternal(ctx, req.Msg.TenantId)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	if !found || t.Status != v1.TenantStatus_TENANT_STATUS_ACTIVE {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("active tenant not found"))
	}
	if err := s.State.checkJITEligibility(ctx, t.Id, caller.SubjectID); err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, caller, t.Id, openmspv1connect.PartyServiceRequestJitElevationProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.RequestJitElevationResponse, error) {
		db := s.State.PGStore
		if db == nil {
			s.State.mu.Lock()
			defer s.State.mu.Unlock()
		}
		proof, err := s.jitEvidence(ctx, t.Id, ref)
		if err != nil {
			return nil, err
		}
		mode := jitAccessMode(proof.Policy)
		now := time.Now().UTC()
		request := jitRequest{
			TenantID: t.Id, SubjectID: caller.SubjectID, ReferenceID: proof.ReferenceID, WorkItemID: proof.WorkItemID,
			Justification: justification, Duration: jitDuration(proof.Policy, req.Msg.DurationSeconds),
		}
		res := &v1.RequestJitElevationResponse{TenantId: t.Id, State: mode}
		var approval *v1.ApprovalRequestSummary
		if mode == v1.JitGrantState_JIT_GRANT_STATE_ACTIVE {
			if err := s.State.activateJIT(ctx, request, now); err != nil {
				return nil, err
			}
			res.ExpiresAt = timestamppb.New(now.Add(time.Duration(request.Duration) * time.Second))
		} else {
			approval, err = request.approval(mode, now)
			if err != nil {
				return nil, err
			}
			res.PendingApprovalRequestId = approval.Id
			res.ExpiresAt = timestamppb.New(approval.ExpiresAt.AsTime())
		}
		const action = "jit.elevation_requested"
		target := "openmsp://tenant/" + t.Id
		fields := map[string]any{
			"verified_ticket_ref": proof.ReferenceID, "verified_work_item_id": proof.WorkItemID,
			"approval_request_id": res.PendingApprovalRequestId, "state": mode.String(),
			"duration_seconds": request.Duration, "justification": justification,
		}
		if db == nil {
			if approval != nil {
				s.State.approvals[approval.Id] = approval
				s.State.emitDeltaLocked(t.Id, v1.SyncCollection_SYNC_COLLECTION_APPROVALS, approval.Id, 1, v1.DeltaKind_DELTA_KIND_UPSERT, approval)
			}
			res.AuditSeal = s.State.appendAuditLocked(t.Id, caller, action, target, fields)
		} else {
			sess := sessionFromAuthMap(caller, map[string]bool{t.Id: true}, t.ProviderId, t.Id)
			if approval != nil {
				in := s.State.BuildAuditInput(t.Id, caller, action, target, fields)
				entry, err := db.CreateApprovalRequestWithAudit(ctx, sess, approval, true, &in)
				if err != nil {
					return nil, mapStoreErrorToConnect(err)
				}
				res.AuditSeal = auditEntryToProto(*entry)
			} else {
				res.AuditSeal, err = s.State.AppendAuditContext(ctx, sess, t.Id, caller, action, target, fields)
				if err != nil {
					return nil, mapStoreErrorToConnect(err)
				}
			}
		}
		res.Consistency = s.State.nextConsistency()
		return res, nil
	})
}

func (s *ControlPlaneServer) RevokeJitElevation(ctx context.Context, req *connect.Request[v1.RevokeJitElevationRequest]) (*connect.Response[v1.RevokeJitElevationResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	t, exists, err := s.State.LookupTenantInternal(ctx, req.Msg.TenantId)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	if !exists || t.Status == v1.TenantStatus_TENANT_STATUS_SHREDDED {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("tenant not found"))
	}
	tenantID := t.Id
	isOwnClientAdmin := caller.Role == "client_admin" && caller.BoundTenantID == tenantID
	if !caller.IsMSP() && !isOwnClientAdmin {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("not authorized to revoke JIT elevation"))
	}
	if isOwnClientAdmin {
		if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageTenantAdmin, true); err != nil {
			return nil, err
		}
	}

	return runIdempotent(ctx, s.State, caller, tenantID, openmspv1connect.PartyServiceRevokeJitElevationProcedure, req.Msg.IdempotencyKey, req.Msg, func(ctx context.Context) (*v1.RevokeJitElevationResponse, error) {
		state := s.State
		if state.PGStore == nil {
			state.mu.Lock()
			defer state.mu.Unlock()
		}
		request := commandDelivery{Action: "revoke_jit", Actor: caller.SubjectID}
		if isOwnClientAdmin {
			request = commandDelivery{Action: "revoke_tenant_jit"}
		}
		if state.PGStore != nil || state.Authz != nil {
			if err := state.submitDelivery(ctx, tenantID, request); err != nil {
				return nil, connect.NewError(connect.CodeUnavailable, err)
			}
		}
		const action = "jit.elevation_revoked"
		target := "openmsp://tenant/" + tenantID
		fields := map[string]any{"revoked_by": caller.SubjectID, "revoked_all_tenant_jit": isOwnClientAdmin}
		var seal *v1.AuditSeal
		if state.PGStore != nil {
			if state.StreamBus != nil {
				if err := state.submitDelivery(ctx, tenantID, commandDelivery{Action: "jit_tombstone", EventID: id.NewV7()}); err != nil {
					return nil, mapStoreErrorToConnect(err)
				}
			}
			sess := sessionFromAuthMap(caller, map[string]bool{tenantID: true}, t.ProviderId, tenantID)
			var err error
			seal, err = state.AppendAuditContext(ctx, sess, tenantID, caller, action, target, fields)
			if err != nil {
				return nil, mapStoreErrorToConnect(err)
			}
		} else {
			for key, g := range state.jitGrants {
				if g.TenantID == tenantID && (isOwnClientAdmin || g.SubjectID == caller.SubjectID) {
					delete(state.jitGrants, key)
				}
			}
			state.emitDeltaLocked(tenantID, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, "*", 0, v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE, nil)
			seal = state.appendAuditLocked(tenantID, caller, action, target, fields)
		}
		return &v1.RevokeJitElevationResponse{Consistency: state.nextConsistency(), AuditSeal: seal}, nil
	})
}
