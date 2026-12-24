package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *ControlPlaneServer) BroadcastSwarmUpdate(ctx context.Context, req *connect.Request[v1.BroadcastSwarmUpdateRequest]) (*connect.Response[v1.BroadcastSwarmUpdateResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if !caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("MSP role required"))
	}
	msg := req.Msg
	if strings.TrimSpace(msg.IdempotencyKey) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("idempotency_key is required for broadcasts"))
	}
	tenant := s.State.ResolveTenantIDContext(ctx, msg.MasterTenantId)
	master, sess, err := s.loadAuthorizedWorkItemContext(ctx, caller, tenant, msg.MasterWorkItemId, PermManageWorkItemOps, true, "")
	if err != nil {
		return nil, err
	}
	return s.broadcastSwarm(ctx, caller, sess, master, msg)
}

// The recipient snapshot, each child and the final audit have separate commit
// points. A retry never adds late joiners or repeats a committed comment.
func (s *ControlPlaneServer) broadcastSwarm(ctx context.Context, caller CallerPrincipal, sess postgres.SessionContext, master *v1.WorkItem, msg *v1.BroadcastSwarmUpdateRequest) (*connect.Response[v1.BroadcastSwarmUpdateResponse], error) {
	const method = openmspv1connect.OperationsServiceBroadcastSwarmUpdateProcedure
	plan, err := runIdempotent(ctx, s.State, caller, master.TenantId, method+"/recipients", msg.IdempotencyKey, msg, func(ctx context.Context) (*v1.BroadcastSwarmUpdateResponse, error) {
		children, err := s.swarmChildren(ctx, caller, sess, master.TenantId, master.Id)
		if err != nil {
			return nil, err
		}
		result := &v1.BroadcastSwarmUpdateResponse{OperationId: id.NewV7()}
		for _, child := range children {
			if child.PropagateSanitizedUpdates {
				result.Outcomes = append(result.Outcomes, &v1.SwarmChildOutcome{ChildTenantId: child.ChildTenantId, ChildWorkItemId: child.ChildWorkItemId})
			}
		}
		return result, nil
	})
	if err != nil {
		return nil, err
	}
	response := plan.Msg
	failed := 0
	for i, target := range response.Outcomes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		tenant, ticket := target.ChildTenantId, target.ChildWorkItemId
		key := response.OperationId + "/" + ticket
		res, err := runIdempotent(ctx, s.State, caller, tenant, method+"/child", key, msg, func(ctx context.Context) (*v1.SwarmChildOutcome, error) {
			if err := s.State.CheckPermissionContext(ctx, caller, tenant, PermManageWorkItemOps, true); err != nil {
				return nil, err
			}
			changed, err := s.applyBroadcast(ctx, caller, sess, master, msg, target, key)
			if err != nil {
				return nil, err
			}
			status := v1.SwarmChildStatus_SWARM_CHILD_STATUS_SKIPPED
			if changed {
				status = v1.SwarmChildStatus_SWARM_CHILD_STATUS_UPDATED
			}
			return &v1.SwarmChildOutcome{ChildTenantId: tenant, ChildWorkItemId: ticket, Status: status}, nil
		})
		if err != nil {
			failed++
			target.Status = v1.SwarmChildStatus_SWARM_CHILD_STATUS_FAILED
			target.ErrorCode = connect.CodeOf(err).String()
			continue
		}
		response.Outcomes[i] = res.Msg
		if res.Msg.Status == v1.SwarmChildStatus_SWARM_CHILD_STATUS_UPDATED {
			response.UpdatedChildTicketCount++
		}
	}
	if failed != 0 {
		detail, err := connect.NewErrorDetail(response)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		failure := connect.NewError(connect.CodeAborted, fmt.Errorf("broadcast %s updated %d tickets and failed on %d, retry with the same key", response.OperationId, response.UpdatedChildTicketCount, failed))
		failure.AddDetail(detail)
		return nil, failure
	}
	return runIdempotent(ctx, s.State, caller, master.TenantId, method, response.OperationId, msg, func(ctx context.Context) (*v1.BroadcastSwarmUpdateResponse, error) {
		seal, err := s.State.AppendAuditContext(ctx, sess, master.TenantId, caller, "swarm.broadcast", "openmsp://swarm/"+master.Id, map[string]any{
			"operation_id": response.OperationId, "updated_count": response.UpdatedChildTicketCount, "resolve_all": msg.ResolveAllChildren,
		})
		if err != nil {
			return nil, err
		}
		response.AuditSeal = seal
		return response, nil
	})
}

func (s *ControlPlaneServer) swarmChildren(ctx context.Context, caller CallerPrincipal, sess postgres.SessionContext, tenant, masterID string) ([]*v1.SwarmChildSummary, error) {
	if s.State.PGStore != nil {
		return s.State.PGStore.ListIncidentSwarmChildren(ctx, sess, sess.ProviderID, tenant, masterID)
	}
	s.State.mu.RLock()
	defer s.State.mu.RUnlock()
	if owner, has := s.State.swarmMasters[masterID]; has && owner != tenant {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("swarm master not found"))
	}
	var out []*v1.SwarmChildSummary
	for _, child := range s.State.swarmChildren[masterID] {
		if s.State.CanAccessTenantLocked(caller, child.ChildTenantId) {
			out = append(out, proto.Clone(child).(*v1.SwarmChildSummary))
		}
	}
	return out, nil
}

func (s *ControlPlaneServer) applyBroadcast(ctx context.Context, caller CallerPrincipal, sess postgres.SessionContext, master *v1.WorkItem, msg *v1.BroadcastSwarmUpdateRequest, target *v1.SwarmChildOutcome, key string) (bool, error) {
	tenant, ticket := target.ChildTenantId, target.ChildWorkItemId
	entry := &v1.TimelineEntry{
		Id: id.DeterministicV5("swarm/" + key), TenantId: tenant, WorkItemId: ticket, EntryType: "SWARM_BROADCAST",
		Visibility:        v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		AuthorPseudonymId: caller.SubjectID, AuthorKind: "human", CreatedAt: timestamppb.Now(),
	}
	if s.State.PGStore == nil {
		updated, err := s.applyMemoryBroadcast(ctx, master.Id, msg, entry)
		if err == nil && updated && msg.ResolveAllChildren {
			err = s.autoResolveOnCallForTarget(ctx, caller, tenant, ticket, "", "swarm_resolved")
		}
		return updated, err
	}

	enabled, err := s.State.PGStore.SwarmChildEnabled(ctx, sess, master.TenantId, master.Id, tenant, ticket)
	if err != nil || !enabled {
		return false, err
	}
	sess.AuthorizedTenantIDs = []string{tenant}
	sess.WriteTenantID = tenant
	entry.BodyTokenizedMd = s.State.TokenizeTextContext(ctx, sess, tenant, msg.SanitizedPublicMessageMd)
	if !msg.ResolveAllChildren {
		_, _, err := s.State.PGStore.AppendTimelineEntry(ctx, sess, entry, nil)
		return err == nil, err
	}
	child, err := s.State.PGStore.GetWorkItem(ctx, sess, tenant, ticket)
	if err != nil {
		return false, err
	}
	version := child.Version
	if err := s.prepareSwarmResolution(ctx, child, entry); err != nil {
		return false, err
	}
	_, _, _, err = s.State.PGStore.UpdateWorkItemCAS(ctx, sess, postgres.UpdateWorkItemCASInput{
		WorkItem: child, ExpectedVersion: version, TimelineEntry: entry, EmitWAL: true,
		AutoResolvePagesActorID: caller.SubjectID,
		BuildPageSignalJSON:     buildOnCallResolveSignalJSON(tenant, caller.SubjectID, "swarm_resolved"),
	})
	return err == nil, err
}

func (s *ControlPlaneServer) applyMemoryBroadcast(ctx context.Context, masterID string, msg *v1.BroadcastSwarmUpdateRequest, entry *v1.TimelineEntry) (bool, error) {
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	for _, link := range s.State.swarmChildren[masterID] {
		if link.ChildWorkItemId != entry.WorkItemId || link.ChildTenantId != entry.TenantId || !link.PropagateSanitizedUpdates {
			continue
		}
		child := s.State.workItems[link.ChildWorkItemId]
		if child == nil || child.TenantId != link.ChildTenantId {
			return false, connect.NewError(connect.CodeNotFound, errors.New("child work item not found"))
		}
		// Page delivery can fail after the in-memory comment was appended.
		for _, prior := range s.State.timelines[child.Id] {
			if prior.Id == entry.Id {
				return true, nil
			}
		}
		if msg.ResolveAllChildren {
			if err := s.prepareSwarmResolution(ctx, child, entry); err != nil {
				return false, err
			}
			link.LifecycleState = child.LifecycleState
			s.State.emitDeltaLocked(child.TenantId, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS, child.Id, child.Version, v1.DeltaKind_DELTA_KIND_UPSERT, child)
		}
		entry.BodyTokenizedMd = s.State.tokenizeTextLocked(child.TenantId, msg.SanitizedPublicMessageMd)
		s.State.timelines[child.Id] = append(s.State.timelines[child.Id], entry)
		return true, nil
	}
	return false, nil
}

func (s *ControlPlaneServer) prepareSwarmResolution(ctx context.Context, child *v1.WorkItem, entry *v1.TimelineEntry) error {
	if child.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER {
		return connect.NewError(connect.CodeFailedPrecondition, errors.New("service orders cannot be resolved by a swarm"))
	}
	target, err := canonicalizeTargetLifecycleState(child.Kind, "RESOLVED")
	if err != nil {
		return err
	}
	entry.StatusChangeReason = "Resolved via Major Incident Swarm broadcast"
	if s.State.PGStore == nil {
		schedule, err := s.State.workItemSLA(ctx, postgres.SessionContext{}, child)
		if err != nil {
			return err
		}
		entry.FromLifecycleState = applyWorkItemStateTransitionTimers(child, target, entry.StatusChangeReason, nil, entry.CreatedAt, schedule)
	} else {
		entry.FromLifecycleState = setWorkItemState(child, target, entry.StatusChangeReason, nil, entry.CreatedAt)
	}
	entry.ToLifecycleState = child.LifecycleState
	return nil
}
