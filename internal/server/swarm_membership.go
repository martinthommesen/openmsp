package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	rpc "github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
)

type swarmCommand struct {
	scope    tenantScope
	pair     postgres.SwarmTickets
	expected string
}

func (s *ControlPlaneServer) swarmCommand(ctx context.Context, h http.Header, key, masterTenant, master, childTenant, child, expected string) (swarmCommand, error) {
	scope, err := s.State.operatorCommandScope(ctx, h, masterTenant, key)
	if err != nil {
		return swarmCommand{}, err
	}
	if !scope.caller.IsMSP() {
		return swarmCommand{}, connect.NewError(connect.CodePermissionDenied, errors.New("MSP role required"))
	}
	childTenant = s.State.ResolveTenantIDContext(ctx, childTenant)
	if childTenant != scope.tenant {
		if err := s.State.CheckPermissionContext(ctx, scope.caller, childTenant, PermManageWorkItemOps, true); err != nil {
			return swarmCommand{}, err
		}
		// Both tickets must be visible in the transaction. Membership writes
		// stay bound to the master tenant.
		scope.session.AuthorizedTenantIDs = []string{scope.tenant, childTenant}
	}
	m, err := s.ticketRef(ctx, scope, master)
	if err != nil {
		return swarmCommand{}, err
	}
	childScope := scope
	childScope.tenant = childTenant
	c, err := s.ticketRef(ctx, childScope, child)
	if err != nil {
		return swarmCommand{}, err
	}
	if m.ID == c.ID {
		return swarmCommand{}, connect.NewError(connect.CodeInvalidArgument, errors.New("a ticket cannot join its own swarm"))
	}
	if expected != "" && !id.IsUUID(expected) {
		return swarmCommand{}, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid swarm membership ID"))
	}
	return swarmCommand{scope: scope, pair: postgres.SwarmTickets{MasterTenantID: scope.tenant, MasterID: m.ID, ChildTenantID: childTenant, ChildID: c.ID}, expected: strings.ToLower(expected)}, nil
}

func (s *ControlPlaneServer) AttachToMajorIncidentSwarm(ctx context.Context, req *connect.Request[v1.AttachToMajorIncidentSwarmRequest]) (*connect.Response[v1.AttachToMajorIncidentSwarmResponse], error) {
	m := req.Msg
	cmd, err := s.swarmCommand(ctx, req.Header(), m.IdempotencyKey, m.MasterTenantId, m.MasterWorkItemId, m.ChildTenantId, m.ChildWorkItemId, m.ExpectedMembershipId)
	if err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, cmd.scope.caller, cmd.scope.tenant, rpc.OperationsServiceAttachToMajorIncidentSwarmProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.AttachToMajorIncidentSwarmResponse, error) {
		next := &v1.SwarmChildSummary{MembershipId: id.NewV7(), ChildTenantId: cmd.pair.ChildTenantID, ChildWorkItemId: cmd.pair.ChildID, PropagateSanitizedUpdates: m.PropagateSanitizedUpdates}
		seal, err := s.State.saveSwarmMember(ctx, cmd, next)
		if err != nil {
			return nil, err
		}
		return &v1.AttachToMajorIncidentSwarmResponse{AuditSeal: seal, MembershipId: next.MembershipId}, nil
	})
}

func (s *ControlPlaneServer) DetachFromMajorIncidentSwarm(ctx context.Context, req *connect.Request[v1.DetachFromMajorIncidentSwarmRequest]) (*connect.Response[v1.DetachFromMajorIncidentSwarmResponse], error) {
	m := req.Msg
	if m.MembershipId == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("the current membership ID is required"))
	}
	cmd, err := s.swarmCommand(ctx, req.Header(), m.IdempotencyKey, m.MasterTenantId, m.MasterWorkItemId, m.ChildTenantId, m.ChildWorkItemId, m.MembershipId)
	if err != nil {
		return nil, err
	}
	return runIdempotent(ctx, s.State, cmd.scope.caller, cmd.scope.tenant, rpc.OperationsServiceDetachFromMajorIncidentSwarmProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.DetachFromMajorIncidentSwarmResponse, error) {
		seal, err := s.State.saveSwarmMember(ctx, cmd, nil)
		if err != nil {
			return nil, err
		}
		return &v1.DetachFromMajorIncidentSwarmResponse{AuditSeal: seal}, nil
	})
}

// An absent next membership detaches the reviewed child.
func (st *State) saveSwarmMember(ctx context.Context, cmd swarmCommand, next *v1.SwarmChildSummary) (*v1.AuditSeal, error) {
	pair, scope := cmd.pair, cmd.scope
	var members []*v1.SwarmChildSummary
	var index int
	if db := st.PGStore; db != nil {
		var err error
		if next != nil {
			err = db.AttachToIncidentSwarm(ctx, scope.session, pair, cmd.expected, next.MembershipId, next.PropagateSanitizedUpdates)
		} else {
			err = db.DetachFromIncidentSwarm(ctx, scope.session, pair, cmd.expected)
		}
		if err != nil {
			return nil, err
		}
	} else {
		st.mu.Lock()
		defer st.mu.Unlock()
		members = st.swarmChildren[pair.MasterID]
		index = slices.IndexFunc(members, func(m *v1.SwarmChildSummary) bool {
			return m.ChildWorkItemId == pair.ChildID && m.ChildTenantId == pair.ChildTenantID
		})
		if cmd.expected == "" && index >= 0 {
			return nil, postgres.ErrRelationshipExists
		}
		if cmd.expected != "" && (index < 0 || members[index].MembershipId != cmd.expected) {
			return nil, postgres.ErrVersionConflict
		}
	}
	action := "swarm.child_detached"
	payload := map[string]any{"child_work_item_id": pair.ChildID, "child_tenant_id": pair.ChildTenantID, "previous_membership_id": cmd.expected}
	if next != nil {
		action = "swarm.child_attached"
		if cmd.expected != "" {
			action = "swarm.propagation_updated"
		}
		payload["membership_id"] = next.MembershipId
		payload["propagate_sanitized_updates"] = next.PropagateSanitizedUpdates
	}
	seal, err := st.commandAudit(ctx, scope, action, "openmsp://swarm/"+pair.MasterID, payload)
	if err != nil {
		return nil, err
	}
	if st.PGStore == nil {
		switch {
		case next == nil:
			st.swarmChildren[pair.MasterID] = slices.Delete(members, index, index+1)
		case index < 0:
			st.swarmChildren[pair.MasterID] = append(members, next)
		default:
			members[index] = next
		}
	}
	return seal, nil
}

func (s *ControlPlaneServer) ListSwarmChildren(ctx context.Context, req *connect.Request[v1.ListSwarmChildrenRequest]) (*connect.Response[v1.ListSwarmChildrenResponse], error) {
	scope, err := s.State.tenantScope(ctx, req.Header(), req.Msg.MasterTenantId, PermReadOperational, false)
	if err != nil {
		return nil, err
	}
	if !scope.caller.IsMSP() {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("MSP role required"))
	}
	master, err := s.ticketRef(ctx, scope, req.Msg.MasterWorkItemId)
	if err != nil {
		return nil, err
	}
	// A swarm may span tenants. Include only children in the operator's
	// current read grants, just as broadcast uses its current write grants.
	if s.State.PGStore != nil {
		scope.session, err = s.State.SessionForCallerContext(ctx, scope.caller, PermReadOperational, "", false, ExtractMinZedToken(req.Header()))
		if err != nil {
			return nil, err
		}
	}
	out, err := s.swarmChildren(ctx, scope, master.ID, PermReadOperational)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	paged, pageResp, err := paginateSlice(out, req.Msg.Page)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.ListSwarmChildrenResponse{Children: paged, Page: pageResp}), nil
}

func (s *ControlPlaneServer) swarmChildren(ctx context.Context, scope tenantScope, masterID string, perm Permission) ([]*v1.SwarmChildSummary, error) {
	st := s.State
	if st.PGStore != nil {
		return st.PGStore.ListIncidentSwarmChildren(ctx, scope.session, scope.tenant, masterID)
	}
	allowed, err := st.AuthorizedTenantMapContext(ctx, scope.caller, perm, perm == PermManageWorkItemOps, "")
	if err != nil {
		return nil, err
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	var out []*v1.SwarmChildSummary
	for _, child := range st.swarmChildren[masterID] {
		if !allowed[child.ChildTenantId] {
			continue
		}
		current := proto.CloneOf(child)
		if wi := st.workItems[current.ChildWorkItemId]; wi != nil && wi.TenantId == child.ChildTenantId {
			current.ChildDisplayKey = wi.DisplayKey
			current.LifecycleState = wi.LifecycleState
		}
		out = append(out, current)
	}
	return out, nil
}
