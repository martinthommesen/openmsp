package server

import (
	"context"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
)

func (s *ControlPlaneServer) AdvanceServiceOrderOperation(ctx context.Context, req *connect.Request[v1.AdvanceServiceOrderOperationRequest]) (*connect.Response[v1.AdvanceServiceOrderOperationResponse], error) {
	r := req.Msg
	caller, sess, err := s.executionWorker(ctx, req.Header(), r.TenantId)
	if err != nil {
		return nil, err
	}
	if err := serviceorder.Validate(r); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	// The journal is the receipt. A read or retry must always see its latest
	// phase, never a cached permission to submit.
	return runIdempotent(ctx, s.State, caller, r.TenantId, openmspv1connect.OperationsServiceAdvanceServiceOrderOperationProcedure, "", r, func(ctx context.Context) (*v1.AdvanceServiceOrderOperationResponse, error) {
		if s.State.PGStore == nil {
			return s.advanceOrderInMemory(ctx, r)
		}
		out, records, err := s.State.PGStore.AdvanceServiceOrderOperation(ctx, sess, r)
		if err != nil {
			return nil, err
		}
		if err := s.State.syncServiceAnchors(ctx, r.TenantId, records); err != nil {
			return nil, err
		}
		return out, nil
	})
}

func cfsAnchor(tenant, uri string) authz.Relationship {
	return authz.Relationship{ResourceType: authz.TypeCustomerFacingService, ResourceID: authz.SafeObjectID("cfs:"+tenant, uri), Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tenant}
}

func (s *ControlPlaneServer) advanceOrderInMemory(ctx context.Context, r *v1.AdvanceServiceOrderOperationRequest) (*v1.AdvanceServiceOrderOperationResponse, error) {
	s.State.mu.Lock()
	defer s.State.mu.Unlock()
	order := s.State.workItems[r.OrderWorkItemId]
	if order == nil || order.TenantId != r.TenantId {
		return nil, pgx.ErrNoRows
	}
	op, err := s.State.orderOperationLocked(order, r.ItemCode)
	if err != nil {
		return nil, err
	}
	op.Requester = order.RequesterPseudonymId
	previous := func(itemID string) (serviceorder.Operation, error) {
		for _, other := range s.State.workItems {
			if other.TenantId != r.TenantId {
				continue
			}
			for _, line := range other.OrderItems {
				if line.Id == itemID {
					return s.State.orderOperationLocked(other, line.ItemCode)
				}
			}
		}
		return serviceorder.Operation{}, pgx.ErrNoRows
	}
	if err := op.Authorize(r, s.State.agentExecs[r.AgentExecutionId], order.LifecycleState); err != nil {
		return nil, err
	}
	load := func() (graph.NodeSnapshot, bool, error) {
		target := op.Item.TargetCfsUri
		if s.State.Graph.ResolveAliases(r.TenantId, []string{target})[0] != target {
			return graph.NodeSnapshot{}, false, execution.ErrStaleOperation
		}
		if !r.Compensate && r.Command == serviceorder.Reserve {
			for _, other := range s.State.workItems {
				if other.TenantId != r.TenantId || other.Id == order.Id {
					continue
				}
				for _, line := range other.OrderItems {
					if line.TargetCfsUri == op.Item.TargetCfsUri && s.State.orderJournals[line.Id].HoldsTarget(other.LifecycleState) {
						return graph.NodeSnapshot{}, false, execution.ErrStaleOperation
					}
				}
			}
		}
		node, ok := s.State.Graph.GetNode(r.TenantId, op.Item.TargetCfsUri)
		return node, ok, nil
	}
	out, change, err := op.Advance(r, load, previous, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if out.Admitted {
		cb := s.State.connectors[op.Plan.BindingID]
		if cb == nil || !cb.Enabled || cb.ExecutionPlane != "CONTROL_PLANE" || cb.TenantId != r.TenantId || cb.Version != op.Plan.BindingVersion {
			return nil, execution.ErrStaleOperation
		}
	}
	var records []graph.AppliedAssertion
	if change != nil {
		records, err = s.State.applyMemoryAssertionsLocked([]graph.Assertion{*change})
		if err != nil {
			return nil, err
		}
	}
	if r.Command != serviceorder.Inspect {
		s.State.orderJournals[op.Item.Id] = op.Journal
	}
	return out, s.State.syncServiceAnchors(ctx, r.TenantId, records)
}

func (s *State) orderOperationLocked(order *v1.WorkItem, code string) (serviceorder.Operation, error) {
	var op serviceorder.Operation
	input := s.serviceOrders[order.Id]
	if input == nil {
		return op, pgx.ErrNoRows
	}
	for _, item := range order.OrderItems {
		if item.ItemCode == code {
			op.Item = item
			op.Journal = s.orderJournals[item.Id]
			break
		}
	}
	for _, line := range input.Items {
		if line.ItemCode == code && op.Item != nil {
			op.Plan = line.Plan
			return op, nil
		}
	}
	return op, pgx.ErrNoRows
}
