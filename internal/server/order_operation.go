package server

import (
	"context"
	"encoding/json"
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
			return s.advanceOrderInMemory(r)
		}
		out, change, err := s.State.PGStore.AdvanceServiceOrderOperation(ctx, sess, r)
		if err != nil {
			return nil, err
		}
		if change != nil && s.State.Authz != nil && change.Kind == "node_upsert" {
			if err := s.State.updateRelationships(ctx, r.TenantId, []authz.Relationship{cfsAnchor(r.TenantId, change.SubjectURI)}, false); err != nil {
				return nil, err
			}
		}
		return out, nil
	})
}

func cfsAnchor(tenant, uri string) authz.Relationship {
	return authz.Relationship{ResourceType: authz.TypeCustomerFacingService, ResourceID: authz.SafeObjectID("cfs:"+tenant, uri), Relation: "tenant", SubjectType: authz.TypeTenantOrg, SubjectID: tenant}
}

func (s *ControlPlaneServer) advanceOrderInMemory(r *v1.AdvanceServiceOrderOperationRequest) (*v1.AdvanceServiceOrderOperationResponse, error) {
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
	if change != nil {
		kind := v1.AssertionKind_ASSERTION_KIND_NODE_UPSERT
		if change.Kind == "node_retire" {
			kind = v1.AssertionKind_ASSERTION_KIND_NODE_RETIRE
		}
		attrs, err := json.Marshal(change.Attributes)
		if err != nil {
			return nil, err
		}
		in := &v1.GraphAssertionInput{AssertionKind: kind, FreshnessPolicy: v1.FreshnessPolicy_FRESHNESS_POLICY_HUMAN_ATTESTED, AttributesJson: string(attrs)}
		if err := s.applyMemoryAssertionLocked(*change, in); err != nil {
			return nil, err
		}
	}
	if r.Command != serviceorder.Inspect {
		s.State.orderJournals[op.Item.Id] = op.Journal
	}
	return out, nil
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
