package serviceorder

import (
	"errors"
	"fmt"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

const (
	Checkpoint  = v1.OrderOperationCommand_ORDER_OPERATION_COMMAND_CHECKPOINT
	Inspect     = v1.OrderOperationCommand_ORDER_OPERATION_COMMAND_INSPECT
	Reserve     = v1.OrderOperationCommand_ORDER_OPERATION_COMMAND_RESERVE
	Record      = v1.OrderOperationCommand_ORDER_OPERATION_COMMAND_RECORD
	Publish     = v1.OrderOperationCommand_ORDER_OPERATION_COMMAND_PUBLISH
	Ready       = v1.OrderOperationPhase_ORDER_OPERATION_PHASE_READY
	Submitting  = v1.OrderOperationPhase_ORDER_OPERATION_PHASE_SUBMITTING
	Applied     = v1.OrderOperationPhase_ORDER_OPERATION_PHASE_APPLIED
	Fulfilled   = v1.OrderOperationPhase_ORDER_OPERATION_PHASE_FULFILLED
	Reversing   = v1.OrderOperationPhase_ORDER_OPERATION_PHASE_REVERSING
	Reversed    = v1.OrderOperationPhase_ORDER_OPERATION_PHASE_REVERSED
	Compensated = v1.OrderOperationPhase_ORDER_OPERATION_PHASE_COMPENSATED
	Rejected    = v1.OrderOperationPhase_ORDER_OPERATION_PHASE_REJECTED
	Partial     = v1.OrderOperationPhase_ORDER_OPERATION_PHASE_PARTIAL
)

var ErrReconcile = errors.New("service order requires reconciliation")

type Journal struct {
	Grant            *v1.OrderRoleGrant       `json:"grant,omitempty"`
	Phase            v1.OrderOperationPhase   `json:"phase"`
	Attempt          string                   `json:"attempt,omitempty"`
	Execution        string                   `json:"execution,omitempty"`
	Prior            *v1.ServiceOrderSnapshot `json:"prior,omitempty"`
	PriorDisplayName string                   `json:"prior_display_name,omitempty"`
	PriorAssertion   int64                    `json:"prior_assertion,omitempty"`
	Receipt          *v1.ServiceOrderReceipt  `json:"receipt,omitempty"`
	ReverseReceipt   *v1.ServiceOrderReceipt  `json:"reverseReceipt,omitempty"`
	Published        bool                     `json:"published,omitempty"`
}

type Operation struct {
	Requester string
	Plan      Plan
	Item      *v1.ServiceOrderItem
	Journal
}

func Validate(req *v1.AdvanceServiceOrderOperationRequest) error {
	if !id.IsUUID(req.TenantId) || !id.IsUUID(req.OrderWorkItemId) || !id.IsUUID(req.AgentExecutionId) || !id.IsUUID(req.AttemptId) || !codePattern.MatchString(req.ItemCode) {
		return errors.New("invalid order, item, execution or attempt")
	}
	switch req.Command {
	case Inspect, Reserve, Publish:
		if req.Receipt != nil {
			return errors.New("only record and checkpoint can carry a receipt")
		}
	case Record, Checkpoint:
		r := req.Receipt
		if r == nil || proto.Size(r) > 16384 || len(r.Resources) > 8 || (r.Rejected && (r.Partial || len(r.Resources) > 0)) || (req.Compensate && (r.Rejected || r.Partial)) {
			return errors.New("invalid provider receipt")
		}
		if !r.Rejected && strings.TrimSpace(r.Reference) == "" {
			return errors.New("provider receipt requires a reference")
		}
		for _, ref := range r.Resources {
			if ref.GetName() == "" || ref.Kind == "" || ref.ApiVersion == "" || ref.Uid == "" || ref.ResourceVersion == "" {
				return errors.New("incomplete provider resource identity")
			}
		}
	default:
		return errors.New("unsupported order operation command")
	}
	return nil
}

// Each direction runs as a separate tracked child. The recording worker may
// still return evidence after cancellation, but may not acquire a new write.
func (o Operation) Authorize(r *v1.AdvanceServiceOrderOperationRequest, ex *v1.AgentExecution, orderState string) error {
	childID := WorkflowID(r.TenantId, r.OrderWorkItemId) + "-item-" + r.ItemCode
	if o.Item == nil || o.Item.TemporalChildWfId != childID || o.Item.ItemCode != r.ItemCode || !o.Plan.Valid() || !id.IsUUID(o.Item.Id) || Action(o.Item.OrderAction) == "" || !cfsPattern.MatchString(o.Item.TargetCfsUri) {
		return execution.ErrStaleOperation
	}
	if r.Compensate {
		childID += ":compensate"
	}
	if ex == nil || ex.Id != r.AgentExecutionId || ex.TenantId != r.TenantId || ex.WorkItemId != r.OrderWorkItemId || ex.TemporalWorkflowId != childID || ex.TemporalRunId == "" {
		return execution.ErrStaleOperation
	}
	if r.Command != Record && r.Command != Checkpoint && r.Command != Inspect && (ex.CompletedAt != nil || execution.IsTerminal(ex.Status)) {
		return execution.ErrAlreadyFinished
	}
	if (r.Command == Reserve || r.Command == Publish) && orderState != "IN_PROGRESS" {
		return execution.ErrStaleOperation
	}
	if !r.Compensate && r.Command == Reserve && o.Item.ItemState != "ACKNOWLEDGED" && o.Phase != Fulfilled {
		return execution.ErrStaleOperation
	}
	return nil
}

type LoadPrevious func(itemID string) (Operation, error)
type LoadNode func() (graph.NodeSnapshot, bool, error)

// Advance computes the next durable state and at most one inventory write.
// Callers hold the item lock and commit both together. Only the reserving
// activity attempt can submit, even when its reply was lost.
func (o *Operation) Advance(r *v1.AdvanceServiceOrderOperationRequest, load LoadNode, previous LoadPrevious, now time.Time) (*v1.AdvanceServiceOrderOperationResponse, *graph.Assertion, error) {
	if o.Phase == 0 {
		o.Phase = Ready
	}
	before := o.Phase
	var change *graph.Assertion
	var err error
	switch r.Command {
	case Inspect:
	case Reserve:
		if r.Compensate {
			err = o.reserveReverse(r, load)
		} else if o.Phase == Ready {
			err = o.reserve(r, load, previous, now)
		}
	case Record, Checkpoint:
		err = o.record(r)
	case Publish:
		change, err = o.publish(r, load, now)
	default:
		return nil, nil, execution.ErrStaleOperation
	}
	if err != nil {
		return nil, nil, err
	}
	admitted := r.Command == Reserve && before != o.Phase && o.owns(r) && (r.Compensate && o.Phase == Reversing || !r.Compensate && o.Phase == Submitting)
	return &v1.AdvanceServiceOrderOperationResponse{
		OperationId: o.Item.Id, Phase: o.Phase, Admitted: admitted, Item: proto.Clone(o.Item).(*v1.ServiceOrderItem),
		Provisioner: o.Plan.Provisioner, ConnectorBindingId: o.Plan.BindingID, ConnectorBindingVersion: o.Plan.BindingVersion,
		Grant: o.Grant, Prior: o.Prior, Receipt: o.Receipt, InventoryPublished: o.Published,
	}, change, nil
}

func (o Operation) owns(r *v1.AdvanceServiceOrderOperationRequest) bool {
	return o.Attempt == r.AttemptId && o.Execution == r.AgentExecutionId
}

func (o *Operation) reserveReverse(r *v1.AdvanceServiceOrderOperationRequest, load LoadNode) error {
	if o.Published && o.Phase == Fulfilled {
		node, _, err := load()
		if err != nil {
			return err
		}
		if !o.ownsPublishedTarget(node) {
			return fmt.Errorf("%w: service changed since this order", ErrReconcile)
		}
	}
	switch o.Phase {
	case Ready, Rejected:
		// Seal against a slow forward activity that has not reserved yet.
		o.Phase = Compensated
	case Submitting:
		return fmt.Errorf("%w: provider submission has no receipt", ErrReconcile)
	case Applied, Partial, Fulfilled:
		if o.Plan.Provisioner == Inventory || Action(o.Item.OrderAction) == "noChange" {
			o.Phase = Reversed
		} else {
			o.Phase = Reversing
		}
		o.Attempt, o.Execution = r.AttemptId, r.AgentExecutionId
	case Reversing, Reversed, Compensated:
	default:
		return execution.ErrStaleOperation
	}
	return nil
}

func (o *Operation) record(r *v1.AdvanceServiceOrderOperationRequest) error {
	if r.Command == Checkpoint && (r.Compensate || r.Receipt.Rejected || !r.Receipt.Partial || len(r.Receipt.Resources) == 0) {
		return execution.ErrStaleOperation
	}
	if !o.owns(r) {
		return execution.ErrStaleOperation
	}
	if r.Compensate {
		switch o.Phase {
		case Reversing:
			o.ReverseReceipt = proto.Clone(r.Receipt).(*v1.ServiceOrderReceipt)
			o.Phase = Reversed
		case Reversed, Compensated:
			if !proto.Equal(o.ReverseReceipt, r.Receipt) {
				return execution.ErrStaleOperation
			}
		default:
			return execution.ErrStaleOperation
		}
		return nil
	}
	if o.Phase != Submitting {
		if (o.Phase == Applied || o.Phase == Fulfilled || o.Phase == Partial || o.Phase == Rejected) && proto.Equal(o.Receipt, r.Receipt) {
			return nil
		}
		return execution.ErrStaleOperation
	}
	// Resource identities accumulate in provider order. A retry cannot
	// erase a UID already committed by an earlier checkpoint.
	if o.Receipt != nil {
		if r.Receipt.Reference != o.Receipt.Reference || len(r.Receipt.Resources) < len(o.Receipt.Resources) {
			return execution.ErrStaleOperation
		}
		for i, prev := range o.Receipt.Resources {
			if !proto.Equal(prev, r.Receipt.Resources[i]) {
				return execution.ErrStaleOperation
			}
		}
	}
	o.Receipt = proto.Clone(r.Receipt).(*v1.ServiceOrderReceipt)
	if r.Command == Checkpoint {
		return nil
	}
	switch {
	case r.Receipt.Rejected:
		o.Phase = Rejected
	case r.Receipt.Partial:
		o.Phase = Partial
	default:
		o.Phase = Applied
	}
	return nil
}

// A subsequent order cannot take the same service while the first order
// might still undo a successful child. Uncertain outcomes stay reserved.
func (j Journal) HoldsTarget(orderState string) bool {
	switch j.Phase {
	case 0, Ready, Compensated, Rejected:
		return false
	case Fulfilled:
		return j.Published && orderState != "COMPLETED"
	default:
		return true
	}
}
