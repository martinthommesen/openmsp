package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type approvalGrant struct {
	sealed string
	edgeID string
}

// The final vote, capability and worker notification describe one action.
// Build that action once and commit it with the approval in the selected store.
type approvalDispatch struct {
	jti              string
	expires          time.Time
	sealedCapability string
	edgeID           string
	zone             string
	task             *execution.EdgeTask
	status           string
	frame            *v1.AgentTraceFrame
	entry            *v1.TimelineEntry
	signal           dispatch.Envelope
}

func (s *State) prepareApprovalDispatch(ctx context.Context, c *approvalChoice, apr *v1.ApprovalRequestSummary, now time.Time) (*approvalDispatch, error) {
	ex := c.execution
	if ex == nil || ex.TemporalWorkflowId == "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the execution has no workflow to notify"))
	}
	// The approval receipt deduplicates this command. A worker's frame ID
	// must never suppress the decision or its change to execution status.
	d := &approvalDispatch{frame: &v1.AgentTraceFrame{Timestamp: timestamppb.New(now)}}
	if apr.Status == "APPROVED" {
		if err := d.grant(ctx, s, c, apr, now); err != nil {
			return nil, err
		}
	} else {
		// Readers stop tailing on the first terminal update. Commit the
		// rejection and the reason before waking the waiting workflow.
		d.status = "APPROVAL_REJECTED"
		detail, err := json.Marshal(map[string]string{
			"executionStatus":   d.status,
			"approvalRequestId": apr.Id,
			"reason":            c.request.DecisionReason,
		})
		if err != nil {
			return nil, err
		}
		d.frame.Phase = v1.TracePhase_TRACE_PHASE_COMPLETE
		d.frame.Summary = fmt.Sprintf("Reviewers rejected %s. %s", apr.McpToolName, c.request.DecisionReason)
		d.frame.TokenizedDetailJson = string(detail)
	}
	d.signal = dispatch.Envelope{
		DispatchKind: "signal_approval",
		TenantID:     apr.TenantId,
		WorkflowID:   ex.TemporalWorkflowId,
		RunID:        ex.TemporalRunId,
		SignalName:   temporal.SignalApprovalDecided,
		ApprovalSignal: &dispatch.ApprovalDecisionSignalPayload{
			TenantID:          apr.TenantId,
			ApprovalRequestID: apr.Id,
			AgentExecutionID:  ex.Id,
			WorkItemID:        apr.WorkItemId,
		},
	}
	return d, nil
}

func (d *approvalDispatch) grant(ctx context.Context, s *State, c *approvalChoice, apr *v1.ApprovalRequestSummary, now time.Time) error {
	d.jti = id.NewV7()
	d.expires = now.Add(execution.EdgeTaskTTL)
	token, err := s.Capabilities.MintAt(crypto.CapabilityClaims{
		JTI:                     d.jti,
		TenantID:                apr.TenantId,
		AgentExecutionID:        apr.AgentExecutionId,
		ConnectorBindingID:      apr.ConnectorBindingId,
		ConnectorBindingVersion: apr.ConnectorBindingVersion,
		MCPToolName:             apr.McpToolName,
		ApprovedInputSHA256:     apr.CurrentPayloadJcsSha256,
		ExpiresAtUnix:           d.expires.Unix(),
	}, now)
	if err != nil {
		return err
	}
	d.frame.TokenizedDetailJson = apr.CurrentPayloadJson
	if cb := c.binding; cb != nil && cb.ExecutionPlane == "EDGE_MTLS" {
		if cb.EdgeZone == "" {
			return errors.New("the approved connector requires an edge zone")
		}
		d.edgeID = grantedEdgeTaskID(apr.TenantId, d.jti)
		d.zone = cb.EdgeZone
		env := &v1.EdgeTaskEnvelope{
			IdempotencyKey:                     "quorum-" + apr.Id,
			McpToolName:                        apr.McpToolName,
			ToolInputJson:                      apr.CurrentPayloadJson,
			ActionCapabilityToken:              token,
			ExpectedTargetPreconditionRevision: apr.ExpectedTargetPreconditionRevision,
			ExpireExecutionAt:                  timestamppb.New(time.Unix(d.expires.Unix(), 0)),
		}
		if err := bindEdgeTask(env, cb); err != nil {
			return err
		}
		d.task = &execution.EdgeTask{TenantID: apr.TenantId, EdgeZone: d.zone, RawTokenID: d.edgeID, AgentExecutionID: apr.AgentExecutionId, MutationClass: ClassifyRegisteredMCPTool(apr.McpToolName), Envelope: env}
		d.status = "DISPATCHED_TO_EDGE"
		d.frame.Phase = v1.TracePhase_TRACE_PHASE_ACT_MCP
		d.frame.Summary = fmt.Sprintf("Approval %s queued task %s for edge zone %s.", apr.Id, d.edgeID, d.zone)
	} else {
		d.sealedCapability, err = s.KMS.SealTenantEnvelope(ctx, apr.TenantId, []byte(token), approvalCapabilityAAD(apr.TenantId, apr.Id))
		if err != nil {
			return err
		}
		d.status = "APPROVED_READY_FOR_WORKER"
		d.frame.Phase = v1.TracePhase_TRACE_PHASE_OPA_GATE
		d.frame.Summary = fmt.Sprintf("Approval %s is ready for the worker to redeem.", apr.Id)
	}
	if apr.WorkItemId != "" {
		d.entry = &v1.TimelineEntry{
			Id:                id.NewV7(),
			TenantId:          apr.TenantId,
			WorkItemId:        apr.WorkItemId,
			EntryType:         "APPROVAL_EVENT",
			Visibility:        v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
			AuthorPseudonymId: c.caller.SubjectID,
			AuthorKind:        c.caller.timelineAuthorKind(),
			BodyTokenizedMd:   fmt.Sprintf("Reviewers approved %s. Remediation is queued.", apr.McpToolName),
			CreatedAt:         timestamppb.New(now),
		}
	}
	return nil
}

func (d *approvalDispatch) persist(ctx context.Context, tx pgx.Tx, apr *v1.ApprovalRequestSummary) error {
	tenant, execID := apr.TenantId, apr.AgentExecutionId
	if d.task != nil {
		consumed, err := postgres.ConsumeCapabilityJTIIdempotentTx(ctx, tx, tenant, d.jti, execID, d.expires, false)
		if err != nil {
			return err
		}
		if !consumed {
			return errors.New("capability already consumed during approval")
		}
		edgeID, err := postgres.EnqueueEdgeTaskTx(ctx, tx, *d.task)
		if err != nil {
			return err
		}
		if edgeID != d.edgeID {
			return errors.New("an edge task already exists for this approval")
		}
	}
	if apr.Status == "APPROVED" {
		if err := postgres.StoreApprovalSealedCapabilityTx(ctx, tx, tenant, apr.Id, d.sealedCapability, d.edgeID); err != nil {
			return err
		}
	}
	if err := postgres.UpdateAgentExecutionStatusTx(ctx, tx, tenant, execID, d.status, []*v1.AgentTraceFrame{d.frame}); err != nil {
		return err
	}
	if d.entry != nil {
		if err := postgres.AppendTimelineEntryTx(ctx, tx, d.entry); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(d.signal)
	if err != nil {
		return err
	}
	_, err = postgres.EmitWALRelayEventTx(ctx, tx, postgres.WALEventInput{
		TenantID:      tenant,
		NATSSubject:   fmt.Sprintf("openmsp.%s.temporal", tenant),
		Visibility:    v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		EntityType:    "temporal_dispatch",
		EntityID:      d.signal.WorkflowID,
		EntityVersion: apr.Version,
		Operation:     "signal_workflow",
		PayloadJSON:   raw,
		CEType:        "io.openmsp.v1.temporal.signal_workflow",
	})
	return err
}

// The caller holds the state lock. Finish all fallible work before publishing
// the vote, trace or edge task so a failed dispatch leaves a retryable proposal.
func (d *approvalDispatch) commitLocked(ctx context.Context, s *State, apr *v1.ApprovalRequestSummary, now time.Time) error {
	ex := s.agentExecs[apr.AgentExecutionId]
	if d.task != nil {
		existing, err := s.prepareEdgeTaskLocked(*d.task, now)
		if err != nil {
			return err
		}
		if existing != "" {
			return errors.New("an edge task already exists for this approval")
		}
		if _, err := s.Capabilities.VerifyAndConsumeSingleUse(d.task.Envelope.ActionCapabilityToken, apr.TenantId, apr.McpToolName, apr.CurrentPayloadJcsSha256, now); err != nil {
			return err
		}
	}
	if err := s.Temporal.DispatchNow(ctx, d.signal); err != nil {
		return err
	}
	if d.task != nil {
		s.queueEdgeTaskLocked(*d.task, now)
	}
	if apr.Status == "APPROVED" {
		s.approvalGrants[apr.TenantId+"|"+apr.Id] = approvalGrant{sealed: d.sealedCapability, edgeID: d.edgeID}
	}
	ex.Status = d.status
	d.frame.StepIndex = int64(len(s.agentTraces[ex.Id]) + 1)
	s.agentTraces[ex.Id] = append(s.agentTraces[ex.Id], d.frame)
	if apr.Status == "REJECTED" {
		ex.CompletedAt = apr.ResolvedAt
	}
	s.notifyTraceUpdatedLocked(ex.Id)
	if d.entry != nil {
		s.timelines[apr.WorkItemId] = append(s.timelines[apr.WorkItemId], d.entry)
	}
	return nil
}
