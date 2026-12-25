package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/serviceorder"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

// Both stores run transition guards before clearing any alarms. Only a worker
// may finish an incident on behalf of its associated agent execution.
func (s *ControlPlaneServer) guardTransition(ctx context.Context, sess postgres.SessionContext, caller CallerPrincipal, wi *v1.WorkItem, msg *v1.TransitionWorkItemRequest) (string, error) {
	// Fulfillment and remediation advance a workflow under its own guards.
	// An interactive change must name the revision the operator reviewed.
	workflow := caller.IsWorker() && (msg.Remediation != nil || wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER)
	if msg.ExpectedVersion < 0 || (msg.ExpectedVersion == 0 && !workflow) {
		return "", invalidWorkItem("expected_version must be positive")
	}
	if msg.ExpectedVersion > 0 && msg.ExpectedVersion != wi.Version {
		return "", connect.NewError(connect.CodeAborted, errors.New("work item version conflict"))
	}
	target, err := canonicalizeTargetLifecycleState(wi.Kind, msg.TargetLifecycleState)
	if err != nil {
		return "", err
	}
	if wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_SERVICE_ORDER {
		if !caller.IsWorker() {
			return "", connect.NewError(connect.CodePermissionDenied, errors.New("the fulfillment workflow manages order status"))
		}
		if err := serviceorder.ValidateTransition(wi, target); err != nil {
			return "", mapStoreErrorToConnect(err)
		}
	}
	incident := wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET
	r := msg.Remediation
	if r != nil {
		if !caller.IsWorker() {
			return "", connect.NewError(connect.CodePermissionDenied, errors.New("remediation requires a worker"))
		}
		if !incident || sla.IsTerminal(wi.LifecycleState) {
			return "", connect.NewError(connect.CodeFailedPrecondition, errors.New("remediation requires an active trouble ticket"))
		}
		if strings.TrimSpace(msg.IdempotencyKey) == "" || !id.IsUUID(r.AgentExecutionId) || strings.TrimSpace(r.McpToolName) == "" {
			return "", connect.NewError(connect.CodeInvalidArgument, errors.New("remediation requires an idempotency key, execution and tool"))
		}
		switch target {
		case "RESOLVED":
			if strings.TrimSpace(r.VerifiedRevision) == "" || r.PullRequestUrl != "" {
				return "", connect.NewError(connect.CodeInvalidArgument, errors.New("resolution requires a verified revision without a pending change"))
			}
		case "WAITING_CHANGE":
			if strings.TrimSpace(r.PullRequestUrl) == "" && strings.TrimSpace(r.VerifiedRevision) == "" {
				return "", connect.NewError(connect.CodeInvalidArgument, errors.New("a pending change requires a reference"))
			}
		default:
			return "", connect.NewError(connect.CodeInvalidArgument, errors.New("invalid remediation target"))
		}
	} else if caller.IsWorker() && incident && (target == "RESOLVED" || target == "WAITING_CHANGE") {
		return "", connect.NewError(connect.CodeInvalidArgument, errors.New("worker transitions require remediation evidence"))
	}
	return target, s.evaluateWorkItemTransitionGuard(ctx, sess, wi, target)
}

func incidentFrame(wi *v1.WorkItem, r *v1.IncidentRemediation, ids []string) *v1.AgentTraceFrame {
	phase, status, outcome := v1.TracePhase_TRACE_PHASE_COMPLETE, "COMPLETED", "CONVERGED"
	summary := fmt.Sprintf("%s converged. Resolved %s and cleared %d alarms.", r.McpToolName, wi.DisplayKey, len(ids))
	if wi.LifecycleState == "WAITING_CHANGE" {
		phase, status, outcome = v1.TracePhase_TRACE_PHASE_ACT_MCP, "WAITING_CHANGE", "WAITING_CHANGE"
		summary = fmt.Sprintf("%s submitted a change for %s. Alarms remain active pending merge and deployment.", r.McpToolName, wi.DisplayKey)
	}
	detail, _ := json.Marshal(map[string]any{
		"executionStatus": status, "outcome": outcome, "workItemLifecycleState": wi.LifecycleState,
		"verifiedRevision": r.VerifiedRevision, "pullRequestUrl": r.PullRequestUrl, "edgeZone": r.EdgeZone,
		"clearedAlarmIds": ids,
	})
	// The transition receipt deduplicates the whole command. Never let a
	// worker-supplied frame ID suppress this server-owned decision.
	return &v1.AgentTraceFrame{Phase: phase, Summary: summary, TokenizedDetailJson: string(detail)}
}

func (s *State) remediationAlarmsLocked(wi *v1.WorkItem, target string, r *v1.IncidentRemediation) ([]string, error) {
	ex := s.agentExecs[r.AgentExecutionId]
	if ex == nil || ex.TenantId != wi.TenantId {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("agent execution not found"))
	}
	if ex.CompletedAt != nil || execution.IsTerminal(ex.Status) {
		return nil, execution.ErrAlreadyFinished
	}
	if ex.WorkItemId != wi.Id {
		return nil, execution.ErrStaleOperation
	}
	if target != "RESOLVED" {
		return nil, nil
	}
	var ids []string
	for _, al := range s.alarms {
		if al.TenantId == wi.TenantId && al.WorkItemId == wi.Id && (al.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED || al.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UPDATED) {
			ids = append(ids, al.Id)
		}
	}
	slices.Sort(ids)
	return ids, nil
}
