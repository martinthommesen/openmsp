// Package dispatch defines the messages shared by outbox writers and the Temporal bridge.
package dispatch

import (
	"strings"

	"github.com/martinthommesen/openmsp/internal/serviceorder"
)

const SignalEdgeTaskCompleted = "openmsp.edge.completed"

type OnCallStepSpec struct {
	StepNumber   int32  `json:"stepNumber"`
	DelaySeconds int32  `json:"delaySeconds"`
	TargetKind   string `json:"targetKind"`
	TargetID     string `json:"targetId"`
}

type OnCallEscalationWorkflowInput struct {
	PinnedPolicyVersion     int64            `json:"pinnedPolicyVersion"`
	FinalStepTimeoutSeconds int32            `json:"finalStepTimeoutSeconds"`
	AwaitInitialDelivery    bool             `json:"awaitInitialDelivery"`
	TenantID                string           `json:"tenantId"`
	PageID                  string           `json:"pageId"`
	EscalationPolicyID      string           `json:"escalationPolicyId"`
	TeamID                  string           `json:"teamId"`
	WorkItemID              string           `json:"workItemId,omitempty"`
	AlarmID                 string           `json:"alarmId,omitempty"`
	Summary                 string           `json:"summary"`
	RepeatCycles            int32            `json:"repeatCycles"`
	Steps                   []OnCallStepSpec `json:"steps"`
}

type OnCallAckSignalPayload struct {
	TenantID            string `json:"tenantId"`
	PageID              string `json:"pageId"`
	AcknowledgedBySubID string `json:"acknowledgedByPseudonymId"`
	Resolved            bool   `json:"resolved"`
	Note                string `json:"note,omitempty"`
}

// Envelope is persisted inside `wal_relay_events.tokenized_payload` on
// subject `openmsp.<tenant_id>.temporal` for `'start_workflow'` and `'signal_workflow'`.
// Live bearer `ActionCapabilityToken`s are NEVER placed in this envelope (`M3H-Q3`).
type Envelope struct {
	EventID      string `json:"eventId,omitempty"`
	DispatchKind string `json:"dispatchKind"` // "incident_triage", "service_order", "connector_discovery", "oncall_escalation", "signal_approval", "signal_edge", "signal_oncall_ack", "cancel_workflow"
	TenantID     string `json:"tenantId"`
	WorkflowID   string `json:"workflowId"`
	RunID        string `json:"runId,omitempty"`
	TaskQueue    string `json:"taskQueue,omitempty"`
	WorkflowName string `json:"workflowName,omitempty"`
	SignalName   string `json:"signalName,omitempty"`

	// Start payloads
	IncidentInput     *IncidentTriageWorkflowInput   `json:"incidentInput,omitempty"`
	ServiceOrderInput *serviceorder.Input            `json:"serviceOrderInput,omitempty"`
	DiscoveryInput    *TopologyRefreshInput          `json:"discoveryInput,omitempty"`
	OnCallInput       *OnCallEscalationWorkflowInput `json:"onCallInput,omitempty"`

	// Signal payloads
	ApprovalSignal  *ApprovalDecisionSignalPayload `json:"approvalSignal,omitempty"`
	EdgeSignal      *EdgeCompletionSignalPayload   `json:"edgeSignal,omitempty"`
	OnCallAckSignal *OnCallAckSignalPayload        `json:"onCallAckSignal,omitempty"`
}

type IncidentTriageWorkflowInput struct {
	SourceConnectorBindingID string `json:"sourceConnectorBindingId"`
	TenantID                 string `json:"tenantId"`
	WorkItemID               string `json:"workItemId"`
	AlarmID                  string `json:"alarmId"`
	ConnectorBindingID       string `json:"connectorBindingId"`
	AffectedResourceURI      string `json:"affectedResourceUri"`
	ProbableCause            string `json:"probableCause"`
	SpecificProblem          string `json:"specificProblem"`
	Severity                 string `json:"severity"`
	TaintedUntrusted         bool   `json:"taintedUntrustedInput"`
}

type TopologyRefreshInput struct {
	TenantID           string `json:"tenantId"`
	ConnectorBindingID string `json:"connectorBindingId"`
}

// Approval notifications only wake the workflow. The worker reads the committed decision.
type ApprovalDecisionSignalPayload struct {
	TenantID          string `json:"tenantId"`
	ApprovalRequestID string `json:"approvalRequestId"`
	AgentExecutionID  string `json:"agentExecutionId"`
	WorkItemID        string `json:"workItemId"`
}

type EdgeCompletionSignalPayload struct {
	TenantID         string `json:"tenantId"`
	AgentExecutionID string `json:"agentExecutionId"`
	EdgeZone         string `json:"edgeZone"`
	RawTaskTokenID   string `json:"rawTaskTokenId"`
	MCPToolName      string `json:"mcpToolName"`
	Succeeded        bool   `json:"succeeded"`
	Status           string `json:"status"`
	OutputSummary    string `json:"outputSummary,omitempty"`
	ErrorMessage     string `json:"errorMessage,omitempty"`
}

func (e EdgeCompletionSignalPayload) Envelope(workflowID, runID string) Envelope {
	return Envelope{
		DispatchKind: "signal_edge", TenantID: e.TenantID,
		WorkflowID: strings.TrimSpace(workflowID), RunID: strings.TrimSpace(runID),
		SignalName: SignalEdgeTaskCompleted, EdgeSignal: &e,
	}
}
