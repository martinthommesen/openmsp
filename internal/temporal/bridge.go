package temporal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"github.com/nats-io/nats.go/jetstream"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/client"
)

const (
	DefaultTemporalNamespace = "default"

	TaskQueueTriage    = "openmsp.core.triage"
	TaskQueueCatalog   = "openmsp.core.catalog"
	TaskQueueDiscovery = "openmsp.connectors.cloud"

	WorkflowIncidentTriage          = "incidentTriageWorkflow"
	WorkflowServiceOrderFulfillment = "serviceOrderFulfillmentWorkflow"
	WorkflowConnectorDiscoverySync  = "connectorDiscoverySyncWorkflow"
	WorkflowOnCallEscalation        = "onCallEscalationWorkflow"

	SignalApprovalDecided   = "openmsp.approval.decided"
	SignalEdgeTaskCompleted = "openmsp.edge.completed"
	SignalAlarmCorrelated   = "openmsp.alarm.correlated"
	SignalOnCallAck         = "openmsp.oncall.ack"

	JetStreamTemporalConsumerName = "openmsp-temporal-dispatcher"
)

type ServiceOrderItemSpec struct {
	ItemCode                 string   `json:"itemCode"`
	OrderAction              string   `json:"orderAction"`
	BlueprintID              string   `json:"blueprintId"`
	TargetCFSURI             string   `json:"targetCfsUri"`
	ServiceCharacteristicsJS string   `json:"serviceCharacteristicsJson"`
	ReliesOnItemCodes        []string `json:"reliesOnItemCodes"`
}

type OnCallStepSpec struct {
	StepNumber   int32  `json:"stepNumber"`
	DelaySeconds int32  `json:"delaySeconds"`
	TargetKind   string `json:"targetKind"`
	TargetID     string `json:"targetId"`
}

type OnCallEscalationWorkflowInput struct {
	TenantID           string           `json:"tenantId"`
	PageID             string           `json:"pageId"`
	EscalationPolicyID string           `json:"escalationPolicyId"`
	TeamID             string           `json:"teamId"`
	WorkItemID         string           `json:"workItemId,omitempty"`
	AlarmID            string           `json:"alarmId,omitempty"`
	Summary            string           `json:"summary"`
	RepeatCycles       int32            `json:"repeatCycles"`
	Steps              []OnCallStepSpec `json:"steps"`
}

type OnCallAckSignalPayload struct {
	TenantID             string `json:"tenantId"`
	PageID               string `json:"pageId"`
	AcknowledgedBySubID  string `json:"acknowledgedByPseudonymId"`
	Resolved             bool   `json:"resolved"`
	Note                 string `json:"note,omitempty"`
}

// WALDispatchEnvelope is persisted inside `wal_relay_events.tokenized_payload` on
// subject `openmsp.<tenant_id>.temporal` for `'start_workflow'` and `'signal_workflow'`.
// Live bearer `ActionCapabilityToken`s are NEVER placed in this envelope (`M3H-Q3`).
type WALDispatchEnvelope struct {
	DispatchKind string `json:"dispatchKind"` // "incident_triage", "service_order", "connector_discovery", "oncall_escalation", "signal_approval", "signal_edge", "signal_oncall_ack", "cancel_workflow"
	TenantID     string `json:"tenantId"`
	WorkflowID   string `json:"workflowId"`
	RunID        string `json:"runId,omitempty"`
	TaskQueue    string `json:"taskQueue,omitempty"`
	WorkflowName string `json:"workflowName,omitempty"`
	SignalName   string `json:"signalName,omitempty"`

	// Start payloads
	IncidentInput     *IncidentTriageWorkflowInput   `json:"incidentInput,omitempty"`
	ServiceOrderInput *ServiceOrderWorkflowInput     `json:"serviceOrderInput,omitempty"`
	DiscoveryInput    *ConnectorDiscoverySyncInput   `json:"discoveryInput,omitempty"`
	OnCallInput       *OnCallEscalationWorkflowInput `json:"onCallInput,omitempty"`

	// Signal payloads
	ApprovalSignal  *ApprovalDecisionSignalPayload `json:"approvalSignal,omitempty"`
	EdgeSignal      *EdgeCompletionSignalPayload   `json:"edgeSignal,omitempty"`
	OnCallAckSignal *OnCallAckSignalPayload        `json:"onCallAckSignal,omitempty"`
}

type IncidentTriageWorkflowInput struct {
	TenantID            string `json:"tenantId"`
	WorkItemID          string `json:"workItemId"`
	AlarmID             string `json:"alarmId"`
	ConnectorBindingID  string `json:"connectorBindingId"`
	AffectedResourceURI string `json:"affectedResourceUri"`
	ProbableCause       string `json:"probableCause"`
	SpecificProblem     string `json:"specificProblem"`
	Severity            string `json:"severity"`
	TaintedUntrusted    bool   `json:"taintedUntrustedInput"`
}

type ServiceOrderWorkflowInput struct {
	TenantID    string                 `json:"tenantId"`
	WorkItemID  string                 `json:"workItemId"`
	Title       string                 `json:"title"`
	BlueprintID string                 `json:"blueprintId,omitempty"`
	TargetURI   string                 `json:"targetResourceUri,omitempty"`
	Items       []ServiceOrderItemSpec `json:"items"`
}

type ConnectorDiscoverySyncInput struct {
	TenantID           string `json:"tenantId"`
	ConnectorBindingID string `json:"connectorBindingId"`
	ConnectorType      string `json:"connectorType"`
	ExecutionPlane     string `json:"executionPlane"`
	EdgeZone           string `json:"edgeZone,omitempty"`
	SecretRefURI       string `json:"secretRefUri,omitempty"`
	ConfigPayloadJSON  string `json:"configPayloadJson,omitempty"`
}

type ApprovalDecisionSignalPayload struct {
	TenantID              string `json:"tenantId"`
	ApprovalRequestID     string `json:"approvalRequestId"`
	AgentExecutionID      string `json:"agentExecutionId"`
	WorkItemID            string `json:"workItemId"`
	Approved              bool   `json:"approved"`
	ApprovedPayloadJSON   string `json:"approvedPayloadJson"`
	ApprovedPayloadSHA256 string `json:"approvedPayloadJcsSha256"`
	CapabilityTokenJTI    string `json:"capabilityTokenJti,omitempty"`
	DispatchedEdgeTaskID  string `json:"dispatchedEdgeTaskId,omitempty"`
	DecisionReason        string `json:"decisionReason,omitempty"`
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

// IncidentWorkflowID embeds canonical `<tenant_uuid>` (`wf-triage-<tenant_uuid>-<work_item_id>`)
// so Temporal `SerializationContext` deterministically binds all workflow & failure payloads (`M3H-Q2`).
func IncidentWorkflowID(tenantID, workItemID string) string {
	tid := strings.TrimSpace(tenantID)
	wid := strings.TrimSpace(workItemID)
	if tid == "" {
		return "wf-triage-" + wid
	}
	return "wf-triage-" + tid + "-" + wid
}

// ServiceOrderWorkflowID embeds canonical `<tenant_uuid>` (`wf-order-<tenant_uuid>-<work_item_id>`).
func ServiceOrderWorkflowID(tenantID, workItemID string) string {
	tid := strings.TrimSpace(tenantID)
	wid := strings.TrimSpace(workItemID)
	if tid == "" {
		return "wf-order-" + wid
	}
	return "wf-order-" + tid + "-" + wid
}

// ConnectorDiscoveryWorkflowID embeds canonical `<tenant_uuid>` (`wf-disc-<tenant_uuid>-<connector_id>`).
func ConnectorDiscoveryWorkflowID(tenantID, connectorID string) string {
	tid := strings.TrimSpace(tenantID)
	cid := strings.TrimSpace(connectorID)
	if tid == "" {
		return "wf-disc-" + cid
	}
	return "wf-disc-" + tid + "-" + cid
}

// OnCallEscalationWorkflowID embeds canonical `<tenant_uuid>` (`wf-oncall-<tenant_uuid>-<page_id>`).
func OnCallEscalationWorkflowID(tenantID, pageID string) string {
	tid := strings.TrimSpace(tenantID)
	pid := strings.TrimSpace(pageID)
	if tid == "" {
		return "wf-oncall-" + pid
	}
	return "wf-oncall-" + tid + "-" + pid
}

// ExtractTenantIDFromWorkflowID parses canonical `wf-<kind>-<36_char_tenant_uuid>-<entity_id>`
// (including child workflow IDs such as `wf-order-<tenant_uuid>-<work_item_id>:item:<code>`).
func ExtractTenantIDFromWorkflowID(workflowID string) string {
	trimmed := strings.TrimSpace(workflowID)
	for _, prefix := range []string{"wf-triage-", "wf-order-", "wf-disc-", "wf-discovery-", "wf-oncall-"} {
		if strings.HasPrefix(trimmed, prefix) {
			rest := trimmed[len(prefix):]
			if len(rest) >= 36 {
				cand := rest[:36]
				if id.IsUUID(cand) && (len(rest) == 36 || rest[36] == '-' || rest[36] == ':') {
					return strings.ToLower(cand)
				}
			}
		}
	}
	return ""
}

type ClaimCheckHydrator func(ctx context.Context, eventID string, createdAt time.Time) ([]byte, error)

type BridgeConfig struct {
	HostPort           string
	Namespace          string
	KMS                kms.Provider
	Logger             *slog.Logger
	ClaimCheckHydrator ClaimCheckHydrator
}

// Bridge coordinates idempotent Temporal Workflow starts, signals, and cancellations
// with per-tenant `TenantPayloadCodec` envelope encryption and NATS JetStream at-least-once relay.
type Bridge struct {
	hostPort   string
	namespace  string
	kms        kms.Provider
	logger     *slog.Logger
	baseClient client.Client
	hydrator   ClaimCheckHydrator

	mu         sync.Mutex
	dispatched []WALDispatchEnvelope // Bounded inspection ring for unit tests / diagnostics
	recentKeys map[string]time.Time  // 60s dedup window preventing `DispatchNow` + JetStream double-signal
}

func NewBridge(cfg BridgeConfig) (*Bridge, error) {
	hp := strings.TrimSpace(cfg.HostPort)
	if hp == "" {
		return nil, nil
	}
	if cfg.KMS == nil {
		return nil, errors.New("temporal bridge: KMS provider is required")
	}
	ns := strings.TrimSpace(cfg.Namespace)
	if ns == "" {
		ns = DefaultTemporalNamespace
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	c, err := client.NewLazyClient(client.Options{
		HostPort:  hp,
		Namespace: ns,
	})
	if err != nil {
		return nil, fmt.Errorf("temporal bridge: init lazy client (%s): %w", hp, err)
	}
	return &Bridge{
		hostPort:   hp,
		namespace:  ns,
		kms:        cfg.KMS,
		logger:     logger,
		baseClient: c,
		hydrator:   cfg.ClaimCheckHydrator,
		recentKeys: make(map[string]time.Time),
	}, nil
}

// NewRecorderBridge creates an in-memory recorder Bridge when `OPENMSP_TEMPORAL_ADDR`
// is unset in bare `<2s` unit tests while still exercising dispatch envelope generation.
func NewRecorderBridge(provider kms.Provider) *Bridge {
	return &Bridge{
		namespace:  DefaultTemporalNamespace,
		kms:        provider,
		logger:     slog.Default(),
		recentKeys: make(map[string]time.Time),
	}
}

func (b *Bridge) SetClaimCheckHydrator(h ClaimCheckHydrator) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.hydrator = h
	b.mu.Unlock()
}

func (b *Bridge) Close() {
	if b != nil && b.baseClient != nil {
		b.baseClient.Close()
	}
}

func (b *Bridge) IsLive() bool {
	return b != nil && b.baseClient != nil
}

func (b *Bridge) RecordedDispatches() []WALDispatchEnvelope {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]WALDispatchEnvelope, len(b.dispatched))
	copy(out, b.dispatched)
	return out
}

func (b *Bridge) recordDispatch(env WALDispatchEnvelope) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.dispatched) >= 512 {
		b.dispatched = b.dispatched[1:]
	}
	b.dispatched = append(b.dispatched, env)
}

func envelopeDedupeKey(env WALDispatchEnvelope) string {
	switch env.DispatchKind {
	case "incident_triage":
		if env.IncidentInput != nil {
			return fmt.Sprintf("triage:%s:%s:%s", env.TenantID, env.WorkflowID, env.IncidentInput.AlarmID)
		}
	case "service_order":
		return fmt.Sprintf("order:%s:%s", env.TenantID, env.WorkflowID)
	case "connector_discovery":
		if env.DiscoveryInput != nil && env.WorkflowID != "" {
			return fmt.Sprintf("disc:%s:%s", env.TenantID, env.WorkflowID)
		}
	case "signal_approval":
		if env.ApprovalSignal != nil {
			return fmt.Sprintf("sig_apr:%s:%s:%s:%v", env.TenantID, env.WorkflowID, env.ApprovalSignal.ApprovalRequestID, env.ApprovalSignal.Approved)
		}
	case "signal_edge":
		if env.EdgeSignal != nil {
			return fmt.Sprintf("sig_edge:%s:%s:%s:%s", env.TenantID, env.WorkflowID, env.EdgeSignal.RawTaskTokenID, env.EdgeSignal.Status)
		}
	case "oncall_escalation":
		return fmt.Sprintf("oncall:%s:%s", env.TenantID, env.WorkflowID)
	case "signal_oncall_ack":
		if env.OnCallAckSignal != nil {
			return fmt.Sprintf("sig_oncall:%s:%s:%v", env.TenantID, env.WorkflowID, env.OnCallAckSignal.Resolved)
		}
	case "cancel_workflow":
		return fmt.Sprintf("cancel:%s:%s", env.TenantID, env.WorkflowID)
	}
	return ""
}

func (b *Bridge) wasRecentlyDispatched(key string, now time.Time) bool {
	if key == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, exp := range b.recentKeys {
		if now.After(exp) {
			delete(b.recentKeys, k)
		}
	}
	exp, ok := b.recentKeys[key]
	return ok && now.Before(exp)
}

func (b *Bridge) markDispatched(key string, now time.Time) {
	if key == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.recentKeys == nil {
		b.recentKeys = make(map[string]time.Time)
	}
	b.recentKeys[key] = now.Add(60 * time.Second)
}

func (b *Bridge) tenantClient(tenantID string) (client.Client, error) {
	dc := NewTenantDataConverter(b.kms, tenantID)
	return client.NewClientFromExisting(b.baseClient, client.Options{
		Namespace:        b.namespace,
		DataConverter:    dc,
		FailureConverter: NewTenantFailureConverter(dc),
	})
}

// DispatchNow executes an immediate fast-path Temporal dispatch (bounded timeout)
// alongside the durable transactional `wal_relay_events` -> NATS JetStream relay (`M3-Q2`).
func (b *Bridge) DispatchNow(parentCtx context.Context, env WALDispatchEnvelope) error {
	if b == nil {
		return nil
	}
	b.recordDispatch(env)
	if b.baseClient == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(parentCtx, 4*time.Second)
	defer cancel()
	err := b.executeEnvelope(ctx, env, time.Now().UTC())
	if err == nil {
		b.markDispatched(envelopeDedupeKey(env), time.Now().UTC())
	}
	return err
}

func (b *Bridge) executeEnvelope(ctx context.Context, env WALDispatchEnvelope, eventCreatedAt time.Time) error {
	tid := strings.TrimSpace(env.TenantID)
	if tid == "" {
		return ErrMissingPayloadTenantID
	}
	tc, err := b.tenantClient(tid)
	if err != nil {
		return fmt.Errorf("temporal bridge: bind tenant client (%s): %w", tid, err)
	}

	switch env.DispatchKind {
	case "incident_triage":
		if env.IncidentInput == nil {
			return errors.New("temporal bridge: missing incidentInput")
		}
		wfID := strings.TrimSpace(env.WorkflowID)
		if wfID == "" {
			wfID = IncidentWorkflowID(tid, env.IncidentInput.WorkItemID)
		}
		tq := firstNonEmpty(env.TaskQueue, TaskQueueTriage)
		wfName := firstNonEmpty(env.WorkflowName, WorkflowIncidentTriage)
		_, err := tc.SignalWithStartWorkflow(
			ctx,
			wfID,
			SignalAlarmCorrelated,
			*env.IncidentInput,
			client.StartWorkflowOptions{
				ID:                    wfID,
				TaskQueue:             tq,
				WorkflowIDReusePolicy: enumspb.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE,
			},
			wfName,
			*env.IncidentInput,
		)
		if isAlreadyStartedOrCompletedErr(err) {
			return nil
		}
		return err

	case "service_order":
		if env.ServiceOrderInput == nil {
			return errors.New("temporal bridge: missing serviceOrderInput")
		}
		wfID := strings.TrimSpace(env.WorkflowID)
		if wfID == "" {
			wfID = ServiceOrderWorkflowID(tid, env.ServiceOrderInput.WorkItemID)
		}
		tq := firstNonEmpty(env.TaskQueue, TaskQueueCatalog)
		wfName := firstNonEmpty(env.WorkflowName, WorkflowServiceOrderFulfillment)
		_, err := tc.ExecuteWorkflow(
			ctx,
			client.StartWorkflowOptions{
				ID:                    wfID,
				TaskQueue:             tq,
				WorkflowIDReusePolicy: enumspb.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE_FAILED_ONLY,
			},
			wfName,
			*env.ServiceOrderInput,
		)
		if isAlreadyStartedOrCompletedErr(err) {
			return nil
		}
		return err

	case "connector_discovery":
		if env.DiscoveryInput == nil {
			return errors.New("temporal bridge: missing discoveryInput")
		}
		wfID := strings.TrimSpace(env.WorkflowID)
		if wfID == "" {
			wfID = ConnectorDiscoveryWorkflowID(tid, env.DiscoveryInput.ConnectorBindingID)
		}
		tq := firstNonEmpty(env.TaskQueue, TaskQueueDiscovery)
		wfName := firstNonEmpty(env.WorkflowName, WorkflowConnectorDiscoverySync)
		_, err := tc.ExecuteWorkflow(
			ctx,
			client.StartWorkflowOptions{
				ID:                    wfID,
				TaskQueue:             tq,
				WorkflowIDReusePolicy: enumspb.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE,
			},
			wfName,
			*env.DiscoveryInput,
		)
		if isAlreadyStartedOrCompletedErr(err) {
			return nil
		}
		return err

	case "signal_approval":
		if env.ApprovalSignal == nil || strings.TrimSpace(env.WorkflowID) == "" {
			return nil
		}
		// Never broadcast bearer capability tokens over WAL/NATS; workflows redeem via authenticated RPC.
		sigName := firstNonEmpty(env.SignalName, SignalApprovalDecided)
		// Pass runID="" so signals always target the active run of `WorkflowID` (`C-07`).
		err := tc.SignalWorkflow(ctx, strings.TrimSpace(env.WorkflowID), "", sigName, *env.ApprovalSignal)
		return classifySignalOrCancelErr(err, eventCreatedAt)

	case "signal_edge":
		if env.EdgeSignal == nil || strings.TrimSpace(env.WorkflowID) == "" {
			return nil
		}
		sigName := firstNonEmpty(env.SignalName, SignalEdgeTaskCompleted)
		err := tc.SignalWorkflow(ctx, strings.TrimSpace(env.WorkflowID), "", sigName, *env.EdgeSignal)
		return classifySignalOrCancelErr(err, eventCreatedAt)

	case "oncall_escalation":
		if env.OnCallInput == nil {
			return errors.New("temporal bridge: missing onCallInput")
		}
		wfID := strings.TrimSpace(env.WorkflowID)
		if wfID == "" {
			wfID = OnCallEscalationWorkflowID(tid, env.OnCallInput.PageID)
		}
		tq := firstNonEmpty(env.TaskQueue, TaskQueueTriage)
		wfName := firstNonEmpty(env.WorkflowName, WorkflowOnCallEscalation)
		_, err := tc.ExecuteWorkflow(
			ctx,
			client.StartWorkflowOptions{
				ID:                    wfID,
				TaskQueue:             tq,
				WorkflowIDReusePolicy: enumspb.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE_FAILED_ONLY,
			},
			wfName,
			*env.OnCallInput,
		)
		if isAlreadyStartedOrCompletedErr(err) {
			return nil
		}
		return err

	case "signal_oncall_ack":
		if env.OnCallAckSignal == nil || strings.TrimSpace(env.WorkflowID) == "" {
			return nil
		}
		sigName := firstNonEmpty(env.SignalName, SignalOnCallAck)
		err := tc.SignalWorkflow(ctx, strings.TrimSpace(env.WorkflowID), "", sigName, *env.OnCallAckSignal)
		return classifySignalOrCancelErr(err, eventCreatedAt)

	case "cancel_workflow":
		if strings.TrimSpace(env.WorkflowID) == "" {
			return nil
		}
		err := tc.CancelWorkflow(ctx, strings.TrimSpace(env.WorkflowID), "")
		return classifySignalOrCancelErr(err, eventCreatedAt)

	default:
		return fmt.Errorf("temporal bridge: unknown dispatchKind %q", env.DispatchKind)
	}
}

func classifySignalOrCancelErr(err error, eventCreatedAt time.Time) error {
	if err == nil {
		return nil
	}
	if isWorkflowAlreadyCompletedErr(err) {
		return nil
	}
	if isWorkflowNotFoundErr(err) {
		// If the WAL event is < 10m old, `start_workflow` may still be in flight or retrying on a peer pod;
		// return the error so JetStream retries with exponential backoff instead of losing the signal (`C-07`).
		if !eventCreatedAt.IsZero() && time.Since(eventCreatedAt) > 10*time.Minute {
			return nil
		}
		return err
	}
	return err
}

func (b *Bridge) DispatchWALEvent(ctx context.Context, ev streaming.RelayedWALEvent) error {
	if b == nil {
		return nil
	}
	if ev.Operation != "start_workflow" && ev.Operation != "signal_workflow" {
		return nil
	}
	if len(ev.TokenizedPayload) == 0 {
		return nil
	}

	rawPayload := []byte(ev.TokenizedPayload)
	var claimProbe struct {
		ClaimCheck bool   `json:"claim_check"`
		EventID    string `json:"event_id"`
	}
	var createdAt time.Time
	if ev.CreatedAt != "" {
		createdAt, _ = time.Parse(time.RFC3339Nano, ev.CreatedAt)
	}
	if json.Unmarshal(rawPayload, &claimProbe) == nil && claimProbe.ClaimCheck {
		b.mu.Lock()
		hydrator := b.hydrator
		b.mu.Unlock()
		if hydrator == nil {
			return errors.New("temporal bridge: WAL claim_check payload requires ClaimCheckHydrator")
		}
		evID := firstNonEmpty(claimProbe.EventID, ev.EventID)
		hydrated, hErr := hydrator(ctx, evID, createdAt)
		if hErr != nil {
			return fmt.Errorf("temporal bridge: hydrate WAL claim_check %s: %w", evID, hErr)
		}
		rawPayload = hydrated
	}

	var env WALDispatchEnvelope
	if err := json.Unmarshal(rawPayload, &env); err != nil {
		return fmt.Errorf("temporal bridge: decode WAL dispatch envelope: %w", err)
	}
	if env.TenantID == "" {
		env.TenantID = ev.TenantID
	}
	b.recordDispatch(env)
	if b.baseClient == nil {
		return nil
	}
	dedupeKey := envelopeDedupeKey(env)
	now := time.Now().UTC()
	if b.wasRecentlyDispatched(dedupeKey, now) {
		return nil
	}
	if createdAt.IsZero() {
		createdAt = now
	}
	if err := b.executeEnvelope(ctx, env, createdAt); err != nil {
		return err
	}
	b.markDispatched(dedupeKey, now)
	return nil
}

func jetStreamExponentialBackoff(numDelivered uint64) time.Duration {
	switch {
	case numDelivered <= 1:
		return 500 * time.Millisecond
	case numDelivered == 2:
		return 1 * time.Second
	case numDelivered == 3:
		return 2 * time.Second
	case numDelivered == 4:
		return 4 * time.Second
	case numDelivered == 5:
		return 8 * time.Second
	case numDelivered == 6:
		return 15 * time.Second
	default:
		return 30 * time.Second
	}
}

// RunJetStreamDispatcher runs a durable NATS JetStream consumer over `openmsp.*.temporal`
// (`OPENMSP_WAL`) with exponential redelivery backoff (`MaxDeliver: 200`, surviving >90m outages).
func (b *Bridge) RunJetStreamDispatcher(ctx context.Context, js jetstream.JetStream, logger *slog.Logger) error {
	if b == nil || js == nil || b.baseClient == nil {
		return nil
	}
	if logger == nil {
		logger = b.logger
	}
	cons, err := js.CreateOrUpdateConsumer(ctx, "OPENMSP_WAL", jetstream.ConsumerConfig{
		Durable:       JetStreamTemporalConsumerName,
		FilterSubject: "openmsp.*.temporal",
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       15 * time.Second,
		MaxDeliver:    200,
	})
	if err != nil {
		return fmt.Errorf("temporal bridge: create JetStream consumer: %w", err)
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		batch, fErr := cons.Fetch(16, jetstream.FetchMaxWait(1*time.Second))
		if fErr != nil {
			if errors.Is(fErr, context.Canceled) || errors.Is(fErr, context.DeadlineExceeded) {
				continue
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(300 * time.Millisecond):
				continue
			}
		}
		for msg := range batch.Messages() {
			var ev streaming.RelayedWALEvent
			if uErr := json.Unmarshal(msg.Data(), &ev); uErr != nil {
				logger.Warn("temporal dispatcher terminating malformed WAL JSON", "error", uErr)
				_ = msg.Term()
				continue
			}
			callCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			dErr := b.DispatchWALEvent(callCtx, ev)
			cancel()
			if dErr != nil {
				if errors.Is(dErr, kms.ErrKeyShredded) {
					_ = msg.Ack()
					continue
				}
				if strings.Contains(dErr.Error(), "decode WAL dispatch envelope") || strings.Contains(dErr.Error(), "unknown dispatchKind") {
					logger.Error("temporal dispatcher terminating poison WAL dispatch envelope", "event_id", ev.EventID, "error", dErr)
					_ = msg.Term()
					continue
				}
				var numDelivered uint64 = 1
				if meta, mErr := msg.Metadata(); mErr == nil && meta != nil && meta.NumDelivered > 0 {
					numDelivered = meta.NumDelivered
				}
				delay := jetStreamExponentialBackoff(numDelivered)
				logger.Warn("temporal dispatcher retrying WAL event", "event_id", ev.EventID, "tenant_id", ev.TenantID, "attempt", numDelivered, "delay", delay.String(), "error", dErr)
				_ = msg.NakWithDelay(delay)
				continue
			}
			_ = msg.Ack()
		}
	}
}

func isAlreadyStartedOrCompletedErr(err error) bool {
	if err == nil {
		return false
	}
	var already *serviceerror.WorkflowExecutionAlreadyStarted
	if errors.As(err, &already) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already started") || strings.Contains(msg, "workflow execution already completed")
}

func isWorkflowAlreadyCompletedErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already completed") || strings.Contains(msg, "workflow execution already completed")
}

func isWorkflowNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	var notFound *serviceerror.NotFound
	if errors.As(err, &notFound) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found")
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return b
}
