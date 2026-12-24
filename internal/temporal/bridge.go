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

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"github.com/nats-io/nats.go/jetstream"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/client"
	"google.golang.org/grpc"
)

var (
	TaskQueueTriage    = v1.TemporalTaskQueue_TEMPORAL_TASK_QUEUE_TRIAGE_V2.String()
	TaskQueueCatalog   = v1.TemporalTaskQueue_TEMPORAL_TASK_QUEUE_CATALOG_V2.String()
	TaskQueueDiscovery = v1.TemporalTaskQueue_TEMPORAL_TASK_QUEUE_DISCOVERY_V2.String()
)

const (
	DefaultTemporalNamespace = "default"

	WorkflowIncidentTriage          = "incidentTriageWorkflow"
	WorkflowServiceOrderFulfillment = "serviceOrderFulfillmentWorkflow"
	WorkflowTopologyRefresh         = "topologyDiscoveryRefreshWorkflow"
	WorkflowOnCallEscalation        = "onCallEscalationWorkflow"

	SignalApprovalDecided   = "openmsp.approval.decided"
	SignalEdgeTaskCompleted = "openmsp.edge.completed"
	SignalAlarmCorrelated   = "openmsp.alarm.correlated"
	SignalOnCallAck         = "openmsp.oncall.ack"

	JetStreamTemporalConsumerName = "openmsp-temporal-dispatcher"
	JetStreamTemporalDedupBucket  = "openmsp_temporal_dedup"

	DefaultTemporalDedupTTL       = 7 * 24 * time.Hour
	DefaultTemporalDedupStaleLock = 30 * time.Second
	DefaultDispatcherBatchSize    = 4
	MaxDispatcherBatchSize        = 4
	DefaultDispatcherAckHeartbeat = 4 * time.Second
	DefaultDispatcherCallTimeout  = 8 * time.Second
)

// ErrEventDispatchInProgress indicates another replica currently holds an active
// reservation for the same WAL event and JetStream should retry shortly (`K07`).
var ErrEventDispatchInProgress = errors.New("temporal bridge: event dispatch already in progress on another replica")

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

// WALDispatchEnvelope is persisted inside `wal_relay_events.tokenized_payload` on
// subject `openmsp.<tenant_id>.temporal` for `'start_workflow'` and `'signal_workflow'`.
// Live bearer `ActionCapabilityToken`s are NEVER placed in this envelope (`M3H-Q3`).
type WALDispatchEnvelope struct {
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
	ServiceOrderInput *ServiceOrderWorkflowInput     `json:"serviceOrderInput,omitempty"`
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

type ServiceOrderWorkflowInput struct {
	TenantID    string                 `json:"tenantId"`
	WorkItemID  string                 `json:"workItemId"`
	Title       string                 `json:"title"`
	BlueprintID string                 `json:"blueprintId,omitempty"`
	TargetURI   string                 `json:"targetResourceUri,omitempty"`
	Items       []ServiceOrderItemSpec `json:"items"`
}

type TopologyRefreshInput struct {
	TenantID           string `json:"tenantId"`
	ConnectorBindingID string `json:"connectorBindingId"`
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

// An event is acknowledged only after dispatch and its durable receipt succeed.
type EventDeduplicator interface {
	DispatchEvent(ctx context.Context, tenantID, eventID, kind, workflowID string, send func(context.Context) (string, error)) (string, error)
}

type temporalDedupRecord struct {
	TenantID     string `json:"tenant_id"`
	EventID      string `json:"event_id"`
	DispatchKind string `json:"dispatch_kind"`
	WorkflowID   string `json:"workflow_id"`
	RunID        string `json:"run_id,omitempty"`
	Status       string `json:"status"` // "reserved" | "completed"
	UpdatedAt    string `json:"updated_at"`
}

// JetStreamKVEventDeduplicator implements `EventDeduplicator` backed by a NATS JetStream KV
// bucket (`openmsp_temporal_dedup`, 7-day TTL) using atomic `kv.Create` CAS (`K07`).
type JetStreamKVEventDeduplicator struct {
	kv              jetstream.KeyValue
	staleLockWindow time.Duration
}

// NewJetStreamKVEventDeduplicator opens or creates the `openmsp_temporal_dedup` KV bucket
// (7-day TTL) on `js` for durable cross-replica Temporal event deduplication (`K07`).
func NewJetStreamKVEventDeduplicator(ctx context.Context, js jetstream.JetStream) (*JetStreamKVEventDeduplicator, error) {
	if js == nil {
		return nil, errors.New("temporal bridge: JetStream handle is required for KV deduplicator")
	}
	kv, err := js.KeyValue(ctx, JetStreamTemporalDedupBucket)
	if err != nil {
		kv, err = js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
			Bucket:  JetStreamTemporalDedupBucket,
			TTL:     DefaultTemporalDedupTTL,
			Storage: jetstream.FileStorage,
		})
		if err != nil {
			return nil, fmt.Errorf("temporal bridge: ensure KV %s: %w", JetStreamTemporalDedupBucket, err)
		}
	}
	return NewJetStreamKVEventDeduplicatorFromKV(kv), nil
}

// NewJetStreamKVEventDeduplicatorFromKV wraps an existing `jetstream.KeyValue` bucket.
func NewJetStreamKVEventDeduplicatorFromKV(kv jetstream.KeyValue) *JetStreamKVEventDeduplicator {
	return &JetStreamKVEventDeduplicator{
		kv:              kv,
		staleLockWindow: DefaultTemporalDedupStaleLock,
	}
}

func sanitizeKVKeyToken(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "_"
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func temporalDedupKVKey(tenantID, eventID string) string {
	return sanitizeKVKeyToken(tenantID) + "." + sanitizeKVKeyToken(eventID)
}

func (d *JetStreamKVEventDeduplicator) DispatchEvent(ctx context.Context, tenantID, eventID, kind, workflowID string, send func(context.Context) (string, error)) (string, error) {
	key := temporalDedupKVKey(tenantID, eventID)
	marker := temporalDedupRecord{TenantID: tenantID, EventID: eventID, DispatchKind: kind, WorkflowID: workflowID, Status: "reserved", UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	raw, err := json.Marshal(marker)
	if err != nil {
		return "", err
	}
	rev, err := d.kv.Create(ctx, key, raw)
	if errors.Is(err, jetstream.ErrKeyExists) {
		entry, getErr := d.kv.Get(ctx, key)
		if getErr != nil {
			return "", getErr
		}
		var prev temporalDedupRecord
		if err := json.Unmarshal(entry.Value(), &prev); err != nil {
			return "", err
		}
		if prev.EventID != eventID || prev.TenantID != tenantID || prev.DispatchKind != kind || prev.WorkflowID != workflowID {
			return "", errors.New("mismatched Temporal dispatch receipt")
		}
		if prev.Status == "completed" {
			return prev.RunID, nil
		}
		ts, errTime := time.Parse(time.RFC3339Nano, prev.UpdatedAt)
		if errTime != nil {
			return "", errTime
		}
		if time.Since(ts) < d.staleLockWindow {
			return "", ErrEventDispatchInProgress
		}
		rev, err = d.kv.Update(ctx, key, raw, entry.Revision())
	}
	if err != nil {
		return "", err
	}
	run, err := send(ctx)
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		// A delayed sender can release only its own reservation.
		return "", errors.Join(err, d.kv.Delete(cleanup, key, jetstream.LastRevision(rev)))
	}
	marker.Status, marker.RunID = "completed", run
	marker.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err = json.Marshal(marker)
	if err != nil {
		return "", err
	}
	_, err = d.kv.Update(ctx, key, raw, rev)
	return run, err
}

type BridgeConfig struct {
	HostPort            string
	Namespace           string
	KMS                 kms.Provider
	Logger              *slog.Logger
	ClaimCheckHydrator  ClaimCheckHydrator
	EventDeduplicator   EventDeduplicator
	DispatcherBatchSize int
}

// Bridge coordinates idempotent Temporal Workflow starts, signals, and cancellations
// with per-tenant `TenantPayloadCodec` envelope encryption and NATS JetStream at-least-once relay.
type Bridge struct {
	hostPort     string
	namespace    string
	kms          kms.Provider
	logger       *slog.Logger
	baseClient   client.Client
	hydrator     ClaimCheckHydrator
	deduplicator EventDeduplicator

	clientFactory func(ctx context.Context, tenantID string) (client.Client, error)
	batchSize     int
	ackHeartbeat  time.Duration
	callTimeout   time.Duration

	mu         sync.Mutex
	dispatched []WALDispatchEnvelope // Bounded inspection ring for unit tests / diagnostics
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
		HostPort:          hp,
		Namespace:         ns,
		ConnectionOptions: client.ConnectionOptions{DialOptions: []grpc.DialOption{grpc.WithChainUnaryInterceptor(bindDispatchID)}},
	})
	if err != nil {
		return nil, fmt.Errorf("temporal bridge: init lazy client (%s): %w", hp, err)
	}
	batchSize := cfg.DispatcherBatchSize
	if batchSize <= 0 || batchSize > MaxDispatcherBatchSize {
		batchSize = DefaultDispatcherBatchSize
	}
	return &Bridge{
		hostPort:     hp,
		namespace:    ns,
		kms:          cfg.KMS,
		logger:       logger,
		baseClient:   c,
		hydrator:     cfg.ClaimCheckHydrator,
		deduplicator: cfg.EventDeduplicator,
		batchSize:    batchSize,
		ackHeartbeat: DefaultDispatcherAckHeartbeat,
		callTimeout:  DefaultDispatcherCallTimeout,
	}, nil
}

// NewRecorderBridge creates an in-memory recorder Bridge when `OPENMSP_TEMPORAL_ADDR`
// is unset in bare `<2s` unit tests while still exercising dispatch envelope generation.
func NewRecorderBridge(provider kms.Provider) *Bridge {
	return &Bridge{
		namespace:    DefaultTemporalNamespace,
		kms:          provider,
		logger:       slog.Default(),
		batchSize:    DefaultDispatcherBatchSize,
		ackHeartbeat: DefaultDispatcherAckHeartbeat,
		callTimeout:  DefaultDispatcherCallTimeout,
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

// SetEventDeduplicator installs a durable cross-replica event deduplicator on `b` (`K07`).
func (b *Bridge) SetEventDeduplicator(d EventDeduplicator) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.deduplicator = d
	b.mu.Unlock()
}

func (b *Bridge) getEventDeduplicator() EventDeduplicator {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	d := b.deduplicator
	b.mu.Unlock()
	return d
}

func (b *Bridge) effectiveBatchSize() int {
	if b == nil || b.batchSize <= 0 || b.batchSize > MaxDispatcherBatchSize {
		return DefaultDispatcherBatchSize
	}
	return b.batchSize
}

func (b *Bridge) effectiveAckHeartbeat() time.Duration {
	if b == nil || b.ackHeartbeat <= 0 {
		return DefaultDispatcherAckHeartbeat
	}
	return b.ackHeartbeat
}

func (b *Bridge) effectiveCallTimeout() time.Duration {
	if b == nil || b.callTimeout <= 0 {
		return DefaultDispatcherCallTimeout
	}
	return b.callTimeout
}

func (b *Bridge) Close() {
	if b != nil && b.baseClient != nil {
		b.baseClient.Close()
	}
}

func (b *Bridge) IsLive() bool {
	return b != nil && (b.baseClient != nil || b.clientFactory != nil)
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

func resolveEnvelopeWorkflowID(env WALDispatchEnvelope) string {
	if wfID := strings.TrimSpace(env.WorkflowID); wfID != "" {
		return wfID
	}
	tid := strings.TrimSpace(env.TenantID)
	switch env.DispatchKind {
	case "incident_triage":
		if env.IncidentInput != nil {
			return IncidentWorkflowID(tid, env.IncidentInput.WorkItemID)
		}
	case "service_order":
		if env.ServiceOrderInput != nil {
			return ServiceOrderWorkflowID(tid, env.ServiceOrderInput.WorkItemID)
		}
	case "connector_discovery":
		if env.DiscoveryInput != nil {
			return ConnectorDiscoveryWorkflowID(tid, env.DiscoveryInput.ConnectorBindingID)
		}
	case "oncall_escalation":
		if env.OnCallInput != nil {
			return OnCallEscalationWorkflowID(tid, env.OnCallInput.PageID)
		}
	}
	return ""
}

func (b *Bridge) tenantClient(ctx context.Context, tenantID string) (client.Client, error) {
	if b.clientFactory != nil {
		return b.clientFactory(ctx, tenantID)
	}
	dc := NewTenantDataConverter(b.kms, tenantID)
	return client.NewClientFromExistingWithContext(ctx, b.baseClient, client.Options{
		Namespace:        b.namespace,
		DataConverter:    dc,
		FailureConverter: NewTenantFailureConverter(dc),
	})
}

func (b *Bridge) dispatchWithDeduplication(ctx context.Context, env WALDispatchEnvelope, created time.Time) (string, error) {
	if env.EventID == "" {
		return b.executeEnvelope(ctx, env, created)
	}
	send := func(ctx context.Context) (string, error) {
		return b.executeEnvelope(context.WithValue(ctx, dispatchIDKey{}, env.EventID), env, created)
	}
	if d := b.getEventDeduplicator(); d != nil {
		return d.DispatchEvent(ctx, env.TenantID, env.EventID, env.DispatchKind, resolveEnvelopeWorkflowID(env), send)
	}
	return send(ctx)
}

// DispatchNow serves the in-memory runtime. PostgreSQL uses committed WAL events.
func (b *Bridge) DispatchNow(parentCtx context.Context, env WALDispatchEnvelope) error {
	_, err := b.DispatchNowWithRunID(parentCtx, env)
	return err
}

func (b *Bridge) DispatchNowWithRunID(parentCtx context.Context, env WALDispatchEnvelope) (string, error) {
	if b == nil {
		return "", nil
	}
	b.recordDispatch(env)
	if !b.IsLive() {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(parentCtx, 4*time.Second)
	defer cancel()
	return b.dispatchWithDeduplication(ctx, env, time.Now().UTC())
}

// This is the worker generation boundary. A delayed start for another
// generation must stay pending until an operator drains its matching deployment.
func workflowRoute(env WALDispatchEnvelope) (queue, workflow string, err error) {
	switch env.DispatchKind {
	case "incident_triage":
		queue, workflow = TaskQueueTriage, WorkflowIncidentTriage
	case "service_order":
		queue, workflow = TaskQueueCatalog, WorkflowServiceOrderFulfillment
	case "connector_discovery":
		queue, workflow = TaskQueueDiscovery, WorkflowTopologyRefresh
	case "oncall_escalation":
		queue, workflow = TaskQueueTriage, WorkflowOnCallEscalation
	default:
		return "", "", nil
	}
	if (env.TaskQueue != "" && env.TaskQueue != queue) || (env.WorkflowName != "" && env.WorkflowName != workflow) {
		return "", "", fmt.Errorf("workflow %q on task queue %q requires a matching worker deployment", env.WorkflowName, env.TaskQueue)
	}
	return queue, workflow, nil
}

func (b *Bridge) executeEnvelope(ctx context.Context, env WALDispatchEnvelope, eventCreatedAt time.Time) (string, error) {
	tid := strings.TrimSpace(env.TenantID)
	if tid == "" {
		return "", ErrMissingPayloadTenantID
	}
	tq, wfName, err := workflowRoute(env)
	if err != nil {
		return "", err
	}
	tc, err := b.tenantClient(ctx, tid)
	if err != nil {
		return "", fmt.Errorf("temporal bridge: bind tenant client (%s): %w", tid, err)
	}
	// Always release the derived client's shared gRPC connection refcount (`K17`).
	defer tc.Close()

	switch env.DispatchKind {
	case "incident_triage":
		if env.IncidentInput == nil {
			return "", errors.New("temporal bridge: missing incidentInput")
		}
		wfID := strings.TrimSpace(env.WorkflowID)
		if wfID == "" {
			wfID = IncidentWorkflowID(tid, env.IncidentInput.WorkItemID)
		}
		wr, err := tc.SignalWithStartWorkflow(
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
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if wr != nil {
			return wr.GetRunID(), nil
		}
		return "", nil

	case "service_order":
		if env.ServiceOrderInput == nil {
			return "", errors.New("temporal bridge: missing serviceOrderInput")
		}
		wfID := strings.TrimSpace(env.WorkflowID)
		if wfID == "" {
			wfID = ServiceOrderWorkflowID(tid, env.ServiceOrderInput.WorkItemID)
		}
		wr, err := tc.ExecuteWorkflow(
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
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if wr != nil {
			return wr.GetRunID(), nil
		}
		return "", nil

	case "connector_discovery":
		if env.DiscoveryInput == nil {
			return "", errors.New("temporal bridge: missing discoveryInput")
		}
		wfID := strings.TrimSpace(env.WorkflowID)
		if wfID == "" {
			wfID = ConnectorDiscoveryWorkflowID(tid, env.DiscoveryInput.ConnectorBindingID)
		}
		wr, err := tc.SignalWithStartWorkflow(ctx, wfID, "openmsp.discovery.changed", *env.DiscoveryInput,
			client.StartWorkflowOptions{
				ID:                    wfID,
				TaskQueue:             tq,
				WorkflowIDReusePolicy: enumspb.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE,
			},
			wfName,
			*env.DiscoveryInput,
		)
		if isAlreadyStartedOrCompletedErr(err) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if wr != nil {
			return wr.GetRunID(), nil
		}
		return "", nil

	case "signal_approval":
		if env.ApprovalSignal == nil || strings.TrimSpace(env.WorkflowID) == "" {
			return "", nil
		}
		// Never broadcast bearer capability tokens over WAL/NATS; workflows redeem via authenticated RPC.
		sigName := firstNonEmpty(env.SignalName, SignalApprovalDecided)
		err := tc.SignalWorkflow(ctx, strings.TrimSpace(env.WorkflowID), strings.TrimSpace(env.RunID), sigName, *env.ApprovalSignal)
		return "", classifySignalOrCancelErr(err, eventCreatedAt)

	case "signal_edge":
		if env.EdgeSignal == nil || strings.TrimSpace(env.WorkflowID) == "" {
			return "", nil
		}
		sigName := firstNonEmpty(env.SignalName, SignalEdgeTaskCompleted)
		err := tc.SignalWorkflow(ctx, strings.TrimSpace(env.WorkflowID), strings.TrimSpace(env.RunID), sigName, *env.EdgeSignal)
		return "", classifySignalOrCancelErr(err, eventCreatedAt)

	case "oncall_escalation":
		if env.OnCallInput == nil {
			return "", errors.New("temporal bridge: missing onCallInput")
		}
		wfID := strings.TrimSpace(env.WorkflowID)
		if wfID == "" {
			wfID = OnCallEscalationWorkflowID(tid, env.OnCallInput.PageID)
		}
		wr, err := tc.ExecuteWorkflow(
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
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if wr != nil {
			return wr.GetRunID(), nil
		}
		return "", nil

	case "signal_oncall_ack":
		if env.OnCallAckSignal == nil || strings.TrimSpace(env.WorkflowID) == "" {
			return "", nil
		}
		sigName := firstNonEmpty(env.SignalName, SignalOnCallAck)
		err := tc.SignalWorkflow(ctx, strings.TrimSpace(env.WorkflowID), strings.TrimSpace(env.RunID), sigName, *env.OnCallAckSignal)
		return "", classifySignalOrCancelErr(err, eventCreatedAt)

	case "cancel_workflow":
		wfID := strings.TrimSpace(env.WorkflowID)
		if wfID == "" {
			return "", nil
		}
		// Scope cancellation to the exact target RunID when provided so a delayed
		// cancellation can never cancel a newer successor run (`K07`).
		runID := strings.TrimSpace(env.RunID)
		err := tc.CancelWorkflow(ctx, wfID, runID)
		return runID, classifyCancelErr(err, runID, eventCreatedAt)

	default:
		return "", fmt.Errorf("temporal bridge: unknown dispatchKind %q", env.DispatchKind)
	}
}

func classifyCancelErr(err error, runID string, eventCreatedAt time.Time) error {
	if err == nil {
		return nil
	}
	if isWorkflowAlreadyCompletedErr(err) {
		return nil
	}
	if runID != "" && isWorkflowNotFoundErr(err) {
		// An explicit RunID only exists once started; NotFound means that exact run has
		// already completed or been superseded by a newer run (`K07`).
		return nil
	}
	return classifySignalOrCancelErr(err, eventCreatedAt)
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

func parseWALCreatedAt(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05.999999999-07",
		"2006-01-02 15:04:05-07",
	} {
		if parsed, err := time.Parse(layout, s); err == nil {
			return parsed.UTC()
		}
	}
	return time.Time{}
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
		CreatedAt  string `json:"created_at"`
	}
	createdAt := parseWALCreatedAt(ev.CreatedAt)
	if json.Unmarshal(rawPayload, &claimProbe) == nil && claimProbe.ClaimCheck {
		b.mu.Lock()
		hydrator := b.hydrator
		b.mu.Unlock()
		if hydrator == nil {
			return errors.New("temporal bridge: WAL claim_check payload requires ClaimCheckHydrator")
		}
		if claimProbe.EventID != "" && claimProbe.EventID != ev.EventID {
			return errors.New("temporal bridge: decode WAL dispatch envelope: mismatched claim check")
		}
		evID := ev.EventID
		if createdAt.IsZero() && claimProbe.CreatedAt != "" {
			createdAt = parseWALCreatedAt(claimProbe.CreatedAt)
		}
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
	if ev.EventID == "" || ev.TenantID == "" || (env.TenantID != "" && env.TenantID != ev.TenantID) || (env.EventID != "" && env.EventID != ev.EventID) {
		return errors.New("temporal bridge: decode WAL dispatch envelope: missing or inconsistent event identity")
	}
	env.TenantID, env.EventID = ev.TenantID, ev.EventID
	b.recordDispatch(env)
	if !b.IsLive() {
		return nil
	}
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	_, err := b.dispatchWithDeduplication(ctx, env, createdAt)
	return err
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

// dispatchJetStreamMsg processes a single JetStream message while extending `AckWait`
// via `InProgress()` heartbeats on `msg` and any remaining queued messages in the
// current bounded batch (`pendingMsgs`) so slow dispatches never trigger premature
// redelivery (`K17`).
func (b *Bridge) dispatchJetStreamMsg(
	ctx context.Context,
	msg jetstream.Msg,
	pendingMsgs []jetstream.Msg,
	logger *slog.Logger,
) {
	if msg == nil {
		return
	}
	if logger == nil {
		logger = b.logger
	}
	var ev streaming.RelayedWALEvent
	if uErr := json.Unmarshal(msg.Data(), &ev); uErr != nil {
		logger.Warn("temporal dispatcher terminating malformed WAL JSON", "error", uErr)
		_ = msg.Term()
		return
	}

	hbInterval := b.effectiveAckHeartbeat()
	hbStop := make(chan struct{})
	hbDone := make(chan struct{})
	targets := pendingMsgs
	if len(targets) == 0 {
		targets = []jetstream.Msg{msg}
	}
	go func() {
		defer close(hbDone)
		ticker := time.NewTicker(hbInterval)
		defer ticker.Stop()
		for {
			select {
			case <-hbStop:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, m := range targets {
					if m != nil {
						_ = m.InProgress()
					}
				}
			}
		}
	}()

	callCtx, cancel := context.WithTimeout(ctx, b.effectiveCallTimeout())
	dErr := b.DispatchWALEvent(callCtx, ev)
	cancel()
	close(hbStop)
	<-hbDone

	if dErr != nil {
		if errors.Is(dErr, kms.ErrKeyShredded) {
			_ = msg.Ack()
			return
		}
		if strings.Contains(dErr.Error(), "decode WAL dispatch envelope") || strings.Contains(dErr.Error(), "unknown dispatchKind") {
			logger.Error("temporal dispatcher terminating poison WAL dispatch envelope", "event_id", ev.EventID, "error", dErr)
			_ = msg.Term()
			return
		}
		var numDelivered uint64 = 1
		if meta, mErr := msg.Metadata(); mErr == nil && meta != nil && meta.NumDelivered > 0 {
			numDelivered = meta.NumDelivered
		}
		delay := jetStreamExponentialBackoff(numDelivered)
		logger.Warn("temporal dispatcher retrying WAL event", "event_id", ev.EventID, "tenant_id", ev.TenantID, "attempt", numDelivered, "delay", delay.String(), "error", dErr)
		_ = msg.NakWithDelay(delay)
		return
	}
	_ = msg.Ack()
}

// RunJetStreamDispatcher runs a durable NATS JetStream consumer over `openmsp.*.temporal`
// (`OPENMSP_WAL`) with exponential redelivery backoff (`MaxDeliver: 200`, surviving >90m outages),
// bounded per-pull batching (`<= 4`), `InProgress()` ack heartbeats (`K17`), and automatic
// durable `JetStreamKVEventDeduplicator` initialization (`K07`).
func (b *Bridge) RunJetStreamDispatcher(ctx context.Context, js jetstream.JetStream, logger *slog.Logger) error {
	if b == nil || js == nil || !b.IsLive() {
		return nil
	}
	if logger == nil {
		logger = b.logger
	}
	if b.getEventDeduplicator() == nil {
		dedup, dErr := NewJetStreamKVEventDeduplicator(ctx, js)
		if dErr != nil {
			return fmt.Errorf("temporal bridge: init durable event deduplicator: %w", dErr)
		}
		b.SetEventDeduplicator(dedup)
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

	batchSize := b.effectiveBatchSize()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		batch, fErr := cons.Fetch(batchSize, jetstream.FetchMaxWait(1*time.Second))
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
		msgs := make([]jetstream.Msg, 0, batchSize)
		for msg := range batch.Messages() {
			if msg != nil {
				msgs = append(msgs, msg)
			}
		}
		for i, msg := range msgs {
			b.dispatchJetStreamMsg(ctx, msg, msgs[i:], logger)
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
