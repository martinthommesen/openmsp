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
	DiscoveryInput    *ConnectorDiscoverySyncInput   `json:"discoveryInput,omitempty"`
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

// EventDeduplicator provides durable cross-replica deduplication keyed by `(tenantID, eventID)`
// so late WAL redeliveries (>60s or on peer replicas) never start duplicate triage runs (`K07`).
type EventDeduplicator interface {
	ReserveEventDispatch(ctx context.Context, tenantID, eventID, dispatchKind, workflowID string) (alreadyDispatched bool, err error)
	CompleteEventDispatch(ctx context.Context, tenantID, eventID, dispatchKind, workflowID, runID string) error
	ReleaseEventDispatch(ctx context.Context, tenantID, eventID, dispatchKind, workflowID string) error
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

func (d *JetStreamKVEventDeduplicator) ReserveEventDispatch(ctx context.Context, tenantID, eventID, dispatchKind, workflowID string) (bool, error) {
	if d == nil || d.kv == nil || strings.TrimSpace(eventID) == "" {
		return false, nil
	}
	key := temporalDedupKVKey(tenantID, eventID)
	now := time.Now().UTC()
	recBytes, err := json.Marshal(temporalDedupRecord{
		TenantID:     strings.TrimSpace(tenantID),
		EventID:      strings.TrimSpace(eventID),
		DispatchKind: strings.TrimSpace(dispatchKind),
		WorkflowID:   strings.TrimSpace(workflowID),
		Status:       "reserved",
		UpdatedAt:    now.Format(time.RFC3339Nano),
	})
	if err != nil {
		return false, err
	}

	if _, cErr := d.kv.Create(ctx, key, recBytes); cErr == nil {
		return false, nil
	} else if !errors.Is(cErr, jetstream.ErrKeyExists) {
		return false, cErr
	}

	entry, gErr := d.kv.Get(ctx, key)
	if errors.Is(gErr, jetstream.ErrKeyNotFound) {
		if _, retryErr := d.kv.Create(ctx, key, recBytes); retryErr == nil {
			return false, nil
		} else if !errors.Is(retryErr, jetstream.ErrKeyExists) {
			return false, retryErr
		}
		return false, ErrEventDispatchInProgress
	}
	if gErr != nil {
		return false, gErr
	}

	var existing temporalDedupRecord
	if uErr := json.Unmarshal(entry.Value(), &existing); uErr != nil {
		// Unparseable existing marker: fail safe as already dispatched so we never double-start.
		return true, nil
	}
	if existing.Status == "completed" {
		return true, nil
	}

	staleWindow := d.staleLockWindow
	if staleWindow <= 0 {
		staleWindow = DefaultTemporalDedupStaleLock
	}
	if existing.UpdatedAt != "" {
		if ts, pErr := time.Parse(time.RFC3339Nano, existing.UpdatedAt); pErr == nil && now.Sub(ts) >= staleWindow {
			if _, updErr := d.kv.Update(ctx, key, recBytes, entry.Revision()); updErr == nil {
				return false, nil
			} else if errors.Is(updErr, jetstream.ErrKeyRevisionMismatch) {
				return false, ErrEventDispatchInProgress
			} else {
				return false, updErr
			}
		}
	}
	return false, ErrEventDispatchInProgress
}

func (d *JetStreamKVEventDeduplicator) CompleteEventDispatch(ctx context.Context, tenantID, eventID, dispatchKind, workflowID, runID string) error {
	if d == nil || d.kv == nil || strings.TrimSpace(eventID) == "" {
		return nil
	}
	key := temporalDedupKVKey(tenantID, eventID)
	recBytes, err := json.Marshal(temporalDedupRecord{
		TenantID:     strings.TrimSpace(tenantID),
		EventID:      strings.TrimSpace(eventID),
		DispatchKind: strings.TrimSpace(dispatchKind),
		WorkflowID:   strings.TrimSpace(workflowID),
		RunID:        strings.TrimSpace(runID),
		Status:       "completed",
		UpdatedAt:    time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return err
	}
	_, err = d.kv.Put(ctx, key, recBytes)
	return err
}

func (d *JetStreamKVEventDeduplicator) ReleaseEventDispatch(ctx context.Context, tenantID, eventID, dispatchKind, workflowID string) error {
	if d == nil || d.kv == nil || strings.TrimSpace(eventID) == "" {
		return nil
	}
	key := temporalDedupKVKey(tenantID, eventID)
	entry, err := d.kv.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var existing temporalDedupRecord
	if json.Unmarshal(entry.Value(), &existing) == nil && existing.Status == "completed" {
		// Never delete a completed deduplication record.
		return nil
	}
	if delErr := d.kv.Delete(ctx, key, jetstream.LastRevision(entry.Revision())); delErr != nil &&
		!errors.Is(delErr, jetstream.ErrKeyNotFound) &&
		!errors.Is(delErr, jetstream.ErrKeyRevisionMismatch) {
		return delErr
	}
	return nil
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
	recentKeys map[string]time.Time  // 60s local fast-path dedup cache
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
		recentKeys:   make(map[string]time.Time),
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
		recentKeys:   make(map[string]time.Time),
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
		if rid := strings.TrimSpace(env.RunID); rid != "" {
			return fmt.Sprintf("cancel:%s:%s:%s", env.TenantID, env.WorkflowID, rid)
		}
		return fmt.Sprintf("cancel:%s:%s", env.TenantID, env.WorkflowID)
	}
	return ""
}

func eventCacheKey(tenantID, eventID string) string {
	evID := strings.TrimSpace(eventID)
	if evID == "" {
		return ""
	}
	return "event:" + strings.TrimSpace(tenantID) + ":" + evID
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

func (b *Bridge) dispatchWithDeduplication(
	ctx context.Context,
	env WALDispatchEnvelope,
	eventCreatedAt time.Time,
	checkLegacyDedupeKey bool,
) (string, error) {
	tid := strings.TrimSpace(env.TenantID)
	evID := strings.TrimSpace(env.EventID)
	wfID := resolveEnvelopeWorkflowID(env)
	now := time.Now().UTC()

	evKey := eventCacheKey(tid, evID)
	if evKey != "" && b.wasRecentlyDispatched(evKey, now) {
		return "", nil
	}
	legacyKey := envelopeDedupeKey(env)
	if checkLegacyDedupeKey && legacyKey != "" && b.wasRecentlyDispatched(legacyKey, now) {
		return "", nil
	}

	dedup := b.getEventDeduplicator()
	reserved := false
	if evID != "" && dedup != nil {
		alreadyDispatched, rErr := dedup.ReserveEventDispatch(ctx, tid, evID, env.DispatchKind, wfID)
		if rErr != nil {
			return "", rErr
		}
		if alreadyDispatched {
			b.markDispatched(evKey, now)
			return "", nil
		}
		reserved = true
	}

	runID, err := b.executeEnvelope(ctx, env, eventCreatedAt)
	if err != nil {
		if reserved {
			relCtx, relCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = dedup.ReleaseEventDispatch(relCtx, tid, evID, env.DispatchKind, wfID)
			relCancel()
		}
		return "", err
	}

	if reserved {
		compCtx, compCancel := context.WithTimeout(context.Background(), 2*time.Second)
		if cErr := dedup.CompleteEventDispatch(compCtx, tid, evID, env.DispatchKind, wfID, runID); cErr != nil && b.logger != nil {
			b.logger.Warn("temporal bridge failed to persist completed event dedup marker",
				"tenant_id", tid,
				"event_id", evID,
				"workflow_id", wfID,
				"run_id", runID,
				"error", cErr,
			)
		}
		compCancel()
	}

	if evKey != "" {
		b.markDispatched(evKey, time.Now().UTC())
	} else {
		b.markDispatched(legacyKey, time.Now().UTC())
	}
	return runID, nil
}

// DispatchNow executes an immediate fast-path Temporal dispatch (bounded timeout)
// alongside the durable transactional `wal_relay_events` -> NATS JetStream relay (`M3-Q2`).
func (b *Bridge) DispatchNow(parentCtx context.Context, env WALDispatchEnvelope) error {
	_, err := b.DispatchNowWithRunID(parentCtx, env)
	return err
}

// DispatchNowWithRunID executes an immediate fast-path Temporal dispatch and returns
// the started Temporal workflow run ID (when applicable), participating in durable
// `EventDeduplicator` coordination whenever `env.EventID` is populated (`K07`).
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
	return b.dispatchWithDeduplication(ctx, env, time.Now().UTC(), false)
}

func (b *Bridge) executeEnvelope(ctx context.Context, env WALDispatchEnvelope, eventCreatedAt time.Time) (string, error) {
	tid := strings.TrimSpace(env.TenantID)
	if tid == "" {
		return "", ErrMissingPayloadTenantID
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
		tq := firstNonEmpty(env.TaskQueue, TaskQueueTriage)
		wfName := firstNonEmpty(env.WorkflowName, WorkflowIncidentTriage)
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
		tq := firstNonEmpty(env.TaskQueue, TaskQueueCatalog)
		wfName := firstNonEmpty(env.WorkflowName, WorkflowServiceOrderFulfillment)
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
		tq := firstNonEmpty(env.TaskQueue, TaskQueueDiscovery)
		wfName := firstNonEmpty(env.WorkflowName, WorkflowConnectorDiscoverySync)
		wr, err := tc.ExecuteWorkflow(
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
		// Pass runID="" so signals always target the active run of `WorkflowID` (`C-07`).
		err := tc.SignalWorkflow(ctx, strings.TrimSpace(env.WorkflowID), "", sigName, *env.ApprovalSignal)
		return "", classifySignalOrCancelErr(err, eventCreatedAt)

	case "signal_edge":
		if env.EdgeSignal == nil || strings.TrimSpace(env.WorkflowID) == "" {
			return "", nil
		}
		sigName := firstNonEmpty(env.SignalName, SignalEdgeTaskCompleted)
		err := tc.SignalWorkflow(ctx, strings.TrimSpace(env.WorkflowID), "", sigName, *env.EdgeSignal)
		return "", classifySignalOrCancelErr(err, eventCreatedAt)

	case "oncall_escalation":
		if env.OnCallInput == nil {
			return "", errors.New("temporal bridge: missing onCallInput")
		}
		wfID := strings.TrimSpace(env.WorkflowID)
		if wfID == "" {
			wfID = OnCallEscalationWorkflowID(tid, env.OnCallInput.PageID)
		}
		tq := firstNonEmpty(env.TaskQueue, TaskQueueTriage)
		wfName := firstNonEmpty(env.WorkflowName, WorkflowOnCallEscalation)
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
		err := tc.SignalWorkflow(ctx, strings.TrimSpace(env.WorkflowID), "", sigName, *env.OnCallAckSignal)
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
		evID := firstNonEmpty(claimProbe.EventID, ev.EventID)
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
	if env.TenantID == "" {
		env.TenantID = ev.TenantID
	}
	if strings.TrimSpace(env.EventID) == "" {
		env.EventID = strings.TrimSpace(ev.EventID)
	}
	b.recordDispatch(env)
	if !b.IsLive() {
		return nil
	}
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	_, err := b.dispatchWithDeduplication(ctx, env, createdAt, true)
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
