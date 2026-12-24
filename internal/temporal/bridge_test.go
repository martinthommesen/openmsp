package temporal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/kms"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"github.com/nats-io/nats.go/jetstream"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/client"
)

// =============================================================================
// In-Memory Mock JetStream KV & Msg & Temporal Client Stubs
// =============================================================================

type memKVEntry struct {
	jetstream.KeyValueEntry
	key   string
	value []byte
	rev   uint64
}

func (e *memKVEntry) Key() string      { return e.key }
func (e *memKVEntry) Value() []byte    { return append([]byte(nil), e.value...) }
func (e *memKVEntry) Revision() uint64 { return e.rev }

type memKV struct {
	jetstream.KeyValue
	mu      sync.Mutex
	entries map[string]memKVEntry
	nextRev uint64
}

func newMemKV() *memKV {
	return &memKV{entries: make(map[string]memKVEntry)}
}

func (m *memKV) Create(_ context.Context, key string, value []byte, _ ...jetstream.KVCreateOpt) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.entries[key]; exists {
		return 0, jetstream.ErrKeyExists
	}
	m.nextRev++
	m.entries[key] = memKVEntry{key: key, value: append([]byte(nil), value...), rev: m.nextRev}
	return m.nextRev, nil
}

func (m *memKV) Get(_ context.Context, key string) (jetstream.KeyValueEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[key]
	if !ok {
		return nil, jetstream.ErrKeyNotFound
	}
	cp := e
	return &cp, nil
}

func (m *memKV) Put(_ context.Context, key string, value []byte) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextRev++
	m.entries[key] = memKVEntry{key: key, value: append([]byte(nil), value...), rev: m.nextRev}
	return m.nextRev, nil
}

func (m *memKV) Update(_ context.Context, key string, value []byte, last uint64) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[key]
	if !ok || e.rev != last {
		return 0, jetstream.ErrKeyRevisionMismatch
	}
	m.nextRev++
	m.entries[key] = memKVEntry{key: key, value: append([]byte(nil), value...), rev: m.nextRev}
	return m.nextRev, nil
}

func (m *memKV) Delete(_ context.Context, key string, _ ...jetstream.KVDeleteOpt) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.entries[key]; !ok {
		return jetstream.ErrKeyNotFound
	}
	delete(m.entries, key)
	return nil
}

type fakeWorkflowRun struct {
	client.WorkflowRun
	id    string
	runID string
}

func (f *fakeWorkflowRun) GetID() string    { return f.id }
func (f *fakeWorkflowRun) GetRunID() string { return f.runID }

type cancelCall struct {
	WorkflowID string
	RunID      string
}

type mockTemporalState struct {
	mu               sync.Mutex
	createdClients   int
	closedClients    int
	startedWorkflows []string
	cancelCalls      []cancelCall
	nextRunSeq       int
	startErr         error
	cancelErr        error
	dispatchDelay    time.Duration
}

type mockTemporalClient struct {
	client.Client
	state  *mockTemporalState
	closed atomic.Bool
}

func (c *mockTemporalClient) Close() {
	if c.closed.CompareAndSwap(false, true) {
		c.state.mu.Lock()
		c.state.closedClients++
		c.state.mu.Unlock()
	}
}

func (c *mockTemporalClient) SignalWithStartWorkflow(
	ctx context.Context,
	workflowID string,
	_ string,
	_ interface{},
	_ client.StartWorkflowOptions,
	_ interface{},
	_ ...interface{},
) (client.WorkflowRun, error) {
	c.state.mu.Lock()
	delay := c.state.dispatchDelay
	startErr := c.state.startErr
	c.state.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if startErr != nil {
		return nil, startErr
	}
	c.state.mu.Lock()
	c.state.nextRunSeq++
	runID := fmt.Sprintf("run-%d", c.state.nextRunSeq)
	c.state.startedWorkflows = append(c.state.startedWorkflows, workflowID)
	c.state.mu.Unlock()
	return &fakeWorkflowRun{id: workflowID, runID: runID}, nil
}

func (c *mockTemporalClient) ExecuteWorkflow(
	ctx context.Context,
	options client.StartWorkflowOptions,
	_ interface{},
	_ ...interface{},
) (client.WorkflowRun, error) {
	return c.SignalWithStartWorkflow(ctx, options.ID, "", nil, options, nil)
}

func (c *mockTemporalClient) CancelWorkflow(_ context.Context, workflowID string, runID string) error {
	c.state.mu.Lock()
	c.state.cancelCalls = append(c.state.cancelCalls, cancelCall{WorkflowID: workflowID, RunID: runID})
	err := c.state.cancelErr
	c.state.mu.Unlock()
	return err
}

func newMockBridge(state *mockTemporalState, dedup EventDeduplicator) *Bridge {
	b := NewRecorderBridge(kms.NewLocalProvider(nil))
	b.deduplicator = dedup
	b.clientFactory = func(_ context.Context, _ string) (client.Client, error) {
		state.mu.Lock()
		state.createdClients++
		state.mu.Unlock()
		return &mockTemporalClient{state: state}, nil
	}
	return b
}

type mockJSMsg struct {
	jetstream.Msg
	data                 []byte
	numDelivered         uint64
	mu                   sync.Mutex
	inProgressCount      int
	inProgressAfterFinal int
	acked                bool
	termed               bool
	naked                bool
	nakDelay             time.Duration
}

func (m *mockJSMsg) Data() []byte { return m.data }

func (m *mockJSMsg) Metadata() (*jetstream.MsgMetadata, error) {
	n := m.numDelivered
	if n == 0 {
		n = 1
	}
	return &jetstream.MsgMetadata{NumDelivered: n}, nil
}

func (m *mockJSMsg) InProgress() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.acked || m.termed || m.naked {
		m.inProgressAfterFinal++
	}
	m.inProgressCount++
	return nil
}

func (m *mockJSMsg) Ack() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.acked = true
	return nil
}

func (m *mockJSMsg) Term() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.termed = true
	return nil
}

func (m *mockJSMsg) NakWithDelay(delay time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.naked = true
	m.nakDelay = delay
	return nil
}

// =============================================================================
// K07 Tests: Durable Cross-Replica Deduplication & Run-Scoped Cancellation
// =============================================================================

func TestBridgeDurableEventDeduplicationAcrossReplicasAndLateRedelivery(t *testing.T) {
	ctx := context.Background()
	sharedKV := newMemKV()
	dedup := NewJetStreamKVEventDeduplicatorFromKV(sharedKV)
	temporalState := &mockTemporalState{}

	replicaA := newMockBridge(temporalState, dedup)
	replicaB := newMockBridge(temporalState, dedup)

	tenantID := id.DemoTenantFjordBankID
	workItemID := id.NewV7()
	wfID := IncidentWorkflowID(tenantID, workItemID)
	eventID := id.NewV7()

	env := WALDispatchEnvelope{
		EventID:      eventID,
		DispatchKind: "incident_triage",
		TenantID:     tenantID,
		WorkflowID:   wfID,
		IncidentInput: &IncidentTriageWorkflowInput{
			TenantID:   tenantID,
			WorkItemID: workItemID,
			AlarmID:    id.NewV7(),
		},
	}

	// 1. Replica A dispatches immediately and receives run-1.
	runID, err := replicaA.DispatchNowWithRunID(ctx, env)
	if err != nil {
		t.Fatalf("replicaA DispatchNowWithRunID failed: %v", err)
	}
	if runID != "run-1" {
		t.Fatalf("expected run-1, got %q", runID)
	}

	// 2. Late WAL redelivery arrives on Replica B (empty local recentKeys cache, e.g. >60s later).
	rawEnv, _ := json.Marshal(env)
	walEv := streaming.RelayedWALEvent{
		EventID:          eventID,
		TenantID:         tenantID,
		Operation:        "start_workflow",
		TokenizedPayload: rawEnv,
		CreatedAt:        time.Now().UTC().Add(-5 * time.Minute).Format(time.RFC3339Nano),
	}
	if err := replicaB.DispatchWALEvent(ctx, walEv); err != nil {
		t.Fatalf("replicaB DispatchWALEvent duplicate should succeed as no-op, got: %v", err)
	}

	temporalState.mu.Lock()
	startedCount := len(temporalState.startedWorkflows)
	temporalState.mu.Unlock()
	if startedCount != 1 {
		t.Fatalf("expected durable EventDeduplicator to start workflow ONCE across replicas, got %d starts", startedCount)
	}

	// 3. Transient failure on a new EventID must release the reservation so redelivery succeeds.
	retryEventID := id.NewV7()
	retryEnv := env
	retryEnv.EventID = retryEventID
	rawRetryEnv, _ := json.Marshal(retryEnv)
	retryWALEv := streaming.RelayedWALEvent{
		EventID:          retryEventID,
		TenantID:         tenantID,
		Operation:        "start_workflow",
		TokenizedPayload: rawRetryEnv,
	}

	temporalState.mu.Lock()
	temporalState.startErr = errors.New("temporal unavailable")
	temporalState.mu.Unlock()

	if err := replicaB.DispatchWALEvent(ctx, retryWALEv); err == nil {
		t.Fatal("expected transient Temporal error to propagate")
	}

	temporalState.mu.Lock()
	temporalState.startErr = nil
	temporalState.mu.Unlock()

	if err := replicaA.DispatchWALEvent(ctx, retryWALEv); err != nil {
		t.Fatalf("expected redelivery after ReleaseEventDispatch to succeed, got: %v", err)
	}

	temporalState.mu.Lock()
	startedCount = len(temporalState.startedWorkflows)
	temporalState.mu.Unlock()
	if startedCount != 2 {
		t.Fatalf("expected 2 total workflow starts after retry succeeded, got %d", startedCount)
	}

	// 4. Fresh in-flight reservation returns ErrEventDispatchInProgress (never falsely acks/drops);
	// stale reservation (> staleLockWindow) is atomically taken over via CAS Update.
	inFlightEventID := id.NewV7()
	already, err := dedup.ReserveEventDispatch(ctx, tenantID, inFlightEventID, "incident_triage", wfID)
	if err != nil || already {
		t.Fatalf("initial reserve failed: already=%v err=%v", already, err)
	}
	already, err = dedup.ReserveEventDispatch(ctx, tenantID, inFlightEventID, "incident_triage", wfID)
	if !errors.Is(err, ErrEventDispatchInProgress) || already {
		t.Fatalf("expected ErrEventDispatchInProgress while fresh reservation active, got already=%v err=%v", already, err)
	}

	// Backdate reservation timestamp to simulate crashed replica and verify atomic takeover.
	dedup.staleLockWindow = 50 * time.Millisecond
	staleRec, _ := json.Marshal(temporalDedupRecord{
		TenantID:  tenantID,
		EventID:   inFlightEventID,
		Status:    "reserved",
		UpdatedAt: time.Now().UTC().Add(-2 * time.Second).Format(time.RFC3339Nano),
	})
	_, _ = sharedKV.Put(ctx, temporalDedupKVKey(tenantID, inFlightEventID), staleRec)
	already, err = dedup.ReserveEventDispatch(ctx, tenantID, inFlightEventID, "incident_triage", wfID)
	if err != nil || already {
		t.Fatalf("expected stale reservation takeover to succeed, got already=%v err=%v", already, err)
	}
}

func TestBridgeCancelWorkflowScopedToExplicitRunID(t *testing.T) {
	ctx := context.Background()
	temporalState := &mockTemporalState{
		cancelErr: serviceerror.NewNotFound("workflow execution already completed"),
	}
	b := newMockBridge(temporalState, NewJetStreamKVEventDeduplicatorFromKV(newMemKV()))

	tenantID := id.DemoTenantFjordBankID
	wfID := IncidentWorkflowID(tenantID, id.NewV7())

	cancelRun1 := WALDispatchEnvelope{
		EventID:      id.NewV7(),
		DispatchKind: "cancel_workflow",
		TenantID:     tenantID,
		WorkflowID:   wfID,
		RunID:        "run-1-old",
	}
	cancelRun2 := WALDispatchEnvelope{
		EventID:      id.NewV7(),
		DispatchKind: "cancel_workflow",
		TenantID:     tenantID,
		WorkflowID:   wfID,
		RunID:        "run-2-successor",
	}
	if envelopeDedupeKey(cancelRun1) == envelopeDedupeKey(cancelRun2) {
		t.Fatalf("expected cancel_workflow dedupe keys to include RunID, both were %q", envelopeDedupeKey(cancelRun1))
	}

	rawCancel, _ := json.Marshal(cancelRun1)
	walEv := streaming.RelayedWALEvent{
		EventID:          cancelRun1.EventID,
		TenantID:         tenantID,
		Operation:        "signal_workflow",
		TokenizedPayload: rawCancel,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
	}
	// Even though NotFound is returned for an event <10m old, explicit RunID means that
	// specific run is already finished/superseded, so DispatchWALEvent settles cleanly (nil).
	if err := b.DispatchWALEvent(ctx, walEv); err != nil {
		t.Fatalf("expected superseded run-scoped cancel_workflow to settle cleanly, got: %v", err)
	}

	temporalState.mu.Lock()
	defer temporalState.mu.Unlock()
	if len(temporalState.cancelCalls) != 1 {
		t.Fatalf("expected 1 CancelWorkflow call, got %d", len(temporalState.cancelCalls))
	}
	if temporalState.cancelCalls[0].WorkflowID != wfID || temporalState.cancelCalls[0].RunID != "run-1-old" {
		t.Fatalf("expected CancelWorkflow(%q, %q), got %+v", wfID, "run-1-old", temporalState.cancelCalls[0])
	}
}

// =============================================================================
// K17 Tests: Derived Client Close & Bounded Batch / Ack Heartbeat
// =============================================================================

func TestBridgeClosesDerivedTenantClientEveryDispatch(t *testing.T) {
	ctx := context.Background()
	temporalState := &mockTemporalState{}
	b := newMockBridge(temporalState, nil)

	tenantID := id.DemoTenantFjordBankID
	wfID := ServiceOrderWorkflowID(tenantID, id.NewV7())

	// Dispatch 1: succeeds
	if err := b.DispatchNow(ctx, WALDispatchEnvelope{
		EventID:      id.NewV7(),
		DispatchKind: "service_order",
		TenantID:     tenantID,
		WorkflowID:   wfID,
		ServiceOrderInput: &ServiceOrderWorkflowInput{
			TenantID:   tenantID,
			WorkItemID: id.NewV7(),
			Title:      "Order 1",
		},
	}); err != nil {
		t.Fatalf("DispatchNow #1 failed: %v", err)
	}

	// Dispatch 2: fails validation inside executeEnvelope (missing input)
	if err := b.DispatchNow(ctx, WALDispatchEnvelope{
		EventID:      id.NewV7(),
		DispatchKind: "service_order",
		TenantID:     tenantID,
		WorkflowID:   wfID,
	}); err == nil {
		t.Fatal("expected validation error for missing serviceOrderInput")
	}

	// Dispatch 3: fails with Temporal RPC error
	temporalState.mu.Lock()
	temporalState.startErr = errors.New("rpc deadline exceeded")
	temporalState.mu.Unlock()
	if err := b.DispatchNow(ctx, WALDispatchEnvelope{
		EventID:      id.NewV7(),
		DispatchKind: "connector_discovery",
		TenantID:     tenantID,
		WorkflowID:   ConnectorDiscoveryWorkflowID(tenantID, id.NewV7()),
		DiscoveryInput: &ConnectorDiscoverySyncInput{
			TenantID:           tenantID,
			ConnectorBindingID: id.NewV7(),
		},
	}); err == nil {
		t.Fatal("expected Temporal RPC error")
	}

	temporalState.mu.Lock()
	created := temporalState.createdClients
	closed := temporalState.closedClients
	temporalState.mu.Unlock()

	if created != 3 || closed != 3 {
		t.Fatalf("derived tenant client leak detected: created=%d closed=%d (must match)", created, closed)
	}
}

func TestBridgeJetStreamDispatcherBoundsBatchAndExtendsAckHeartbeat(t *testing.T) {
	ctx := context.Background()
	temporalState := &mockTemporalState{
		dispatchDelay: 110 * time.Millisecond,
	}
	b := newMockBridge(temporalState, NewJetStreamKVEventDeduplicatorFromKV(newMemKV()))
	b.ackHeartbeat = 20 * time.Millisecond
	b.callTimeout = 2 * time.Second

	if got := b.effectiveBatchSize(); got <= 0 || got > MaxDispatcherBatchSize {
		t.Fatalf("expected bounded effectiveBatchSize <= %d, got %d", MaxDispatcherBatchSize, got)
	}
	b.batchSize = 64
	if got := b.effectiveBatchSize(); got != DefaultDispatcherBatchSize {
		t.Fatalf("expected oversized batchSize to clamp to %d, got %d", DefaultDispatcherBatchSize, got)
	}

	tenantID := id.DemoTenantFjordBankID
	makeMsg := func(evID string) *mockJSMsg {
		env := WALDispatchEnvelope{
			EventID:      evID,
			DispatchKind: "incident_triage",
			TenantID:     tenantID,
			WorkflowID:   IncidentWorkflowID(tenantID, id.NewV7()),
			IncidentInput: &IncidentTriageWorkflowInput{
				TenantID:   tenantID,
				WorkItemID: id.NewV7(),
				AlarmID:    id.NewV7(),
			},
		}
		payload, _ := json.Marshal(env)
		walEv := streaming.RelayedWALEvent{
			EventID:          evID,
			TenantID:         tenantID,
			Operation:        "start_workflow",
			TokenizedPayload: payload,
			CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		}
		wire, _ := json.Marshal(walEv)
		return &mockJSMsg{data: wire}
	}

	msg1 := makeMsg(id.NewV7())
	msg2 := makeMsg(id.NewV7())
	batch := []jetstream.Msg{msg1, msg2}

	b.dispatchJetStreamMsg(ctx, msg1, batch, nil)

	msg1.mu.Lock()
	m1InProg := msg1.inProgressCount
	m1AfterFinal := msg1.inProgressAfterFinal
	m1Acked := msg1.acked
	msg1.mu.Unlock()

	msg2.mu.Lock()
	m2InProg := msg2.inProgressCount
	msg2.mu.Unlock()

	if !m1Acked {
		t.Fatal("expected msg1 to be Acked after slow dispatch succeeded")
	}
	if m1InProg < 3 {
		t.Fatalf("expected >= 3 InProgress() ack heartbeats during 110ms slow dispatch (20ms interval), got %d", m1InProg)
	}
	if m2InProg < 3 {
		t.Fatalf("expected queued batch peer msg2 to also receive >= 3 InProgress() heartbeats, got %d", m2InProg)
	}
	if m1AfterFinal != 0 {
		t.Fatalf("expected zero InProgress() calls after final Ack, got %d", m1AfterFinal)
	}

	// Malformed JSON is terminated immediately.
	badMsg := &mockJSMsg{data: []byte("{invalid-json")}
	b.dispatchJetStreamMsg(ctx, badMsg, []jetstream.Msg{badMsg}, nil)
	if !badMsg.termed {
		t.Fatal("expected malformed WAL JSON message to be Term()'d")
	}

	// Retryable Temporal error triggers NakWithDelay and releases dedup reservation.
	temporalState.mu.Lock()
	temporalState.dispatchDelay = 0
	temporalState.startErr = errors.New("temporary backend error")
	temporalState.mu.Unlock()

	failMsg := makeMsg(id.NewV7())
	failMsg.numDelivered = 3
	b.dispatchJetStreamMsg(ctx, failMsg, []jetstream.Msg{failMsg}, nil)
	if !failMsg.naked || failMsg.nakDelay != 2*time.Second {
		t.Fatalf("expected NakWithDelay(2s) for attempt 3, got naked=%v delay=%s", failMsg.naked, failMsg.nakDelay)
	}
}
