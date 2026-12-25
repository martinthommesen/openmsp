package streaming

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pglogrepl"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/nats-io/nats.go/jetstream"
)

type stalledMockKV struct {
	jetstream.KeyValue
	stallUpdates atomic.Bool
}

func (m *stalledMockKV) Create(_ context.Context, _ string, _ []byte, _ ...jetstream.KVCreateOpt) (uint64, error) {
	return 1, nil
}

func (m *stalledMockKV) Update(ctx context.Context, _ string, _ []byte, last uint64) (uint64, error) {
	if m.stallUpdates.Load() {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	return last + 1, nil
}

func (m *stalledMockKV) Get(_ context.Context, _ string) (jetstream.KeyValueEntry, error) {
	return nil, errors.New("not found")
}

func TestLeaderLeaseSelfFencesBeforeServerTTLOnNetworkStall(t *testing.T) {
	kv := &stalledMockKV{}
	kv.stallUpdates.Store(true)

	parentCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	fencedCh := make(chan time.Duration, 1)
	go func() {
		_ = runWithKVLeaderLeaseConfig(
			parentCtx,
			kv,
			"wal_relay",
			"pod-a",
			40*time.Millisecond,  // renewInterval
			200*time.Millisecond, // retryInterval
			140*time.Millisecond, // hardFenceWindow (< simulated 300ms KV TTL)
			90*time.Millisecond,  // updateTimeout
			func(leaseCtx context.Context) error {
				acquiredAt := time.Now()
				<-leaseCtx.Done()
				select {
				case fencedCh <- time.Since(acquiredAt):
				default:
				}
				cancel()
				return leaseCtx.Err()
			},
		)
	}()

	select {
	case elapsed := <-fencedCh:
		if elapsed > 260*time.Millisecond {
			t.Fatalf("expected stalled leader to self-fence well before simulated 300ms TTL, took %s", elapsed)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("leader failed to self-fence on stalled kv.Update")
	}
}

func TestEnsureReplicationQueryParam(t *testing.T) {
	dsn, err := ensureReplicationQueryParam("postgres://openmsp_wal_replicator:secret@127.0.0.1:5432/openmsp?sslmode=disable")
	if err != nil {
		t.Fatalf("ensureReplicationQueryParam failed: %v", err)
	}
	if dsn != "postgres://openmsp_wal_replicator:secret@127.0.0.1:5432/openmsp?replication=database&sslmode=disable" {
		t.Fatalf("unexpected replication DSN: %s", dsn)
	}

	kvDSN, err := ensureReplicationQueryParam("host=127.0.0.1 port=5432 user=openmsp_wal_replicator dbname=openmsp")
	if err != nil {
		t.Fatalf("ensureReplicationQueryParam key-value failed: %v", err)
	}
	if kvDSN != "host=127.0.0.1 port=5432 user=openmsp_wal_replicator dbname=openmsp replication=database" {
		t.Fatalf("unexpected key-value replication DSN: %s", kvDSN)
	}
}

func TestValidateStreamCursorRangeAndToastAndClaimCheck(t *testing.T) {
	if err := ValidateStreamCursorRange(0, 50, 10); err != nil {
		t.Fatalf("afterSeq=0 should never trigger ErrCursorOutOfRange: %v", err)
	}
	if err := ValidateStreamCursorRange(49, 50, 10); err != nil {
		t.Fatalf("afterSeq=49 with FirstSeq=50 is contiguous (next=50), got %v", err)
	}
	if err := ValidateStreamCursorRange(48, 50, 10); !errors.Is(err, ErrCursorOutOfRange) {
		t.Fatalf("expected ErrCursorOutOfRange when afterSeq+1 < FirstSeq, got %v", err)
	}

	rel := &pglogrepl.RelationMessage{
		RelationName: "wal_relay_events_boot",
		Columns: []*pglogrepl.RelationMessageColumn{
			{Name: "event_id"},
			{Name: "nats_subject"},
			{Name: "tokenized_payload"},
		},
	}
	tuple := &pglogrepl.TupleData{
		ColumnNum: 3,
		Columns: []*pglogrepl.TupleDataColumn{
			{DataType: pglogrepl.TupleDataTypeText, Data: []byte(id.NewV7())},
			{DataType: pglogrepl.TupleDataTypeText, Data: []byte("openmsp.t1.work_items")},
			{DataType: pglogrepl.TupleDataTypeToast},
		},
	}
	_, toastNeeded, err := decodeWALRelayInsertWithToast(rel, tuple)
	if err != nil || !toastNeeded {
		t.Fatalf("expected TupleDataTypeToast detection, got toast=%v err=%v", toastNeeded, err)
	}

	// Verify >768 KiB payload is bounded into a safe claim-check envelope below NATS 1 MiB limit
	huge := RelayedWALEvent{
		EventID:          id.NewV7(),
		TenantID:         id.DemoTenantFjordBankID,
		NATSSubject:      "openmsp." + id.DemoTenantFjordBankID + ".work_items",
		EntityType:       "work_item",
		EntityID:         id.DemoWorkItemFjordBank1042ID,
		EntityVersion:    3,
		TokenizedPayload: json.RawMessage(`{"huge":"` + strings.Repeat("x", MaxJetStreamWALPayloadBytes+1024) + `"}`),
	}
	bounded := boundWALPayloadSize(huge)
	if len(bounded.TokenizedPayload) > 1024 || !strings.Contains(string(bounded.TokenizedPayload), `"claim_check":true`) {
		t.Fatalf("expected oversized WAL payload to be replaced by claim_check envelope, got len=%d", len(bounded.TokenizedPayload))
	}
}

func TestDecodeWALRelayInsertProtoJSONCodecsAndScopeTombstones(t *testing.T) {
	evID := id.NewV7()
	tenantID := id.DemoTenantFjordBankID
	wiID := id.DemoWorkItemFjordBank1042ID

	fullWI := &v1.WorkItem{
		Id:                     wiID,
		TenantId:               tenantID,
		DisplayKey:             "FB-INC-1042",
		Kind:                   v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:                  "Core Payment Gateway Elevated 503 Latency",
		DescriptionTokenizedMd: "Investigating pool saturation",
		LifecycleState:         "IN_PROGRESS",
		Severity:               v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL,
		Priority:               1,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL,
		AssignedTeamId:         id.DemoTeamSrePaymentsID,
		ImpactedCfsUris:        []string{"sid:cfs:fjordbank:instant-payments"},
		Version:                2,
	}
	payloadBytes := postgres.MarshalProtoWALPayload(fullWI)

	rel := &pglogrepl.RelationMessage{
		RelationID:   16384,
		Namespace:    "public",
		RelationName: "wal_relay_events_2026_12",
		Columns: []*pglogrepl.RelationMessageColumn{
			{Name: "event_id"},
			{Name: "tenant_id"},
			{Name: "nats_subject"},
			{Name: "visibility"},
			{Name: "previous_visibility"},
			{Name: "entity_type"},
			{Name: "entity_id"},
			{Name: "entity_version"},
			{Name: "operation"},
			{Name: "tokenized_payload"},
			{Name: "ce_type"},
			{Name: "trace_id"},
			{Name: "created_at"},
		},
	}

	txtCol := func(s string) *pglogrepl.TupleDataColumn {
		return &pglogrepl.TupleDataColumn{
			DataType: pglogrepl.TupleDataTypeText,
			Length:   uint32(len(s)),
			Data:     []byte(s),
		}
	}

	tuple := &pglogrepl.TupleData{
		ColumnNum: 13,
		Columns: []*pglogrepl.TupleDataColumn{
			txtCol(evID),
			txtCol(tenantID),
			txtCol("openmsp." + tenantID + ".work_items"),
			txtCol("msp_internal"),
			txtCol("tenant_internal"),
			txtCol("work_item"),
			txtCol(wiID),
			txtCol("2"),
			txtCol("upsert"),
			txtCol(string(payloadBytes)),
			txtCol("io.openmsp.v1.work_item.upserted"),
			txtCol("trace-123"),
			txtCol("2026-12-21T15:00:00Z"),
		},
	}

	ev, err := decodeWALRelayInsert(rel, tuple)
	if err != nil {
		t.Fatalf("decodeWALRelayInsert failed: %v", err)
	}

	// 1. MSP engineer sees full protojson WorkItem (including AssignedTeamId & ImpactedCfsUris!)
	deltaMSP := walEventToEntityDelta(42, ev, false)
	if deltaMSP == nil || deltaMSP.GetWorkItem() == nil {
		t.Fatalf("expected WorkItem EntityDelta, got %+v", deltaMSP)
	}
	if deltaMSP.GetWorkItem().AssignedTeamId != id.DemoTeamSrePaymentsID || len(deltaMSP.GetWorkItem().ImpactedCfsUris) != 1 {
		t.Fatalf("expected full WorkItem hydration, got %+v", deltaMSP.GetWorkItem())
	}

	// 2. Client operator (cannot view MSP_INTERNAL) gets a DELETE tombstone because previous_visibility was tenant_internal
	deltaClient := FilterDeltaForVisibility(walEventToEntityDelta(42, ev, false), ev, func(vis v1.VisibilityTier) bool {
		return vis != v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL
	})
	if deltaClient == nil || deltaClient.Kind != v1.DeltaKind_DELTA_KIND_DELETE || deltaClient.Payload != nil {
		t.Fatalf("expected stripped DELETE delta on visibility tightening, got %+v", deltaClient)
	}

	// 3. Alarm & ApprovalRequest protojson payloads decode cleanly
	alarmEv := RelayedWALEvent{
		EventID:          id.NewV7(),
		TenantID:         tenantID,
		EntityType:       "alarm",
		EntityID:         id.DemoAlarm9001ID,
		Visibility:       "tenant_internal",
		Operation:        "upsert",
		TokenizedPayload: postgres.MarshalProtoWALPayload(&v1.Alarm{Id: id.DemoAlarm9001ID, TenantId: tenantID, SpecificProblem: "5xx surge"}),
	}
	if d := walEventToEntityDelta(43, alarmEv, false); d == nil || d.GetAlarm() == nil || d.GetAlarm().SpecificProblem != "5xx surge" {
		t.Fatalf("expected Alarm EntityDelta, got %+v", d)
	}

	aprEv := RelayedWALEvent{
		EventID:          id.NewV7(),
		TenantID:         tenantID,
		EntityType:       "approval_request",
		EntityID:         id.DemoApprovalApr501ID,
		Visibility:       "tenant_internal",
		Operation:        "upsert",
		TokenizedPayload: postgres.MarshalProtoWALPayload(&v1.ApprovalRequestSummary{Id: id.DemoApprovalApr501ID, TenantId: tenantID, McpToolName: "argocd.rollbackToRevision"}),
	}
	if d := walEventToEntityDelta(44, aprEv, false); d == nil || d.GetApproval() == nil || d.GetApproval().McpToolName != "argocd.rollbackToRevision" {
		t.Fatalf("expected Approval EntityDelta, got %+v", d)
	}

	// 4. `tenant_scope` control event fans out 3 `TOMBSTONE_SCOPE` deltas across WORK_ITEMS, ALARMS, APPROVALS
	tombDeltas := WALEventToEntityDeltas(45, RelayedWALEvent{
		EventID:    id.NewV7(),
		TenantID:   tenantID,
		EntityType: "tenant_scope",
		EntityID:   "*",
		Operation:  "delete",
	}, true)
	if len(tombDeltas) != 4 || tombDeltas[0].Kind != v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE {
		t.Fatalf("expected 4 TOMBSTONE_SCOPE deltas, got %+v", tombDeltas)
	}
}

// =============================================================================
// D10 Tests: Revision-Fenced Lease Release & Full UUIDv7 Default Identities
// =============================================================================

type handoffMockEntry struct {
	jetstream.KeyValueEntry
	owner string
	rev   uint64
}

func (e *handoffMockEntry) Value() []byte    { return []byte(e.owner) }
func (e *handoffMockEntry) Revision() uint64 { return e.rev }

type handoffMockKV struct {
	jetstream.KeyValue
	mu             sync.Mutex
	owner          string
	rev            uint64
	deleted        bool
	deleteCalls    int
	lastDeleteOpts int
	createdHolders []string
}

func (m *handoffMockKV) Create(_ context.Context, _ string, value []byte, _ ...jetstream.KVCreateOpt) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.owner = string(value)
	m.rev++
	m.createdHolders = append(m.createdHolders, m.owner)
	return m.rev, nil
}

func (m *handoffMockKV) Update(_ context.Context, _ string, value []byte, last uint64) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rev != last {
		return 0, jetstream.ErrKeyRevisionMismatch
	}
	m.owner = string(value)
	m.rev++
	return m.rev, nil
}

func (m *handoffMockKV) Get(_ context.Context, _ string) (jetstream.KeyValueEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return &handoffMockEntry{owner: m.owner, rev: m.rev}, nil
}

func (m *handoffMockKV) Delete(_ context.Context, _ string, opts ...jetstream.KVDeleteOpt) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleted = true
	m.deleteCalls++
	m.lastDeleteOpts = len(opts)
	return nil
}

func TestLeaderLeaseDelayedShutdownNeverDeletesSuccessor(t *testing.T) {
	first, second := id.NewV7(), id.NewV7()
	// Regression test for D10: test BOTH colliding 8-char prefixes (a == b) AND full 36-char UUIDs.
	for _, size := range []int{8, 36} {
		a := "cp-wal-" + first[:size]
		b := "cp-wal-" + second[:size]
		ctx, cancel := context.WithCancel(context.Background())
		lease := &handoffMockKV{}
		err := runWithKVLeaderLeaseConfig(
			ctx,
			lease,
			"wal_relay",
			a,
			500*time.Millisecond,
			50*time.Millisecond,
			1500*time.Millisecond,
			200*time.Millisecond,
			func(leaseCtx context.Context) error {
				cancel()
				<-leaseCtx.Done()
				// Simulated delayed shutdown while TTL expired and successor acquired revision 2.
				time.Sleep(40 * time.Millisecond)
				_, _ = lease.Create(context.Background(), "wal_relay", []byte(b))
				return leaseCtx.Err()
			},
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("size=%d: expected context.Canceled, got %v", size, err)
		}
		if lease.deleted {
			t.Fatalf("size=%d (sameHolder=%v): delayed shutdown MUST NEVER delete successor revision %d", size, a == b, lease.rev)
		}
	}

	// Clean release when still owning our latest renewed revision MUST delete with LastRevision opt.
	{
		ctx, cancel := context.WithCancel(context.Background())
		lease := &handoffMockKV{}
		err := runWithKVLeaderLeaseConfig(
			ctx,
			lease,
			"wal_relay",
			"", // Empty holderID must generate a unique 36-char UUIDv7!
			20*time.Millisecond,
			50*time.Millisecond,
			1500*time.Millisecond,
			200*time.Millisecond,
			func(leaseCtx context.Context) error {
				time.Sleep(55 * time.Millisecond) // Allow >= 1 heartbeat renewal updating lastRevision > 1
				cancel()
				<-leaseCtx.Done()
				return leaseCtx.Err()
			},
		)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("clean shutdown: expected context.Canceled, got %v", err)
		}
		if !lease.deleted || lease.deleteCalls != 1 || lease.lastDeleteOpts == 0 {
			t.Fatalf("clean shutdown: expected conditional Delete with LastRevision opt, got deleted=%v calls=%d opts=%d", lease.deleted, lease.deleteCalls, lease.lastDeleteOpts)
		}
		if len(lease.createdHolders) != 1 || !id.IsUUID(lease.createdHolders[0]) {
			t.Fatalf("empty holderID must derive a valid 36-char UUIDv7, got %v", lease.createdHolders)
		}
		if lease.rev < 2 {
			t.Fatalf("expected heartbeat to advance revision >= 2 before clean release, got rev=%d", lease.rev)
		}
	}

	// Verify WALRelay and Neo4jProjector default InstanceIDs embed full 36-char UUIDv7 and WALRelay retains >= 8 days.
	relay, err := NewWALRelay(WALRelayConfig{
		ReplicationDSN: "postgres://user:pass@127.0.0.1:5432/openmsp",
		Bus:            &NATSStreamBus{},
	})
	if err != nil {
		t.Fatalf("NewWALRelay failed: %v", err)
	}
	if !strings.HasPrefix(relay.cfg.InstanceID, "wal-relay-") || !id.IsUUID(strings.TrimPrefix(relay.cfg.InstanceID, "wal-relay-")) {
		t.Fatalf("expected WALRelay default InstanceID to use full 36-char UUIDv7, got %q", relay.cfg.InstanceID)
	}
	if relay.cfg.PartitionRetainWindow < 8*24*time.Hour {
		t.Fatalf("expected WALRelay PartitionRetainWindow >= 8d (exceeding 7d JetStream MaxAge), got %s", relay.cfg.PartitionRetainWindow)
	}

	proj, err := NewNeo4jProjector(Neo4jProjectorConfig{
		Pod: &graph.Neo4jPodClient{Ordinal: 0},
		Bus: &NATSStreamBus{},
	})
	if err != nil {
		t.Fatalf("NewNeo4jProjector failed: %v", err)
	}
	if !strings.HasPrefix(proj.cfg.InstanceID, "projector-holder-0-") || !id.IsUUID(strings.TrimPrefix(proj.cfg.InstanceID, "projector-holder-0-")) {
		t.Fatalf("expected Neo4jProjector default InstanceID to use full 36-char UUIDv7, got %q", proj.cfg.InstanceID)
	}
}

// =============================================================================
// D09 Tests: PG17 Server Version Parsing & Idempotent Outbox Reconciliation
// =============================================================================

func TestWALRelayPGVersionParsingAndOutboxCatchUp(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"170004", 170004},
		{"17.4 (Debian 17.4-1.pgdg120+1)", 170004},
		{"16.8", 160008},
		{"18.0", 180000},
		{"", 0},
	}
	for _, tc := range cases {
		if got := parsePGServerVersionNum(tc.raw); got != tc.want {
			t.Fatalf("parsePGServerVersionNum(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}

	relay, err := NewWALRelay(WALRelayConfig{
		ReplicationDSN: "postgres://user:pass@127.0.0.1:5432/openmsp",
		Bus:            &NATSStreamBus{},
	})
	if err != nil {
		t.Fatalf("NewWALRelay failed: %v", err)
	}

	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	tenantID := id.DemoTenantFjordBankID
	smallEvID := id.NewV7()
	hugeEvID := id.NewV7()
	slaEvID := id.NewV7()
	smallPayload := postgres.MarshalProtoWALPayload(&v1.WorkItem{
		Id:       id.NewV7(),
		TenantId: tenantID,
		Title:    "Committed before promotion",
		Version:  1,
	})
	hugePayload := postgres.MarshalProtoWALPayload(&v1.WorkItem{
		Id:                     id.NewV7(),
		TenantId:               tenantID,
		Title:                  "Large promoted ticket",
		DescriptionTokenizedMd: strings.Repeat("x", 800*1024),
		Version:                2,
	})
	slaPayload := []byte(`{"id":"w-1","tenantId":"` + tenantID + `","slaTimers":[{"metricKind":"resolution","warned75Pct":true,"accumulatedActiveSecs":75,"targetDurationSecs":100,"clockRunning":true}]}`)

	outboxRows := []postgres.WALRelayOutboxRow{
		{
			EventID:          smallEvID,
			TenantID:         tenantID,
			NATSSubject:      "openmsp." + tenantID + ".work_items",
			Visibility:       "tenant_internal",
			EntityType:       "work_item",
			EntityID:         id.NewV7(),
			EntityVersion:    1,
			Operation:        "upsert",
			TokenizedPayload: smallPayload,
			CEType:           "io.openmsp.v1.work_item.upserted",
			CreatedAt:        t0,
		},
		{
			EventID:          hugeEvID,
			TenantID:         tenantID,
			NATSSubject:      "openmsp." + tenantID + ".work_items",
			Visibility:       "tenant_internal",
			EntityType:       "work_item",
			EntityID:         id.NewV7(),
			EntityVersion:    2,
			Operation:        "upsert",
			TokenizedPayload: hugePayload,
			CEType:           "io.openmsp.v1.work_item.upserted",
			CreatedAt:        t0.Add(time.Second),
		},
		{
			EventID:          slaEvID,
			TenantID:         tenantID,
			NATSSubject:      "openmsp." + tenantID + ".work_items",
			Visibility:       "tenant_internal",
			EntityType:       "work_item",
			EntityID:         "w-1",
			EntityVersion:    1,
			Operation:        "state_change",
			TokenizedPayload: slaPayload,
			CEType:           "io.openmsp.v1.sla.warned_75",
			CreatedAt:        t0.Add(2 * time.Second),
		},
	}

	relay.listOutboxFn = func(_ context.Context, after, through int64, _ int) ([]postgres.WALRelayOutboxRow, error) {
		var res []postgres.WALRelayOutboxRow
		for idx, r := range outboxRows {
			r.Position = int64(idx + 1)
			if r.Position > after && r.Position <= through {
				res = append(res, r)
			}
		}
		return res, nil
	}

	publishedByID := make(map[string]RelayedWALEvent)
	positions := make(map[string]uint64)
	relay.publishEventFn = func(_ context.Context, ev RelayedWALEvent) (*jetstream.PubAck, error) {
		if _, dup := publishedByID[ev.EventID]; dup {
			return &jetstream.PubAck{Duplicate: true, Sequence: positions[ev.EventID]}, nil
		}
		publishedByID[ev.EventID] = ev
		positions[ev.EventID] = uint64(len(publishedByID))
		return &jetstream.PubAck{Sequence: uint64(len(publishedByID))}, nil
	}

	n, err := relay.ReconcileOutboxCatchUp(context.Background(), 3)
	if err != nil {
		t.Fatalf("ReconcileOutboxCatchUp pass #1 failed: %v", err)
	}
	if n != 3 {
		t.Fatalf("expected 3 newly reconciled events on pass #1, got %d", n)
	}
	if publishedByID[smallEvID].EnvelopeKind != WALEnvelopeKindRecordFull {
		t.Fatalf("expected small event EnvelopeKind=%s, got %q", WALEnvelopeKindRecordFull, publishedByID[smallEvID].EnvelopeKind)
	}
	if publishedByID[hugeEvID].EnvelopeKind != WALEnvelopeKindRecordPointer || !strings.Contains(string(publishedByID[hugeEvID].TokenizedPayload), `"created_at"`) {
		t.Fatalf("expected huge event EnvelopeKind=%s with created_at, got kind=%q payload=%s", WALEnvelopeKindRecordPointer, publishedByID[hugeEvID].EnvelopeKind, string(publishedByID[hugeEvID].TokenizedPayload))
	}
	if publishedByID[slaEvID].EnvelopeKind != WALEnvelopeKindSLATimerUpdate {
		t.Fatalf("expected SLA event EnvelopeKind=%s, got %q", WALEnvelopeKindSLATimerUpdate, publishedByID[slaEvID].EnvelopeKind)
	}

	// Second pass must be 100% idempotent via Nats-Msg-Id deduplication.
	n2, err := relay.ReconcileOutboxCatchUp(context.Background(), 3)
	if err != nil {
		t.Fatalf("ReconcileOutboxCatchUp pass #2 failed: %v", err)
	}
	if n2 != 0 {
		t.Fatalf("expected 0 new events on idempotent replay pass #2, got %d", n2)
	}
}

// =============================================================================
// B12 Tests: Typed DeltaEnvelopeKind, RECORD_POINTER Resolution & SLA Timers
// =============================================================================

func TestWALEventEnvelopeKindsPointerResolutionAndSLATimers(t *testing.T) {
	ctx := context.Background()
	tenantID := id.DemoTenantFjordBankID

	// 1. Small WorkItem -> DELTA_ENVELOPE_KIND_RECORD_FULL
	smallWI := &v1.WorkItem{
		Id:                     id.NewV7(),
		TenantId:               tenantID,
		DisplayKey:             "FB-INC-2001",
		Title:                  "Small normal work item",
		DescriptionTokenizedMd: strings.Repeat("a", 100),
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL,
		Version:                3,
	}
	smallEv := boundWALPayloadSize(RelayedWALEvent{
		EventID:          id.NewV7(),
		TenantID:         tenantID,
		NATSSubject:      "openmsp." + tenantID + ".work_items",
		Visibility:       "tenant_internal",
		EntityType:       "work_item",
		EntityID:         smallWI.Id,
		EntityVersion:    3,
		Operation:        "upsert",
		TokenizedPayload: postgres.MarshalProtoWALPayload(smallWI),
		CreatedAt:        "2026-12-23T21:00:00Z",
	})
	smallDeltas := WALEventToEntityDeltas(10, smallEv, false)
	if len(smallDeltas) != 1 {
		t.Fatalf("expected 1 delta for small work item, got %d", len(smallDeltas))
	}
	if smallDeltas[0].EnvelopeKind != v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_RECORD_FULL {
		t.Fatalf("expected RECORD_FULL, got %v", smallDeltas[0].EnvelopeKind)
	}
	if smallDeltas[0].GetWorkItem() == nil || smallDeltas[0].GetWorkItem().Title != "Small normal work item" || smallDeltas[0].GetWorkItem().Version != 3 {
		t.Fatalf("unexpected decoded small WorkItem: %+v", smallDeltas[0].GetWorkItem())
	}

	// 2. Oversized (>768 KiB) WorkItem -> RECORD_POINTER without resolver, RECORD_FULL with resolver
	largeBody := strings.Repeat("a", 800*1024)
	largeWI := &v1.WorkItem{
		Id:                     id.NewV7(),
		TenantId:               tenantID,
		DisplayKey:             "FB-INC-2002",
		Title:                  "Review relay size",
		DescriptionTokenizedMd: largeBody,
		Visibility:             v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER,
		Version:                4,
	}
	largePayloadBytes := postgres.MarshalProtoWALPayload(largeWI)
	largeEventID := id.NewV7()
	largeCreated := time.Date(2026, 12, 23, 21, 5, 0, 0, time.UTC)
	largeEv := boundWALPayloadSize(RelayedWALEvent{
		EventID:          largeEventID,
		TenantID:         tenantID,
		NATSSubject:      "openmsp." + tenantID + ".work_items",
		Visibility:       "public_requester",
		EntityType:       "work_item",
		EntityID:         largeWI.Id,
		EntityVersion:    4,
		Operation:        "upsert",
		TokenizedPayload: largePayloadBytes,
		CreatedAt:        largeCreated.Format(time.RFC3339Nano),
	})
	if largeEv.EnvelopeKind != WALEnvelopeKindRecordPointer {
		t.Fatalf("expected boundWALPayloadSize to emit RECORD_POINTER, got %q", largeEv.EnvelopeKind)
	}

	// 2a. Without resolver: NEVER fabricate blank WorkItem{Title: "", Version: 0}
	ptrDeltas := WALEventToEntityDeltas(11, largeEv, false)
	if len(ptrDeltas) != 1 {
		t.Fatalf("expected 1 pointer delta, got %d", len(ptrDeltas))
	}
	if ptrDeltas[0].EnvelopeKind != v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_RECORD_POINTER {
		t.Fatalf("expected DELTA_ENVELOPE_KIND_RECORD_POINTER without resolver, got %v", ptrDeltas[0].EnvelopeKind)
	}
	if ptrDeltas[0].Payload != nil || ptrDeltas[0].GetWorkItem() != nil {
		t.Fatalf("expected Payload == nil on unresolved RECORD_POINTER, got %+v", ptrDeltas[0].Payload)
	}

	// 2b. With resolver returning error: still RECORD_POINTER with Payload == nil
	failedHydrateDeltas := WALEventToEntityDeltasWithResolver(ctx, 11, largeEv, false, func(_ context.Context, _ string, _ time.Time) ([]byte, error) {
		return nil, errors.New("db unavailable")
	})
	if len(failedHydrateDeltas) != 1 || failedHydrateDeltas[0].EnvelopeKind != v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_RECORD_POINTER || failedHydrateDeltas[0].Payload != nil {
		t.Fatalf("expected RECORD_POINTER + nil payload when resolver fails, got %+v", failedHydrateDeltas)
	}

	// 2c. With working resolver: hydrated to DELTA_ENVELOPE_KIND_RECORD_FULL with full 800 KiB description, title, and version
	var resolvedEventID string
	var resolvedCreatedAt time.Time
	hydratedDeltas := WALEventToEntityDeltasWithResolver(ctx, 11, largeEv, false, func(_ context.Context, evID string, createdAt time.Time) ([]byte, error) {
		resolvedEventID = evID
		resolvedCreatedAt = createdAt
		return largePayloadBytes, nil
	})
	if len(hydratedDeltas) != 1 {
		t.Fatalf("expected 1 hydrated delta, got %d", len(hydratedDeltas))
	}
	if resolvedEventID != largeEventID || !resolvedCreatedAt.Equal(largeCreated) {
		t.Fatalf("resolver called with unexpected args: id=%q createdAt=%v", resolvedEventID, resolvedCreatedAt)
	}
	hd := hydratedDeltas[0]
	if hd.EnvelopeKind != v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_RECORD_FULL {
		t.Fatalf("expected DELTA_ENVELOPE_KIND_RECORD_FULL after hydration, got %v", hd.EnvelopeKind)
	}
	if hd.GetWorkItem() == nil || hd.GetWorkItem().Title != "Review relay size" || hd.GetWorkItem().Version != 4 || len(hd.GetWorkItem().DescriptionTokenizedMd) != len(largeBody) {
		t.Fatalf("hydrated WorkItem mismatch: title=%q version=%d descLen=%d", hd.GetWorkItem().GetTitle(), hd.GetWorkItem().GetVersion(), len(hd.GetWorkItem().GetDescriptionTokenizedMd()))
	}

	// 3. A breach on one SLA metric must not alter another metric in the same update.
	slaEv := RelayedWALEvent{
		EventID:            id.NewV7(),
		EntityType:         "work_item",
		TenantID:           tenantID,
		EntityID:           smallWI.Id,
		Visibility:         "msp_internal",
		PreviousVisibility: "tenant_internal",
		Operation:          "state_change",
		EntityVersion:      3,
		CEType:             "io.openmsp.v1.sla.breached",
		TokenizedPayload:   []byte(`{"id":"` + smallWI.Id + `","tenantId":"` + tenantID + `","displayKey":"INC-100","slaTimers":[{"metricKind":"resolution","warned75Pct":true,"accumulatedActiveSecs":80,"targetDurationSecs":100,"clockRunning":true,"projectedBreachAt":"2026-12-23T22:00:00Z"},{"metricKind":"first_response","targetDurationSecs":60,"accumulatedActiveSecs":80,"breached":true}]}`),
	}
	slaDeltas := WALEventToEntityDeltas(12, slaEv, false)
	if len(slaDeltas) != 1 {
		t.Fatalf("expected 1 SLA delta, got %d", len(slaDeltas))
	}
	sd := slaDeltas[0]
	if sd.EnvelopeKind != v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_SLA_TIMER_UPDATE {
		t.Fatalf("expected DELTA_ENVELOPE_KIND_SLA_TIMER_UPDATE, got %v", sd.EnvelopeKind)
	}
	if sd.GetWorkItem() != nil || sd.Payload != nil {
		t.Fatalf("SLA_TIMER_UPDATE must NOT fabricate a WorkItem payload, got %+v", sd.Payload)
	}
	if sd.EntityVersion != 3 || len(sd.SlaTimers) != 2 || !sd.SlaTimers[1].Breached || sd.SlaTimers[1].ClockRunning {
		t.Fatalf("unexpected timer delta %v", sd)
	}
	tm := sd.SlaTimers[0]
	if tm.MetricKind != "resolution" || tm.AccumulatedActiveSecs != 80 || tm.TargetDurationSecs != 100 || !tm.Warned_75Pct || tm.Warned_90Pct || tm.Breached || !tm.ClockRunning || tm.ProjectedBreachAt == nil {
		t.Fatalf("unexpected SlaTimerSnapshot: %+v", tm)
	}

	malformed := slaEv
	malformed.TokenizedPayload = []byte(`{"slaTimers":[{"targetDurationSecs":"broken"}]}`)
	recovered := WALEventToEntityDeltas(13, malformed, false)
	if len(recovered) != 1 || recovered[0].EnvelopeKind != v1.DeltaEnvelopeKind_DELTA_ENVELOPE_KIND_RECORD_POINTER {
		t.Fatalf("invalid timer payload must trigger a fresh read, got %v", recovered)
	}

	// Visibility tightening on SLA delta strips both Payload and SlaTimers on tombstone conversion.
	stripped := FilterDeltaForVisibility(sd, slaEv, func(vis v1.VisibilityTier) bool {
		return vis != v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL
	})
	if stripped == nil || stripped.Kind != v1.DeltaKind_DELTA_KIND_DELETE || stripped.Payload != nil || len(stripped.SlaTimers) != 0 {
		t.Fatalf("expected stripped DELETE delta with zero SlaTimers, got %+v", stripped)
	}
}

// =============================================================================
// D19 Tests: Actual Applied JetStream Sequence & Store Epoch Isolation
// =============================================================================

func TestNeo4jProjectorAppliedJetStreamSeqAndEpochIsolation(t *testing.T) {
	epochA := id.NewV7()
	epochB := id.NewV7()

	proj, err := NewNeo4jProjector(Neo4jProjectorConfig{
		InstanceID:   "projector-test-" + id.NewV7(),
		StoreEpochID: epochA,
		Pod:          &graph.Neo4jPodClient{Ordinal: 0},
		Bus:          &NATSStreamBus{},
	})
	if err != nil {
		t.Fatalf("NewNeo4jProjector failed: %v", err)
	}
	if proj.StoreEpochID() != epochA {
		t.Fatalf("expected StoreEpochID=%q, got %q", epochA, proj.StoreEpochID())
	}

	// Simulate 99 unrelated work_items events (seq 1..99) followed by 1 graph_assertion at seq 100.
	proj.projectedCount.Add(1)
	proj.recordAppliedSeq(100, epochA, true)

	if !proj.Healthy() {
		t.Fatal("expected projector Healthy() == true after applying seq 100")
	}
	const watermarkSeq uint64 = 100
	gotSeq := proj.AppliedJetStreamSeq(epochA)
	if gotSeq != 100 {
		t.Fatalf("expected AppliedJetStreamSeq(%q) == 100, got %d (projectedCount=%d)", epochA, gotSeq, proj.ProjectedCount())
	}
	if lag := watermarkSeq - gotSeq; lag != 0 {
		t.Fatalf("expected 0 lag after applying seq 100 (NOT 99!), got %d", lag)
	}

	// Mismatched epoch MUST return 0 so cross-epoch sequences are never subtracted.
	if mismatchSeq := proj.AppliedJetStreamSeq(epochB); mismatchSeq != 0 {
		t.Fatalf("expected AppliedJetStreamSeq(%q) == 0 for mismatched epoch, got %d", epochB, mismatchSeq)
	}

	// Fresh restarted / standby projector (local appliedSeq == 0) resolves from persisted checkpoint.
	standby, err := NewNeo4jProjector(Neo4jProjectorConfig{
		StoreEpochID: epochA,
		Pod:          &graph.Neo4jPodClient{Ordinal: 1},
		Bus:          &NATSStreamBus{},
	})
	if err != nil {
		t.Fatalf("NewNeo4jProjector standby failed: %v", err)
	}
	standby.loadCheckpointFn = func(_ context.Context, projectorID string) (string, uint64, bool, bool, error) {
		if projectorID != "neo4j_projector_1" {
			t.Errorf("unexpected projectorID %q", projectorID)
		}
		return epochA, 250, true, true, nil
	}
	if got := standby.AppliedJetStreamSeq(epochA); got != 250 {
		t.Fatalf("expected standby projector to return persisted checkpoint seq 250, got %d", got)
	}
	if !standby.Healthy() {
		t.Fatal("expected standby Healthy() == true from persisted checkpoint")
	}
	if got := standby.AppliedJetStreamSeq(epochB); got != 0 {
		t.Fatalf("expected standby projector to return 0 for mismatched epoch, got %d", got)
	}
}

func TestRelayRestartsAtTiedTimestampPageBoundaries(t *testing.T) {
	for _, tc := range []struct{ total, failAt int }{{501, 501}, {1250, 501}, {1250, 1001}} {
		t.Run(fmt.Sprintf("%d-at-%d", tc.total, tc.failAt), func(t *testing.T) {
			const subject = "openmsp.tenant.work_items"
			now := time.Now()
			rows := make([]postgres.WALRelayOutboxRow, tc.total)
			for i := range rows {
				rows[i] = postgres.WALRelayOutboxRow{
					Position: int64(i + 1), EventID: id.NewV7(), NATSSubject: subject, CreatedAt: now,
					TokenizedPayload: []byte("{}"),
				}
			}
			sent := map[string]uint64{}
			failed := false
			interruption := errors.New("lost publisher")
			relay := &WALRelay{
				listOutboxFn: func(_ context.Context, after, through int64, limit int) ([]postgres.WALRelayOutboxRow, error) {
					return rows[after:min(through, after+int64(limit))], nil
				},
				publishEventFn: func(_ context.Context, ev RelayedWALEvent) (*jetstream.PubAck, error) {
					if sent[ev.EventID] != 0 {
						return &jetstream.PubAck{Duplicate: true, Sequence: sent[ev.EventID]}, nil
					}
					if !failed && len(sent)+1 == tc.failAt {
						failed = true
						return nil, interruption
					}
					if ev.EventID != rows[len(sent)].EventID {
						t.Fatalf("delivery %d out of order", len(sent)+1)
					}
					sent[ev.EventID] = uint64(len(sent) + 1)
					return &jetstream.PubAck{Sequence: uint64(len(sent))}, nil
				},
			}
			n, err := relay.ReconcileOutboxCatchUp(t.Context(), int64(tc.total))
			if n != tc.failAt-1 || !errors.Is(err, interruption) {
				t.Fatalf("first pass: %d, %v", n, err)
			}
			remaining, err := relay.ReconcileOutboxCatchUp(t.Context(), int64(tc.total))
			if err != nil || n+remaining != tc.total || len(sent) != tc.total {
				t.Fatalf("recovery: %d + %d deliveries, %v", n, remaining, err)
			}
		})
	}
}
