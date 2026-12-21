package streaming

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pglogrepl"
	"github.com/nats-io/nats.go/jetstream"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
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
	if len(tombDeltas) != 3 || tombDeltas[0].Kind != v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE {
		t.Fatalf("expected 3 TOMBSTONE_SCOPE deltas, got %+v", tombDeltas)
	}
}
