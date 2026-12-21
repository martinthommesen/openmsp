package streaming

import (
	"encoding/json"
	"testing"

	"github.com/jackc/pglogrepl"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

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

func TestDecodeWALRelayInsertAndDeltaMapping(t *testing.T) {
	evID := id.NewV7()
	tenantID := id.DemoTenantFjordBankID
	wiID := id.DemoWorkItemFjordBank1042ID

	payloadBytes, err := json.Marshal(map[string]any{
		"id":              wiID,
		"tenant_id":       tenantID,
		"display_key":     "FB-INC-1042",
		"kind":            int32(v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET),
		"title":           "Core Payment Gateway Elevated 503 Latency",
		"description_md":  "Investigating pool saturation",
		"lifecycle_state": "IN_PROGRESS",
		"severity":        int32(v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL),
		"priority":        1,
		"visibility":      int32(v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL),
		"version":         2,
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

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
			txtCol("client_visible"),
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
	if ev.EventID != evID || ev.TenantID != tenantID || ev.EntityVersion != 2 {
		t.Fatalf("unexpected decoded event: %+v", ev)
	}

	// 1. MSP engineer sees full UPSERT with WorkItem payload
	deltaMSP := walEventToEntityDelta(42, ev, false)
	if deltaMSP == nil || deltaMSP.GetWorkItem() == nil {
		t.Fatalf("expected WorkItem EntityDelta, got %+v", deltaMSP)
	}
	if deltaMSP.GetWorkItem().DisplayKey != "FB-INC-1042" || deltaMSP.JetstreamSeq != 42 {
		t.Fatalf("unexpected EntityDelta fields: %+v", deltaMSP)
	}

	// 2. Client operator (cannot view MSP_INTERNAL) gets a DELETE tombstone because previous_visibility was client_visible
	deltaClient := FilterDeltaForVisibility(walEventToEntityDelta(42, ev, false), ev, func(vis v1.VisibilityTier) bool {
		return vis != v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL
	})
	if deltaClient == nil {
		t.Fatalf("expected DELETE tombstone on visibility tightening, got nil")
	}
	if deltaClient.Kind != v1.DeltaKind_DELTA_KIND_DELETE || deltaClient.Payload != nil {
		t.Fatalf("expected stripped DELETE delta, got %+v", deltaClient)
	}

	// 3. Topology graph_assertion events are skipped for browser SyncCollection mapping
	graphEv := ev
	graphEv.EntityType = "graph_assertion"
	if d := walEventToEntityDelta(43, graphEv, false); d != nil {
		t.Fatalf("expected nil EntityDelta for graph_assertion, got %+v", d)
	}
}
