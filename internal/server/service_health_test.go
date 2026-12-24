package server

import (
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestServiceHealthIndependentOfSubscribedEvidence(t *testing.T) {
	st, cp, _, lead, _ := v101StartMemServer(t)
	const service = "sid:cfs:fjordbank:instant-payments"
	st.mu.Lock()
	wi := st.workItems[id.DemoWorkItemFjordBank1042ID]
	wi.ImpactedCfsUris = []string{service, service}
	wi.SlaTimers = []*v1.SlaTimerSnapshot{{MetricKind: "resolution", Warned_90Pct: true}}
	st.alarms[id.DemoAlarm9001ID].AffectedResourceUri = service
	st.alarms[id.DemoAlarm9002ID].AlarmState = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
	st.mu.Unlock()

	read := func(cols ...v1.SyncCollection) *v1.BootstrapSyncSnapshotResponse {
		t.Helper()
		snapshot, err := cp.BootstrapSyncSnapshot(t.Context(), v101AuthReq(&v1.BootstrapSyncSnapshotRequest{TenantIds: []string{id.DemoTenantFjordBankID}, SubscribedCollections: cols}, lead))
		if err != nil {
			t.Fatal(err)
		}
		if len(snapshot.Msg.CfsHealth) != 1 || snapshot.Msg.CfsHealth[0].CfsUri != service {
			t.Fatalf("services: %v", snapshot.Msg.CfsHealth)
		}
		return snapshot.Msg
	}
	const cfs = v1.SyncCollection_SYNC_COLLECTION_CFS_HEALTH
	only := read(cfs)
	if len(only.Cursors) != 1 || only.Cursors[0].Collection != cfs || len(only.WorkItems)+len(only.Alarms)+len(only.Approvals) != 0 {
		t.Fatal("service snapshot included unrequested data or checkpoints")
	}
	full := read()
	if !proto.Equal(only.CfsHealth[0], full.CfsHealth[0]) {
		t.Errorf("partial %v vs full %v", only.CfsHealth[0], full.CfsHealth[0])
	}
	if h := only.CfsHealth[0]; h.ActiveAlarmCount != 1 || !h.SlaAtRisk || h.HealthState != "DEGRADED" {
		t.Errorf("one active alarm and one outstanding timer expected, got %v", h)
	}
	st.mu.Lock()
	st.alarms[id.DemoAlarm9001ID].AlarmState = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
	wi.SlaTimers[0].CompletedAt = timestamppb.Now()
	st.mu.Unlock()
	if h := read().CfsHealth[0]; h.ActiveAlarmCount != 0 || h.SlaAtRisk || h.HealthState != "HEALTHY" {
		t.Errorf("resolved risk was retained: %v", h)
	}
}
