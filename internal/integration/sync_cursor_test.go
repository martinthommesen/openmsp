package integration

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os/exec"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/server"
	"github.com/martinthommesen/openmsp/internal/streaming"
)

func TestLiveSyncDrainsMixedCursorsBeforeWaiting(t *testing.T) {
	if testing.Short() {
		t.Skip("requires JetStream")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("Docker unavailable: %v", err)
	}
	js := startContainer(t, "openmsp-sync-"+id.NewV7(), "4222", "nats:2.10.24-alpine", nil, []string{"-js"})
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	st, err := server.NewState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close(ctx)
	st.StreamBus, err = streaming.ConnectNATSStreamBus(ctx, "nats://"+js.HostPort, "", "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(server.NewControlPlaneServer(st).Handler())
	defer srv.Close()
	opt, token := bearerOptWithToken(t, st, id.DemoActorAstridID, "msp_operator", "")
	operations := openmspv1connect.NewOperationsServiceClient(srv.Client(), srv.URL, opt)
	syncClient := openmspv1connect.NewSyncServiceClient(srv.Client(), srv.URL)
	tid := id.DemoTenantOsloLogisticsID
	publish := func(kind, collection string) uint64 {
		t.Helper()
		item := id.NewV7()
		ack, err := st.StreamBus.PublishWALEvent(ctx, streaming.RelayedWALEvent{EventID: id.NewV7(), TenantID: tid, NATSSubject: "openmsp." + tid + "." + collection, Visibility: "tenant_internal", EntityType: kind, EntityID: item, EntityVersion: 1, Operation: "upsert", TokenizedPayload: []byte(fmt.Sprintf(`{"id":%q,"tenant_id":%q}`, item, tid))})
		if err != nil {
			t.Fatal(err)
		}
		return ack.Sequence
	}
	first := publish("alarm", "alarms")
	var work uint64
	for i := 0; i < 600; i++ {
		work = publish("work_item", "work_items")
	}
	last := publish("alarm", "alarms")
	through := publish("assertion", "graph_assertions")
	read := func() (*connect.Response[v1.ListWorkItemsResponse], error) {
		return operations.ListWorkItems(ctx, connect.NewRequest(&v1.ListWorkItemsRequest{Consistency: &v1.ReadConsistency{MinJetstreamSeq: last}}))
	}
	// Hold the pod consumer back. The broker alone is ahead of this read.
	if _, err := read(); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("read before local catch-up: %v", err)
	}
	alarmCol, workCol := v1.SyncCollection_SYNC_COLLECTION_ALARMS, v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS
	for _, tc := range []struct {
		workCursor uint64
		want       int
	}{{0, 602}, {work, 2}} {
		request := connect.NewRequest(&v1.StreamDeltasRequest{
			SubscribedCollections: []v1.SyncCollection{alarmCol, workCol},
			Cursors:               []*v1.ScopeCollectionCursor{{TenantId: tid, Collection: workCol, LastJetstreamSeq: tc.workCursor}},
		})
		request.Header().Set("Authorization", "Bearer "+token)
		request.Header().Set("X-OpenMSP-Stream-Mode", "catchup_once")
		stream, err := syncClient.StreamDeltas(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		checkpoints := map[v1.SyncCollection]uint64{workCol: tc.workCursor}
		seen := map[uint64]bool{}
		for stream.Receive() {
			for _, d := range stream.Msg().Deltas {
				if d.TenantId != tid || seen[d.JetstreamSeq] || d.JetstreamSeq <= checkpoints[d.Collection] {
					t.Fatalf("duplicate or out-of-scope delta: %v", d)
				}
				seen[d.JetstreamSeq] = true
			}
			for _, c := range stream.Msg().UpdatedCursors {
				if c.TenantId == tid {
					checkpoints[c.Collection] = c.LastJetstreamSeq
				}
			}
		}
		if err := stream.Err(); err != nil {
			t.Fatal(err)
		}
		if !seen[first] || !seen[last] || len(seen) != tc.want || checkpoints[alarmCol] != through || checkpoints[workCol] != through {
			t.Fatalf("work cursor %d: received %d, expected %d and both cursors at %d, got %v", tc.workCursor, len(seen), tc.want, through, checkpoints)
		}
	}
	stop := st.StartBackgroundLoops(ctx, nil)
	defer stop()
	response, err := read()
	if err != nil {
		t.Fatal(err)
	}
	if response.Msg.Consistency.JetstreamSeq < last {
		t.Fatalf("read at %d below requested %d", response.Msg.Consistency.JetstreamSeq, last)
	}
}
