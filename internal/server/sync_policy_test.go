package server

import (
	"context"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"testing"
	"time"
)

func TestSyncAccessChangesRequireNewSnapshotWithStoragePolicy(t *testing.T) {
	st, _, srv, token, _ := v101StartMemServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	syncClient := openmspv1connect.NewSyncServiceClient(srv.Client(), srv.URL)
	stream, err := syncClient.StreamDeltas(ctx, v101AuthReq(&v1.StreamDeltasRequest{}, token))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if !stream.Receive() {
		t.Fatalf("open stream: %v", stream.Err())
	}
	tid, subject := id.DemoTenantNordicDefenseID, id.DemoActorAstridID
	for _, c := range stream.Msg().UpdatedCursors {
		if c.TenantId == tid {
			t.Fatal("received a cursor for an inaccessible tenant")
		}
	}
	st.mu.Lock()
	st.jitGrants[tid+"|"+subject] = &jitElevationGrant{TenantID: tid, SubjectID: subject, State: v1.JitGrantState_JIT_GRANT_STATE_ACTIVE, ExpiresAt: time.Now().Add(time.Hour)}
	st.notifyDeltaWaitersLocked()
	st.mu.Unlock()
	if !stream.Receive() || len(stream.Msg().Deltas) != 1 || stream.Msg().Deltas[0].Kind != v1.DeltaKind_DELTA_KIND_RESET_REQUIRED {
		t.Fatalf("grant did not cause resnapshot: %v", stream.Err())
	}
	snap, err := syncClient.BootstrapSyncSnapshot(ctx, v101AuthReq(&v1.BootstrapSyncSnapshotRequest{TenantIds: []string{tid, id.DemoTenantOsloLogisticsID}}, token))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Msg.Cursors) != 8 {
		t.Fatalf("expected four cursors per tenant, got %d", len(snap.Msg.Cursors))
	}
	for _, c := range snap.Msg.Cursors {
		if c.EphemeralRamOnly != (c.TenantId == tid) {
			t.Fatalf("unexpected storage policy: %v", c)
		}
	}
}
