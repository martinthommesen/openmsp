package server

import (
	"context"
	"testing"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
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
	assertKeyScope := func(want bool) {
		t.Helper()
		key, err := syncClient.IssueBrowserCacheSessionKey(ctx, v101AuthReq(&v1.IssueBrowserCacheSessionKeyRequest{}, token))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, scope := range key.Msg.TenantScopes {
			if scope.TenantId == tid {
				if !scope.EphemeralRamOnly {
					t.Fatal("temporary scope eligible for disk cache")
				}
				found = true
			}
		}
		if found != want {
			t.Fatalf("temporary tenant included in cache policy=%t, expected %t", found, want)
		}
	}
	assertKeyScope(false)
	before, err := syncClient.BootstrapSyncSnapshot(ctx, v101AuthReq(&v1.BootstrapSyncSnapshotRequest{}, token))
	if err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	st.jitGrants[tid+"|"+subject] = &jitElevationGrant{TenantID: tid, SubjectID: subject, State: v1.JitGrantState_JIT_GRANT_STATE_ACTIVE, ExpiresAt: time.Now().Add(time.Hour)}
	st.notifyDeltaWaitersLocked()
	st.mu.Unlock()
	if !stream.Receive() || len(stream.Msg().Deltas) != 1 || stream.Msg().Deltas[0].Kind != v1.DeltaKind_DELTA_KIND_RESET_REQUIRED {
		t.Fatalf("grant did not cause resnapshot: %v", stream.Err())
	}
	assertKeyScope(true)
	assertResume := func(cursors []*v1.ScopeCollectionCursor, reset bool) {
		t.Helper()
		request := v101AuthReq(&v1.StreamDeltasRequest{ResumeSnapshot: true, Cursors: cursors, ExpectedStoreEpochId: before.Msg.StoreEpochId}, token)
		request.Header().Set("X-OpenMSP-Stream-Mode", "catchup_once")
		stream, err := syncClient.StreamDeltas(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		sawReset := false
		for stream.Receive() {
			for _, d := range stream.Msg().Deltas {
				if d.Kind == v1.DeltaKind_DELTA_KIND_RESET_REQUIRED {
					sawReset = true
				}
			}
		}
		if err := stream.Err(); err != nil {
			t.Fatal(err)
		}
		if sawReset != reset {
			t.Fatalf("snapshot resume reset=%v, want %v", sawReset, reset)
		}
	}
	assertResume(before.Msg.Cursors, true)
	after, err := syncClient.BootstrapSyncSnapshot(ctx, v101AuthReq(&v1.BootstrapSyncSnapshotRequest{}, token))
	if err != nil {
		t.Fatal(err)
	}
	assertResume(after.Msg.Cursors, false)
	assertResume(after.Msg.Cursors[1:], true)
	after.Msg.Cursors[0].EphemeralRamOnly = !after.Msg.Cursors[0].EphemeralRamOnly
	assertResume(after.Msg.Cursors, true)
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

// Scope events wake all readers of the tenant. Only the identity whose
// permission was withdrawn should discard its data.
func TestSyncRevocationOnlyWithdrawsTheAffectedGrant(t *testing.T) {
	st, cp, srv, lead, operator := v101StartMemServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tenant := id.DemoTenantNordicDefenseID
	client := openmspv1connect.NewSyncServiceClient(srv.Client(), srv.URL)
	st.mu.Lock()
	for _, actor := range []string{id.DemoActorAstridID, id.DemoActorErikID} {
		st.jitGrants[tenant+"|"+actor] = &jitElevationGrant{TenantID: tenant, SubjectID: actor, State: v1.JitGrantState_JIT_GRANT_STATE_ACTIVE, ExpiresAt: time.Now().Add(time.Hour)}
	}
	st.mu.Unlock()
	snapshot := func(token string) *v1.BootstrapSyncSnapshotResponse {
		t.Helper()
		before, err := client.BootstrapSyncSnapshot(ctx, v101AuthReq(&v1.BootstrapSyncSnapshotRequest{}, token))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range before.Msg.Cursors {
			if c.TenantId == tenant {
				return before.Msg
			}
		}
		t.Fatal("missing initial scope")
		return nil
	}
	left, right := snapshot(lead), snapshot(operator)
	if _, err := cp.RevokeJitElevation(ctx, v101AuthReq(&v1.RevokeJitElevationRequest{TenantId: tenant, IdempotencyKey: id.NewV7()}, operator)); err != nil {
		t.Fatal(err)
	}
	check := func(token string, before *v1.BootstrapSyncSnapshotResponse, revoked bool) {
		t.Helper()
		req := v101AuthReq(&v1.StreamDeltasRequest{Cursors: before.Cursors, ExpectedStoreEpochId: before.StoreEpochId, ResumeSnapshot: true}, token)
		req.Header().Set("X-OpenMSP-Stream-Mode", "catchup_once")
		stream, err := client.StreamDeltas(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		removals := map[v1.SyncCollection]bool{}
		advanced := false
		for stream.Receive() {
			for _, c := range stream.Msg().UpdatedCursors {
				if c.TenantId == tenant {
					advanced = true
				}
			}
			for _, d := range stream.Msg().Deltas {
				if d.Kind == v1.DeltaKind_DELTA_KIND_RESET_REQUIRED {
					t.Fatal("unexpected global reset")
				}
				if d.Kind == v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE {
					if d.TenantId != tenant || removals[d.Collection] {
						t.Fatalf("unexpected tombstone %v", d)
					}
					removals[d.Collection] = true
				} else if revoked && d.TenantId == tenant {
					t.Fatal("received tenant data after revocation")
				}
			}
		}
		if err := stream.Err(); err != nil {
			t.Fatal(err)
		}
		expected := 0
		if revoked {
			expected = 4
		}
		if len(removals) != expected || advanced == revoked {
			t.Errorf("revoked=%v got %d tombstones, cursor advanced=%v", revoked, len(removals), advanced)
		}
	}
	check(lead, left, false)
	check(operator, right, true)
}
