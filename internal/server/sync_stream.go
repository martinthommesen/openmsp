package server

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/streaming"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func syncCollections(requested []v1.SyncCollection) ([]v1.SyncCollection, map[v1.SyncCollection]bool) {
	var list []v1.SyncCollection
	selected := make(map[v1.SyncCollection]bool)
	for _, col := range requested {
		if col != v1.SyncCollection_SYNC_COLLECTION_UNSPECIFIED && !selected[col] {
			selected[col] = true
			list = append(list, col)
		}
	}
	if len(list) == 0 {
		list = []v1.SyncCollection{
			v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS,
			v1.SyncCollection_SYNC_COLLECTION_ALARMS,
			v1.SyncCollection_SYNC_COLLECTION_APPROVALS,
			v1.SyncCollection_SYNC_COLLECTION_CFS_HEALTH,
		}
		for _, col := range list {
			selected[col] = true
		}
	}
	return list, selected
}

// A missing policy is never permission to persist. Both snapshots and streams
// must determine storage policy before returning rows or progress.
func (s *ControlPlaneServer) resolveEphemeralTenantMap(ctx context.Context, auth map[string]bool) (map[string]bool, error) {
	ephemeral := make(map[string]bool, len(auth))
	if len(auth) == 0 {
		return ephemeral, nil
	}
	if s.State.PGStore != nil {
		provider, _ := s.State.ProviderIDs()
		tenants, err := s.State.PGStore.ListTenants(ctx, postgres.SessionContext{ScopeMode: "system_projector", ProviderID: provider})
		if err != nil {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("load sync storage policies: %w", err))
		}
		for _, t := range tenants {
			if auth[t.Id] {
				ephemeral[t.Id] = t.GetAutonomyGovernance().GetRequireJitForMsp()
			}
		}
	} else {
		s.State.mu.RLock()
		for tid := range auth {
			if t := s.State.tenants[tid]; t != nil {
				ephemeral[tid] = t.GetAutonomyGovernance().GetRequireJitForMsp()
			}
		}
		s.State.mu.RUnlock()
	}
	for tid, ok := range auth {
		if _, known := ephemeral[tid]; ok && !known {
			return nil, connect.NewError(connect.CodeUnavailable, errors.New("tenant storage policy unavailable"))
		}
	}
	return ephemeral, nil
}

type syncScope struct {
	tenant     string
	collection v1.SyncCollection
}

type syncPositions map[syncScope]uint64

func (positions syncPositions) floor(auth map[string]bool, cols []v1.SyncCollection) uint64 {
	var floor uint64
	first := true
	for tid, ok := range auth {
		if !ok {
			continue
		}
		for _, col := range cols {
			seq := positions[syncScope{tid, col}]
			if first || seq < floor {
				floor = seq
				first = false
			}
		}
	}
	return floor
}

// A fully scanned page advances every requested scope, including quiet
// collections. Do not rewind a scope that started ahead of this page.
func (positions syncPositions) advance(through uint64, auth, ephemeral map[string]bool, cols []v1.SyncCollection) []*v1.ScopeCollectionCursor {
	var updated []*v1.ScopeCollectionCursor
	for tid, ok := range auth {
		if !ok {
			continue
		}
		for _, col := range cols {
			key := syncScope{tid, col}
			if prev, exists := positions[key]; exists && prev >= through {
				continue
			}
			positions[key] = through
			updated = append(updated, &v1.ScopeCollectionCursor{TenantId: tid, Collection: col, LastJetstreamSeq: through, EphemeralRamOnly: ephemeral[tid]})
		}
	}
	sort.Slice(updated, func(i, j int) bool {
		if updated[i].TenantId != updated[j].TenantId {
			return updated[i].TenantId < updated[j].TenantId
		}
		return updated[i].Collection < updated[j].Collection
	})
	return updated
}

func (s *State) syncPage(ctx context.Context, caller CallerPrincipal, auth, ephemeral map[string]bool, after, target uint64, direct bool) (streaming.DeltaPage, <-chan struct{}, error) {
	s.mu.Lock()
	wait := s.subscribeDeltaWaitLocked()
	if s.StreamBus == nil {
		if after > 0 && s.minRetainedSeq > 1 && after < s.minRetainedSeq-1 {
			s.mu.Unlock()
			return streaming.DeltaPage{}, wait, streaming.ErrCursorOutOfRange
		}
		raw := s.readDeltasSinceLocked(after)
		through := s.jetstreamSeq.Load()
		s.mu.Unlock()
		page := streaming.DeltaPage{ScannedThrough: through, Target: through}
		for _, d := range raw {
			if d == nil || !auth[d.TenantId] {
				continue
			}
			copy := proto.Clone(d).(*v1.EntityDelta)
			if wi := copy.GetWorkItem(); wi != nil {
				if !CanViewVisibility(caller, wi.Visibility) {
					if d.Kind != v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE {
						continue
					}
					copy.Kind = v1.DeltaKind_DELTA_KIND_DELETE
					copy.Payload = nil
					copy.SlaTimers = nil
				} else if copy.Kind == v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE {
					// A visibility change withdraws one row only from readers who lost access.
					copy.Kind = v1.DeltaKind_DELTA_KIND_UPSERT
				}
			}
			copy.EphemeralRamOnly = ephemeral[d.TenantId] || d.EphemeralRamOnly
			page.Deltas = append(page.Deltas, copy)
		}
		return page, wait, nil
	}
	canView := func(vis v1.VisibilityTier) bool { return CanViewVisibility(caller, vis) }
	if direct || !s.hasRelayedEntriesLocked() || (s.minRelayedSeq > 1 && after < s.minRelayedSeq-1) {
		s.mu.Unlock()
		page, err := s.StreamBus.FetchAuthorizedDeltas(ctx, after, target, 256, auth, ephemeral, canView)
		return page, wait, err
	}
	items := s.readRelayedSinceLocked(after)
	s.mu.Unlock()

	// Resolve large payloads after releasing the ring lock.
	var resolver func(context.Context, string, time.Time) ([]byte, error)
	if s.PGStore != nil {
		resolver = s.PGStore.FetchWALRelayEventPayload
	}
	page := streaming.DeltaPage{ScannedThrough: after}
	for _, item := range items {
		page.ScannedThrough = item.Seq
		tid := item.Event.TenantID
		if !auth[tid] {
			continue
		}
		for _, raw := range streaming.WALEventToEntityDeltasWithResolver(ctx, item.Seq, item.Event, ephemeral[tid], resolver) {
			if d := streaming.FilterDeltaForVisibility(raw, item.Event, canView); d != nil {
				page.Deltas = append(page.Deltas, d)
			}
		}
	}
	page.Target = page.ScannedThrough
	return page, wait, nil
}

func (s *ControlPlaneServer) StreamDeltas(ctx context.Context, req *connect.Request[v1.StreamDeltasRequest], stream *connect.ServerStream[v1.StreamDeltasResponse]) error {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return err
	}
	if caller.Role == "client_requester" || caller.Role == "compliance_auditor" {
		return connect.NewError(connect.CodePermissionDenied, errors.New("role uses unary RPCs for operational data"))
	}
	sendControl := func(kind v1.DeltaKind) error {
		cons := s.State.currentConsistency()
		return stream.Send(&v1.StreamDeltasResponse{Deltas: []*v1.EntityDelta{{JetstreamSeq: cons.JetstreamSeq, Kind: kind, EmittedAt: timestamppb.Now()}}, Consistency: cons})
	}
	if epoch := req.Msg.ExpectedStoreEpochId; epoch != "" && epoch != s.State.StoreEpochID() {
		return sendControl(v1.DeltaKind_DELTA_KIND_RESET_REQUIRED)
	}
	cols, selected := syncCollections(req.Msg.SubscribedCollections)
	positions := make(syncPositions)
	previous := make(map[string]bool)
	initialPolicy := make(map[syncScope]bool)
	for _, cursor := range req.Msg.Cursors {
		if cursor == nil || !selected[cursor.Collection] {
			continue
		}
		tid := strings.TrimSpace(cursor.TenantId)
		if resolved := s.State.ResolveTenantIDContext(ctx, tid); resolved != "" {
			tid = resolved
		}
		if tid == "" {
			continue
		}
		previous[tid] = true
		scope := syncScope{tid, cursor.Collection}
		positions[scope] = cursor.LastJetstreamSeq
		initialPolicy[scope] = cursor.EphemeralRamOnly
	}
	once := req.Header().Get("X-OpenMSP-Stream-Mode") == "catchup_once"
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	var scanned, target uint64
	var policy map[string]bool
	first := true
	heartbeat := false
	for {
		auth, err := s.State.AuthorizedTenantMapContext(ctx, caller, PermReadOperational, false, "")
		if err != nil {
			return err
		}
		ephemeral, err := s.resolveEphemeralTenantMap(ctx, auth)
		if err != nil {
			return err
		}
		if first {
			if req.Msg.ResumeSnapshot {
				for tid, active := range auth {
					if !active {
						continue
					}
					for _, col := range cols {
						if saved, ok := initialPolicy[syncScope{tid, col}]; !ok || saved != ephemeral[tid] {
							return sendControl(v1.DeltaKind_DELTA_KIND_RESET_REQUIRED)
						}
					}
				}
			}
			scanned = positions.floor(auth, cols)
		} else {
			for tid, ok := range auth {
				// A newly granted scope can have rows older than retained WAL.
				if ok && (!previous[tid] || policy[tid] != ephemeral[tid]) {
					return sendControl(v1.DeltaKind_DELTA_KIND_RESET_REQUIRED)
				}
			}
		}
		var deltas []*v1.EntityDelta
		for tid, wasAuthorized := range previous {
			if wasAuthorized && !auth[tid] {
				for _, col := range cols {
					delete(positions, syncScope{tid, col})
					deltas = append(deltas, &v1.EntityDelta{JetstreamSeq: s.State.jetstreamSeq.Load(), TenantId: tid, Collection: col, EntityId: "*", Kind: v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE, EphemeralRamOnly: true, EmittedAt: timestamppb.Now()})
				}
			}
		}
		previous, policy = auth, ephemeral
		page, wait, err := s.State.syncPage(ctx, caller, auth, ephemeral, scanned, target, first || target > scanned)
		if errors.Is(err, streaming.ErrCursorOutOfRange) {
			return sendControl(v1.DeltaKind_DELTA_KIND_RESET_REQUIRED)
		}
		if err != nil {
			return connect.NewError(connect.CodeUnavailable, err)
		}
		first = false
		for _, d := range page.Deltas {
			if selected[d.Collection] && d.JetstreamSeq > positions[syncScope{d.TenantId, d.Collection}] {
				deltas = append(deltas, d)
			}
		}
		scanned, target = page.ScannedThrough, page.Target
		updated := positions.advance(scanned, auth, ephemeral, cols)
		if len(deltas) > 0 || len(updated) > 0 {
			cons := s.State.currentConsistency()
			cons.JetstreamSeq = scanned
			if err := stream.Send(&v1.StreamDeltasResponse{Deltas: deltas, UpdatedCursors: updated, Consistency: cons}); err != nil {
				return err
			}
		}
		if scanned < target {
			continue
		}
		if once {
			return nil
		}
		if heartbeat {
			if err := sendControl(v1.DeltaKind_DELTA_KIND_HEARTBEAT); err != nil {
				return err
			}
			heartbeat = false
		}
		target = 0
		select {
		case <-ctx.Done():
			return nil
		case <-wait:
		case <-ticker.C:
			heartbeat = true
		}
	}
}
