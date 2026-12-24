package server

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/drivers"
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

// Cache policy and authorization must refer to the same tenant settings.
// Never assume a missing storage policy permits writing to disk.
func (s *State) syncAccess(ctx context.Context, caller CallerPrincipal, consistent bool, minZed string) (allowed, ephemeral map[string]bool, err error) {
	perm := PermReadOperational
	if caller.Role == "client_requester" {
		perm = PermReadPortal
	}
	name, err := caller.permissionName(perm)
	if err != nil {
		return nil, nil, err
	}
	if s.PGStore == nil && s.Drivers.Authz != drivers.AuthzSpiceDB {
		s.mu.RLock()
		defer s.mu.RUnlock()
		allowed = s.authorizedTenantMapLocked(caller)
		ephemeral = make(map[string]bool, len(allowed))
		for tid := range allowed {
			ephemeral[tid] = s.tenants[tid].GetAutonomyGovernance().GetRequireJitForMsp()
		}
		return allowed, ephemeral, nil
	}
	tenants, err := s.tenantDirectory(ctx)
	if err != nil {
		return nil, nil, err
	}
	allowed, err = s.authorizedTenantSet(ctx, caller, name, consistent, minZed, tenants)
	if err != nil {
		return nil, nil, err
	}
	ephemeral = make(map[string]bool, len(allowed))
	for _, t := range tenants {
		if allowed[t.Id] {
			ephemeral[t.Id] = t.GetAutonomyGovernance().GetRequireJitForMsp()
		}
	}
	return allowed, ephemeral, nil
}

func isScopeControl(d *v1.EntityDelta) bool {
	return d.Kind == v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE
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
		auth, ephemeral, err := s.State.syncAccess(ctx, caller, false, "")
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
		page, wait, err := s.State.syncPage(ctx, caller, auth, ephemeral, scanned, target, first || target > scanned)
		if errors.Is(err, streaming.ErrCursorOutOfRange) {
			return sendControl(v1.DeltaKind_DELTA_KIND_RESET_REQUIRED)
		}
		if err != nil {
			return connect.NewError(connect.CodeUnavailable, err)
		}
		// Control events are shared by every identity in the tenant. They
		// prompt a fresh check, never an unconditional client eviction.
		// An event may have landed between the first check and the page read.
		if slices.ContainsFunc(page.Deltas, isScopeControl) {
			refreshed, storage, err := s.State.syncAccess(ctx, caller, true, "")
			if err != nil {
				return err
			}
			for tid := range refreshed {
				if !auth[tid] || storage[tid] != ephemeral[tid] {
					return sendControl(v1.DeltaKind_DELTA_KIND_RESET_REQUIRED)
				}
			}
			auth, ephemeral = refreshed, storage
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
		first = false
		for _, d := range page.Deltas {
			if !isScopeControl(d) && auth[d.TenantId] && selected[d.Collection] && d.JetstreamSeq > positions[syncScope{d.TenantId, d.Collection}] {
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
