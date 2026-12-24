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
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *ControlPlaneServer) IssueBrowserCacheSessionKey(ctx context.Context, req *connect.Request[v1.IssueBrowserCacheSessionKeyRequest]) (*connect.Response[v1.IssueBrowserCacheSessionKeyResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor does not subscribe to operational sync caches"))
	}
	_, ephemeral, err := s.State.syncAccess(ctx, caller, true, ExtractMinZedToken(req.Header()))
	if err != nil {
		return nil, err
	}
	scopes := make([]*v1.SyncTenantScope, 0, len(ephemeral))
	for tid, ramOnly := range ephemeral {
		scopes = append(scopes, &v1.SyncTenantScope{TenantId: tid, EphemeralRamOnly: ramOnly})
	}
	sort.Slice(scopes, func(i, j int) bool { return scopes[i].TenantId < scopes[j].TenantId })
	key, err := s.State.DeriveBrowserCacheKey(ctx, caller.SubjectID)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.IssueBrowserCacheSessionKeyResponse{
		Aes256GcmKeyMaterial: key,
		TenantScopes:         scopes,
		LeaseExpiresAt:       timestamppb.New(time.Now().UTC().Add(15 * time.Minute)),
		StoreEpochId:         s.State.storeEpochID,
	}), nil
}

func (s *ControlPlaneServer) BootstrapSyncSnapshot(ctx context.Context, req *connect.Request[v1.BootstrapSyncSnapshotRequest]) (*connect.Response[v1.BootstrapSyncSnapshotResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	if caller.Role == "compliance_auditor" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("compliance_auditor does not subscribe to operational sync snapshots"))
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	activeEpoch := s.State.StoreEpochID()
	if exp := strings.TrimSpace(req.Msg.ExpectedStoreEpochId); exp != "" && exp != activeEpoch {
		return nil, connect.NewError(
			connect.CodeFailedPrecondition,
			fmt.Errorf("sync snapshot store_epoch_id mismatch: requested %q, active %q", exp, activeEpoch),
		)
	}

	currentAuth, ephemeral, authErr := s.State.syncAccess(ctx, caller, true, minZed)
	if authErr != nil {
		return nil, authErr
	}

	requestedTenants := currentAuth
	if len(req.Msg.TenantIds) > 0 {
		requestedTenants = make(map[string]bool, len(req.Msg.TenantIds))
		for _, tid := range req.Msg.TenantIds {
			if !currentAuth[tid] {
				tid = s.State.ResolveTenantIDContext(ctx, tid)
			}
			if currentAuth[tid] {
				requestedTenants[tid] = true
			}
		}
	}
	provider, _ := s.State.ProviderIDs()
	sess := sessionFromAuthMap(caller, requestedTenants, provider, "")
	tenantList := sess.AuthorizedTenantIDs

	colList, wantCol := syncCollections(req.Msg.SubscribedCollections)
	if caller.Role == "client_requester" {
		wantCol = map[v1.SyncCollection]bool{v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS: true}
		colList = []v1.SyncCollection{v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS}
	}

	// Capture the watermark before reading rows so concurrent commits
	// are replayed by StreamDeltas.
	watermarkSeq := s.State.jetstreamSeq.Load()

	var (
		workItems []*v1.WorkItem
		alarms    []*v1.Alarm
		approvals []*v1.ApprovalRequestSummary
		cfsHealth []*v1.CfsHealthSummary
	)

	wantHealth := wantCol[v1.SyncCollection_SYNC_COLLECTION_CFS_HEALTH]
	wantWork := wantCol[v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS]
	wantAlarms := wantCol[v1.SyncCollection_SYNC_COLLECTION_ALARMS]
	if len(tenantList) > 0 {
		if wantWork || wantHealth {
			items, wErr := s.State.SortedWorkItemsContext(ctx, caller, tenantList, minZed)
			if wErr != nil {
				return nil, wErr
			}
			workItems = items
		}

		if s.State.PGStore != nil {
			if wantAlarms || wantHealth {
				rawAlarms, _, aErr := s.State.PGStore.QueryAlarms(ctx, sess, postgres.AlarmQuery{Tenants: tenantList})
				if aErr != nil {
					return nil, connect.NewError(connect.CodeInternal, aErr)
				}
				alarms = rawAlarms
			}
			if wantCol[v1.SyncCollection_SYNC_COLLECTION_APPROVALS] {
				rawApprovals, _, apErr := s.State.PGStore.ListApprovalRequests(ctx, sess, postgres.ApprovalList{Operational: tenantList})
				if apErr != nil {
					return nil, connect.NewError(connect.CodeInternal, apErr)
				}
				approvals = rawApprovals
			}
		} else {
			s.State.mu.RLock()
			if wantAlarms || wantHealth {
				for _, al := range s.State.alarms {
					if al != nil && requestedTenants[al.TenantId] {
						alarms = append(alarms, proto.Clone(al).(*v1.Alarm))
					}
				}
				sort.Slice(alarms, func(i, j int) bool { return alarms[i].Id < alarms[j].Id })
			}
			if wantCol[v1.SyncCollection_SYNC_COLLECTION_APPROVALS] {
				for _, apr := range s.State.approvals {
					if apr != nil && requestedTenants[apr.TenantId] {
						approvals = append(approvals, proto.Clone(apr).(*v1.ApprovalRequestSummary))
					}
				}
				sort.Slice(approvals, func(i, j int) bool { return approvals[i].Id < approvals[j].Id })
			}
			s.State.mu.RUnlock()
		}
	}

	// Work items and alarms are inputs to the health calculation even
	// when the client did not subscribe to the underlying evidence.
	if wantHealth && len(tenantList) > 0 {
		nodes, err := s.State.inventoryNodes(ctx, sess, graph.NodeFilter{Layer: "customer_facing_service"})
		if err != nil {
			return nil, err
		}
		cfsHealth = serviceHealth(nodes, workItems, alarms)
	}
	if !wantWork {
		workItems = nil
	}
	if !wantAlarms {
		alarms = nil
	}

	cursors := make([]*v1.ScopeCollectionCursor, 0, len(tenantList)*len(colList))
	for _, tid := range tenantList {
		for _, col := range colList {
			cursors = append(cursors, &v1.ScopeCollectionCursor{
				TenantId:         tid,
				Collection:       col,
				LastJetstreamSeq: watermarkSeq,
				EphemeralRamOnly: ephemeral[tid],
			})
		}
	}
	cons := s.State.currentConsistency()
	cons.JetstreamSeq = watermarkSeq

	return connect.NewResponse(&v1.BootstrapSyncSnapshotResponse{
		StoreEpochId: activeEpoch,
		Cursors:      cursors,
		WorkItems:    workItems,
		Alarms:       alarms,
		Approvals:    approvals,
		CfsHealth:    cfsHealth,
		Consistency:  cons,
	}), nil
}

// Count each active alarm once per service, including when the affected
// resource and the linked work item refer to the same service.
func serviceHealth(nodes []graph.NodeSnapshot, items []*v1.WorkItem, alarms []*v1.Alarm) []*v1.CfsHealthSummary {
	type key struct{ tenant, id string }
	services := make(map[key]*v1.CfsHealthSummary, len(nodes))
	summaries := make([]*v1.CfsHealthSummary, 0, len(nodes))
	for _, node := range nodes {
		summary := &v1.CfsHealthSummary{
			TenantId: node.TenantID, CfsUri: node.SidURI, CfsName: firstNonEmptyString(node.DisplayName, node.SidURI),
			HealthState: "HEALTHY",
		}
		summaries = append(summaries, summary)
		services[key{node.TenantID, node.SidURI}] = summary
	}
	impacts := make(map[key]map[*v1.CfsHealthSummary]bool)
	for _, wi := range items {
		if wi == nil || len(wi.ImpactedCfsUris) == 0 {
			continue
		}
		risk := outstandingSLARisk(wi)
		targets := make(map[*v1.CfsHealthSummary]bool)
		for _, uri := range wi.ImpactedCfsUris {
			if service := services[key{wi.TenantId, uri}]; service != nil {
				targets[service] = true
				service.SlaAtRisk = service.SlaAtRisk || risk
			}
		}
		impacts[key{wi.TenantId, wi.Id}] = targets
	}
	for _, al := range alarms {
		if al == nil || al.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
			continue
		}
		linked := impacts[key{al.TenantId, al.WorkItemId}]
		for service := range linked {
			service.ActiveAlarmCount++
		}
		if direct := services[key{al.TenantId, al.AffectedResourceUri}]; direct != nil && !linked[direct] {
			direct.ActiveAlarmCount++
		}
	}
	for _, service := range summaries {
		if service.ActiveAlarmCount > 0 || service.SlaAtRisk {
			service.HealthState = "DEGRADED"
		}
	}
	return summaries
}

func outstandingSLARisk(wi *v1.WorkItem) bool {
	if sla.IsTerminal(wi.LifecycleState) {
		return false
	}
	for _, timer := range wi.SlaTimers {
		if timer != nil && timer.CompletedAt == nil && (timer.Breached || timer.Warned_75Pct || timer.Warned_90Pct) {
			return true
		}
	}
	return false
}
