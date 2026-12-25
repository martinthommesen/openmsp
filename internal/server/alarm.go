package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type alarmKey struct {
	tenant, source, fingerprint string
}

func alarmIdentity(al *v1.Alarm) alarmKey {
	return alarmKey{tenant: al.TenantId, source: al.SourceConnectorBindingId, fingerprint: al.DedupFingerprint}
}

func (s *ControlPlaneServer) IngestAlarm(ctx context.Context, req *connect.Request[v1.IngestAlarmRequest]) (*connect.Response[v1.IngestAlarmResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermManageWorkItemOps, true); err != nil {
		return nil, err
	}
	msg := proto.Clone(req.Msg).(*v1.IngestAlarmRequest)
	msg.TenantId = tenantID
	return s.ingestAlarmContext(ctx, caller, msg)
}

// Vendors allocate event IDs independently in each configured account.
func alarmIngestScope(source string) string {
	method := openmspv1connect.OperationsServiceIngestAlarmProcedure
	if source != "" {
		return method + "/" + source
	}
	return method
}

func (s *ControlPlaneServer) ingestAlarmContext(ctx context.Context, caller CallerPrincipal, msg *v1.IngestAlarmRequest) (*connect.Response[v1.IngestAlarmResponse], error) {
	for _, binding := range []string{msg.SourceConnectorBindingId, msg.ConnectorBindingId} {
		if binding != "" && !id.IsUUID(binding) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid alarm connector binding ID"))
		}
	}
	if strings.TrimSpace(msg.IdempotencyKey) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("an event idempotency key is required"))
	}
	if strings.TrimSpace(msg.ExternalAlarmId) == "" && strings.TrimSpace(msg.DedupFingerprint) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("provide an external alarm ID or fingerprint"))
	}
	msg.AffectedResourceUri = strings.TrimSpace(msg.AffectedResourceUri)
	msg.DedupFingerprint = strings.TrimSpace(msg.DedupFingerprint)
	if msg.DedupFingerprint == "" {
		msg.DedupFingerprint = fmt.Sprintf("ext-%d:%s%s", len(msg.ExternalAlarmId), msg.ExternalAlarmId, msg.AffectedResourceUri)
	}
	// Leave room for the other components of both PostgreSQL unique indexes.
	if len(msg.IdempotencyKey) > 2048 || len(msg.DedupFingerprint) > 2048 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("alarm key and fingerprint must each fit in 2048 bytes"))
	}
	if _, ok := v1.AlarmLifecycleState_name[int32(msg.AlarmState)]; !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unknown alarm lifecycle state"))
	}
	if _, ok := v1.SeverityLevel_name[int32(msg.PerceivedSeverity)]; !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unknown alarm severity"))
	}
	msg.ConnectorBindingId = strings.ToLower(msg.ConnectorBindingId)
	msg.SourceConnectorBindingId = strings.ToLower(msg.SourceConnectorBindingId)
	return runIdempotent(ctx, s.State, caller, msg.TenantId, alarmIngestScope(msg.SourceConnectorBindingId), msg.IdempotencyKey, msg, func(ctx context.Context) (*v1.IngestAlarmResponse, error) {
		current, previous, err := s.recordAlarm(ctx, caller, msg)
		if err != nil {
			return nil, err
		}
		if current.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
			if err := s.autoResolveOnCallForTarget(ctx, caller, current.TenantId, "", current.Id, "alarm_cleared"); err != nil {
				return nil, err
			}
		} else if err := s.autoTriggerOnCallForAlarm(ctx, caller, previous, current); err != nil {
			return nil, err
		}
		return &v1.IngestAlarmResponse{
			Alarm: current, CorrelatedWorkItemId: current.WorkItemId, Deduplicated: previous != nil,
			SuppressedByMaintenance: current.SuppressedByMaintId != "", Consistency: s.State.nextConsistency(),
		}, nil
	})
}

func incidentRequest(al *v1.Alarm) *v1.CreateWorkItemRequest {
	return &v1.CreateWorkItemRequest{
		TenantId: al.TenantId, Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET,
		Title:         fmt.Sprintf("[%s] %s", al.ProbableCause, al.SpecificProblem),
		DescriptionMd: fmt.Sprintf("Auto-opened from TMF642 alarm `%s` on `%s`.", al.ExternalAlarmId, al.AffectedResourceUri),
		Severity:      al.PerceivedSeverity, Priority: 1, Visibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, PrimaryResourceUri: al.AffectedResourceUri,
	}
}

func alarmFromRequest(msg *v1.IngestAlarmRequest, mws []*v1.MaintenanceWindow, now time.Time) *v1.Alarm {
	tsNow := timestamppb.New(now)
	suppressedMaintID := matchingWindow(mws, suppressAlarms, msg.AffectedResourceUri, now)
	state := msg.AlarmState
	if state == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UNSPECIFIED {
		state = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED
	}
	al := &v1.Alarm{
		Id:                       id.NewV7(),
		TenantId:                 msg.TenantId,
		ConnectorBindingId:       msg.ConnectorBindingId,
		SourceConnectorBindingId: msg.SourceConnectorBindingId,
		ExternalAlarmId:          msg.ExternalAlarmId,
		DedupFingerprint:         msg.DedupFingerprint,
		AlarmType:                msg.AlarmType,
		PerceivedSeverity:        msg.PerceivedSeverity,
		AlarmState:               state,
		AckState:                 v1.AlarmAckState_ALARM_ACK_STATE_UNACKNOWLEDGED,
		ProbableCause:            msg.ProbableCause,
		SpecificProblem:          msg.SpecificProblem,
		IsRootCause:              true,
		AffectedResourceUri:      msg.AffectedResourceUri,
		SuppressedByMaintId:      suppressedMaintID,
		RaisedAt:                 tsNow,
		UpdatedAt:                tsNow,
	}

	al.Version = 1
	al.AlarmType = firstNonEmptyString(strings.TrimSpace(al.AlarmType), "operationalViolation")
	al.ProbableCause = firstNonEmptyString(strings.TrimSpace(al.ProbableCause), "unspecified")
	if al.PerceivedSeverity == v1.SeverityLevel_SEVERITY_LEVEL_UNSPECIFIED {
		al.PerceivedSeverity = v1.SeverityLevel_SEVERITY_LEVEL_INDETERMINATE
	}
	if al.PerceivedSeverity == v1.SeverityLevel_SEVERITY_LEVEL_CLEARED {
		al.AlarmState = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
	}
	if al.AlarmState == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
		al.ClearedAt = tsNow
		al.PerceivedSeverity = v1.SeverityLevel_SEVERITY_LEVEL_CLEARED
	}
	return al
}

func (s *ControlPlaneServer) recordAlarm(ctx context.Context, caller CallerPrincipal, msg *v1.IngestAlarmRequest) (*v1.Alarm, *v1.Alarm, error) {
	if s.State.PGStore == nil {
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		return s.ingestAlarmLocked(ctx, caller, alarmFromRequest(msg, s.State.maintWindows[msg.TenantId], time.Now().UTC()))
	}

	sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, msg.TenantId, true)
	if sErr != nil {
		return nil, nil, sErr
	}

	now := time.Now().UTC()
	mws, err := s.State.PGStore.ListMaintenanceWindows(ctx, sess, msg.TenantId, now)
	if err != nil {
		return nil, nil, err
	}
	al := alarmFromRequest(msg, mws, now)
	return s.State.PGStore.IngestAlarm(ctx, sess, al, func(ctx context.Context, al *v1.Alarm) (string, error) {
		wi, _, err := s.createWorkItemContext(ctx, caller, incidentRequest(al), false)
		if err != nil {
			return "", err
		}
		return wi.Id, nil
	})
}

func (s *ControlPlaneServer) ingestAlarmLocked(ctx context.Context, caller CallerPrincipal, al *v1.Alarm) (*v1.Alarm, *v1.Alarm, error) {
	for _, binding := range []string{al.SourceConnectorBindingId, al.ConnectorBindingId} {
		if binding != "" {
			cb := s.State.connectors[binding]
			if cb == nil || cb.TenantId != al.TenantId || (binding == al.SourceConnectorBindingId && !cb.Enabled) {
				return nil, nil, postgres.ErrAlarmBinding
			}
		}
	}
	key := alarmIdentity(al)
	existing := s.State.alarms[s.State.alarmDedup[key]]
	repeated := existing != nil && existing.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
	if repeated {
		if err := postgres.CheckAlarmTarget(existing, al); err != nil {
			return nil, nil, err
		}
		prior := proto.Clone(existing).(*v1.Alarm)
		prior.Version++
		prior.AlarmState = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UPDATED
		if al.ClearedAt != nil {
			prior.AlarmState = al.AlarmState
			prior.ClearedAt = al.ClearedAt
		}
		prior.UpdatedAt = al.UpdatedAt
		prior.PerceivedSeverity = al.PerceivedSeverity
		prior.SpecificProblem = al.SpecificProblem
		prior.SuppressedByMaintId = al.SuppressedByMaintId
		al = prior
	}
	shouldStartTriage := al.SuppressedByMaintId == "" && al.WorkItemId == "" && al.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
	if shouldStartTriage {
		var candidates []*v1.WorkItem
		for _, wi := range s.State.workItems {
			if wi == nil {
				continue
			}
			if wi.TenantId == al.TenantId &&
				wi.Kind == v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET &&
				al.AffectedResourceUri != "" && wi.PrimaryResourceUri == al.AffectedResourceUri &&
				!sla.IsTerminal(wi.LifecycleState) {
				candidates = append(candidates, wi)
			}
		}
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].Priority != candidates[j].Priority {
				return candidates[i].Priority < candidates[j].Priority
			}
			ti := candidates[i].GetCreatedAt().AsTime()
			tj := candidates[j].GetCreatedAt().AsTime()
			if !ti.Equal(tj) {
				return ti.Before(tj)
			}
			return candidates[i].Id < candidates[j].Id
		})
		if len(candidates) > 0 {
			al.WorkItemId = candidates[0].Id
		}

		if al.WorkItemId == "" {
			wi, err := s.createWorkItemLockedWithValidation(ctx, caller, incidentRequest(al))
			if err != nil {
				return nil, nil, err
			}
			al.WorkItemId = wi.Id
		}
	}
	s.State.alarms[al.Id] = al
	s.State.alarmDedup[key] = al.Id
	s.State.emitDeltaLocked(al.TenantId, v1.SyncCollection_SYNC_COLLECTION_ALARMS, al.Id, al.Version, v1.DeltaKind_DELTA_KIND_UPSERT, al)
	if shouldStartTriage && s.State.Temporal != nil {
		_ = s.State.Temporal.DispatchNow(ctx, dispatch.Envelope{
			DispatchKind: "incident_triage",
			TenantID:     al.TenantId,
			WorkflowID:   temporal.IncidentWorkflowID(al.TenantId, al.WorkItemId),
			TaskQueue:    temporal.TaskQueueTriage,
			WorkflowName: temporal.WorkflowIncidentTriage,
			IncidentInput: &dispatch.IncidentTriageWorkflowInput{
				TenantID:                 al.TenantId,
				WorkItemID:               al.WorkItemId,
				AlarmID:                  al.Id,
				ConnectorBindingID:       al.ConnectorBindingId,
				SourceConnectorBindingID: al.SourceConnectorBindingId,
				AffectedResourceURI:      al.AffectedResourceUri,
				ProbableCause:            al.ProbableCause,
				SpecificProblem:          al.SpecificProblem,
				Severity:                 postgres.ToSQLSeverity(al.PerceivedSeverity),
				TaintedUntrusted:         true,
			},
		})
	}
	if !repeated {
		existing = nil
	}
	return proto.Clone(al).(*v1.Alarm), existing, nil
}

func alarmQuery(req *v1.ListAlarmsRequest) (postgres.AlarmQuery, error) {
	w, err := eventWindow(req.Page)
	q := postgres.AlarmQuery{WorkItemID: strings.ToLower(strings.TrimSpace(req.WorkItemId)), ResourceURI: strings.TrimSpace(req.AffectedResourceUri), EventWindow: w}
	if err != nil {
		return q, err
	}
	if q.WorkItemID != "" && !id.IsUUID(q.WorkItemID) {
		return q, errors.New("invalid work item ID")
	}
	for _, st := range req.States {
		state := postgres.ToSQLAlarmState(st)
		if postgres.FromSQLAlarmState(state) != st {
			return q, errors.New("unknown alarm state")
		}
		q.States = append(q.States, state)
	}
	return q, nil
}

func (s *State) listAlarmsLocked(caller CallerPrincipal, q postgres.AlarmQuery) ([]*v1.Alarm, int64) {
	var out []*v1.Alarm
	for _, al := range s.alarms {
		if !s.tenantPermissionLocked(caller, al.TenantId, "read_operational") ||
			(q.Tenants != nil && !slices.Contains(q.Tenants, al.TenantId)) ||
			(q.States != nil && !slices.Contains(q.States, postgres.ToSQLAlarmState(al.AlarmState))) ||
			(q.WorkItemID != "" && al.WorkItemId != q.WorkItemID) ||
			(q.ID != "" && al.Id != q.ID) ||
			(q.Severity != "" && postgres.ToSQLSeverity(al.PerceivedSeverity) != q.Severity) ||
			(q.AckState != "" && postgres.ToSQLAlarmAckState(al.AckState) != q.AckState) ||
			(q.ResourceURI != "" && al.AffectedResourceUri != q.ResourceURI) {
			continue
		}
		out = append(out, al)
	}
	return memoryEvents(out, q.EventWindow, (*v1.Alarm).GetRaisedAt)
}

func (s *ControlPlaneServer) ListAlarms(ctx context.Context, req *connect.Request[v1.ListAlarmsRequest]) (*connect.Response[v1.ListAlarmsResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	q, err := alarmQuery(req.Msg)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	for _, tid := range req.Msg.TenantIds {
		resolved := s.State.ResolveTenantIDContext(ctx, tid)
		if !id.IsUUID(resolved) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid alarm tenant"))
		}
		q.Tenants = append(q.Tenants, resolved)
	}

	out, total, err := s.State.readAlarms(ctx, caller, minZed, q)
	if err != nil {
		return nil, err
	}
	out, page := eventPage(out, q.EventWindow, total, (*v1.Alarm).GetRaisedAt)
	return connect.NewResponse(&v1.ListAlarmsResponse{
		Alarms:      out,
		Page:        page,
		Consistency: s.State.currentConsistency(),
	}), nil
}

func (s *State) readAlarms(ctx context.Context, caller CallerPrincipal, minZed string, q postgres.AlarmQuery) ([]*v1.Alarm, int64, error) {
	if _, err := caller.permissionName(PermReadOperational); err != nil {
		return nil, 0, err
	}
	if s.PGStore == nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		out, total := s.listAlarmsLocked(caller, q)
		return out, total, nil
	}
	sess, err := s.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, minZed)
	if err != nil {
		return nil, 0, err
	}
	if len(sess.AuthorizedTenantIDs) == 0 {
		return nil, 0, nil
	}
	out, total, err := s.PGStore.QueryAlarms(ctx, sess, q)
	if err != nil {
		return nil, 0, mapStoreErrorToConnect(err)
	}
	return out, total, nil
}
