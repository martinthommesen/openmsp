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
	"github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/sla"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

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

func (s *ControlPlaneServer) ingestAlarmContext(ctx context.Context, caller CallerPrincipal, msg *v1.IngestAlarmRequest) (*connect.Response[v1.IngestAlarmResponse], error) {
	for _, binding := range []string{msg.SourceConnectorBindingId, msg.ConnectorBindingId} {
		if binding != "" && !id.IsUUID(binding) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid alarm connector binding ID"))
		}
	}
	return runIdempotent(ctx, s.State, caller, msg.TenantId, openmspv1connect.OperationsServiceIngestAlarmProcedure, msg.IdempotencyKey, msg, func(ctx context.Context) (*v1.IngestAlarmResponse, error) {
		resp, err := s.recordAlarm(ctx, caller, msg)
		if err != nil {
			return nil, err
		}
		if !resp.Deduplicated && !resp.SuppressedByMaintenance && resp.Alarm.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
			if err := s.autoTriggerOnCallForAlarm(ctx, caller, resp.Alarm); err != nil {
				return nil, err
			}
		}
		return resp, nil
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
	suppressedMaintID := ""
	for _, mw := range mws {
		if mw.StartsAt != nil && mw.EndsAt != nil && !now.Before(mw.StartsAt.AsTime()) && now.Before(mw.EndsAt.AsTime()) {
			for _, u := range mw.AffectedSidUris {
				if u == msg.AffectedResourceUri {
					suppressedMaintID = mw.Id
					break
				}
			}
		}
	}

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

	al.DedupFingerprint = strings.TrimSpace(al.DedupFingerprint)
	if al.DedupFingerprint == "" {
		al.DedupFingerprint = al.ExternalAlarmId + "|" + al.AffectedResourceUri
	}
	if state == v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED {
		al.ClearedAt = tsNow
	}
	return al
}

func (s *ControlPlaneServer) recordAlarm(ctx context.Context, caller CallerPrincipal, msg *v1.IngestAlarmRequest) (*v1.IngestAlarmResponse, error) {
	if s.State.PGStore == nil {
		s.State.mu.Lock()
		defer s.State.mu.Unlock()
		return s.ingestAlarmLocked(ctx, caller, alarmFromRequest(msg, s.State.maintWindows[msg.TenantId], time.Now().UTC()))
	}

	sess, sErr := s.State.SessionForCallerContext(ctx, caller, PermManageWorkItemOps, msg.TenantId, true)
	if sErr != nil {
		return nil, sErr
	}

	mws, err := s.State.PGStore.ListMaintenanceWindows(ctx, sess, msg.TenantId)
	if err != nil {
		return nil, err
	}
	al := alarmFromRequest(msg, mws, time.Now().UTC())
	stored, deduped, err := s.State.PGStore.IngestAlarm(ctx, sess, al, nil, func(ctx context.Context, al *v1.Alarm) (string, error) {
		wi, _, err := s.createWorkItemContext(ctx, caller, incidentRequest(al), false)
		if err != nil {
			return "", err
		}
		return wi.Id, nil
	})
	if err != nil {
		return nil, err
	}
	return &v1.IngestAlarmResponse{Alarm: stored, CorrelatedWorkItemId: stored.WorkItemId, Deduplicated: deduped, SuppressedByMaintenance: stored.SuppressedByMaintId != "", Consistency: s.State.nextConsistency()}, nil
}

func (s *ControlPlaneServer) ingestAlarmLocked(ctx context.Context, caller CallerPrincipal, al *v1.Alarm) (*v1.IngestAlarmResponse, error) {
	key := al.TenantId + "|" + al.DedupFingerprint
	existing := s.State.alarms[s.State.alarmDedup[key]]
	repeated := existing != nil && existing.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
	version := int64(1)
	if repeated {
		version++
		prior := proto.Clone(existing).(*v1.Alarm)
		prior.AlarmState = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UPDATED
		if al.ClearedAt != nil {
			prior.AlarmState = al.AlarmState
			prior.ClearedAt = al.ClearedAt
		}
		prior.UpdatedAt = al.UpdatedAt
		prior.PerceivedSeverity = al.PerceivedSeverity
		prior.SpecificProblem = al.SpecificProblem
		prior.SuppressedByMaintId = al.SuppressedByMaintId
		if prior.SourceConnectorBindingId == "" {
			prior.SourceConnectorBindingId = al.SourceConnectorBindingId
		}
		al = prior
	}
	dispatch := al.SuppressedByMaintId == "" && al.WorkItemId == "" && al.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
	if dispatch {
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
				return nil, err
			}
			al.WorkItemId = wi.Id
		}
	}
	s.State.alarms[al.Id] = al
	s.State.alarmDedup[key] = al.Id
	s.State.emitDeltaLocked(al.TenantId, v1.SyncCollection_SYNC_COLLECTION_ALARMS, al.Id, version, v1.DeltaKind_DELTA_KIND_UPSERT, al)
	if dispatch && s.State.Temporal != nil {
		_ = s.State.Temporal.DispatchNow(ctx, temporal.WALDispatchEnvelope{
			DispatchKind: "incident_triage",
			TenantID:     al.TenantId,
			WorkflowID:   temporal.IncidentWorkflowID(al.TenantId, al.WorkItemId),
			TaskQueue:    temporal.TaskQueueTriage,
			WorkflowName: temporal.WorkflowIncidentTriage,
			IncidentInput: &temporal.IncidentTriageWorkflowInput{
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
	return &v1.IngestAlarmResponse{
		Alarm:                   proto.Clone(al).(*v1.Alarm),
		CorrelatedWorkItemId:    al.WorkItemId,
		Deduplicated:            repeated,
		SuppressedByMaintenance: al.SuppressedByMaintId != "",
		Consistency:             s.State.nextConsistency(),
	}, nil
}
