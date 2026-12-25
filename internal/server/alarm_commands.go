package server

import (
	"context"
	"errors"
	"strings"

	"connectrpc.com/connect"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	rpc "github.com/martinthommesen/openmsp/gen/go/openmsp/v1/openmspv1connect"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// A mutable copy for the current scope. Memory callers hold the state lock.
func (st *State) loadAlarm(ctx context.Context, scope tenantScope, key string) (*v1.Alarm, error) {
	key = strings.ToLower(strings.TrimSpace(key))
	if !id.IsUUID(key) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("a valid alarm ID is required"))
	}
	if st.PGStore != nil {
		return st.PGStore.GetAlarm(ctx, scope.session, scope.tenant, key)
	}
	al := st.alarms[key]
	if al == nil || al.TenantId != scope.tenant {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("alarm not found"))
	}
	return proto.CloneOf(al), nil
}

func (s *ControlPlaneServer) GetAlarm(ctx context.Context, req *connect.Request[v1.GetAlarmRequest]) (*connect.Response[v1.GetAlarmResponse], error) {
	caller, err := s.State.AuthenticateRequest(ctx, req.Header())
	if err != nil {
		return nil, err
	}
	minZed, cErr := EnforceReadConsistency(ctx, s.State, req.Header(), req.Msg.Consistency)
	if cErr != nil {
		return nil, cErr
	}
	tenantID := s.State.ResolveTenantIDContext(ctx, req.Msg.TenantId)
	if err := s.State.CheckPermissionContext(ctx, caller, tenantID, PermReadOperational, false, minZed); err != nil {
		return nil, err
	}
	scope := tenantScope{tenant: tenantID, caller: caller}
	if s.State.PGStore != nil {
		scope.session, err = s.State.SessionForCallerContext(ctx, caller, PermReadOperational, "", false, minZed)
		if err != nil {
			return nil, err
		}
	} else {
		s.State.mu.RLock()
		defer s.State.mu.RUnlock()
	}
	al, err := s.State.loadAlarm(ctx, scope, req.Msg.AlarmId)
	if err != nil {
		return nil, mapStoreErrorToConnect(err)
	}
	return connect.NewResponse(&v1.GetAlarmResponse{
		Alarm:       al,
		Consistency: s.State.currentConsistency(),
	}), nil
}

type alarmAction string

const (
	acknowledgeAlarm alarmAction = "alarm.acknowledged"
	releaseAlarm     alarmAction = "alarm.unacknowledged"
	clearAlarm       alarmAction = "alarm.cleared"
)

type alarmResult struct {
	alarm *v1.Alarm
	seal  *v1.AuditSeal
}

func (s *ControlPlaneServer) AcknowledgeAlarm(ctx context.Context, req *connect.Request[v1.AcknowledgeAlarmRequest]) (*connect.Response[v1.AcknowledgeAlarmResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.operatorCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	if m.Acknowledged == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("choose whether to acknowledge or release the alarm"))
	}
	action := releaseAlarm
	if *m.Acknowledged {
		action = acknowledgeAlarm
	}
	return runIdempotent(ctx, st, scope.caller, scope.tenant, rpc.OperationsServiceAcknowledgeAlarmProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.AcknowledgeAlarmResponse, error) {
		change, err := st.editAlarm(ctx, scope, m.AlarmId, m.ExpectedVersion, action, "")
		if err != nil {
			return nil, err
		}
		return &v1.AcknowledgeAlarmResponse{Alarm: change.alarm, AuditSeal: change.seal}, nil
	})
}

func (s *ControlPlaneServer) ClearAlarm(ctx context.Context, req *connect.Request[v1.ClearAlarmRequest]) (*connect.Response[v1.ClearAlarmResponse], error) {
	st, m := s.State, req.Msg
	scope, err := st.operatorCommandScope(ctx, req.Header(), m.TenantId, m.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	reason := strings.TrimSpace(m.ClearReason)
	if reason == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("describe why the alarm can be cleared"))
	}
	return runIdempotent(ctx, st, scope.caller, scope.tenant, rpc.OperationsServiceClearAlarmProcedure, m.IdempotencyKey, m, func(ctx context.Context) (*v1.ClearAlarmResponse, error) {
		change, err := st.editAlarm(ctx, scope, m.AlarmId, m.ExpectedVersion, clearAlarm, reason)
		if err != nil {
			return nil, err
		}
		if err := s.autoResolveOnCallForTarget(ctx, scope.caller, scope.tenant, "", change.alarm.Id, "alarm_cleared"); err != nil {
			return nil, err
		}
		return &v1.ClearAlarmResponse{Alarm: change.alarm, AuditSeal: change.seal}, nil
	})
}

func (st *State) editAlarm(ctx context.Context, scope tenantScope, key string, expected int64, action alarmAction, reason string) (alarmResult, error) {
	if expected <= 0 {
		return alarmResult{}, connect.NewError(connect.CodeInvalidArgument, errors.New("expected_version is required"))
	}
	if st.PGStore == nil {
		st.mu.Lock()
		defer st.mu.Unlock()
	}
	al, err := st.loadAlarm(ctx, scope, key)
	if err != nil {
		return alarmResult{}, err
	}
	if al.Version != expected {
		return alarmResult{}, postgres.ErrVersionConflict
	}
	if reason != "" {
		if st.PGStore != nil {
			reason = st.TokenizeTextContext(ctx, scope.session, scope.tenant, reason)
		} else {
			reason = st.tokenizeTextLocked(scope.tenant, reason)
		}
	}
	return st.commitAlarmChange(ctx, scope, al, action, reason)
}

// Manual commands check the reviewed version first. Incident remediation
// already holds the ticket and all active alarm rows in the same command.
func (st *State) commitAlarmChange(ctx context.Context, scope tenantScope, current *v1.Alarm, action alarmAction, reason string) (alarmResult, error) {
	if current.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED && current.AlarmState != v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UPDATED {
		return alarmResult{}, connect.NewError(connect.CodeFailedPrecondition, errors.New("only an active alarm can change"))
	}
	al := proto.CloneOf(current)
	payload := map[string]any{"version": current.Version + 1}
	now := timestamppb.Now()
	switch action {
	case acknowledgeAlarm, releaseAlarm:
		ack := action == acknowledgeAlarm
		if ack == (al.AckState == v1.AlarmAckState_ALARM_ACK_STATE_ACKNOWLEDGED) {
			return alarmResult{}, connect.NewError(connect.CodeFailedPrecondition, errors.New("the alarm already has that acknowledgement state"))
		}
		if ack {
			al.AckState = v1.AlarmAckState_ALARM_ACK_STATE_ACKNOWLEDGED
			al.AckActorPseudonymId = scope.caller.SubjectID
			al.AckAt = now
		} else {
			al.AckState = v1.AlarmAckState_ALARM_ACK_STATE_UNACKNOWLEDGED
			al.AckActorPseudonymId = ""
			al.AckAt = nil
		}
		payload["acknowledged"] = ack
	case clearAlarm:
		al.AlarmState = v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_CLEARED
		al.PerceivedSeverity = v1.SeverityLevel_SEVERITY_LEVEL_CLEARED
		al.ClearedAt = now
		payload["reason"] = reason
	default:
		return alarmResult{}, errors.New("unknown alarm action")
	}
	if st.PGStore != nil {
		var err error
		al, err = st.PGStore.UpdateAlarmState(ctx, scope.session, al)
		if err != nil {
			return alarmResult{}, err
		}
	}
	seal, err := st.commandAudit(ctx, scope, string(action), "openmsp://alarm/"+al.Id, payload)
	if err != nil {
		return alarmResult{}, err
	}
	if st.PGStore == nil {
		al.Version++
		al.UpdatedAt = now
		st.alarms[al.Id] = proto.CloneOf(al)
		st.emitDeltaLocked(al.TenantId, v1.SyncCollection_SYNC_COLLECTION_ALARMS, al.Id, al.Version, v1.DeltaKind_DELTA_KIND_UPSERT, al)
	}
	return alarmResult{alarm: al, seal: seal}, nil
}
