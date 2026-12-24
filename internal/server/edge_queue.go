package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
	"google.golang.org/protobuf/proto"
)

// A grant can authorize exactly one edge action, even across an activity
// retry that changes its idempotency key.
func grantedEdgeTaskID(tenant, jti string) string {
	return id.DeterministicV5("edge:" + tenant + ":" + jti)
}

type queuedEdgeTask struct {
	execution.EdgeTask
	lease       execution.EdgeLease
	createdAt   time.Time
	completedAt time.Time
	pending     *dispatch.Envelope
	sending     bool
}

func (t *queuedEdgeTask) cancel(now time.Time) {
	if !t.lease.Terminal() {
		t.lease.Status = execution.EdgeCancelled
		t.completedAt = now
	}
}

func (s *State) edgeTaskCurrentLocked(t execution.EdgeTask) bool {
	cb := s.connectors[t.Envelope.ConnectorBindingId]
	ex := s.agentExecs[t.AgentExecutionID]
	return s.tenants[t.TenantID].GetStatus() == v1.TenantStatus_TENANT_STATUS_ACTIVE &&
		ex != nil && ex.TenantId == t.TenantID && ex.CompletedAt == nil && !execution.IsTerminal(ex.Status) &&
		cb != nil && cb.TenantId == t.TenantID && cb.Version == t.Envelope.ConnectorBindingVersion && cb.Enabled && cb.ExecutionPlane == "EDGE_MTLS" && cb.EdgeZone == t.EdgeZone
}

func (s *State) prepareEdgeTaskLocked(t execution.EdgeTask, now time.Time) (string, error) {
	if err := t.Validate(now); err != nil {
		return "", err
	}
	if !s.edgeTaskCurrentLocked(t) {
		return "", execution.ErrStaleOperation
	}
	existing := s.edgeTaskByIdem[t.TenantID+"|"+t.Envelope.IdempotencyKey]
	if task := s.edgeTasks[t.RawTokenID]; task != nil && existing != t.RawTokenID {
		return "", postgres.ErrIdempotencyConflict
	}
	if existing != "" {
		task := s.edgeTasks[existing]
		if task == nil || !task.SameAction(t) {
			return "", postgres.ErrIdempotencyConflict
		}
	}
	return existing, nil
}

func (s *State) queueEdgeTaskLocked(t execution.EdgeTask, now time.Time) {
	s.edgeTasks[t.RawTokenID] = &queuedEdgeTask{EdgeTask: t, createdAt: now, lease: execution.EdgeLease{Status: execution.EdgeQueued, ExpiresAt: t.Envelope.ExpireExecutionAt.AsTime()}}
	s.edgeTaskByIdem[t.TenantID+"|"+t.Envelope.IdempotencyKey] = t.RawTokenID
}

func (s *State) enqueueEdgeTask(ctx context.Context, t execution.EdgeTask, sess postgres.SessionContext) (string, error) {
	if s.PGStore != nil {
		return s.PGStore.EnqueueEdgeTask(ctx, sess, t)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	existing, err := s.prepareEdgeTaskLocked(t, now)
	if err != nil || existing != "" {
		return existing, err
	}
	s.queueEdgeTaskLocked(t, now)
	return t.RawTokenID, nil
}

func (s *State) finishEdgeTaskLocked(t *queuedEdgeTask, status execution.EdgeState, result execution.EdgeResult, now time.Time) {
	t.lease.Status = status
	t.completedAt = now
	ex := s.agentExecs[t.AgentExecutionID]
	if ex == nil || ex.TenantId != t.TenantID {
		return
	}
	s.appendAgentFramesLocked(ex, execution.EdgeReport(t.EdgeZone, t.Envelope.McpToolName, result.Status, result.Succeeded, ex.WorkItemId != ""))
	if ex.TemporalWorkflowId != "" {
		msg := dispatch.EdgeCompletionSignalPayload{
			TenantID: t.TenantID, AgentExecutionID: t.AgentExecutionID, EdgeZone: t.EdgeZone, RawTaskTokenID: t.RawTokenID, MCPToolName: t.Envelope.McpToolName, EdgeResult: result,
		}.Envelope(ex.TemporalWorkflowId, ex.TemporalRunId)
		t.pending = &msg
	}
}

// Keep failed notifications with their completed task until another attempt
// succeeds. Never rerun the tool to redeliver a workflow signal.
func (s *State) deliverEdgeSignals(ctx context.Context, tasks []*queuedEdgeTask) error {
	var errs []error
	for _, t := range tasks {
		s.mu.Lock()
		if t.pending == nil || t.sending {
			s.mu.Unlock()
			continue
		}
		t.sending = true
		msg := *t.pending
		s.mu.Unlock()
		err := s.Temporal.DispatchNow(ctx, msg)
		s.mu.Lock()
		t.sending = false
		if err == nil {
			t.pending = nil
		} else {
			errs = append(errs, err)
		}
		s.mu.Unlock()
	}
	return errors.Join(errs...)
}

func (s *State) expireEdgeTasksLocked(tenant, zone string, now time.Time) []*queuedEdgeTask {
	var pending []*queuedEdgeTask
	for raw, t := range s.edgeTasks {
		if tenant != "" && (t.TenantID != tenant || t.EdgeZone != zone) {
			continue
		}
		if t.lease.Terminal() {
			if t.pending == nil && !now.Before(t.completedAt.Add(execution.EdgeRetention)) {
				delete(s.edgeTaskByIdem, t.TenantID+"|"+t.Envelope.IdempotencyKey)
				delete(s.edgeTasks, raw)
			}
		} else {
			next := t.lease.AfterTimeout(now, t.MutationClass)
			if next == execution.EdgeCancelled || next == execution.EdgeFailed {
				s.finishEdgeTaskLocked(t, next, execution.EdgeTimeout(next), now)
			}
		}
		if t.pending != nil {
			pending = append(pending, t)
		}
	}
	return pending
}

func (s *State) reapEdgeTasks(ctx context.Context) error {
	if s.PGStore != nil {
		provider, _ := s.ProviderIDs()
		return s.PGStore.ReapEdgeTasks(ctx, postgres.SessionContext{ScopeMode: "system_projector", ProviderID: provider})
	}
	s.mu.Lock()
	pending := s.expireEdgeTasksLocked("", "", time.Now().UTC())
	s.mu.Unlock()
	return s.deliverEdgeSignals(ctx, pending)
}

func (s *State) pollEdgeTask(ctx context.Context, tenant, zone string, sess postgres.SessionContext, seal postgres.EdgeSealer) (*v1.EdgeTaskEnvelope, error) {
	if s.PGStore != nil {
		return s.PGStore.PollEdgeTask(ctx, sess, tenant, zone, seal)
	}
	s.mu.Lock()
	now := time.Now().UTC()
	pending := s.expireEdgeTasksLocked(tenant, zone, now)
	defer func() {
		s.mu.Unlock()
		if err := s.deliverEdgeSignals(ctx, pending); err != nil {
			slog.Warn("retrying expired task notification", "error", err)
		}
	}()
	var candidate *queuedEdgeTask
	for _, t := range s.edgeTasks {
		if t.TenantID != tenant || t.EdgeZone != zone || t.lease.AfterTimeout(now, t.MutationClass) != execution.EdgeQueued {
			continue
		}
		if candidate == nil || t.createdAt.Before(candidate.createdAt) || t.createdAt.Equal(candidate.createdAt) && t.RawTokenID < candidate.RawTokenID {
			candidate = t
		}
	}
	if candidate == nil {
		return nil, nil
	}
	token, err := seal(candidate.RawTokenID, candidate.lease.Epoch+1)
	if err != nil {
		return nil, err
	}
	candidate.lease.Status = execution.EdgeLeased
	candidate.lease.Epoch++
	candidate.lease.Until = candidate.lease.Deadline(now)
	env := proto.Clone(candidate.Envelope).(*v1.EdgeTaskEnvelope)
	env.AeadSealedTaskToken = token
	return env, nil
}

func (s *State) edgeTaskLocked(tenant, zone, rawID string) *queuedEdgeTask {
	task := s.edgeTasks[rawID]
	if task == nil || task.TenantID != tenant || task.EdgeZone != zone {
		return nil
	}
	return task
}

func (s *State) renewEdgeLease(ctx context.Context, sess postgres.SessionContext, tenant, zone, rawID string, epoch uint64) (time.Time, error) {
	if s.PGStore != nil {
		return s.PGStore.HeartbeatEdgeTask(ctx, sess, tenant, zone, rawID, epoch)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.edgeTaskLocked(tenant, zone, rawID)
	if t == nil {
		return time.Time{}, execution.ErrEdgeNotFound
	}
	now := time.Now().UTC()
	if t.lease.Check(epoch, now) != nil || !s.edgeTaskCurrentLocked(t.EdgeTask) {
		return time.Time{}, nil
	}
	t.lease.Until = t.lease.Deadline(now)
	return t.lease.Until, nil
}

func (s *State) completeEdgeTask(ctx context.Context, sess postgres.SessionContext, tenant, zone, rawID string, epoch uint64, result execution.EdgeResult) error {
	caller := CallerPrincipal{SubjectID: id.CanonicalOrV5("actor", "edge-"+zone), Role: "agent_worker", BoundTenantID: tenant}
	details := map[string]any{"edge_zone": zone, "status": result.Status, "lease_epoch": epoch}
	const action = "edge_task.completed"
	target := "openmsp://edge_task/" + rawID
	if s.PGStore != nil {
		audit := s.BuildAuditInput(tenant, caller, action, target, details)
		return s.PGStore.CompleteEdgeTask(ctx, sess, tenant, zone, rawID, epoch, result, &audit)
	}
	s.mu.Lock()
	t := s.edgeTaskLocked(tenant, zone, rawID)
	if t == nil {
		s.mu.Unlock()
		return execution.ErrEdgeNotFound
	}
	now := time.Now().UTC()
	if err := t.lease.Check(epoch, now); err != nil {
		s.mu.Unlock()
		return err
	}
	if ex := s.agentExecs[t.AgentExecutionID]; ex == nil || ex.CompletedAt != nil || execution.IsTerminal(ex.Status) {
		s.mu.Unlock()
		return execution.ErrEdgeInactive
	}
	s.finishEdgeTaskLocked(t, execution.EdgeCompleted, result, now)
	s.appendAuditLocked(tenant, caller, action, target, details)
	s.mu.Unlock()
	if err := s.deliverEdgeSignals(ctx, []*queuedEdgeTask{t}); err != nil {
		slog.Warn("retrying edge completion notification", "error", err)
	}
	return nil
}
