package execution

import (
	"errors"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"google.golang.org/protobuf/proto"
)

const (
	EdgeTaskTTL       = 10 * time.Minute
	EdgeLeaseDuration = time.Minute
	EdgeRetention     = 30 * time.Minute
)

type EdgeState string

const (
	EdgeQueued    EdgeState = "queued"
	EdgeLeased    EdgeState = "leased"
	EdgeCompleted EdgeState = "completed"
	EdgeCancelled EdgeState = "cancelled"
	EdgeFailed    EdgeState = "failed"
)

var (
	ErrEdgeNotFound  = errors.New("edge task not found")
	ErrEdgeCompleted = errors.New("edge task already completed")
	ErrEdgeInactive  = errors.New("edge lease is no longer active")
)

type EdgeTask struct {
	TenantID         string
	EdgeZone         string
	AgentExecutionID string
	RawTokenID       string
	MutationClass    string
	Envelope         *v1.EdgeTaskEnvelope
}

func (t EdgeTask) Validate(now time.Time) error {
	if strings.TrimSpace(t.EdgeZone) == "" || strings.TrimSpace(t.RawTokenID) == "" || strings.TrimSpace(t.MutationClass) == "" || strings.TrimSpace(t.Envelope.GetIdempotencyKey()) == "" || strings.TrimSpace(t.Envelope.GetMcpToolName()) == "" {
		return errors.New("an edge task requires a zone, ID, class, idempotency key and tool")
	}
	deadline := t.Envelope.ExpireExecutionAt
	if !deadline.IsValid() || !now.Before(deadline.AsTime()) || deadline.AsTime().After(now.Add(EdgeTaskTTL)) {
		return errors.New("edge execution deadline must be within the next ten minutes")
	}
	if len(t.Envelope.AeadSealedTaskToken) != 0 {
		return errors.New("edge task tokens can only be issued during polling")
	}
	return nil
}

// Retries may propose a fresh task ID and deadline. Preserve the originals
// and require an identical action, grant and connector snapshot.
func (t EdgeTask) SameAction(other EdgeTask) bool {
	if t.TenantID != other.TenantID || t.EdgeZone != other.EdgeZone || t.AgentExecutionID != other.AgentExecutionID || t.MutationClass != other.MutationClass {
		return false
	}
	env := proto.Clone(other.Envelope).(*v1.EdgeTaskEnvelope)
	env.ExpireExecutionAt = t.Envelope.ExpireExecutionAt
	return proto.Equal(t.Envelope, env)
}

type EdgeLease struct {
	Status    EdgeState
	Epoch     uint64
	Until     time.Time
	ExpiresAt time.Time
}

func (l EdgeLease) Terminal() bool {
	return l.Status == EdgeCompleted || l.Status == EdgeCancelled || l.Status == EdgeFailed
}

func (l EdgeLease) Check(epoch uint64, now time.Time) error {
	if epoch == 0 || epoch != l.Epoch {
		return ErrEdgeInactive
	}
	if l.Status == EdgeCompleted {
		return ErrEdgeCompleted
	}
	if l.Status != EdgeLeased || !now.Before(l.Until) || !now.Before(l.ExpiresAt) {
		return ErrEdgeInactive
	}
	return nil
}

func (l EdgeLease) Deadline(now time.Time) time.Time {
	until := now.Add(EdgeLeaseDuration)
	if until.After(l.ExpiresAt) {
		return l.ExpiresAt
	}
	return until
}

// A missed heartbeat after a write may mean the external change happened.
// Reconciliation wins even if the absolute execution deadline also passed.
func (l EdgeLease) AfterTimeout(now time.Time, class string) EdgeState {
	if l.Terminal() {
		return l.Status
	}
	expired := !now.Before(l.ExpiresAt)
	if l.Status == EdgeLeased && (expired || !now.Before(l.Until)) && class != "read_only" {
		return EdgeFailed
	}
	if expired {
		return EdgeCancelled
	}
	if l.Status == EdgeLeased && !now.Before(l.Until) {
		return EdgeQueued
	}
	return l.Status
}
