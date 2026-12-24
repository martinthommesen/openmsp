package streaming

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

type Neo4jProjectorConfig struct {
	InstanceID   string
	StoreEpochID string
	Pod          *graph.Neo4jPodClient
	Bus          *NATSStreamBus
	AppStore     *postgres.Store // Persists checkpoints & serves `graph_snapshots` cold-start seeding
	Logger       *slog.Logger
}

// Neo4jProjector coordinates a single-active per-ordinal NATS KV leader loop
// (`openmsp_leaders/neo4j_projector_<ordinal>`) that bulk-seeds cold/evicted/DR-epoch
// Neo4j pods from PostgreSQL `graph_snapshots` and streams `openmsp.*.graph_assertions`
// via a long-lived JetStream pull iterator (`cons.Messages`) (**M2-Q5 / Hardening-Q4**).
type Neo4jProjector struct {
	cfg              Neo4jProjectorConfig
	projectedCount   atomic.Uint64
	poisonCount      atomic.Uint64
	seqMu            sync.RWMutex
	appliedSeq       atomic.Uint64
	appliedEpoch     atomic.Value // stores string
	healthy          atomic.Bool
	isLeader         atomic.Bool
	loadCheckpointFn func(ctx context.Context, projectorID string) (string, uint64, bool, bool, error)
}

func NewNeo4jProjector(cfg Neo4jProjectorConfig) (*Neo4jProjector, error) {
	if cfg.Pod == nil {
		return nil, errors.New("neo4j_projector: Pod is required")
	}
	if cfg.Bus == nil {
		return nil, errors.New("neo4j_projector: NATSStreamBus is required")
	}
	if strings.TrimSpace(cfg.InstanceID) == "" {
		cfg.InstanceID = fmt.Sprintf("projector-holder-%d-%s", cfg.Pod.Ordinal, id.NewV7())
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	p := &Neo4jProjector{cfg: cfg}
	p.appliedEpoch.Store("")
	return p, nil
}

func (p *Neo4jProjector) ProjectedCount() uint64 {
	return p.projectedCount.Load()
}

func (p *Neo4jProjector) PoisonDLQCount() uint64 {
	return p.poisonCount.Load()
}

func (p *Neo4jProjector) LeaseKey() string {
	return fmt.Sprintf("neo4j_projector_%d", p.cfg.Pod.Ordinal)
}

// StoreEpochID returns the configured PostgreSQL store epoch bound to this projector (`D19`).
func (p *Neo4jProjector) StoreEpochID() string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(p.cfg.StoreEpochID)
}

// Healthy reports the projector's last recorded health status (`D19`).
func (p *Neo4jProjector) Healthy() bool {
	if p == nil {
		return false
	}
	return p.healthy.Load()
}

func (p *Neo4jProjector) recordAppliedSeq(seq uint64, epoch string, healthy bool) {
	p.healthy.Store(healthy)
	trimmedEpoch := strings.TrimSpace(epoch)
	if trimmedEpoch == "" {
		trimmedEpoch = strings.TrimSpace(p.cfg.StoreEpochID)
	}
	p.seqMu.Lock()
	defer p.seqMu.Unlock()
	prevEpoch, _ := p.appliedEpoch.Load().(string)
	if trimmedEpoch != "" && prevEpoch != "" && trimmedEpoch != prevEpoch {
		// Store epoch rotation resets the tracked JetStream sequence watermark.
		p.appliedEpoch.Store(trimmedEpoch)
		p.appliedSeq.Store(seq)
		return
	}
	if trimmedEpoch != "" {
		p.appliedEpoch.Store(trimmedEpoch)
	}
	if seq > p.appliedSeq.Load() {
		p.appliedSeq.Store(seq)
	}
}

func (p *Neo4jProjector) loadPersistedCheckpoint(ctx context.Context) (string, uint64, bool, bool, error) {
	if p.loadCheckpointFn != nil {
		return p.loadCheckpointFn(ctx, p.LeaseKey())
	}
	if p.cfg.AppStore == nil {
		return "", 0, false, false, nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
	defer cancel()
	return p.cfg.AppStore.GetGraphProjectorCheckpoint(qCtx, p.LeaseKey())
}

// AppliedJetStreamSeq returns the actual applied `OPENMSP_WAL` JetStream sequence for
// `epoch` (never the process-local `ProjectedCount`!), falling back to the persisted
// PostgreSQL `graph_projector_checkpoints` row when local state is cold or standby (`D19`).
// Returns 0 whenever `epoch` is non-empty and neither local nor persisted state matches `epoch`.
func (p *Neo4jProjector) AppliedJetStreamSeq(epoch string) uint64 {
	if p == nil {
		return 0
	}
	wantEpoch := strings.TrimSpace(epoch)

	p.seqMu.RLock()
	localSeq := p.appliedSeq.Load()
	localEpoch, _ := p.appliedEpoch.Load().(string)
	p.seqMu.RUnlock()

	localMatches := wantEpoch == "" || (localEpoch != "" && localEpoch == wantEpoch)
	if p.isLeader.Load() && localMatches && localSeq > 0 {
		return localSeq
	}

	if cpEpoch, cpSeq, cpHealthy, found, err := p.loadPersistedCheckpoint(context.Background()); err == nil && found {
		cpEpoch = strings.TrimSpace(cpEpoch)
		if wantEpoch == "" || cpEpoch == wantEpoch {
			p.recordAppliedSeq(cpSeq, cpEpoch, cpHealthy)
			if localMatches && localSeq > cpSeq {
				return localSeq
			}
			return cpSeq
		}
		if !localMatches {
			return 0
		}
	}

	if !localMatches {
		return 0
	}
	return localSeq
}

func (p *Neo4jProjector) currentAppliedOrPodSeq() uint64 {
	if seq := p.appliedSeq.Load(); seq > 0 {
		return seq
	}
	if p.cfg.Pod != nil {
		return p.cfg.Pod.AppliedSeq()
	}
	return 0
}

func (p *Neo4jProjector) recordCheckpointDetached(lastSeq uint64, healthy bool) bool {
	p.healthy.Store(healthy)
	if p.cfg.AppStore == nil || p.cfg.StoreEpochID == "" {
		return true
	}
	cCtx, cancel := context.WithTimeout(context.Background(), 1000*time.Millisecond)
	defer cancel()
	if err := p.cfg.AppStore.UpsertGraphProjectorCheckpoint(cCtx, p.LeaseKey(), p.cfg.StoreEpochID, lastSeq, healthy); err != nil {
		p.cfg.Logger.Warn("graph checkpoint write failed", "seq", lastSeq, "error", err)
		return false
	}
	return true
}

func (p *Neo4jProjector) Run(ctx context.Context) error {
	return RunWithKVLeaderLease(
		ctx,
		p.cfg.Bus.LeaderKV,
		p.LeaseKey(),
		p.cfg.InstanceID,
		1200*time.Millisecond,
		400*time.Millisecond,
		p.runLeaderSession,
	)
}

func (p *Neo4jProjector) runLeaderSession(ctx context.Context) error {
	p.isLeader.Store(true)
	defer p.isLeader.Store(false)

	startAfterSeq, podEpoch, _, err := p.cfg.Pod.WatermarkWithEpoch(ctx)
	if err != nil {
		p.recordCheckpointDetached(p.currentAppliedOrPodSeq(), false)
		return fmt.Errorf("neo4j_projector_%d watermark check failed: %w", p.cfg.Pod.Ordinal, err)
	}

	epochMismatch := p.cfg.StoreEpochID != "" && podEpoch != "" && podEpoch != p.cfg.StoreEpochID
	if !epochMismatch {
		effEpoch := strings.TrimSpace(podEpoch)
		if effEpoch == "" {
			effEpoch = strings.TrimSpace(p.cfg.StoreEpochID)
		}
		p.recordAppliedSeq(startAfterSeq, effEpoch, true)
	}

	if p.appliedSeq.Load() == 0 {
		if cpEpoch, cpSeq, cpHealthy, found, cpErr := p.loadPersistedCheckpoint(ctx); cpErr == nil && found {
			if p.cfg.StoreEpochID == "" || strings.TrimSpace(cpEpoch) == strings.TrimSpace(p.cfg.StoreEpochID) {
				p.recordAppliedSeq(cpSeq, cpEpoch, cpHealthy)
			}
		}
	}

	stream, err := p.cfg.Bus.JS.Stream(ctx, bootstrap.JetStreamWALStreamName)
	if err != nil {
		return fmt.Errorf("neo4j_projector_%d open stream: %w", p.cfg.Pod.Ordinal, err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		return fmt.Errorf("neo4j_projector_%d stream info: %w", p.cfg.Pod.Ordinal, err)
	}

	evictedBehindFirstSeq := startAfterSeq > 0 && info.State.Msgs > 0 && startAfterSeq+1 < info.State.FirstSeq
	coldBootEmptyPod := startAfterSeq == 0 && p.cfg.AppStore != nil

	var lastCheckpointed uint64
	lastCheckpointTime := time.Now()

	if p.cfg.AppStore != nil && (epochMismatch || evictedBehindFirstSeq || coldBootEmptyPod) {
		// Because `WALRelay` only publishes committed PostgreSQL transactions to NATS JetStream,
		// loading `graph_snapshots` AFTER reading `info.State.LastSeq` causally includes 100%
		// of graph mutations up through at least `info.State.LastSeq`.
		baselineSeq := info.State.LastSeq
		snapshots, lErr := p.cfg.AppStore.LoadAllCompactedGraphAssertions(ctx)
		if lErr != nil {
			p.recordCheckpointDetached(p.currentAppliedOrPodSeq(), false)
			return fmt.Errorf("neo4j_projector_%d load compacted graph_snapshots failed: %w", p.cfg.Pod.Ordinal, lErr)
		}
		if sErr := p.cfg.Pod.SeedCompactedSnapshots(ctx, p.cfg.StoreEpochID, baselineSeq, epochMismatch || evictedBehindFirstSeq, snapshots); sErr != nil {
			p.recordCheckpointDetached(p.currentAppliedOrPodSeq(), false)
			return fmt.Errorf("neo4j_projector_%d seed compacted graph_snapshots failed: %w", p.cfg.Pod.Ordinal, sErr)
		}
		startAfterSeq = baselineSeq
		if len(snapshots) > 0 {
			p.projectedCount.Add(uint64(len(snapshots)))
		}
		p.recordAppliedSeq(baselineSeq, p.cfg.StoreEpochID, true)
		p.recordCheckpointDetached(baselineSeq, true)
		lastCheckpointed = baselineSeq
		lastCheckpointTime = time.Now()
		p.cfg.Logger.Info("neo4j_projector_cold_seed_complete",
			"projector", p.LeaseKey(),
			"seeded_entities", len(snapshots),
			"baseline_seq", baselineSeq,
			"epoch_mismatch", epochMismatch,
			"evicted_gap", evictedBehindFirstSeq,
		)
	}

	ocfg := jetstream.OrderedConsumerConfig{
		FilterSubjects: []string{"openmsp.*.graph_assertions"},
		DeliverPolicy:  jetstream.DeliverAllPolicy,
	}
	if startAfterSeq > 0 {
		ocfg.DeliverPolicy = jetstream.DeliverByStartSequencePolicy
		ocfg.OptStartSeq = startAfterSeq + 1
	}
	cons, err := stream.OrderedConsumer(ctx, ocfg)
	if err != nil {
		return fmt.Errorf("neo4j_projector_%d ordered consumer: %w", p.cfg.Pod.Ordinal, err)
	}

	iter, err := cons.Messages(
		jetstream.PullMaxMessages(64),
		jetstream.PullExpiry(5*time.Second),
	)
	if err != nil {
		return fmt.Errorf("neo4j_projector_%d messages iterator: %w", p.cfg.Pod.Ordinal, err)
	}
	stopIter := context.AfterFunc(ctx, func() {
		iter.Stop()
	})
	defer func() {
		stopIter()
		iter.Stop()
		if curSeq := p.appliedSeq.Load(); curSeq > lastCheckpointed {
			p.recordCheckpointDetached(curSeq, p.healthy.Load())
		}
	}()

	p.cfg.Logger.Info("neo4j_projector_leader_active",
		"projector", p.LeaseKey(),
		"holder", p.cfg.InstanceID,
		"uri", p.cfg.Pod.URI,
		"resume_after_seq", startAfterSeq,
	)

	maybeCheckpoint := func(seq uint64) {
		if seq > lastCheckpointed && (seq-lastCheckpointed >= 16 || time.Since(lastCheckpointTime) >= 500*time.Millisecond) {
			if p.recordCheckpointDetached(seq, true) {
				lastCheckpointed = seq
			}
			lastCheckpointTime = time.Now()
		}
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Bound the wait so a quiet stream also flushes a short final batch.
		msg, nErr := iter.Next(jetstream.NextMaxWait(500 * time.Millisecond))
		if errors.Is(nErr, nats.ErrTimeout) {
			maybeCheckpoint(p.appliedSeq.Load())
			continue
		}
		if nErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return nErr
		}
		if msg == nil {
			continue
		}
		meta, mErr := msg.Metadata()
		if mErr != nil {
			continue
		}
		seq := meta.Sequence.Stream

		var ev RelayedWALEvent
		if uErr := json.Unmarshal(msg.Data(), &ev); uErr != nil {
			p.poisonCount.Add(1)
			p.cfg.Logger.Error("neo4j_projector_poison_message_dlq", "projector", p.LeaseKey(), "seq", seq, "stage", "envelope_json", "error", uErr)
			_ = p.cfg.Pod.AdvanceWatermarkOnly(ctx, seq, p.cfg.StoreEpochID)
			p.recordAppliedSeq(seq, p.cfg.StoreEpochID, true)
			maybeCheckpoint(seq)
			continue
		}

		payloadBytes := []byte(ev.TokenizedPayload)
		if ptrEventID, ptrCreatedAtStr, isPtr := isRecordPointerWALEvent(ev, payloadBytes); isPtr {
			if p.cfg.AppStore == nil || ptrEventID == "" {
				p.recordCheckpointDetached(p.currentAppliedOrPodSeq(), false)
				return fmt.Errorf("neo4j_projector_%d seq %d requires AppStore to hydrate RECORD_POINTER %s", p.cfg.Pod.Ordinal, seq, ptrEventID)
			}
			var ptrCreatedAt time.Time
			if ptrCreatedAtStr != "" {
				ptrCreatedAt, _ = parseWALTimestamp(ptrCreatedAtStr)
			}
			hydrated, hErr := p.cfg.AppStore.FetchWALRelayEventPayload(ctx, ptrEventID, ptrCreatedAt)
			if hErr != nil {
				p.recordCheckpointDetached(p.currentAppliedOrPodSeq(), false)
				return fmt.Errorf("neo4j_projector_%d hydrate RECORD_POINTER %s at seq %d failed: %w", p.cfg.Pod.Ordinal, ptrEventID, seq, hErr)
			}
			payloadBytes = hydrated
		}

		var assertion graph.Assertion
		if uErr := json.Unmarshal(payloadBytes, &assertion); uErr != nil {
			p.poisonCount.Add(1)
			p.cfg.Logger.Error("neo4j_projector_poison_message_dlq", "projector", p.LeaseKey(), "seq", seq, "stage", "assertion_json", "error", uErr)
			_ = p.cfg.Pod.AdvanceWatermarkOnly(ctx, seq, p.cfg.StoreEpochID)
			p.recordAppliedSeq(seq, p.cfg.StoreEpochID, true)
			maybeCheckpoint(seq)
			continue
		}

		if err := p.cfg.Pod.ProjectAssertionWithEpoch(ctx, seq, p.cfg.StoreEpochID, assertion); err != nil {
			if graph.IsPermanentAssertionError(err) {
				p.poisonCount.Add(1)
				p.cfg.Logger.Error("neo4j_projector_poison_message_dlq", "projector", p.LeaseKey(), "seq", seq, "stage", "cypherguard", "error", err)
				_ = p.cfg.Pod.AdvanceWatermarkOnly(ctx, seq, p.cfg.StoreEpochID)
				p.recordAppliedSeq(seq, p.cfg.StoreEpochID, true)
				maybeCheckpoint(seq)
				continue
			}
			p.recordCheckpointDetached(p.currentAppliedOrPodSeq(), false)
			return fmt.Errorf("neo4j_projector_%d project seq %d failed: %w", p.cfg.Pod.Ordinal, seq, err)
		}

		p.projectedCount.Add(1)
		p.recordAppliedSeq(seq, p.cfg.StoreEpochID, true)
		maybeCheckpoint(seq)
	}
}
