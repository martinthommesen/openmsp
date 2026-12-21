package streaming

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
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
	cfg            Neo4jProjectorConfig
	projectedCount atomic.Uint64
	poisonCount    atomic.Uint64
}

func NewNeo4jProjector(cfg Neo4jProjectorConfig) (*Neo4jProjector, error) {
	if cfg.Pod == nil {
		return nil, errors.New("neo4j_projector: Pod is required")
	}
	if cfg.Bus == nil {
		return nil, errors.New("neo4j_projector: NATSStreamBus is required")
	}
	if strings.TrimSpace(cfg.InstanceID) == "" {
		cfg.InstanceID = fmt.Sprintf("projector-holder-%d", cfg.Pod.Ordinal)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Neo4jProjector{cfg: cfg}, nil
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

func (p *Neo4jProjector) recordCheckpointDetached(lastSeq uint64, healthy bool) {
	if p.cfg.AppStore == nil || p.cfg.StoreEpochID == "" {
		return
	}
	cCtx, cancel := context.WithTimeout(context.Background(), 1000*time.Millisecond)
	defer cancel()
	_ = p.cfg.AppStore.UpsertGraphProjectorCheckpoint(cCtx, p.LeaseKey(), p.cfg.StoreEpochID, lastSeq, healthy)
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
	startAfterSeq, podEpoch, _, err := p.cfg.Pod.WatermarkWithEpoch(ctx)
	if err != nil {
		p.recordCheckpointDetached(p.cfg.Pod.AppliedSeq(), false)
		return fmt.Errorf("neo4j_projector_%d watermark check failed: %w", p.cfg.Pod.Ordinal, err)
	}

	stream, err := p.cfg.Bus.JS.Stream(ctx, bootstrap.JetStreamWALStreamName)
	if err != nil {
		return fmt.Errorf("neo4j_projector_%d open stream: %w", p.cfg.Pod.Ordinal, err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		return fmt.Errorf("neo4j_projector_%d stream info: %w", p.cfg.Pod.Ordinal, err)
	}

	epochMismatch := p.cfg.StoreEpochID != "" && podEpoch != "" && podEpoch != p.cfg.StoreEpochID
	evictedBehindFirstSeq := startAfterSeq > 0 && info.State.Msgs > 0 && startAfterSeq+1 < info.State.FirstSeq
	coldBootEmptyPod := startAfterSeq == 0 && p.cfg.AppStore != nil

	if p.cfg.AppStore != nil && (epochMismatch || evictedBehindFirstSeq || coldBootEmptyPod) {
		// Because `WALRelay` only publishes committed PostgreSQL transactions to NATS JetStream,
		// loading `graph_snapshots` AFTER reading `info.State.LastSeq` causally includes 100%
		// of graph mutations up through at least `info.State.LastSeq`.
		baselineSeq := info.State.LastSeq
		snapshots, lErr := p.cfg.AppStore.LoadAllCompactedGraphAssertions(ctx)
		if lErr != nil {
			p.recordCheckpointDetached(p.cfg.Pod.AppliedSeq(), false)
			return fmt.Errorf("neo4j_projector_%d load compacted graph_snapshots failed: %w", p.cfg.Pod.Ordinal, lErr)
		}
		if sErr := p.cfg.Pod.SeedCompactedSnapshots(ctx, p.cfg.StoreEpochID, baselineSeq, epochMismatch || evictedBehindFirstSeq, snapshots); sErr != nil {
			p.recordCheckpointDetached(p.cfg.Pod.AppliedSeq(), false)
			return fmt.Errorf("neo4j_projector_%d seed compacted graph_snapshots failed: %w", p.cfg.Pod.Ordinal, sErr)
		}
		startAfterSeq = baselineSeq
		if len(snapshots) > 0 {
			p.projectedCount.Add(uint64(len(snapshots)))
		}
		p.recordCheckpointDetached(startAfterSeq, true)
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
	}()

	p.cfg.Logger.Info("neo4j_projector_leader_active",
		"projector", p.LeaseKey(),
		"holder", p.cfg.InstanceID,
		"uri", p.cfg.Pod.URI,
		"resume_after_seq", startAfterSeq,
	)

	var lastCheckpointed uint64
	lastCheckpointTime := time.Now()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		msg, nErr := iter.Next()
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
			continue
		}
		var assertion graph.Assertion
		if uErr := json.Unmarshal(ev.TokenizedPayload, &assertion); uErr != nil {
			p.poisonCount.Add(1)
			p.cfg.Logger.Error("neo4j_projector_poison_message_dlq", "projector", p.LeaseKey(), "seq", seq, "stage", "assertion_json", "error", uErr)
			_ = p.cfg.Pod.AdvanceWatermarkOnly(ctx, seq, p.cfg.StoreEpochID)
			continue
		}

		if err := p.cfg.Pod.ProjectAssertionWithEpoch(ctx, seq, p.cfg.StoreEpochID, assertion); err != nil {
			if graph.IsPermanentAssertionError(err) {
				p.poisonCount.Add(1)
				p.cfg.Logger.Error("neo4j_projector_poison_message_dlq", "projector", p.LeaseKey(), "seq", seq, "stage", "cypherguard", "error", err)
				_ = p.cfg.Pod.AdvanceWatermarkOnly(ctx, seq, p.cfg.StoreEpochID)
				continue
			}
			p.recordCheckpointDetached(p.cfg.Pod.AppliedSeq(), false)
			return fmt.Errorf("neo4j_projector_%d project seq %d failed: %w", p.cfg.Pod.Ordinal, seq, err)
		}

		p.projectedCount.Add(1)
		if seq > lastCheckpointed && (seq-lastCheckpointed >= 16 || time.Since(lastCheckpointTime) >= 500*time.Millisecond) {
			p.recordCheckpointDetached(seq, true)
			lastCheckpointed = seq
			lastCheckpointTime = time.Now()
		}
	}
}
