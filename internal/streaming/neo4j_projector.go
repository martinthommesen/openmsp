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
	AppStore     *postgres.Store // Optional: persists checkpoints into `graph_projector_checkpoints`
	Logger       *slog.Logger
}

// Neo4jProjector coordinates a single-active per-ordinal NATS KV leader loop
// (`openmsp_leaders/neo4j_projector_<ordinal>`) that consumes `openmsp.*.graph_assertions`
// from NATS JetStream (`OPENMSP_WAL`) and projects them into its target Neo4j 5.26 pod
// via guarded `TEMPLATE A1` / `TEMPLATE A2` Cypher transactions (**M2-Q5**).
type Neo4jProjector struct {
	cfg            Neo4jProjectorConfig
	projectedCount atomic.Uint64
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

func (p *Neo4jProjector) LeaseKey() string {
	return fmt.Sprintf("neo4j_projector_%d", p.cfg.Pod.Ordinal)
}

func (p *Neo4jProjector) Run(ctx context.Context) error {
	return RunWithKVLeaderLease(
		ctx,
		p.cfg.Bus.LeaderKV,
		p.LeaseKey(),
		p.cfg.InstanceID,
		1500*time.Millisecond,
		400*time.Millisecond,
		p.runLeaderSession,
	)
}

func (p *Neo4jProjector) runLeaderSession(ctx context.Context) error {
	startAfterSeq, _, err := p.cfg.Pod.Watermark(ctx)
	if err != nil {
		if p.cfg.AppStore != nil && p.cfg.StoreEpochID != "" {
			_ = p.cfg.AppStore.UpsertGraphProjectorCheckpoint(ctx, p.LeaseKey(), p.cfg.StoreEpochID, p.cfg.Pod.AppliedSeq(), false)
		}
		return fmt.Errorf("neo4j_projector_%d watermark check failed: %w", p.cfg.Pod.Ordinal, err)
	}

	stream, err := p.cfg.Bus.JS.Stream(ctx, bootstrap.JetStreamWALStreamName)
	if err != nil {
		return fmt.Errorf("neo4j_projector_%d open stream: %w", p.cfg.Pod.Ordinal, err)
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

	p.cfg.Logger.Info("neo4j_projector_leader_active",
		"projector", p.LeaseKey(),
		"holder", p.cfg.InstanceID,
		"uri", p.cfg.Pod.URI,
		"resume_after_seq", startAfterSeq,
	)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch, fErr := cons.Fetch(64, jetstream.FetchMaxWait(350*time.Millisecond))
		if fErr != nil {
			if errors.Is(fErr, context.Canceled) || errors.Is(fErr, context.DeadlineExceeded) {
				continue
			}
			return fErr
		}

		var highestApplied uint64
		for msg := range batch.Messages() {
			if msg == nil {
				continue
			}
			meta, mErr := msg.Metadata()
			if mErr != nil {
				continue
			}
			var ev RelayedWALEvent
			if uErr := json.Unmarshal(msg.Data(), &ev); uErr != nil {
				continue
			}
			var assertion graph.Assertion
			if uErr := json.Unmarshal(ev.TokenizedPayload, &assertion); uErr != nil {
				continue
			}
			if err := p.cfg.Pod.ProjectAssertion(ctx, meta.Sequence.Stream, assertion); err != nil {
				if p.cfg.AppStore != nil && p.cfg.StoreEpochID != "" {
					_ = p.cfg.AppStore.UpsertGraphProjectorCheckpoint(ctx, p.LeaseKey(), p.cfg.StoreEpochID, p.cfg.Pod.AppliedSeq(), false)
				}
				return fmt.Errorf("neo4j_projector_%d project seq %d failed: %w", p.cfg.Pod.Ordinal, meta.Sequence.Stream, err)
			}
			p.projectedCount.Add(1)
			highestApplied = meta.Sequence.Stream
		}
		if bErr := batch.Error(); bErr != nil && !errors.Is(bErr, jetstream.ErrNoMessages) && !errors.Is(bErr, context.DeadlineExceeded) && !errors.Is(bErr, context.Canceled) {
			return bErr
		}
		if highestApplied > 0 && p.cfg.AppStore != nil && p.cfg.StoreEpochID != "" {
			_ = p.cfg.AppStore.UpsertGraphProjectorCheckpoint(ctx, p.LeaseKey(), p.cfg.StoreEpochID, highestApplied, true)
		}
	}
}
