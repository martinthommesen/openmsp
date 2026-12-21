package streaming

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/bootstrap"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// RelayedWALEvent is the CloudEvents-aligned JSON wire envelope published by the
// PostgreSQL `pgoutput` Logical WAL relay onto NATS JetStream (`OPENMSP_WAL`).
type RelayedWALEvent struct {
	EventID            string          `json:"event_id"`
	TenantID           string          `json:"tenant_id"`
	NATSSubject        string          `json:"nats_subject"`
	Visibility         string          `json:"visibility"`
	PreviousVisibility string          `json:"previous_visibility,omitempty"`
	EntityType         string          `json:"entity_type"`
	EntityID           string          `json:"entity_id"`
	EntityVersion      int64           `json:"entity_version"`
	Operation          string          `json:"operation"`
	TokenizedPayload   json.RawMessage `json:"tokenized_payload"`
	CEType             string          `json:"ce_type"`
	TraceID            string          `json:"trace_id,omitempty"`
	CommitLSN          string          `json:"commit_lsn"`
	CreatedAt          string          `json:"created_at"`
}

// NATSStreamBus wraps a NATS JetStream connection, the `OPENMSP_WAL` durable stream,
// and the `openmsp_leaders` KV lease bucket.
type NATSStreamBus struct {
	Conn     *nats.Conn
	JS       jetstream.JetStream
	LeaderKV jetstream.KeyValue
}

func ConnectNATSStreamBus(ctx context.Context, natsURL, natsToken, credsFile string) (*NATSStreamBus, error) {
	if strings.TrimSpace(natsURL) == "" {
		return nil, errors.New("streaming: NATSURL is required")
	}
	var opts []nats.Option
	if strings.TrimSpace(natsToken) != "" {
		opts = append(opts, nats.Token(strings.TrimSpace(natsToken)))
	}
	if strings.TrimSpace(credsFile) != "" {
		opts = append(opts, nats.UserCredentials(strings.TrimSpace(credsFile)))
	}
	nc, err := nats.Connect(natsURL, opts...)
	if err != nil {
		return nil, fmt.Errorf("streaming: connect NATS: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("streaming: init JetStream: %w", err)
	}

	// Ensure stream & KV bucket exist (idempotent with openmsp-bootstrap)
	if _, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:        bootstrap.JetStreamWALStreamName,
		Subjects:    []string{"openmsp.>"},
		Retention:   jetstream.LimitsPolicy,
		Storage:     jetstream.FileStorage,
		Duplicates:  10 * time.Minute,
		MaxAge:      7 * 24 * time.Hour,
	}); err != nil {
		nc.Close()
		return nil, fmt.Errorf("streaming: ensure stream %s: %w", bootstrap.JetStreamWALStreamName, err)
	}
	kv, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:  bootstrap.JetStreamLeaderBucket,
		TTL:     5 * time.Second,
		Storage: jetstream.MemoryStorage,
	})
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("streaming: ensure KV %s: %w", bootstrap.JetStreamLeaderBucket, err)
	}
	return &NATSStreamBus{
		Conn:     nc,
		JS:       js,
		LeaderKV: kv,
	}, nil
}

func (b *NATSStreamBus) Close() {
	if b != nil && b.Conn != nil {
		b.Conn.Close()
	}
}

// PublishWALEvent publishes a relayed PostgreSQL WAL event to NATS JetStream using
// `Nats-Msg-Id: <event_id>` for deterministic 10-minute deduplication across leader failovers.
func (b *NATSStreamBus) PublishWALEvent(ctx context.Context, ev RelayedWALEvent) (*jetstream.PubAck, error) {
	wire, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	return b.JS.Publish(ctx, ev.NATSSubject, wire, jetstream.WithMsgID(ev.EventID))
}

// GraphAssertionWatermark returns the exact stream sequence and timestamp of the latest
// `openmsp.*.graph_assertions` message on `OPENMSP_WAL` (ignoring unrelated `work_items` sequences).
func (b *NATSStreamBus) GraphAssertionWatermark(ctx context.Context) (uint64, time.Time, bool) {
	if b == nil || b.JS == nil {
		return 0, time.Time{}, false
	}
	qCtx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	stream, err := b.JS.Stream(qCtx, bootstrap.JetStreamWALStreamName)
	if err != nil {
		return 0, time.Time{}, false
	}
	raw, err := stream.GetLastMsgForSubject(qCtx, "openmsp.*.graph_assertions")
	if err != nil {
		if errors.Is(err, jetstream.ErrMsgNotFound) {
			return 0, time.Time{}, true
		}
		return 0, time.Time{}, false
	}
	return raw.Sequence, raw.Time.UTC(), true
}

// FetchAuthorizedDeltas reads ordered deltas from `OPENMSP_WAL` with sequence > `afterSeq`,
// filtering strictly by `authorizedTenants`, `canViewVisibility`, and optional `isEphemeralTenant` (`require_jit_for_msp`).
func (b *NATSStreamBus) FetchAuthorizedDeltas(
	ctx context.Context,
	afterSeq uint64,
	maxBatch int,
	authorizedTenants map[string]bool,
	isEphemeralTenant func(tenantID string) bool,
	canViewVisibility func(vis v1.VisibilityTier) bool,
) ([]*v1.EntityDelta, uint64, error) {
	if maxBatch <= 0 {
		maxBatch = 128
	}
	stream, err := b.JS.Stream(ctx, bootstrap.JetStreamWALStreamName)
	if err != nil {
		return nil, afterSeq, err
	}
	info, err := stream.Info(ctx)
	if err != nil {
		return nil, afterSeq, err
	}
	if info.State.Msgs == 0 || info.State.LastSeq <= afterSeq {
		return nil, afterSeq, nil
	}

	cfg := jetstream.OrderedConsumerConfig{
		FilterSubjects: []string{"openmsp.>"},
		DeliverPolicy:  jetstream.DeliverAllPolicy,
	}
	if afterSeq > 0 {
		cfg.DeliverPolicy = jetstream.DeliverByStartSequencePolicy
		cfg.OptStartSeq = afterSeq + 1
	}
	cons, err := stream.OrderedConsumer(ctx, cfg)
	if err != nil {
		return nil, afterSeq, err
	}

	batch, err := cons.FetchNoWait(maxBatch)
	if err != nil {
		return nil, afterSeq, err
	}

	var out []*v1.EntityDelta
	highestSeq := afterSeq
	for msg := range batch.Messages() {
		if msg == nil {
			continue
		}
		meta, mErr := msg.Metadata()
		if mErr != nil {
			continue
		}
		seq := meta.Sequence.Stream
		if seq > highestSeq {
			highestSeq = seq
		}
		var ev RelayedWALEvent
		if uErr := json.Unmarshal(msg.Data(), &ev); uErr != nil {
			continue
		}
		if !authorizedTenants[ev.TenantID] {
			continue
		}
		delta := walEventToEntityDelta(seq, ev, isEphemeralTenant != nil && isEphemeralTenant(ev.TenantID))
		delta = FilterDeltaForVisibility(delta, ev, canViewVisibility)
		if delta != nil {
			out = append(out, delta)
		}
	}
	return out, highestSeq, batch.Error()
}

// FilterDeltaForVisibility redacts or converts a delta to `DELTA_KIND_DELETE` when a
// subscriber is not permitted to view the new `VisibilityTier` (e.g., when an MSP
// engineer tightens a work item from `client_visible` to `msp_internal`).
func FilterDeltaForVisibility(delta *v1.EntityDelta, ev RelayedWALEvent, canView func(v1.VisibilityTier) bool) *v1.EntityDelta {
	if delta == nil || canView == nil {
		return delta
	}
	if wi := delta.GetWorkItem(); wi != nil && !canView(wi.Visibility) {
		if ev.PreviousVisibility != "" && ev.PreviousVisibility != ev.Visibility {
			delta.Kind = v1.DeltaKind_DELTA_KIND_DELETE
			delta.Payload = nil
			return delta
		}
		return nil
	}
	return delta
}

func walEventToEntityDelta(seq uint64, ev RelayedWALEvent, ramOnly bool) *v1.EntityDelta {
	kind := v1.DeltaKind_DELTA_KIND_UPSERT
	if ev.Operation == "delete" {
		kind = v1.DeltaKind_DELTA_KIND_DELETE
	}
	var coll v1.SyncCollection
	switch ev.EntityType {
	case "work_item":
		coll = v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS
	case "alarm":
		coll = v1.SyncCollection_SYNC_COLLECTION_ALARMS
	case "approval_request":
		coll = v1.SyncCollection_SYNC_COLLECTION_APPROVALS
	default:
		// Topology `graph_assertion` messages are consumed by Neo4j projectors, not browser TanStack DB sync collections.
		return nil
	}

	d := &v1.EntityDelta{
		JetstreamSeq:     seq,
		TenantId:         ev.TenantID,
		Collection:       coll,
		EntityId:         ev.EntityID,
		EntityVersion:    ev.EntityVersion,
		Kind:             kind,
		EphemeralRamOnly: ramOnly,
		EmittedAt:        timestamppb.Now(),
	}

	if coll == v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS && len(ev.TokenizedPayload) > 0 {
		var p struct {
			ID             string `json:"id"`
			TenantID       string `json:"tenant_id"`
			DisplayKey     string `json:"display_key"`
			Kind           int32  `json:"kind"`
			Title          string `json:"title"`
			DescriptionMD  string `json:"description_md"`
			LifecycleState string `json:"lifecycle_state"`
			Severity       int32  `json:"severity"`
			Priority       int32  `json:"priority"`
			Visibility     int32  `json:"visibility"`
			Version        int64  `json:"version"`
		}
		if json.Unmarshal(ev.TokenizedPayload, &p) == nil && p.ID != "" {
			d.Payload = &v1.EntityDelta_WorkItem{
				WorkItem: &v1.WorkItem{
					Id:                     p.ID,
					TenantId:               p.TenantID,
					DisplayKey:             p.DisplayKey,
					Kind:                   v1.WorkItemKind(p.Kind),
					Title:                  p.Title,
					DescriptionTokenizedMd: p.DescriptionMD,
					LifecycleState:         p.LifecycleState,
					Severity:               v1.SeverityLevel(p.Severity),
					Priority:               p.Priority,
					Visibility:             v1.VisibilityTier(p.Visibility),
					Version:                p.Version,
				},
			}
		}
	}
	return d
}
