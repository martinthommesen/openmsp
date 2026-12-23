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
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ErrCursorOutOfRange signals that a subscriber's `afterSeq + 1` has already been
// evicted past `OPENMSP_WAL`'s `FirstSeq`, requiring a `DELTA_KIND_RESET_REQUIRED` full resync.
var ErrCursorOutOfRange = errors.New("streaming: requested cursor sequence has been evicted past stream FirstSeq")

// SyncFilterSubjects scopes UI/Sync JetStream consumers strictly to operational
// collections + control tombstones, completely excluding high-churn `graph_assertions`.
var SyncFilterSubjects = []string{
	"openmsp.*.work_items",
	"openmsp.*.alarms",
	"openmsp.*.approvals",
	"openmsp.*.control",
}

var deltaProtoUnmarshal = protojson.UnmarshalOptions{DiscardUnknown: true}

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

type NATSBusConfig struct {
	URL           string
	Token         string
	CredsFile     string
	TLSCACertFile string
	Replicas      int
}

// NATSStreamBus wraps a NATS JetStream connection, the `OPENMSP_WAL` durable stream,
// and the `openmsp_leaders` KV lease bucket.
type NATSStreamBus struct {
	Conn           *nats.Conn
	JS             jetstream.JetStream
	LeaderKV       jetstream.KeyValue
	BrowserCacheKV jetstream.KeyValue
}

func ConnectNATSStreamBus(ctx context.Context, natsURL, natsToken, credsFile string) (*NATSStreamBus, error) {
	return ConnectNATSStreamBusWithOptions(ctx, NATSBusConfig{
		URL:       natsURL,
		Token:     natsToken,
		CredsFile: credsFile,
		Replicas:  1,
	})
}

func ConnectNATSStreamBusWithOptions(ctx context.Context, cfg NATSBusConfig) (*NATSStreamBus, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, errors.New("streaming: NATSURL is required")
	}
	var opts []nats.Option
	if strings.TrimSpace(cfg.Token) != "" {
		opts = append(opts, nats.Token(strings.TrimSpace(cfg.Token)))
	}
	if strings.TrimSpace(cfg.CredsFile) != "" {
		opts = append(opts, nats.UserCredentials(strings.TrimSpace(cfg.CredsFile)))
	}
	lowerURL := strings.ToLower(strings.TrimSpace(cfg.URL))
	usesNATSTLS := strings.Contains(lowerURL, "tls://") || strings.Contains(lowerURL, "wss://")
	if strings.TrimSpace(cfg.TLSCACertFile) != "" && usesNATSTLS {
		opts = append(opts, nats.RootCAs(strings.TrimSpace(cfg.TLSCACertFile)))
	}
	nc, err := nats.Connect(cfg.URL, opts...)
	if err != nil {
		return nil, fmt.Errorf("streaming: connect NATS: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("streaming: init JetStream: %w", err)
	}

	replicas := cfg.Replicas
	if replicas <= 0 {
		replicas = 1
	}

	// Ensure stream & KV bucket exist (idempotent with openmsp-bootstrap)
	if _, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:       bootstrap.JetStreamWALStreamName,
		Subjects:   []string{"openmsp.>"},
		Retention:  jetstream.LimitsPolicy,
		Storage:    jetstream.FileStorage,
		Replicas:   replicas,
		Duplicates: 1 * time.Hour,
		MaxAge:     7 * 24 * time.Hour,
	}); err != nil {
		nc.Close()
		return nil, fmt.Errorf("streaming: ensure stream %s: %w", bootstrap.JetStreamWALStreamName, err)
	}
	kv, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   bootstrap.JetStreamLeaderBucket,
		TTL:      5 * time.Second,
		Storage:  jetstream.FileStorage,
		Replicas: replicas,
	})
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("streaming: ensure KV %s: %w", bootstrap.JetStreamLeaderBucket, err)
	}
	browserKV, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   "openmsp_browser_cache_nonces",
		TTL:      12 * time.Hour,
		Storage:  jetstream.MemoryStorage,
		Replicas: replicas,
	})
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("streaming: ensure KV openmsp_browser_cache_nonces: %w", err)
	}
	return &NATSStreamBus{
		Conn:           nc,
		JS:             js,
		LeaderKV:       kv,
		BrowserCacheKV: browserKV,
	}, nil
}

func (b *NATSStreamBus) Close() {
	if b != nil && b.Conn != nil {
		b.Conn.Close()
	}
}

// PublishWALEvent publishes a relayed PostgreSQL WAL event to NATS JetStream using
// `Nats-Msg-Id: <event_id>` for deterministic 1-hour deduplication across leader failovers.
func (b *NATSStreamBus) PublishWALEvent(ctx context.Context, ev RelayedWALEvent) (*jetstream.PubAck, error) {
	wire, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	return b.JS.Publish(ctx, ev.NATSSubject, wire, jetstream.WithMsgID(ev.EventID))
}

// PublishScopeTombstone publishes an immediate cross-pod control tombstone (`openmsp.<tenantID>.control`)
// onto NATS JetStream so every stateless control-plane pod's shared fan-out iterator broadcasts
// `DELTA_KIND_TOMBSTONE_SCOPE` across `WORK_ITEMS`, `ALARMS`, and `APPROVALS` (e.g., on `RevokeJitElevation`).
func (b *NATSStreamBus) PublishScopeTombstone(ctx context.Context, eventID, tenantID, reason string) (uint64, error) {
	if b == nil || b.JS == nil {
		return 0, nil
	}
	payload, _ := json.Marshal(map[string]any{
		"reason":      reason,
		"collections": []string{"WORK_ITEMS", "ALARMS", "APPROVALS"},
	})
	ack, err := b.PublishWALEvent(ctx, RelayedWALEvent{
		EventID:          eventID,
		TenantID:         tenantID,
		NATSSubject:      fmt.Sprintf("openmsp.%s.control", tenantID),
		Visibility:       "public_requester",
		EntityType:       "tenant_scope",
		EntityID:         "*",
		EntityVersion:    1,
		Operation:        "delete",
		TokenizedPayload: payload,
		CEType:           "io.openmsp.v1.scope.tombstoned",
		CreatedAt:        time.Now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return 0, err
	}
	return ack.Sequence, nil
}

// PurgeTenantSubjects removes all retained JetStream messages under `openmsp.<tenantID>.>`
// upon irreversible tenant offboarding / crypto-shredding.
func (b *NATSStreamBus) PurgeTenantSubjects(ctx context.Context, tenantID string) error {
	if b == nil || b.JS == nil || strings.TrimSpace(tenantID) == "" {
		return nil
	}
	stream, err := b.JS.Stream(ctx, bootstrap.JetStreamWALStreamName)
	if err != nil {
		return err
	}
	return stream.Purge(ctx, jetstream.WithPurgeSubject(fmt.Sprintf("openmsp.%s.>", strings.TrimSpace(tenantID))))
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

// ValidateStreamCursorRange verifies that `afterSeq + 1` has not been evicted past `FirstSeq`.
func ValidateStreamCursorRange(afterSeq, firstSeq, totalMsgs uint64) error {
	if afterSeq > 0 && totalMsgs > 0 && afterSeq+1 < firstSeq {
		return ErrCursorOutOfRange
	}
	return nil
}

// RunPodSyncFanout runs ONE long-lived ordered JetStream pull iterator per control-plane pod
// (filtered strictly to `SyncFilterSubjects`, excluding `graph_assertions`), delivering every
// operational delta and control tombstone into the pod's in-process broadcast fan-out ring
// with zero per-browser JetStream consumer overhead (**Hardening-Q2**).
func (b *NATSStreamBus) RunPodSyncFanout(ctx context.Context, startAfterSeq uint64, onEvent func(seq uint64, ev RelayedWALEvent)) error {
	if b == nil || b.JS == nil || onEvent == nil {
		return nil
	}
	curSeq := startAfterSeq
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		stream, err := b.JS.Stream(ctx, bootstrap.JetStreamWALStreamName)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(400 * time.Millisecond):
				continue
			}
		}

		ocfg := jetstream.OrderedConsumerConfig{
			FilterSubjects: SyncFilterSubjects,
			DeliverPolicy:  jetstream.DeliverAllPolicy,
		}
		if curSeq > 0 {
			if info, iErr := stream.Info(ctx); iErr == nil && info.State.Msgs > 0 && curSeq+1 < info.State.FirstSeq {
				curSeq = info.State.FirstSeq - 1
			}
			ocfg.DeliverPolicy = jetstream.DeliverByStartSequencePolicy
			ocfg.OptStartSeq = curSeq + 1
		}

		cons, err := stream.OrderedConsumer(ctx, ocfg)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(400 * time.Millisecond):
				continue
			}
		}

		iter, err := cons.Messages(
			jetstream.PullMaxMessages(128),
			jetstream.PullExpiry(5*time.Second),
		)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(400 * time.Millisecond):
				continue
			}
		}
		stopIter := context.AfterFunc(ctx, func() {
			iter.Stop()
		})

		for {
			msg, nErr := iter.Next()
			if nErr != nil {
				break
			}
			if msg == nil {
				continue
			}
			meta, mErr := msg.Metadata()
			if mErr != nil {
				continue
			}
			seq := meta.Sequence.Stream
			if seq > curSeq {
				curSeq = seq
			}
			var ev RelayedWALEvent
			if json.Unmarshal(msg.Data(), &ev) == nil {
				onEvent(seq, ev)
			}
		}
		stopIter()
		iter.Stop()

		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// FetchAuthorizedDeltas performs paginated, subject-filtered catch-up from `OPENMSP_WAL`
// for `afterSeq < seq <= LastSeq` (used on initial connect / reconnect when a client cursor
// predates the pod's in-memory broadcast ring), returning `ErrCursorOutOfRange` when
// `afterSeq + 1 < FirstSeq` (**Hardening-Q2**).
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
	if err := ValidateStreamCursorRange(afterSeq, info.State.FirstSeq, info.State.Msgs); err != nil {
		return nil, afterSeq, err
	}
	if info.State.Msgs == 0 || info.State.LastSeq <= afterSeq {
		return nil, afterSeq, nil
	}

	targetLastSeq := info.State.LastSeq
	cfg := jetstream.OrderedConsumerConfig{
		FilterSubjects:    SyncFilterSubjects,
		DeliverPolicy:     jetstream.DeliverAllPolicy,
		InactiveThreshold: 15 * time.Second,
	}
	if afterSeq > 0 {
		cfg.DeliverPolicy = jetstream.DeliverByStartSequencePolicy
		cfg.OptStartSeq = afterSeq + 1
	}
	cons, err := stream.OrderedConsumer(ctx, cfg)
	if err != nil {
		return nil, afterSeq, err
	}
	defer func() {
		if info := cons.CachedInfo(); info != nil && info.Name != "" {
			delCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = stream.DeleteConsumer(delCtx, info.Name)
			cancel()
		}
	}()

	var out []*v1.EntityDelta
	highestSeq := afterSeq
	pageFetch := max(256, maxBatch*2)

	for highestSeq < targetLastSeq && len(out) < maxBatch {
		batch, fErr := cons.Fetch(pageFetch, jetstream.FetchMaxWait(250*time.Millisecond))
		if fErr != nil {
			if errors.Is(fErr, context.DeadlineExceeded) || errors.Is(fErr, jetstream.ErrNoMessages) {
				break
			}
			return out, highestSeq, fErr
		}
		gotMsg := false
		for msg := range batch.Messages() {
			if msg == nil {
				continue
			}
			gotMsg = true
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
			ramOnly := isEphemeralTenant != nil && isEphemeralTenant(ev.TenantID)
			for _, delta := range WALEventToEntityDeltas(seq, ev, ramOnly) {
				filtered := FilterDeltaForVisibility(delta, ev, canViewVisibility)
				if filtered != nil {
					out = append(out, filtered)
				}
			}
			if len(out) >= maxBatch || highestSeq >= targetLastSeq {
				break
			}
		}
		if bErr := batch.Error(); bErr != nil && !errors.Is(bErr, jetstream.ErrNoMessages) && !errors.Is(bErr, context.DeadlineExceeded) {
			return out, highestSeq, bErr
		}
		if !gotMsg {
			// Remaining sequences up to targetLastSeq were filtered out (e.g. `graph_assertions`).
			if len(out) == 0 {
				highestSeq = targetLastSeq
			}
			break
		}
	}
	return out, highestSeq, nil
}

func parseWALVisibilityTier(raw string, fallback v1.VisibilityTier) v1.VisibilityTier {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "msp_internal":
		return v1.VisibilityTier_VISIBILITY_TIER_MSP_INTERNAL
	case "tenant_internal":
		return v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL
	case "public_requester", "client_visible":
		return v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER
	default:
		if fallback != v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
			return fallback
		}
		return postgres.FromSQLVisibility(raw)
	}
}

// FilterDeltaForVisibility redacts or converts a delta to a stripped `DELTA_KIND_DELETE`
// tombstone whenever a subscriber is not permitted to view the event's `VisibilityTier`
// (for example, when an MSP engineer tightens a work item from `public_requester` or
// `tenant_internal` to `msp_internal`).
func FilterDeltaForVisibility(delta *v1.EntityDelta, ev RelayedWALEvent, canView func(v1.VisibilityTier) bool) *v1.EntityDelta {
	if delta == nil || canView == nil {
		return delta
	}
	if delta.Kind == v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE || delta.Kind == v1.DeltaKind_DELTA_KIND_RESET_REQUIRED {
		return delta
	}

	evVis := parseWALVisibilityTier(ev.Visibility, v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL)
	if wi := delta.GetWorkItem(); wi != nil && wi.Visibility != v1.VisibilityTier_VISIBILITY_TIER_UNSPECIFIED {
		evVis = wi.Visibility
	}

	if !canView(evVis) {
		if strings.TrimSpace(ev.PreviousVisibility) != "" && ev.PreviousVisibility != ev.Visibility {
			prevVis := parseWALVisibilityTier(ev.PreviousVisibility, v1.VisibilityTier_VISIBILITY_TIER_PUBLIC_REQUESTER)
			if canView(prevVis) {
				delta.Kind = v1.DeltaKind_DELTA_KIND_DELETE
				delta.Payload = nil
				return delta
			}
		}
		return nil
	}
	return delta
}

// WALEventToEntityDeltas converts a relayed WAL envelope into one or more typed `EntityDelta`
// protobuf messages (`WorkItem`, `Alarm`, `ApprovalRequestSummary`, or 3-collection `TOMBSTONE_SCOPE`).
func WALEventToEntityDeltas(seq uint64, ev RelayedWALEvent, ramOnly bool) []*v1.EntityDelta {
	if ev.EntityType == "tenant_scope" {
		ts := timestamppb.Now()
		colls := []v1.SyncCollection{
			v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS,
			v1.SyncCollection_SYNC_COLLECTION_ALARMS,
			v1.SyncCollection_SYNC_COLLECTION_APPROVALS,
		}
		out := make([]*v1.EntityDelta, 0, len(colls))
		for _, c := range colls {
			out = append(out, &v1.EntityDelta{
				JetstreamSeq:     seq,
				TenantId:         ev.TenantID,
				Collection:       c,
				EntityId:         "*",
				EntityVersion:    max(int64(1), ev.EntityVersion),
				Kind:             v1.DeltaKind_DELTA_KIND_TOMBSTONE_SCOPE,
				EphemeralRamOnly: true,
				EmittedAt:        ts,
			})
		}
		return out
	}

	single := walEventToEntityDelta(seq, ev, ramOnly)
	if single == nil {
		return nil
	}
	return []*v1.EntityDelta{single}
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

	emittedAt := timestamppb.Now()
	if ev.CreatedAt != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, ev.CreatedAt); err == nil {
			emittedAt = timestamppb.New(parsed)
		}
	}

	d := &v1.EntityDelta{
		JetstreamSeq:     seq,
		TenantId:         ev.TenantID,
		Collection:       coll,
		EntityId:         ev.EntityID,
		EntityVersion:    ev.EntityVersion,
		Kind:             kind,
		EphemeralRamOnly: ramOnly,
		EmittedAt:        emittedAt,
	}
	if kind == v1.DeltaKind_DELTA_KIND_DELETE || len(ev.TokenizedPayload) == 0 {
		return d
	}

	switch coll {
	case v1.SyncCollection_SYNC_COLLECTION_WORK_ITEMS:
		var wi v1.WorkItem
		if err := deltaProtoUnmarshal.Unmarshal(ev.TokenizedPayload, &wi); err == nil && wi.Id != "" {
			d.Payload = &v1.EntityDelta_WorkItem{WorkItem: &wi}
			return d
		}
		// Fallback for compact map JSON fixtures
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

	case v1.SyncCollection_SYNC_COLLECTION_ALARMS:
		var al v1.Alarm
		if err := deltaProtoUnmarshal.Unmarshal(ev.TokenizedPayload, &al); err == nil && al.Id != "" {
			d.Payload = &v1.EntityDelta_Alarm{Alarm: &al}
		}

	case v1.SyncCollection_SYNC_COLLECTION_APPROVALS:
		var apr v1.ApprovalRequestSummary
		if err := deltaProtoUnmarshal.Unmarshal(ev.TokenizedPayload, &apr); err == nil && apr.Id != "" {
			d.Payload = &v1.EntityDelta_Approval{Approval: &apr}
		}
	}
	return d
}
