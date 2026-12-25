package streaming

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pglogrepl"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/martinthommesen/openmsp/internal/drivers"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/nats-io/nats.go/jetstream"
)

const (
	DefaultReplicationSlot          = drivers.DefaultWALSlot
	DefaultPublicationName          = "openmsp_wal_pub"
	WALRelayLeaderKey               = "wal_relay"
	MaxJetStreamWALPayloadBytes     = 768 * 1024         // Guard below NATS 1 MiB ErrMaxPayload ceiling
	DefaultWALPartitionRetainWindow = 8 * 24 * time.Hour // Strictly >= JetStream 7-day MaxAge (`B12`)
	DefaultOutboxCatchUpBatchSize   = 500
)

type WALRelayConfig struct {
	InstanceID             string
	ReplicationDSN         string // Direct connection to Primary RW `:5432` as `openmsp_wal_replicator` (bypasses PgBouncer!)
	SlotName               string
	PublicationName        string
	Bus                    *NATSStreamBus
	AppStore               *postgres.Store // Used for TOAST payload hydration, outbox catch-up & rolling monthly partition maintenance
	PartitionRetainWindow  time.Duration
	PartitionCheckInterval time.Duration
	Logger                 *slog.Logger
}

// WALRelay streams committed `wal_relay_events` inserts in physical PostgreSQL WAL
// commit-LSN order via `pgoutput` logical replication directly into NATS JetStream,
// coordinated by a single-active NATS KV leader lease (`openmsp_leaders/wal_relay`).
type WALRelay struct {
	cfg            WALRelayConfig
	relayedEvents  atomic.Uint64
	ackedLSN       atomic.Uint64
	listOutboxFn   func(ctx context.Context, after, through int64, limit int) ([]postgres.WALRelayOutboxRow, error)
	publishEventFn func(ctx context.Context, ev RelayedWALEvent) (*jetstream.PubAck, error)
}

func NewWALRelay(cfg WALRelayConfig) (*WALRelay, error) {
	if strings.TrimSpace(cfg.ReplicationDSN) == "" {
		return nil, errors.New("wal_relay: ReplicationDSN is required")
	}
	if cfg.Bus == nil {
		return nil, errors.New("wal_relay: NATSStreamBus is required")
	}
	if strings.TrimSpace(cfg.InstanceID) == "" {
		cfg.InstanceID = "wal-relay-" + id.NewV7()
	}
	slot, err := drivers.ResolveWALSlot(cfg.SlotName)
	if err != nil {
		return nil, err
	}
	cfg.SlotName = slot
	if strings.TrimSpace(cfg.PublicationName) == "" {
		cfg.PublicationName = DefaultPublicationName
	}
	if cfg.PartitionRetainWindow <= 0 {
		cfg.PartitionRetainWindow = DefaultWALPartitionRetainWindow
	}
	if cfg.PartitionCheckInterval <= 0 {
		cfg.PartitionCheckInterval = 10 * time.Minute
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &WALRelay{cfg: cfg}, nil
}

func (r *WALRelay) RelayedCount() uint64 {
	return r.relayedEvents.Load()
}

func (r *WALRelay) AckedLSN() pglogrepl.LSN {
	return pglogrepl.LSN(r.ackedLSN.Load())
}

func ensureReplicationQueryParam(dsn string) (string, error) {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", err
		}
		q := u.Query()
		if q.Get("replication") == "" {
			q.Set("replication", "database")
			u.RawQuery = q.Encode()
		}
		return u.String(), nil
	}
	if !strings.Contains(dsn, "replication=") {
		return dsn + " replication=database", nil
	}
	return dsn, nil
}

// Run participates in the NATS JetStream KV leader election (`openmsp_leaders/wal_relay`)
// and streams `pgoutput` WAL commits while holding the active lease.
func (r *WALRelay) Run(ctx context.Context) error {
	return RunWithKVLeaderLease(
		ctx,
		r.cfg.Bus.LeaderKV,
		WALRelayLeaderKey,
		r.cfg.InstanceID,
		1200*time.Millisecond,
		400*time.Millisecond,
		r.runLeaderSession,
	)
}

func parsePGServerVersionNum(raw string) int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	// Parse human-readable ParameterStatus("server_version") like "17.4 (Debian 17.4-1)".
	firstToken := strings.Fields(s)[0]
	parts := strings.Split(firstToken, ".")
	major, err := strconv.Atoi(parts[0])
	if err != nil || major <= 0 {
		return 0
	}
	minor := 0
	if len(parts) > 1 {
		if m, mErr := strconv.Atoi(parts[1]); mErr == nil && m >= 0 {
			minor = m
		}
	}
	return major*10000 + minor
}

func detectPGServerVersionNum(ctx context.Context, conn *pgconn.PgConn) int {
	if conn == nil {
		return 0
	}
	if results, err := conn.Exec(ctx, "SHOW server_version_num").ReadAll(); err == nil &&
		len(results) > 0 && len(results[0].Rows) > 0 && len(results[0].Rows[0]) > 0 {
		if v := parsePGServerVersionNum(string(results[0].Rows[0][0])); v > 0 {
			return v
		}
	}
	return parsePGServerVersionNum(conn.ParameterStatus("server_version"))
}

func isSlotAlreadyExistsErr(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42710" {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "42710") || strings.Contains(msg, "already exists")
}

func isUnsupportedFailoverOptionErr(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "42601" || pgErr.Code == "0A000") {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "syntax error") ||
		strings.Contains(msg, "unrecognized") ||
		(strings.Contains(msg, "failover") && strings.Contains(msg, "not supported"))
}

// ReconcileOutboxCatchUp runs only for a slot gap. Retained slots resume at
// their confirmed flush position without any competing timestamp scan.
func (r *WALRelay) ReconcileOutboxCatchUp(ctx context.Context, through int64) (int, error) {
	list := r.listOutboxFn
	if list == nil {
		list = r.cfg.AppStore.ListPendingDeliveries
	}
	var after int64
	published := 0
	for after < through {
		rows, err := list(ctx, after, through, DefaultOutboxCatchUpBatchSize)
		if err != nil {
			return published, fmt.Errorf("read relay deliveries: %w", err)
		}
		if len(rows) == 0 {
			break
		}
		events := make([]RelayedWALEvent, 0, len(rows))
		for _, row := range rows {
			if row.Position <= after || row.Position > through || row.EventID == "" || row.NATSSubject == "" {
				return published, fmt.Errorf("invalid relay delivery at position %d", row.Position)
			}
			after = row.Position
			ev := RelayedWALEvent{
				EventID:            row.EventID,
				TenantID:           row.TenantID,
				NATSSubject:        row.NATSSubject,
				Visibility:         row.Visibility,
				PreviousVisibility: row.PreviousVisibility,
				EntityType:         row.EntityType,
				EntityID:           row.EntityID,
				EntityVersion:      row.EntityVersion,
				Operation:          row.Operation,
				TokenizedPayload:   json.RawMessage(row.TokenizedPayload),
				CEType:             row.CEType,
				TraceID:            row.TraceID,
				CreatedAt:          row.CreatedAt.UTC().Format(time.RFC3339Nano),
			}
			events = append(events, boundWALPayloadSize(ev))
		}
		n, err := r.publishBatch(ctx, events)
		published += n
		if err != nil {
			return published, err
		}
	}
	return published, nil
}

// A slot can overlap completed recovery or an unconfirmed ACK. Filter this
// commit once, retaining the exact order of its remaining changes.
func (r *WALRelay) publishSlotCommit(ctx context.Context, events []RelayedWALEvent) error {
	if len(events) == 0 {
		return nil
	}
	ids := make([]string, len(events))
	for i, event := range events {
		ids[i] = event.EventID
	}
	pending, err := r.cfg.AppStore.PendingWALIDs(ctx, ids)
	if err != nil {
		return fmt.Errorf("read pending relay IDs: %w", err)
	}
	remaining := events[:0]
	for _, event := range events {
		if pending[event.EventID] {
			remaining = append(remaining, event)
		}
	}
	_, err = r.publishBatch(ctx, remaining)
	return err
}

// Each delivery is retained until JetStream returns a durable receipt.
// Record successful prefixes even when the next publish fails.
func (r *WALRelay) publishBatch(ctx context.Context, events []RelayedWALEvent) (int, error) {
	receipts := make([]postgres.WALReceipt, 0, len(events))
	publish := r.publishEventFn
	if publish == nil {
		publish = r.cfg.Bus.PublishWALEvent
	}
	published := 0
	var publishErr error
	for _, ev := range events {
		if err := ctx.Err(); err != nil {
			publishErr = err
			break
		}
		ack, err := publish(ctx, ev)
		if err != nil {
			publishErr = fmt.Errorf("publish relay event %s: %w", ev.EventID, err)
			break
		}
		if ack == nil || ack.Sequence == 0 {
			publishErr = fmt.Errorf("missing JetStream receipt for %s", ev.EventID)
			break
		}
		receipts = append(receipts, postgres.WALReceipt{EventID: ev.EventID, Sequence: ack.Sequence})
		if !ack.Duplicate {
			published++
			r.relayedEvents.Add(1)
		}
	}
	if len(receipts) > 0 && r.cfg.AppStore != nil {
		if err := r.cfg.AppStore.AcknowledgeWAL(ctx, receipts); err != nil {
			return published, errors.Join(publishErr, fmt.Errorf("acknowledge relay events: %w", err))
		}
	}
	return published, publishErr
}

func (r *WALRelay) runLeaderSession(ctx context.Context) error {
	// Create partitions before decoding. Prune only after the relay catches up.
	r.runPartitionMaintenance(ctx, false)

	replDSN, err := ensureReplicationQueryParam(r.cfg.ReplicationDSN)
	if err != nil {
		return err
	}
	conn, err := pgconn.Connect(ctx, replDSN)
	if err != nil {
		return fmt.Errorf("wal_relay connect replication: %w", err)
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = conn.Close(closeCtx)
		cancel()
	}()

	sysIdent, err := pglogrepl.IdentifySystem(ctx, conn)
	if err != nil {
		return fmt.Errorf("wal_relay IdentifySystem: %w", err)
	}

	// PostgreSQL 17 added synchronized logical failover slots.
	pgVersionNum := detectPGServerVersionNum(ctx, conn)
	wantFailover := pgVersionNum >= 170000

	if r.cfg.AppStore == nil {
		return errors.New("wal_relay: missing outbox store")
	}
	needsRecovery, err := r.cfg.AppStore.PrepareRelaySlot(ctx, r.cfg.SlotName)
	if err != nil {
		return fmt.Errorf("prepare relay recovery: %w", err)
	}
	_, slotErr := pglogrepl.CreateReplicationSlot(ctx, conn, r.cfg.SlotName, "pgoutput", pglogrepl.CreateReplicationSlotOptions{
		Temporary: false,
		Mode:      pglogrepl.LogicalReplication,
		Failover:  wantFailover,
	})
	if slotErr != nil && wantFailover && !isSlotAlreadyExistsErr(slotErr) && isUnsupportedFailoverOptionErr(slotErr) {
		r.cfg.Logger.Warn("wal_relay_failover_slot_option_unsupported_fallback",
			"slot", r.cfg.SlotName,
			"server_version_num", pgVersionNum,
			"error", slotErr,
		)
		wantFailover = false
		_, slotErr = pglogrepl.CreateReplicationSlot(ctx, conn, r.cfg.SlotName, "pgoutput", pglogrepl.CreateReplicationSlotOptions{
			Temporary: false,
			Mode:      pglogrepl.LogicalReplication,
		})
	}
	slotRecreated := slotErr == nil
	if slotErr != nil && !isSlotAlreadyExistsErr(slotErr) {
		return fmt.Errorf("wal_relay CreateReplicationSlot(%s): %w", r.cfg.SlotName, slotErr)
	}
	if !slotRecreated && wantFailover {
		if _, alterErr := conn.Exec(ctx, fmt.Sprintf("ALTER_REPLICATION_SLOT %s (FAILOVER true)", r.cfg.SlotName)).ReadAll(); alterErr != nil {
			r.cfg.Logger.Warn("wal_relay_alter_slot_failover_skipped",
				"slot", r.cfg.SlotName,
				"error", alterErr,
			)
		}
	}

	if slotRecreated || needsRecovery {
		boundary, err := r.cfg.AppStore.RelayRecoveryBoundary(ctx)
		if err != nil {
			return err
		}
		n, err := r.ReconcileOutboxCatchUp(ctx, boundary)
		if err != nil {
			return fmt.Errorf("recover missing relay slot: %w", err)
		}
		if err := r.cfg.AppStore.FinishRelayRecovery(ctx); err != nil {
			return err
		}
		r.cfg.Logger.Info("wal_relay_recovered", "slot", r.cfg.SlotName, "through", boundary, "published", n)
	}

	// Passing `startLSN = 0` (`0/0`) instructs PostgreSQL to resume strictly from the slot's
	// durable `confirmed_flush_lsn` so zero unacked commits are ever skipped across failovers!
	err = pglogrepl.StartReplication(ctx, conn, r.cfg.SlotName, 0, pglogrepl.StartReplicationOptions{
		PluginArgs: []string{
			"proto_version '1'",
			fmt.Sprintf("publication_names '%s'", r.cfg.PublicationName),
		},
	})
	if err != nil {
		return fmt.Errorf("wal_relay StartReplication: %w", err)
	}

	r.cfg.Logger.Info("wal_relay_leader_active",
		"instance_id", r.cfg.InstanceID,
		"slot", r.cfg.SlotName,
		"failover_enabled", wantFailover,
		"slot_recreated", slotRecreated,
		"system_id", sysIdent.SystemID,
		"xlog_pos", sysIdent.XLogPos.String(),
	)

	relations := make(map[uint32]*pglogrepl.RelationMessage)
	var pendingTx []RelayedWALEvent
	// CRITICAL: Start each session at `0` so we NEVER acknowledge a stale LSN from a
	// previous session before processing this session's buffered WAL stream!
	var lastConfirmedLSN pglogrepl.LSN = 0
	caughtUpIdle := false

	standbyTicker := time.NewTicker(4 * time.Second)
	defer standbyTicker.Stop()
	maintTicker := time.NewTicker(r.cfg.PartitionCheckInterval)
	defer maintTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-maintTicker.C:
			r.runPartitionMaintenance(ctx, caughtUpIdle || (lastConfirmedLSN >= sysIdent.XLogPos && lastConfirmedLSN > 0))
		case <-standbyTicker.C:
			// Always send heartbeat with the FROZEN `lastConfirmedLSN` (even while `inTx == true`)
			// so PostgreSQL's 60s `wal_sender_timeout` never kills an active large transaction
			// while `WALFlushPosition` remains strictly pinned to the last JetStream-acked commit!
			_ = pglogrepl.SendStandbyStatusUpdate(ctx, conn, pglogrepl.StandbyStatusUpdate{
				WALWritePosition: lastConfirmedLSN,
				WALFlushPosition: lastConfirmedLSN,
				WALApplyPosition: lastConfirmedLSN,
			})
		default:
		}

		recvCtx, cancelRecv := context.WithDeadline(ctx, time.Now().Add(600*time.Millisecond))
		rawMsg, err := conn.ReceiveMessage(recvCtx)
		cancelRecv()
		if err != nil {
			if pgconn.Timeout(err) {
				caughtUpIdle = true
				continue
			}
			return err
		}

		if errMsg, ok := rawMsg.(*pgproto3.ErrorResponse); ok {
			return fmt.Errorf("wal_relay postgres replication error %s: %s", errMsg.Code, errMsg.Message)
		}
		cd, ok := rawMsg.(*pgproto3.CopyData)
		if !ok || len(cd.Data) == 0 {
			continue
		}

		switch cd.Data[0] {
		case pglogrepl.PrimaryKeepaliveMessageByteID:
			pkm, err := pglogrepl.ParsePrimaryKeepaliveMessage(cd.Data[1:])
			if err != nil {
				return fmt.Errorf("parse keepalive: %w", err)
			}
			// NEVER fast-forward `lastConfirmedLSN` to `pkm.ServerWALEnd` ahead of processed
			// `XLogData` commits! Always reply with the frozen `lastConfirmedLSN` whenever
			// `pkm.ReplyRequested` is set (including during `inTx == true`) to prevent walsender timeouts.
			if pkm.ReplyRequested {
				if err := pglogrepl.SendStandbyStatusUpdate(ctx, conn, pglogrepl.StandbyStatusUpdate{
					WALWritePosition: lastConfirmedLSN,
					WALFlushPosition: lastConfirmedLSN,
					WALApplyPosition: lastConfirmedLSN,
				}); err != nil {
					return err
				}
			}

		case pglogrepl.XLogDataByteID:
			xld, err := pglogrepl.ParseXLogData(cd.Data[1:])
			if err != nil {
				return fmt.Errorf("parse XLogData: %w", err)
			}
			logicalMsg, err := pglogrepl.Parse(xld.WALData)
			if err != nil {
				return fmt.Errorf("parse pgoutput message: %w", err)
			}

			switch msg := logicalMsg.(type) {
			case *pglogrepl.RelationMessage:
				relations[msg.RelationID] = msg

			case *pglogrepl.BeginMessage:
				pendingTx = pendingTx[:0]

			case *pglogrepl.InsertMessage:
				rel, exists := relations[msg.RelationID]
				if !exists || msg.Tuple == nil {
					continue
				}
				if !strings.HasPrefix(rel.RelationName, "wal_relay_events") {
					continue
				}
				ev, toastPayload, decErr := decodeWALRelayInsertWithToast(rel, msg.Tuple)
				if decErr != nil {
					return fmt.Errorf("decode wal_relay_events tuple: %w", decErr)
				}
				if toastPayload {
					if r.cfg.AppStore == nil {
						return fmt.Errorf("wal_relay event %s has TOASTed payload but AppStore is nil", ev.EventID)
					}
					var createdAt time.Time
					if ev.CreatedAt != "" {
						createdAt, _ = parseWALTimestamp(ev.CreatedAt)
					}
					raw, fErr := r.cfg.AppStore.FetchWALRelayEventPayload(ctx, ev.EventID, createdAt)
					if fErr != nil {
						return fmt.Errorf("hydrate TOASTed wal_relay_events payload %s: %w", ev.EventID, fErr)
					}
					ev.TokenizedPayload = json.RawMessage(raw)
				}
				ev = boundWALPayloadSize(ev)
				pendingTx = append(pendingTx, ev)

			case *pglogrepl.CommitMessage:
				commitLSNStr := msg.CommitLSN.String()
				for i := range pendingTx {
					pendingTx[i].CommitLSN = commitLSNStr
				}
				if err := r.publishSlotCommit(ctx, pendingTx); err != nil {
					return err
				}

				// Every event in the committed transaction received a durable NATS JetStream PubAck!
				// Now and ONLY now advance `lastConfirmedLSN` and acknowledge to PostgreSQL!
				pendingTx = pendingTx[:0]
				endLSN := msg.TransactionEndLSN
				if endLSN == 0 {
					endLSN = msg.CommitLSN
				}
				if endLSN > lastConfirmedLSN {
					lastConfirmedLSN = endLSN
					r.ackedLSN.Store(uint64(lastConfirmedLSN))
				}
				if err := pglogrepl.SendStandbyStatusUpdate(ctx, conn, pglogrepl.StandbyStatusUpdate{
					WALWritePosition: lastConfirmedLSN,
					WALFlushPosition: lastConfirmedLSN,
					WALApplyPosition: lastConfirmedLSN,
				}); err != nil {
					return fmt.Errorf("send post-PubAck StandbyStatusUpdate: %w", err)
				}
			}
		}
	}
}

func boundWALPayloadSize(ev RelayedWALEvent) RelayedWALEvent {
	if len(ev.TokenizedPayload) > MaxJetStreamWALPayloadBytes {
		ev.EnvelopeKind = WALEnvelopeKindRecordPointer
		claimCheck, _ := json.Marshal(map[string]any{
			"claim_check":    true,
			"event_id":       ev.EventID,
			"id":             ev.EntityID,
			"tenant_id":      ev.TenantID,
			"entity_type":    ev.EntityType,
			"entity_version": ev.EntityVersion,
			"created_at":     ev.CreatedAt,
			"omitted_bytes":  len(ev.TokenizedPayload),
		})
		ev.TokenizedPayload = claimCheck
		return ev
	}
	if _, _, isPtr := parseRecordPointerPayload(ev.TokenizedPayload); isPtr {
		ev.EnvelopeKind = WALEnvelopeKindRecordPointer
		return ev
	}
	if isSLATimerUpdate(ev) {
		ev.EnvelopeKind = WALEnvelopeKindSLATimerUpdate
		return ev
	}
	if strings.TrimSpace(ev.EnvelopeKind) == "" {
		ev.EnvelopeKind = WALEnvelopeKindRecordFull
	}
	return ev
}

func decodeWALRelayInsert(rel *pglogrepl.RelationMessage, tuple *pglogrepl.TupleData) (RelayedWALEvent, error) {
	ev, _, err := decodeWALRelayInsertWithToast(rel, tuple)
	return ev, err
}

func decodeWALRelayInsertWithToast(rel *pglogrepl.RelationMessage, tuple *pglogrepl.TupleData) (RelayedWALEvent, bool, error) {
	var ev RelayedWALEvent
	var toastPayload bool
	for idx, col := range tuple.Columns {
		if idx >= len(rel.Columns) || col.DataType == pglogrepl.TupleDataTypeNull {
			continue
		}
		name := rel.Columns[idx].Name
		if col.DataType == pglogrepl.TupleDataTypeToast {
			if name == "tokenized_payload" {
				toastPayload = true
			}
			continue
		}
		val := string(col.Data)
		switch name {
		case "event_id":
			ev.EventID = val
		case "tenant_id":
			ev.TenantID = val
		case "nats_subject":
			ev.NATSSubject = val
		case "visibility":
			ev.Visibility = val
		case "previous_visibility":
			ev.PreviousVisibility = val
		case "entity_type":
			ev.EntityType = val
		case "entity_id":
			ev.EntityID = val
		case "entity_version":
			if parsed, err := strconv.ParseInt(val, 10, 64); err == nil {
				ev.EntityVersion = parsed
			}
		case "operation":
			ev.Operation = val
		case "tokenized_payload":
			ev.TokenizedPayload = json.RawMessage(val)
		case "ce_type":
			ev.CEType = val
		case "trace_id":
			ev.TraceID = val
		case "created_at":
			ev.CreatedAt = val
		}
	}
	if ev.EventID == "" || ev.NATSSubject == "" {
		return RelayedWALEvent{}, false, errors.New("missing event_id or nats_subject in wal_relay_events tuple")
	}
	if toastPayload {
		// Defer `boundWALPayloadSize` until `runLeaderSession` hydrates the TOASTed JSONB payload.
		return ev, true, nil
	}
	if len(ev.TokenizedPayload) == 0 {
		ev.TokenizedPayload = json.RawMessage("{}")
	}
	return boundWALPayloadSize(ev), false, nil
}

func (r *WALRelay) runPartitionMaintenance(ctx context.Context, allowPrune bool) {
	if r.cfg.AppStore == nil {
		return
	}
	mCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	sysSess := postgres.SessionContext{
		ScopeMode: "system_projector",
	}
	_ = r.cfg.AppStore.WithTx(mCtx, sysSess, func(tx pgx.Tx) error {
		for _, expr := range []string{
			`SELECT app.ensure_wal_relay_monthly_partition(now())`,
			`SELECT app.ensure_wal_relay_monthly_partition(now() + INTERVAL '15 days')`,
			`SELECT app.ensure_wal_relay_monthly_partition(now() + INTERVAL '35 days')`,
		} {
			var partName string
			_ = tx.QueryRow(mCtx, expr).Scan(&partName)
		}

		if allowPrune {
			cutoff := time.Now().UTC().Add(-r.cfg.PartitionRetainWindow)
			var pruned int64
			_ = tx.QueryRow(mCtx, `SELECT app.prune_relayed_wal_events($1)`, cutoff).Scan(&pruned)
		}
		return nil
	})
}
