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
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

const (
	DefaultReplicationSlot      = "openmsp_jetstream_slot"
	DefaultPublicationName      = "openmsp_wal_pub"
	WALRelayLeaderKey           = "wal_relay"
	MaxJetStreamWALPayloadBytes = 768 * 1024 // Guard below NATS 1 MiB ErrMaxPayload ceiling
)

type WALRelayConfig struct {
	InstanceID             string
	ReplicationDSN         string // Direct connection to Primary RW `:5432` as `openmsp_wal_replicator` (bypasses PgBouncer!)
	SlotName               string
	PublicationName        string
	Bus                    *NATSStreamBus
	AppStore               *postgres.Store // Used for TOAST payload hydration & rolling monthly partition creation/pruning
	PartitionRetainWindow  time.Duration
	PartitionCheckInterval time.Duration
	Logger                 *slog.Logger
}

// WALRelay streams committed `wal_relay_events` inserts in physical PostgreSQL WAL
// commit-LSN order via `pgoutput` logical replication directly into NATS JetStream,
// coordinated by a single-active NATS KV leader lease (`openmsp_leaders/wal_relay`).
type WALRelay struct {
	cfg           WALRelayConfig
	relayedEvents atomic.Uint64
	ackedLSN      atomic.Uint64
}

func NewWALRelay(cfg WALRelayConfig) (*WALRelay, error) {
	if strings.TrimSpace(cfg.ReplicationDSN) == "" {
		return nil, errors.New("wal_relay: ReplicationDSN is required")
	}
	if cfg.Bus == nil {
		return nil, errors.New("wal_relay: NATSStreamBus is required")
	}
	if strings.TrimSpace(cfg.InstanceID) == "" {
		cfg.InstanceID = "wal-relay-0"
	}
	if strings.TrimSpace(cfg.SlotName) == "" {
		cfg.SlotName = DefaultReplicationSlot
	}
	if strings.TrimSpace(cfg.PublicationName) == "" {
		cfg.PublicationName = DefaultPublicationName
	}
	if cfg.PartitionRetainWindow <= 0 {
		cfg.PartitionRetainWindow = 24 * time.Hour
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

func (r *WALRelay) runLeaderSession(ctx context.Context) error {
	// 1. Ensure current & future monthly partitions exist WITHOUT pruning un-drained backlog (`M-01`)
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

	// Ensure durable logical replication slot exists (idempotent if already created by openmsp-bootstrap).
	_, slotErr := pglogrepl.CreateReplicationSlot(ctx, conn, r.cfg.SlotName, "pgoutput", pglogrepl.CreateReplicationSlotOptions{
		Temporary: false,
	})
	if slotErr != nil && !strings.Contains(slotErr.Error(), "42710") && !strings.Contains(strings.ToLower(slotErr.Error()), "already exists") {
		return fmt.Errorf("wal_relay CreateReplicationSlot(%s): %w", r.cfg.SlotName, slotErr)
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
						createdAt, _ = time.Parse(time.RFC3339Nano, ev.CreatedAt)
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
					if err := ctx.Err(); err != nil {
						return err
					}
					if _, pubErr := r.cfg.Bus.PublishWALEvent(ctx, pendingTx[i]); pubErr != nil {
						return fmt.Errorf("wal_relay JetStream publish %s failed (LSN NOT acked): %w", pendingTx[i].EventID, pubErr)
					}
					r.relayedEvents.Add(1)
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
	if len(ev.TokenizedPayload) <= MaxJetStreamWALPayloadBytes {
		return ev
	}
	claimCheck, _ := json.Marshal(map[string]any{
		"claim_check":     true,
		"event_id":        ev.EventID,
		"id":              ev.EntityID,
		"tenant_id":       ev.TenantID,
		"entity_type":     ev.EntityType,
		"entity_version":  ev.EntityVersion,
		"omitted_bytes":   len(ev.TokenizedPayload),
	})
	ev.TokenizedPayload = claimCheck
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
	if len(ev.TokenizedPayload) == 0 && !toastPayload {
		ev.TokenizedPayload = json.RawMessage("{}")
	}
	return boundWALPayloadSize(ev), toastPayload, nil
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
