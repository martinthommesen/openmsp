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
	DefaultReplicationSlot = "openmsp_jetstream_slot"
	DefaultPublicationName = "openmsp_wal_pub"
	WALRelayLeaderKey      = "wal_relay"
)

type WALRelayConfig struct {
	InstanceID             string
	ReplicationDSN         string // Direct connection to Primary RW `:5432` as `openmsp_wal_replicator` (bypasses PgBouncer!)
	SlotName               string
	PublicationName        string
	Bus                    *NATSStreamBus
	AppStore               *postgres.Store // Optional: used for rolling monthly partition creation & pruning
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
		1500*time.Millisecond,
		400*time.Millisecond,
		r.runLeaderSession,
	)
}

func (r *WALRelay) runLeaderSession(ctx context.Context) error {
	// 1. Maintain rolling future monthly partition & prune expired wal_relay_events rows
	r.runPartitionMaintenance(ctx)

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
	inTx := false
	lastConfirmedLSN := pglogrepl.LSN(r.ackedLSN.Load())

	standbyTicker := time.NewTicker(4 * time.Second)
	defer standbyTicker.Stop()
	maintTicker := time.NewTicker(r.cfg.PartitionCheckInterval)
	defer maintTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-maintTicker.C:
			r.runPartitionMaintenance(ctx)
		case <-standbyTicker.C:
			// CRITICAL INVARIANT (M2-Q4): NEVER advance standby flush LSN while a transaction
			// batch is still buffered / unacked in NATS JetStream!
			if !inTx && lastConfirmedLSN > 0 {
				_ = pglogrepl.SendStandbyStatusUpdate(ctx, conn, pglogrepl.StandbyStatusUpdate{
					WALWritePosition: lastConfirmedLSN,
					WALFlushPosition: lastConfirmedLSN,
					WALApplyPosition: lastConfirmedLSN,
				})
			}
		default:
		}

		recvCtx, cancelRecv := context.WithDeadline(ctx, time.Now().Add(600*time.Millisecond))
		rawMsg, err := conn.ReceiveMessage(recvCtx)
		cancelRecv()
		if err != nil {
			if pgconn.Timeout(err) {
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
			// If idle (no uncommitted/unacked tx events) and primary has advanced past our last
			// confirmed LSN on non-published DDL/heartbeat WAL, it is safe to ack `ServerWALEnd`.
			if !inTx && len(pendingTx) == 0 && pkm.ServerWALEnd > lastConfirmedLSN {
				lastConfirmedLSN = pkm.ServerWALEnd
				r.ackedLSN.Store(uint64(lastConfirmedLSN))
			}
			if pkm.ReplyRequested && !inTx && len(pendingTx) == 0 {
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
				inTx = true
				pendingTx = pendingTx[:0]

			case *pglogrepl.InsertMessage:
				rel, exists := relations[msg.RelationID]
				if !exists || msg.Tuple == nil {
					continue
				}
				if !strings.HasPrefix(rel.RelationName, "wal_relay_events") {
					continue
				}
				ev, decErr := decodeWALRelayInsert(rel, msg.Tuple)
				if decErr != nil {
					return fmt.Errorf("decode wal_relay_events tuple: %w", decErr)
				}
				pendingTx = append(pendingTx, ev)

			case *pglogrepl.CommitMessage:
				commitLSNStr := msg.CommitLSN.String()
				for i := range pendingTx {
					pendingTx[i].CommitLSN = commitLSNStr
					// Publish synchronously with `Nats-Msg-Id: <event_id>`; if ANY publish fails
					// or leadership was lost, return error WITHOUT advancing `WALFlushPosition`!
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
				inTx = false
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

func decodeWALRelayInsert(rel *pglogrepl.RelationMessage, tuple *pglogrepl.TupleData) (RelayedWALEvent, error) {
	var ev RelayedWALEvent
	for idx, col := range tuple.Columns {
		if idx >= len(rel.Columns) || col.DataType == pglogrepl.TupleDataTypeNull {
			continue
		}
		name := rel.Columns[idx].Name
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
		return RelayedWALEvent{}, errors.New("missing event_id or nats_subject in wal_relay_events tuple")
	}
	if len(ev.TokenizedPayload) == 0 {
		ev.TokenizedPayload = json.RawMessage("{}")
	}
	return ev, nil
}

func (r *WALRelay) runPartitionMaintenance(ctx context.Context) {
	if r.cfg.AppStore == nil {
		return
	}
	sysSess := postgres.SessionContext{
		ScopeMode: "system_projector",
	}
	_ = r.cfg.AppStore.WithTx(ctx, sysSess, func(tx pgx.Tx) error {
		// 1. Pre-create upcoming monthly partition (35 days ahead)
		var partName string
		_ = tx.QueryRow(ctx, `SELECT app.ensure_wal_relay_monthly_partition(now() + INTERVAL '35 days')`).Scan(&partName)

		// 2. Prune relayed rows older than retention window
		cutoff := time.Now().UTC().Add(-r.cfg.PartitionRetainWindow)
		var pruned int64
		_ = tx.QueryRow(ctx, `SELECT app.prune_relayed_wal_events($1)`, cutoff).Scan(&pruned)
		return nil
	})
}
