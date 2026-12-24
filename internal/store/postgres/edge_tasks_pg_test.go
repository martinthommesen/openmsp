package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestPostgresEdgeLease(t *testing.T) {
	st, _, tenant, _, admin := openHardeningTestStore(t)
	sess := admin
	sess.ScopeMode = "system_projector"
	sess.AuthorizedTenantIDs = []string{tenant}
	sess.WriteTenantID = tenant
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	newTask := func(t *testing.T, zone, class string) execution.EdgeTask {
		t.Helper()
		cb := &v1.ConnectorBinding{TenantId: tenant, ConnectorType: "gitops.argocd", Name: zone, ExecutionPlane: "EDGE_MTLS", EdgeZone: zone, SecretRefUri: "edge-secret://apps", Enabled: true}
		if err := st.CreateConnectorBinding(ctx, admin, cb); err != nil {
			t.Fatal(err)
		}
		ex, err := st.CreateOrGetAgentExecution(ctx, sess, &v1.AgentExecution{TenantId: tenant, Status: "RUNNING", TemporalWorkflowId: "edge-" + zone, TemporalRunId: id.NewV7(), EffectiveTier: v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED})
		if err != nil {
			t.Fatal(err)
		}
		return execution.EdgeTask{TenantID: tenant, AgentExecutionID: ex.Id, RawTokenID: id.NewV7(), EdgeZone: zone, MutationClass: class, Envelope: &v1.EdgeTaskEnvelope{
			IdempotencyKey: zone, ConnectorBindingId: cb.Id, ConnectorBindingVersion: cb.Version,
			McpToolName: "test.edge", ToolInputJson: "{}", ExpireExecutionAt: timestamppb.New(time.Now().Add(5 * time.Minute)),
		}}
	}
	enqueue := func(t *testing.T, task execution.EdgeTask) {
		t.Helper()
		if got, err := st.EnqueueEdgeTask(ctx, sess, task); err != nil || got != task.RawTokenID {
			t.Fatalf("enqueue %q: %v", got, err)
		}
	}
	poll := func(t *testing.T, task execution.EdgeTask, epoch uint64) {
		t.Helper()
		env, err := st.PollEdgeTask(ctx, sess, tenant, task.EdgeZone, func(raw string, e uint64) ([]byte, error) {
			if task.RawTokenID != raw || e != epoch {
				return nil, fmt.Errorf("lease %s/%d, want %s/%d", raw, e, task.RawTokenID, epoch)
			}
			return []byte("sealed"), nil
		})
		if err != nil || (env != nil) != (epoch != 0) || env != nil && string(env.AeadSealedTaskToken) != "sealed" {
			t.Fatalf("poll epoch %d: %v %v", epoch, env, err)
		}
	}
	miss := func(t *testing.T, task execution.EdgeTask, ttl bool) {
		t.Helper()
		if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE public.edge_tasks SET leased_until=now(),expire_execution_at=CASE WHEN $3 THEN now() ELSE expire_execution_at END
      WHERE tenant_id=$1 AND raw_token_id=$2`, tenant, task.RawTokenID, ttl)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	beat := func(t *testing.T, task execution.EdgeTask, epoch uint64, live bool) {
		t.Helper()
		until, err := st.HeartbeatEdgeTask(ctx, sess, tenant, task.EdgeZone, task.RawTokenID, epoch)
		if err != nil || until.IsZero() == live || until.After(task.Envelope.ExpireExecutionAt.AsTime()) {
			t.Errorf("heartbeat epoch %d: until=%v live=%v err=%v", epoch, until, live, err)
		}
	}
	report := func(task execution.EdgeTask, zone string, epoch uint64) error {
		return st.CompleteEdgeTask(ctx, sess, tenant, zone, task.RawTokenID, epoch, execution.EdgeResult{Succeeded: true, Status: "SUCCEEDED", OutputSummary: "{}"}, nil)
	}
	for _, tc := range []struct {
		zone, class string
		ttl         bool
		result      string
	}{
		{"write", "destructive", false, "LEASE_EXPIRED_UNKNOWN_OUTCOME"},
		{"offline", "destructive", true, "LEASE_EXPIRED_UNKNOWN_OUTCOME"},
		{"late-read", "read_only", true, "EXPIRED"},
		{"read", "read_only", false, "SUCCEEDED"},
		{"unclaimed", "destructive", true, "EXPIRED"},
	} {
		t.Run(tc.zone, func(t *testing.T) {
			task := newTask(t, tc.zone, tc.class)
			enqueue(t, task)
			beat(t, task, 0, false)
			if tc.zone != "unclaimed" {
				poll(t, task, 1)
				beat(t, task, 1, true)
			}
			miss(t, task, tc.ttl)
			beat(t, task, 1, false)
			if err := report(task, tc.zone, 1); !errors.Is(err, execution.ErrEdgeInactive) {
				t.Errorf("expired completion %v", err)
			}
			if tc.zone == "read" {
				poll(t, task, 2)
				beat(t, task, 1, false)
				if err := report(task, tc.zone, 1); !errors.Is(err, execution.ErrEdgeInactive) {
					t.Fatalf("stale epoch: %v", err)
				}
				if err := report(task, "other-zone", 2); !errors.Is(err, execution.ErrEdgeNotFound) {
					t.Fatalf("wrong zone: %v", err)
				}
				if err := report(task, tc.zone, 2); err != nil {
					t.Fatal(err)
				}
				beat(t, task, 2, false)
				if err := report(task, tc.zone, 2); !errors.Is(err, execution.ErrEdgeCompleted) {
					t.Fatalf("duplicate: %v", err)
				}
			}
			if tc.zone != "offline" {
				poll(t, task, 0)
			}
			if err := st.ReapEdgeTasks(ctx, SessionContext{ScopeMode: "system_projector", ProviderID: sess.ProviderID}); err != nil {
				t.Fatal(err)
			}
			var signals []string
			if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT array_agg(tokenized_payload->'edgeSignal'->>'status') FROM public.wal_relay_events
     WHERE tenant_id=$1 AND entity_type='temporal_dispatch' AND entity_id=$2`, tenant, "edge-"+tc.zone).Scan(&signals)
			}); err != nil || len(signals) != 1 || signals[0] != tc.result {
				t.Errorf("signals %v want [%s], err=%v", signals, tc.result, err)
			}
		})
	}
	t.Run("conflicting retries", func(t *testing.T) {
		task := newTask(t, "key", "read_only")
		enqueue(t, task)
		next := task
		next.Envelope = proto.Clone(task.Envelope).(*v1.EdgeTaskEnvelope)
		next.RawTokenID = id.NewV7()
		next.Envelope.ExpireExecutionAt = timestamppb.New(time.Now().Add(time.Minute))
		if got, err := st.EnqueueEdgeTask(ctx, sess, next); err != nil || got != task.RawTokenID {
			t.Fatalf("retry %q: %v", got, err)
		}
		next.Envelope.ToolInputJson = `{"x":1}`
		if got, err := st.EnqueueEdgeTask(ctx, sess, next); !errors.Is(err, ErrIdempotencyConflict) {
			t.Errorf("changed input got %q: %v", got, err)
		}
		next.RawTokenID = task.RawTokenID
		next.Envelope.IdempotencyKey = "different"
		if got, err := st.EnqueueEdgeTask(ctx, sess, next); !errors.Is(err, ErrIdempotencyConflict) {
			t.Errorf("changed key got %q: %v", got, err)
		}
	})
	t.Run("connector removed", func(t *testing.T) {
		task := newTask(t, "gone", "destructive")
		task.Envelope.ExpireExecutionAt = timestamppb.New(time.Now().Add(28 * time.Second))
		enqueue(t, task)
		poll(t, task, 1)
		beat(t, task, 1, true)
		if err := st.DeleteConnectorBinding(ctx, admin, tenant, task.Envelope.ConnectorBindingId, 1); err != nil {
			t.Fatal(err)
		}
		beat(t, task, 1, false)
	})
	t.Run("lease expires waiting for execution lock", func(t *testing.T) {
		task := newTask(t, "blocked", "destructive")
		enqueue(t, task)
		poll(t, task, 1)
		done := make(chan error, 1)
		err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
			if _, err := lockRunningExecutionTx(ctx, tx, tenant, task.AgentExecutionID); err != nil {
				return err
			}
			go func() { done <- report(task, task.EdgeZone, 1) }()
			for {
				var waiting bool
				if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))").Scan(&waiting); err != nil {
					return err
				}
				if waiting {
					_, err := tx.Exec(ctx, "UPDATE public.edge_tasks SET leased_until=clock_timestamp() WHERE tenant_id=$1 AND raw_token_id=$2", tenant, task.RawTokenID)
					return err
				}
				select {
				case err := <-done:
					return fmt.Errorf("completion bypassed execution lock: %v", err)
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(5 * time.Millisecond):
				}
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, execution.ErrEdgeInactive) {
			t.Fatalf("late completion: %v", err)
		}
	})
}
