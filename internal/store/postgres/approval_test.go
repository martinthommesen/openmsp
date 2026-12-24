package postgres

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
)

func TestApprovalVersionsSurviveAmendmentAndCancellation(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	ex, err := st.CreateOrGetAgentExecution(ctx, sess, &v1.AgentExecution{TenantId: tenant, Status: "RUNNING", EffectiveTier: v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED})
	if err != nil {
		t.Fatal(err)
	}
	newPayload := func(value int) (string, string) {
		b, sha, err := audit.CanonicalizeJCS(map[string]any{"replicas": value})
		if err != nil {
			t.Fatal(err)
		}
		return string(b), sha
	}
	first, sha := newPayload(2)
	apr := &v1.ApprovalRequestSummary{TenantId: tenant, SubjectKind: "AGENT_MCP_ACTION", ExpectedTargetPreconditionRevision: "rv-1", AgentExecutionId: ex.Id, RequesterPseudonymId: id.NewV7(), McpToolName: "k8s.scaleDeployment", CurrentPayloadJson: first, CurrentPayloadJcsSha256: sha, Quorum: &v1.RequiredApprovalQuorum{RequireClientProdCosign: true, EnforceFourEyes: true}}
	if _, err := st.CreateApprovalRequest(ctx, sess, apr, nil); err != nil {
		t.Fatal(err)
	}
	read := func(version int64, status string, votes int) *v1.ApprovalRequestSummary {
		t.Helper()
		got, err := st.GetApprovalRequest(ctx, sess, tenant, apr.Id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Version != version || got.Status != status || len(got.Decisions) != votes {
			t.Fatalf("version %d: %v", version, got)
		}
		return got
	}
	read(1, "PENDING", 0)
	if _, _, _, err := st.CastApprovalDecisionAtomic(ctx, sess, tenant, apr.Id, sess.ActorPseudonymID, apr.RequesterPseudonymId, sha, false, true, nil, "verified", nil, nil); err != nil {
		t.Fatal(err)
	}
	read(2, "PENDING", 1)
	modifier := sess
	modifier.ActorPseudonymID = id.NewV7()
	next, digest := newPayload(3)
	if _, _, err := st.ModifyApprovalPayload(ctx, modifier, tenant, apr.Id, modifier.ActorPseudonymID, sha, execution.Amendment{Payload: next, Digest: digest, Decision: `{"outcome":"REQUIRE_HUMAN_APPROVAL"}`, BlastRadius: `[{"name":"Orders"}]`}, nil); err != nil {
		t.Fatal(err)
	}
	edited := read(3, "PENDING", 0)
	if edited.ExpectedTargetPreconditionRevision != "rv-1" || !strings.Contains(edited.BlastRadiusReportJson, "Orders") || !strings.Contains(edited.OpaDecisionTraceJson, "REQUIRE_HUMAN_APPROVAL") {
		t.Fatalf("edited evidence: %v", edited)
	}
	if !slices.Contains(edited.ModifierPseudonymIds, modifier.ActorPseudonymID) {
		t.Fatal("missing editor")
	}
	stale, hash := newPayload(4)
	if _, _, err := st.ModifyApprovalPayload(ctx, sess, tenant, apr.Id, sess.ActorPseudonymID, sha, execution.Amendment{Payload: stale, Digest: hash}, nil); err == nil {
		t.Fatal("stale edit replaced current proposal")
	}
	read(3, "PENDING", 0)
	if _, _, err := st.CancelAgentExecutionAtomic(ctx, sess, tenant, ex.Id, nil); err != nil {
		t.Fatal(err)
	}
	read(4, "EXPIRED", 0)
	if err := st.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		var versions []int64
		if err := tx.QueryRow(ctx, `SELECT array_agg(entity_version ORDER BY entity_version) FROM public.wal_relay_events
		       WHERE tenant_id=$1 AND entity_type='approval_request' AND entity_id=$2`, tenant, apr.Id).Scan(&versions); err != nil {
			return err
		}
		if !slices.Equal(versions, []int64{1, 2, 3, 4}) {
			t.Fatalf("approval versions on the stream: %v", versions)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTerminalFrameExpiresPendingApprovals(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	ex, err := st.CreateOrGetAgentExecution(ctx, sess, &v1.AgentExecution{TenantId: tenant, Status: "RUNNING", EffectiveTier: v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED})
	if err != nil {
		t.Fatal(err)
	}
	makeRequest := func() *v1.ApprovalRequestSummary {
		payload, sha, err := audit.CanonicalizeJCS(map[string]any{"replicas": 1})
		if err != nil {
			t.Fatal(err)
		}
		return &v1.ApprovalRequestSummary{TenantId: tenant, AgentExecutionId: ex.Id, SubjectKind: "AGENT_MCP_ACTION", RequesterPseudonymId: id.NewV7(), McpToolName: "k8s.scaleDeployment", CurrentPayloadJson: string(payload), CurrentPayloadJcsSha256: sha}
	}
	apr := makeRequest()
	if _, err := st.CreateApprovalRequest(ctx, sess, apr, nil); err != nil {
		t.Fatal(err)
	}
	frame := &v1.AgentTraceFrame{FrameId: "expired", Phase: v1.TracePhase_TRACE_PHASE_ERROR, TokenizedDetailJson: `{"executionStatus":"APPROVAL_EXPIRED"}`}
	for range 2 {
		if _, err := st.AppendAgentTraceFramesAtomic(ctx, sess, tenant, ex.Id, []*v1.AgentTraceFrame{frame}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.GetApprovalRequest(ctx, sess, tenant, apr.Id)
	if err != nil || got.Status != "EXPIRED" || got.ResolvedAt == nil || got.Version != 2 {
		t.Fatalf("expired approval: %v, %v", got, err)
	}
	if _, err := st.CreateApprovalRequest(ctx, sess, makeRequest(), nil); !errors.Is(err, execution.ErrAlreadyFinished) {
		t.Fatalf("late approval: %v", err)
	}
	_, n, err := st.ListApprovalRequests(ctx, sess, ApprovalList{Operational: []string{tenant}})
	if err != nil || n != 1 {
		t.Fatalf("approval count %d, err=%v", n, err)
	}
}

func TestConcurrentBlastReservationsRespectTenantLimit(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	gate := make(chan struct{})
	type reservation struct {
		accepted bool
		err      error
	}
	const requests = 8
	replies := make(chan reservation, requests)
	for i := range requests {
		ex, err := st.CreateOrGetAgentExecution(ctx, sess, &v1.AgentExecution{TenantId: tenant, Status: "RUNNING", TemporalWorkflowId: "incident", TemporalRunId: id.NewV7(), EffectiveTier: v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			ok, err := st.ReserveBlastUnits(ctx, sess, tenant, ex.Id, "sid:resource:off", 1, 0, now)
			if err != nil || ok {
				t.Errorf("zero budget reservation: accepted=%v err=%v", ok, err)
			}
		}
		go func() {
			<-gate
			ok, err := st.ReserveBlastUnits(ctx, sess, tenant, ex.Id, fmt.Sprintf("sid:resource:test-%d", i), 2, 5, now)
			replies <- reservation{ok, err}
		}()
	}
	close(gate)
	count := 0
	for range requests {
		r := <-replies
		if r.err != nil {
			t.Error(r.err)
		}
		if r.accepted {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("%d pairs reserved, want 2", count)
	}
	for _, tc := range []struct {
		after time.Duration
		want  int
	}{{0, 4}, {time.Hour - time.Microsecond, 4}, {time.Hour, 0}} {
		got, err := st.SlidingHourUnits(ctx, sess, tenant, now.Add(tc.after))
		if err != nil || got != tc.want {
			t.Errorf("reservations after %v: got %d want %d (%v)", tc.after, got, tc.want, err)
		}
	}
}

func TestWorkerDecisionWaitsForUncommittedVote(t *testing.T) {
	st, _, tenant, _, sess := openHardeningTestStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ex, err := st.CreateOrGetAgentExecution(ctx, sess, &v1.AgentExecution{
		TenantId: tenant, Status: "RUNNING", EffectiveTier: v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED,
	})
	if err != nil {
		t.Fatal(err)
	}
	input, digest, err := audit.CanonicalizeJCS(map[string]any{"replicas": 4})
	if err != nil {
		t.Fatal(err)
	}
	apr := &v1.ApprovalRequestSummary{
		TenantId: tenant, SubjectKind: "AGENT_MCP_ACTION", AgentExecutionId: ex.Id,
		RequesterPseudonymId: id.NewV7(), McpToolName: "k8s.scaleDeployment",
		CurrentPayloadJson: string(input), CurrentPayloadJcsSha256: digest,
	}
	if _, err := st.CreateApprovalRequest(ctx, sess, apr, nil); err != nil {
		t.Fatal(err)
	}
	outcome := make(chan error, 1)
	_, _, _, err = st.CastApprovalDecisionAtomic(ctx, sess, tenant, apr.Id, sess.ActorPseudonymID, apr.RequesterPseudonymId, digest, false, false, nil, "deployment on hold", nil, func(tx pgx.Tx, _ *v1.ApprovalRequestSummary, _ string) error {
		go func() {
			d, err := st.GetActionApprovalDecision(ctx, sess, &v1.GetActionApprovalDecisionRequest{
				TenantId: tenant, AgentExecutionId: ex.Id, ApprovalRequestId: apr.Id,
			})
			if err == nil && (d.Outcome != v1.ActionApprovalOutcome_ACTION_APPROVAL_OUTCOME_REJECTED || d.DecisionReason != "deployment on hold" || d.ApprovedPayloadJson != "") {
				err = fmt.Errorf("unexpected worker decision: %v", d)
			}
			outcome <- err
		}()
		// Release the transaction only once the reader has reached our row.
		for {
			var waiting bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))").Scan(&waiting); err != nil {
				return err
			}
			if waiting {
				return nil
			}
			select {
			case err := <-outcome:
				return fmt.Errorf("reader bypassed uncommitted vote: %v", err)
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Millisecond):
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-outcome:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
