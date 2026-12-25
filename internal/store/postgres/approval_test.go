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
	"google.golang.org/protobuf/types/known/timestamppb"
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
	cancelled, _, err := st.CancelAgentExecutionAtomic(ctx, sess, tenant, ex.Id, nil)
	if err != nil {
		t.Fatal(err)
	}
	expired := read(4, "EXPIRED", 0)
	if expired.ResolvedAt == nil || !expired.ResolvedAt.AsTime().Equal(cancelled.CompletedAt.AsTime()) {
		t.Fatalf("approval closed at %v on cancellation at %v", expired.ResolvedAt, cancelled.CompletedAt)
	}
	checkApprovalStreamVersions(t, st, tenant, apr.Id, 1, 2, 3, 4)
}

func checkApprovalStreamVersions(t *testing.T, st *Store, tenant, approval string, want ...int64) {
	t.Helper()
	ctx := t.Context()
	if err := st.WithTx(ctx, SessionContext{ScopeMode: "system_projector"}, func(tx pgx.Tx) error {
		var versions []int64
		if err := tx.QueryRow(ctx, `SELECT array_agg(entity_version ORDER BY entity_version) FROM public.wal_relay_events
		       WHERE tenant_id=$1 AND entity_type='approval_request' AND entity_id=$2`, tenant, approval).Scan(&versions); err != nil {
			return err
		}
		if !slices.Equal(versions, want) {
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
		return waitForBlockedCommand(ctx, tx, outcome)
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

func TestApprovalDeadlineSweep(t *testing.T) {
	st, provider, tenant, _, sess := openHardeningTestStore(t)
	ctx := t.Context()
	body, digest, err := audit.CanonicalizeJCS(map[string]any{"durationSeconds": 600})
	if err != nil {
		t.Fatal(err)
	}
	create := func(in time.Duration) *v1.ApprovalRequestSummary {
		t.Helper()
		apr := &v1.ApprovalRequestSummary{
			TenantId: tenant, SubjectKind: "JIT_BREAK_GLASS", RequesterPseudonymId: id.NewV7(),
			CurrentPayloadJson: string(body), CurrentPayloadJcsSha256: digest,
			ExpiresAt: timestamppb.New(time.Now().UTC().Add(in).Truncate(time.Microsecond)),
			Quorum:    &v1.RequiredApprovalQuorum{EnforceFourEyes: true},
		}
		if _, err := st.CreateApprovalRequest(ctx, sess, apr, nil); err != nil {
			t.Fatal(err)
		}
		return apr
	}
	locked, due, later := create(-2*time.Minute), create(-time.Minute), create(time.Hour)
	check := func(apr *v1.ApprovalRequestSummary, status string) {
		t.Helper()
		got, err := st.GetApprovalRequest(ctx, sess, tenant, apr.Id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != status || len(got.Decisions) != 0 {
			t.Fatalf("want %s: %v", status, got)
		}
		if status == "PENDING" {
			if got.Version != 1 || got.ResolvedAt != nil {
				t.Fatalf("changed pending proposal: %v", got)
			}
		} else if got.Version != 2 || !apr.ExpiresAt.AsTime().Equal(got.ResolvedAt.AsTime()) {
			t.Fatalf("wrong resolution: %v", got)
		}
	}
	if err := st.ExpireDueApprovals(ctx, id.NewV7()); err != nil {
		t.Fatal(err)
	}
	check(due, "PENDING")
	// A concurrent decision holds one row. The other proposal must still close.
	if err := st.WithTx(ctx, sess, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM public.approval_requests WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenant, locked.Id); err != nil {
			return err
		}
		tick, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return st.ExpireDueApprovals(tick, provider)
	}); err != nil {
		t.Fatal(err)
	}
	check(locked, "PENDING")
	check(due, "EXPIRED")
	for range 2 {
		if err := st.ExpireDueApprovals(ctx, provider); err != nil {
			t.Fatal(err)
		}
	}
	check(locked, "EXPIRED")
	check(later, "PENDING")
	checkApprovalStreamVersions(t, st, tenant, due.Id, 1, 2)
	checkApprovalStreamVersions(t, st, tenant, locked.Id, 1, 2)
	checkApprovalStreamVersions(t, st, tenant, later.Id, 1)
}
