package server

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/crypto"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/metering"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestPostgresConcurrentUsageStatements(t *testing.T) {
	// Issue more statements than there are connections. Each writer must use
	// one connection for the entire command, including its metrics snapshot.
	if raw := os.Getenv("OPENMSP_TEST_PG_APP_DSN"); raw != "" {
		u, err := url.Parse(raw)
		if err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
			q := u.Query()
			q.Set("pool_max_conns", "2")
			u.RawQuery = q.Encode()
			t.Setenv("OPENMSP_TEST_PG_APP_DSN", u.String())
		}
	}
	s, sess, actor := postgresCommandState(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var err error
	s.TokenAuth, err = crypto.NewDevTokenAuthority("test", "test")
	if err != nil {
		t.Fatal(err)
	}
	tenant := sess.WriteTenantID
	_, token := bearerOption(t, s, actor.SubjectID, actor.Role, tenant)
	cp := NewControlPlaneServer(s)
	const writers = 5
	gate := make(chan struct{})
	var wg sync.WaitGroup
	for n := range writers {
		wg.Go(func() {
			<-gate
			req := &v1.GenerateTenantUsageStatementRequest{TenantId: tenant, BillingPeriod: "2026-03", IdempotencyKey: fmt.Sprintf("issue-%d", n), AllowNewRevision: true}
			first, err := cp.GenerateTenantUsageStatement(ctx, v101AuthReq(req, token))
			if err != nil {
				t.Error(err)
				return
			}
			retry, err := cp.GenerateTenantUsageStatement(ctx, v101AuthReq(req, token))
			if err != nil || !proto.Equal(first.Msg, retry.Msg) {
				t.Errorf("lost result for %s: %v", req.IdempotencyKey, err)
			}
		})
	}
	close(gate)
	wg.Wait()
	statements, err := s.PGStore.ListTenantUsageStatements(ctx, sess, tenant)
	if err != nil || len(statements) != writers {
		t.Fatalf("got %d revisions: %v", len(statements), err)
	}
	for i, stmt := range statements {
		if stmt.StatementRevision != int64(writers-i) || stmt.StatementSchema != metering.StatementSchema {
			t.Fatalf("unexpected statement: %v", stmt)
		}
		verified, err := cp.VerifyUsageStatementSignature(ctx, v101AuthReq(&v1.VerifyUsageStatementSignatureRequest{TenantId: tenant, StatementId: stmt.Id}, token))
		if err != nil || !verified.Msg.SignatureValid || !verified.Msg.JcsDigestValid {
			t.Fatalf("verify #%d: %v, %v", stmt.StatementRevision, verified, err)
		}
	}
}

func TestMonthlyUsageUsesDatedFacts(t *testing.T) {
	ctx := t.Context()
	s, sess, actor := postgresCommandState(t)
	tenant, provider := sess.WriteTenantID, sess.ProviderID
	ticket, agent := id.NewV7(), id.NewV7()
	march := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	april := march.AddDate(0, 1, 0)
	write := func(sql string, args ...any) {
		t.Helper()
		if err := s.PGStore.WithTx(ctx, sess, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatalf("fixture %s: %v", sql, err)
		}
	}
	write(`INSERT INTO public.subject_encryption_keys (tenant_id,subject_pseudonym_id,created_at) VALUES ($1,$2,$3)`, tenant, actor.SubjectID, march)
	write(`INSERT INTO public.scim_external_identities (tenant_id,internal_entity_id,resource_kind,scim_external_id,created_at,updated_at)
 VALUES ($1,$2,'User','member',$3,$3)`, tenant, actor.SubjectID, march)
	write(`INSERT INTO public.work_items (tenant_id,id,kind,display_key,title,lifecycle_state,priority,requester_pseudonym_id,created_at)
 VALUES ($1,$2,'trouble_ticket','T-1','Billing','acknowledged',3,$3,$4)`, tenant, ticket, actor.SubjectID, march)
	write(`INSERT INTO public.work_item_sla_timers (tenant_id,work_item_id,metric_kind,target_duration_secs,accumulated_active_secs,breached,completed_at)
 VALUES ($1,$2,'first_response',60,175,true,$3),($1,$2,'resolution',180,0,false,NULL)`, tenant, ticket, march.Add(time.Hour))
	write(`INSERT INTO public.agent_executions (tenant_id,id,temporal_workflow_id,temporal_run_id,effective_tier,llm_provider_model,status,created_at)
 VALUES ($1,$2,'wf','run','tier_1_supervised','test','running',$3)`, tenant, agent, march)
	const frame = `INSERT INTO public.agent_trace_frames (tenant_id,agent_execution_id,step_index,phase,summary,tokenized_detail_json,created_at)
 VALUES ($1,$2,$3,'observe','tokens',$4::jsonb,$5)`
	write(frame, tenant, agent, 1, `{"prompt_tokens":9007199254740993,"completion_tokens":7}`, march)
	write(`INSERT INTO public.resource_presence_intervals (tenant_id,canonical_uri,resource_kind,first_observed_at,last_seen_at,retired_at)
 VALUES ($1,'previous','test',$2,$2,$3),($1,'empty','test',$4,$4,$4),($1,'current','test',$3,$3,$5)`, tenant, march.Add(-time.Hour), march, march.Add(time.Hour), april)
	read := func(start time.Time) *v1.TenantUsageStatement {
		t.Helper()
		stmt, err := s.PGStore.AggregateTenantUsageMetrics(ctx, s.pagingSession(tenant), tenant, provider, start.Format("2006-01"), start, start.AddDate(0, 1, 0))
		if err != nil {
			t.Fatal(err)
		}
		return stmt
	}
	first := read(march)
	checkMarchUsage(t, first)
	write(`UPDATE public.work_items SET priority=1 WHERE tenant_id=$1 AND id=$2`, tenant, ticket)
	write(`UPDATE public.work_item_sla_timers SET completed_at=$3,accumulated_active_secs=100 WHERE tenant_id=$1 AND work_item_id=$2 AND metric_kind='resolution'`, tenant, ticket, april)
	write(`UPDATE public.scim_external_identities SET active=false,updated_at=$3 WHERE tenant_id=$1 AND internal_entity_id=$2`, tenant, actor.SubjectID, april)
	write(frame, tenant, agent, 2, `{"prompt_tokens":21,"completion_tokens":9}`, april)
	if next := read(march); !proto.Equal(first, next) {
		t.Fatalf("March drifted: before %v after %v", first, next)
	}
	checkAprilUsage(t, read(april))
	write(`UPDATE public.scim_external_identities SET active=true,updated_at=$3 WHERE tenant_id=$1 AND internal_entity_id=$2`, tenant, actor.SubjectID, april.AddDate(0, 1, 0))
	checkAprilUsage(t, read(april))
}

func checkMarchUsage(t *testing.T, st *v1.TenantUsageStatement) {
	t.Helper()
	if st.ActiveSubjectSeats != 1 || st.WorkItemsTotal != 1 || st.TroubleTicketsCount != 1 || st.P1P2IncidentsCount != 0 || st.SlaEvaluatedCount != 1 || st.SlaBreachedCount != 1 || st.SlaBreachedMinutesTotal != 1 || st.SlaComplianceBasisPoints != 0 || st.AgentExecutionsTotal != 1 || st.AgentTier0Tier1Count != 1 || st.LlmPromptTokensTotal != 9007199254740993 || st.LlmCompletionTokensTotal != 7 || st.DiscoveredSidResourcesCount != 1 {
		t.Fatalf("March: %v", st)
	}
}

func checkAprilUsage(t *testing.T, st *v1.TenantUsageStatement) {
	t.Helper()
	if st.ActiveSubjectSeats != 0 || st.WorkItemsTotal != 0 || st.P1P2IncidentsCount != 0 || st.SlaEvaluatedCount != 1 || st.SlaMetCount != 1 || st.AgentExecutionsTotal != 0 || st.LlmPromptTokensTotal != 21 || st.LlmCompletionTokensTotal != 9 || st.DiscoveredSidResourcesCount != 0 {
		t.Fatalf("April: %v", st)
	}
}

func TestMemoryUsageUsesDatedFacts(t *testing.T) {
	march := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	april := march.AddDate(0, 1, 0)
	may := april.AddDate(0, 1, 0)
	mid := march.Add(time.Hour)
	entry := &subjectVaultEntry{}
	entry.keyHistory.record(march, true)
	entry.directoryHistory.record(march, true)
	s := &State{
		subjects:    map[string]map[string]*subjectVaultEntry{"tenant": {"member": entry}},
		workItems:   make(map[string]*v1.WorkItem),
		agentExecs:  map[string]*v1.AgentExecution{"agent": {Id: "agent", TenantId: "tenant", CreatedAt: timestamppb.New(march), EffectiveTier: v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED}},
		agentTraces: map[string][]*v1.AgentTraceFrame{"agent": {{Timestamp: timestamppb.New(march), TokenizedDetailJson: `{"prompt_tokens":9007199254740993,"completion_tokens":7}`}}},
		resourcePresence: map[string][]*memResourcePresenceInterval{"tenant": {
			{CanonicalURI: "previous", FirstObservedAt: march.Add(-time.Hour), RetiredAt: &march},
			{CanonicalURI: "empty", FirstObservedAt: mid, RetiredAt: &mid},
			{CanonicalURI: "current", FirstObservedAt: march, RetiredAt: &april},
		}},
	}
	wi := &v1.WorkItem{Id: "ticket", TenantId: "tenant", Priority: 3, CreatedAt: timestamppb.New(march), Kind: v1.WorkItemKind_WORK_ITEM_KIND_TROUBLE_TICKET, SlaTimers: []*v1.SlaTimerSnapshot{
		{TargetDurationSecs: 60, AccumulatedActiveSecs: 175, Breached: true, CompletedAt: timestamppb.New(mid)},
		{TargetDurationSecs: 180},
	}}
	s.addWorkItemLocked(wi)
	first := s.aggregateMemoryUsageMetricsLocked("tenant", "provider", "2026-03", march, april)
	checkMarchUsage(t, first)
	wi.Priority = 1
	wi.SlaTimers[1].CompletedAt = timestamppb.New(april)
	entry.directoryHistory.record(april, false)
	entry.directoryHistory.record(may, true)
	s.agentTraces["agent"] = append(s.agentTraces["agent"], &v1.AgentTraceFrame{Timestamp: timestamppb.New(april), TokenizedDetailJson: `{"prompt_tokens":21,"completion_tokens":9}`})
	if next := s.aggregateMemoryUsageMetricsLocked("tenant", "provider", "2026-03", march, april); !proto.Equal(first, next) {
		t.Fatalf("March drifted: %v -> %v", first, next)
	}
	checkAprilUsage(t, s.aggregateMemoryUsageMetricsLocked("tenant", "provider", "2026-04", april, may))
}
