package server

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/graph"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"google.golang.org/protobuf/proto"
)

func TestIncidentRemediation(t *testing.T) {
	_, cp, _, _, _ := v101StartMemServer(t)
	tenant := id.DemoTenantOsloLogisticsID
	ctx := WithInternalWorkerCaller(t.Context(), CallerPrincipal{Role: "system_temporal_worker", SubjectID: id.NewV7(), BoundTenantID: tenant})
	exerciseIncidentResolution(t, ctx, cp, tenant)
}

func TestPostgresIncidentRemediation(t *testing.T) {
	st, sess, _ := postgresCommandState(t)
	st.Graph = graph.NewEngine(sess.AuthorizedTenantIDs[1])
	st.Temporal = temporal.NewRecorderBridge(st.KMS)
	exerciseIncidentResolution(t, postgresWorkerContext(t, sess), NewControlPlaneServer(st), sess.WriteTenantID)
}

func exerciseIncidentResolution(t *testing.T, ctx context.Context, cp *ControlPlaneServer, tenant string) {
	t.Helper()
	ingest := func(name string) *v1.Alarm {
		t.Helper()
		res, err := cp.IngestAlarm(ctx, connect.NewRequest(&v1.IngestAlarmRequest{TenantId: tenant, IdempotencyKey: name, ExternalAlarmId: name, AlarmType: "availability", PerceivedSeverity: v1.SeverityLevel_SEVERITY_LEVEL_CRITICAL, ProbableCause: "Unavailable", SpecificProblem: "Delivery unavailable", AffectedResourceUri: "sid:resource:k8s:staging:delivery/deploy/mail"}))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg.Alarm
	}
	first := ingest("latency")
	ticket := first.WorkItemId
	newExecution := func(workItem string) string {
		t.Helper()
		res, err := cp.CreateAgentExecution(ctx, connect.NewRequest(&v1.CreateAgentExecutionRequest{IdempotencyKey: id.NewV7(), TenantId: tenant, WorkItemId: workItem, TemporalWorkflowId: id.NewV7()}))
		if err != nil {
			t.Fatal(err)
		}
		return res.Msg.Execution.Id
	}
	exID := newExecution(ticket)
	execStatus := func(want string) {
		t.Helper()
		res, err := cp.GetAgentExecution(ctx, connect.NewRequest(&v1.GetAgentExecutionRequest{TenantId: tenant, AgentExecutionId: exID}))
		if err != nil || res.Msg.Execution.Status != want || (res.Msg.Execution.CompletedAt != nil) != (want == "COMPLETED") {
			t.Fatalf("want %s, got %v %v", want, res, err)
		}
	}
	checkActive := func(want int) {
		t.Helper()
		res, err := cp.ListAlarms(ctx, connect.NewRequest(&v1.ListAlarmsRequest{TenantIds: []string{tenant}, WorkItemId: ticket, States: []v1.AlarmLifecycleState{v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_RAISED, v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UPDATED}, Page: &v1.PageRequest{PageSize: 1, IncludeTotalCount: true}}))
		if err != nil || res.Msg.Page.TotalCount != int64(want) || (res.Msg.Page.NextPageToken != "") != (want > 1) {
			t.Fatalf("want %d active alarms, got %v %v", want, res, err)
		}
	}
	r := &v1.IncidentRemediation{AgentExecutionId: exID, McpToolName: "catalog.createRollbackPullRequest", PullRequestUrl: "https://example.test/pull/21"}
	req := &v1.TransitionWorkItemRequest{IdempotencyKey: "pending", TenantId: tenant, WorkItemId: ticket, TargetLifecycleState: "WAITING_CHANGE", Remediation: r, CommentVisibility: v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL}
	transition := func() (*connect.Response[v1.TransitionWorkItemResponse], error) {
		return cp.TransitionWorkItem(ctx, connect.NewRequest(req))
	}
	pending, err := transition()
	if err != nil || len(pending.Msg.ClearedAlarmIds) != 0 || pending.Msg.WorkItem.LifecycleState != "WAITING_CHANGE" {
		t.Fatalf("pending: %v %v", pending, err)
	}
	execStatus("WAITING_CHANGE")
	checkActive(1)
	req.IdempotencyKey = "verified"
	req.TargetLifecycleState = "RESOLVED"
	if _, err = transition(); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("pending change resolved: %v", err)
	}
	r.PullRequestUrl = ""
	r.VerifiedRevision = "abc1234"
	r.AgentExecutionId = newExecution("")
	if _, err = transition(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("unrelated execution: %v", err)
	}
	r.AgentExecutionId = exID

	// Include late alarms even if no worker ever observed their signals.
	ids := []string{first.Id}
	n := 3
	if cp.State.PGStore == nil {
		n = 105
	}
	for i := 1; i < n; i++ {
		al := ingest(fmt.Sprintf("late-%d", i))
		if al.WorkItemId != ticket {
			t.Fatalf("split incident %s vs %s", al.WorkItemId, ticket)
		}
		ids = append(ids, al.Id)
	}
	firstPage, err := cp.ListAlarms(ctx, connect.NewRequest(&v1.ListAlarmsRequest{TenantIds: []string{tenant}, WorkItemId: ticket, Page: &v1.PageRequest{PageSize: 1}}))
	if err != nil || len(firstPage.Msg.Alarms) != 1 || firstPage.Msg.Page.NextPageToken == "" {
		t.Fatalf("first page: %v %v", firstPage, err)
	}
	ids = append(ids, ingest("after-page").Id)
	n++
	second, err := cp.ListAlarms(ctx, connect.NewRequest(&v1.ListAlarmsRequest{TenantIds: []string{tenant}, WorkItemId: ticket, Page: &v1.PageRequest{PageSize: 200, PageToken: firstPage.Msg.Page.NextPageToken}}))
	if err != nil || len(second.Msg.Alarms) != n-2 {
		t.Fatalf("page after insertion: %v %v", second, err)
	}
	for _, al := range second.Msg.Alarms {
		if al.Id == firstPage.Msg.Alarms[0].Id || al.Id == ids[n-1] {
			t.Fatalf("page shifted after insertion: %s", al.Id)
		}
	}
	checkActive(n)
	if cp.State.PGStore != nil {
		// Occupy the next step to force the *last* write to fail. Check the
		// prior ticket version, alarms and execution survived the rollback.
		conn, err := pgx.Connect(ctx, os.Getenv("OPENMSP_TEST_PG_ADMIN_DSN"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, `INSERT INTO agent_trace_frames(tenant_id,agent_execution_id,step_index,phase,summary)
			SELECT tenant_id,id,last_trace_step_index+1,'observe','test conflict' FROM agent_executions WHERE tenant_id=$1 AND id=$2`, tenant, exID); err != nil {
			t.Fatal(err)
		}
		if _, err := transition(); connect.CodeOf(err) != connect.CodeInternal {
			t.Fatalf("expected failing trace write: %v", err)
		}
		execStatus("WAITING_CHANGE")
		checkActive(n)
		var version int64
		if err := conn.QueryRow(ctx, `SELECT version FROM work_items WHERE tenant_id=$1 AND id=$2 AND lifecycle_state='waiting_change'`, tenant, ticket).Scan(&version); err != nil || version != pending.Msg.WorkItem.Version {
			t.Fatalf("partial transition: v%d %v", version, err)
		}
		if _, err := conn.Exec(ctx, `UPDATE agent_executions SET last_trace_step_index=last_trace_step_index+1 WHERE tenant_id=$1 AND id=$2`, tenant, exID); err != nil {
			t.Fatal(err)
		}
	} else {
		// Granting the new assignee can fail. Leave the alarms and execution
		// untouched so that retrying the command completes the whole change.
		req.AssigneePseudonymId = proto.String(id.NewV7())
		authz := cp.State.Authz
		cp.State.Authz = unavailableAuthz{authz}
		_, err := transition()
		cp.State.Authz = authz
		if err == nil {
			t.Fatal("expected the new assignment to fail")
		}
		execStatus("WAITING_CHANGE")
		checkActive(n)
	}
	slices.Sort(ids)
	res, err := transition()
	if err != nil || res.Msg.WorkItem.LifecycleState != "RESOLVED" || !slices.Equal(res.Msg.ClearedAlarmIds, ids) {
		t.Fatalf("resolution: %v %v", res, err)
	}
	checkActive(0)
	execStatus("COMPLETED")
	replay, err := transition()
	if err != nil || !proto.Equal(res.Msg, replay.Msg) {
		t.Fatalf("replayed resolution: %v %v", replay, err)
	}
	next := ingest("new-failure")
	if next.WorkItemId == ticket || next.WorkItemId == "" {
		t.Fatalf("attached new alarm to resolved ticket %s", next.WorkItemId)
	}
}
