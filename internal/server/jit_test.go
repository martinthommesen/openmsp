package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/authz"
	"github.com/martinthommesen/openmsp/internal/id"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func TestJITGrantBoundToApprovedRequest(t *testing.T) {
	st, cp, _, lead, operator := v101StartMemServer(t)
	tenant := id.DemoTenantNordicDefenseID
	st.mu.Lock()
	st.tenants[tenant].AutonomyGovernance.JitApprovalMode = v1.JitApprovalMode_JIT_APPROVAL_MODE_MSP_PEER_DUAL_CONTROL
	st.mu.Unlock()
	exerciseJIT(t, cp, tenant, "ND-SEC-881", operator, lead, id.DemoActorErikID)
}

func TestPostgresJITGrantBoundToApprovedRequest(t *testing.T) {
	limitCommandPool(t, 1)
	st, sess, actor := postgresCommandState(t)
	mem, _, _, _, _ := v101StartMemServer(t)
	st.Config, st.TokenAuth = mem.Config, mem.TokenAuth
	ctx := t.Context()
	tenant := sess.WriteTenantID
	cp := NewControlPlaneServer(st)
	_, lead := bearerOption(t, st, actor.SubjectID, actor.Role, "")
	user := id.NewV7()
	_, operator := bearerOption(t, st, user, "msp_operator", "")
	_, client := bearerOption(t, st, id.NewV7(), "client_admin", tenant)
	response, err := cp.CreateWorkItem(ctx, v101AuthReq(&v1.CreateWorkItemRequest{TenantId: tenant, Title: "Inspect device errors"}, client))
	if err != nil {
		t.Fatal(err)
	}
	org, err := st.PGStore.GetTenant(ctx, sess, tenant)
	if err != nil {
		t.Fatal(err)
	}
	org.AutonomyGovernance.RequireJitForMsp = true
	org.AutonomyGovernance.JitApprovalMode = v1.JitApprovalMode_JIT_APPROVAL_MODE_MSP_PEER_DUAL_CONTROL
	if err := st.PGStore.UpdateTenant(ctx, sess, org, org.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Authz.WriteRelationships(ctx, authz.Changes{Touch: []authz.Relationship{
		{ResourceType: authz.TypeTenantOrg, ResourceID: tenant, Relation: "msp_jit_peer_approver", SubjectType: authz.TypeUser, SubjectID: actor.SubjectID},
		{ResourceType: authz.TypeTenantOrg, ResourceID: tenant, Relation: "msp_jit_peer_approver", SubjectType: authz.TypeUser, SubjectID: user},
	}}); err != nil {
		t.Fatal(err)
	}
	exerciseJIT(t, cp, tenant, response.Msg.WorkItem.DisplayKey, operator, lead, user)
}

func exerciseJIT(t *testing.T, cp *ControlPlaneServer, tenant, ticketRef, operator, lead, actorID string) {
	t.Helper()
	st := cp.State
	ctx := t.Context()
	request := func(ref string, seconds int32) (*v1.ApprovalRequestSummary, error) {
		res, err := cp.RequestJitElevation(ctx, v101AuthReq(&v1.RequestJitElevationRequest{
			TenantId: tenant, VerifiedWorkItemId: ref, DurationSeconds: seconds, Justification: "Inspect device errors", IdempotencyKey: id.NewV7(),
		}, operator))
		if err != nil {
			return nil, err
		}
		if res.Msg.State != v1.JitGrantState_JIT_GRANT_STATE_PENDING_MSP_PEER_APPROVAL || res.Msg.AuditSeal.GetEntryHash() == "" || res.Msg.AuditSeal.GetTenantSeq() < 1 {
			t.Fatalf("expected pending request with sealed receipt, got %v", res.Msg)
		}
		a, err := cp.GetApprovalRequest(ctx, v101AuthReq(&v1.GetApprovalRequestRequest{TenantId: tenant, ApprovalRequestId: res.Msg.PendingApprovalRequestId}, lead))
		if err != nil {
			t.Fatal(err)
		}
		if res.Msg.AuditSeal.JcsPayloadSha256 == a.Msg.Approval.CurrentPayloadJcsSha256 {
			t.Fatal("proposal hash returned as audit receipt")
		}
		return a.Msg.Approval, nil
	}
	decide := func(apr *v1.ApprovalRequestSummary, approve bool) error {
		res, err := cp.DecideApprovalRequest(ctx, v101AuthReq(&v1.DecideApprovalRequestRequest{
			TenantId: tenant, ApprovalRequestId: apr.Id, ExpectedPayloadJcsSha256: apr.CurrentPayloadJcsSha256, Approved: approve, DecisionReason: "Review complete", IdempotencyKey: id.NewV7(),
		}, lead))
		if err == nil && res.Msg.QuorumFullySatisfied != approve {
			t.Fatalf("unexpected decision %v", res.Msg)
		}
		return err
	}
	assertAccess := func(after time.Duration, want bool) {
		t.Helper()
		when := time.Now().Add(after)
		if st.PGStore == nil {
			st.mu.RLock()
			g := st.jitGrants[tenant+"|"+actorID]
			got := g != nil && when.Before(g.ExpiresAt)
			st.mu.RUnlock()
			if got != want {
				t.Fatalf("access at %v: got %v want %v", after, got, want)
			}
			return
		}
		got, _, err := st.Authz.CheckPermission(ctx, authz.CheckRequest{ResourceType: authz.TypeTenantOrg, ResourceID: tenant, Permission: "read_operational", SubjectType: authz.TypeUser, SubjectID: actorID, Now: when})
		if err != nil || got != want {
			t.Fatalf("access at %v: got %v want %v: %v", after, got, want, err)
		}
	}
	checkDirectory := func(want bool) {
		t.Helper()
		dir, err := cp.ListAuthorizedTenants(ctx, v101AuthReq(&v1.ListAuthorizedTenantsRequest{}, operator))
		if err != nil {
			t.Fatal(err)
		}
		var visible, targeted bool
		for _, org := range dir.Msg.Tenants {
			if org.Id == tenant {
				if !org.GetAutonomyGovernance().GetRequireJitForMsp() {
					t.Fatal("temporary access masked the configured policy")
				}
				visible = true
			}
		}
		for _, target := range dir.Msg.JitTargets {
			if target.Id == tenant && target.Active == want && target.DisplayName != "" && target.MaxJitDurationSecs > 0 {
				targeted = true
			}
		}
		if visible != want || !targeted {
			t.Errorf("want temporary access=%v, got visible=%v target=%v", want, visible, targeted)
		}
	}
	checkDirectory(false)
	short, err := request(ticketRef, 120)
	if err != nil {
		t.Fatal(err)
	}
	long, err := request(ticketRef, 900)
	if err != nil {
		t.Fatal(err)
	}
	peerPage := func(actor, cursor string) *v1.ListApprovalRequestsResponse {
		page, err := cp.ListApprovalRequests(ctx, v101AuthReq(&v1.ListApprovalRequestsRequest{
			TenantIds: []string{tenant}, ForJitPeerReview: true, Page: &v1.PageRequest{PageSize: 1, PageToken: cursor, IncludeTotalCount: true},
		}, actor))
		if err != nil {
			t.Fatal(err)
		}
		return page.Msg
	}
	newest := peerPage(lead, "")
	if newest.Page.GetTotalCount() != 2 || len(newest.Items) != 1 || newest.Items[0].Id != long.Id || newest.Page.NextPageToken == "" {
		t.Fatalf("peer page: %v", newest)
	}
	extra, err := request(ticketRef, 90)
	if err != nil {
		t.Fatal(err)
	}
	if older := peerPage(lead, newest.Page.NextPageToken); older.Page.TotalCount != 3 || len(older.Items) != 1 || older.Items[0].Id != short.Id || older.Page.NextPageToken != "" {
		t.Fatalf("next peer page: %v", older)
	}
	if err := decide(extra, false); err != nil {
		t.Fatal(err)
	}
	after := peerPage(lead, newest.Page.NextPageToken)
	if after.Page.TotalCount != 2 || len(after.Items) != 1 || after.Items[0].Id != short.Id {
		t.Fatalf("changed page after decision: %v", after)
	}
	if own := peerPage(operator, ""); len(own.Items) != 0 || own.Page.TotalCount != 0 {
		t.Fatalf("own proposal in peer queue: %v", own)
	}
	assertAccess(0, false)
	if _, err := cp.DecideApprovalRequest(ctx, v101AuthReq(&v1.DecideApprovalRequestRequest{
		IdempotencyKey: id.NewV7(),
		TenantId:       tenant, ApprovalRequestId: short.Id, Approved: true,
	}, lead)); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("decision without reviewed revision: %v", err)
	}
	if _, err := cp.DecideApprovalRequest(ctx, v101AuthReq(&v1.DecideApprovalRequestRequest{
		TenantId: tenant, ApprovalRequestId: short.Id, ExpectedPayloadJcsSha256: short.CurrentPayloadJcsSha256, Approved: true,
	}, lead)); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("decision without retry key: %v", err)
	}
	if err := decide(short, true); err != nil {
		t.Fatal(err)
	}
	assertAccess(time.Minute, true)
	assertAccess(3*time.Minute, false)
	checkDirectory(true)
	if err := decide(long, false); err != nil {
		t.Fatal(err)
	}
	assertAccess(time.Minute, true)

	later, err := request(ticketRef, 300)
	if err != nil {
		t.Fatal(err)
	}
	alarm := id.NewV7()
	if st.PGStore != nil {
		provider, _ := st.ProviderIDs()
		sess := postgres.SessionContext{ScopeMode: "platform_admin", ActorPseudonymID: actorID, ProviderID: provider, AuthorizedTenantIDs: []string{tenant}, WriteTenantID: tenant}
		if err := st.PGStore.WithTx(ctx, sess, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE public.work_items SET lifecycle_state='resolved', version=version+1 WHERE tenant_id=$1 AND id=$2`, tenant, short.WorkItemId); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO public.signals_alarms(id,tenant_id,external_alarm_id,dedup_fingerprint,perceived_severity,alarm_state,specific_problem,affected_resource_uri)
			 VALUES ($1,$2,'temp','temp','major','updated','disk','sid:resource:storage:a')`, alarm, tenant)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	} else {
		st.mu.Lock()
		st.workItems[short.WorkItemId].LifecycleState = "RESOLVED"
		st.alarms[alarm] = &v1.Alarm{Id: alarm, TenantId: tenant, AlarmState: v1.AlarmLifecycleState_ALARM_LIFECYCLE_STATE_UPDATED}
		st.mu.Unlock()
	}
	if _, err := request(ticketRef, 300); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("resolved ticket accepted: %v", err)
	}
	if err := decide(later, true); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("approved after resolution: %v", err)
	}
	assertAccess(3*time.Minute, false)
	checkDirectory(true)
	if err := decide(later, false); err != nil {
		t.Fatalf("rejected grant had committed a vote: %v", err)
	}
	alarmRequest, err := request(alarm, 300)
	if err != nil {
		t.Fatal(err)
	}
	if alarmRequest.WorkItemId != "" {
		t.Fatalf("unlinked alarm stored as a work item: %v", alarmRequest)
	}
	if err := decide(alarmRequest, true); err != nil {
		t.Fatal(err)
	}
	assertAccess(3*time.Minute, true)

	revoke := &v1.RevokeJitElevationRequest{TenantId: tenant, IdempotencyKey: id.NewV7()}
	stopped, err := cp.RevokeJitElevation(ctx, v101AuthReq(revoke, operator))
	if err != nil {
		t.Fatal(err)
	}
	assertAccess(0, false)
	renewal, err := request(alarm, 300)
	if err != nil {
		t.Fatal(err)
	}
	if err := decide(renewal, true); err != nil {
		t.Fatal(err)
	}
	replay, err := cp.RevokeJitElevation(ctx, v101AuthReq(revoke, operator))
	if err != nil || replay.Msg.AuditSeal.GetEntryHash() != stopped.Msg.AuditSeal.GetEntryHash() {
		t.Fatalf("missing revoke receipt: %v", err)
	}
	assertAccess(time.Minute, true)

	pending, err := request(alarm, 300)
	if err != nil {
		t.Fatal(err)
	}
	if st.PGStore == nil {
		st.mu.Lock()
		st.tenants[tenant].AutonomyGovernance.MaxJitDurationSecs = 60
		st.mu.Unlock()
	} else {
		provider, _ := st.ProviderIDs()
		sess := postgres.SessionContext{ScopeMode: "platform_admin", ProviderID: provider, WriteTenantID: tenant, AuthorizedTenantIDs: []string{tenant}}
		org, err := st.PGStore.GetTenant(ctx, sess, tenant)
		if err != nil {
			t.Fatal(err)
		}
		org.AutonomyGovernance.MaxJitDurationSecs = 60
		if err := st.PGStore.UpdateTenant(ctx, sess, org, org.Version); err != nil {
			t.Fatal(err)
		}
	}
	if err := decide(pending, true); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("approved after policy change: %v", err)
	}
}

type unavailableWorkItemGrants struct{ authz.Engine }

func (unavailableWorkItemGrants) LookupAuthorizedResources(context.Context, string, string, string, string, authz.ConsistencyMode, string, time.Time) ([]string, string, error) {
	return nil, "", errors.New("work item grants unavailable")
}

func TestRequesterVisibilityOutageIsNotEmptyScope(t *testing.T) {
	st, _, _, _, _ := v101StartMemServer(t)
	st.Authz = unavailableWorkItemGrants{st.Authz}
	caller := CallerPrincipal{Role: "client_requester", SubjectID: id.DemoActorMajaID, BoundTenantID: id.DemoTenantOsloLogisticsID}
	if _, err := st.SessionForCallerContext(t.Context(), caller, PermCreateTicketOrOrder, "", true); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("expected retryable scope error, got %v", err)
	}
}
