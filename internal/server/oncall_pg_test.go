package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
)

func postgresPager(t *testing.T, s *State, sess postgres.SessionContext, receiver http.HandlerFunc) *v1.EscalationPolicy {
	t.Helper()
	pager := httptest.NewServer(receiver)
	t.Cleanup(pager.Close)
	s.AllowLoopbackWebhooksForTest = true
	team := &v1.Team{TenantId: sess.WriteTenantID, Slug: "payments", DisplayName: "Payment systems", PagingWebhook: pager.URL}
	if err := s.PGStore.UpsertTeam(t.Context(), sess, team); err != nil {
		t.Fatal(err)
	}
	pol, err := s.PGStore.UpsertEscalationPolicy(t.Context(), sess, &v1.EscalationPolicy{
		TenantId: sess.WriteTenantID, TeamId: team.Id, Name: "Primary", AutoTriggerMaxPriority: 1,
		FinalStepTimeoutSeconds: 180, Steps: []*v1.EscalationStep{{StepNumber: 1, TargetKind: "subject", TargetId: sess.ActorPseudonymID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return pol
}

func TestPostgresPagingClaimCancelledBeforeSend(t *testing.T) {
	s, sess, actor := postgresCommandState(t)
	cp := NewControlPlaneServer(s)
	ctx := postgresWorkerContext(t, sess)
	tenant := sess.WriteTenantID
	var hits atomic.Int32
	pol := postgresPager(t, s, sess, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	})
	newPage := func() (*v1.IncidentPage, error) {
		res, err := cp.triggerIncidentPageInternal(ctx, actor, tenant, pol, 1, "", "", v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, "Outage", "manual")
		return res.GetPage(), err
	}
	page, err := newPage()
	if err != nil {
		t.Fatal(err)
	}
	claim, err := s.claimNotification(ctx, tenant, "", time.Now().UTC())
	if err != nil || claim == nil {
		t.Fatalf("missing initial claim: %v, page=%v", err, page)
	}
	if _, _, err := s.PGStore.AcknowledgeIncidentPageAtomic(ctx, sess, tenant, page.Id, actor.SubjectID, true, true, nil, nil); err != nil {
		t.Fatal(err)
	}
	if ok, err := cp.deliverClaim(ctx, *claim, time.Now()); err != nil || ok || hits.Load() != 0 {
		t.Fatalf("stale page delivered: %t %v %d", ok, err, hits.Load())
	}
	if recorded, err := s.finishNotification(ctx, *claim, 503, "late failure", time.Now()); err != nil || recorded {
		t.Fatalf("late status after resolution: %t %v", recorded, err)
	}

	req := &v1.TriggerIncidentPageRequest{ExpectedTeamVersion: 1, ExpectedPolicyVersion: pol.Version, IdempotencyKey: "cancel", TenantId: tenant, EscalationPolicyId: pol.Id}
	rollback := errors.New("abort page creation")
	_, err = runIdempotent(ctx, s, actor, tenant, "test-trigger", req.IdempotencyKey, req, func(writeCtx context.Context) (*v1.TriggerIncidentPageResponse, error) {
		if _, err := cp.triggerIncidentPageInternal(writeCtx, actor, tenant, pol, 1, "", "", v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, "Outage", "manual"); err != nil {
			return nil, err
		}
		return nil, rollback
	})
	if !errors.Is(err, rollback) || hits.Load() != 0 {
		t.Fatalf("uncommitted page: %v, sends=%d", err, hits.Load())
	}
	if n, err := s.claimNotification(ctx, tenant, "", time.Now().Add(time.Hour)); err != nil || n != nil {
		t.Fatalf("rolled back page left a claim: %+v %v", n, err)
	}
	for range 2 {
		res, err := cp.TriggerIncidentPage(ctx, connect.NewRequest(req))
		if err != nil || res.Msg.Page.DeliveryStatus != "DELIVERED" || hits.Load() != 1 {
			t.Fatalf("committed page: %v %v, sends=%d", res, err, hits.Load())
		}
	}
}

func TestPostgresPromotionSurvivesPolicyLookupFailure(t *testing.T) {
	s, sess, _ := postgresCommandState(t)
	cp := NewControlPlaneServer(s)
	tenant := sess.WriteTenantID
	ctx := postgresWorkerContext(t, sess)
	var sent atomic.Int32
	pol := postgresPager(t, s, sess, func(w http.ResponseWriter, r *http.Request) {
		sent.Add(1)
		w.WriteHeader(http.StatusAccepted)
	})
	item, err := cp.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{
		TenantId: tenant, IdempotencyKey: "p3", Priority: 3, Title: "Slow checkout", AssignedTeamId: pol.TeamId,
	}))
	if err != nil {
		t.Fatal(err)
	}
	ticket := item.Msg.WorkItem
	// Make policy decoding fail only at the evaluation boundary. Repairing
	// it must recover the committed promotion without repeating the CAS.
	if err := s.PGStore.WithTx(ctx, sess, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE public.escalation_policies SET steps_json='{}' WHERE tenant_id=$1 AND id=$2", tenant, pol.Id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p1 := int32(1)
	req := connect.NewRequest(&v1.UpdateWorkItemRequest{
		TenantId: tenant, IdempotencyKey: "p1", Priority: &p1, WorkItemId: ticket.Id, ExpectedVersion: ticket.Version,
	})
	if _, err := cp.UpdateWorkItem(ctx, req); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("expected interrupted policy lookup: %v", err)
	}
	committed, err := s.PGStore.GetWorkItem(ctx, sess, tenant, ticket.Id)
	if err != nil || committed.Priority != 1 || committed.Version != ticket.Version+1 {
		t.Fatalf("promotion was not committed: %v %v", committed, err)
	}
	query := postgres.IncidentPageQuery{TenantID: tenant, Visibilities: allowedSQLVisibilities(CallerPrincipal{Role: "msp_lead"}), EventWindow: postgres.EventWindow{Limit: 2}}
	pages, _, err := s.PGStore.QueryIncidentPages(ctx, sess, query)
	if err != nil || len(pages) != 0 || sent.Load() != 0 {
		t.Fatalf("incomplete page: %v %v sends=%d", pages, err, sent.Load())
	}
	if _, err := s.PGStore.UpsertEscalationPolicy(ctx, sess, pol); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		res, err := cp.UpdateWorkItem(ctx, req)
		if err != nil || res.Msg.WorkItem.Version != committed.Version {
			t.Fatalf("promotion retry: %v %v", res, err)
		}
	}
	pages, _, err = s.PGStore.QueryIncidentPages(ctx, sess, query)
	if err != nil || len(pages) != 1 || pages[0].WorkItemId != ticket.Id || pages[0].Status != "TRIGGERED" {
		t.Fatalf("wrong pages: %v %v", pages, err)
	}
	if n, delivered, err := s.ProcessPendingOnCallNotificationsAt(ctx, time.Now().UTC()); err != nil || n != 1 || delivered != 1 || sent.Load() != 1 {
		t.Fatalf("expected one notification: tried=%d delivered=%d sends=%d error=%v", n, delivered, sent.Load(), err)
	}
}

func TestPostgresTicketResolutionReplacesPendingNotification(t *testing.T) {
	st, sess, actor := postgresCommandState(t)
	cp := NewControlPlaneServer(st)
	ctx := postgresWorkerContext(t, sess)
	tenant := sess.WriteTenantID
	var deliveries atomic.Int32
	policy := postgresPager(t, st, sess, func(w http.ResponseWriter, _ *http.Request) {
		deliveries.Add(1)
		w.WriteHeader(http.StatusAccepted)
	})
	opened, err := cp.CreateWorkItem(ctx, connect.NewRequest(&v1.CreateWorkItemRequest{TenantId: tenant, Title: "Connection interrupted", Priority: 3}))
	if err != nil {
		t.Fatal(err)
	}
	ticket := opened.Msg.WorkItem
	res, err := cp.triggerIncidentPageInternal(ctx, actor, tenant, policy, 1, ticket.Id, "", ticket.Visibility, "Connection interrupted", "manual")
	if err != nil {
		t.Fatal(err)
	}
	req := &v1.TransitionWorkItemRequest{TenantId: tenant, WorkItemId: ticket.Id, ExpectedVersion: ticket.Version, TargetLifecycleState: "CLOSED", IdempotencyKey: "close"}
	for range 2 {
		if _, err = cp.TransitionWorkItem(ctx, connect.NewRequest(req)); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().UTC()
	claim, err := st.claimNotification(ctx, tenant, "", at)
	if err != nil || claim == nil || claim.OperationID != res.Page.Id+":RESOLVED" {
		t.Fatalf("missing resolution notification: %v %v", claim, err)
	}
	if delivered, err := cp.deliverClaim(ctx, *claim, at); err != nil || !delivered || deliveries.Load() != 1 {
		t.Fatalf("resolution: %t %v %d", delivered, err, deliveries.Load())
	}
	if n, err := st.claimNotification(ctx, tenant, "", at.Add(time.Hour)); err != nil || n != nil {
		t.Fatalf("unexpected extra delivery: %v %v", n, err)
	}
}

func TestPagingBackoffStartsAtResponse(t *testing.T) {
	s, sess, actor := postgresCommandState(t)
	cp := NewControlPlaneServer(s)
	ctx := postgresWorkerContext(t, sess)
	tenant := sess.WriteTenantID
	response := make(chan time.Time, 1)
	pol := postgresPager(t, s, sess, func(w http.ResponseWriter, r *http.Request) {
		select {
		case response <- time.Now().UTC():
		default:
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	if _, err := cp.triggerIncidentPageInternal(ctx, actor, tenant, pol, 1, "", "", v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, "Outage", "manual"); err != nil {
		t.Fatal(err)
	}
	if n, delivered, err := s.ProcessPendingOnCallNotificationsAt(ctx, time.Now()); err != nil || n != 1 || delivered != 0 {
		t.Fatalf("failed attempt: %d/%d %v", delivered, n, err)
	}
	var first time.Time
	select {
	case first = <-response:
	default:
		t.Fatal("receiver did not get the first attempt")
	}
	// The receiver saw the request after the worker started this sweep.
	at := first.Add(2*time.Second - time.Microsecond)
	if due, err := s.duePageTenants(ctx, at); err != nil || len(due) != 0 {
		t.Fatalf("retry due before full delay after failure: %v, %v", due, err)
	}
	at = first.Add(time.Hour)
	if due, err := s.duePageTenants(ctx, at); err != nil || len(due) != 1 || due[0] != tenant {
		t.Fatalf("missing due retry: %v %v", due, err)
	}
	claim, err := s.claimNotification(ctx, tenant, "", at)
	if err != nil || claim == nil {
		t.Fatalf("missing retry claim: %v", err)
	}
	if due, err := s.duePageTenants(ctx, at); err != nil || len(due) != 0 {
		t.Fatalf("leased retry available: %v %v", due, err)
	}
	if ok, err := s.finishNotification(ctx, *claim, 200, "", at); err != nil || !ok {
		t.Fatalf("save retry: %t %v", ok, err)
	}
	if due, err := s.duePageTenants(ctx, at); err != nil || len(due) != 0 {
		t.Fatalf("completed retry available: %v %v", due, err)
	}
}
