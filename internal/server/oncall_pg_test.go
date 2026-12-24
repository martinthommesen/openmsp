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
		page, _, err := cp.triggerIncidentPageInternal(ctx, actor, tenant, pol, "", "", v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, "Outage", "manual")
		return page, err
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

	req := &v1.TriggerIncidentPageRequest{IdempotencyKey: "cancel", TenantId: tenant, EscalationPolicyId: pol.Id}
	rollback := errors.New("abort page creation")
	_, err = runIdempotent(ctx, s, actor, tenant, "test-trigger", req.IdempotencyKey, req, func(writeCtx context.Context) (*v1.TriggerIncidentPageResponse, error) {
		if _, _, err := cp.triggerIncidentPageInternal(writeCtx, actor, tenant, pol, "", "", v1.VisibilityTier_VISIBILITY_TIER_TENANT_INTERNAL, "Outage", "manual"); err != nil {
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
