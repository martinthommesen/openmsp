package postgres

import (
	"errors"
	"testing"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/execution"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

func TestProviderReservationAcrossWorkers(t *testing.T) {
	st, _, tenant, _, admin := openHardeningTestStore(t)
	ctx := t.Context()
	cb := &v1.ConnectorBinding{TenantId: tenant, ConnectorType: "gitops.argocd", Name: "apps", ExecutionPlane: "CONTROL_PLANE", SecretRefUri: "openbao://tenants/" + tenant + "/apps", Enabled: true}
	if err := st.CreateConnectorBinding(ctx, admin, cb); err != nil {
		t.Fatal(err)
	}
	worker := admin
	worker.ActorRole = "system_temporal_worker"
	worker.ScopeMode = MapRoleToScopeMode(worker.ActorRole)
	ex, err := st.CreateOrGetAgentExecution(ctx, worker, &v1.AgentExecution{TenantId: tenant, Status: "RUNNING", EffectiveTier: v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED})
	if err != nil {
		t.Fatal(err)
	}
	req := &v1.ReserveProviderOperationRequest{TenantId: tenant, AgentExecutionId: ex.Id, ConnectorBindingId: cb.Id, ConnectorBindingVersion: cb.Version, OperationName: "argocd.rollbackToRevision", InputJson: `{"target_revision":"abcdef0","application":"api"}`, CapabilityTokenJti: "jti-a", AttemptId: id.NewV7()}
	type result struct {
		attempt  string
		response *v1.ReserveProviderOperationResponse
		err      error
	}
	reserve := func(input *v1.ReserveProviderOperationRequest) result {
		op, err := execution.NewProviderOperation(input)
		if err != nil {
			return result{err: err}
		}
		res, err := st.ReserveProviderOperation(ctx, worker, input, op)
		return result{input.AttemptId, res, err}
	}
	const n = 12
	ch := make(chan result, n)
	for range n {
		current := proto.Clone(req).(*v1.ReserveProviderOperationRequest)
		current.AttemptId = id.NewV7()
		go func() { ch <- reserve(current) }()
	}
	wins := 0
	firstID := ""
	for range n {
		res := <-ch
		if res.err != nil {
			t.Fatal(res.err)
		}
		if firstID == "" {
			firstID = res.response.OperationId
		}
		if firstID == "" || res.response.OperationId != firstID || res.response.ProviderOutputJson != "" {
			t.Fatalf("unexpected reserved operation: %v", res.response)
		}
		if res.response.Acquired {
			wins++
			req.AttemptId = res.attempt
		}
	}
	if wins != 1 {
		t.Fatalf("granted %d workers", wins)
	}
	if again := reserve(req); again.err != nil || !again.response.Acquired {
		t.Fatalf("lost reservation reply: %+v", again)
	}
	req.AttemptId = id.NewV7()
	req.InputJson = `{ "application":"api", "target_revision":"abcdef0" }`
	if retry := reserve(req); retry.err != nil || retry.response.Acquired {
		t.Fatalf("second worker may submit: %+v", retry)
	}
	const out = `{"targetRevision":"abcdef0"}`
	for range 2 {
		if err := st.RecordProviderOutcome(ctx, worker, tenant, ex.Id, firstID, out); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RecordProviderOutcome(ctx, worker, tenant, ex.Id, firstID, `{}`); !errors.Is(err, execution.ErrOperationConflict) {
		t.Fatalf("receipt replaced: %v", err)
	}
	if retry := reserve(req); retry.err != nil || retry.response.Acquired || retry.response.ProviderOutputJson != out {
		t.Fatalf("lost receipt: %+v", retry)
	}
	req.InputJson = `{"target_revision":"1234567","application":"api"}`
	if conflict := reserve(req); !errors.Is(conflict.err, execution.ErrOperationConflict) {
		t.Fatalf("receipt reused for new revision: %+v", conflict)
	}
	if err := st.RecordProviderOutcome(ctx, admin, tenant, ex.Id, firstID, out); err == nil {
		t.Fatal("operator could read a worker receipt")
	}
}
