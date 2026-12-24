package server

import (
	"context"
	"encoding/json"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/store/postgres"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
)

// A signal wakes the existing refresh or starts it. Reading the current binding
// on every pass makes late configuration events harmless.
func (s *ControlPlaneServer) scheduleDiscovery(ctx context.Context, sess postgres.SessionContext, cb *v1.ConnectorBinding) error {
	if cb.ConnectorType != "cloud.kubernetes" && cb.ConnectorType != "gitops.argocd" {
		return nil
	}
	env := dispatch.Envelope{
		DispatchKind: "connector_discovery", TenantID: cb.TenantId,
		WorkflowID: temporal.ConnectorDiscoveryWorkflowID(cb.TenantId, cb.Id),
		TaskQueue:  temporal.TaskQueueDiscovery, WorkflowName: temporal.WorkflowTopologyRefresh,
		DiscoveryInput: &dispatch.TopologyRefreshInput{TenantID: cb.TenantId, ConnectorBindingID: cb.Id},
	}
	if s.State.PGStore == nil {
		return s.State.Temporal.DispatchNow(ctx, env)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	return s.State.PGStore.EmitTemporalDispatchEvent(ctx, sess, cb.TenantId, env.WorkflowID, "start_workflow", "io.openmsp.v1.temporal.start_workflow", raw)
}
