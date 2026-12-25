package server

import (
	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/oncall"
	"github.com/martinthommesen/openmsp/internal/temporal"
	"github.com/martinthommesen/openmsp/internal/temporal/dispatch"
)

func onCallDispatch(page *v1.IncidentPage, pol *v1.EscalationPolicy) dispatch.Envelope {
	timeout := pol.FinalStepTimeoutSeconds
	if timeout <= 0 {
		timeout = oncall.DefaultFinalStepTimeoutSeconds
	}
	wfSteps := make([]dispatch.OnCallStepSpec, 0, len(pol.Steps))
	for idx, st := range pol.Steps {
		sn := st.StepNumber
		if sn <= 0 {
			sn = int32(idx + 1)
		}
		wfSteps = append(wfSteps, dispatch.OnCallStepSpec{
			StepNumber:   sn,
			DelaySeconds: max(int32(0), st.DelaySeconds),
			TargetKind:   st.TargetKind,
			TargetID:     st.TargetId,
		})
	}
	return dispatch.Envelope{
		DispatchKind: "oncall_escalation",
		TenantID:     page.TenantId,
		WorkflowID:   page.TemporalWorkflowId,
		TaskQueue:    temporal.TaskQueueTriage,
		WorkflowName: temporal.WorkflowOnCallEscalation,
		OnCallInput: &dispatch.OnCallEscalationWorkflowInput{
			TenantID:                page.TenantId,
			PageID:                  page.Id,
			EscalationPolicyID:      pol.Id,
			TeamID:                  pol.TeamId,
			WorkItemID:              page.WorkItemId,
			AlarmID:                 page.AlarmId,
			Summary:                 page.Summary,
			RepeatCycles:            pol.RepeatCycles,
			PinnedPolicyVersion:     page.PinnedPolicyVersion,
			FinalStepTimeoutSeconds: timeout,
			AwaitInitialDelivery:    page.DeliveryStatus == "SAVED_QUEUED",
			Steps:                   wfSteps,
		},
	}
}
