package execution

import (
	"errors"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
)

var ErrRunConflict = errors.New("workflow run already belongs to a different work item, model or input trust level")

// Prepare fills in the identity of standalone executions. Temporal callers
// supply both IDs so re-delivery finds the same execution across processes.
func Prepare(ex *v1.AgentExecution) {
	if !id.IsUUID(ex.Id) {
		ex.Id = id.NewV7()
	}
	ex.TemporalWorkflowId = strings.TrimSpace(ex.TemporalWorkflowId)
	ex.TemporalRunId = strings.TrimSpace(ex.TemporalRunId)
	ex.WorkItemId = strings.TrimSpace(ex.WorkItemId)
	ex.LlmProviderModel = strings.TrimSpace(ex.LlmProviderModel)
	if ex.TemporalWorkflowId == "" {
		ex.TemporalWorkflowId = "wf-" + ex.Id
	}
	if ex.TemporalRunId == "" {
		ex.TemporalRunId = "run-" + ex.Id
	}
	if ex.LlmProviderModel == "" {
		ex.LlmProviderModel = "local_vllm"
	}
}

func CheckRun(existing, requested *v1.AgentExecution) error {
	if !strings.EqualFold(existing.WorkItemId, requested.WorkItemId) || existing.LlmProviderModel != requested.LlmProviderModel || existing.TaintedUntrustedInput != requested.TaintedUntrustedInput {
		return ErrRunConflict
	}
	return nil
}
