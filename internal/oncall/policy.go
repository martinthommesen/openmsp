package oncall

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

var (
	ErrNameTaken     = errors.New("that name is already in use in this tenant")
	ErrScheduleInUse = errors.New("remove the schedule's overrides, update active policies and finish any pages using this schedule before deleting it")
	ErrTarget        = errors.New("choose a team in this tenant and a schedule owned by the policy team")
	ErrUnavailable   = errors.New("replace disabled or erased responders before saving")
)

const DefaultFinalStepTimeoutSeconds = int32(300)

func ValidateSteps(owner string, steps []*v1.EscalationStep) ([]*v1.EscalationStep, error) {
	if len(steps) == 0 {
		return nil, errors.New("at least one EscalationStep is required")
	}
	out := make([]*v1.EscalationStep, 0, len(steps))
	seenSteps := make(map[int32]bool, len(steps))
	for idx, st := range steps {
		if st == nil || st.StepNumber < 0 {
			return nil, fmt.Errorf("invalid escalation step at position %d", idx+1)
		}
		cloned := proto.CloneOf(st)
		if cloned.StepNumber <= 0 {
			cloned.StepNumber = int32(idx + 1)
		}

		if seenSteps[cloned.StepNumber] {
			return nil, fmt.Errorf("duplicate escalation step_number %d", cloned.StepNumber)
		}
		seenSteps[cloned.StepNumber] = true

		kind := strings.ToLower(strings.TrimSpace(cloned.TargetKind))
		switch kind {
		case "schedule", "team_lead", "subject":
			cloned.TargetKind = kind
		default:
			return nil, fmt.Errorf("escalation step %d has unsupported target_kind %q (expected schedule, team_lead, or subject)", cloned.StepNumber, st.TargetKind)
		}
		cloned.TargetId = strings.ToLower(strings.TrimSpace(cloned.TargetId))
		if kind == "team_lead" && cloned.TargetId == "" {
			cloned.TargetId = owner
		}
		if !id.IsUUID(cloned.TargetId) {
			return nil, fmt.Errorf("escalation step %d with target_kind %q requires a valid target_id", cloned.StepNumber, kind)
		}
		out = append(out, cloned)
	}
	if len(out) == 0 {
		return nil, errors.New("at least one valid EscalationStep is required")
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].StepNumber < out[j].StepNumber
	})
	for idx, st := range out {
		if idx == 0 && st.DelaySeconds != 0 {
			return nil, errors.New("the first escalation step is sent immediately and must have zero delay")
		}
		if st.DelaySeconds < 0 || st.DelaySeconds > 86400 {
			return nil, fmt.Errorf("escalation step %d delay_seconds must be between 0 and 86400", st.StepNumber)
		}
		if idx > 0 && st.DelaySeconds < 1 {
			return nil, fmt.Errorf("escalation step %d delay_seconds must be between 1 and 86400", st.StepNumber)
		}
	}
	return out, nil
}

func References(steps []*v1.EscalationStep, kind, target string) bool {
	for _, step := range steps {
		if step.GetTargetKind() == kind && step.TargetId == target {
			return true
		}
	}
	return false
}

// CanRespond prevents a late acknowledgement from moving an exhausted page
// back into the active set. Another page can already own that ticket/policy.
func CanRespond(status string, resolve bool) bool {
	return status == "TRIGGERED" || resolve && (status == "ACKNOWLEDGED" || status == "EXHAUSTED")
}
