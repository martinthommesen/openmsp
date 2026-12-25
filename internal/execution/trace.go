package execution

import (
	"encoding/json"
	"errors"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

// TraceBatch describes one committed snapshot. LastStep includes all frames
// in that snapshot, even when a reader needs several batches to catch up.
type TraceBatch struct {
	Frames   []*v1.AgentTraceFrame
	LastStep int64
	Terminal bool
}

const TraceBatchSize = 128

// ValidateFrames checks the entire append before any frame can change a run's outcome.
func ValidateFrames(frames []*v1.AgentTraceFrame) error {
	for _, f := range frames {
		if strings.TrimSpace(f.GetFrameId()) == "" {
			return errors.New("each trace frame requires a stable frame_id")
		}
		if _, ok := v1.TracePhase_name[int32(f.Phase)]; !ok || f.Phase == v1.TracePhase_TRACE_PHASE_UNSPECIFIED {
			return errors.New("each trace frame requires a valid phase")
		}
		if raw := strings.TrimSpace(f.TokenizedDetailJson); raw != "" && !json.Valid([]byte(raw)) {
			return errors.New("trace frame details must be valid JSON")
		}
	}
	return nil
}
