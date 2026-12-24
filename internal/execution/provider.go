package execution

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"github.com/martinthommesen/openmsp/internal/id"
	"google.golang.org/protobuf/proto"
)

var (
	ErrOperationConflict = errors.New("provider operation already bound to another request or outcome")
	ErrStaleOperation    = errors.New("execution, work item or connector binding does not match the provider operation")
)

type ProviderOperation struct {
	ID        string
	AttemptID string
	Digest    string
	Output    string
}

// Only canonical JSON objects cross the storage boundary. The input is
// fingerprinted and discarded. Store only the schema-checked provider result.
func ProviderJSON(raw string) (string, error) {
	if len(raw) > 512<<10 || !strings.HasPrefix(strings.TrimSpace(raw), "{") {
		return "", errors.New("expected a provider JSON object no larger than 512 KiB")
	}
	data, _, err := audit.CanonicalizeJCS(json.RawMessage(raw))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func NewProviderOperation(req *v1.ReserveProviderOperationRequest) (ProviderOperation, error) {
	if !id.IsUUID(req.TenantId) || !id.IsUUID(req.AgentExecutionId) || !id.IsUUID(req.AttemptId) ||
		!id.IsUUID(req.ConnectorBindingId) || req.ConnectorBindingVersion < 1 ||
		(req.WorkItemId != "" && !id.IsUUID(req.WorkItemId)) ||
		strings.TrimSpace(req.OperationName) == "" || len(req.OperationName) > 256 {
		return ProviderOperation{}, errors.New("missing or invalid provider operation identity")
	}
	intent := proto.Clone(req).(*v1.ReserveProviderOperationRequest)
	input, err := ProviderJSON(req.InputJson)
	if err != nil {
		return ProviderOperation{}, err
	}
	intent.InputJson = input
	intent.AttemptId = ""
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(intent)
	if err != nil {
		return ProviderOperation{}, err
	}
	return ProviderOperation{ID: id.NewV7(), AttemptID: req.AttemptId, Digest: fmt.Sprintf("%x", sha256.Sum256(data))}, nil
}

// Only a transport retry of the winning invocation can recover its grant.
// Every new Temporal attempt has a different attempt ID.
func (op ProviderOperation) Reservation(request ProviderOperation) (*v1.ReserveProviderOperationResponse, error) {
	if op.Digest != request.Digest {
		return nil, ErrOperationConflict
	}
	return &v1.ReserveProviderOperationResponse{OperationId: op.ID, Acquired: op.Output == "" && op.AttemptID == request.AttemptID, ProviderOutputJson: op.Output}, nil
}

func (op *ProviderOperation) Record(operationID, output string) error {
	if op.ID != operationID || output == "" || (op.Output != "" && op.Output != output) {
		return ErrOperationConflict
	}
	op.Output = output
	return nil
}
