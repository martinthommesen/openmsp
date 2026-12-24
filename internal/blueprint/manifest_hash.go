package blueprint

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
	"google.golang.org/protobuf/proto"
)

// CanonicalSchemaJCS validates and canonicalizes a JSON Schema object string into RFC-8785 JCS.
func CanonicalSchemaJCS(rawSchema string) (string, error) {
	trimmed := strings.TrimSpace(rawSchema)
	if trimmed == "" {
		return "{}", nil
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return "", fmt.Errorf("invalid json_schema JSON: %w", err)
	}
	if _, ok := parsed.(map[string]any); !ok {
		return "", errors.New("json_schema must be a JSON object")
	}
	jcsBytes, _, err := audit.CanonicalizeJCS(parsed)
	if err != nil {
		return "", err
	}
	return string(jcsBytes), nil
}

// CanonicalUIFormLayoutJCS validates and canonicalizes an optional UI form layout JSON object
// into RFC-8785 JCS, normalizing empty or `{}` layouts to `""` so Postgres JSONB `{}` round-trips
// identically to omitted manifest fields.
func CanonicalUIFormLayoutJCS(rawLayout string) (string, error) {
	trimmed := strings.TrimSpace(rawLayout)
	if trimmed == "" || trimmed == "{}" {
		return "", nil
	}
	if len(trimmed) > MaxBlueprintSchemaBytes {
		return "", fmt.Errorf("ui_form_layout_json exceeds %d bytes", MaxBlueprintSchemaBytes)
	}
	var parsed map[string]any
	if err := decodeJSONWithNumbers(trimmed, &parsed); err != nil {
		return "", fmt.Errorf("invalid ui_form_layout_json: %w", err)
	}
	if len(parsed) == 0 {
		return "", nil
	}
	jcsBytes, _, err := audit.CanonicalizeJCS(parsed)
	if err != nil {
		return "", err
	}
	return string(jcsBytes), nil
}

type canonicalCelEnvelope struct {
	UIVisibilityExpr    string `json:"ui_visibility_expr,omitempty"`
	TransitionGuardExpr string `json:"transition_guard_expr,omitempty"`
	TeamRoutingExpr     string `json:"team_routing_expr,omitempty"`
	PriorityCalcExpr    string `json:"priority_calc_expr,omitempty"`
}

// ComputeBlueprintProtoManifestSHA256 computes the canonical RFC-8785 JCS SHA-256 digest
// over a Layer-1 Blueprint specification, shared identically by the `openmsp` GitOps CLI
// and `CatalogService.ApplyBlueprint` server-side drift lock verification.
func ComputeBlueprintProtoManifestSHA256(bp *v1.Blueprint) (string, error) {
	if bp == nil {
		return "", errors.New("blueprint is nil")
	}
	normSchema, err := CanonicalSchemaJCS(bp.JsonSchema)
	if err != nil {
		return "", err
	}
	normLayout, err := CanonicalUIFormLayoutJCS(bp.UiFormLayoutJson)
	if err != nil {
		return "", err
	}
	bp = proto.Clone(bp).(*v1.Blueprint)
	ApplyDefaults(bp)
	var cel canonicalCelEnvelope
	if bp.CelRules != nil {
		cel = canonicalCelEnvelope{
			UIVisibilityExpr:    strings.TrimSpace(bp.CelRules.UiVisibilityExpr),
			TransitionGuardExpr: strings.TrimSpace(bp.CelRules.TransitionGuardExpr),
			TeamRoutingExpr:     strings.TrimSpace(bp.CelRules.TeamRoutingExpr),
			PriorityCalcExpr:    strings.TrimSpace(bp.CelRules.PriorityCalcExpr),
		}
	}
	envelope := map[string]any{
		"key":                       strings.TrimSpace(bp.Key),
		"owner_tenant_id":           strings.TrimSpace(bp.OwnerTenantId),
		"major_version":             bp.MajorVersion,
		"minor_version":             bp.MinorVersion,
		"kind":                      bp.Kind.String(),
		"status":                    bp.Status.String(),
		"title":                     bp.Title,
		"description":               bp.Description,
		"json_schema":               normSchema,
		"ui_form_layout_json":       normLayout,
		"cel_rules":                 cel,
		"fulfillment_workflow_name": strings.TrimSpace(bp.FulfillmentWorkflowName),
		"max_autonomy_tier":         bp.MaxAutonomyTier.String(),
	}
	_, shaHex, err := audit.CanonicalizeJCS(envelope)
	return shaHex, err
}
