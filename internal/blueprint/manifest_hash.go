package blueprint

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/audit"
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
	normSchema := strings.TrimSpace(bp.JsonSchema)
	if normSchema != "" {
		c, err := CanonicalSchemaJCS(normSchema)
		if err != nil {
			return "", err
		}
		normSchema = c
	}
	normLayout, err := CanonicalUIFormLayoutJCS(bp.UiFormLayoutJson)
	if err != nil {
		return "", err
	}
	kind := bp.Kind
	if kind == v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED {
		kind = v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC
	}
	status := bp.Status
	if status == v1.BlueprintStatus_BLUEPRINT_STATUS_UNSPECIFIED {
		status = v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED
	}
	tier := bp.MaxAutonomyTier
	if tier == v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
		tier = v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT
	}
	major := bp.MajorVersion
	if major <= 0 {
		major = 1
	}
	minor := bp.MinorVersion
	if minor < 0 {
		minor = 0
	}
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
		"major_version":             major,
		"minor_version":             minor,
		"kind":                      kind.String(),
		"status":                    status.String(),
		"title":                     bp.Title,
		"description":               bp.Description,
		"json_schema":               normSchema,
		"ui_form_layout_json":       normLayout,
		"cel_rules":                 cel,
		"fulfillment_workflow_name": strings.TrimSpace(bp.FulfillmentWorkflowName),
		"max_autonomy_tier":         tier.String(),
	}
	_, shaHex, err := audit.CanonicalizeJCS(envelope)
	return shaHex, err
}
