package blueprint

import (
	"errors"
	"strings"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
)

// Pins are the effective rules used to accept a single work item. A service
// order can contain multiple offerings, each with its own tenant override.
type Pins map[string]Pin

type Pin struct {
	BlueprintID         string `json:"blueprint_id"`
	BlueprintKey        string `json:"blueprint_key"`
	Major               int32  `json:"major_version"`
	Minor               int32  `json:"minor_version"`
	OverrideID          string `json:"override_id,omitempty"`
	OverrideVersion     int32  `json:"override_version,omitempty"`
	JSONSchema          string `json:"json_schema"`
	OverridePatchJSON   string `json:"override_patch_json,omitempty"`
	BaseTransitionGuard string `json:"base_transition_guard"`
	ExtTransitionGuard  string `json:"ext_transition_guard"`
	PriorityCalcExpr    string `json:"priority_calc_expr,omitempty"`
	TeamRoutingExpr     string `json:"team_routing_expr,omitempty"`
}

var ErrMissingPin = errors.New("creation-time blueprint rules unavailable, restore the original rule snapshot before editing or transitioning this ticket")

func Capture(bp *v1.Blueprint, ov *v1.TenantBlueprintOverride) Pin {
	if !ov.GetEnabled() {
		ov = nil
	}
	schema := strings.TrimSpace(bp.JsonSchema)
	if schema == "" {
		schema = "{}"
	}
	base, ext := bp.GetCelRules(), ov.GetCelGuardExtensions()
	expr := func(rule, override string) string {
		if strings.TrimSpace(override) != "" {
			return strings.TrimSpace(override)
		}
		return strings.TrimSpace(rule)
	}
	return Pin{
		BlueprintID: bp.Id, BlueprintKey: bp.Key, Major: bp.MajorVersion, Minor: bp.MinorVersion,
		OverrideID: ov.GetId(), OverrideVersion: ov.GetOverrideVersion(),
		JSONSchema: schema, OverridePatchJSON: ov.GetSchemaSubtypePatchJson(),
		BaseTransitionGuard: strings.TrimSpace(base.GetTransitionGuardExpr()),
		ExtTransitionGuard:  strings.TrimSpace(ext.GetTransitionGuardExpr()),
		PriorityCalcExpr:    expr(base.GetPriorityCalcExpr(), ext.GetPriorityCalcExpr()),
		TeamRoutingExpr:     expr(base.GetTeamRoutingExpr(), ext.GetTeamRoutingExpr()),
	}
}

func (p Pin) Matches(blueprintID string) bool {
	return blueprintID != "" && p.BlueprintID == blueprintID && p.BlueprintKey != "" && p.Major > 0 && p.Minor >= 0 && p.JSONSchema != "" &&
		((p.OverrideID == "" && p.OverrideVersion == 0) || (p.OverrideID != "" && p.OverrideVersion > 0))
}
