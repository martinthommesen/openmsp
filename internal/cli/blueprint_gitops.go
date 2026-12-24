package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"go.yaml.in/yaml/v3"
)

const nodeBlueprintEvalTimeout = 45 * time.Second

var blueprintKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{2,63}$`)

var allowedTopLevelManifestKeys = map[string]bool{
	"key":                       true,
	"owner_tenant_id":           true,
	"ownerTenantId":             true,
	"major_version":             true,
	"majorVersion":              true,
	"minor_version":             true,
	"minorVersion":              true,
	"kind":                      true,
	"status":                    true,
	"title":                     true,
	"description":               true,
	"json_schema":               true,
	"jsonSchema":                true,
	"jsonSchemaObj":             true,
	"ui_form_layout_json":       true,
	"uiFormLayoutJson":          true,
	"ui_form_layout":            true,
	"uiFormLayout":              true,
	"cel_rules":                 true,
	"celRules":                  true,
	"fulfillment_workflow_name": true,
	"fulfillmentWorkflowName":   true,
	"max_autonomy_tier":         true,
	"maxAutonomyTier":           true,
	"gitops_source_ref":         true,
	"gitopsSourceRef":           true,
	"gitops_manifest_sha256":    true,
	"gitopsManifestSha256":      true,
}

var allowedCelRuleKeys = map[string]bool{
	"ui_visibility_expr":    true,
	"uiVisibilityExpr":      true,
	"transition_guard_expr": true,
	"transitionGuardExpr":   true,
	"team_routing_expr":     true,
	"teamRoutingExpr":       true,
	"priority_calc_expr":    true,
	"priorityCalcExpr":      true,
}

var allowedUILayoutKeys = map[string]bool{
	"sections": true,
}

var allowedUILayoutSectionKeys = map[string]bool{
	"title":       true,
	"fields":      true,
	"description": true,
}

type BlueprintCelManifest struct {
	UIVisibilityExpr    string `json:"ui_visibility_expr,omitempty" yaml:"ui_visibility_expr,omitempty"`
	TransitionGuardExpr string `json:"transition_guard_expr,omitempty" yaml:"transition_guard_expr,omitempty"`
	TeamRoutingExpr     string `json:"team_routing_expr,omitempty" yaml:"team_routing_expr,omitempty"`
	PriorityCalcExpr    string `json:"priority_calc_expr,omitempty" yaml:"priority_calc_expr,omitempty"`
}

type BlueprintManifestSpec struct {
	Key                     string               `json:"key" yaml:"key"`
	OwnerTenantID           string               `json:"owner_tenant_id,omitempty" yaml:"owner_tenant_id,omitempty"`
	MajorVersion            int32                `json:"major_version" yaml:"major_version"`
	MinorVersion            int32                `json:"minor_version" yaml:"minor_version"`
	Kind                    string               `json:"kind,omitempty" yaml:"kind,omitempty"`
	Status                  string               `json:"status,omitempty" yaml:"status,omitempty"`
	Title                   string               `json:"title" yaml:"title"`
	Description             string               `json:"description,omitempty" yaml:"description,omitempty"`
	JSONSchema              string               `json:"json_schema" yaml:"json_schema"`
	UIFormLayoutJSON        string               `json:"ui_form_layout_json,omitempty" yaml:"ui_form_layout_json,omitempty"`
	CelRules                BlueprintCelManifest `json:"cel_rules,omitempty" yaml:"cel_rules,omitempty"`
	FulfillmentWorkflowName string               `json:"fulfillment_workflow_name,omitempty" yaml:"fulfillment_workflow_name,omitempty"`
	MaxAutonomyTier         string               `json:"max_autonomy_tier,omitempty" yaml:"max_autonomy_tier,omitempty"`
	GitopsSourceRef         string               `json:"gitops_source_ref,omitempty" yaml:"gitops_source_ref,omitempty"`
	ManifestSHA256          string               `json:"gitops_manifest_sha256,omitempty" yaml:"gitops_manifest_sha256,omitempty"`
}

func validateAllowedKeys(m map[string]any, allowed map[string]bool, scope string) error {
	var unknown []string
	for k := range m {
		if !allowed[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("unknown %s field %q", scope, unknown[0])
	}
	return nil
}

func pickSingleAlias(m map[string]any, scope string, keys ...string) (val any, present bool, matchedKey string, err error) {
	var found []string
	for _, k := range keys {
		if _, ok := m[k]; ok {
			found = append(found, k)
		}
	}
	if len(found) > 1 {
		return nil, false, "", fmt.Errorf("conflicting %s alias fields specified together: %s", scope, strings.Join(found, ", "))
	}
	if len(found) == 0 {
		return nil, false, "", nil
	}
	return m[found[0]], true, found[0], nil
}

func requireStringField(fieldName string, v any) (string, error) {
	if v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("blueprint field %q must be a string (got %T)", fieldName, v)
	}
	return strings.TrimSpace(s), nil
}

func requireEnumInput(fieldName string, v any) (string, error) {
	if v == nil {
		return "", nil
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t), nil
	case int:
		return strconv.Itoa(t), nil
	case int32:
		return strconv.FormatInt(int64(t), 10), nil
	case int64:
		return strconv.FormatInt(t, 10), nil
	case uint64:
		return strconv.FormatUint(t, 10), nil
	case json.Number:
		s := strings.TrimSpace(string(t))
		if strings.ContainsAny(s, ".eE") {
			return "", fmt.Errorf("blueprint field %q must be a string or integer enum (got %q)", fieldName, s)
		}
		if _, err := strconv.ParseInt(s, 10, 64); err != nil {
			return "", fmt.Errorf("blueprint field %q must be a string or integer enum (got %q)", fieldName, s)
		}
		return s, nil
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) || math.Trunc(t) != t {
			return "", fmt.Errorf("blueprint field %q must be a string or integer enum (got %v)", fieldName, t)
		}
		return strconv.FormatInt(int64(t), 10), nil
	default:
		return "", fmt.Errorf("blueprint field %q must be a string or integer enum (got %T)", fieldName, v)
	}
}

func parseStrictVersionInt32(fieldName string, raw any, present bool, defaultVal, minVal int32) (int32, error) {
	if !present {
		return defaultVal, nil
	}
	if raw == nil {
		return 0, fmt.Errorf("invalid %s: expected integer >= %d (got null)", fieldName, minVal)
	}
	var parsed int64
	switch t := raw.(type) {
	case int:
		parsed = int64(t)
	case int32:
		parsed = int64(t)
	case int64:
		parsed = t
	case uint64:
		if t > math.MaxInt32 {
			return 0, fmt.Errorf("invalid %s %d: exceeds int32 range", fieldName, t)
		}
		parsed = int64(t)
	case json.Number:
		s := strings.TrimSpace(string(t))
		if s == "" || strings.ContainsAny(s, ".eE") {
			return 0, fmt.Errorf("invalid %s %q: must be an integer >= %d", fieldName, s, minVal)
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid %s %q: must be an integer >= %d", fieldName, s, minVal)
		}
		parsed = n
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) || math.Trunc(t) != t {
			return 0, fmt.Errorf("invalid %s %v: must be an integer >= %d", fieldName, t, minVal)
		}
		if t < float64(minVal) || t > float64(math.MaxInt32) {
			return 0, fmt.Errorf("invalid %s %v: out of range [%d, %d]", fieldName, t, minVal, math.MaxInt32)
		}
		parsed = int64(t)
	default:
		return 0, fmt.Errorf("invalid %s (%v): must be an integer >= %d", fieldName, raw, minVal)
	}
	if parsed < int64(minVal) || parsed > math.MaxInt32 {
		return 0, fmt.Errorf("invalid %s %d: must be in range [%d, %d]", fieldName, parsed, minVal, math.MaxInt32)
	}
	return int32(parsed), nil
}

func decodeStrictJSONValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch d := tok.(type) {
	case json.Delim:
		switch d {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				keyTok, kErr := dec.Token()
				if kErr != nil {
					return nil, kErr
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, fmt.Errorf("expected JSON object string key, got %T", keyTok)
				}
				if _, exists := obj[key]; exists {
					return nil, fmt.Errorf("duplicate JSON key %q", key)
				}
				val, vErr := decodeStrictJSONValue(dec)
				if vErr != nil {
					return nil, vErr
				}
				obj[key] = val
			}
			endTok, eErr := dec.Token()
			if eErr != nil {
				return nil, eErr
			}
			if endTok != json.Delim('}') {
				return nil, fmt.Errorf("expected closing '}', got %v", endTok)
			}
			return obj, nil
		case '[':
			arr := make([]any, 0)
			for dec.More() {
				val, vErr := decodeStrictJSONValue(dec)
				if vErr != nil {
					return nil, vErr
				}
				arr = append(arr, val)
			}
			endTok, eErr := dec.Token()
			if eErr != nil {
				return nil, eErr
			}
			if endTok != json.Delim(']') {
				return nil, fmt.Errorf("expected closing ']', got %v", endTok)
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", d)
		}
	default:
		return tok, nil
	}
}

func decodeStrictJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	val, err := decodeStrictJSONValue(dec)
	if err != nil {
		return nil, err
	}
	if _, trailingErr := dec.Token(); trailingErr != io.EOF {
		return nil, errors.New("unexpected trailing content after JSON object")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON object, got %T", val)
	}
	return obj, nil
}

func decodeStrictYAMLNode(node *yaml.Node) (any, error) {
	if node == nil {
		return nil, nil
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) == 0 {
			return nil, nil
		}
		return decodeStrictYAMLNode(node.Content[0])
	case yaml.AliasNode:
		return decodeStrictYAMLNode(node.Alias)
	case yaml.MappingNode:
		obj := make(map[string]any, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := node.Content[i]
			vNode := node.Content[i+1]
			if kNode.Kind != yaml.ScalarNode || kNode.ShortTag() != "!!str" {
				return nil, fmt.Errorf("YAML mapping key %q must be a string", kNode.Value)
			}
			key := kNode.Value
			if _, exists := obj[key]; exists {
				return nil, fmt.Errorf("duplicate YAML key %q", key)
			}
			val, err := decodeStrictYAMLNode(vNode)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		return obj, nil
	case yaml.SequenceNode:
		arr := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			val, err := decodeStrictYAMLNode(child)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		return arr, nil
	case yaml.ScalarNode:
		switch node.ShortTag() {
		case "!!null":
			return nil, nil
		case "!!bool":
			var b bool
			if err := node.Decode(&b); err != nil {
				return nil, err
			}
			return b, nil
		case "!!int":
			var n int64
			if err := node.Decode(&n); err != nil {
				var u uint64
				if uErr := node.Decode(&u); uErr != nil {
					return nil, err
				}
				return u, nil
			}
			return n, nil
		case "!!float":
			var f float64
			if err := node.Decode(&f); err != nil {
				return nil, err
			}
			return f, nil
		default:
			var s string
			if err := node.Decode(&s); err != nil {
				return nil, err
			}
			return s, nil
		}
	default:
		return nil, fmt.Errorf("unsupported YAML node kind %d", node.Kind)
	}
}

func decodeStrictYAMLObject(raw []byte) (map[string]any, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Kind == 0 {
		return nil, errors.New("empty blueprint manifest")
	}
	val, err := decodeStrictYAMLNode(&doc)
	if err != nil {
		return nil, err
	}
	if val == nil {
		return nil, errors.New("empty blueprint manifest")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected YAML mapping at root, got %T", val)
	}
	return obj, nil
}

func validateUILayoutObject(layout map[string]any) error {
	if err := validateAllowedKeys(layout, allowedUILayoutKeys, "ui_form_layout"); err != nil {
		return err
	}
	rawSections, ok := layout["sections"]
	if !ok || rawSections == nil {
		return nil
	}
	sections, ok := rawSections.([]any)
	if !ok {
		return fmt.Errorf("ui_form_layout.sections must be an array (got %T)", rawSections)
	}
	for i, elem := range sections {
		secMap, ok := elem.(map[string]any)
		if !ok {
			return fmt.Errorf("ui_form_layout.sections[%d] must be an object (got %T)", i, elem)
		}
		if err := validateAllowedKeys(secMap, allowedUILayoutSectionKeys, fmt.Sprintf("ui_form_layout.sections[%d]", i)); err != nil {
			return err
		}
		if rawTitle, exists := secMap["title"]; exists && rawTitle != nil {
			if _, ok := rawTitle.(string); !ok {
				return fmt.Errorf("ui_form_layout.sections[%d].title must be a string", i)
			}
		}
		if rawDesc, exists := secMap["description"]; exists && rawDesc != nil {
			if _, ok := rawDesc.(string); !ok {
				return fmt.Errorf("ui_form_layout.sections[%d].description must be a string", i)
			}
		}
		if rawFields, exists := secMap["fields"]; exists && rawFields != nil {
			fields, ok := rawFields.([]any)
			if !ok {
				return fmt.Errorf("ui_form_layout.sections[%d].fields must be an array of strings", i)
			}
			for j, f := range fields {
				if _, ok := f.(string); !ok {
					return fmt.Errorf("ui_form_layout.sections[%d].fields[%d] must be a string", i, j)
				}
			}
		}
	}
	return nil
}

func validateAndMarshalUILayout(raw any, fieldName string) (string, error) {
	if raw == nil {
		return "", nil
	}
	switch t := raw.(type) {
	case string:
		trimmed := strings.TrimSpace(t)
		if trimmed == "" || trimmed == "{}" {
			return "", nil
		}
		parsed, err := decodeStrictJSONObject([]byte(trimmed))
		if err != nil {
			return "", fmt.Errorf("invalid %s: %w", fieldName, err)
		}
		if len(parsed) == 0 {
			return "", nil
		}
		if err := validateUILayoutObject(parsed); err != nil {
			return "", err
		}
		return trimmed, nil
	case map[string]any:
		if len(t) == 0 {
			return "", nil
		}
		if err := validateUILayoutObject(t); err != nil {
			return "", err
		}
		b, err := json.Marshal(t)
		if err != nil {
			return "", fmt.Errorf("marshal %s: %w", fieldName, err)
		}
		return string(b), nil
	default:
		return "", fmt.Errorf("%s must be a JSON object or JSON object string (got %T)", fieldName, raw)
	}
}

func extractSchemaString(fieldName string, raw any) (string, error) {
	if raw == nil {
		return "", nil
	}
	switch t := raw.(type) {
	case string:
		trimmed := strings.TrimSpace(t)
		if trimmed != "" {
			if _, err := decodeStrictJSONObject([]byte(trimmed)); err != nil {
				return "", fmt.Errorf("invalid %s JSON: %w", fieldName, err)
			}
		}
		return trimmed, nil
	case map[string]any:
		b, err := json.Marshal(t)
		if err != nil {
			return "", fmt.Errorf("marshal inline %s object: %w", fieldName, err)
		}
		return string(b), nil
	default:
		return "", fmt.Errorf("%s must be a JSON object or JSON schema string (got %T)", fieldName, raw)
	}
}

func parseBlueprintKindStrict(raw string) (v1.BlueprintKind, error) {
	clean := strings.ToUpper(strings.TrimSpace(raw))
	clean = strings.TrimPrefix(clean, "BLUEPRINT_KIND_")
	switch clean {
	case "", "0", "UNSPECIFIED", "1", "CATALOG_SPEC":
		return v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC, nil
	case "2", "RESOURCE_SPEC":
		return v1.BlueprintKind_BLUEPRINT_KIND_RESOURCE_SPEC, nil
	case "3", "WORK_ITEM_EXTENSION":
		return v1.BlueprintKind_BLUEPRINT_KIND_WORK_ITEM_EXTENSION, nil
	case "4", "GRAPH_NODE_CLASS":
		return v1.BlueprintKind_BLUEPRINT_KIND_GRAPH_NODE_CLASS, nil
	case "5", "RUNBOOK_WORKFLOW":
		return v1.BlueprintKind_BLUEPRINT_KIND_RUNBOOK_WORKFLOW, nil
	default:
		return v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED, fmt.Errorf("unknown blueprint kind %q", raw)
	}
}

func parseBlueprintStatusStrict(raw string) (v1.BlueprintStatus, error) {
	clean := strings.ToUpper(strings.TrimSpace(raw))
	clean = strings.TrimPrefix(clean, "BLUEPRINT_STATUS_")
	switch clean {
	case "", "0", "UNSPECIFIED", "2", "PUBLISHED":
		return v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED, nil
	case "1", "DRAFT":
		return v1.BlueprintStatus_BLUEPRINT_STATUS_DRAFT, nil
	case "3", "DEPRECATED":
		return v1.BlueprintStatus_BLUEPRINT_STATUS_DEPRECATED, nil
	default:
		return v1.BlueprintStatus_BLUEPRINT_STATUS_UNSPECIFIED, fmt.Errorf("unknown blueprint status %q", raw)
	}
}

func parseAutonomyTierStrict(raw string) (v1.AutonomyTier, error) {
	clean := strings.ToUpper(strings.TrimSpace(raw))
	clean = strings.TrimPrefix(clean, "AUTONOMY_TIER_")
	switch clean {
	case "", "0", "UNSPECIFIED", "4", "2_CATALOG_AUTOPILOT", "TIER_2_CATALOG_AUTOPILOT":
		return v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT, nil
	case "1", "DISABLED":
		return v1.AutonomyTier_AUTONOMY_TIER_DISABLED, nil
	case "2", "0_OBSERVE", "TIER_0_OBSERVE":
		return v1.AutonomyTier_AUTONOMY_TIER_0_OBSERVE, nil
	case "3", "1_SUPERVISED", "TIER_1_SUPERVISED":
		return v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED, nil
	case "5", "3_AUTONOMOUS", "TIER_3_AUTONOMOUS":
		return v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS, nil
	default:
		return v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED, fmt.Errorf("unknown max_autonomy_tier %q", raw)
	}
}

func decodeFlexibleManifestMap(m map[string]any) (BlueprintManifestSpec, error) {
	if err := validateAllowedKeys(m, allowedTopLevelManifestKeys, "blueprint manifest"); err != nil {
		return BlueprintManifestSpec{}, err
	}

	// Schema alias handling: reject snake_case + camelCase conflicts, while allowing
	// `@openmsp/blueprint-sdk`'s paired `jsonSchema` + `jsonSchemaObj` when identical.
	_, hasSnakeSchema := m["json_schema"]
	_, hasCamelSchema := m["jsonSchema"]
	_, hasCamelSchemaObj := m["jsonSchemaObj"]
	if hasSnakeSchema && (hasCamelSchema || hasCamelSchemaObj) {
		return BlueprintManifestSpec{}, errors.New("conflicting manifest alias fields specified together: json_schema with jsonSchema/jsonSchemaObj")
	}
	var schemaStr string
	switch {
	case hasSnakeSchema:
		s, err := extractSchemaString("json_schema", m["json_schema"])
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		schemaStr = s
	case hasCamelSchema && hasCamelSchemaObj:
		s1, err := extractSchemaString("jsonSchema", m["jsonSchema"])
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		if _, ok := m["jsonSchemaObj"].(map[string]any); !ok && m["jsonSchemaObj"] != nil {
			return BlueprintManifestSpec{}, fmt.Errorf("jsonSchemaObj must be a JSON object (got %T)", m["jsonSchemaObj"])
		}
		s2, err := extractSchemaString("jsonSchemaObj", m["jsonSchemaObj"])
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		c1, err := blueprint.CanonicalSchemaJCS(s1)
		if err != nil {
			return BlueprintManifestSpec{}, fmt.Errorf("invalid jsonSchema: %w", err)
		}
		c2, err := blueprint.CanonicalSchemaJCS(s2)
		if err != nil {
			return BlueprintManifestSpec{}, fmt.Errorf("invalid jsonSchemaObj: %w", err)
		}
		if c1 != c2 {
			return BlueprintManifestSpec{}, errors.New("conflicting manifest alias fields: jsonSchema and jsonSchemaObj do not match")
		}
		schemaStr = s1
	case hasCamelSchema:
		s, err := extractSchemaString("jsonSchema", m["jsonSchema"])
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		schemaStr = s
	case hasCamelSchemaObj:
		if _, ok := m["jsonSchemaObj"].(map[string]any); !ok && m["jsonSchemaObj"] != nil {
			return BlueprintManifestSpec{}, fmt.Errorf("jsonSchemaObj must be a JSON object (got %T)", m["jsonSchemaObj"])
		}
		s, err := extractSchemaString("jsonSchemaObj", m["jsonSchemaObj"])
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		schemaStr = s
	}

	rawUI, uiPresent, uiKey, err := pickSingleAlias(m, "manifest", "ui_form_layout_json", "uiFormLayoutJson", "ui_form_layout", "uiFormLayout")
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	var uiLayoutStr string
	if uiPresent {
		uiLayoutStr, err = validateAndMarshalUILayout(rawUI, uiKey)
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
	}

	kindInput, err := requireEnumInput("kind", m["kind"])
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	kindEnum, err := parseBlueprintKindStrict(kindInput)
	if err != nil {
		return BlueprintManifestSpec{}, err
	}

	statusInput, err := requireEnumInput("status", m["status"])
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	statusEnum, err := parseBlueprintStatusStrict(statusInput)
	if err != nil {
		return BlueprintManifestSpec{}, err
	}

	rawTier, _, tierKey, err := pickSingleAlias(m, "manifest", "max_autonomy_tier", "maxAutonomyTier")
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	if tierKey == "" {
		tierKey = "max_autonomy_tier"
	}
	tierInput, err := requireEnumInput(tierKey, rawTier)
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	tierEnum, err := parseAutonomyTierStrict(tierInput)
	if err != nil {
		return BlueprintManifestSpec{}, err
	}

	var cel BlueprintCelManifest
	rawCel, celPresent, celKey, err := pickSingleAlias(m, "manifest", "cel_rules", "celRules")
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	if celPresent && rawCel != nil {
		celMap, ok := rawCel.(map[string]any)
		if !ok {
			return BlueprintManifestSpec{}, fmt.Errorf("%s must be an object (got %T)", celKey, rawCel)
		}
		if err := validateAllowedKeys(celMap, allowedCelRuleKeys, "cel_rules"); err != nil {
			return BlueprintManifestSpec{}, err
		}
		rawVis, _, visKey, err := pickSingleAlias(celMap, "cel_rules", "ui_visibility_expr", "uiVisibilityExpr")
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		rawGuard, _, guardKey, err := pickSingleAlias(celMap, "cel_rules", "transition_guard_expr", "transitionGuardExpr")
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		rawRoute, _, routeKey, err := pickSingleAlias(celMap, "cel_rules", "team_routing_expr", "teamRoutingExpr")
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		rawPrio, _, prioKey, err := pickSingleAlias(celMap, "cel_rules", "priority_calc_expr", "priorityCalcExpr")
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		visExpr, err := requireStringField("cel_rules."+visKey, rawVis)
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		guardExpr, err := requireStringField("cel_rules."+guardKey, rawGuard)
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		routeExpr, err := requireStringField("cel_rules."+routeKey, rawRoute)
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		prioExpr, err := requireStringField("cel_rules."+prioKey, rawPrio)
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
		cel = BlueprintCelManifest{
			UIVisibilityExpr:    visExpr,
			TransitionGuardExpr: guardExpr,
			TeamRoutingExpr:     routeExpr,
			PriorityCalcExpr:    prioExpr,
		}
	}

	rawMajor, majorPresent, majorKey, err := pickSingleAlias(m, "manifest", "major_version", "majorVersion")
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	if majorKey == "" {
		majorKey = "major_version"
	}
	major, err := parseStrictVersionInt32(majorKey, rawMajor, majorPresent, 1, 1)
	if err != nil {
		return BlueprintManifestSpec{}, err
	}

	rawMinor, minorPresent, minorKey, err := pickSingleAlias(m, "manifest", "minor_version", "minorVersion")
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	if minorKey == "" {
		minorKey = "minor_version"
	}
	minor, err := parseStrictVersionInt32(minorKey, rawMinor, minorPresent, 0, 0)
	if err != nil {
		return BlueprintManifestSpec{}, err
	}

	rawOwner, _, ownerKey, err := pickSingleAlias(m, "manifest", "owner_tenant_id", "ownerTenantId")
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	rawWorkflow, _, wfKey, err := pickSingleAlias(m, "manifest", "fulfillment_workflow_name", "fulfillmentWorkflowName")
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	rawSourceRef, _, srcKey, err := pickSingleAlias(m, "manifest", "gitops_source_ref", "gitopsSourceRef")
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	rawSHA, _, shaKey, err := pickSingleAlias(m, "manifest", "gitops_manifest_sha256", "gitopsManifestSha256")
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	if _, err := requireStringField(shaKey, rawSHA); err != nil {
		return BlueprintManifestSpec{}, err
	}

	keyStr, err := requireStringField("key", m["key"])
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	ownerStr, err := requireStringField(ownerKey, rawOwner)
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	titleStr, err := requireStringField("title", m["title"])
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	descStr, err := requireStringField("description", m["description"])
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	wfStr, err := requireStringField(wfKey, rawWorkflow)
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	srcStr, err := requireStringField(srcKey, rawSourceRef)
	if err != nil {
		return BlueprintManifestSpec{}, err
	}

	spec := BlueprintManifestSpec{
		Key:                     keyStr,
		OwnerTenantID:           ownerStr,
		MajorVersion:            major,
		MinorVersion:            minor,
		Kind:                    kindEnum.String(),
		Status:                  statusEnum.String(),
		Title:                   titleStr,
		Description:             descStr,
		JSONSchema:              schemaStr,
		UIFormLayoutJSON:        uiLayoutStr,
		CelRules:                cel,
		FulfillmentWorkflowName: wfStr,
		MaxAutonomyTier:         tierEnum.String(),
		GitopsSourceRef:         srcStr,
	}
	shaHex, err := ComputeManifestSHA256(spec)
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	spec.ManifestSHA256 = shaHex
	return spec, nil
}

const nodeTSBlueprintLoaderScript = `
import { pathToFileURL } from "node:url";
import { createRequire } from "node:module";
import * as path from "node:path";

const targetPath = path.resolve(process.argv[1]);
const mod = await import(pathToFileURL(targetPath).href);

let candidate = mod.default ?? mod.blueprint ?? Object.values(mod).find(
  (v) => typeof v === "object" && v !== null && ("key" in v)
);
if (!candidate) {
  throw new Error("TypeScript Blueprint module must export a BlueprintDefinition or CompiledBlueprintManifest");
}

if ("characteristicsSchema" in candidate && !("jsonSchema" in candidate)) {
  const sdkEntryPath = process.env.OPENMSP_BLUEPRINT_SDK_ENTRY
    ? path.resolve(process.env.OPENMSP_BLUEPRINT_SDK_ENTRY)
    : "";
  const sdkUrl = sdkEntryPath
    ? pathToFileURL(sdkEntryPath).href
    : "@openmsp/blueprint-sdk";
  const reqFrom = createRequire(sdkEntryPath || targetPath);
  const effectEntryUrl = pathToFileURL(reqFrom.resolve("effect")).href;
  const effectMod = await import(effectEntryUrl);
  const sdkMod = await import(sdkUrl);
  candidate = effectMod.Effect.runSync(sdkMod.compileBlueprintManifest(candidate));
}
process.stdout.write(JSON.stringify(candidate));
`

func findTrustedWorkspaceBlueprintSDK() (sdkEntry string, workspaceRoot string) {
	if explicit := strings.TrimSpace(os.Getenv("OPENMSP_BLUEPRINT_SDK_ENTRY")); explicit != "" {
		if absExplicit, err := filepath.Abs(explicit); err == nil {
			if st, sErr := os.Stat(absExplicit); sErr == nil && !st.IsDir() {
				return absExplicit, filepath.Dir(absExplicit)
			}
		}
	}
	var startDirs []string
	if wd, err := os.Getwd(); err == nil && wd != "" {
		startDirs = append(startDirs, wd)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		startDirs = append(startDirs, filepath.Dir(exe))
	}
	for _, start := range startDirs {
		dir := start
		for i := 0; i < 8; i++ {
			cand := filepath.Join(dir, "packages", "blueprint-sdk", "dist", "index.js")
			if st, sErr := os.Stat(cand); sErr == nil && !st.IsDir() {
				return cand, dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "", ""
}

func appendUniqueRealPath(paths []string, seen map[string]bool, p string) []string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return paths
	}
	if abs, err := filepath.Abs(trimmed); err == nil {
		if !seen[abs] {
			seen[abs] = true
			paths = append(paths, abs)
		}
	}
	if realP, err := filepath.EvalSymlinks(trimmed); err == nil && realP != "" {
		if !seen[realP] {
			seen[realP] = true
			paths = append(paths, realP)
		}
	}
	return paths
}

// compileTypeScriptBlueprintViaNode evaluates `.ts`/`.mts`/`.mjs`/`.js` Blueprint modules
// inside Node 22's `--permission` capability sandbox (read-only on the target directory +
// trusted SDK workspace + Node installation prefix, zero fs writes, zero child processes,
// stripped environment without ambient tokens/secrets, and a bounded 45s wall-clock timeout).
func compileTypeScriptBlueprintViaNode(ctx context.Context, filePath string) ([]byte, error) {
	absFile, err := filepath.Abs(filePath)
	if err != nil {
		return nil, err
	}
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		return nil, errors.New("node (>= 22) is required on PATH to compile .ts/@openmsp/blueprint-sdk manifests")
	}

	sdkEntry, wsRoot := findTrustedWorkspaceBlueprintSDK()

	var allowedReads []string
	seenReads := make(map[string]bool)
	allowedReads = appendUniqueRealPath(allowedReads, seenReads, filepath.Dir(absFile))
	allowedReads = appendUniqueRealPath(allowedReads, seenReads, absFile)
	if wsRoot != "" {
		allowedReads = appendUniqueRealPath(allowedReads, seenReads, wsRoot)
	}
	if sdkEntry != "" {
		allowedReads = appendUniqueRealPath(allowedReads, seenReads, filepath.Dir(sdkEntry))
	}
	if realNode, rErr := filepath.EvalSymlinks(nodeBin); rErr == nil && realNode != "" {
		nodePrefix := filepath.Dir(filepath.Dir(realNode))
		if nodePrefix != "" && nodePrefix != "/" {
			allowedReads = appendUniqueRealPath(allowedReads, seenReads, nodePrefix)
		}
	}

	evalCtx, cancel := context.WithTimeout(ctx, nodeBlueprintEvalTimeout)
	defer cancel()

	args := make([]string, 0, len(allowedReads)+6)
	args = append(args, "--permission")
	for _, rp := range allowedReads {
		args = append(args, "--allow-fs-read="+rp)
	}
	args = append(args, "--experimental-strip-types", "--input-type=module", "-e", nodeTSBlueprintLoaderScript, absFile)

	cmd := exec.CommandContext(evalCtx, nodeBin, args...)
	if wsRoot != "" {
		cmd.Dir = wsRoot
	} else {
		cmd.Dir = filepath.Dir(absFile)
	}
	minimalEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=/nonexistent",
		"NODE_NO_WARNINGS=1",
	}
	if sdkEntry != "" {
		minimalEnv = append(minimalEnv, "OPENMSP_BLUEPRINT_SDK_ENTRY="+sdkEntry)
	}
	cmd.Env = minimalEnv

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		var diagParts []string
		if errors.Is(evalCtx.Err(), context.DeadlineExceeded) {
			diagParts = append(diagParts, fmt.Sprintf("exceeded %s wall-clock timeout", nodeBlueprintEvalTimeout))
		}
		if errTxt := strings.TrimSpace(stderr.String()); errTxt != "" {
			diagParts = append(diagParts, "stderr: "+errTxt)
		}
		if outTxt := strings.TrimSpace(stdout.String()); outTxt != "" {
			diagParts = append(diagParts, "stdout: "+outTxt)
		}
		diag := strings.Join(diagParts, "; ")
		if diag == "" {
			return nil, fmt.Errorf("compile TypeScript blueprint %q via sandboxed node: %w", filePath, runErr)
		}
		return nil, fmt.Errorf("compile TypeScript blueprint %q via sandboxed node: %w (%s)", filePath, runErr, diag)
	}
	return stdout.Bytes(), nil
}

// LoadBlueprintManifest loads and normalizes a Blueprint manifest from `.json`, `.yaml`/`.yml`,
// or an Effect `Schema` TypeScript/ESM module (`.ts`, `.mts`, `.mjs`, `.js`).
func LoadBlueprintManifest(ctx context.Context, filePath string) (BlueprintManifestSpec, error) {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filePath)))
	var rawBytes []byte
	var err error
	isNodeModule := false
	switch ext {
	case ".ts", ".mts", ".mjs", ".js":
		isNodeModule = true
		rawBytes, err = compileTypeScriptBlueprintViaNode(ctx, filePath)
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
	default:
		rawBytes, err = os.ReadFile(filePath)
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
	}

	var genericMap map[string]any
	switch {
	case ext == ".yaml" || ext == ".yml":
		genericMap, err = decodeStrictYAMLObject(rawBytes)
		if err != nil {
			return BlueprintManifestSpec{}, fmt.Errorf("parse YAML blueprint manifest: %w", err)
		}
	case isNodeModule || ext == ".json":
		genericMap, err = decodeStrictJSONObject(rawBytes)
		if err != nil {
			return BlueprintManifestSpec{}, fmt.Errorf("parse JSON blueprint manifest: %w", err)
		}
	default:
		genericMap, err = decodeStrictJSONObject(rawBytes)
		if err != nil {
			genericMap, err = decodeStrictYAMLObject(rawBytes)
			if err != nil {
				return BlueprintManifestSpec{}, fmt.Errorf("parse JSON/YAML blueprint manifest: %w", err)
			}
		}
	}
	if len(genericMap) == 0 {
		return BlueprintManifestSpec{}, errors.New("empty blueprint manifest")
	}
	return decodeFlexibleManifestMap(genericMap)
}

func specToProtoForHash(spec BlueprintManifestSpec) (*v1.Blueprint, error) {
	kindEnum, err := parseBlueprintKindStrict(spec.Kind)
	if err != nil {
		return nil, err
	}
	statusEnum, err := parseBlueprintStatusStrict(spec.Status)
	if err != nil {
		return nil, err
	}
	tierEnum, err := parseAutonomyTierStrict(spec.MaxAutonomyTier)
	if err != nil {
		return nil, err
	}
	return &v1.Blueprint{
		Key:              spec.Key,
		OwnerTenantId:    spec.OwnerTenantID,
		MajorVersion:     spec.MajorVersion,
		MinorVersion:     spec.MinorVersion,
		Kind:             kindEnum,
		Status:           statusEnum,
		Title:            spec.Title,
		Description:      spec.Description,
		JsonSchema:       spec.JSONSchema,
		UiFormLayoutJson: spec.UIFormLayoutJSON,
		CelRules: &v1.BlueprintCelRules{
			UiVisibilityExpr:    spec.CelRules.UIVisibilityExpr,
			TransitionGuardExpr: spec.CelRules.TransitionGuardExpr,
			TeamRoutingExpr:     spec.CelRules.TeamRoutingExpr,
			PriorityCalcExpr:    spec.CelRules.PriorityCalcExpr,
		},
		FulfillmentWorkflowName: spec.FulfillmentWorkflowName,
		MaxAutonomyTier:         tierEnum,
		GitopsSourceRef:         spec.GitopsSourceRef,
	}, nil
}

// ComputeManifestSHA256 computes a deterministic RFC-8785 JCS SHA-256 digest over the
// Blueprint's structural Layer-1 specification.
func ComputeManifestSHA256(spec BlueprintManifestSpec) (string, error) {
	bp, err := specToProtoForHash(spec)
	if err != nil {
		return "", err
	}
	return blueprint.ComputeBlueprintProtoManifestSHA256(bp)
}

// LintBlueprintManifest validates Blueprint key naming, enums, UI form layout JSON,
// JSON Schema Draft 2020-12 specification, and all 4 CEL expressions offline.
func LintBlueprintManifest(spec BlueprintManifestSpec) error {
	if !blueprintKeyPattern.MatchString(spec.Key) {
		return fmt.Errorf("blueprint key %q must match ^[a-z][a-z0-9_.-]{2,63}$", spec.Key)
	}
	if spec.MajorVersion < 1 {
		return fmt.Errorf("blueprint major_version must be >= 1 (got %d)", spec.MajorVersion)
	}
	if spec.MinorVersion < 0 {
		return fmt.Errorf("blueprint minor_version must be >= 0 (got %d)", spec.MinorVersion)
	}
	if _, err := parseBlueprintKindStrict(spec.Kind); err != nil {
		return err
	}
	if _, err := parseBlueprintStatusStrict(spec.Status); err != nil {
		return err
	}
	if _, err := parseAutonomyTierStrict(spec.MaxAutonomyTier); err != nil {
		return err
	}
	if strings.TrimSpace(spec.Title) == "" {
		return errors.New("blueprint title is required")
	}
	if strings.TrimSpace(spec.JSONSchema) == "" {
		return errors.New("blueprint json_schema is required")
	}
	if _, err := blueprint.ParseAndValidateSchemaSpec(spec.JSONSchema); err != nil {
		return fmt.Errorf("json_schema validation failed: %w", err)
	}
	if _, err := validateAndMarshalUILayout(spec.UIFormLayoutJSON, "ui_form_layout_json"); err != nil {
		return err
	}
	if _, err := blueprint.CanonicalUIFormLayoutJCS(spec.UIFormLayoutJSON); err != nil {
		return err
	}
	celEval, err := blueprint.NewEvaluator()
	if err != nil {
		return fmt.Errorf("init CEL evaluator: %w", err)
	}
	if err := celEval.ValidateGuardExpr(spec.CelRules.UIVisibilityExpr); err != nil {
		return fmt.Errorf("invalid cel_rules.ui_visibility_expr: %w", err)
	}
	if err := celEval.ValidateGuardExpr(spec.CelRules.TransitionGuardExpr); err != nil {
		return fmt.Errorf("invalid cel_rules.transition_guard_expr: %w", err)
	}
	if err := celEval.ValidateRouteExpr(spec.CelRules.TeamRoutingExpr); err != nil {
		return fmt.Errorf("invalid cel_rules.team_routing_expr: %w", err)
	}
	if err := celEval.ValidatePriorityExpr(spec.CelRules.PriorityCalcExpr); err != nil {
		return fmt.Errorf("invalid cel_rules.priority_calc_expr: %w", err)
	}
	return nil
}

func ToApplyBlueprintRequest(spec BlueprintManifestSpec, gitopsManaged, breakLock bool, overrideSourceRef string) (*v1.ApplyBlueprintRequest, error) {
	kindEnum, err := parseBlueprintKindStrict(spec.Kind)
	if err != nil {
		return nil, err
	}
	statusEnum, err := parseBlueprintStatusStrict(spec.Status)
	if err != nil {
		return nil, err
	}
	tierEnum, err := parseAutonomyTierStrict(spec.MaxAutonomyTier)
	if err != nil {
		return nil, err
	}
	shaHex, err := ComputeManifestSHA256(spec)
	if err != nil {
		return nil, err
	}
	srcRef := spec.GitopsSourceRef
	if strings.TrimSpace(overrideSourceRef) != "" {
		srcRef = strings.TrimSpace(overrideSourceRef)
	}
	return &v1.ApplyBlueprintRequest{
		OwnerTenantId:    spec.OwnerTenantID,
		Key:              spec.Key,
		MajorVersion:     spec.MajorVersion,
		MinorVersion:     spec.MinorVersion,
		Kind:             kindEnum,
		Status:           statusEnum,
		Title:            spec.Title,
		Description:      spec.Description,
		JsonSchema:       spec.JSONSchema,
		UiFormLayoutJson: spec.UIFormLayoutJSON,
		CelRules: &v1.BlueprintCelRules{
			UiVisibilityExpr:    spec.CelRules.UIVisibilityExpr,
			TransitionGuardExpr: spec.CelRules.TransitionGuardExpr,
			TeamRoutingExpr:     spec.CelRules.TeamRoutingExpr,
			PriorityCalcExpr:    spec.CelRules.PriorityCalcExpr,
		},
		FulfillmentWorkflowName: spec.FulfillmentWorkflowName,
		MaxAutonomyTier:         tierEnum,
		GitopsSourceRef:         srcRef,
		GitopsManaged:           gitopsManaged,
		GitopsManifestSha256:    shaHex,
		BreakGitopsLock:         breakLock,
	}, nil
}

func BlueprintProtoToManifest(bp *v1.Blueprint) BlueprintManifestSpec {
	if bp == nil {
		return BlueprintManifestSpec{}
	}
	normUI, err := blueprint.CanonicalUIFormLayoutJCS(bp.UiFormLayoutJson)
	if err != nil {
		normUI = strings.TrimSpace(bp.UiFormLayoutJson)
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
	spec := BlueprintManifestSpec{
		Key:                     bp.Key,
		OwnerTenantID:           bp.OwnerTenantId,
		MajorVersion:            bp.MajorVersion,
		MinorVersion:            bp.MinorVersion,
		Kind:                    kind.String(),
		Status:                  status.String(),
		Title:                   bp.Title,
		Description:             bp.Description,
		JSONSchema:              bp.JsonSchema,
		UIFormLayoutJSON:        normUI,
		FulfillmentWorkflowName: bp.FulfillmentWorkflowName,
		MaxAutonomyTier:         tier.String(),
		GitopsSourceRef:         bp.GitopsSourceRef,
		ManifestSHA256:          bp.GitopsManifestSha256,
	}
	if bp.CelRules != nil {
		spec.CelRules = BlueprintCelManifest{
			UIVisibilityExpr:    bp.CelRules.UiVisibilityExpr,
			TransitionGuardExpr: bp.CelRules.TransitionGuardExpr,
			TeamRoutingExpr:     bp.CelRules.TeamRoutingExpr,
			PriorityCalcExpr:    bp.CelRules.PriorityCalcExpr,
		}
	}
	if spec.ManifestSHA256 == "" {
		if shaHex, err := ComputeManifestSHA256(spec); err == nil {
			spec.ManifestSHA256 = shaHex
		}
	}
	return spec
}

// DiffBlueprintManifest compares a local compiled Blueprint manifest against a live
// Control-Plane Blueprint and returns human-readable structural diff lines.
func DiffBlueprintManifest(local BlueprintManifestSpec, remote *v1.Blueprint) (inSync bool, lines []string, err error) {
	localSHA, err := ComputeManifestSHA256(local)
	if err != nil {
		return false, nil, err
	}
	if remote == nil {
		return false, []string{
			fmt.Sprintf("+ NEW blueprint %s@v%d.%d (%s)", local.Key, local.MajorVersion, local.MinorVersion, local.Title),
			fmt.Sprintf("+ manifest_sha256: %s", localSHA),
		}, nil
	}
	remoteSpec := BlueprintProtoToManifest(remote)
	remoteSHA, _ := ComputeManifestSHA256(remoteSpec)

	locKind, err := parseBlueprintKindStrict(local.Kind)
	if err != nil {
		return false, nil, err
	}
	locStatus, err := parseBlueprintStatusStrict(local.Status)
	if err != nil {
		return false, nil, err
	}
	locTier, err := parseAutonomyTierStrict(local.MaxAutonomyTier)
	if err != nil {
		return false, nil, err
	}

	var diffs []string
	check := func(field, remVal, locVal string) {
		if strings.TrimSpace(remVal) != strings.TrimSpace(locVal) {
			diffs = append(diffs, fmt.Sprintf("~ %s:\n  - live:  %s\n  + local: %s", field, remVal, locVal))
		}
	}
	check("owner_tenant_id", remoteSpec.OwnerTenantID, local.OwnerTenantID)
	check("title", remoteSpec.Title, local.Title)
	check("description", remoteSpec.Description, local.Description)
	check("minor_version", fmt.Sprintf("%d", remoteSpec.MinorVersion), fmt.Sprintf("%d", local.MinorVersion))
	check("kind", remoteSpec.Kind, locKind.String())
	check("status", remoteSpec.Status, locStatus.String())
	check("fulfillment_workflow_name", remoteSpec.FulfillmentWorkflowName, local.FulfillmentWorkflowName)
	check("max_autonomy_tier", remoteSpec.MaxAutonomyTier, locTier.String())
	check("gitops_source_ref", remoteSpec.GitopsSourceRef, local.GitopsSourceRef)

	remSchemaNorm, _ := blueprint.CanonicalSchemaJCS(remoteSpec.JSONSchema)
	locSchemaNorm, _ := blueprint.CanonicalSchemaJCS(local.JSONSchema)
	if remSchemaNorm != locSchemaNorm {
		diffs = append(diffs, fmt.Sprintf("~ json_schema:\n  - live:  %s\n  + local: %s", remSchemaNorm, locSchemaNorm))
	}
	remLayoutNorm, _ := blueprint.CanonicalUIFormLayoutJCS(remoteSpec.UIFormLayoutJSON)
	locLayoutNorm, _ := blueprint.CanonicalUIFormLayoutJCS(local.UIFormLayoutJSON)
	if remLayoutNorm != locLayoutNorm {
		diffs = append(diffs, fmt.Sprintf("~ ui_form_layout_json:\n  - live:  %s\n  + local: %s", remLayoutNorm, locLayoutNorm))
	}
	check("cel_rules.ui_visibility_expr", remoteSpec.CelRules.UIVisibilityExpr, local.CelRules.UIVisibilityExpr)
	check("cel_rules.transition_guard_expr", remoteSpec.CelRules.TransitionGuardExpr, local.CelRules.TransitionGuardExpr)
	check("cel_rules.team_routing_expr", remoteSpec.CelRules.TeamRoutingExpr, local.CelRules.TeamRoutingExpr)
	check("cel_rules.priority_calc_expr", remoteSpec.CelRules.PriorityCalcExpr, local.CelRules.PriorityCalcExpr)
	if !remote.GitopsManaged {
		diffs = append(diffs, "~ gitops_managed: false -> true")
	}

	if len(diffs) == 0 && strings.EqualFold(remoteSHA, localSHA) {
		return true, []string{
			fmt.Sprintf("= IN_SYNC %s@v%d.%d (sha256=%s, gitops_managed=%v)", local.Key, local.MajorVersion, local.MinorVersion, localSHA, remote.GitopsManaged),
		}, nil
	}
	return false, diffs, nil
}

func ExportBlueprintManifest(bp *v1.Blueprint, format string) ([]byte, error) {
	spec := BlueprintProtoToManifest(bp)
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		return json.MarshalIndent(spec, "", "  ")
	}
	return yaml.Marshal(spec)
}
