package blueprint

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxBlueprintSchemaBytes  = 64 * 1024
	MaxBlueprintPayloadBytes = 64 * 1024
	MaxRegexPatternBytes     = 512
)

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type PropertySpec struct {
	Type        string     `json:"type,omitempty"`
	Title       string     `json:"title,omitempty"`
	Description string     `json:"description,omitempty"`
	Enum        []any      `json:"enum,omitempty"`
	MinLength   *int       `json:"minLength,omitempty"`
	MaxLength   *int       `json:"maxLength,omitempty"`
	Pattern     string     `json:"pattern,omitempty"`
	Patterns    []string   `json:"patterns,omitempty"`
	Format      string     `json:"format,omitempty"`
	Minimum     *float64   `json:"minimum,omitempty"`
	Maximum     *float64   `json:"maximum,omitempty"`
	MinItems    *int       `json:"minItems,omitempty"`
	MaxItems    *int       `json:"maxItems,omitempty"`
	UniqueItems bool       `json:"uniqueItems,omitempty"`
	Items       *ItemsSpec `json:"items,omitempty"`
}

type ItemsSpec struct {
	Type string `json:"type,omitempty"`
	Enum []any  `json:"enum,omitempty"`
}

type ObjectSchemaSpec struct {
	Type                 string                  `json:"type,omitempty"`
	Properties           map[string]PropertySpec `json:"properties,omitempty"`
	Required             []string                `json:"required,omitempty"`
	AdditionalProperties *bool                   `json:"additionalProperties,omitempty"`
}

func decodeJSONWithNumbers(raw string, target any) error {
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.UseNumber()
	if err := dec.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing tokens in JSON document")
	}
	return nil
}

// ParseAndValidateSchemaSpec validates that a Blueprint `json_schema` document conforms
// to OpenMSP's deterministic, RE2-safe JSON-Schema subset.
func ParseAndValidateSchemaSpec(schemaJSON string) (ObjectSchemaSpec, error) {
	trimmed := strings.TrimSpace(schemaJSON)
	if trimmed == "" || trimmed == "{}" {
		return ObjectSchemaSpec{Type: "object", Properties: map[string]PropertySpec{}}, nil
	}
	if len(trimmed) > MaxBlueprintSchemaBytes {
		return ObjectSchemaSpec{}, fmt.Errorf("blueprint schema exceeds %d bytes", MaxBlueprintSchemaBytes)
	}
	var spec ObjectSchemaSpec
	if err := decodeJSONWithNumbers(trimmed, &spec); err != nil {
		return ObjectSchemaSpec{}, fmt.Errorf("parse blueprint json_schema: %w", err)
	}
	if spec.Type != "" && spec.Type != "object" {
		return ObjectSchemaSpec{}, fmt.Errorf("blueprint root schema type must be \"object\", got %q", spec.Type)
	}
	if spec.Properties == nil {
		spec.Properties = map[string]PropertySpec{}
	}
	for name, prop := range spec.Properties {
		if err := validatePropertyDefinition(name, prop); err != nil {
			return ObjectSchemaSpec{}, err
		}
	}
	return spec, nil
}

func collectUniquePatterns(pats ...string) []string {
	var out []string
	seen := make(map[string]bool, len(pats))
	for _, p := range pats {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func validatePropertyDefinition(name string, prop PropertySpec) error {
	switch prop.Type {
	case "", "string":
		allPats := collectUniquePatterns(append([]string{prop.Pattern}, prop.Patterns...)...)
		for _, pat := range allPats {
			if len(pat) > MaxRegexPatternBytes {
				return fmt.Errorf("field %q regex pattern exceeds %d bytes", name, MaxRegexPatternBytes)
			}
			if _, err := regexp.Compile(pat); err != nil {
				return fmt.Errorf("field %q has invalid RE2 regex pattern: %w", name, err)
			}
		}
		if prop.MinLength != nil && prop.MaxLength != nil && *prop.MinLength > *prop.MaxLength {
			return fmt.Errorf("field %q minLength > maxLength", name)
		}
	case "integer", "number":
		if prop.Minimum != nil && prop.Maximum != nil && *prop.Minimum > *prop.Maximum {
			return fmt.Errorf("field %q minimum > maximum", name)
		}
	case "boolean":
	case "array":
		if prop.MinItems != nil && prop.MaxItems != nil && *prop.MinItems > *prop.MaxItems {
			return fmt.Errorf("field %q minItems > maxItems", name)
		}
		if prop.Items != nil {
			switch prop.Items.Type {
			case "", "string", "integer", "number", "boolean":
			default:
				return fmt.Errorf("field %q array items use unsupported JSON-Schema type %q", name, prop.Items.Type)
			}
		}
	default:
		return fmt.Errorf("field %q uses unsupported JSON-Schema type %q", name, prop.Type)
	}
	return nil
}

func narrowItemsSpec(name string, baseItems, ovItems *ItemsSpec) (*ItemsSpec, error) {
	if ovItems == nil {
		if baseItems == nil {
			return nil, nil
		}
		cp := *baseItems
		cp.Enum = append([]any(nil), baseItems.Enum...)
		return &cp, nil
	}
	if baseItems == nil {
		cp := *ovItems
		cp.Enum = append([]any(nil), ovItems.Enum...)
		return &cp, nil
	}
	merged := *baseItems
	merged.Enum = append([]any(nil), baseItems.Enum...)
	if ovItems.Type != "" && merged.Type != "" && ovItems.Type != merged.Type {
		if merged.Type == "number" && ovItems.Type == "integer" {
			merged.Type = "integer"
		} else {
			return nil, fmt.Errorf("field %q array items layer-2 override cannot change base type %q to %q", name, merged.Type, ovItems.Type)
		}
	} else if merged.Type == "" && ovItems.Type != "" {
		merged.Type = ovItems.Type
	}
	if len(ovItems.Enum) > 0 {
		if len(merged.Enum) == 0 {
			merged.Enum = append([]any(nil), ovItems.Enum...)
		} else {
			var inter []any
			for _, bVal := range merged.Enum {
				for _, oVal := range ovItems.Enum {
					if valuesEqual(bVal, oVal) {
						inter = append(inter, bVal)
						break
					}
				}
			}
			if len(inter) == 0 {
				return nil, fmt.Errorf("field %q array items layer-2 enum has empty intersection with base enum", name)
			}
			merged.Enum = inter
		}
	}
	return &merged, nil
}

func narrowPropertyDefinition(name string, baseProp, ovProp PropertySpec) (PropertySpec, error) {
	merged := baseProp
	if ovProp.Type != "" && merged.Type != "" && ovProp.Type != merged.Type {
		if merged.Type == "number" && ovProp.Type == "integer" {
			merged.Type = "integer"
		} else {
			return PropertySpec{}, fmt.Errorf("field %q layer-2 override cannot change base type %q to %q", name, merged.Type, ovProp.Type)
		}
	} else if merged.Type == "" && ovProp.Type != "" {
		merged.Type = ovProp.Type
	}
	if ovProp.Title != "" {
		merged.Title = ovProp.Title
	}
	if ovProp.Description != "" {
		merged.Description = ovProp.Description
	}
	if ovProp.Minimum != nil && (merged.Minimum == nil || *ovProp.Minimum > *merged.Minimum) {
		v := *ovProp.Minimum
		merged.Minimum = &v
	}
	if ovProp.Maximum != nil && (merged.Maximum == nil || *ovProp.Maximum < *merged.Maximum) {
		v := *ovProp.Maximum
		merged.Maximum = &v
	}
	if ovProp.MinLength != nil && (merged.MinLength == nil || *ovProp.MinLength > *merged.MinLength) {
		v := *ovProp.MinLength
		merged.MinLength = &v
	}
	if ovProp.MaxLength != nil && (merged.MaxLength == nil || *ovProp.MaxLength < *merged.MaxLength) {
		v := *ovProp.MaxLength
		merged.MaxLength = &v
	}
	if ovProp.MinItems != nil && (merged.MinItems == nil || *ovProp.MinItems > *merged.MinItems) {
		v := *ovProp.MinItems
		merged.MinItems = &v
	}
	if ovProp.MaxItems != nil && (merged.MaxItems == nil || *ovProp.MaxItems < *merged.MaxItems) {
		v := *ovProp.MaxItems
		merged.MaxItems = &v
	}
	if ovProp.UniqueItems {
		merged.UniqueItems = true
	}

	var combinedInput []string
	combinedInput = append(combinedInput, baseProp.Pattern)
	combinedInput = append(combinedInput, baseProp.Patterns...)
	combinedInput = append(combinedInput, ovProp.Pattern)
	combinedInput = append(combinedInput, ovProp.Patterns...)
	allPats := collectUniquePatterns(combinedInput...)
	if len(allPats) == 0 {
		merged.Pattern = ""
		merged.Patterns = nil
	} else if len(allPats) == 1 {
		merged.Pattern = allPats[0]
		merged.Patterns = nil
	} else {
		merged.Pattern = allPats[0]
		merged.Patterns = allPats
	}

	if merged.Format == "" && ovProp.Format != "" {
		merged.Format = ovProp.Format
	} else if merged.Format != "" && ovProp.Format != "" && ovProp.Format != merged.Format {
		return PropertySpec{}, fmt.Errorf("field %q layer-2 override cannot change format %q to %q", name, merged.Format, ovProp.Format)
	}

	narrowedItems, iErr := narrowItemsSpec(name, baseProp.Items, ovProp.Items)
	if iErr != nil {
		return PropertySpec{}, iErr
	}
	merged.Items = narrowedItems

	if len(ovProp.Enum) > 0 {
		if len(merged.Enum) == 0 {
			merged.Enum = append([]any(nil), ovProp.Enum...)
		} else {
			var inter []any
			for _, bVal := range merged.Enum {
				for _, oVal := range ovProp.Enum {
					if valuesEqual(bVal, oVal) {
						inter = append(inter, bVal)
						break
					}
				}
			}
			if len(inter) == 0 {
				return PropertySpec{}, fmt.Errorf("field %q layer-2 enum has empty intersection with base enum", name)
			}
			merged.Enum = inter
		}
	}
	if err := validatePropertyDefinition(name, merged); err != nil {
		return PropertySpec{}, err
	}
	return merged, nil
}

// MergeLayer2Schema merges optional Layer-2 `TenantBlueprintOverride.schema_subtype_patch_json`
// properties and required keys onto a Layer-1 Blueprint schema, supporting monotonic subtype
// narrowing of existing properties without allowing Layer-2 to widen Layer-1 bounds or change types.
func MergeLayer2Schema(baseSchemaJSON, overrideSchemaJSON string) (ObjectSchemaSpec, error) {
	base, err := ParseAndValidateSchemaSpec(baseSchemaJSON)
	if err != nil {
		return ObjectSchemaSpec{}, err
	}
	ovTrimmed := strings.TrimSpace(overrideSchemaJSON)
	if ovTrimmed == "" || ovTrimmed == "{}" {
		return base, nil
	}
	if len(ovTrimmed) > MaxBlueprintSchemaBytes {
		return ObjectSchemaSpec{}, fmt.Errorf("layer-2 override schema exceeds %d bytes", MaxBlueprintSchemaBytes)
	}

	var rawMap map[string]json.RawMessage
	if err := decodeJSONWithNumbers(ovTrimmed, &rawMap); err != nil {
		return ObjectSchemaSpec{}, fmt.Errorf("parse layer-2 schema_subtype_patch_json: %w", err)
	}
	if rawMap == nil {
		return ObjectSchemaSpec{}, errors.New("layer-2 schema_subtype_patch_json must be a JSON object")
	}

	applyProp := func(k string, prop PropertySpec) error {
		if baseProp, existsInBase := base.Properties[k]; existsInBase {
			narrowed, nErr := narrowPropertyDefinition(k, baseProp, prop)
			if nErr != nil {
				return nErr
			}
			base.Properties[k] = narrowed
			return nil
		}
		if vErr := validatePropertyDefinition(k, prop); vErr != nil {
			return vErr
		}
		base.Properties[k] = prop
		return nil
	}

	_, hasType := rawMap["type"]
	_, hasProps := rawMap["properties"]
	_, hasReq := rawMap["required"]
	_, hasAddProps := rawMap["additionalProperties"]

	if hasType || hasProps || hasReq || hasAddProps {
		var ovObj ObjectSchemaSpec
		if err := decodeJSONWithNumbers(ovTrimmed, &ovObj); err != nil {
			return ObjectSchemaSpec{}, fmt.Errorf("parse layer-2 schema object: %w", err)
		}
		if ovObj.Type != "" && ovObj.Type != "object" {
			return ObjectSchemaSpec{}, fmt.Errorf("layer-2 override root schema type must be \"object\", got %q", ovObj.Type)
		}
		if ovObj.AdditionalProperties != nil {
			if *ovObj.AdditionalProperties && base.AdditionalProperties != nil && !*base.AdditionalProperties {
				return ObjectSchemaSpec{}, errors.New("layer-2 override cannot widen additionalProperties from false to true")
			}
			if !*ovObj.AdditionalProperties {
				f := false
				base.AdditionalProperties = &f
			}
		}
		for k, prop := range ovObj.Properties {
			if mErr := applyProp(k, prop); mErr != nil {
				return ObjectSchemaSpec{}, mErr
			}
		}
		reqSet := make(map[string]bool, len(base.Required))
		for _, r := range base.Required {
			reqSet[r] = true
		}
		for _, r := range ovObj.Required {
			if strings.TrimSpace(r) != "" && !reqSet[r] {
				reqSet[r] = true
				base.Required = append(base.Required, r)
			}
		}
		return base, nil
	}

	var directProps map[string]PropertySpec
	if err := decodeJSONWithNumbers(ovTrimmed, &directProps); err != nil {
		return ObjectSchemaSpec{}, fmt.Errorf("parse layer-2 property map: %w", err)
	}
	for k, prop := range directProps {
		if mErr := applyProp(k, prop); mErr != nil {
			return ObjectSchemaSpec{}, mErr
		}
	}
	return base, nil
}

// MergeLayer2SchemaJSON returns the merged Layer-1 + Layer-2 JSON Schema string when an override patch is non-empty.
func MergeLayer2SchemaJSON(baseSchemaJSON, overrideSchemaJSON string) (string, error) {
	if strings.TrimSpace(overrideSchemaJSON) == "" || strings.TrimSpace(overrideSchemaJSON) == "{}" {
		return baseSchemaJSON, nil
	}
	merged, err := MergeLayer2Schema(baseSchemaJSON, overrideSchemaJSON)
	if err != nil {
		return "", err
	}
	if merged.Type == "" {
		merged.Type = "object"
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// DecodeNormalizedFields parses a JSON object payload into a CEL-compatible `map[string]any`
// preserving exact 64-bit `int64` integers (and `float64` non-integers) across nested maps and slices.
func DecodeNormalizedFields(payloadJSON string) (map[string]any, error) {
	rawPayload := strings.TrimSpace(payloadJSON)
	if len(rawPayload) > MaxBlueprintPayloadBytes {
		return nil, fmt.Errorf("blueprint payload exceeds %d bytes", MaxBlueprintPayloadBytes)
	}
	if rawPayload == "" {
		return map[string]any{}, nil
	}
	var fields map[string]any
	if err := decodeJSONWithNumbers(rawPayload, &fields); err != nil {
		return nil, fmt.Errorf("blueprint payload must be a valid JSON object: %w", err)
	}
	if fields == nil {
		return nil, errors.New("blueprint payload must be a JSON object, not null")
	}
	return normalizeNumberMap(fields), nil
}

// ValidatePayloadAgainstBlueprint validates a JSON object payload (`custom_fields_json` or
// `service_characteristics_json`) against a merged Layer-1 + Layer-2 Blueprint JSON Schema
// and returns the decoded `map[string]any` activation fields for CEL evaluation.
func ValidatePayloadAgainstBlueprint(baseSchemaJSON, overrideSchemaJSON, payloadJSON string) (map[string]any, error) {
	spec, err := MergeLayer2Schema(baseSchemaJSON, overrideSchemaJSON)
	if err != nil {
		return nil, err
	}
	rawPayload := strings.TrimSpace(payloadJSON)
	if len(rawPayload) > MaxBlueprintPayloadBytes {
		return nil, fmt.Errorf("blueprint payload exceeds %d bytes", MaxBlueprintPayloadBytes)
	}
	fields := map[string]any{}
	if rawPayload != "" {
		if err := decodeJSONWithNumbers(rawPayload, &fields); err != nil {
			return nil, fmt.Errorf("blueprint payload must be a valid JSON object: %w", err)
		}
		if fields == nil {
			return nil, errors.New("blueprint payload must be a JSON object, not null")
		}
	}

	if len(spec.Properties) == 0 && len(spec.Required) == 0 && (spec.AdditionalProperties == nil || *spec.AdditionalProperties) {
		return normalizeNumberMap(fields), nil
	}

	for _, reqField := range spec.Required {
		val, exists := fields[reqField]
		if !exists || val == nil {
			return nil, fmt.Errorf("missing required blueprint field %q", reqField)
		}
		if s, isStr := val.(string); isStr && strings.TrimSpace(s) == "" {
			prop, hasProp := spec.Properties[reqField]
			if !hasProp || prop.MinLength == nil || *prop.MinLength > 0 {
				if hasProp && prop.MinLength != nil && *prop.MinLength > 0 {
					return nil, fmt.Errorf("field %q must be at least %d characters", reqField, *prop.MinLength)
				}
				return nil, fmt.Errorf("required blueprint field %q cannot be empty", reqField)
			}
		}
	}

	if spec.AdditionalProperties != nil && !*spec.AdditionalProperties {
		for k := range fields {
			if _, ok := spec.Properties[k]; !ok {
				return nil, fmt.Errorf("unknown field %q is not permitted by blueprint schema", k)
			}
		}
	}

	for name, prop := range spec.Properties {
		val, exists := fields[name]
		if !exists || val == nil {
			continue
		}
		if err := validateFieldValue(name, prop, val); err != nil {
			return nil, err
		}
	}

	return normalizeNumberMap(fields), nil
}

func normalizeValueRecursive(v any) any {
	switch typed := v.(type) {
	case json.Number:
		if i, err := typed.Int64(); err == nil {
			return i
		}
		if f, fErr := typed.Float64(); fErr == nil {
			return f
		}
		return typed.String()
	case map[string]any:
		return normalizeNumberMap(typed)
	case []any:
		out := make([]any, len(typed))
		for i, elem := range typed {
			out[i] = normalizeValueRecursive(elem)
		}
		return out
	default:
		return v
	}
}

func normalizeNumberMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = normalizeValueRecursive(v)
	}
	return out
}

func asCanonicalNumber(v any) (int64, float64, bool, bool) {
	switch tv := v.(type) {
	case json.Number:
		if i, err := strconv.ParseInt(tv.String(), 10, 64); err == nil {
			return i, float64(i), true, true
		}
		if f, err := strconv.ParseFloat(tv.String(), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return 0, f, false, true
		}
		return 0, 0, false, false
	case int64:
		return tv, float64(tv), true, true
	case int:
		return int64(tv), float64(tv), true, true
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, 0, false, false
		}
		if math.Trunc(tv) == tv && tv >= math.MinInt64 && tv < float64(math.MaxInt64) {
			return int64(tv), tv, true, true
		}
		return 0, tv, false, true
	default:
		return 0, 0, false, false
	}
}

func valuesEqual(a, b any) bool {
	if sa, aStr := a.(string); aStr {
		sb, bStr := b.(string)
		return bStr && sa == sb
	}
	if ba, aBool := a.(bool); aBool {
		bb, bBool := b.(bool)
		return bBool && ba == bb
	}
	ia, fa, aInt, aNum := asCanonicalNumber(a)
	ib, fb, bInt, bNum := asCanonicalNumber(b)
	if aNum && bNum {
		if aInt && bInt {
			return ia == ib
		}
		return fa == fb
	}
	return false
}

func typedUniqueKey(v any) string {
	if s, ok := v.(string); ok {
		return "s:" + s
	}
	if b, ok := v.(bool); ok {
		if b {
			return "b:1"
		}
		return "b:0"
	}
	if iv, fv, isInt, isNum := asCanonicalNumber(v); isNum {
		if isInt {
			return "i:" + strconv.FormatInt(iv, 10)
		}
		return "f:" + strconv.FormatFloat(fv, 'g', -1, 64)
	}
	raw, _ := json.Marshal(v)
	return "j:" + string(raw)
}

func matchesEnum(enumVals []any, candidate any) bool {
	for _, ev := range enumVals {
		if valuesEqual(ev, candidate) {
			return true
		}
	}
	return false
}

func validateFieldValue(name string, prop PropertySpec, val any) error {
	fieldType := prop.Type
	if fieldType == "" {
		fieldType = "string"
	}

	if len(prop.Enum) > 0 && !matchesEnum(prop.Enum, val) {
		return fmt.Errorf("field %q value %v is not in allowed enum values", name, val)
	}

	switch fieldType {
	case "string":
		s, ok := val.(string)
		if !ok {
			return fmt.Errorf("field %q must be a string", name)
		}
		runeLen := utf8.RuneCountInString(s)
		if prop.MinLength != nil && runeLen < *prop.MinLength {
			return fmt.Errorf("field %q must be at least %d characters", name, *prop.MinLength)
		}
		if prop.MaxLength != nil && runeLen > *prop.MaxLength {
			return fmt.Errorf("field %q must be at most %d characters", name, *prop.MaxLength)
		}
		allPats := collectUniquePatterns(append([]string{prop.Pattern}, prop.Patterns...)...)
		for _, pat := range allPats {
			re, err := regexp.Compile(pat)
			if err != nil || !re.MatchString(s) {
				return fmt.Errorf("field %q does not match pattern %q", name, pat)
			}
		}
		switch prop.Format {
		case "email":
			if _, err := mail.ParseAddress(s); err != nil {
				return fmt.Errorf("field %q must be a valid email address", name)
			}
		case "uri", "url":
			u, err := url.Parse(s)
			if err != nil || u.Scheme == "" || u.Host == "" {
				return fmt.Errorf("field %q must be a valid URI", name)
			}
		case "uuid":
			if !uuidRegex.MatchString(s) {
				return fmt.Errorf("field %q must be a valid UUID", name)
			}
		case "date":
			if _, err := time.Parse("2006-01-02", s); err != nil {
				return fmt.Errorf("field %q must be an ISO YYYY-MM-DD date", name)
			}
		}

	case "integer":
		var num float64
		switch tv := val.(type) {
		case json.Number:
			iv, err := strconv.ParseInt(tv.String(), 10, 64)
			if err != nil {
				return fmt.Errorf("field %q must be an integer", name)
			}
			num = float64(iv)
		case int64:
			num = float64(tv)
		case int:
			num = float64(tv)
		case float64:
			if math.IsNaN(tv) || math.IsInf(tv, 0) || math.Trunc(tv) != tv {
				return fmt.Errorf("field %q must be an integer", name)
			}
			num = tv
		default:
			return fmt.Errorf("field %q must be an integer", name)
		}
		if prop.Minimum != nil && num < *prop.Minimum {
			return fmt.Errorf("field %q must be >= %v", name, *prop.Minimum)
		}
		if prop.Maximum != nil && num > *prop.Maximum {
			return fmt.Errorf("field %q must be <= %v", name, *prop.Maximum)
		}

	case "number":
		_, num, _, ok := asCanonicalNumber(val)
		if !ok {
			return fmt.Errorf("field %q must be a number", name)
		}
		if prop.Minimum != nil && num < *prop.Minimum {
			return fmt.Errorf("field %q must be >= %v", name, *prop.Minimum)
		}
		if prop.Maximum != nil && num > *prop.Maximum {
			return fmt.Errorf("field %q must be <= %v", name, *prop.Maximum)
		}

	case "boolean":
		if _, ok := val.(bool); !ok {
			return fmt.Errorf("field %q must be a boolean", name)
		}

	case "array":
		arr, ok := val.([]any)
		if !ok {
			return fmt.Errorf("field %q must be an array", name)
		}
		if prop.MinItems != nil && len(arr) < *prop.MinItems {
			return fmt.Errorf("field %q requires at least %d item(s)", name, *prop.MinItems)
		}
		if prop.MaxItems != nil && len(arr) > *prop.MaxItems {
			return fmt.Errorf("field %q allows at most %d item(s)", name, *prop.MaxItems)
		}
		seen := make(map[string]bool, len(arr))
		for idx, item := range arr {
			if prop.Items != nil {
				itemSpec := PropertySpec{
					Type: prop.Items.Type,
					Enum: prop.Items.Enum,
				}
				if itemSpec.Type == "" {
					itemSpec.Type = "string"
				}
				if iErr := validateFieldValue(fmt.Sprintf("%s[%d]", name, idx), itemSpec, item); iErr != nil {
					return iErr
				}
			}
			if prop.UniqueItems {
				key := typedUniqueKey(item)
				if seen[key] {
					return fmt.Errorf("field %q contains duplicate item %v", name, item)
				}
				seen[key] = true
			}
		}
	}
	return nil
}
