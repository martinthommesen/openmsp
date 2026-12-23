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
	maxSchemaRefDepth        = 16
)

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// PropertySpec models OpenMSP's deterministic, RE2-safe JSON Schema Draft 2020-12 subset,
// including local `#/$defs/*` (`$ref`), `const`, `anyOf` / `oneOf` literal & primitive unions,
// and `exclusiveMinimum` / `exclusiveMaximum` as emitted by Effect `Schema` (`JSONSchema.make`).
type PropertySpec struct {
	Ref              string         `json:"$ref,omitempty"`
	Comment          string         `json:"$comment,omitempty"`
	Type             string         `json:"type,omitempty"`
	Title            string         `json:"title,omitempty"`
	Description      string         `json:"description,omitempty"`
	Default          any            `json:"default,omitempty"`
	Examples         []any          `json:"examples,omitempty"`
	Const            any            `json:"const,omitempty"`
	Enum             []any          `json:"enum,omitempty"`
	AnyOf            []PropertySpec `json:"anyOf,omitempty"`
	OneOf            []PropertySpec `json:"oneOf,omitempty"`
	MinLength        *int           `json:"minLength,omitempty"`
	MaxLength        *int           `json:"maxLength,omitempty"`
	Pattern          string         `json:"pattern,omitempty"`
	Patterns         []string       `json:"patterns,omitempty"`
	Format           string         `json:"format,omitempty"`
	Minimum          *float64       `json:"minimum,omitempty"`
	Maximum          *float64       `json:"maximum,omitempty"`
	ExclusiveMinimum *float64       `json:"exclusiveMinimum,omitempty"`
	ExclusiveMaximum *float64       `json:"exclusiveMaximum,omitempty"`
	MinItems         *int           `json:"minItems,omitempty"`
	MaxItems         *int           `json:"maxItems,omitempty"`
	UniqueItems      bool           `json:"uniqueItems,omitempty"`
	Items            *PropertySpec  `json:"items,omitempty"`
}

type ObjectSchemaSpec struct {
	Schema               string                  `json:"$schema,omitempty"`
	ID                   string                  `json:"$id,omitempty"`
	Comment              string                  `json:"$comment,omitempty"`
	Title                string                  `json:"title,omitempty"`
	Description          string                  `json:"description,omitempty"`
	Type                 string                  `json:"type,omitempty"`
	Properties           map[string]PropertySpec `json:"properties,omitempty"`
	Required             []string                `json:"required,omitempty"`
	AdditionalProperties *bool                   `json:"additionalProperties,omitempty"`
	Defs                 map[string]PropertySpec `json:"$defs,omitempty"`
	Definitions          map[string]PropertySpec `json:"definitions,omitempty"`
	Default              any                     `json:"default,omitempty"`
	Examples             []any                   `json:"examples,omitempty"`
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

// decodeStrictSchemaJSON rejects unknown/unsupported JSON Schema keywords (such as `not`, `if`,
// `then`, `patternProperties`, or `allOf`) fail-closed instead of silently dropping constraints (`M5-P1-11`).
func decodeStrictSchemaJSON(raw string, target any) error {
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing tokens in JSON Schema document")
	}
	return nil
}

func mergedDefsMap(spec ObjectSchemaSpec) map[string]PropertySpec {
	if len(spec.Defs) == 0 && len(spec.Definitions) == 0 {
		return nil
	}
	out := make(map[string]PropertySpec, len(spec.Defs)+len(spec.Definitions))
	for k, v := range spec.Definitions {
		out[k] = v
	}
	for k, v := range spec.Defs {
		out[k] = v
	}
	return out
}

func unescapeJSONPointerSegment(seg string) string {
	return strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
}

func lookupLocalDef(defs map[string]PropertySpec, ref string) (PropertySpec, error) {
	trimmed := strings.TrimSpace(ref)
	var rawName string
	switch {
	case strings.HasPrefix(trimmed, "#/$defs/"):
		rawName = strings.TrimPrefix(trimmed, "#/$defs/")
	case strings.HasPrefix(trimmed, "#/definitions/"):
		rawName = strings.TrimPrefix(trimmed, "#/definitions/")
	default:
		return PropertySpec{}, fmt.Errorf("unsupported or external $ref %q (only local #/$defs/<Name> is permitted)", ref)
	}
	if rawName == "" || strings.Contains(rawName, "/") {
		return PropertySpec{}, fmt.Errorf("unsupported nested $ref pointer %q", ref)
	}
	defKey := unescapeJSONPointerSegment(rawName)
	target, ok := defs[defKey]
	if !ok {
		return PropertySpec{}, fmt.Errorf("unresolved local $ref %q", ref)
	}
	return target, nil
}

func applySiblingKeywords(resolvedTarget, overlay PropertySpec) PropertySpec {
	out := resolvedTarget
	out.Ref = ""
	if overlay.Title != "" {
		out.Title = overlay.Title
	}
	if overlay.Description != "" {
		out.Description = overlay.Description
	}
	if overlay.Default != nil {
		out.Default = overlay.Default
	}
	if len(overlay.Examples) > 0 {
		out.Examples = append([]any(nil), overlay.Examples...)
	}
	if overlay.Type != "" {
		out.Type = overlay.Type
	}
	if overlay.Const != nil {
		out.Const = overlay.Const
	}
	if len(overlay.Enum) > 0 {
		out.Enum = append([]any(nil), overlay.Enum...)
	}
	if len(overlay.AnyOf) > 0 {
		out.AnyOf = append([]PropertySpec(nil), overlay.AnyOf...)
	}
	if len(overlay.OneOf) > 0 {
		out.OneOf = append([]PropertySpec(nil), overlay.OneOf...)
	}
	if overlay.MinLength != nil {
		v := *overlay.MinLength
		out.MinLength = &v
	}
	if overlay.MaxLength != nil {
		v := *overlay.MaxLength
		out.MaxLength = &v
	}
	if overlay.Pattern != "" {
		out.Pattern = overlay.Pattern
	}
	if len(overlay.Patterns) > 0 {
		out.Patterns = append([]string(nil), overlay.Patterns...)
	}
	if overlay.Format != "" {
		out.Format = overlay.Format
	}
	if overlay.Minimum != nil {
		v := *overlay.Minimum
		out.Minimum = &v
	}
	if overlay.Maximum != nil {
		v := *overlay.Maximum
		out.Maximum = &v
	}
	if overlay.ExclusiveMinimum != nil {
		v := *overlay.ExclusiveMinimum
		out.ExclusiveMinimum = &v
	}
	if overlay.ExclusiveMaximum != nil {
		v := *overlay.ExclusiveMaximum
		out.ExclusiveMaximum = &v
	}
	if overlay.MinItems != nil {
		v := *overlay.MinItems
		out.MinItems = &v
	}
	if overlay.MaxItems != nil {
		v := *overlay.MaxItems
		out.MaxItems = &v
	}
	if overlay.UniqueItems {
		out.UniqueItems = true
	}
	if overlay.Items != nil {
		cp := *overlay.Items
		out.Items = &cp
	}
	return out
}

func resolvePropertySpecRefs(name string, defs map[string]PropertySpec, prop PropertySpec, visited map[string]bool, depth int) (PropertySpec, error) {
	if depth > maxSchemaRefDepth {
		return PropertySpec{}, fmt.Errorf("field %q exceeds maximum $ref/union nesting depth (%d)", name, maxSchemaRefDepth)
	}
	cur := prop
	if strings.TrimSpace(cur.Ref) != "" {
		ref := strings.TrimSpace(cur.Ref)
		if visited[ref] {
			return PropertySpec{}, fmt.Errorf("field %q contains cyclic $ref %q", name, ref)
		}
		target, err := lookupLocalDef(defs, ref)
		if err != nil {
			return PropertySpec{}, fmt.Errorf("field %q: %w", name, err)
		}
		nextVisited := make(map[string]bool, len(visited)+1)
		for k, v := range visited {
			nextVisited[k] = v
		}
		nextVisited[ref] = true
		resolvedTarget, rErr := resolvePropertySpecRefs(name, defs, target, nextVisited, depth+1)
		if rErr != nil {
			return PropertySpec{}, rErr
		}
		cur = applySiblingKeywords(resolvedTarget, cur)
	}

	if len(cur.AnyOf) > 0 {
		resolvedBranches := make([]PropertySpec, len(cur.AnyOf))
		for i, br := range cur.AnyOf {
			rBr, bErr := resolvePropertySpecRefs(fmt.Sprintf("%s.anyOf[%d]", name, i), defs, br, visited, depth+1)
			if bErr != nil {
				return PropertySpec{}, bErr
			}
			resolvedBranches[i] = rBr
		}
		cur.AnyOf = resolvedBranches
	}
	if len(cur.OneOf) > 0 {
		resolvedBranches := make([]PropertySpec, len(cur.OneOf))
		for i, br := range cur.OneOf {
			rBr, bErr := resolvePropertySpecRefs(fmt.Sprintf("%s.oneOf[%d]", name, i), defs, br, visited, depth+1)
			if bErr != nil {
				return PropertySpec{}, bErr
			}
			resolvedBranches[i] = rBr
		}
		cur.OneOf = resolvedBranches
	}
	if cur.Items != nil {
		rItem, iErr := resolvePropertySpecRefs(name+".items", defs, *cur.Items, visited, depth+1)
		if iErr != nil {
			return PropertySpec{}, iErr
		}
		cur.Items = &rItem
	}
	return cur, nil
}

// ParseAndValidateSchemaSpec validates that a Blueprint `json_schema` document conforms
// to OpenMSP's deterministic, RE2-safe JSON Schema Draft 2020-12 subset, resolving all
// local `#/$defs/*` references upfront.
func ParseAndValidateSchemaSpec(schemaJSON string) (ObjectSchemaSpec, error) {
	trimmed := strings.TrimSpace(schemaJSON)
	if trimmed == "" || trimmed == "{}" {
		return ObjectSchemaSpec{Type: "object", Properties: map[string]PropertySpec{}}, nil
	}
	if len(trimmed) > MaxBlueprintSchemaBytes {
		return ObjectSchemaSpec{}, fmt.Errorf("blueprint schema exceeds %d bytes", MaxBlueprintSchemaBytes)
	}
	var spec ObjectSchemaSpec
	if err := decodeStrictSchemaJSON(trimmed, &spec); err != nil {
		return ObjectSchemaSpec{}, fmt.Errorf("parse blueprint json_schema: %w", err)
	}
	if spec.Type != "" && spec.Type != "object" {
		return ObjectSchemaSpec{}, fmt.Errorf("blueprint root schema type must be \"object\", got %q", spec.Type)
	}
	defs := mergedDefsMap(spec)
	for defName, defProp := range defs {
		resolvedDef, rErr := resolvePropertySpecRefs("$defs."+defName, defs, defProp, nil, 0)
		if rErr != nil {
			return ObjectSchemaSpec{}, rErr
		}
		if err := validatePropertyDefinition("$defs."+defName, resolvedDef); err != nil {
			return ObjectSchemaSpec{}, err
		}
	}
	if spec.Properties == nil {
		spec.Properties = map[string]PropertySpec{}
	}
	for name, prop := range spec.Properties {
		resolvedProp, rErr := resolvePropertySpecRefs(name, defs, prop, nil, 0)
		if rErr != nil {
			return ObjectSchemaSpec{}, rErr
		}
		if err := validatePropertyDefinition(name, resolvedProp); err != nil {
			return ObjectSchemaSpec{}, err
		}
		spec.Properties[name] = resolvedProp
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

func validateNumericBounds(name string, prop PropertySpec) error {
	if prop.Minimum != nil && prop.Maximum != nil && *prop.Minimum > *prop.Maximum {
		return fmt.Errorf("field %q minimum > maximum", name)
	}
	if prop.ExclusiveMinimum != nil && prop.ExclusiveMaximum != nil && *prop.ExclusiveMinimum >= *prop.ExclusiveMaximum {
		return fmt.Errorf("field %q exclusiveMinimum >= exclusiveMaximum", name)
	}
	if prop.Minimum != nil && prop.ExclusiveMaximum != nil && *prop.Minimum >= *prop.ExclusiveMaximum {
		return fmt.Errorf("field %q minimum >= exclusiveMaximum", name)
	}
	if prop.ExclusiveMinimum != nil && prop.Maximum != nil && *prop.ExclusiveMinimum >= *prop.Maximum {
		return fmt.Errorf("field %q exclusiveMinimum >= maximum", name)
	}
	return nil
}

func validatePropertyDefinition(name string, prop PropertySpec) error {
	if strings.TrimSpace(prop.Ref) != "" {
		return fmt.Errorf("field %q contains unresolved $ref %q", name, prop.Ref)
	}
	for i, br := range prop.AnyOf {
		if err := validatePropertyDefinition(fmt.Sprintf("%s.anyOf[%d]", name, i), br); err != nil {
			return err
		}
	}
	for i, br := range prop.OneOf {
		if err := validatePropertyDefinition(fmt.Sprintf("%s.oneOf[%d]", name, i), br); err != nil {
			return err
		}
	}
	if prop.Const != nil {
		switch prop.Const.(type) {
		case string, bool, json.Number, int, int64, float64:
		default:
			return fmt.Errorf("field %q const value must be a primitive scalar", name)
		}
	}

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
	if err := validateNumericBounds(name, prop); err != nil {
		return err
	}

	switch prop.Type {
	case "":
		// Permitted for union (`anyOf`/`oneOf`), `const`, `enum`, or untyped string properties.
	case "string", "integer", "number", "boolean":
	case "array":
		if prop.MinItems != nil && prop.MaxItems != nil && *prop.MinItems > *prop.MaxItems {
			return fmt.Errorf("field %q minItems > maxItems", name)
		}
		if prop.Items != nil {
			if prop.Items.Type == "array" {
				return fmt.Errorf("field %q array items cannot be nested arrays", name)
			}
			if err := validatePropertyDefinition(name+".items", *prop.Items); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("field %q uses unsupported JSON-Schema type %q", name, prop.Type)
	}
	return nil
}

func extractAllowedLiterals(prop PropertySpec) ([]any, string, bool) {
	if prop.Const != nil {
		return []any{prop.Const}, inferScalarType(prop.Const, prop.Type), true
	}
	if len(prop.Enum) > 0 {
		inferred := prop.Type
		if inferred == "" && len(prop.Enum) > 0 {
			inferred = inferScalarType(prop.Enum[0], "")
		}
		return append([]any(nil), prop.Enum...), inferred, true
	}
	branches := prop.AnyOf
	if len(branches) == 0 {
		branches = prop.OneOf
	}
	if len(branches) > 0 {
		var collected []any
		commonType := ""
		for _, br := range branches {
			lits, bType, ok := extractAllowedLiterals(br)
			if !ok {
				return nil, "", false
			}
			if commonType == "" {
				commonType = bType
			} else if bType != "" && commonType != bType {
				commonType = ""
			}
			for _, lv := range lits {
				if !matchesEnum(collected, lv) {
					collected = append(collected, lv)
				}
			}
		}
		return collected, commonType, len(collected) > 0
	}
	return nil, "", false
}

func inferScalarType(v any, fallback string) string {
	if fallback != "" {
		return fallback
	}
	switch v.(type) {
	case string:
		return "string"
	case bool:
		return "boolean"
	case json.Number, int, int64, float64:
		if _, _, isInt, isNum := asCanonicalNumber(v); isNum {
			if isInt {
				return "integer"
			}
			return "number"
		}
	}
	return ""
}

func narrowItemsSpec(name string, baseItems, ovItems *PropertySpec) (*PropertySpec, error) {
	if ovItems == nil {
		if baseItems == nil {
			return nil, nil
		}
		cp := *baseItems
		cp.Enum = append([]any(nil), baseItems.Enum...)
		return &cp, nil
	}
	if baseItems == nil {
		if err := validatePropertyDefinition(name+".items", *ovItems); err != nil {
			return nil, err
		}
		cp := *ovItems
		cp.Enum = append([]any(nil), ovItems.Enum...)
		return &cp, nil
	}
	narrowed, err := narrowPropertyDefinition(name+".items", *baseItems, *ovItems)
	if err != nil {
		return nil, err
	}
	return &narrowed, nil
}

func narrowPropertyDefinition(name string, baseProp, ovProp PropertySpec) (PropertySpec, error) {
	merged := baseProp
	baseLits, baseLitType, baseHasLits := extractAllowedLiterals(baseProp)
	if merged.Type == "" && baseLitType != "" {
		merged.Type = baseLitType
	}
	if ovProp.Type != "" && merged.Type != "" && ovProp.Type != merged.Type {
		if merged.Type == "number" && ovProp.Type == "integer" {
			merged.Type = "integer"
		} else {
			return PropertySpec{}, fmt.Errorf("field %q layer-2 override cannot change base type %q to %q", name, merged.Type, ovProp.Type)
		}
	} else if merged.Type == "" && ovProp.Type != "" {
		if len(baseProp.AnyOf) > 0 || len(baseProp.OneOf) > 0 {
			// Verify at least one union branch accepts ovProp.Type
			branchCompatible := false
			for _, br := range append(append([]PropertySpec(nil), baseProp.AnyOf...), baseProp.OneOf...) {
				bType := br.Type
				if bType == "" && br.Const != nil {
					bType = inferScalarType(br.Const, "")
				} else if bType == "" && len(br.Enum) > 0 {
					bType = inferScalarType(br.Enum[0], "")
				}
				if bType == ovProp.Type || (bType == "number" && ovProp.Type == "integer") {
					branchCompatible = true
					break
				}
			}
			if !branchCompatible {
				return PropertySpec{}, fmt.Errorf("field %q layer-2 override type %q is incompatible with base union", name, ovProp.Type)
			}
		}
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
	if ovProp.ExclusiveMinimum != nil && (merged.ExclusiveMinimum == nil || *ovProp.ExclusiveMinimum > *merged.ExclusiveMinimum) {
		v := *ovProp.ExclusiveMinimum
		merged.ExclusiveMinimum = &v
	}
	if ovProp.ExclusiveMaximum != nil && (merged.ExclusiveMaximum == nil || *ovProp.ExclusiveMaximum < *merged.ExclusiveMaximum) {
		v := *ovProp.ExclusiveMaximum
		merged.ExclusiveMaximum = &v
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

	ovLits, _, ovHasLits := extractAllowedLiterals(ovProp)
	if ovHasLits {
		if !baseHasLits {
			// Verify each override literal satisfies the base property definition (e.g. union or numeric/string bounds)
			for _, cand := range ovLits {
				if vErr := validateFieldValue(name, baseProp, cand); vErr != nil {
					return PropertySpec{}, fmt.Errorf("field %q layer-2 allowed value %v violates base schema: %w", name, cand, vErr)
				}
			}
			merged.Enum = append([]any(nil), ovLits...)
			merged.Const = nil
			merged.AnyOf = nil
			merged.OneOf = nil
		} else {
			var inter []any
			for _, bVal := range baseLits {
				for _, oVal := range ovLits {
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
			merged.Const = nil
			merged.AnyOf = nil
			merged.OneOf = nil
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

	baseDefs := mergedDefsMap(base)

	applyProp := func(k string, prop PropertySpec, extraDefs map[string]PropertySpec) error {
		combinedDefs := make(map[string]PropertySpec, len(baseDefs)+len(extraDefs))
		for dk, dv := range baseDefs {
			combinedDefs[dk] = dv
		}
		for dk, dv := range extraDefs {
			combinedDefs[dk] = dv
		}
		resolvedOv, rErr := resolvePropertySpecRefs(k, combinedDefs, prop, nil, 0)
		if rErr != nil {
			return rErr
		}
		if baseProp, existsInBase := base.Properties[k]; existsInBase {
			narrowed, nErr := narrowPropertyDefinition(k, baseProp, resolvedOv)
			if nErr != nil {
				return nErr
			}
			base.Properties[k] = narrowed
			return nil
		}
		if vErr := validatePropertyDefinition(k, resolvedOv); vErr != nil {
			return vErr
		}
		base.Properties[k] = resolvedOv
		return nil
	}

	_, hasType := rawMap["type"]
	_, hasProps := rawMap["properties"]
	_, hasReq := rawMap["required"]
	_, hasAddProps := rawMap["additionalProperties"]
	_, hasDefs := rawMap["$defs"]
	_, hasLegacyDefs := rawMap["definitions"]

	if hasType || hasProps || hasReq || hasAddProps || hasDefs || hasLegacyDefs {
		var ovObj ObjectSchemaSpec
		if err := decodeStrictSchemaJSON(ovTrimmed, &ovObj); err != nil {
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
		ovDefs := mergedDefsMap(ovObj)
		for k, prop := range ovObj.Properties {
			if mErr := applyProp(k, prop, ovDefs); mErr != nil {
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
	if err := decodeStrictSchemaJSON(ovTrimmed, &directProps); err != nil {
		return ObjectSchemaSpec{}, fmt.Errorf("parse layer-2 property map: %w", err)
	}
	for k, prop := range directProps {
		if mErr := applyProp(k, prop, nil); mErr != nil {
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

func allowsEmptyRequiredString(prop PropertySpec) bool {
	if prop.MinLength != nil && *prop.MinLength == 0 {
		return true
	}
	if s, ok := prop.Const.(string); ok && s == "" {
		return true
	}
	if matchesEnum(prop.Enum, "") {
		return true
	}
	for _, br := range prop.AnyOf {
		if allowsEmptyRequiredString(br) {
			return true
		}
	}
	for _, br := range prop.OneOf {
		if allowsEmptyRequiredString(br) {
			return true
		}
	}
	return false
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
			if !hasProp || !allowsEmptyRequiredString(prop) {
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

func checkNumericConstraints(name string, prop PropertySpec, num float64) error {
	if prop.Minimum != nil && num < *prop.Minimum {
		return fmt.Errorf("field %q must be >= %v", name, *prop.Minimum)
	}
	if prop.Maximum != nil && num > *prop.Maximum {
		return fmt.Errorf("field %q must be <= %v", name, *prop.Maximum)
	}
	if prop.ExclusiveMinimum != nil && num <= *prop.ExclusiveMinimum {
		return fmt.Errorf("field %q must be > %v", name, *prop.ExclusiveMinimum)
	}
	if prop.ExclusiveMaximum != nil && num >= *prop.ExclusiveMaximum {
		return fmt.Errorf("field %q must be < %v", name, *prop.ExclusiveMaximum)
	}
	return nil
}

func validateFieldValue(name string, prop PropertySpec, val any) error {
	if prop.Const != nil && !valuesEqual(prop.Const, val) {
		return fmt.Errorf("field %q value %v must equal const %v", name, val, prop.Const)
	}
	if len(prop.Enum) > 0 && !matchesEnum(prop.Enum, val) {
		return fmt.Errorf("field %q value %v is not in allowed enum values", name, val)
	}
	if len(prop.AnyOf) > 0 {
		matched := false
		var firstErr error
		for i, br := range prop.AnyOf {
			if bErr := validateFieldValue(fmt.Sprintf("%s.anyOf[%d]", name, i), br, val); bErr == nil {
				matched = true
				break
			} else if firstErr == nil {
				firstErr = bErr
			}
		}
		if !matched {
			return fmt.Errorf("field %q value %v does not match any allowed anyOf branch (%v)", name, val, firstErr)
		}
	}
	if len(prop.OneOf) > 0 {
		matches := 0
		var firstErr error
		for i, br := range prop.OneOf {
			if bErr := validateFieldValue(fmt.Sprintf("%s.oneOf[%d]", name, i), br, val); bErr == nil {
				matches++
			} else if firstErr == nil {
				firstErr = bErr
			}
		}
		if matches != 1 {
			if matches == 0 {
				return fmt.Errorf("field %q value %v does not match any oneOf branch (%v)", name, val, firstErr)
			}
			return fmt.Errorf("field %q value %v matched %d oneOf branches (expected 1)", name, val, matches)
		}
	}

	fieldType := prop.Type
	if fieldType == "" {
		if prop.Const != nil || len(prop.Enum) > 0 || len(prop.AnyOf) > 0 || len(prop.OneOf) > 0 {
			// If sibling string/numeric constraints exist, validate them only when applicable or infer type.
			if prop.MinLength != nil || prop.MaxLength != nil || prop.Pattern != "" || len(prop.Patterns) > 0 || prop.Format != "" {
				fieldType = "string"
			} else if prop.Minimum != nil || prop.Maximum != nil || prop.ExclusiveMinimum != nil || prop.ExclusiveMaximum != nil {
				fieldType = "number"
			} else if prop.Items != nil || prop.MinItems != nil || prop.MaxItems != nil || prop.UniqueItems {
				fieldType = "array"
			} else {
				return nil
			}
		} else {
			fieldType = "string"
		}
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
		if err := checkNumericConstraints(name, prop, num); err != nil {
			return err
		}

	case "number":
		_, num, _, ok := asCanonicalNumber(val)
		if !ok {
			return fmt.Errorf("field %q must be a number", name)
		}
		if err := checkNumericConstraints(name, prop, num); err != nil {
			return err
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
				itemSpec := *prop.Items
				if itemSpec.Type == "" && itemSpec.Const == nil && len(itemSpec.Enum) == 0 && len(itemSpec.AnyOf) == 0 && len(itemSpec.OneOf) == 0 {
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
