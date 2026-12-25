package blueprint

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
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

var (
	uuidRegex      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	uriSchemeRegex = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*$`)
)

// PropertySpec models OpenMSP's deterministic, RE2-safe JSON Schema Draft 2020-12 subset,
// including local `#/$defs/*` (`$ref`), `const`, `anyOf` / `oneOf` literal & primitive unions,
// and `exclusiveMinimum` / `exclusiveMaximum` as emitted by Effect `Schema` (`JSONSchema.make`).
type PropertySpec struct {
	Ref              string           `json:"$ref,omitempty"`
	Comment          string           `json:"$comment,omitempty"`
	Type             string           `json:"type,omitempty"`
	Title            string           `json:"title,omitempty"`
	Description      string           `json:"description,omitempty"`
	Default          any              `json:"default,omitempty"`
	Examples         []any            `json:"examples,omitempty"`
	Const            any              `json:"const,omitempty"`
	Enum             []any            `json:"enum,omitempty"`
	AnyOf            []PropertySpec   `json:"anyOf,omitempty"`
	OneOf            []PropertySpec   `json:"oneOf,omitempty"`
	MinLength        *int             `json:"minLength,omitempty"`
	MaxLength        *int             `json:"maxLength,omitempty"`
	Pattern          string           `json:"pattern,omitempty"`
	Patterns         []string         `json:"patterns,omitempty"`
	Format           string           `json:"format,omitempty"`
	Minimum          *float64         `json:"minimum,omitempty"`
	Maximum          *float64         `json:"maximum,omitempty"`
	ExclusiveMinimum *float64         `json:"exclusiveMinimum,omitempty"`
	ExclusiveMaximum *float64         `json:"exclusiveMaximum,omitempty"`
	MinItems         *int             `json:"minItems,omitempty"`
	MaxItems         *int             `json:"maxItems,omitempty"`
	UniqueItems      bool             `json:"uniqueItems,omitempty"`
	Items            *PropertySpec    `json:"items,omitempty"`
	extraAnyOf       [][]PropertySpec `json:"-"`
	extraOneOf       [][]PropertySpec `json:"-"`
}

type ObjectSchemaSpec struct {
	Schema               string                  `json:"$schema,omitempty"`
	ID                   string                  `json:"$id,omitempty"`
	Ref                  string                  `json:"$ref,omitempty"`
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

// rawObjectSchemaSpec mirrors ObjectSchemaSpec while preserving raw `$defs`/`definitions`
// entries so root-referenced object definitions (emitted by named Effect Schemas) can be
// decoded strictly alongside scalar property definitions.
type rawObjectSchemaSpec struct {
	Schema               string                     `json:"$schema,omitempty"`
	ID                   string                     `json:"$id,omitempty"`
	Ref                  string                     `json:"$ref,omitempty"`
	Comment              string                     `json:"$comment,omitempty"`
	Title                string                     `json:"title,omitempty"`
	Description          string                     `json:"description,omitempty"`
	Type                 string                     `json:"type,omitempty"`
	Properties           map[string]PropertySpec    `json:"properties,omitempty"`
	Required             []string                   `json:"required,omitempty"`
	AdditionalProperties *bool                      `json:"additionalProperties,omitempty"`
	Defs                 map[string]json.RawMessage `json:"$defs,omitempty"`
	Definitions          map[string]json.RawMessage `json:"definitions,omitempty"`
	Default              any                        `json:"default,omitempty"`
	Examples             []any                      `json:"examples,omitempty"`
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

func mergedRawDefsMap(spec rawObjectSchemaSpec) map[string]json.RawMessage {
	if len(spec.Defs) == 0 && len(spec.Definitions) == 0 {
		return nil
	}
	out := make(map[string]json.RawMessage, len(spec.Defs)+len(spec.Definitions))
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

func parseLocalDefName(ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	var rawName string
	switch {
	case strings.HasPrefix(trimmed, "#/$defs/"):
		rawName = strings.TrimPrefix(trimmed, "#/$defs/")
	case strings.HasPrefix(trimmed, "#/definitions/"):
		rawName = strings.TrimPrefix(trimmed, "#/definitions/")
	default:
		return "", fmt.Errorf("unsupported or external $ref %q (only local #/$defs/<Name> is permitted)", ref)
	}
	if rawName == "" || strings.Contains(rawName, "/") {
		return "", fmt.Errorf("unsupported nested $ref pointer %q", ref)
	}
	return unescapeJSONPointerSegment(rawName), nil
}

func lookupLocalDef(defs map[string]PropertySpec, objDefNames map[string]bool, ref string) (PropertySpec, error) {
	defKey, err := parseLocalDefName(ref)
	if err != nil {
		return PropertySpec{}, err
	}
	if objDefNames[defKey] {
		return PropertySpec{}, fmt.Errorf("cannot reference object definition %q from property field", ref)
	}
	target, ok := defs[defKey]
	if !ok {
		return PropertySpec{}, fmt.Errorf("unresolved local $ref %q", ref)
	}
	return target, nil
}

func isRawObjectDefinition(raw json.RawMessage) (bool, string) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return false, ""
	}
	if rawType, ok := m["type"]; ok {
		var t string
		if json.Unmarshal(rawType, &t) == nil && t == "object" {
			return true, ""
		}
	}
	if _, ok := m["properties"]; ok {
		return true, ""
	}
	if _, ok := m["required"]; ok {
		return true, ""
	}
	if _, ok := m["additionalProperties"]; ok {
		return true, ""
	}
	if rawRef, ok := m["$ref"]; ok {
		var r string
		if json.Unmarshal(rawRef, &r) == nil {
			return false, strings.TrimSpace(r)
		}
	}
	return false, ""
}

func classifyRawDefs(rawDefs map[string]json.RawMessage) (map[string]rawObjectSchemaSpec, map[string]PropertySpec, error) {
	if len(rawDefs) == 0 {
		return nil, nil, nil
	}
	isObj := make(map[string]bool, len(rawDefs))
	aliasRefs := make(map[string]string)
	for name, rawMsg := range rawDefs {
		directObj, ref := isRawObjectDefinition(rawMsg)
		if directObj {
			isObj[name] = true
		} else if ref != "" {
			aliasRefs[name] = ref
		}
	}
	// Propagate object classification across local `$ref` alias chains in `$defs`.
	for changed := true; changed; {
		changed = false
		for name, ref := range aliasRefs {
			if isObj[name] {
				continue
			}
			targetName, err := parseLocalDefName(ref)
			if err == nil && isObj[targetName] {
				isObj[name] = true
				changed = true
			}
		}
	}

	objDefs := make(map[string]rawObjectSchemaSpec)
	propDefs := make(map[string]PropertySpec)
	for name, rawMsg := range rawDefs {
		if isObj[name] {
			var obj rawObjectSchemaSpec
			if err := decodeStrictSchemaJSON(string(rawMsg), &obj); err != nil {
				return nil, nil, fmt.Errorf("parse $defs.%s object schema: %w", name, err)
			}
			objDefs[name] = obj
		} else {
			var prop PropertySpec
			if err := decodeStrictSchemaJSON(string(rawMsg), &prop); err != nil {
				return nil, nil, fmt.Errorf("parse $defs.%s property schema: %w", name, err)
			}
			propDefs[name] = prop
		}
	}
	return objDefs, propDefs, nil
}

func clonePropertySpec(p PropertySpec) PropertySpec {
	out := p
	if len(p.Examples) > 0 {
		out.Examples = append([]any(nil), p.Examples...)
	}
	if len(p.Enum) > 0 {
		out.Enum = append([]any(nil), p.Enum...)
	}
	if len(p.AnyOf) > 0 {
		out.AnyOf = make([]PropertySpec, len(p.AnyOf))
		for i, br := range p.AnyOf {
			out.AnyOf[i] = clonePropertySpec(br)
		}
	}
	if len(p.OneOf) > 0 {
		out.OneOf = make([]PropertySpec, len(p.OneOf))
		for i, br := range p.OneOf {
			out.OneOf[i] = clonePropertySpec(br)
		}
	}
	if len(p.extraAnyOf) > 0 {
		out.extraAnyOf = make([][]PropertySpec, len(p.extraAnyOf))
		for i, grp := range p.extraAnyOf {
			cl := make([]PropertySpec, len(grp))
			for j, br := range grp {
				cl[j] = clonePropertySpec(br)
			}
			out.extraAnyOf[i] = cl
		}
	}
	if len(p.extraOneOf) > 0 {
		out.extraOneOf = make([][]PropertySpec, len(p.extraOneOf))
		for i, grp := range p.extraOneOf {
			cl := make([]PropertySpec, len(grp))
			for j, br := range grp {
				cl[j] = clonePropertySpec(br)
			}
			out.extraOneOf[i] = cl
		}
	}
	if p.MinLength != nil {
		v := *p.MinLength
		out.MinLength = &v
	}
	if p.MaxLength != nil {
		v := *p.MaxLength
		out.MaxLength = &v
	}
	if len(p.Patterns) > 0 {
		out.Patterns = append([]string(nil), p.Patterns...)
	}
	if p.Minimum != nil {
		v := *p.Minimum
		out.Minimum = &v
	}
	if p.Maximum != nil {
		v := *p.Maximum
		out.Maximum = &v
	}
	if p.ExclusiveMinimum != nil {
		v := *p.ExclusiveMinimum
		out.ExclusiveMinimum = &v
	}
	if p.ExclusiveMaximum != nil {
		v := *p.ExclusiveMaximum
		out.ExclusiveMaximum = &v
	}
	if p.MinItems != nil {
		v := *p.MinItems
		out.MinItems = &v
	}
	if p.MaxItems != nil {
		v := *p.MaxItems
		out.MaxItems = &v
	}
	if p.Items != nil {
		cp := clonePropertySpec(*p.Items)
		out.Items = &cp
	}
	return out
}

func maxIntPtr(a, b *int) *int {
	if a == nil && b == nil {
		return nil
	}
	var v int
	if a == nil {
		v = *b
	} else if b == nil || *a >= *b {
		v = *a
	} else {
		v = *b
	}
	return &v
}

func minIntPtr(a, b *int) *int {
	if a == nil && b == nil {
		return nil
	}
	var v int
	if a == nil {
		v = *b
	} else if b == nil || *a <= *b {
		v = *a
	} else {
		v = *b
	}
	return &v
}

func maxFloatPtr(a, b *float64) *float64 {
	if a == nil && b == nil {
		return nil
	}
	var v float64
	if a == nil {
		v = *b
	} else if b == nil || *a >= *b {
		v = *a
	} else {
		v = *b
	}
	return &v
}

func minFloatPtr(a, b *float64) *float64 {
	if a == nil && b == nil {
		return nil
	}
	var v float64
	if a == nil {
		v = *b
	} else if b == nil || *a <= *b {
		v = *a
	} else {
		v = *b
	}
	return &v
}

func conjoinTypes(name, a, b string) (string, error) {
	if a == "" {
		return b, nil
	}
	if b == "" || a == b {
		return a, nil
	}
	if (a == "number" && b == "integer") || (a == "integer" && b == "number") {
		return "integer", nil
	}
	return "", fmt.Errorf("field %q has conflicting types %q and %q", name, a, b)
}

func conjoinFormats(name, a, b string) (string, error) {
	if a == "" {
		return b, nil
	}
	if b == "" || a == b {
		return a, nil
	}
	// `https-url` strictly narrows `url` and `uri`; `url` strictly narrows `uri`.
	if (a == "uri" && (b == "url" || b == "https-url")) || (a == "url" && b == "https-url") {
		return b, nil
	}
	if (b == "uri" && (a == "url" || a == "https-url")) || (b == "url" && a == "https-url") {
		return a, nil
	}
	return "", fmt.Errorf("field %q has conflicting formats %q and %q", name, a, b)
}

func valueMatchesSchemaType(v any, schemaType string) bool {
	switch schemaType {
	case "":
		return true
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "integer":
		_, _, isInt, isNum := asCanonicalNumber(v)
		return isNum && isInt
	case "number":
		_, _, _, isNum := asCanonicalNumber(v)
		return isNum
	case "array":
		_, ok := v.([]any)
		return ok
	default:
		return false
	}
}

func propertyBranchCompatibleWithType(br PropertySpec, targetType string) bool {
	if targetType == "" {
		return true
	}
	if br.Type != "" {
		_, err := conjoinTypes("", br.Type, targetType)
		return err == nil
	}
	if br.Const != nil {
		return valueMatchesSchemaType(br.Const, targetType)
	}
	if len(br.Enum) > 0 {
		for _, ev := range br.Enum {
			if valueMatchesSchemaType(ev, targetType) {
				return true
			}
		}
		return false
	}
	if len(br.AnyOf) > 0 {
		for _, sub := range br.AnyOf {
			if propertyBranchCompatibleWithType(sub, targetType) {
				return true
			}
		}
		return false
	}
	if len(br.OneOf) > 0 {
		for _, sub := range br.OneOf {
			if propertyBranchCompatibleWithType(sub, targetType) {
				return true
			}
		}
		return false
	}
	if br.MinLength != nil || br.MaxLength != nil || br.Pattern != "" || len(br.Patterns) > 0 || br.Format != "" {
		return targetType == "string"
	}
	if br.Minimum != nil || br.Maximum != nil || br.ExclusiveMinimum != nil || br.ExclusiveMaximum != nil {
		return targetType == "number" || targetType == "integer"
	}
	if br.Items != nil || br.MinItems != nil || br.MaxItems != nil || br.UniqueItems {
		return targetType == "array"
	}
	return true
}

func hasNonLiteralConstraints(prop PropertySpec) bool {
	return prop.MinLength != nil ||
		prop.MaxLength != nil ||
		prop.Pattern != "" ||
		len(prop.Patterns) > 0 ||
		prop.Format != "" ||
		prop.Minimum != nil ||
		prop.Maximum != nil ||
		prop.ExclusiveMinimum != nil ||
		prop.ExclusiveMaximum != nil ||
		prop.MinItems != nil ||
		prop.MaxItems != nil ||
		prop.UniqueItems ||
		prop.Items != nil
}

func extractPureLiteralUnion(branches []PropertySpec, isOneOf bool) ([]any, bool) {
	if len(branches) == 0 {
		return nil, false
	}
	var collected []any
	for _, br := range branches {
		if hasNonLiteralConstraints(br) || len(br.extraAnyOf) > 0 || len(br.extraOneOf) > 0 {
			return nil, false
		}
		var branchLits []any
		switch {
		case br.Const != nil && len(br.Enum) == 0 && len(br.AnyOf) == 0 && len(br.OneOf) == 0:
			branchLits = []any{br.Const}
		case len(br.Enum) > 0 && br.Const == nil && len(br.AnyOf) == 0 && len(br.OneOf) == 0:
			branchLits = br.Enum
		case len(br.AnyOf) > 0 && br.Const == nil && len(br.Enum) == 0 && len(br.OneOf) == 0:
			lits, ok := extractPureLiteralUnion(br.AnyOf, false)
			if !ok {
				return nil, false
			}
			branchLits = lits
		default:
			return nil, false
		}
		for _, lv := range branchLits {
			if br.Type != "" && !valueMatchesSchemaType(lv, br.Type) {
				continue
			}
			if matchesEnum(collected, lv) {
				if isOneOf {
					// Duplicate literal across oneOf branches cannot match exactly 1 branch.
					return nil, false
				}
				continue
			}
			collected = append(collected, lv)
		}
	}
	return collected, len(collected) > 0
}

func intersectLiteralSlices(a, b []any) []any {
	var inter []any
	for _, av := range a {
		for _, bv := range b {
			if valuesEqual(av, bv) {
				if !matchesEnum(inter, av) {
					inter = append(inter, av)
				}
				break
			}
		}
	}
	return inter
}

// conjoinPropertySpecs evaluates a resolved `$ref` target and its sibling keywords jointly
// (Draft 2020-12 logical AND) so sibling keywords can only tighten constraints and never relax
// referenced bounds, types, enums, patterns, or unions (`K29`).
func conjoinPropertySpecs(name string, target, sibling PropertySpec) (PropertySpec, error) {
	out := PropertySpec{
		Comment:     target.Comment,
		Title:       target.Title,
		Description: target.Description,
		Default:     target.Default,
	}
	if len(target.Examples) > 0 {
		out.Examples = append([]any(nil), target.Examples...)
	}
	if sibling.Comment != "" {
		out.Comment = sibling.Comment
	}
	if sibling.Title != "" {
		out.Title = sibling.Title
	}
	if sibling.Description != "" {
		out.Description = sibling.Description
	}
	if sibling.Default != nil {
		out.Default = sibling.Default
	}
	if len(sibling.Examples) > 0 {
		out.Examples = append([]any(nil), sibling.Examples...)
	}

	mergedType, err := conjoinTypes(name, target.Type, sibling.Type)
	if err != nil {
		return PropertySpec{}, err
	}
	out.Type = mergedType

	out.MinLength = maxIntPtr(target.MinLength, sibling.MinLength)
	out.MaxLength = minIntPtr(target.MaxLength, sibling.MaxLength)
	out.Minimum = maxFloatPtr(target.Minimum, sibling.Minimum)
	out.Maximum = minFloatPtr(target.Maximum, sibling.Maximum)
	out.ExclusiveMinimum = maxFloatPtr(target.ExclusiveMinimum, sibling.ExclusiveMinimum)
	out.ExclusiveMaximum = minFloatPtr(target.ExclusiveMaximum, sibling.ExclusiveMaximum)
	out.MinItems = maxIntPtr(target.MinItems, sibling.MinItems)
	out.MaxItems = minIntPtr(target.MaxItems, sibling.MaxItems)
	out.UniqueItems = target.UniqueItems || sibling.UniqueItems

	var combinedPats []string
	combinedPats = append(combinedPats, target.Pattern)
	combinedPats = append(combinedPats, target.Patterns...)
	combinedPats = append(combinedPats, sibling.Pattern)
	combinedPats = append(combinedPats, sibling.Patterns...)
	allPats := collectUniquePatterns(combinedPats...)
	if len(allPats) == 1 {
		out.Pattern = allPats[0]
	} else if len(allPats) > 1 {
		out.Pattern = allPats[0]
		out.Patterns = allPats
	}

	mergedFormat, err := conjoinFormats(name, target.Format, sibling.Format)
	if err != nil {
		return PropertySpec{}, err
	}
	out.Format = mergedFormat

	if target.Items != nil && sibling.Items != nil {
		mergedItems, iErr := conjoinPropertySpecs(name+".items", *target.Items, *sibling.Items)
		if iErr != nil {
			return PropertySpec{}, iErr
		}
		out.Items = &mergedItems
	} else if target.Items != nil {
		cp := clonePropertySpec(*target.Items)
		out.Items = &cp
	} else if sibling.Items != nil {
		cp := clonePropertySpec(*sibling.Items)
		out.Items = &cp
	}

	// Collect literal constraints (`const`, `enum`, pure-literal `anyOf`/`oneOf`) separately from
	// non-literal union constraints so every union/enum/const is intersected via logical AND.
	var literalSets [][]any
	hasConst := target.Const != nil || sibling.Const != nil
	var anyOfGroups [][]PropertySpec
	var oneOfGroups [][]PropertySpec

	collectSideUnionsAndLiterals := func(side PropertySpec) {
		if side.Const != nil {
			literalSets = append(literalSets, []any{side.Const})
		}
		if len(side.Enum) > 0 {
			literalSets = append(literalSets, append([]any(nil), side.Enum...))
		}
		if len(side.AnyOf) > 0 {
			if lits, pure := extractPureLiteralUnion(side.AnyOf, false); pure {
				literalSets = append(literalSets, lits)
			} else {
				anyOfGroups = append(anyOfGroups, clonePropertySpec(PropertySpec{AnyOf: side.AnyOf}).AnyOf)
			}
		}
		for _, grp := range side.extraAnyOf {
			if lits, pure := extractPureLiteralUnion(grp, false); pure {
				literalSets = append(literalSets, lits)
			} else if len(grp) > 0 {
				anyOfGroups = append(anyOfGroups, clonePropertySpec(PropertySpec{AnyOf: grp}).AnyOf)
			}
		}
		if len(side.OneOf) > 0 {
			if lits, pure := extractPureLiteralUnion(side.OneOf, true); pure {
				literalSets = append(literalSets, lits)
			} else {
				oneOfGroups = append(oneOfGroups, clonePropertySpec(PropertySpec{OneOf: side.OneOf}).OneOf)
			}
		}
		for _, grp := range side.extraOneOf {
			if lits, pure := extractPureLiteralUnion(grp, true); pure {
				literalSets = append(literalSets, lits)
			} else if len(grp) > 0 {
				oneOfGroups = append(oneOfGroups, clonePropertySpec(PropertySpec{OneOf: grp}).OneOf)
			}
		}
	}

	collectSideUnionsAndLiterals(target)
	collectSideUnionsAndLiterals(sibling)

	if len(literalSets) > 0 {
		inter := literalSets[0]
		for _, nextSet := range literalSets[1:] {
			inter = intersectLiteralSlices(inter, nextSet)
		}
		if out.Type != "" {
			var typedInter []any
			for _, lv := range inter {
				if valueMatchesSchemaType(lv, out.Type) {
					typedInter = append(typedInter, lv)
				}
			}
			inter = typedInter
		}
		if len(inter) == 0 {
			return PropertySpec{}, fmt.Errorf("field %q has empty enum/const intersection between $ref and sibling constraints", name)
		}
		if len(inter) == 1 && hasConst {
			out.Const = inter[0]
		} else {
			out.Enum = inter
		}
	}

	if len(anyOfGroups) > 0 {
		out.AnyOf = anyOfGroups[0]
		if len(anyOfGroups) > 1 {
			out.extraAnyOf = anyOfGroups[1:]
		}
	}
	if len(oneOfGroups) > 0 {
		out.OneOf = oneOfGroups[0]
		if len(oneOfGroups) > 1 {
			out.extraOneOf = oneOfGroups[1:]
		}
	}

	if out.Type != "" {
		checkUnionCompat := func(kind string, grp []PropertySpec) error {
			for _, br := range grp {
				if propertyBranchCompatibleWithType(br, out.Type) {
					return nil
				}
			}
			return fmt.Errorf("field %q %s branches conflict with type %q", name, kind, out.Type)
		}
		if len(out.AnyOf) > 0 {
			if err := checkUnionCompat("anyOf", out.AnyOf); err != nil {
				return PropertySpec{}, err
			}
		}
		for _, grp := range out.extraAnyOf {
			if err := checkUnionCompat("anyOf", grp); err != nil {
				return PropertySpec{}, err
			}
		}
		if len(out.OneOf) > 0 {
			if err := checkUnionCompat("oneOf", out.OneOf); err != nil {
				return PropertySpec{}, err
			}
		}
		for _, grp := range out.extraOneOf {
			if err := checkUnionCompat("oneOf", grp); err != nil {
				return PropertySpec{}, err
			}
		}
	}

	if err := validatePropertyDefinition(name, out); err != nil {
		return PropertySpec{}, err
	}
	if out.Const != nil {
		if err := validateFieldValue(name, out, out.Const); err != nil {
			return PropertySpec{}, fmt.Errorf("field %q const violates conjoined constraints: %w", name, err)
		}
	}
	return out, nil
}

func resolvePropertySpecRefs(name string, defs map[string]PropertySpec, objDefNames map[string]bool, prop PropertySpec, visited map[string]bool, depth int) (PropertySpec, error) {
	if depth > maxSchemaRefDepth {
		return PropertySpec{}, fmt.Errorf("field %q exceeds maximum $ref/union nesting depth (%d)", name, maxSchemaRefDepth)
	}
	cur := clonePropertySpec(prop)
	if strings.TrimSpace(cur.Ref) != "" {
		ref := strings.TrimSpace(cur.Ref)
		if visited[ref] {
			return PropertySpec{}, fmt.Errorf("field %q contains cyclic $ref %q", name, ref)
		}
		target, err := lookupLocalDef(defs, objDefNames, ref)
		if err != nil {
			return PropertySpec{}, fmt.Errorf("field %q: %w", name, err)
		}
		nextVisited := make(map[string]bool, len(visited)+1)
		for k, v := range visited {
			nextVisited[k] = v
		}
		nextVisited[ref] = true
		resolvedTarget, rErr := resolvePropertySpecRefs(name, defs, objDefNames, target, nextVisited, depth+1)
		if rErr != nil {
			return PropertySpec{}, rErr
		}

		sibling := cur
		sibling.Ref = ""
		resolvedSibling, sErr := resolvePropertySpecRefs(name, defs, objDefNames, sibling, visited, depth+1)
		if sErr != nil {
			return PropertySpec{}, sErr
		}
		return conjoinPropertySpecs(name, resolvedTarget, resolvedSibling)
	}

	if len(cur.AnyOf) > 0 {
		resolvedBranches := make([]PropertySpec, len(cur.AnyOf))
		for i, br := range cur.AnyOf {
			rBr, bErr := resolvePropertySpecRefs(fmt.Sprintf("%s.anyOf[%d]", name, i), defs, objDefNames, br, visited, depth+1)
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
			rBr, bErr := resolvePropertySpecRefs(fmt.Sprintf("%s.oneOf[%d]", name, i), defs, objDefNames, br, visited, depth+1)
			if bErr != nil {
				return PropertySpec{}, bErr
			}
			resolvedBranches[i] = rBr
		}
		cur.OneOf = resolvedBranches
	}
	if cur.Items != nil {
		rItem, iErr := resolvePropertySpecRefs(name+".items", defs, objDefNames, *cur.Items, visited, depth+1)
		if iErr != nil {
			return PropertySpec{}, iErr
		}
		cur.Items = &rItem
	}
	return cur, nil
}

func resolveRootObjectSpec(
	raw rawObjectSchemaSpec,
	objDefs map[string]rawObjectSchemaSpec,
	propDefs map[string]PropertySpec,
	objDefNames map[string]bool,
	visited map[string]bool,
	depth int,
) (ObjectSchemaSpec, error) {
	if depth > maxSchemaRefDepth {
		return ObjectSchemaSpec{}, fmt.Errorf("blueprint root schema exceeds maximum $ref nesting depth (%d)", maxSchemaRefDepth)
	}
	if raw.Type != "" && raw.Type != "object" {
		return ObjectSchemaSpec{}, fmt.Errorf("blueprint root schema type must be \"object\", got %q", raw.Type)
	}

	ownProps := make(map[string]PropertySpec, len(raw.Properties))
	for name, prop := range raw.Properties {
		resolvedProp, rErr := resolvePropertySpecRefs(name, propDefs, objDefNames, prop, nil, 0)
		if rErr != nil {
			return ObjectSchemaSpec{}, rErr
		}
		if err := validatePropertyDefinition(name, resolvedProp); err != nil {
			return ObjectSchemaSpec{}, err
		}
		ownProps[name] = resolvedProp
	}

	own := ObjectSchemaSpec{
		Schema:               raw.Schema,
		ID:                   raw.ID,
		Comment:              raw.Comment,
		Title:                raw.Title,
		Description:          raw.Description,
		Type:                 raw.Type,
		Properties:           ownProps,
		Required:             append([]string(nil), raw.Required...),
		AdditionalProperties: raw.AdditionalProperties,
		Default:              raw.Default,
		Examples:             append([]any(nil), raw.Examples...),
	}

	ref := strings.TrimSpace(raw.Ref)
	if ref == "" {
		return own, nil
	}
	if visited[ref] {
		return ObjectSchemaSpec{}, fmt.Errorf("blueprint root schema contains cyclic $ref %q", ref)
	}
	defKey, err := parseLocalDefName(ref)
	if err != nil {
		return ObjectSchemaSpec{}, fmt.Errorf("blueprint root schema: %w", err)
	}
	targetRaw, ok := objDefs[defKey]
	if !ok {
		if propTarget, isProp := propDefs[defKey]; isProp {
			return ObjectSchemaSpec{}, fmt.Errorf("blueprint root schema $ref %q must resolve to type \"object\", got %q", ref, propTarget.Type)
		}
		return ObjectSchemaSpec{}, fmt.Errorf("blueprint root schema has unresolved local $ref %q", ref)
	}

	nextVisited := make(map[string]bool, len(visited)+1)
	for k, v := range visited {
		nextVisited[k] = v
	}
	nextVisited[ref] = true

	resolvedTarget, rErr := resolveRootObjectSpec(targetRaw, objDefs, propDefs, objDefNames, nextVisited, depth+1)
	if rErr != nil {
		return ObjectSchemaSpec{}, rErr
	}

	merged := resolvedTarget
	merged.Ref = ""
	if merged.Type == "" {
		merged.Type = "object"
	}
	if own.Schema != "" {
		merged.Schema = own.Schema
	}
	if own.ID != "" {
		merged.ID = own.ID
	}
	if own.Comment != "" {
		merged.Comment = own.Comment
	}
	if own.Title != "" {
		merged.Title = own.Title
	}
	if own.Description != "" {
		merged.Description = own.Description
	}
	if own.Default != nil {
		merged.Default = own.Default
	}
	if len(own.Examples) > 0 {
		merged.Examples = own.Examples
	}
	// Logical AND on additionalProperties: false from either side cannot be relaxed to true.
	if (resolvedTarget.AdditionalProperties != nil && !*resolvedTarget.AdditionalProperties) ||
		(own.AdditionalProperties != nil && !*own.AdditionalProperties) {
		f := false
		merged.AdditionalProperties = &f
	} else if own.AdditionalProperties != nil {
		v := *own.AdditionalProperties
		merged.AdditionalProperties = &v
	}

	if merged.Properties == nil {
		merged.Properties = map[string]PropertySpec{}
	}
	for name, ownProp := range own.Properties {
		if targetProp, exists := merged.Properties[name]; exists {
			conjoined, cErr := conjoinPropertySpecs(name, targetProp, ownProp)
			if cErr != nil {
				return ObjectSchemaSpec{}, cErr
			}
			merged.Properties[name] = conjoined
		} else {
			merged.Properties[name] = ownProp
		}
	}

	reqSet := make(map[string]bool, len(merged.Required))
	for _, r := range merged.Required {
		reqSet[r] = true
	}
	for _, r := range own.Required {
		if strings.TrimSpace(r) != "" && !reqSet[r] {
			reqSet[r] = true
			merged.Required = append(merged.Required, r)
		}
	}
	return merged, nil
}

// ParseAndValidateSchemaSpec validates that a Blueprint `json_schema` document conforms
// to OpenMSP's deterministic, RE2-safe JSON Schema Draft 2020-12 subset, resolving all
// local `#/$defs/*` references (including root-level `$ref` object specs emitted by named
// Effect Schemas) upfront via strict logical conjunction.
func ParseAndValidateSchemaSpec(schemaJSON string) (ObjectSchemaSpec, error) {
	trimmed := strings.TrimSpace(schemaJSON)
	if trimmed == "" || trimmed == "{}" {
		return ObjectSchemaSpec{Type: "object", Properties: map[string]PropertySpec{}}, nil
	}
	if len(trimmed) > MaxBlueprintSchemaBytes {
		return ObjectSchemaSpec{}, fmt.Errorf("blueprint schema exceeds %d bytes", MaxBlueprintSchemaBytes)
	}
	if err := checkSchemaInput(trimmed); err != nil {
		return ObjectSchemaSpec{}, fmt.Errorf("parse blueprint json_schema: %w", err)
	}
	var rawSpec rawObjectSchemaSpec
	if err := decodeStrictSchemaJSON(trimmed, &rawSpec); err != nil {
		return ObjectSchemaSpec{}, fmt.Errorf("parse blueprint json_schema: %w", err)
	}
	if rawSpec.Type != "" && rawSpec.Type != "object" {
		return ObjectSchemaSpec{}, fmt.Errorf("blueprint root schema type must be \"object\", got %q", rawSpec.Type)
	}
	rawDefs := mergedRawDefsMap(rawSpec)
	objDefs, propDefs, err := classifyRawDefs(rawDefs)
	if err != nil {
		return ObjectSchemaSpec{}, err
	}
	objDefNames := make(map[string]bool, len(objDefs))
	for defName := range objDefs {
		objDefNames[defName] = true
	}

	resolvedPropDefs := make(map[string]PropertySpec, len(propDefs))
	for defName, defProp := range propDefs {
		resolvedDef, rErr := resolvePropertySpecRefs("$defs."+defName, propDefs, objDefNames, defProp, nil, 0)
		if rErr != nil {
			return ObjectSchemaSpec{}, rErr
		}
		if err := validatePropertyDefinition("$defs."+defName, resolvedDef); err != nil {
			return ObjectSchemaSpec{}, err
		}
		resolvedPropDefs[defName] = resolvedDef
	}
	for defName, objDef := range objDefs {
		if _, rErr := resolveRootObjectSpec(objDef, objDefs, propDefs, objDefNames, map[string]bool{"#/$defs/" + defName: true, "#/definitions/" + defName: true}, 0); rErr != nil {
			return ObjectSchemaSpec{}, fmt.Errorf("$defs.%s: %w", defName, rErr)
		}
	}

	spec, err := resolveRootObjectSpec(rawSpec, objDefs, propDefs, objDefNames, nil, 0)
	if err != nil {
		return ObjectSchemaSpec{}, err
	}
	if spec.Properties == nil {
		spec.Properties = map[string]PropertySpec{}
	}
	if len(resolvedPropDefs) > 0 {
		spec.Defs = resolvedPropDefs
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
	for gIdx, grp := range prop.extraAnyOf {
		for i, br := range grp {
			if err := validatePropertyDefinition(fmt.Sprintf("%s.anyOf[%d][%d]", name, gIdx+1, i), br); err != nil {
				return err
			}
		}
	}
	for i, br := range prop.OneOf {
		if err := validatePropertyDefinition(fmt.Sprintf("%s.oneOf[%d]", name, i), br); err != nil {
			return err
		}
	}
	for gIdx, grp := range prop.extraOneOf {
		for i, br := range grp {
			if err := validatePropertyDefinition(fmt.Sprintf("%s.oneOf[%d][%d]", name, gIdx+1, i), br); err != nil {
				return err
			}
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
	if prop.MinLength != nil && *prop.MinLength < 0 {
		return fmt.Errorf("field %q minLength cannot be negative", name)
	}
	if prop.MaxLength != nil && *prop.MaxLength < 0 {
		return fmt.Errorf("field %q maxLength cannot be negative", name)
	}
	if prop.MinLength != nil && prop.MaxLength != nil && *prop.MinLength > *prop.MaxLength {
		return fmt.Errorf("field %q minLength > maxLength", name)
	}
	if prop.MinItems != nil && *prop.MinItems < 0 {
		return fmt.Errorf("field %q minItems cannot be negative", name)
	}
	if prop.MaxItems != nil && *prop.MaxItems < 0 {
		return fmt.Errorf("field %q maxItems cannot be negative", name)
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

	if ovProp.Format != "" {
		mergedFmt, fErr := conjoinFormats(name, merged.Format, ovProp.Format)
		if fErr != nil {
			return PropertySpec{}, fmt.Errorf("field %q layer-2 override cannot change format %q to %q", name, merged.Format, ovProp.Format)
		}
		merged.Format = mergedFmt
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
			merged.extraAnyOf = nil
			merged.extraOneOf = nil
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
			merged.extraAnyOf = nil
			merged.extraOneOf = nil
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

	applyProp := func(k string, prop PropertySpec, extraDefs map[string]PropertySpec, extraObjDefNames map[string]bool) error {
		combinedDefs := make(map[string]PropertySpec, len(baseDefs)+len(extraDefs))
		for dk, dv := range baseDefs {
			combinedDefs[dk] = dv
		}
		for dk, dv := range extraDefs {
			combinedDefs[dk] = dv
		}
		resolvedOv, rErr := resolvePropertySpecRefs(k, combinedDefs, extraObjDefNames, prop, nil, 0)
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
	_, hasRef := rawMap["$ref"]

	if hasType || hasProps || hasReq || hasAddProps || hasDefs || hasLegacyDefs || hasRef {
		if err := checkSchemaInput(ovTrimmed); err != nil {
			return ObjectSchemaSpec{}, fmt.Errorf("parse layer-2 schema object: %w", err)
		}
		var rawOv rawObjectSchemaSpec
		if err := decodeStrictSchemaJSON(ovTrimmed, &rawOv); err != nil {
			return ObjectSchemaSpec{}, fmt.Errorf("parse layer-2 schema object: %w", err)
		}
		if rawOv.Type != "" && rawOv.Type != "object" {
			return ObjectSchemaSpec{}, fmt.Errorf("layer-2 override root schema type must be \"object\", got %q", rawOv.Type)
		}
		rawOvDefs := mergedRawDefsMap(rawOv)
		ovObjDefs, ovPropDefs, cErr := classifyRawDefs(rawOvDefs)
		if cErr != nil {
			return ObjectSchemaSpec{}, fmt.Errorf("parse layer-2 schema object: %w", cErr)
		}
		ovObjDefNames := make(map[string]bool, len(ovObjDefs))
		for defName := range ovObjDefs {
			ovObjDefNames[defName] = true
		}
		combinedPropDefs := make(map[string]PropertySpec, len(baseDefs)+len(ovPropDefs))
		for dk, dv := range baseDefs {
			combinedPropDefs[dk] = dv
		}
		for dk, dv := range ovPropDefs {
			combinedPropDefs[dk] = dv
		}
		ovObj, rErr := resolveRootObjectSpec(rawOv, ovObjDefs, combinedPropDefs, ovObjDefNames, nil, 0)
		if rErr != nil {
			return ObjectSchemaSpec{}, fmt.Errorf("parse layer-2 schema object: %w", rErr)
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
			if mErr := applyProp(k, prop, ovPropDefs, ovObjDefNames); mErr != nil {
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
		if mErr := applyProp(k, prop, nil, nil); mErr != nil {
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
	if _, err := normalizeNumbers(fields, false); err != nil {
		return nil, err
	}
	return fields, nil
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
	groupAllowsEmpty := func(branches []PropertySpec) bool {
		for _, br := range branches {
			if allowsEmptyRequiredString(br) {
				return true
			}
		}
		return false
	}
	if len(prop.AnyOf) > 0 && groupAllowsEmpty(prop.AnyOf) {
		ok := true
		for _, grp := range prop.extraAnyOf {
			if !groupAllowsEmpty(grp) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	if len(prop.OneOf) > 0 && groupAllowsEmpty(prop.OneOf) {
		ok := true
		for _, grp := range prop.extraOneOf {
			if !groupAllowsEmpty(grp) {
				ok = false
				break
			}
		}
		if ok {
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
	fields, err := DecodeNormalizedFields(payloadJSON)
	if err != nil {
		return nil, err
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
		if !exists {
			continue
		}
		if val == nil {
			return nil, fmt.Errorf("field %q cannot be null", name)
		}
		if err := validateFieldValue(name, prop, val); err != nil {
			return nil, err
		}
	}

	return fields, nil
}

// The schema itself must be portable to JavaScript. Payload integers can
// span the full signed 64-bit range and are handed to CEL as int64.
func normalizeNumbers(v any, schema bool) (any, error) {
	switch x := v.(type) {
	case json.Number:
		i, f, integer, ok := asCanonicalNumber(x)
		if !ok {
			return nil, errors.New("number would lose precision in the blueprint payload")
		}
		if !integer {
			return f, nil
		}
		const safe = 1<<53 - 1
		if schema && (i > safe || i < -safe) {
			return nil, errors.New("schema integer outside the JavaScript safe integer range")
		}
		return i, nil
	case map[string]any:
		for key, item := range x {
			parsed, err := normalizeNumbers(item, schema)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			x[key] = parsed
		}
	case []any:
		for i, item := range x {
			parsed, err := normalizeNumbers(item, schema)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			x[i] = parsed
		}
	}
	return v, nil
}

func asCanonicalNumber(v any) (int64, float64, bool, bool) {
	switch tv := v.(type) {
	case json.Number:
		if i, err := tv.Int64(); err == nil {
			return i, float64(i), true, true
		}
		f, err := tv.Float64()
		if err != nil {
			return 0, 0, false, false
		}
		// JSON integers may use decimal or exponent notation. Check the
		// original token when conversion to float could have rounded it.
		if math.Trunc(f) != f {
			return 0, f, false, true
		}
		if f == 0 {
			end := strings.IndexAny(tv.String(), "Ee")
			if end < 0 {
				end = len(tv)
			}
			return 0, 0, true, !strings.ContainsAny(tv.String()[:end], "123456789")
		}
		if f >= math.MinInt64 && f <= float64(math.MaxInt64) {
			exact, ok := new(big.Rat).SetString(tv.String())
			if ok && exact.IsInt() && exact.Num().IsInt64() {
				return exact.Num().Int64(), f, true, true
			}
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

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isAllowedRFC3986Byte(b byte) bool {
	if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '-', '.', '_', '~',
		':', '/', '?', '#', '[', ']', '@',
		'!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=':
		return true
	}
	return false
}

// Use a bare mailbox with a dotted domain, as in the SDK form.
var mailboxLocal = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+/=?^_{|}~.\x60-]+$`)
var domainLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func validMailbox(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	if !ok || len(local) > 64 || len(s) > 254 || !mailboxLocal.MatchString(local) || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") || !strings.Contains(domain, ".") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if !domainLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// isValidRFC3986URI validates an RFC 3986 URI with a valid scheme (including opaque URIs
// such as `sid:cfs:fjordbank:payments` and `urn:example:123` without `//host`) while
// rejecting spaces, ASCII control characters, illegal characters, missing schemes, empty
// scheme-specific parts, and malformed percent-encodings (`W18`).
func isValidRFC3986URI(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == '%' {
			if i+2 >= len(s) || !isHexDigit(s[i+1]) || !isHexDigit(s[i+2]) {
				return false
			}
			i += 2
			continue
		}
		if !isAllowedRFC3986Byte(b) {
			return false
		}
	}
	colonIdx := strings.IndexByte(s, ':')
	if colonIdx <= 0 || colonIdx >= len(s)-1 {
		return false
	}
	scheme := s[:colonIdx]
	if !uriSchemeRegex.MatchString(scheme) {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return false
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
	}
	rest := s[colonIdx+1:]
	lowerScheme := strings.ToLower(scheme)
	if lowerScheme == "http" || lowerScheme == "https" {
		return strings.HasPrefix(rest, "//") && !strings.HasPrefix(rest, "///") && u.Hostname() != ""
	}
	if strings.HasPrefix(rest, "//") {
		return u.Host != "" || (lowerScheme == "file" && u.Path != "")
	}
	return u.Opaque != "" || u.Path != "" || u.RawQuery != "" || u.Fragment != ""
}

func isValidHostURL(s string) bool {
	if !isValidRFC3986URI(s) {
		return false
	}
	colonIdx := strings.IndexByte(s, ':')
	if colonIdx <= 0 || !strings.HasPrefix(s[colonIdx+1:], "//") {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Hostname() != ""
}

func isValidHTTPSURL(s string) bool {
	if !isValidRFC3986URI(s) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && strings.EqualFold(u.Scheme, "https") && u.Hostname() != ""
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

func validateAnyOfGroup(name string, branches []PropertySpec, val any) error {
	matched := false
	var firstErr error
	for i, br := range branches {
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
	return nil
}

func validateOneOfGroup(name string, branches []PropertySpec, val any) error {
	matches := 0
	var firstErr error
	for i, br := range branches {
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
		if err := validateAnyOfGroup(name, prop.AnyOf, val); err != nil {
			return err
		}
	}
	for _, grp := range prop.extraAnyOf {
		if len(grp) > 0 {
			if err := validateAnyOfGroup(name, grp, val); err != nil {
				return err
			}
		}
	}
	if len(prop.OneOf) > 0 {
		if err := validateOneOfGroup(name, prop.OneOf, val); err != nil {
			return err
		}
	}
	for _, grp := range prop.extraOneOf {
		if len(grp) > 0 {
			if err := validateOneOfGroup(name, grp, val); err != nil {
				return err
			}
		}
	}

	fieldType := prop.Type
	if fieldType == "" {
		if prop.Const != nil || len(prop.Enum) > 0 || len(prop.AnyOf) > 0 || len(prop.OneOf) > 0 || len(prop.extraAnyOf) > 0 || len(prop.extraOneOf) > 0 {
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
			if !validMailbox(s) {
				return fmt.Errorf("field %q must be a valid email address", name)
			}
		case "uri":
			if !isValidRFC3986URI(s) {
				return fmt.Errorf("field %q must be a valid URI", name)
			}
		case "url":
			if !isValidHostURL(s) {
				return fmt.Errorf("field %q must be a valid URL", name)
			}
		case "https-url":
			if !isValidHTTPSURL(s) {
				return fmt.Errorf("field %q must be a valid HTTPS URL", name)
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
		_, num, integer, ok := asCanonicalNumber(val)
		if !ok || !integer {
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
				if itemSpec.Type == "" && itemSpec.Const == nil && len(itemSpec.Enum) == 0 && len(itemSpec.AnyOf) == 0 && len(itemSpec.OneOf) == 0 && len(itemSpec.extraAnyOf) == 0 && len(itemSpec.extraOneOf) == 0 {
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
