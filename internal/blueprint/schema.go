package blueprint

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	MaxBlueprintSchemaBytes  = 64 * 1024
	MaxBlueprintPayloadBytes = 64 * 1024
	MaxRegexPatternBytes     = 512
	maxSchemaRefDepth        = 16
)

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
	// Normalization folds allOf into the primary constraints, retaining
	// any additional independent union groups under the same wire keyword.
	AllOf []PropertySpec `json:"allOf,omitempty"`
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
	Default              any                     `json:"default,omitempty"`
	Examples             []any                   `json:"examples,omitempty"`
}

// Keep definitions raw until we know whether each name denotes an
// object (including named Effect schemas) or a field constraint.
type rawObjectSchemaSpec struct {
	ObjectSchemaSpec
	Defs        map[string]json.RawMessage `json:"$defs,omitempty"`
	Definitions map[string]json.RawMessage `json:"definitions,omitempty"`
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

// Call only after parsing a complete JSON value. These bytes are always
// produced by json.Marshal or extracted from a checked parent document.
func decodeSchemaNode(raw []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	return dec.Decode(target)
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
			if err := decodeSchemaNode(rawMsg, &obj); err != nil {
				return nil, nil, fmt.Errorf("parse $defs.%s object schema: %w", name, err)
			}
			objDefs[name] = obj
		} else {
			var prop PropertySpec
			if err := decodeSchemaNode(rawMsg, &prop); err != nil {
				return nil, nil, fmt.Errorf("parse $defs.%s property schema: %w", name, err)
			}
			propDefs[name] = prop
		}
	}
	return objDefs, propDefs, nil
}

func resolvePropertySpecRefs(name string, defs map[string]PropertySpec, objDefNames map[string]bool, prop PropertySpec, visited map[string]bool, depth int) (PropertySpec, error) {
	if depth > maxSchemaRefDepth {
		return PropertySpec{}, fmt.Errorf("field %q exceeds maximum $ref/union nesting depth (%d)", name, maxSchemaRefDepth)
	}
	cur := prop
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

	resolveBranches := func(kind string, branches []PropertySpec) ([]PropertySpec, error) {
		if len(branches) == 0 {
			return nil, nil
		}
		resolved := make([]PropertySpec, len(branches))
		for i, br := range branches {
			part, err := resolvePropertySpecRefs(fmt.Sprintf("%s.%s[%d]", name, kind, i), defs, objDefNames, br, visited, depth+1)
			if err != nil {
				return nil, err
			}
			resolved[i] = part
		}
		return resolved, nil
	}
	var err error
	cur.AnyOf, err = resolveBranches("anyOf", prop.AnyOf)
	if err != nil {
		return PropertySpec{}, err
	}
	cur.OneOf, err = resolveBranches("oneOf", prop.OneOf)
	if err != nil {
		return PropertySpec{}, err
	}
	if cur.Items != nil {
		rItem, iErr := resolvePropertySpecRefs(name+".items", defs, objDefNames, *cur.Items, visited, depth+1)
		if iErr != nil {
			return PropertySpec{}, iErr
		}
		cur.Items = &rItem
	}
	cur.AllOf = nil
	parts, err := resolveBranches("allOf", prop.AllOf)
	if err != nil {
		return PropertySpec{}, err
	}
	for _, part := range parts {
		cur, err = conjoinPropertySpecs(name, cur, part)
		if err != nil {
			return PropertySpec{}, err
		}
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

	own := raw.ObjectSchemaSpec
	own.Properties = ownProps
	own.Required = append([]string(nil), raw.Required...)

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
	return mergeFields(merged, own)
}

func mergeFields(merged, own ObjectSchemaSpec) (ObjectSchemaSpec, error) {
	// A closed property set cannot be opened by a second schema.
	if (merged.AdditionalProperties != nil && !*merged.AdditionalProperties) ||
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
	var rawSpec rawObjectSchemaSpec
	if err := decodeSchemaInput(trimmed, &rawSpec); err != nil {
		return ObjectSchemaSpec{}, fmt.Errorf("parse blueprint json_schema: %w", err)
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

	for defName, defProp := range propDefs {
		resolvedDef, rErr := resolvePropertySpecRefs("$defs."+defName, propDefs, objDefNames, defProp, nil, 0)
		if rErr != nil {
			return ObjectSchemaSpec{}, rErr
		}
		if err := validatePropertyDefinition("$defs."+defName, resolvedDef); err != nil {
			return ObjectSchemaSpec{}, err
		}
	}
	for defName, objDef := range objDefs {
		if _, rErr := resolveRootObjectSpec(objDef, objDefs, propDefs, objDefNames, map[string]bool{"#/$defs/" + defName: true, "#/definitions/" + defName: true}, 0); rErr != nil {
			return ObjectSchemaSpec{}, fmt.Errorf("$defs.%s: %w", defName, rErr)
		}
	}

	return resolveRootObjectSpec(rawSpec, objDefs, propDefs, objDefNames, nil, 0)
}
