package blueprint

import (
	"fmt"
	"math"
	"regexp"
	"strings"
)

func maxBound[T int | float64](a, b *T) *T {
	if a == nil || b != nil && *b > *a {
		return b
	}
	return a
}

func minBound[T int | float64](a, b *T) *T {
	if a == nil || b != nil && *b < *a {
		return b
	}
	return a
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
	for _, branches := range br.unions {
		compatible := false
		for _, sub := range branches {
			if propertyBranchCompatibleWithType(sub, targetType) {
				compatible = true
				break
			}
		}
		if !compatible {
			return false
		}
	}
	_, err := conjoinTypes("", br.impliedType(), targetType)
	return err == nil
}

func (p PropertySpec) stringConstraints() bool {
	return p.MinLength != nil || p.MaxLength != nil || p.Pattern != "" || len(p.Patterns) > 0 || p.Format != ""
}
func (p PropertySpec) numberConstraints() bool {
	return p.Minimum != nil || p.Maximum != nil || p.ExclusiveMinimum != nil || p.ExclusiveMaximum != nil
}
func (p PropertySpec) arrayConstraints() bool {
	return p.Items != nil || p.MinItems != nil || p.MaxItems != nil || p.UniqueItems
}

func (p PropertySpec) impliedType() string {
	switch {
	case p.stringConstraints():
		return "string"
	case p.numberConstraints():
		return "number"
	case p.arrayConstraints():
		return "array"
	}
	return ""
}

func (p PropertySpec) valueType() string {
	if p.Type != "" {
		return p.Type
	}
	if t := p.impliedType(); t != "" {
		return t
	}
	if p.Const != nil || len(p.Enum) > 0 || len(p.AnyOf) > 0 || len(p.OneOf) > 0 {
		return ""
	}
	return "string"
}

func extractPureLiteralUnion(branches []PropertySpec, isOneOf bool) ([]any, bool) {
	if len(branches) == 0 {
		return nil, false
	}
	var collected []any
	for _, br := range branches {
		if br.impliedType() != "" || len(br.AllOf) > 0 {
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

// Each group must match independently. A second oneOf cannot be appended
// to the first one because that changes the number of permitted matches.
func (p PropertySpec) unions(yield func(string, []PropertySpec) bool) {
	visit := func(part PropertySpec) bool {
		return (len(part.AnyOf) == 0 || yield("anyOf", part.AnyOf)) &&
			(len(part.OneOf) == 0 || yield("oneOf", part.OneOf))
	}
	if !visit(p) {
		return
	}
	for _, part := range p.AllOf {
		if !visit(part) {
			return
		}
	}
}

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

	out.MinLength = maxBound(target.MinLength, sibling.MinLength)
	out.MaxLength = minBound(target.MaxLength, sibling.MaxLength)
	out.Minimum = maxBound(target.Minimum, sibling.Minimum)
	out.Maximum = minBound(target.Maximum, sibling.Maximum)
	out.ExclusiveMinimum = maxBound(target.ExclusiveMinimum, sibling.ExclusiveMinimum)
	out.ExclusiveMaximum = minBound(target.ExclusiveMaximum, sibling.ExclusiveMaximum)
	out.MinItems = maxBound(target.MinItems, sibling.MinItems)
	out.MaxItems = minBound(target.MaxItems, sibling.MaxItems)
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
		out.Items = target.Items
	} else {
		out.Items = sibling.Items
	}

	// Collect literal constraints (`const`, `enum`, pure-literal `anyOf`/`oneOf`) separately from
	// non-literal union constraints so every union/enum/const is intersected via logical AND.
	var literalSets [][]any
	hasConst := target.Const != nil || sibling.Const != nil
	for _, side := range []PropertySpec{target, sibling} {
		if side.Const != nil {
			literalSets = append(literalSets, []any{side.Const})
		}
		if len(side.Enum) > 0 {
			literalSets = append(literalSets, side.Enum)
		}
		for kind, branches := range side.unions {
			if lits, ok := extractPureLiteralUnion(branches, kind == "oneOf"); ok {
				literalSets = append(literalSets, lits)
				continue
			}
			if kind == "anyOf" {
				if len(out.AnyOf) == 0 {
					out.AnyOf = branches
				} else {
					out.AllOf = append(out.AllOf, PropertySpec{AnyOf: branches})
				}
			} else {
				if len(out.OneOf) == 0 {
					out.OneOf = branches
				} else {
					out.AllOf = append(out.AllOf, PropertySpec{OneOf: branches})
				}
			}
		}
	}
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
			return PropertySpec{}, fmt.Errorf("field %q has no values in common between literal constraints", name)
		}
		if len(inter) == 1 && hasConst {
			out.Const = inter[0]
		} else {
			out.Enum = inter
		}
	}

	if err := validatePropertyDefinition(name, out); err != nil {
		return PropertySpec{}, err
	}
	return out, nil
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
	if prop.Type == "integer" {
		for _, n := range []*float64{prop.Minimum, prop.Maximum, prop.ExclusiveMinimum, prop.ExclusiveMaximum} {
			if n != nil && math.Trunc(*n) != *n {
				return fmt.Errorf("field %q requires integer bounds", name)
			}
		}
		if prop.ExclusiveMinimum != nil && prop.ExclusiveMaximum != nil && *prop.ExclusiveMaximum-*prop.ExclusiveMinimum <= 1 {
			return fmt.Errorf("field %q has no integers inside its exclusive bounds", name)
		}
	}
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
	t := prop.valueType()
	if (prop.stringConstraints() && t != "string") || (prop.numberConstraints() && t != "integer" && t != "number") || (prop.arrayConstraints() && t != "array") {
		return fmt.Errorf("field %q uses constraints incompatible with its type %q", name, t)
	}
	switch prop.Format {
	case "", "uri", "url", "https-url", "email", "uuid", "date":
	default:
		return fmt.Errorf("field %q uses unsupported format %q", name, prop.Format)
	}
	for kind, branches := range prop.unions {
		accepts := t == ""
		for i, br := range branches {
			if err := validatePropertyDefinition(fmt.Sprintf("%s.%s[%d]", name, kind, i), br); err != nil {
				return err
			}
			if propertyBranchCompatibleWithType(br, t) {
				accepts = true
			}
		}
		if !accepts {
			return fmt.Errorf("field %q %s branches conflict with type %q", name, kind, t)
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

	switch t {
	case "":
	case "string", "integer", "number", "boolean":
	case "array":
		if prop.MinItems != nil && prop.MaxItems != nil && *prop.MinItems > *prop.MaxItems {
			return fmt.Errorf("field %q minItems > maxItems", name)
		}
		if prop.Items != nil {
			if prop.Items.valueType() == "array" {
				return fmt.Errorf("field %q array items cannot be nested arrays", name)
			}
			if err := validatePropertyDefinition(name+".items", *prop.Items); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("field %q uses unsupported JSON-Schema type %q", name, prop.Type)
	}
	if prop.Const != nil {
		if err := validateFieldValue(name, prop, prop.Const); err != nil {
			return fmt.Errorf("field %q const violates its constraints: %w", name, err)
		}
	}
	if len(prop.Enum) > 0 {
		for _, v := range prop.Enum {
			if err := validateFieldValue(name, prop, v); err == nil {
				return nil
			}
		}
		return fmt.Errorf("field %q has no valid enum choices", name)
	}
	return nil
}
