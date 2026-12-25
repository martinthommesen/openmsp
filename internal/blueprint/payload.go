package blueprint

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	uuidRegex      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	uriSchemeRegex = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*$`)
)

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
	found := false
	for _, branches := range prop.unions {
		if !groupAllowsEmpty(branches) {
			return false
		}
		found = true
	}
	return found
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
// scheme-specific parts, and malformed percent-encodings.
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
	for kind, branches := range prop.unions {
		check := validateAnyOfGroup
		if kind == "oneOf" {
			check = validateOneOfGroup
		}
		if err := check(name, branches, val); err != nil {
			return err
		}
	}
	switch fieldType := prop.valueType(); fieldType {
	case "":
		return nil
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
				if iErr := validateFieldValue(fmt.Sprintf("%s[%d]", name, idx), *prop.Items, item); iErr != nil {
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
