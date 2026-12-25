package blueprint

import (
	"encoding/json"
	"fmt"
	"strings"
)

// The struct decoder checks types and allowed keywords for each kind of
// schema. Check presence before decoding: encoding/json folds key case
// and turns null into an absent constraint or a zero-valued branch.
func decodeSchemaInput(raw string, out *rawObjectSchemaSpec) error {
	var node any
	if err := decodeJSONWithNumbers(raw, &node); err != nil {
		return err
	}
	if err := checkSchemaNode("schema", node, 0); err != nil {
		return err
	}
	// The typed decoder expects ordinary decimal notation for integer
	// keywords. A bound written as 2.0 or 2e0 means the same thing as 2.
	if _, err := normalizeNumbers(node, true); err != nil {
		return err
	}
	normalized, err := json.Marshal(node)
	if err != nil {
		return err
	}
	return decodeSchemaNode(normalized, out)
}

func checkSchemaNode(path string, node any, depth int) error {
	if depth > maxSchemaRefDepth+1 {
		return fmt.Errorf("%s exceeds schema nesting limit", path)
	}
	obj, ok := node.(map[string]any)
	if !ok {
		return fmt.Errorf("%s must be a schema object", path)
	}
	for key, v := range obj {
		name := path + "." + key
		if v == nil && key != "default" {
			return fmt.Errorf("%s cannot be null", name)
		}
		switch key {
		case "properties", "$defs", "definitions":
			members, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("%s must be an object", name)
			}
			for k, item := range members {
				if key == "properties" && strings.TrimSpace(k) == "" {
					return fmt.Errorf("%s contains a blank field name", name)
				}
				if err := checkSchemaNode(name+"."+k, item, depth+1); err != nil {
					return err
				}
			}
		case "items":
			if err := checkSchemaNode(name, v, depth+1); err != nil {
				return err
			}
		case "allOf", "anyOf", "oneOf", "enum":
			list, ok := v.([]any)
			if !ok || len(list) == 0 {
				return fmt.Errorf("%s must be a nonempty array", name)
			}
			for i, item := range list {
				if key == "enum" {
					switch item.(type) {
					case bool, string, json.Number:
					default:
						return fmt.Errorf("%s[%d] must be a scalar", name, i)
					}
				} else if err := checkSchemaNode(fmt.Sprintf("%s[%d]", name, i), item, depth+1); err != nil {
					return err
				}
			}
		case "type", "$ref":
			if text, ok := v.(string); !ok || strings.TrimSpace(text) == "" {
				return fmt.Errorf("%s must be a nonempty string", name)
			}
		case "required", "patterns":
			entries, ok := v.([]any)
			if !ok {
				return fmt.Errorf("%s must be an array of strings", name)
			}
			seen := map[string]bool{}
			for _, entry := range entries {
				value, ok := entry.(string)
				if !ok || (key == "required" && (strings.TrimSpace(value) == "" || seen[value])) {
					return fmt.Errorf("%s contains an invalid or duplicate entry", name)
				}
				seen[value] = true
			}
		case "$schema", "$comment", "$id", "title", "description", "default", "examples", "additionalProperties",
			"pattern", "format", "minLength", "maxLength", "minItems", "maxItems", "uniqueItems", "const",
			"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum":
		default:
			return fmt.Errorf("%s: unknown field %q", path, key)
		}
	}
	return nil
}
