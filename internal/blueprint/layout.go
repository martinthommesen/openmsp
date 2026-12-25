package blueprint

import (
	"errors"
	"fmt"
	"strings"

	"github.com/martinthommesen/openmsp/internal/audit"
)

// CanonicalUIFormLayoutJCS checks the complete form against the resolved
// schema. Omission and PostgreSQL's empty JSONB object have the same hash.
func CanonicalUIFormLayoutJCS(schemaJSON, rawLayout string) (string, error) {
	schema, err := ParseAndValidateSchemaSpec(schemaJSON)
	if err != nil {
		return "", fmt.Errorf("json_schema validation failed: %w", err)
	}
	// A standalone payload may contain arbitrary extension fields. An order
	// form must have a control for every value it requires the user to supply.
	for _, name := range schema.Required {
		if _, ok := schema.Properties[name]; !ok {
			return "", fmt.Errorf("form requires unknown field %q", name)
		}
	}
	raw := strings.TrimSpace(rawLayout)
	if raw == "" {
		return "", nil
	}
	if len(raw) > MaxBlueprintSchemaBytes {
		return "", fmt.Errorf("ui_form_layout_json exceeds %d bytes", MaxBlueprintSchemaBytes)
	}
	var layout map[string]any
	if err := decodeJSONWithNumbers(raw, &layout); err != nil {
		return "", fmt.Errorf("invalid ui_form_layout_json: %w", err)
	}
	if layout == nil {
		return "", errors.New("ui_form_layout must be an object")
	}
	if len(layout) == 0 {
		return "", nil
	}
	for key := range layout {
		if key != "sections" {
			return "", fmt.Errorf("unknown ui_form_layout key %q", key)
		}
	}
	sections, ok := layout["sections"].([]any)
	if !ok {
		return "", errors.New("ui_form_layout.sections must be an array")
	}
	used := make(map[string]bool)
	for index, section := range sections {
		if err := checkSection(schema, used, section); err != nil {
			return "", fmt.Errorf("ui_form_layout.sections[%d]: %w", index, err)
		}
	}
	jcs, _, err := audit.CanonicalizeJCS(layout)
	return string(jcs), err
}

func checkSection(schema ObjectSchemaSpec, used map[string]bool, raw any) error {
	section, ok := raw.(map[string]any)
	if !ok {
		return errors.New("section must be an object")
	}
	for key := range section {
		switch key {
		case "title", "fields":
		case "description":
			if _, ok := section[key].(string); !ok {
				return errors.New("description must be a string")
			}
		default:
			return fmt.Errorf("unknown section key %q", key)
		}
	}
	title, _ := section["title"].(string)
	if strings.TrimSpace(title) == "" {
		return errors.New("title must be a nonempty string")
	}
	fields, ok := section["fields"].([]any)
	if !ok || len(fields) == 0 {
		return errors.New("fields must be a nonempty array")
	}
	for index, field := range fields {
		name, ok := field.(string)
		if !ok || strings.TrimSpace(name) == "" {
			return fmt.Errorf("fields[%d] must be a nonempty field name", index)
		}
		if _, exists := schema.Properties[name]; !exists {
			return fmt.Errorf("unknown field %q", name)
		}
		if used[name] {
			return fmt.Errorf("field %q appears more than once", name)
		}
		used[name] = true
	}
	return nil
}
