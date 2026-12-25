package blueprint

import (
	"errors"
	"fmt"
	"strings"

	"github.com/martinthommesen/openmsp/internal/audit"
)

// MergeLayer2Schema resolves each document in its own definition scope.
// Tenant rules may add fields and narrow existing ones. An explicit attempt
// to loosen a limit is an editing error even when intersection would mask it.
func MergeLayer2Schema(schemaJSON, overrideJSON string) (ObjectSchemaSpec, error) {
	base, err := ParseAndValidateSchemaSpec(schemaJSON)
	if err != nil {
		return ObjectSchemaSpec{}, err
	}
	raw := strings.TrimSpace(overrideJSON)
	if raw == "" || raw == "{}" {
		return base, nil
	}
	patch, err := ParseAndValidateSchemaSpec(raw)
	if err != nil {
		return ObjectSchemaSpec{}, fmt.Errorf("tenant override: %w", err)
	}
	if base.AdditionalProperties != nil && !*base.AdditionalProperties && patch.AdditionalProperties != nil && *patch.AdditionalProperties {
		return ObjectSchemaSpec{}, errors.New("tenant override cannot enable additionalProperties")
	}
	for field, prop := range patch.Properties {
		if prior, ok := base.Properties[field]; ok {
			if err := checkNarrowing(field, prior, prop); err != nil {
				return ObjectSchemaSpec{}, err
			}
		}
	}
	merged, err := mergeFields(base, patch)
	if err != nil {
		return ObjectSchemaSpec{}, err
	}
	for _, name := range patch.Required {
		if _, ok := merged.Properties[name]; !ok {
			return ObjectSchemaSpec{}, fmt.Errorf("tenant override requires unknown field %q", name)
		}
	}
	return merged, nil
}

func lower[T int | float64](requested, prior *T) bool {
	return requested != nil && prior != nil && *requested < *prior
}

func widensLowerBound(base, patch PropertySpec) bool {
	return lower(patch.Minimum, base.Minimum) ||
		lower(patch.ExclusiveMinimum, base.Minimum) ||
		lower(patch.ExclusiveMinimum, base.ExclusiveMinimum) ||
		(patch.Minimum != nil && base.ExclusiveMinimum != nil && *patch.Minimum <= *base.ExclusiveMinimum)
}
func widensUpperBound(base, patch PropertySpec) bool {
	return lower(base.Maximum, patch.Maximum) ||
		lower(base.Maximum, patch.ExclusiveMaximum) ||
		lower(base.ExclusiveMaximum, patch.ExclusiveMaximum) ||
		(patch.Maximum != nil && base.ExclusiveMaximum != nil && *patch.Maximum >= *base.ExclusiveMaximum)
}

func checkNarrowing(name string, base, patch PropertySpec) error {
	if base.Type == "integer" && patch.Type == "number" {
		return fmt.Errorf("field %q must remain an integer", name)
	}
	if patch.Format != "" {
		if f, err := conjoinFormats(name, base.Format, patch.Format); err != nil || f != patch.Format {
			return fmt.Errorf("field %q cannot change format from %q to %q", name, base.Format, patch.Format)
		}
	}
	if widensLowerBound(base, patch) || widensUpperBound(base, patch) ||
		lower(patch.MinLength, base.MinLength) || lower(base.MaxLength, patch.MaxLength) ||
		lower(patch.MinItems, base.MinItems) || lower(base.MaxItems, patch.MaxItems) {
		return fmt.Errorf("field %q cannot widen the published bounds", name)
	}
	for _, value := range patch.Enum {
		if err := validateFieldValue(name, base, value); err != nil {
			return fmt.Errorf("override choice %v: %w", value, err)
		}
	}
	if base.Items != nil && patch.Items != nil {
		return checkNarrowing(name+".items", *base.Items, *patch.Items)
	}
	return nil
}

// MergeLayer2SchemaJSON produces the same field rules the kernel checks when
// it processes the base and override separately for a pinned order.
func MergeLayer2SchemaJSON(schemaJSON, overrideJSON string) (string, error) {
	merged, err := MergeLayer2Schema(schemaJSON, overrideJSON)
	if err != nil {
		return "", err
	}
	if raw := strings.TrimSpace(overrideJSON); raw == "" || raw == "{}" {
		return schemaJSON, nil
	}
	merged.Type = "object"
	// Count actual JSON bytes, without HTML escaping field descriptions.
	raw, _, err := audit.CanonicalizeJCS(merged)
	if err != nil {
		return "", err
	}
	if len(raw) > MaxBlueprintSchemaBytes {
		return "", fmt.Errorf("effective schema exceeds %d bytes", MaxBlueprintSchemaBytes)
	}
	return string(raw), nil
}
