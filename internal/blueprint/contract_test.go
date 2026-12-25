package blueprint

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The SDK runs the same examples. Check the normalized payload too. Dropping
// a field here changes the values seen by CEL and by provisioning workflows.
func TestSchemaContract(t *testing.T) {
	data, err := os.ReadFile("testdata/schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		ID                             string
		Schema, Override               json.RawMessage
		ExpectSchemaError              bool
		ValidPayloads, InvalidPayloads []json.RawMessage
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			schema, patch := string(c.Schema), string(c.Override)
			if _, err := MergeLayer2Schema(schema, patch); (err != nil) != c.ExpectSchemaError {
				t.Fatalf("schema error=%v, expected error=%v", err, c.ExpectSchemaError)
			}
			if c.ExpectSchemaError {
				return
			}
			check := func(t *testing.T, base, override string) {
				t.Helper()
				for _, payload := range c.ValidPayloads {
					got, err := ValidatePayloadAgainstBlueprint(base, override, string(payload))
					if err != nil {
						t.Errorf("payload %s: %v", payload, err)
						continue
					}
					want, err := DecodeNormalizedFields(string(payload))
					if err != nil || !reflect.DeepEqual(got, want) {
						t.Errorf("payload %s became %v, expected %v (%v)", payload, got, want, err)
					}
				}
				for _, payload := range c.InvalidPayloads {
					if _, err := ValidatePayloadAgainstBlueprint(base, override, string(payload)); err == nil {
						t.Errorf("accepted %s", payload)
					}
				}
			}
			check(t, schema, patch)
			if patch != "" {
				t.Run("effective-catalog", func(t *testing.T) {
					preview, err := MergeLayer2SchemaJSON(schema, patch)
					if err != nil {
						t.Fatal(err)
					}
					check(t, preview, "")
				})
			}
		})
	}
}

func TestBlueprintNumericPrecision(t *testing.T) {
	const schema = `{"type":"object","properties":{"ids":{"type":"array","items":{"type":"integer"},"uniqueItems":true}}}`
	got, err := ValidatePayloadAgainstBlueprint(schema, "", `{"ids":[9.007199254740993e15,9007199254740992,-9223372036854775808,9223372036854775807.0]}`)
	want := []any{int64(9007199254740993), int64(9007199254740992), int64(-9223372036854775808), int64(9223372036854775807)}
	if err != nil || !reflect.DeepEqual(got["ids"], want) {
		t.Fatalf("IDs became %v (%v)", got, err)
	}
	for _, v := range []string{"9223372036854775808", "-9223372036854775809", "1e400", "1e-400", "1.00000000000000001"} {
		if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"ids":[`+v+`]}`); err == nil {
			t.Errorf("accepted %s", v)
		}
		if _, err := DecodeNormalizedFields(`{"extra":[{"id":` + v + `}]}`); err == nil {
			t.Errorf("normalized %s", v)
		}
	}
}

func TestEffectiveSchemaLimits(t *testing.T) {
	t.Run("integer constraints written as decimals", func(t *testing.T) {
		const base = `{"properties":{"label":{"type":"string","minLength":1.0,"maxLength":4e0}}}`
		if _, err := ValidatePayloadAgainstBlueprint(base, "", `{"label":"name"}`); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidatePayloadAgainstBlueprint(base, "", `{"label":"names"}`); err == nil {
			t.Fatal("allowed five characters")
		}
	})
	t.Run("expanded local definitions", func(t *testing.T) {
		base := `{"$defs":{"plan":{"type":"string","description":"` + strings.Repeat("p", 33000) + `"}},"properties":{"a":{"$ref":"#/$defs/plan"},"b":{"$ref":"#/$defs/plan"}}}`
		if _, err := ParseAndValidateSchemaSpec(base); err != nil {
			t.Fatal(err)
		}
		if _, err := MergeLayer2SchemaJSON(base, `{"required":["a"]}`); err == nil || !strings.Contains(err.Error(), "bytes") {
			t.Fatalf("oversized effective offering: %v", err)
		}
	})
}

func TestEffectiveSchemaRetainsAnnotationsWithinByteLimit(t *testing.T) {
	const patch = `{"required":["plan"],"properties":{"plan":{"title":"","description":"","examples":[],"default":null}}}`
	help := strings.Repeat("A & B < C > D\u2028", 3000)
	base := `{"$defs":{"Record":{"title":"Provider","properties":{"plan":{"title":"Plan","description":"` + help + `","$comment":"Public plan","default":"basic","examples":["basic"]}}}},"$ref":"#/$defs/Record","title":"Choose a plan"}`
	preview, err := MergeLayer2SchemaJSON(base, patch)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := ParseAndValidateSchemaSpec(preview)
	if err != nil {
		t.Fatal(err)
	}
	plan := spec.Properties["plan"]
	if spec.Title != "Choose a plan" || plan.Title != "Plan" || plan.Comment != "Public plan" || plan.Description != help || plan.Default != "basic" || !reflect.DeepEqual(plan.Examples, []any{"basic"}) {
		t.Fatal("lost annotation in tenant preview")
	}
}
