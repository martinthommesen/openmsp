package blueprint

import "testing"

func TestValidatePayloadAgainstBlueprintAndLayer2Merge(t *testing.T) {
	baseSchema := `{
		"type": "object",
		"additionalProperties": false,
		"required": ["namespace_name", "environment", "cpu_quota_cores"],
		"properties": {
			"namespace_name": {
				"type": "string",
				"minLength": 3,
				"maxLength": 63,
				"pattern": "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"
			},
			"environment": {
				"type": "string",
				"enum": ["dev", "staging", "prod"]
			},
			"cpu_quota_cores": {
				"type": "integer",
				"minimum": 1,
				"maximum": 64
			},
			"enable_service_mesh": {
				"type": "boolean"
			},
			"compliance_tags": {
				"type": "array",
				"minItems": 1,
				"uniqueItems": true,
				"items": {
					"type": "string",
					"enum": ["pci-dss", "nis2", "gdpr", "internal"]
				}
			}
		}
	}`

	layer2Override := `{
		"type": "object",
		"required": ["cost_center"],
		"properties": {
			"cost_center": {
				"type": "string",
				"pattern": "^CC-[0-9]{4}$"
			}
		}
	}`

	validPayload := `{
		"namespace_name": "payments-staging-v3",
		"environment": "staging",
		"cpu_quota_cores": 8,
		"enable_service_mesh": true,
		"compliance_tags": ["nis2", "gdpr"],
		"cost_center": "CC-4102"
	}`

	fields, err := ValidatePayloadAgainstBlueprint(baseSchema, layer2Override, validPayload)
	if err != nil {
		t.Fatalf("expected valid merged Blueprint payload to pass, got %v", err)
	}
	if fields["cost_center"] != "CC-4102" || fields["cpu_quota_cores"] != int64(8) {
		t.Fatalf("unexpected decoded fields: %+v", fields)
	}

	invalidCases := []struct {
		name    string
		payload string
	}{
		{"missing_layer2_required", `{"namespace_name":"ok-ns","environment":"dev","cpu_quota_cores":4}`},
		{"empty_required_string", `{"namespace_name":"","environment":"dev","cpu_quota_cores":4,"cost_center":"CC-1000"}`},
		{"bad_regex", `{"namespace_name":"INVALID_UPPERCASE","environment":"dev","cpu_quota_cores":4,"cost_center":"CC-1000"}`},
		{"bad_enum", `{"namespace_name":"ok-ns","environment":"qa-unknown","cpu_quota_cores":4,"cost_center":"CC-1000"}`},
		{"out_of_range_int", `{"namespace_name":"ok-ns","environment":"dev","cpu_quota_cores":128,"cost_center":"CC-1000"}`},
		{"non_integer_float", `{"namespace_name":"ok-ns","environment":"dev","cpu_quota_cores":4.5,"cost_center":"CC-1000"}`},
		{"unknown_additional_prop", `{"namespace_name":"ok-ns","environment":"dev","cpu_quota_cores":4,"cost_center":"CC-1000","rogue":true}`},
		{"duplicate_array_items", `{"namespace_name":"ok-ns","environment":"dev","cpu_quota_cores":4,"cost_center":"CC-1000","compliance_tags":["nis2","nis2"]}`},
	}
	for _, tc := range invalidCases {
		if _, err := ValidatePayloadAgainstBlueprint(baseSchema, layer2Override, tc.payload); err == nil {
			t.Fatalf("expected case %s to fail schema validation", tc.name)
		}
	}

	eval, err := NewEvaluator()
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}
	prio, err := eval.EvalPriorityCalc(`fields["environment"] == "prod" ? 1 : 3`, EvalContext{
		Fields: fields,
	})
	if err != nil || prio != 3 {
		t.Fatalf("unexpected EvalPriorityCalc result: prio=%d err=%v", prio, err)
	}

	// Monotonic Layer-2 narrowing on existing Layer-1 field (`cpu_quota_cores` max 64 -> 16)
	narrowOverride := `{"properties":{"cpu_quota_cores":{"type":"integer","minimum":2,"maximum":16}}}`
	if _, err := ValidatePayloadAgainstBlueprint(baseSchema, narrowOverride, `{"namespace_name":"ok-ns","environment":"dev","cpu_quota_cores":32}`); err == nil {
		t.Fatal("expected cpu_quota_cores=32 to be rejected by Layer-2 narrowed maximum=16")
	}
	// Layer-2 cannot widen Layer-1 ceiling (`maximum: 64` remains enforced even if Layer-2 asks for 256)
	widenAttempt := `{"properties":{"cpu_quota_cores":{"type":"integer","maximum":256}}}`
	if _, err := ValidatePayloadAgainstBlueprint(baseSchema, widenAttempt, `{"namespace_name":"ok-ns","environment":"dev","cpu_quota_cores":128}`); err == nil {
		t.Fatal("expected Layer-2 widening attempt (maximum=256) to remain capped at Layer-1 maximum=64")
	}
}

func TestHardenedLayer2PatternsItems64BitIntegersAndCELNormalization(t *testing.T) {
	baseSchema := `{
		"type": "object",
		"additionalProperties": false,
		"required": ["slug", "quota_id", "tags"],
		"properties": {
			"slug": {
				"type": "string",
				"pattern": "^[a-z0-9-]+$"
			},
			"quota_id": {
				"type": "integer"
			},
			"tags": {
				"type": "array",
				"uniqueItems": true,
				"items": {
					"type": "string",
					"enum": ["pci-dss", "nis2", "gdpr", "internal"]
				}
			}
		}
	}`

	// 1. Layer-2 cannot widen additionalProperties: false -> true or inject malformed JSON
	if _, err := MergeLayer2Schema(baseSchema, `{"additionalProperties": true}`); err == nil {
		t.Fatal("expected MergeLayer2Schema to reject additionalProperties widening from false to true")
	}
	if _, err := MergeLayer2Schema(baseSchema, `{bad json`); err == nil {
		t.Fatal("expected MergeLayer2Schema to reject malformed Layer-2 JSON")
	}

	// 2. Layer-1 + Layer-2 pattern conjunction AND array.items enum narrowing
	layer2 := `{
		"properties": {
			"slug": {
				"type": "string",
				"pattern": "^fb-"
			},
			"tags": {
				"type": "array",
				"items": {
					"type": "string",
					"enum": ["nis2", "gdpr"]
				}
			}
		}
	}`
	// Matches Layer-2 "^fb-" but violates Layer-1 "^[a-z0-9-]+$" (uppercase) -> MUST fail!
	if _, err := ValidatePayloadAgainstBlueprint(baseSchema, layer2, `{"slug":"fb-UPPER","quota_id":9007199254740993,"tags":["nis2"]}`); err == nil {
		t.Fatal("expected Layer-1 regex pattern to remain enforced alongside Layer-2 pattern")
	}
	// Matches Layer-1 "^[a-z0-9-]+$" but violates Layer-2 "^fb-" -> MUST fail!
	if _, err := ValidatePayloadAgainstBlueprint(baseSchema, layer2, `{"slug":"oslo-app","quota_id":9007199254740993,"tags":["nis2"]}`); err == nil {
		t.Fatal("expected Layer-2 regex pattern to be enforced")
	}
	// Uses Layer-1 tag "internal" excluded by Layer-2 narrowed items.enum -> MUST fail!
	if _, err := ValidatePayloadAgainstBlueprint(baseSchema, layer2, `{"slug":"fb-payments","quota_id":9007199254740993,"tags":["internal"]}`); err == nil {
		t.Fatal("expected Layer-2 narrowed array.items.enum to reject 'internal'")
	}

	// 3. 64-bit integer > 2^53 (9007199254740993) preserves exact int64 precision for CEL evaluation!
	fields, err := ValidatePayloadAgainstBlueprint(baseSchema, layer2, `{"slug":"fb-payments","quota_id":9007199254740993,"tags":["nis2","gdpr"]}`)
	if err != nil {
		t.Fatalf("expected compliant payload with 64-bit int to pass, got %v", err)
	}
	if got, ok := fields["quota_id"].(int64); !ok || got != 9007199254740993 {
		t.Fatalf("expected exact int64(9007199254740993), got %T %v", fields["quota_id"], fields["quota_id"])
	}

	// 4. DecodeNormalizedFields normalizes nested json.Number maps/slices for CEL transition guards
	norm, err := DecodeNormalizedFields(`{"nested":{"count":42,"ratio":0.75},"items":[1,2]}`)
	if err != nil {
		t.Fatalf("DecodeNormalizedFields: %v", err)
	}
	nestedMap, _ := norm["nested"].(map[string]any)
	if nestedMap["count"] != int64(42) {
		t.Fatalf("expected nested int64(42), got %T %v", nestedMap["count"], nestedMap["count"])
	}
}
