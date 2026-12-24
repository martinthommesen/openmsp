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

func TestDraft202012DefsRefConstAnyOfExclusiveBoundsAndUnknownKeywordFailClosed(t *testing.T) {
	effectStyleSchema := `{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"$defs": {
			"PortNumber": {
				"type": "integer",
				"exclusiveMinimum": 0,
				"exclusiveMaximum": 65536
			},
			"EnvironmentTier": {
				"anyOf": [
					{"const": "dev"},
					{"const": "staging"},
					{"const": "prod"}
				]
			}
		},
		"type": "object",
		"additionalProperties": false,
		"required": ["api_version", "port", "env", "routing_mode"],
		"properties": {
			"api_version": {
				"const": "openmsp.dev/v1"
			},
			"port": {
				"$ref": "#/$defs/PortNumber"
			},
			"env": {
				"$ref": "#/$defs/EnvironmentTier"
			},
			"routing_mode": {
				"oneOf": [
					{"type": "string", "pattern": "^http-"},
					{"type": "string", "pattern": "-internal$"}
				]
			}
		}
	}`

	fields, err := ValidatePayloadAgainstBlueprint(
		effectStyleSchema,
		"",
		`{"api_version":"openmsp.dev/v1","port":8443,"env":"staging","routing_mode":"http-public"}`,
	)
	if err != nil {
		t.Fatalf("expected valid Draft 2020-12 $ref/const/anyOf/oneOf payload to pass, got %v", err)
	}
	if fields["port"] != int64(8443) || fields["env"] != "staging" {
		t.Fatalf("unexpected decoded fields: %+v", fields)
	}

	// Exclusive bounds: 0 and 65536 MUST fail!
	if _, err := ValidatePayloadAgainstBlueprint(effectStyleSchema, "", `{"api_version":"openmsp.dev/v1","port":0,"env":"staging","routing_mode":"http-public"}`); err == nil {
		t.Fatal("expected port=0 to fail exclusiveMinimum=0")
	}
	if _, err := ValidatePayloadAgainstBlueprint(effectStyleSchema, "", `{"api_version":"openmsp.dev/v1","port":65536,"env":"staging","routing_mode":"http-public"}`); err == nil {
		t.Fatal("expected port=65536 to fail exclusiveMaximum=65536")
	}
	// const mismatch MUST fail!
	if _, err := ValidatePayloadAgainstBlueprint(effectStyleSchema, "", `{"api_version":"openmsp.dev/v2","port":443,"env":"staging","routing_mode":"http-public"}`); err == nil {
		t.Fatal("expected const mismatch on api_version to fail")
	}
	// oneOf matching BOTH branches ("http-internal") MUST fail!
	if _, err := ValidatePayloadAgainstBlueprint(effectStyleSchema, "", `{"api_version":"openmsp.dev/v1","port":443,"env":"staging","routing_mode":"http-internal"}`); err == nil {
		t.Fatal("expected oneOf to reject value matching 2 branches")
	}

	// Layer-2 narrowing over Layer-1 $ref anyOf union ("dev"|"staging"|"prod" -> enum ["staging","prod"])
	narrowEnvOverride := `{"properties":{"env":{"type":"string","enum":["staging","prod"]}}}`
	if _, err := ValidatePayloadAgainstBlueprint(effectStyleSchema, narrowEnvOverride, `{"api_version":"openmsp.dev/v1","port":443,"env":"dev","routing_mode":"http-public"}`); err == nil {
		t.Fatal("expected Layer-2 narrowed union to reject 'dev'")
	}
	// Layer-2 widening attempt outside Layer-1 union ("qa") MUST be rejected by MergeLayer2Schema!
	if _, err := MergeLayer2Schema(effectStyleSchema, `{"properties":{"env":{"const":"qa"}}}`); err == nil {
		t.Fatal("expected MergeLayer2Schema to reject Layer-2 const outside Layer-1 anyOf literal set")
	}

	// Cyclic $ref MUST fail closed without stack overflow!
	cyclicSchema := `{
		"$defs": {
			"NodeA": {"$ref": "#/$defs/NodeB"},
			"NodeB": {"$ref": "#/$defs/NodeA"}
		},
		"type": "object",
		"properties": {"x": {"$ref": "#/$defs/NodeA"}}
	}`
	if _, err := ParseAndValidateSchemaSpec(cyclicSchema); err == nil {
		t.Fatal("expected cyclic $ref schema to fail ParseAndValidateSchemaSpec")
	}

	// Unknown/unsupported JSON Schema keywords MUST fail closed (DisallowUnknownFields)!
	unknownKeywordSchema := `{"type":"object","patternProperties":{"^x-":{"type":"string"}}}`
	if _, err := ParseAndValidateSchemaSpec(unknownKeywordSchema); err == nil {
		t.Fatal("expected unsupported keyword patternProperties to fail closed")
	}
}

func TestK29RefAndSiblingJointEvaluation(t *testing.T) {
	// Exact review repro (K29): looser sibling maximum: 8 MUST NOT relax referenced Plan maximum: 4!
	looserSiblingSchema := `{"type":"object","$defs":{"Plan":{"type":"integer","maximum":4}},"properties":{"cpu":{"$ref":"#/$defs/Plan","maximum":8}}}`
	if _, err := ValidatePayloadAgainstBlueprint(looserSiblingSchema, "", `{"cpu":6}`); err == nil {
		t.Fatal("expected cpu=6 to fail referenced maximum=4 despite looser sibling maximum=8")
	} else if !containsStr(err.Error(), "must be <= 4") {
		t.Fatalf("expected error containing 'must be <= 4', got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(looserSiblingSchema, "", `{"cpu":4}`); err != nil {
		t.Fatalf("expected cpu=4 to pass, got %v", err)
	}

	// Stricter sibling maximum: 2 MUST tighten referenced Plan maximum: 4
	stricterSiblingSchema := `{"type":"object","$defs":{"Plan":{"type":"integer","maximum":4}},"properties":{"cpu":{"$ref":"#/$defs/Plan","maximum":2}}}`
	if _, err := ValidatePayloadAgainstBlueprint(stricterSiblingSchema, "", `{"cpu":3}`); err == nil {
		t.Fatal("expected cpu=3 to fail stricter sibling maximum=2")
	} else if !containsStr(err.Error(), "must be <= 2") {
		t.Fatalf("expected error containing 'must be <= 2', got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(stricterSiblingSchema, "", `{"cpu":2}`); err != nil {
		t.Fatalf("expected cpu=2 to pass, got %v", err)
	}

	// Looser & stricter minimum + exclusive bounds + type relaxation guard (integer AND number -> integer)
	boundsAndTypeSchema := `{
		"type": "object",
		"$defs": {
			"BaseCores": {"type": "integer", "minimum": 4, "exclusiveMaximum": 9}
		},
		"properties": {
			"cpu": {"$ref": "#/$defs/BaseCores", "type": "number", "minimum": 1, "maximum": 12}
		}
	}`
	if _, err := ValidatePayloadAgainstBlueprint(boundsAndTypeSchema, "", `{"cpu":2}`); err == nil {
		t.Fatal("expected cpu=2 to fail referenced minimum=4")
	}
	if _, err := ValidatePayloadAgainstBlueprint(boundsAndTypeSchema, "", `{"cpu":9}`); err == nil {
		t.Fatal("expected cpu=9 to fail referenced exclusiveMaximum=9")
	}
	if _, err := ValidatePayloadAgainstBlueprint(boundsAndTypeSchema, "", `{"cpu":5.5}`); err == nil {
		t.Fatal("expected cpu=5.5 to fail integer constraint despite sibling type=number")
	}
	if _, err := ValidatePayloadAgainstBlueprint(boundsAndTypeSchema, "", `{"cpu":8}`); err != nil {
		t.Fatalf("expected cpu=8 to pass, got %v", err)
	}

	// Conflicting types between $ref target and sibling MUST fail closed
	conflictingTypeSchema := `{"type":"object","$defs":{"Plan":{"type":"integer","maximum":4}},"properties":{"cpu":{"$ref":"#/$defs/Plan","type":"string"}}}`
	if _, err := ParseAndValidateSchemaSpec(conflictingTypeSchema); err == nil {
		t.Fatal("expected conflicting types between $ref (integer) and sibling (string) to fail")
	}
	if _, err := ValidatePayloadAgainstBlueprint(conflictingTypeSchema, "", `{"cpu":2}`); err == nil {
		t.Fatal("expected validation on conflicting-type schema to fail")
	}

	// Enum intersection between $ref target and sibling
	enumInterSchema := `{
		"type": "object",
		"$defs": {
			"Env": {"type": "string", "enum": ["dev", "staging", "prod"]}
		},
		"properties": {
			"env": {"$ref": "#/$defs/Env", "enum": ["staging", "prod", "qa"]}
		}
	}`
	if _, err := ValidatePayloadAgainstBlueprint(enumInterSchema, "", `{"env":"staging"}`); err != nil {
		t.Fatalf("expected env=staging in intersection to pass, got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(enumInterSchema, "", `{"env":"dev"}`); err == nil {
		t.Fatal("expected env=dev excluded by sibling enum to fail")
	}
	if _, err := ValidatePayloadAgainstBlueprint(enumInterSchema, "", `{"env":"qa"}`); err == nil {
		t.Fatal("expected env=qa excluded by $ref enum to fail")
	}

	// Disjoint enum intersection MUST fail closed
	disjointEnumSchema := `{
		"type": "object",
		"$defs": {
			"Env": {"type": "string", "enum": ["dev", "staging"]}
		},
		"properties": {
			"env": {"$ref": "#/$defs/Env", "enum": ["prod", "qa"]}
		}
	}`
	if _, err := ParseAndValidateSchemaSpec(disjointEnumSchema); err == nil {
		t.Fatal("expected disjoint enum intersection to fail")
	}

	// Nested chained $refs + sibling patterns + sibling anyOf conjunction
	nestedRefSchema := `{
		"type": "object",
		"$defs": {
			"BaseCpu": {"type": "integer", "minimum": 2, "maximum": 4},
			"MidCpu": {"$ref": "#/$defs/BaseCpu", "minimum": 1, "maximum": 8},
			"Slug": {"type": "string", "pattern": "^[a-z0-9-]+$"},
			"PrefixUnion": {"anyOf": [{"type":"string","pattern":"^a"},{"type":"string","pattern":"^b"}]}
		},
		"properties": {
			"cpu": {"$ref": "#/$defs/MidCpu", "maximum": 6},
			"slug": {"$ref": "#/$defs/Slug", "pattern": "^fb-"},
			"code": {"$ref": "#/$defs/PrefixUnion", "anyOf": [{"type":"string","pattern":"1$"},{"type":"string","pattern":"2$"}]}
		}
	}`
	if _, err := ValidatePayloadAgainstBlueprint(nestedRefSchema, "", `{"cpu":3,"slug":"fb-payments","code":"a1"}`); err != nil {
		t.Fatalf("expected valid nested ref payload to pass, got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(nestedRefSchema, "", `{"cpu":5}`); err == nil || !containsStr(err.Error(), "must be <= 4") {
		t.Fatalf("expected nested $ref cpu=5 to fail with must be <= 4, got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(nestedRefSchema, "", `{"cpu":1}`); err == nil || !containsStr(err.Error(), "must be >= 2") {
		t.Fatalf("expected nested $ref cpu=1 to fail with must be >= 2, got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(nestedRefSchema, "", `{"slug":"fb-UPPER"}`); err == nil {
		t.Fatal("expected referenced regex ^[a-z0-9-]+$ to remain enforced alongside sibling ^fb-")
	}
	if _, err := ValidatePayloadAgainstBlueprint(nestedRefSchema, "", `{"slug":"oslo-app"}`); err == nil {
		t.Fatal("expected sibling regex ^fb- to be enforced")
	}
	if _, err := ValidatePayloadAgainstBlueprint(nestedRefSchema, "", `{"code":"a3"}`); err == nil {
		t.Fatal("expected sibling anyOf suffix (1$|2$) to reject a3")
	}
	if _, err := ValidatePayloadAgainstBlueprint(nestedRefSchema, "", `{"code":"c1"}`); err == nil {
		t.Fatal("expected referenced anyOf prefix (^a|^b) to reject c1")
	}
}

func TestK12RootRefNamedSchemasAndLayer2OverridePatch(t *testing.T) {
	// Exact K12 review fixture: named Effect Schema emitted with root $ref + required inside $defs
	namedRootRefSchema := `{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"$defs": {
			"NamedSchema": {
				"type": "object",
				"required": ["namespace_slug", "environment", "cpu_quota_cores", "cost_center"],
				"properties": {
					"namespace_slug": {"type": "string", "description": "a string matching the pattern ^[a-z0-9-]{3,32}$", "pattern": "^[a-z0-9-]{3,32}$"},
					"environment": {"type": "string", "enum": ["dev", "staging", "production"]},
					"cpu_quota_cores": {"type": "integer", "description": "a number less than or equal to 64", "title": "lessThanOrEqualTo(64)", "minimum": 2, "maximum": 64},
					"cost_center": {"type": "string", "description": "a string at least 3 character(s) long", "title": "minLength(3)", "minLength": 3}
				},
				"additionalProperties": false
			}
		},
		"$ref": "#/$defs/NamedSchema"
	}`

	spec, err := ParseAndValidateSchemaSpec(namedRootRefSchema)
	if err != nil {
		t.Fatalf("expected root $ref named schema to parse cleanly, got %v", err)
	}
	if len(spec.Required) != 4 || len(spec.Properties) != 4 {
		t.Fatalf("expected 4 required fields and 4 properties after root $ref resolution, got req=%v props=%d", spec.Required, len(spec.Properties))
	}

	// Empty payload MUST fail missing required field (matching flat reference schema)
	if _, err := ValidatePayloadAgainstBlueprint(namedRootRefSchema, "", `{}`); err == nil || !containsStr(err.Error(), `missing required blueprint field "namespace_slug"`) {
		t.Fatalf("expected missing required field namespace_slug, got %v", err)
	}

	// Layer-2 override patch JSON emitted by @openmsp/blueprint-sdk compileTenantOverridePatchJson
	sdkOverridePatch := `{"type":"object","properties":{"cpu_quota_cores":{"type":"integer","maximum":4}}}`
	if _, err := ValidatePayloadAgainstBlueprint(
		namedRootRefSchema,
		sdkOverridePatch,
		`{"namespace_slug":"payments-prod","environment":"production","cpu_quota_cores":8,"cost_center":"CC-100"}`,
	); err == nil || !containsStr(err.Error(), "must be <= 4") {
		t.Fatalf("expected Layer-2 override max=4 to reject cpu_quota_cores=8, got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(
		namedRootRefSchema,
		sdkOverridePatch,
		`{"namespace_slug":"payments-prod","environment":"production","cpu_quota_cores":4,"cost_center":"CC-100"}`,
	); err != nil {
		t.Fatalf("expected compliant payload under named root $ref + Layer-2 override to pass, got %v", err)
	}

	// Named root $ref + nested property $refs together
	nestedNamedSchema := `{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"$defs": {
			"TargetEnv": {"type": "string", "enum": ["dev", "staging", "production"]},
			"CpuCores": {"type": "integer", "minimum": 2, "maximum": 64},
			"NamespaceRootSpec": {
				"type": "object",
				"required": ["environment", "cpu_quota_cores"],
				"properties": {
					"environment": {"$ref": "#/$defs/TargetEnv"},
					"cpu_quota_cores": {"$ref": "#/$defs/CpuCores"}
				},
				"additionalProperties": false
			}
		},
		"$ref": "#/$defs/NamespaceRootSpec"
	}`
	if _, err := ValidatePayloadAgainstBlueprint(nestedNamedSchema, "", `{"environment":"dev","cpu_quota_cores":8}`); err != nil {
		t.Fatalf("expected nested named root $ref payload to pass, got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(nestedNamedSchema, "", `{"environment":"dev","cpu_quota_cores":8,"rogue":1}`); err == nil {
		t.Fatal("expected additionalProperties: false from root $defs object to reject rogue field")
	}

	// Reject cyclic root $ref, non-object root $ref, property $ref to object def, and unknown keywords inside $defs object
	for _, bad := range []struct {
		name   string
		schema string
	}{
		{
			"cyclic_root_ref",
			`{"$defs":{"A":{"type":"object","$ref":"#/$defs/B"},"B":{"type":"object","$ref":"#/$defs/A"}},"$ref":"#/$defs/A"}`,
		},
		{
			"scalar_root_ref",
			`{"$defs":{"Port":{"type":"integer"}},"$ref":"#/$defs/Port"}`,
		},
		{
			"property_refs_object_def",
			`{"$defs":{"Obj":{"type":"object","properties":{"a":{"type":"string"}}}},"type":"object","properties":{"nested":{"$ref":"#/$defs/Obj"}}}`,
		},
		{
			"unknown_keyword_in_defs_object",
			`{"$defs":{"Bad":{"type":"object","patternProperties":{"^x-":{"type":"string"}}}},"$ref":"#/$defs/Bad"}`,
		},
	} {
		if _, err := ParseAndValidateSchemaSpec(bad.schema); err == nil {
			t.Fatalf("expected invalid schema %s to fail ParseAndValidateSchemaSpec", bad.name)
		}
	}
}

func TestW18FormatsUnicodeBooleanArraysAndOneOfParity(t *testing.T) {
	schema := `{
		"type": "object",
		"additionalProperties": false,
		"properties": {
			"resource_uri": {"type": "string", "format": "uri"},
			"endpoint_https": {"type": "string", "format": "https-url"},
			"endpoint_url": {"type": "string", "format": "url"},
			"emoji_tag": {"type": "string", "minLength": 2, "maxLength": 3},
			"feature_flags": {
				"type": "array",
				"minItems": 1,
				"maxItems": 2,
				"uniqueItems": true,
				"items": {"type": "boolean"}
			},
			"target_ref": {
				"oneOf": [
					{"type": "string", "pattern": "^sid:"},
					{"type": "string", "format": "https-url"}
				]
			}
		}
	}`

	// Valid RFC 3986 URIs (opaque SID, URN, HTTPS, openmsp, git::)
	for _, validURI := range []string{
		"sid:cfs:fjordbank:payments",
		"urn:example:123",
		"https://console.fjordbank.no/tickets?id=1#top",
		"openmsp://work_items/123",
		"git::https://github.com/nordiccloud/openmsp-blueprints//catalog/k8s@v1.0.0",
		"file:///etc/hosts",
	} {
		if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"resource_uri":"`+validURI+`"}`); err != nil {
			t.Fatalf("expected valid RFC 3986 URI %q to pass, got %v", validURI, err)
		}
	}

	// Invalid URIs (missing scheme, spaces, control chars, empty body, malformed percent, bare https://)
	for _, badURI := range []string{
		"not-a-uri",
		"sid:cfs:fjordbank payments",
		"sid:cfs:fjordbank\\tpayments",
		"sid:cfs:fjordbank\\npayments",
		"://missing-scheme",
		"1bad:scheme",
		"sid:",
		"https://",
		"https:no-slashes",
		"https://example.com/%ZZ",
	} {
		if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"resource_uri":"`+badURI+`"}`); err == nil {
			t.Fatalf("expected malformed URI %q to fail validation", badURI)
		}
	}

	// Strict format: "https-url"
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"endpoint_https":"https://console.fjordbank.no/v1"}`); err != nil {
		t.Fatalf("expected valid https-url to pass, got %v", err)
	}
	for _, badHttps := range []string{
		"http://console.fjordbank.no/v1",
		"sid:cfs:fjordbank:payments",
		"urn:example:123",
		"https://",
		"https://bad host.example",
	} {
		if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"endpoint_https":"`+badHttps+`"}`); err == nil {
			t.Fatalf("expected non-https URL %q to fail format=https-url", badHttps)
		}
	}

	// Layer-2 narrowing format uri -> https-url succeeds and enforces strict https-url
	uriNarrowOverride := `{"type":"object","properties":{"resource_uri":{"type":"string","format":"https-url"}}}`
	if _, err := ValidatePayloadAgainstBlueprint(schema, uriNarrowOverride, `{"resource_uri":"sid:cfs:fjordbank:payments"}`); err == nil {
		t.Fatal("expected Layer-2 format narrowing uri->https-url to reject opaque sid: URI")
	}
	if _, err := ValidatePayloadAgainstBlueprint(schema, uriNarrowOverride, `{"resource_uri":"https://console.fjordbank.no"}`); err != nil {
		t.Fatalf("expected Layer-2 format narrowing uri->https-url to accept https URL, got %v", err)
	}

	// Unicode code-point lengths (each emoji is 1 rune / 2 UTF-16 code units)
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"emoji_tag":"🚀🔥"}`); err != nil {
		t.Fatalf("expected 2-rune emoji string to pass minLength=2/maxLength=3, got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"emoji_tag":"🚀🔥⚡"}`); err != nil {
		t.Fatalf("expected 3-rune emoji string to pass minLength=2/maxLength=3, got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"emoji_tag":"🚀"}`); err == nil {
		t.Fatal("expected 1-rune emoji string to fail minLength=2")
	}
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"emoji_tag":"🚀🔥⚡✨"}`); err == nil {
		t.Fatal("expected 4-rune emoji string to fail maxLength=3")
	}

	// Typed boolean arrays with minItems/maxItems/uniqueItems
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"feature_flags":[true,false]}`); err != nil {
		t.Fatalf("expected [true, false] boolean array to pass, got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"feature_flags":["true","false"]}`); err == nil {
		t.Fatal("expected string elements in boolean array to fail")
	}
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"feature_flags":[true,true]}`); err == nil {
		t.Fatal("expected duplicate boolean array items to fail uniqueItems")
	}
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"feature_flags":[]}`); err == nil {
		t.Fatal("expected empty array to fail minItems=1")
	}
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"feature_flags":[true,false,true]}`); err == nil {
		t.Fatal("expected 3-item array to fail maxItems=2")
	}

	// oneOf composition with opaque sid: URI vs https-url
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"target_ref":"sid:cfs:fjordbank:payments"}`); err != nil {
		t.Fatalf("expected oneOf branch 0 (sid:) to pass, got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"target_ref":"https://api.fjordbank.no"}`); err != nil {
		t.Fatalf("expected oneOf branch 1 (https-url) to pass, got %v", err)
	}
	if _, err := ValidatePayloadAgainstBlueprint(schema, "", `{"target_ref":"plain-text"}`); err == nil {
		t.Fatal("expected plain-text to fail oneOf")
	}
}

func containsStr(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && indexStr(haystack, needle) >= 0)
}

func indexStr(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
