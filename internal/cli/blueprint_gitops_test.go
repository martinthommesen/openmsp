package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadBlueprintManifestValidJSONYAMLAndSDKRoundTrip(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// 1. Valid JSON manifest with owner, kind, status, layout, CEL rules, and supervised tier
	jsonPath := filepath.Join(tmpDir, "valid.json")
	jsonBody := `{
  "key": "k8s.redis_cluster",
  "owner_tenant_id": "11111111-1111-4111-8111-111111111111",
  "major_version": 2,
  "minor_version": 3,
  "kind": "WORK_ITEM_EXTENSION",
  "status": "DRAFT",
  "title": "Managed Redis Cluster",
  "description": "Redis HA with Sentinel",
  "json_schema": {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["memory_gb"],
    "properties": {
      "memory_gb": { "type": "integer", "minimum": 2, "maximum": 64 }
    }
  },
  "ui_form_layout": {
    "sections": [
      { "title": "Sizing", "fields": ["memory_gb"] }
    ]
  },
  "cel_rules": {
    "transition_guard_expr": "true",
    "team_routing_expr": "\"platform-k8s\""
  },
  "fulfillment_workflow_name": "provisionRedisWorkflow",
  "max_autonomy_tier": "TIER_1_SUPERVISED",
  "gitops_source_ref": "git::https://example.com/blueprints//redis@v2.3.0"
}`
	if err := os.WriteFile(jsonPath, []byte(jsonBody), 0o644); err != nil {
		t.Fatalf("write json: %v", err)
	}
	spec, err := LoadBlueprintManifest(ctx, jsonPath)
	if err != nil {
		t.Fatalf("LoadBlueprintManifest(valid.json): %v", err)
	}
	if err := LintBlueprintManifest(spec); err != nil {
		t.Fatalf("LintBlueprintManifest(valid.json): %v", err)
	}
	typo := spec
	typo.UIFormLayoutJSON = `{"sections":[{"title":"Sizing","fields":["missing"]}]}`
	if err := LintBlueprintManifest(typo); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("lint should identify missing field, got %v", err)
	}

	if spec.MajorVersion != 2 || spec.MinorVersion != 3 || spec.Status != "BLUEPRINT_STATUS_DRAFT" ||
		spec.Kind != "BLUEPRINT_KIND_WORK_ITEM_EXTENSION" || spec.MaxAutonomyTier != "AUTONOMY_TIER_1_SUPERVISED" ||
		spec.CelRules.TransitionGuardExpr != "true" || spec.OwnerTenantID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("unexpected decoded JSON spec: %+v", spec)
	}

	// 2. Export to YAML and reload (round-trip preserves SHA256 and every field)
	reqMsg, err := ToApplyBlueprintRequest(spec, true, "")
	if err != nil {
		t.Fatalf("ToApplyBlueprintRequest: %v", err)
	}
	yamlPath := filepath.Join(tmpDir, "roundtrip.yaml")
	yamlBody := `
key: k8s.redis_cluster
owner_tenant_id: 11111111-1111-4111-8111-111111111111
major_version: 2
minor_version: 3
kind: BLUEPRINT_KIND_WORK_ITEM_EXTENSION
status: BLUEPRINT_STATUS_DRAFT
title: Managed Redis Cluster
description: Redis HA with Sentinel
json_schema:
  $schema: https://json-schema.org/draft/2020-12/schema
  type: object
  required: [memory_gb]
  properties:
    memory_gb:
      type: integer
      minimum: 2
      maximum: 64
ui_form_layout_json: '{"sections":[{"title":"Sizing","fields":["memory_gb"]}]}'
cel_rules:
  transition_guard_expr: "true"
  team_routing_expr: '"platform-k8s"'
fulfillment_workflow_name: provisionRedisWorkflow
max_autonomy_tier: AUTONOMY_TIER_1_SUPERVISED
gitops_source_ref: git::https://example.com/blueprints//redis@v2.3.0
gitops_manifest_sha256: ` + reqMsg.GitopsManifestSha256 + `
`
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	yamlSpec, err := LoadBlueprintManifest(ctx, yamlPath)
	if err != nil {
		t.Fatalf("LoadBlueprintManifest(roundtrip.yaml): %v", err)
	}
	if err := LintBlueprintManifest(yamlSpec); err != nil {
		t.Fatalf("LintBlueprintManifest(roundtrip.yaml): %v", err)
	}
	if yamlSpec.ManifestSHA256 != spec.ManifestSHA256 {
		t.Fatalf("round-trip SHA mismatch: json=%s yaml=%s", spec.ManifestSHA256, yamlSpec.ManifestSHA256)
	}

	// 3. Matching @openmsp/blueprint-sdk camelCase output with BOTH jsonSchema and jsonSchemaObj
	sdkPath := filepath.Join(tmpDir, "sdk-compiled.json")
	sdkBody := `{
  "key": "k8s.sdk_compiled",
  "majorVersion": 1,
  "minorVersion": 0,
  "kind": 1,
  "status": 2,
  "title": "SDK Compiled",
  "description": "Emitted by compileBlueprintManifest",
  "jsonSchemaObj": {"type":"object","properties":{"env":{"type":"string"}}},
  "jsonSchema": "{\"properties\":{\"env\":{\"type\":\"string\"}},\"type\":\"object\"}",
  "uiFormLayoutJson": "{\"sections\":[{\"title\":\"Main\",\"fields\":[\"env\"]}]}",
  "celRules": {"uiVisibilityExpr":"true","transitionGuardExpr":"true","teamRoutingExpr":"","priorityCalcExpr":""},
  "fulfillmentWorkflowName": "sdkWorkflow",
  "maxAutonomyTier": 4,
  "gitopsSourceRef": "git::example"
}`
	if err := os.WriteFile(sdkPath, []byte(sdkBody), 0o644); err != nil {
		t.Fatalf("write sdk json: %v", err)
	}
	sdkSpec, err := LoadBlueprintManifest(ctx, sdkPath)
	if err != nil {
		t.Fatalf("LoadBlueprintManifest(sdk-compiled.json): %v", err)
	}
	if err := LintBlueprintManifest(sdkSpec); err != nil {
		t.Fatalf("LintBlueprintManifest(sdk-compiled.json): %v", err)
	}
}

func TestLoadBlueprintManifestRejectsUnknownKeysInvalidVersionsAndConflictingAliases(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	cases := []struct {
		name    string
		ext     string
		body    string
		wantSub string
	}{
		{
			name: "misspelled_nested_cel_rules_key_json",
			ext:  ".json",
			body: `{
  "key": "k8s.typo_cel",
  "major_version": 1,
  "title": "Typo CEL",
  "json_schema": {"type": "object"},
  "cel_rules": {
    "transition_guard_exprr": "true"
  }
}`,
			wantSub: "transition_guard_exprr",
		},
		{
			name: "misspelled_nested_cel_rules_key_yaml",
			ext:  ".yaml",
			body: `
key: k8s.typo_cel_yaml
major_version: 1
title: Typo CEL YAML
json_schema:
  type: object
cel_rules:
  transition_guard_exprr: "true"
`,
			wantSub: "transition_guard_exprr",
		},
		{
			name: "unknown_top_level_field",
			ext:  ".yaml",
			body: `
key: k8s.unknown_top
title: Unknown Top
json_schema:
  type: object
mystery_field: 42
`,
			wantSub: "mystery_field",
		},
		{
			name: "unknown_nested_layout_field",
			ext:  ".json",
			body: `{
  "key": "k8s.unknown_layout",
  "title": "Unknown Layout",
  "json_schema": {"type": "object"},
  "ui_form_layout": {
    "sections": [{"title": "Main", "fieldss": ["a"]}]
  }
}`,
			wantSub: "fieldss",
		},
		{
			name: "unknown_layout_root_field",
			ext:  ".json",
			body: `{
  "key": "k8s.unknown_layout_root",
  "title": "Unknown Layout Root",
  "json_schema": {"type": "object"},
  "ui_form_layout_json": "{\"secions\":[]}"
}`,
			wantSub: "secions",
		},
		{
			name: "non_numeric_major_version_string",
			ext:  ".json",
			body: `{
  "key": "k8s.bad_major",
  "major_version": "two",
  "title": "Bad Major",
  "json_schema": {"type": "object"}
}`,
			wantSub: "major_version",
		},
		{
			name: "zero_major_version",
			ext:  ".yaml",
			body: `
key: k8s.zero_major
major_version: 0
title: Zero Major
json_schema:
  type: object
`,
			wantSub: "major_version",
		},
		{
			name: "negative_minor_version",
			ext:  ".yaml",
			body: `
key: k8s.neg_minor
major_version: 1
minor_version: -1
title: Neg Minor
json_schema:
  type: object
`,
			wantSub: "minor_version",
		},
		{
			name: "fractional_major_version",
			ext:  ".json",
			body: `{
  "key": "k8s.float_major",
  "major_version": 1.5,
  "title": "Float Major",
  "json_schema": {"type": "object"}
}`,
			wantSub: "major_version",
		},
		{
			name: "conflicting_top_level_aliases_major_version",
			ext:  ".json",
			body: `{
  "key": "k8s.alias_conflict",
  "major_version": 2,
  "majorVersion": 3,
  "title": "Alias Conflict",
  "json_schema": {"type": "object"}
}`,
			wantSub: "conflicting",
		},
		{
			name: "conflicting_nested_cel_aliases",
			ext:  ".json",
			body: `{
  "key": "k8s.cel_alias_conflict",
  "title": "CEL Alias Conflict",
  "json_schema": {"type": "object"},
  "cel_rules": {
    "transition_guard_expr": "true",
    "transitionGuardExpr": "false"
  }
}`,
			wantSub: "conflicting",
		},
		{
			name: "conflicting_jsonSchema_and_jsonSchemaObj",
			ext:  ".json",
			body: `{
  "key": "k8s.schema_conflict",
  "title": "Schema Conflict",
  "jsonSchema": "{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"string\"}}}",
  "jsonSchemaObj": {"type":"object","properties":{"b":{"type":"integer"}}}
}`,
			wantSub: "conflicting",
		},
		{
			name: "duplicate_json_key",
			ext:  ".json",
			body: `{
  "key": "k8s.dup_key",
  "title": "First",
  "title": "Second",
  "json_schema": {"type": "object"}
}`,
			wantSub: "duplicate",
		},
		{
			name: "duplicate_yaml_key",
			ext:  ".yaml",
			body: `
key: k8s.dup_yaml
title: First
title: Second
json_schema:
  type: object
`,
			wantSub: "duplicate",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(tmpDir, tc.name+tc.ext)
			if err := os.WriteFile(p, []byte(tc.body), 0o644); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			_, err := LoadBlueprintManifest(ctx, p)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantSub)) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantSub, err)
			}
		})
	}
}

func TestTypeScriptBlueprintCompileCapturesStdoutAndStderrDiagnostics(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// Write a broken .mjs/.ts module that writes diagnostic info to BOTH stdout and stderr before throwing
	badTS := filepath.Join(tmpDir, "broken-blueprint.ts")
	tsSource := `
process.stdout.write("TS_STDOUT_DIAGNOSTIC_TOKEN\n");
process.stderr.write("TS_STDERR_DIAGNOSTIC_TOKEN\n");
throw new Error("INTENTIONAL_BLUEPRINT_COMPILE_FAILURE");
`
	if err := os.WriteFile(badTS, []byte(tsSource), 0o644); err != nil {
		t.Fatalf("write bad .ts: %v", err)
	}
	_, err := LoadBlueprintManifest(ctx, badTS)
	if err == nil {
		t.Fatal("expected broken .ts blueprint to fail")
	}
	msg := err.Error()
	if !strings.Contains(msg, "TS_STDOUT_DIAGNOSTIC_TOKEN") ||
		!strings.Contains(msg, "TS_STDERR_DIAGNOSTIC_TOKEN") ||
		!strings.Contains(msg, "INTENTIONAL_BLUEPRINT_COMPILE_FAILURE") {
		t.Fatalf("expected error to include both stdout and stderr diagnostics, got: %s", msg)
	}

	// Also verify valid TypeScript blueprint emitting an unknown field is rejected by Go strict decoding
	badFieldTS := filepath.Join(tmpDir, "typo-field-blueprint.ts")
	tsTypoSource := `
export const blueprint = {
  key: "k8s.ts_typo_field",
  majorVersion: 1,
  minorVersion: 0,
  title: "TS Typo Field",
  jsonSchema: JSON.stringify({ type: "object" }),
  celRules: {
    transitionGuardExprr: "true",
  },
};
`
	if err := os.WriteFile(badFieldTS, []byte(tsTypoSource), 0o644); err != nil {
		t.Fatalf("write typo .ts: %v", err)
	}
	_, err = LoadBlueprintManifest(ctx, badFieldTS)
	if err == nil || !strings.Contains(err.Error(), "transitionGuardExprr") {
		t.Fatalf("expected misspelled celRules field in .ts manifest to be rejected, got: %v", err)
	}
}
