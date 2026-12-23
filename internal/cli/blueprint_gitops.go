package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	v1 "github.com/martinthommesen/openmsp/gen/go/openmsp/v1"
	"github.com/martinthommesen/openmsp/internal/blueprint"
	"go.yaml.in/yaml/v3"
)

const nodeBlueprintEvalTimeout = 10 * time.Second

var blueprintKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{2,63}$`)

type BlueprintCelManifest struct {
	UIVisibilityExpr    string `json:"ui_visibility_expr,omitempty" yaml:"ui_visibility_expr,omitempty"`
	TransitionGuardExpr string `json:"transition_guard_expr,omitempty" yaml:"transition_guard_expr,omitempty"`
	TeamRoutingExpr     string `json:"team_routing_expr,omitempty" yaml:"team_routing_expr,omitempty"`
	PriorityCalcExpr    string `json:"priority_calc_expr,omitempty" yaml:"priority_calc_expr,omitempty"`
}

type BlueprintManifestSpec struct {
	Key                     string               `json:"key" yaml:"key"`
	OwnerTenantID           string               `json:"owner_tenant_id,omitempty" yaml:"owner_tenant_id,omitempty"`
	MajorVersion            int32                `json:"major_version" yaml:"major_version"`
	MinorVersion            int32                `json:"minor_version" yaml:"minor_version"`
	Kind                    string               `json:"kind,omitempty" yaml:"kind,omitempty"`
	Status                  string               `json:"status,omitempty" yaml:"status,omitempty"`
	Title                   string               `json:"title" yaml:"title"`
	Description             string               `json:"description,omitempty" yaml:"description,omitempty"`
	JSONSchema              string               `json:"json_schema" yaml:"json_schema"`
	UIFormLayoutJSON        string               `json:"ui_form_layout_json,omitempty" yaml:"ui_form_layout_json,omitempty"`
	CelRules                BlueprintCelManifest `json:"cel_rules,omitempty" yaml:"cel_rules,omitempty"`
	FulfillmentWorkflowName string               `json:"fulfillment_workflow_name,omitempty" yaml:"fulfillment_workflow_name,omitempty"`
	MaxAutonomyTier         string               `json:"max_autonomy_tier,omitempty" yaml:"max_autonomy_tier,omitempty"`
	GitopsSourceRef         string               `json:"gitops_source_ref,omitempty" yaml:"gitops_source_ref,omitempty"`
	ManifestSHA256          string               `json:"gitops_manifest_sha256,omitempty" yaml:"gitops_manifest_sha256,omitempty"`
}

func asString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case nil:
		return ""
	default:
		return strings.TrimSpace(fmt.Sprint(t))
	}
}

func asInt32(v any, fallback int32) int32 {
	switch t := v.(type) {
	case int:
		return int32(t)
	case int32:
		return t
	case int64:
		return int32(t)
	case float64:
		return int32(t)
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return int32(i)
		}
	}
	return fallback
}

func parseBlueprintKindStrict(raw string) (v1.BlueprintKind, error) {
	clean := strings.ToUpper(strings.TrimSpace(raw))
	clean = strings.TrimPrefix(clean, "BLUEPRINT_KIND_")
	switch clean {
	case "", "0", "UNSPECIFIED", "1", "CATALOG_SPEC":
		return v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC, nil
	case "2", "RESOURCE_SPEC":
		return v1.BlueprintKind_BLUEPRINT_KIND_RESOURCE_SPEC, nil
	case "3", "WORK_ITEM_EXTENSION":
		return v1.BlueprintKind_BLUEPRINT_KIND_WORK_ITEM_EXTENSION, nil
	case "4", "GRAPH_NODE_CLASS":
		return v1.BlueprintKind_BLUEPRINT_KIND_GRAPH_NODE_CLASS, nil
	case "5", "RUNBOOK_WORKFLOW":
		return v1.BlueprintKind_BLUEPRINT_KIND_RUNBOOK_WORKFLOW, nil
	default:
		return v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED, fmt.Errorf("unknown blueprint kind %q", raw)
	}
}

func parseBlueprintStatusStrict(raw string) (v1.BlueprintStatus, error) {
	clean := strings.ToUpper(strings.TrimSpace(raw))
	clean = strings.TrimPrefix(clean, "BLUEPRINT_STATUS_")
	switch clean {
	case "", "0", "UNSPECIFIED", "2", "PUBLISHED":
		return v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED, nil
	case "1", "DRAFT":
		return v1.BlueprintStatus_BLUEPRINT_STATUS_DRAFT, nil
	case "3", "DEPRECATED":
		return v1.BlueprintStatus_BLUEPRINT_STATUS_DEPRECATED, nil
	default:
		return v1.BlueprintStatus_BLUEPRINT_STATUS_UNSPECIFIED, fmt.Errorf("unknown blueprint status %q", raw)
	}
}

func parseAutonomyTierStrict(raw string) (v1.AutonomyTier, error) {
	clean := strings.ToUpper(strings.TrimSpace(raw))
	clean = strings.TrimPrefix(clean, "AUTONOMY_TIER_")
	switch clean {
	case "", "0", "UNSPECIFIED", "4", "2_CATALOG_AUTOPILOT", "TIER_2_CATALOG_AUTOPILOT":
		return v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT, nil
	case "1", "DISABLED":
		return v1.AutonomyTier_AUTONOMY_TIER_DISABLED, nil
	case "2", "0_OBSERVE", "TIER_0_OBSERVE":
		return v1.AutonomyTier_AUTONOMY_TIER_0_OBSERVE, nil
	case "3", "1_SUPERVISED", "TIER_1_SUPERVISED":
		return v1.AutonomyTier_AUTONOMY_TIER_1_SUPERVISED, nil
	case "5", "3_AUTONOMOUS", "TIER_3_AUTONOMOUS":
		return v1.AutonomyTier_AUTONOMY_TIER_3_AUTONOMOUS, nil
	default:
		return v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED, fmt.Errorf("unknown max_autonomy_tier %q", raw)
	}
}

func decodeFlexibleManifestMap(m map[string]any) (BlueprintManifestSpec, error) {
	pick := func(keys ...string) any {
		for _, k := range keys {
			if v, ok := m[k]; ok && v != nil {
				return v
			}
		}
		return nil
	}

	var schemaStr string
	switch rawSchema := pick("json_schema", "jsonSchema", "jsonSchemaObj").(type) {
	case string:
		schemaStr = strings.TrimSpace(rawSchema)
	case map[string]any:
		b, err := json.Marshal(rawSchema)
		if err != nil {
			return BlueprintManifestSpec{}, fmt.Errorf("marshal inline json_schema object: %w", err)
		}
		schemaStr = string(b)
	default:
		if rawSchema != nil {
			b, err := json.Marshal(rawSchema)
			if err != nil {
				return BlueprintManifestSpec{}, fmt.Errorf("marshal json_schema: %w", err)
			}
			schemaStr = string(b)
		}
	}

	var uiLayoutStr string
	switch rawUI := pick("ui_form_layout_json", "uiFormLayoutJson", "ui_form_layout").(type) {
	case string:
		uiLayoutStr = strings.TrimSpace(rawUI)
	case nil:
		uiLayoutStr = ""
	default:
		b, err := json.Marshal(rawUI)
		if err != nil {
			return BlueprintManifestSpec{}, fmt.Errorf("marshal ui_form_layout_json: %w", err)
		}
		uiLayoutStr = string(b)
	}

	kindEnum, err := parseBlueprintKindStrict(asString(pick("kind")))
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	statusEnum, err := parseBlueprintStatusStrict(asString(pick("status")))
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	tierEnum, err := parseAutonomyTierStrict(asString(pick("max_autonomy_tier", "maxAutonomyTier")))
	if err != nil {
		return BlueprintManifestSpec{}, err
	}

	var cel BlueprintCelManifest
	if rawCel, ok := pick("cel_rules", "celRules").(map[string]any); ok {
		cel = BlueprintCelManifest{
			UIVisibilityExpr:    asString(firstPresent(rawCel, "ui_visibility_expr", "uiVisibilityExpr")),
			TransitionGuardExpr: asString(firstPresent(rawCel, "transition_guard_expr", "transitionGuardExpr")),
			TeamRoutingExpr:     asString(firstPresent(rawCel, "team_routing_expr", "teamRoutingExpr")),
			PriorityCalcExpr:    asString(firstPresent(rawCel, "priority_calc_expr", "priorityCalcExpr")),
		}
	}

	major := asInt32(pick("major_version", "majorVersion"), 1)
	if major <= 0 {
		major = 1
	}
	minor := asInt32(pick("minor_version", "minorVersion"), 0)
	if minor < 0 {
		minor = 0
	}

	spec := BlueprintManifestSpec{
		Key:                     asString(pick("key")),
		OwnerTenantID:           asString(pick("owner_tenant_id", "ownerTenantId")),
		MajorVersion:            major,
		MinorVersion:            minor,
		Kind:                    kindEnum.String(),
		Status:                  statusEnum.String(),
		Title:                   asString(pick("title")),
		Description:             asString(pick("description")),
		JSONSchema:              schemaStr,
		UIFormLayoutJSON:        uiLayoutStr,
		CelRules:                cel,
		FulfillmentWorkflowName: asString(pick("fulfillment_workflow_name", "fulfillmentWorkflowName")),
		MaxAutonomyTier:         tierEnum.String(),
		GitopsSourceRef:         asString(pick("gitops_source_ref", "gitopsSourceRef")),
	}
	shaHex, err := ComputeManifestSHA256(spec)
	if err != nil {
		return BlueprintManifestSpec{}, err
	}
	spec.ManifestSHA256 = shaHex
	return spec, nil
}

func firstPresent(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

const nodeTSBlueprintLoaderScript = `
import { pathToFileURL } from "node:url";
import { createRequire } from "node:module";
import * as path from "node:path";

const targetPath = path.resolve(process.argv[1]);
const mod = await import(pathToFileURL(targetPath).href);

let candidate = mod.default ?? mod.blueprint ?? Object.values(mod).find(
  (v) => typeof v === "object" && v !== null && ("key" in v)
);
if (!candidate) {
  throw new Error("TypeScript Blueprint module must export a BlueprintDefinition or CompiledBlueprintManifest");
}

if ("characteristicsSchema" in candidate && !("jsonSchema" in candidate)) {
  const sdkEntryPath = process.env.OPENMSP_BLUEPRINT_SDK_ENTRY
    ? path.resolve(process.env.OPENMSP_BLUEPRINT_SDK_ENTRY)
    : "";
  const sdkUrl = sdkEntryPath
    ? pathToFileURL(sdkEntryPath).href
    : "@openmsp/blueprint-sdk";
  const reqFrom = createRequire(sdkEntryPath || targetPath);
  const effectEntryUrl = pathToFileURL(reqFrom.resolve("effect")).href;
  const effectMod = await import(effectEntryUrl);
  const sdkMod = await import(sdkUrl);
  candidate = effectMod.Effect.runSync(sdkMod.compileBlueprintManifest(candidate));
}
process.stdout.write(JSON.stringify(candidate));
`

func findTrustedWorkspaceBlueprintSDK() (sdkEntry string, workspaceRoot string) {
	if explicit := strings.TrimSpace(os.Getenv("OPENMSP_BLUEPRINT_SDK_ENTRY")); explicit != "" {
		if absExplicit, err := filepath.Abs(explicit); err == nil {
			if st, sErr := os.Stat(absExplicit); sErr == nil && !st.IsDir() {
				return absExplicit, filepath.Dir(absExplicit)
			}
		}
	}
	var startDirs []string
	if wd, err := os.Getwd(); err == nil && wd != "" {
		startDirs = append(startDirs, wd)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		startDirs = append(startDirs, filepath.Dir(exe))
	}
	for _, start := range startDirs {
		dir := start
		for i := 0; i < 8; i++ {
			cand := filepath.Join(dir, "packages", "blueprint-sdk", "dist", "index.js")
			if st, sErr := os.Stat(cand); sErr == nil && !st.IsDir() {
				return cand, dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return "", ""
}

func appendUniqueRealPath(paths []string, seen map[string]bool, p string) []string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return paths
	}
	if abs, err := filepath.Abs(trimmed); err == nil {
		if !seen[abs] {
			seen[abs] = true
			paths = append(paths, abs)
		}
	}
	if realP, err := filepath.EvalSymlinks(trimmed); err == nil && realP != "" {
		if !seen[realP] {
			seen[realP] = true
			paths = append(paths, realP)
		}
	}
	return paths
}

// compileTypeScriptBlueprintViaNode evaluates `.ts`/`.mts`/`.mjs`/`.js` Blueprint modules
// inside Node 22's `--permission` capability sandbox (read-only on the target directory +
// trusted SDK workspace + Node installation prefix, zero fs writes, zero child processes,
// stripped environment without ambient tokens/secrets, and a hard 10s wall-clock timeout).
func compileTypeScriptBlueprintViaNode(ctx context.Context, filePath string) ([]byte, error) {
	absFile, err := filepath.Abs(filePath)
	if err != nil {
		return nil, err
	}
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		return nil, errors.New("node (>= 22) is required on PATH to compile .ts/@openmsp/blueprint-sdk manifests")
	}

	sdkEntry, wsRoot := findTrustedWorkspaceBlueprintSDK()

	var allowedReads []string
	seenReads := make(map[string]bool)
	allowedReads = appendUniqueRealPath(allowedReads, seenReads, filepath.Dir(absFile))
	allowedReads = appendUniqueRealPath(allowedReads, seenReads, absFile)
	if wsRoot != "" {
		allowedReads = appendUniqueRealPath(allowedReads, seenReads, wsRoot)
	}
	if sdkEntry != "" {
		allowedReads = appendUniqueRealPath(allowedReads, seenReads, filepath.Dir(sdkEntry))
	}
	if realNode, rErr := filepath.EvalSymlinks(nodeBin); rErr == nil && realNode != "" {
		nodePrefix := filepath.Dir(filepath.Dir(realNode))
		if nodePrefix != "" && nodePrefix != "/" {
			allowedReads = appendUniqueRealPath(allowedReads, seenReads, nodePrefix)
		}
	}

	evalCtx, cancel := context.WithTimeout(ctx, nodeBlueprintEvalTimeout)
	defer cancel()

	args := make([]string, 0, len(allowedReads)+6)
	args = append(args, "--permission")
	for _, rp := range allowedReads {
		args = append(args, "--allow-fs-read="+rp)
	}
	args = append(args, "--experimental-strip-types", "--input-type=module", "-e", nodeTSBlueprintLoaderScript, absFile)

	cmd := exec.CommandContext(evalCtx, nodeBin, args...)
	if wsRoot != "" {
		cmd.Dir = wsRoot
	} else {
		cmd.Dir = filepath.Dir(absFile)
	}
	minimalEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=/nonexistent",
		"NODE_NO_WARNINGS=1",
	}
	if sdkEntry != "" {
		minimalEnv = append(minimalEnv, "OPENMSP_BLUEPRINT_SDK_ENTRY="+sdkEntry)
	}
	cmd.Env = minimalEnv

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		return nil, fmt.Errorf("compile TypeScript blueprint %q via sandboxed node: %w (%s)", filePath, runErr, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// LoadBlueprintManifest loads and normalizes a Blueprint manifest from `.json`, `.yaml`/`.yml`,
// or an Effect `Schema` TypeScript/ESM module (`.ts`, `.mts`, `.mjs`, `.js`).
func LoadBlueprintManifest(ctx context.Context, filePath string) (BlueprintManifestSpec, error) {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filePath)))
	var rawBytes []byte
	var err error
	isNodeModule := false
	switch ext {
	case ".ts", ".mts", ".mjs", ".js":
		isNodeModule = true
		rawBytes, err = compileTypeScriptBlueprintViaNode(ctx, filePath)
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
	default:
		rawBytes, err = os.ReadFile(filePath)
		if err != nil {
			return BlueprintManifestSpec{}, err
		}
	}

	var genericMap map[string]any
	switch {
	case ext == ".yaml" || ext == ".yml":
		if yErr := yaml.Unmarshal(rawBytes, &genericMap); yErr != nil {
			return BlueprintManifestSpec{}, fmt.Errorf("parse YAML blueprint manifest: %w", yErr)
		}
	case isNodeModule || ext == ".json":
		if jErr := json.Unmarshal(rawBytes, &genericMap); jErr != nil {
			return BlueprintManifestSpec{}, fmt.Errorf("parse JSON blueprint manifest: %w", jErr)
		}
	default:
		if jErr := json.Unmarshal(rawBytes, &genericMap); jErr != nil {
			if yErr := yaml.Unmarshal(rawBytes, &genericMap); yErr != nil {
				return BlueprintManifestSpec{}, fmt.Errorf("parse JSON/YAML blueprint manifest: %w", jErr)
			}
		}
	}
	if len(genericMap) == 0 {
		return BlueprintManifestSpec{}, errors.New("empty blueprint manifest")
	}
	return decodeFlexibleManifestMap(genericMap)
}

func specToProtoForHash(spec BlueprintManifestSpec) (*v1.Blueprint, error) {
	kindEnum, err := parseBlueprintKindStrict(spec.Kind)
	if err != nil {
		return nil, err
	}
	statusEnum, err := parseBlueprintStatusStrict(spec.Status)
	if err != nil {
		return nil, err
	}
	tierEnum, err := parseAutonomyTierStrict(spec.MaxAutonomyTier)
	if err != nil {
		return nil, err
	}
	return &v1.Blueprint{
		Key:              spec.Key,
		OwnerTenantId:    spec.OwnerTenantID,
		MajorVersion:     spec.MajorVersion,
		MinorVersion:     spec.MinorVersion,
		Kind:             kindEnum,
		Status:           statusEnum,
		Title:            spec.Title,
		Description:      spec.Description,
		JsonSchema:       spec.JSONSchema,
		UiFormLayoutJson: spec.UIFormLayoutJSON,
		CelRules: &v1.BlueprintCelRules{
			UiVisibilityExpr:    spec.CelRules.UIVisibilityExpr,
			TransitionGuardExpr: spec.CelRules.TransitionGuardExpr,
			TeamRoutingExpr:     spec.CelRules.TeamRoutingExpr,
			PriorityCalcExpr:    spec.CelRules.PriorityCalcExpr,
		},
		FulfillmentWorkflowName: spec.FulfillmentWorkflowName,
		MaxAutonomyTier:         tierEnum,
		GitopsSourceRef:         spec.GitopsSourceRef,
	}, nil
}

// ComputeManifestSHA256 computes a deterministic RFC-8785 JCS SHA-256 digest over the
// Blueprint's structural Layer-1 specification.
func ComputeManifestSHA256(spec BlueprintManifestSpec) (string, error) {
	bp, err := specToProtoForHash(spec)
	if err != nil {
		return "", err
	}
	return blueprint.ComputeBlueprintProtoManifestSHA256(bp)
}

// LintBlueprintManifest validates Blueprint key naming, enums, UI form layout JSON,
// JSON Schema Draft 2020-12 specification, and all 4 CEL expressions offline.
func LintBlueprintManifest(spec BlueprintManifestSpec) error {
	if !blueprintKeyPattern.MatchString(spec.Key) {
		return fmt.Errorf("blueprint key %q must match ^[a-z][a-z0-9_.-]{2,63}$", spec.Key)
	}
	if _, err := parseBlueprintKindStrict(spec.Kind); err != nil {
		return err
	}
	if _, err := parseBlueprintStatusStrict(spec.Status); err != nil {
		return err
	}
	if _, err := parseAutonomyTierStrict(spec.MaxAutonomyTier); err != nil {
		return err
	}
	if strings.TrimSpace(spec.Title) == "" {
		return errors.New("blueprint title is required")
	}
	if strings.TrimSpace(spec.JSONSchema) == "" {
		return errors.New("blueprint json_schema is required")
	}
	if _, err := blueprint.ParseAndValidateSchemaSpec(spec.JSONSchema); err != nil {
		return fmt.Errorf("json_schema validation failed: %w", err)
	}
	if _, err := blueprint.CanonicalUIFormLayoutJCS(spec.UIFormLayoutJSON); err != nil {
		return err
	}
	celEval, err := blueprint.NewEvaluator()
	if err != nil {
		return fmt.Errorf("init CEL evaluator: %w", err)
	}
	if err := celEval.ValidateGuardExpr(spec.CelRules.UIVisibilityExpr); err != nil {
		return fmt.Errorf("invalid cel_rules.ui_visibility_expr: %w", err)
	}
	if err := celEval.ValidateGuardExpr(spec.CelRules.TransitionGuardExpr); err != nil {
		return fmt.Errorf("invalid cel_rules.transition_guard_expr: %w", err)
	}
	if err := celEval.ValidateRouteExpr(spec.CelRules.TeamRoutingExpr); err != nil {
		return fmt.Errorf("invalid cel_rules.team_routing_expr: %w", err)
	}
	if err := celEval.ValidatePriorityExpr(spec.CelRules.PriorityCalcExpr); err != nil {
		return fmt.Errorf("invalid cel_rules.priority_calc_expr: %w", err)
	}
	return nil
}

func ToApplyBlueprintRequest(spec BlueprintManifestSpec, gitopsManaged, breakLock bool, overrideSourceRef string) (*v1.ApplyBlueprintRequest, error) {
	kindEnum, err := parseBlueprintKindStrict(spec.Kind)
	if err != nil {
		return nil, err
	}
	statusEnum, err := parseBlueprintStatusStrict(spec.Status)
	if err != nil {
		return nil, err
	}
	tierEnum, err := parseAutonomyTierStrict(spec.MaxAutonomyTier)
	if err != nil {
		return nil, err
	}
	shaHex, err := ComputeManifestSHA256(spec)
	if err != nil {
		return nil, err
	}
	srcRef := spec.GitopsSourceRef
	if strings.TrimSpace(overrideSourceRef) != "" {
		srcRef = strings.TrimSpace(overrideSourceRef)
	}
	return &v1.ApplyBlueprintRequest{
		OwnerTenantId:    spec.OwnerTenantID,
		Key:              spec.Key,
		MajorVersion:     spec.MajorVersion,
		MinorVersion:     spec.MinorVersion,
		Kind:             kindEnum,
		Status:           statusEnum,
		Title:            spec.Title,
		Description:      spec.Description,
		JsonSchema:       spec.JSONSchema,
		UiFormLayoutJson: spec.UIFormLayoutJSON,
		CelRules: &v1.BlueprintCelRules{
			UiVisibilityExpr:    spec.CelRules.UIVisibilityExpr,
			TransitionGuardExpr: spec.CelRules.TransitionGuardExpr,
			TeamRoutingExpr:     spec.CelRules.TeamRoutingExpr,
			PriorityCalcExpr:    spec.CelRules.PriorityCalcExpr,
		},
		FulfillmentWorkflowName: spec.FulfillmentWorkflowName,
		MaxAutonomyTier:         tierEnum,
		GitopsSourceRef:         srcRef,
		GitopsManaged:           gitopsManaged,
		GitopsManifestSha256:    shaHex,
		BreakGitopsLock:         breakLock,
	}, nil
}

func BlueprintProtoToManifest(bp *v1.Blueprint) BlueprintManifestSpec {
	if bp == nil {
		return BlueprintManifestSpec{}
	}
	normUI, err := blueprint.CanonicalUIFormLayoutJCS(bp.UiFormLayoutJson)
	if err != nil {
		normUI = strings.TrimSpace(bp.UiFormLayoutJson)
	}
	kind := bp.Kind
	if kind == v1.BlueprintKind_BLUEPRINT_KIND_UNSPECIFIED {
		kind = v1.BlueprintKind_BLUEPRINT_KIND_CATALOG_SPEC
	}
	status := bp.Status
	if status == v1.BlueprintStatus_BLUEPRINT_STATUS_UNSPECIFIED {
		status = v1.BlueprintStatus_BLUEPRINT_STATUS_PUBLISHED
	}
	tier := bp.MaxAutonomyTier
	if tier == v1.AutonomyTier_AUTONOMY_TIER_UNSPECIFIED {
		tier = v1.AutonomyTier_AUTONOMY_TIER_2_CATALOG_AUTOPILOT
	}
	spec := BlueprintManifestSpec{
		Key:                     bp.Key,
		OwnerTenantID:           bp.OwnerTenantId,
		MajorVersion:            bp.MajorVersion,
		MinorVersion:            bp.MinorVersion,
		Kind:                    kind.String(),
		Status:                  status.String(),
		Title:                   bp.Title,
		Description:             bp.Description,
		JSONSchema:              bp.JsonSchema,
		UIFormLayoutJSON:        normUI,
		FulfillmentWorkflowName: bp.FulfillmentWorkflowName,
		MaxAutonomyTier:         tier.String(),
		GitopsSourceRef:         bp.GitopsSourceRef,
		ManifestSHA256:          bp.GitopsManifestSha256,
	}
	if bp.CelRules != nil {
		spec.CelRules = BlueprintCelManifest{
			UIVisibilityExpr:    bp.CelRules.UiVisibilityExpr,
			TransitionGuardExpr: bp.CelRules.TransitionGuardExpr,
			TeamRoutingExpr:     bp.CelRules.TeamRoutingExpr,
			PriorityCalcExpr:    bp.CelRules.PriorityCalcExpr,
		}
	}
	if spec.ManifestSHA256 == "" {
		if shaHex, err := ComputeManifestSHA256(spec); err == nil {
			spec.ManifestSHA256 = shaHex
		}
	}
	return spec
}

// DiffBlueprintManifest compares a local compiled Blueprint manifest against a live
// Control-Plane Blueprint and returns human-readable structural diff lines.
func DiffBlueprintManifest(local BlueprintManifestSpec, remote *v1.Blueprint) (inSync bool, lines []string, err error) {
	localSHA, err := ComputeManifestSHA256(local)
	if err != nil {
		return false, nil, err
	}
	if remote == nil {
		return false, []string{
			fmt.Sprintf("+ NEW blueprint %s@v%d.%d (%s)", local.Key, local.MajorVersion, local.MinorVersion, local.Title),
			fmt.Sprintf("+ manifest_sha256: %s", localSHA),
		}, nil
	}
	remoteSpec := BlueprintProtoToManifest(remote)
	remoteSHA, _ := ComputeManifestSHA256(remoteSpec)

	locKind, err := parseBlueprintKindStrict(local.Kind)
	if err != nil {
		return false, nil, err
	}
	locStatus, err := parseBlueprintStatusStrict(local.Status)
	if err != nil {
		return false, nil, err
	}
	locTier, err := parseAutonomyTierStrict(local.MaxAutonomyTier)
	if err != nil {
		return false, nil, err
	}

	var diffs []string
	check := func(field, remVal, locVal string) {
		if strings.TrimSpace(remVal) != strings.TrimSpace(locVal) {
			diffs = append(diffs, fmt.Sprintf("~ %s:\n  - live:  %s\n  + local: %s", field, remVal, locVal))
		}
	}
	check("owner_tenant_id", remoteSpec.OwnerTenantID, local.OwnerTenantID)
	check("title", remoteSpec.Title, local.Title)
	check("description", remoteSpec.Description, local.Description)
	check("minor_version", fmt.Sprintf("%d", remoteSpec.MinorVersion), fmt.Sprintf("%d", local.MinorVersion))
	check("kind", remoteSpec.Kind, locKind.String())
	check("status", remoteSpec.Status, locStatus.String())
	check("fulfillment_workflow_name", remoteSpec.FulfillmentWorkflowName, local.FulfillmentWorkflowName)
	check("max_autonomy_tier", remoteSpec.MaxAutonomyTier, locTier.String())
	check("gitops_source_ref", remoteSpec.GitopsSourceRef, local.GitopsSourceRef)

	remSchemaNorm, _ := blueprint.CanonicalSchemaJCS(remoteSpec.JSONSchema)
	locSchemaNorm, _ := blueprint.CanonicalSchemaJCS(local.JSONSchema)
	if remSchemaNorm != locSchemaNorm {
		diffs = append(diffs, fmt.Sprintf("~ json_schema:\n  - live:  %s\n  + local: %s", remSchemaNorm, locSchemaNorm))
	}
	remLayoutNorm, _ := blueprint.CanonicalUIFormLayoutJCS(remoteSpec.UIFormLayoutJSON)
	locLayoutNorm, _ := blueprint.CanonicalUIFormLayoutJCS(local.UIFormLayoutJSON)
	if remLayoutNorm != locLayoutNorm {
		diffs = append(diffs, fmt.Sprintf("~ ui_form_layout_json:\n  - live:  %s\n  + local: %s", remLayoutNorm, locLayoutNorm))
	}
	check("cel_rules.ui_visibility_expr", remoteSpec.CelRules.UIVisibilityExpr, local.CelRules.UIVisibilityExpr)
	check("cel_rules.transition_guard_expr", remoteSpec.CelRules.TransitionGuardExpr, local.CelRules.TransitionGuardExpr)
	check("cel_rules.team_routing_expr", remoteSpec.CelRules.TeamRoutingExpr, local.CelRules.TeamRoutingExpr)
	check("cel_rules.priority_calc_expr", remoteSpec.CelRules.PriorityCalcExpr, local.CelRules.PriorityCalcExpr)
	if !remote.GitopsManaged {
		diffs = append(diffs, "~ gitops_managed: false -> true")
	}

	if len(diffs) == 0 && strings.EqualFold(remoteSHA, localSHA) {
		return true, []string{
			fmt.Sprintf("= IN_SYNC %s@v%d.%d (sha256=%s, gitops_managed=%v)", local.Key, local.MajorVersion, local.MinorVersion, localSHA, remote.GitopsManaged),
		}, nil
	}
	return false, diffs, nil
}

func ExportBlueprintManifest(bp *v1.Blueprint, format string) ([]byte, error) {
	spec := BlueprintProtoToManifest(bp)
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		return json.MarshalIndent(spec, "", "  ")
	}
	return yaml.Marshal(spec)
}
