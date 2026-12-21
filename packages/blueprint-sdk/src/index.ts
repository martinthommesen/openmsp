import { AutonomyTier, BlueprintKind, BlueprintStatus } from "@openmsp/rpc-contracts"
import { Data, Effect, JSONSchema, Schema } from "effect"

export class BlueprintCompileError extends Data.TaggedError("BlueprintCompileError")<{
  readonly blueprintKey: string
  readonly reason: string
}> {}

export class BlueprintSubtypeViolationError extends Data.TaggedError("BlueprintSubtypeViolationError")<{
  readonly blueprintKey: string
  readonly field?: string
  readonly reason: string
}> {}

export interface BlueprintCelSpec {
  readonly uiVisibilityExpr?: string
  readonly transitionGuardExpr?: string
  readonly teamRoutingExpr?: string
  readonly priorityCalcExpr?: string
}

export interface BlueprintFormSection {
  readonly title: string
  readonly fields: ReadonlyArray<string>
}

export interface BlueprintDefinition<A, I = A> {
  readonly key: string
  readonly majorVersion: number
  readonly minorVersion: number
  readonly kind: BlueprintKind
  readonly title: string
  readonly description: string
  readonly characteristicsSchema: Schema.Schema<A, I>
  readonly uiSections: ReadonlyArray<BlueprintFormSection>
  readonly celRules: BlueprintCelSpec
  readonly fulfillmentWorkflowName: string
  readonly maxAutonomyTier: AutonomyTier
  readonly gitopsSourceRef: string
}

export interface CompiledBlueprintManifest {
  readonly key: string
  readonly majorVersion: number
  readonly minorVersion: number
  readonly kind: BlueprintKind
  readonly status: BlueprintStatus
  readonly title: string
  readonly description: string
  readonly jsonSchemaObj: Record<string, unknown>
  readonly jsonSchema: string
  readonly uiFormLayoutJson: string
  readonly celRules: Required<BlueprintCelSpec>
  readonly fulfillmentWorkflowName: string
  readonly maxAutonomyTier: AutonomyTier
  readonly gitopsSourceRef: string
}

export interface TenantSubtypePatch {
  readonly tenantId: string
  readonly blueprintKey: string
  readonly compatibleMajorVersion: number
  readonly autonomyCap?: AutonomyTier
  readonly propertyConstraints?: Record<
    string,
    {
      readonly enum?: ReadonlyArray<string>
      readonly minimum?: number
      readonly maximum?: number
    }
  >
  readonly dropRequiredFields?: ReadonlyArray<string>
  readonly extraTransitionGuardExpr?: string
}

const KEY_PATTERN = /^[a-z][a-z0-9_.-]{2,63}$/
const MAX_PROTO_INT32 = 2_147_483_647
const MAX_CEL_UTF8_BYTES = 2048
const utf8Encoder = new TextEncoder()

const VALID_AUTONOMY_TIERS = new Set<AutonomyTier>([
  AutonomyTier.AUTONOMY_TIER_DISABLED,
  AutonomyTier.AUTONOMY_TIER_0_OBSERVE,
  AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
  AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
  AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS,
])

const VALID_BLUEPRINT_KINDS = new Set<BlueprintKind>([
  BlueprintKind.CATALOG_SPEC,
  BlueprintKind.RESOURCE_SPEC,
  BlueprintKind.WORK_ITEM_EXTENSION,
  BlueprintKind.GRAPH_NODE_CLASS,
  BlueprintKind.RUNBOOK_WORKFLOW,
])

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

/**
 * Normalizes Draft-07 keywords emitted by `effect/JSONSchema` into clean
 * JSON Schema Draft 2020-12 (`$defs`, `#/$defs/...`, and `prefixItems` for tuples).
 */
const normalizeDraft202012Node = (node: unknown): unknown => {
  if (Array.isArray(node)) {
    return node.map(normalizeDraft202012Node)
  }
  if (!isRecord(node)) {
    return node
  }
  const out: Record<string, unknown> = {}
  for (const [k, rawVal] of Object.entries(node)) {
    if (k === "definitions" && isRecord(rawVal)) {
      const existingDefs = isRecord(out["$defs"]) ? (out["$defs"] as Record<string, unknown>) : {}
      const normalizedDefs: Record<string, unknown> = { ...existingDefs }
      for (const [defKey, defVal] of Object.entries(rawVal)) {
        normalizedDefs[defKey] = normalizeDraft202012Node(defVal)
      }
      out["$defs"] = normalizedDefs
      continue
    }
    if (k === "$ref" && typeof rawVal === "string" && rawVal.startsWith("#/definitions/")) {
      out["$ref"] = `#/$defs/${rawVal.slice("#/definitions/".length)}`
      continue
    }
    if (k === "items" && Array.isArray(rawVal)) {
      out["prefixItems"] = rawVal.map(normalizeDraft202012Node)
      if (Object.hasOwn(node, "additionalItems")) {
        out["items"] = normalizeDraft202012Node(node["additionalItems"])
      }
      continue
    }
    if (k === "additionalItems" && Array.isArray(node["items"])) {
      continue
    }
    out[k] = normalizeDraft202012Node(rawVal)
  }
  return out
}

/**
 * Resolves local `#/$defs/...` (or `#/definitions/...`) JSON Pointers (RFC-6901)
 * cycle-safely while preserving sibling Draft 2020-12 keywords.
 */
const resolveLocalJsonSchemaRef = (
  rootSchema: Record<string, unknown>,
  node: Record<string, unknown>,
  visited: ReadonlySet<string> = new Set(),
): Record<string, unknown> | null => {
  const ref = node["$ref"]
  if (typeof ref !== "string") {
    return node
  }
  if (!ref.startsWith("#/")) {
    return null
  }
  if (visited.has(ref)) {
    return null
  }
  const pointerSegments = ref
    .slice(2)
    .split("/")
    .map((seg) => seg.replace(/~1/g, "/").replace(/~0/g, "~"))

  let cursor: unknown = rootSchema
  for (const seg of pointerSegments) {
    if (!isRecord(cursor) || !Object.hasOwn(cursor, seg)) {
      return null
    }
    cursor = cursor[seg]
  }
  if (!isRecord(cursor)) {
    return null
  }
  const nextVisited = new Set(visited)
  nextVisited.add(ref)
  const resolvedTarget = resolveLocalJsonSchemaRef(rootSchema, cursor, nextVisited)
  if (!resolvedTarget) {
    return null
  }
  const { $ref: _ignored, ...siblingKeywords } = node
  return {
    ...resolvedTarget,
    ...siblingKeywords,
  }
}

const extractBaseAllowedStringLiterals = (
  rootSchema: Record<string, unknown>,
  prop: Record<string, unknown>,
): ReadonlySet<string> | null => {
  if (Array.isArray(prop["enum"])) {
    const vals = prop["enum"]
    if (vals.every((v) => typeof v === "string")) {
      return new Set(vals as ReadonlyArray<string>)
    }
    return null
  }
  if (typeof prop["const"] === "string") {
    return new Set([prop["const"]])
  }
  const unionBranches = Array.isArray(prop["anyOf"])
    ? prop["anyOf"]
    : Array.isArray(prop["oneOf"])
      ? prop["oneOf"]
      : null
  if (unionBranches && unionBranches.length > 0) {
    const collected = new Set<string>()
    for (const rawBranch of unionBranches) {
      if (!isRecord(rawBranch)) {
        return null
      }
      const branch = resolveLocalJsonSchemaRef(rootSchema, rawBranch)
      if (!branch) {
        return null
      }
      const branchLiterals = extractBaseAllowedStringLiterals(rootSchema, branch)
      if (!branchLiterals) {
        return null
      }
      for (const lit of branchLiterals) {
        collected.add(lit)
      }
    }
    return collected
  }
  return null
}

export const defineBlueprint = <A, I>(
  def: BlueprintDefinition<A, I>,
): BlueprintDefinition<A, I> => def

/**
 * Compiles an Effect Schema-backed Blueprint definition into a deterministic
 * JSON Schema Draft 2020-12 manifest ready for `CatalogService.ApplyBlueprint`.
 */
export const compileBlueprintManifest = <A, I>(
  def: BlueprintDefinition<A, I>,
): Effect.Effect<CompiledBlueprintManifest, BlueprintCompileError> =>
  Effect.gen(function* () {
    if (!KEY_PATTERN.test(def.key)) {
      return yield* Effect.fail(
        new BlueprintCompileError({
          blueprintKey: def.key,
          reason: "Blueprint key must match ^[a-z][a-z0-9_.-]{2,63}$",
        }),
      )
    }
    if (
      !Number.isSafeInteger(def.majorVersion) ||
      def.majorVersion < 1 ||
      def.majorVersion > MAX_PROTO_INT32 ||
      !Number.isSafeInteger(def.minorVersion) ||
      def.minorVersion < 0 ||
      def.minorVersion > MAX_PROTO_INT32
    ) {
      return yield* Effect.fail(
        new BlueprintCompileError({
          blueprintKey: def.key,
          reason:
            "majorVersion (>= 1) and minorVersion (>= 0) must be safe 32-bit integers",
        }),
      )
    }
    if (!VALID_BLUEPRINT_KINDS.has(def.kind)) {
      return yield* Effect.fail(
        new BlueprintCompileError({
          blueprintKey: def.key,
          reason: `Blueprint kind must be an explicit BlueprintKind (received ${String(def.kind)})`,
        }),
      )
    }
    if (!VALID_AUTONOMY_TIERS.has(def.maxAutonomyTier)) {
      return yield* Effect.fail(
        new BlueprintCompileError({
          blueprintKey: def.key,
          reason: `Blueprint maxAutonomyTier must be an explicit AutonomyTier (received ${String(def.maxAutonomyTier)})`,
        }),
      )
    }

    const generatedRaw = JSONSchema.make(def.characteristicsSchema) as unknown
    const normalized = normalizeDraft202012Node(generatedRaw)
    if (!isRecord(normalized)) {
      return yield* Effect.fail(
        new BlueprintCompileError({
          blueprintKey: def.key,
          reason: "Compiled characteristicsSchema did not produce a JSON Schema object",
        }),
      )
    }

    const jsonSchemaObj: Record<string, unknown> = {
      ...normalized,
      $schema: "https://json-schema.org/draft/2020-12/schema",
    }

    const resolvedRoot = resolveLocalJsonSchemaRef(jsonSchemaObj, jsonSchemaObj)
    if (!resolvedRoot) {
      return yield* Effect.fail(
        new BlueprintCompileError({
          blueprintKey: def.key,
          reason: "Root JSON Schema contains an unresolvable or cyclic $ref",
        }),
      )
    }
    const rootProps = isRecord(resolvedRoot["properties"])
      ? (resolvedRoot["properties"] as Record<string, unknown>)
      : {}

    for (const section of def.uiSections) {
      for (const fieldName of section.fields) {
        if (!Object.hasOwn(rootProps, fieldName)) {
          return yield* Effect.fail(
            new BlueprintCompileError({
              blueprintKey: def.key,
              reason: `UI section "${section.title}" references unknown schema field "${fieldName}"`,
            }),
          )
        }
      }
    }

    const celRules: Required<BlueprintCelSpec> = {
      uiVisibilityExpr: def.celRules.uiVisibilityExpr ?? "true",
      transitionGuardExpr: def.celRules.transitionGuardExpr ?? "true",
      teamRoutingExpr: def.celRules.teamRoutingExpr ?? "",
      priorityCalcExpr: def.celRules.priorityCalcExpr ?? "",
    }

    for (const [ruleName, expr] of Object.entries(celRules)) {
      if (utf8Encoder.encode(expr).byteLength > MAX_CEL_UTF8_BYTES) {
        return yield* Effect.fail(
          new BlueprintCompileError({
            blueprintKey: def.key,
            reason: `CEL expression ${ruleName} exceeds ${MAX_CEL_UTF8_BYTES}-byte UTF-8 cost guard`,
          }),
        )
      }
    }

    return {
      key: def.key,
      majorVersion: def.majorVersion,
      minorVersion: def.minorVersion,
      kind: def.kind,
      status: BlueprintStatus.PUBLISHED,
      title: def.title,
      description: def.description,
      jsonSchemaObj,
      jsonSchema: JSON.stringify(jsonSchemaObj),
      uiFormLayoutJson: JSON.stringify({ sections: def.uiSections }),
      celRules,
      fulfillmentWorkflowName: def.fulfillmentWorkflowName,
      maxAutonomyTier: def.maxAutonomyTier,
      gitopsSourceRef: def.gitopsSourceRef,
    }
  })

/**
 * Validates Layer-2 Tenant Override Subtype Discipline (ADR 0004 & ADR 0008):
 *   - Tenant overrides MAY narrow allowed enums, tighten min/max bounds, add an
 *     extra transition CEL guard, and cap autonomy strictly at or below the
 *     Layer-1 provider Blueprint.
 *   - Tenant overrides MUST NEVER drop base required fields, reference unknown
 *     fields, widen enums/bounds, introduce inverted/impossible bounds, or
 *     escalate autonomy above Layer-1 `maxAutonomyTier`.
 */
export const validateLayer2SubtypeOverride = (
  base: CompiledBlueprintManifest,
  patch: TenantSubtypePatch,
): Effect.Effect<string, BlueprintSubtypeViolationError> =>
  Effect.gen(function* () {
    if (patch.blueprintKey !== base.key || patch.compatibleMajorVersion !== base.majorVersion) {
      return yield* Effect.fail(
        new BlueprintSubtypeViolationError({
          blueprintKey: patch.blueprintKey,
          reason: `Override major version (${patch.compatibleMajorVersion}) must match base (${base.key}@v${base.majorVersion})`,
        }),
      )
    }

    if (patch.dropRequiredFields && patch.dropRequiredFields.length > 0) {
      return yield* Effect.fail(
        new BlueprintSubtypeViolationError({
          blueprintKey: base.key,
          field: patch.dropRequiredFields[0],
          reason: "Layer-2 tenant overrides cannot remove Layer-1 required fields",
        }),
      )
    }

    if (patch.autonomyCap !== undefined) {
      if (!VALID_AUTONOMY_TIERS.has(patch.autonomyCap)) {
        return yield* Effect.fail(
          new BlueprintSubtypeViolationError({
            blueprintKey: base.key,
            reason: `Layer-2 autonomyCap (${String(patch.autonomyCap)}) must be a valid explicit AutonomyTier`,
          }),
        )
      }
      if (patch.autonomyCap > base.maxAutonomyTier) {
        return yield* Effect.fail(
          new BlueprintSubtypeViolationError({
            blueprintKey: base.key,
            reason: `Layer-2 autonomyCap (${patch.autonomyCap}) cannot exceed Layer-1 maxAutonomyTier (${base.maxAutonomyTier})`,
          }),
        )
      }
    }

    if (patch.extraTransitionGuardExpr !== undefined) {
      if (utf8Encoder.encode(patch.extraTransitionGuardExpr).byteLength > MAX_CEL_UTF8_BYTES) {
        return yield* Effect.fail(
          new BlueprintSubtypeViolationError({
            blueprintKey: base.key,
            reason: `extraTransitionGuardExpr exceeds ${MAX_CEL_UTF8_BYTES}-byte UTF-8 cost guard`,
          }),
        )
      }
    }

    const resolvedRoot = resolveLocalJsonSchemaRef(base.jsonSchemaObj, base.jsonSchemaObj)
    if (!resolvedRoot) {
      return yield* Effect.fail(
        new BlueprintSubtypeViolationError({
          blueprintKey: base.key,
          reason: "Base Blueprint JSON Schema contains an unresolvable or cyclic root $ref",
        }),
      )
    }

    const baseProps = isRecord(resolvedRoot["properties"])
      ? (resolvedRoot["properties"] as Record<string, unknown>)
      : {}

    for (const [field, constraint] of Object.entries(patch.propertyConstraints ?? {})) {
      if (!Object.hasOwn(baseProps, field)) {
        return yield* Effect.fail(
          new BlueprintSubtypeViolationError({
            blueprintKey: base.key,
            field,
            reason: `Unknown property "${field}" does not exist on base Blueprint ${base.key}`,
          }),
        )
      }
      const rawBaseProp = baseProps[field]
      if (!isRecord(rawBaseProp)) {
        return yield* Effect.fail(
          new BlueprintSubtypeViolationError({
            blueprintKey: base.key,
            field,
            reason: `Base property "${field}" is not a JSON Schema object`,
          }),
        )
      }
      const baseProp = resolveLocalJsonSchemaRef(base.jsonSchemaObj, rawBaseProp)
      if (!baseProp) {
        return yield* Effect.fail(
          new BlueprintSubtypeViolationError({
            blueprintKey: base.key,
            field,
            reason: `Base property "${field}" contains an unresolvable or cyclic $ref`,
          }),
        )
      }

      if (constraint.enum !== undefined) {
        if (constraint.enum.length === 0) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: "Override enum constraint cannot be empty",
            }),
          )
        }
        const allowedSet = extractBaseAllowedStringLiterals(base.jsonSchemaObj, baseProp)
        if (!allowedSet) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: `Cannot apply enum override to non-enum/literal base property "${field}"`,
            }),
          )
        }
        for (const candidate of constraint.enum) {
          if (!allowedSet.has(candidate)) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Enum value "${candidate}" widens Layer-1 enum [${Array.from(allowedSet).join(", ")}]`,
              }),
            )
          }
        }
      }

      const hasMin = constraint.minimum !== undefined
      const hasMax = constraint.maximum !== undefined
      if (hasMin || hasMax) {
        const baseType = baseProp["type"]
        if (baseType !== "number" && baseType !== "integer") {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: `Numeric bounds cannot be applied to non-numeric property "${field}" (type=${String(baseType)})`,
            }),
          )
        }
        const isInt = baseType === "integer"

        if (hasMin) {
          const minVal = constraint.minimum!
          if (!Number.isFinite(minVal) || (isInt && !Number.isInteger(minVal))) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override minimum (${String(minVal)}) must be a finite ${isInt ? "integer" : "number"}`,
              }),
            )
          }
        }
        if (hasMax) {
          const maxVal = constraint.maximum!
          if (!Number.isFinite(maxVal) || (isInt && !Number.isInteger(maxVal))) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override maximum (${String(maxVal)}) must be a finite ${isInt ? "integer" : "number"}`,
              }),
            )
          }
        }

        if (hasMin && hasMax && constraint.minimum! > constraint.maximum!) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: `Override minimum (${constraint.minimum}) cannot exceed override maximum (${constraint.maximum})`,
            }),
          )
        }

        const baseMin = typeof baseProp["minimum"] === "number" ? baseProp["minimum"] : undefined
        const baseExMin =
          typeof baseProp["exclusiveMinimum"] === "number"
            ? baseProp["exclusiveMinimum"]
            : undefined
        const baseMax = typeof baseProp["maximum"] === "number" ? baseProp["maximum"] : undefined
        const baseExMax =
          typeof baseProp["exclusiveMaximum"] === "number"
            ? baseProp["exclusiveMaximum"]
            : undefined

        if (hasMin) {
          const minVal = constraint.minimum!
          if (baseMin !== undefined && minVal < baseMin) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override minimum (${minVal}) cannot be lower than base minimum (${baseMin})`,
              }),
            )
          }
          if (baseExMin !== undefined && minVal <= baseExMin) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override minimum (${minVal}) must be strictly greater than base exclusiveMinimum (${baseExMin})`,
              }),
            )
          }
          if (baseMax !== undefined && minVal > baseMax) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override minimum (${minVal}) exceeds base maximum (${baseMax})`,
              }),
            )
          }
          if (baseExMax !== undefined && minVal >= baseExMax) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override minimum (${minVal}) must be strictly less than base exclusiveMaximum (${baseExMax})`,
              }),
            )
          }
        }

        if (hasMax) {
          const maxVal = constraint.maximum!
          if (baseMax !== undefined && maxVal > baseMax) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override maximum (${maxVal}) cannot exceed base maximum (${baseMax})`,
              }),
            )
          }
          if (baseExMax !== undefined && maxVal >= baseExMax) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override maximum (${maxVal}) must be strictly less than base exclusiveMaximum (${baseExMax})`,
              }),
            )
          }
          if (baseMin !== undefined && maxVal < baseMin) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override maximum (${maxVal}) is below base minimum (${baseMin})`,
              }),
            )
          }
          if (baseExMin !== undefined && maxVal <= baseExMin) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override maximum (${maxVal}) must be strictly greater than base exclusiveMinimum (${baseExMin})`,
              }),
            )
          }
        }
      }
    }

    const serializedOverride: Record<string, unknown> = {
      compatibleMajorVersion: patch.compatibleMajorVersion,
      propertyConstraints: patch.propertyConstraints ?? {},
    }
    if (patch.autonomyCap !== undefined) {
      serializedOverride["autonomyCap"] = patch.autonomyCap
    }
    if (patch.extraTransitionGuardExpr !== undefined) {
      serializedOverride["extraTransitionGuardExpr"] = patch.extraTransitionGuardExpr
    }

    return JSON.stringify(serializedOverride)
  })

// =============================================================================
// Canonical Day-1 Reference Blueprints (Effect Schema Powered)
// =============================================================================

export const K8sNamespaceCharacteristics = Schema.Struct({
  namespace_slug: Schema.String.pipe(Schema.pattern(/^[a-z0-9-]{3,32}$/)),
  environment: Schema.Literal("dev", "staging", "production"),
  cpu_quota_cores: Schema.Number.pipe(
    Schema.int(),
    Schema.greaterThanOrEqualTo(2),
    Schema.lessThanOrEqualTo(64),
  ),
  cost_center: Schema.String.pipe(Schema.minLength(3)),
})

export const k8sNamespaceBlueprint = defineBlueprint({
  key: "k8s.namespace.provision",
  majorVersion: 1,
  minorVersion: 2,
  kind: BlueprintKind.CATALOG_SPEC,
  title: "Provision Isolated Kubernetes Namespace",
  description:
    "Creates a NetworkPolicy-isolated namespace, OpenBao ExternalSecret binding, and ArgoCD ApplicationSet target.",
  characteristicsSchema: K8sNamespaceCharacteristics,
  uiSections: [
    {
      title: "Namespace Quota & Isolation",
      fields: ["namespace_slug", "environment", "cpu_quota_cores", "cost_center"],
    },
  ],
  celRules: {
    transitionGuardExpr: `to_state != "RESOLVED" || fields["namespace_slug"] != ""`,
    teamRoutingExpr: `environment == "production" ? "team-platform-k8s" : "team-sre-payments"`,
  },
  fulfillmentWorkflowName: "provisionK8sNamespaceWorkflow",
  maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
  gitopsSourceRef:
    "git::https://github.com/nordiccloud/openmsp-blueprints//catalog/k8s-namespace@v1.2.0",
})

export const ArgoCdRollbackCharacteristics = Schema.Struct({
  target_sid_uri: Schema.String.pipe(Schema.minLength(5)),
  target_revision: Schema.String.pipe(Schema.pattern(/^[a-f0-9]{7,40}$/)),
  verify_prometheus_query: Schema.String.pipe(Schema.minLength(3)),
})

export const argoCdRollbackBlueprint = defineBlueprint({
  key: "gitops.argocd.rollback",
  majorVersion: 1,
  minorVersion: 0,
  kind: BlueprintKind.RUNBOOK_WORKFLOW,
  title: "ArgoCD Revision Rollback & Health Verification",
  description:
    "Reverts an ArgoCD Application to a known-good Git commit SHA and verifies Prometheus 5xx SLO recovery.",
  characteristicsSchema: ArgoCdRollbackCharacteristics,
  uiSections: [
    {
      title: "Rollback Target",
      fields: ["target_sid_uri", "target_revision", "verify_prometheus_query"],
    },
  ],
  celRules: {
    transitionGuardExpr: `to_state != "CLOSED" || from_state == "RESOLVED"`,
    teamRoutingExpr: `"team-sre-payments"`,
  },
  fulfillmentWorkflowName: "argoCdRollbackRemediationWorkflow",
  maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS,
  gitopsSourceRef:
    "git::https://github.com/nordiccloud/openmsp-blueprints//runbooks/argocd-rollback@v1.0.0",
})

export const JitRoleAccessCharacteristics = Schema.Struct({
  role_slug: Schema.Literal("db-readonly", "logs-investigator", "release-approver"),
  duration_hours: Schema.Number.pipe(
    Schema.int(),
    Schema.greaterThanOrEqualTo(1),
    Schema.lessThanOrEqualTo(24),
  ),
  business_reason: Schema.String.pipe(Schema.minLength(8)),
})

export const jitRoleAccessBlueprint = defineBlueprint({
  key: "iam.zitadel.jit-group",
  majorVersion: 1,
  minorVersion: 1,
  kind: BlueprintKind.CATALOG_SPEC,
  title: "Time-Boxed Zitadel OIDC Role Grant",
  description: "Grants temporary OIDC group membership with automatic SpiceDB tuple expiry.",
  characteristicsSchema: JitRoleAccessCharacteristics,
  uiSections: [
    {
      title: "Access Scope",
      fields: ["role_slug", "duration_hours", "business_reason"],
    },
  ],
  celRules: {
    transitionGuardExpr: "true",
    teamRoutingExpr: `"team-platform-k8s"`,
  },
  fulfillmentWorkflowName: "grantTimeBoxedRoleWorkflow",
  maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
  gitopsSourceRef:
    "git::https://github.com/nordiccloud/openmsp-blueprints//catalog/jit-role@v1.1.0",
})
