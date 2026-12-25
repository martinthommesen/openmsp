import { AutonomyTier, BlueprintKind, BlueprintStatus, DEMO_IDS, newUuidV7 } from "@openmsp/rpc-contracts"
import { Data, Effect, JSONSchema, Schema } from "effect"

import {
  type JsonSchemaPropertySpec,
  type NormalizedBlueprintPropertySpec,
  parseAndNormalizeBlueprintSchema,
  isValidUuid,
} from "./validation.js"

export { parseBlueprintPayload, stringifyBlueprintPayload } from "./payload.js"

export {
  type BlueprintScalarType,
  BlueprintSchemaUnsupportedError,
  type BlueprintSchemaValidationFailure,
  type BlueprintSchemaValidationResult,
  type BlueprintSchemaValidationSuccess,
  coerceBlueprintFieldValue,
  conjoinNormalizedProperties,
  countUnicodeCodePoints,
  isValidEmailAddress,
  isValidHostUrl,
  isValidHttpsUrl,
  isValidIsoDate,
  isValidRfc3986Uri,
  isValidUuid,
  type JsonSchemaPropertySpec,
  type NormalizedBlueprintPropertySpec,
  type NormalizedBlueprintSchema,
  parseAndNormalizeBlueprintSchema,
  SUPPORTED_PROPERTY_SCHEMA_KEYWORDS,
  SUPPORTED_ROOT_SCHEMA_KEYWORDS,
  typedUniqueItemKey,
  validateBlueprintPayload,
  validateBlueprintPropertyValue,
} from "./validation.js"

export class BlueprintCompileError extends Data.TaggedError("BlueprintCompileError")<{
  readonly blueprintKey: string
  readonly reason: string
}> {
  override get message() { return this.reason }
}

export class BlueprintSubtypeViolationError extends Data.TaggedError("BlueprintSubtypeViolationError")<{
  readonly blueprintKey: string
  readonly field?: string
  readonly reason: string
}> {
  override get message() { return this.reason }
}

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

export interface TenantPropertyConstraint {
  readonly enum?: ReadonlyArray<string>
  readonly const?: string | number | boolean
  readonly minimum?: number
  readonly maximum?: number
  readonly exclusiveMinimum?: number
  readonly exclusiveMaximum?: number
  readonly minLength?: number
  readonly maxLength?: number
  readonly pattern?: string
  readonly format?: string
  readonly minItems?: number
  readonly maxItems?: number
  readonly uniqueItems?: boolean
  readonly items?: JsonSchemaPropertySpec
  readonly title?: string
  readonly description?: string
}

export interface TenantBlueprintOverrideManifest {
  readonly tenantId: string
  readonly blueprintKey: string
  readonly compatibleMajorVersion: number
  readonly autonomyCap?: AutonomyTier
  readonly propertyConstraints?: Record<string, TenantPropertyConstraint>
  readonly dropRequiredFields?: ReadonlyArray<string>
  readonly extraTransitionGuardExpr?: string
  readonly idempotencyKey?: string
  readonly expectedOverrideId?: string
  readonly expectedOverrideVersion?: number
  readonly enabled?: boolean
  readonly additionalRequiredFields?: ReadonlyArray<string>
  readonly additionalProperties?: false
  readonly extraProperties?: Readonly<Record<string, JsonSchemaPropertySpec>>
  readonly extraUiVisibilityExpr?: string
  readonly extraTeamRoutingExpr?: string
  readonly extraPriorityCalcExpr?: string
}

export interface UpsertTenantBlueprintOverrideInput {
  readonly idempotencyKey: string
  readonly tenantId: string
  readonly blueprintKey: string
  readonly compatibleMajorVersion: number
  readonly expectedOverrideId?: string
  readonly expectedOverrideVersion?: number
  readonly schemaSubtypePatchJson: string
  readonly celGuardExtensions?: {
    readonly uiVisibilityExpr: string
    readonly transitionGuardExpr: string
    readonly teamRoutingExpr: string
    readonly priorityCalcExpr: string
  }
  readonly autonomyCap?: AutonomyTier
  readonly enabled: boolean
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

const unescapeJsonPointerSegment = (seg: string): string =>
  seg.replace(/~1/g, "/").replace(/~0/g, "~")

const extractLocalDefKey = (ref: string): string | null => {
  const trimmed = ref.trim()
  let raw = ""
  if (trimmed.startsWith("#/$defs/")) {
    raw = trimmed.slice("#/$defs/".length)
  } else if (trimmed.startsWith("#/definitions/")) {
    raw = trimmed.slice("#/definitions/".length)
  } else {
    return null
  }
  if (!raw || raw.includes("/")) {
    return null
  }
  return unescapeJsonPointerSegment(raw)
}

const collectReferencedDefKeys = (node: unknown, out: Set<string>): void => {
  if (Array.isArray(node)) {
    for (const item of node) {
      collectReferencedDefKeys(item, out)
    }
    return
  }
  if (!isRecord(node)) {
    return
  }
  const ref = node["$ref"]
  if (typeof ref === "string") {
    const defKey = extractLocalDefKey(ref)
    if (defKey) {
      out.add(defKey)
    }
  }
  for (const [k, v] of Object.entries(node)) {
    if (k === "$defs" || k === "definitions") continue
    collectReferencedDefKeys(v, out)
  }
}

/**
 * Flattens root-level `$ref` definitions (emitted by Effect Schema whenever
 * `.annotations({ identifier: "..." })` is attached to a root `Schema.Struct`)
 * into a self-contained root `"type": "object"` Draft 2020-12 schema while
 * preserving `$defs` strictly for remaining nested property `$ref`s (`K12`).
 */
const flattenRootJsonSchemaRef = (
  rootSchema: Record<string, unknown>,
): { readonly ok: true; readonly schema: Record<string, unknown> } | { readonly ok: false; readonly reason: string } => {
  const allDefs: Record<string, unknown> = isRecord(rootSchema["$defs"])
    ? { ...(rootSchema["$defs"] as Record<string, unknown>) }
    : {}

  const resolveRootNode = (
    node: Record<string, unknown>,
    visited: ReadonlySet<string>,
  ): { readonly ok: true; readonly node: Record<string, unknown> } | { readonly ok: false; readonly reason: string } => {
    const rawRef = node["$ref"]
    if (typeof rawRef !== "string") {
      return { ok: true, node }
    }
    const ref = rawRef.trim()
    if (visited.has(ref)) {
      return { ok: false, reason: `Root JSON Schema contains cyclic $ref "${ref}"` }
    }
    const defKey = extractLocalDefKey(ref)
    if (!defKey || !Object.hasOwn(allDefs, defKey)) {
      return { ok: false, reason: `Root JSON Schema contains unresolvable $ref "${ref}"` }
    }
    const targetRaw = allDefs[defKey]
    if (!isRecord(targetRaw)) {
      return { ok: false, reason: `Root $ref target "${ref}" is not a JSON Schema object` }
    }
    const nextVisited = new Set(visited)
    nextVisited.add(ref)
    const resolvedTarget = resolveRootNode(targetRaw, nextVisited)
    if (!resolvedTarget.ok) {
      return resolvedTarget
    }

    const { $ref: _ignoredRef, $defs: _ignoredDefs, definitions: _ignoredLegacyDefs, ...siblings } = node
    const target = resolvedTarget.node
    const merged: Record<string, unknown> = { ...target }

    for (const [k, v] of Object.entries(siblings)) {
      if (k === "required" && Array.isArray(v)) {
        const prevReq = Array.isArray(merged["required"]) ? (merged["required"] as Array<unknown>) : []
        const seen = new Set(prevReq.map(String))
        const nextReq = [...prevReq]
        for (const r of v) {
          const rs = String(r)
          if (!seen.has(rs)) {
            seen.add(rs)
            nextReq.push(rs)
          }
        }
        merged["required"] = nextReq
        continue
      }
      if (k === "properties" && isRecord(v)) {
        const prevProps = isRecord(merged["properties"])
          ? (merged["properties"] as Record<string, unknown>)
          : {}
        merged["properties"] = { ...prevProps, ...v }
        continue
      }
      if (k === "additionalProperties" && typeof v === "boolean") {
        // Logical AND: never relax false to true
        if (merged["additionalProperties"] === false || v === false) {
          merged["additionalProperties"] = false
        } else {
          merged["additionalProperties"] = true
        }
        continue
      }
      merged[k] = v
    }

    return { ok: true, node: merged }
  }

  const resolved = resolveRootNode(rootSchema, new Set())
  if (!resolved.ok) {
    return resolved
  }

  const flattened: Record<string, unknown> = {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    ...resolved.node,
  }
  delete flattened["$ref"]
  delete flattened["$defs"]
  delete flattened["definitions"]

  if (flattened["type"] === undefined) {
    flattened["type"] = "object"
  }
  if (flattened["type"] !== "object") {
    return {
      ok: false,
      reason: `Blueprint root schema must resolve to type "object" (got ${String(flattened["type"])})`,
    }
  }

  // Retain `$defs` strictly for remaining transitively referenced nested `$ref`s.
  const reachable = new Set<string>()
  collectReferencedDefKeys(flattened, reachable)
  const queue = Array.from(reachable)
  while (queue.length > 0) {
    const defKey = queue.pop()!
    const defNode = allDefs[defKey]
    if (!defNode) continue
    const nested = new Set<string>()
    collectReferencedDefKeys(defNode, nested)
    for (const nk of nested) {
      if (!reachable.has(nk)) {
        reachable.add(nk)
        queue.push(nk)
      }
    }
  }

  if (reachable.size > 0) {
    const retainedDefs: Record<string, unknown> = {}
    for (const defKey of reachable) {
      if (Object.hasOwn(allDefs, defKey)) {
        retainedDefs[defKey] = allDefs[defKey]
      }
    }
    if (Object.keys(retainedDefs).length > 0) {
      flattened["$defs"] = retainedDefs
    }
  }

  return { ok: true, schema: flattened }
}

const extractBaseAllowedStringLiterals = (
  prop: NormalizedBlueprintPropertySpec,
): ReadonlySet<string> | null => {
  if (prop.enum && prop.enum.length > 0) {
    if (prop.enum.every((v) => typeof v === "string")) {
      return new Set(prop.enum as ReadonlyArray<string>)
    }
    return null
  }
  if (typeof prop.const === "string") {
    return new Set([prop.const])
  }
  const branches = prop.anyOf ?? prop.oneOf
  if (branches && branches.length > 0) {
    const collected = new Set<string>()
    for (const branch of branches) {
      const branchLiterals = extractBaseAllowedStringLiterals(branch)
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
 * Compiles an Effect Schema (`Schema.Struct(...)`, with or without a root
 * `.annotations({ identifier: "..." })`) into a self-contained root
 * `"type": "object"` Draft 2020-12 JSON Schema accepted by both Go's
 * `ParseAndValidateSchemaSpec` and browser `DynamicBlueprintForm` (`K12`).
 */
export const compileBlueprintSchema = <A, I>(
  characteristicsSchema: Schema.Schema<A, I>,
  blueprintKey = "blueprint",
): Effect.Effect<Record<string, unknown>, BlueprintCompileError> =>
  Effect.gen(function* () {
    const generatedRaw = JSONSchema.make(characteristicsSchema) as unknown
    const normalized = normalizeDraft202012Node(generatedRaw)
    if (!isRecord(normalized)) {
      return yield* Effect.fail(
        new BlueprintCompileError({
          blueprintKey,
          reason: "Compiled characteristicsSchema did not produce a JSON Schema object",
        }),
      )
    }

    const flattenedResult = flattenRootJsonSchemaRef({
      ...normalized,
      $schema: "https://json-schema.org/draft/2020-12/schema",
    })
    if (!flattenedResult.ok) {
      return yield* Effect.fail(
        new BlueprintCompileError({
          blueprintKey,
          reason: flattenedResult.reason,
        }),
      )
    }

    try {
      parseAndNormalizeBlueprintSchema(flattenedResult.schema)
    } catch (err) {
      return yield* Effect.fail(
        new BlueprintCompileError({
          blueprintKey,
          reason: err instanceof Error ? err.message : String(err),
        }),
      )
    }

    return flattenedResult.schema
  })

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

    const jsonSchemaObj = yield* compileBlueprintSchema(def.characteristicsSchema, def.key)

    const rootProps = isRecord(jsonSchemaObj["properties"])
      ? (jsonSchemaObj["properties"] as Record<string, unknown>)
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
 * Validates Layer-2 Tenant Override Subtype Discipline (ADR 0004 & ADR 0008) and
 * compiles the override into the exact Draft 2020-12 `schemaSubtypePatchJson`
 * format accepted by Go's `MergeLayer2Schema` / `ApplyTenantBlueprintOverride` (`K12`).
 */
export const compileTenantOverridePatchJson = (
  base: CompiledBlueprintManifest,
  manifest: TenantBlueprintOverrideManifest,
): Effect.Effect<string, BlueprintSubtypeViolationError> =>
  Effect.gen(function* () {
    if (manifest.blueprintKey !== base.key || manifest.compatibleMajorVersion !== base.majorVersion) {
      return yield* Effect.fail(
        new BlueprintSubtypeViolationError({
          blueprintKey: manifest.blueprintKey,
          reason: `Override major version (${manifest.compatibleMajorVersion}) must match base (${base.key}@v${base.majorVersion})`,
        }),
      )
    }

    if (manifest.dropRequiredFields && manifest.dropRequiredFields.length > 0) {
      return yield* Effect.fail(
        new BlueprintSubtypeViolationError({
          blueprintKey: base.key,
          field: manifest.dropRequiredFields[0],
          reason: "Layer-2 tenant overrides cannot remove Layer-1 required fields",
        }),
      )
    }

    if (manifest.autonomyCap !== undefined) {
      if (!VALID_AUTONOMY_TIERS.has(manifest.autonomyCap)) {
        return yield* Effect.fail(
          new BlueprintSubtypeViolationError({
            blueprintKey: base.key,
            reason: `Layer-2 autonomyCap (${String(manifest.autonomyCap)}) must be a valid explicit AutonomyTier`,
          }),
        )
      }
      if (manifest.autonomyCap > base.maxAutonomyTier) {
        return yield* Effect.fail(
          new BlueprintSubtypeViolationError({
            blueprintKey: base.key,
            reason: `Layer-2 autonomyCap (${manifest.autonomyCap}) cannot exceed Layer-1 maxAutonomyTier (${base.maxAutonomyTier})`,
          }),
        )
      }
    }

    for (const [celName, celExpr] of [
      ["extraTransitionGuardExpr", manifest.extraTransitionGuardExpr],
      ["extraUiVisibilityExpr", manifest.extraUiVisibilityExpr],
      ["extraTeamRoutingExpr", manifest.extraTeamRoutingExpr],
      ["extraPriorityCalcExpr", manifest.extraPriorityCalcExpr],
    ] as const) {
      if (celExpr !== undefined && utf8Encoder.encode(celExpr).byteLength > MAX_CEL_UTF8_BYTES) {
        return yield* Effect.fail(
          new BlueprintSubtypeViolationError({
            blueprintKey: base.key,
            reason: `${celName} exceeds ${MAX_CEL_UTF8_BYTES}-byte UTF-8 cost guard`,
          }),
        )
      }
    }

    let normalizedBase: ReturnType<typeof parseAndNormalizeBlueprintSchema>
    try {
      normalizedBase = parseAndNormalizeBlueprintSchema(base.jsonSchemaObj)
    } catch (err) {
      return yield* Effect.fail(
        new BlueprintSubtypeViolationError({
          blueprintKey: base.key,
          reason:
            err instanceof Error
              ? `Base Blueprint JSON Schema is invalid: ${err.message}`
              : "Base Blueprint JSON Schema is invalid",
        }),
      )
    }

    const patchProperties: Record<string, Record<string, unknown>> = {}

    for (const [field, constraint] of Object.entries(manifest.propertyConstraints ?? {})) {
      const baseProp = normalizedBase.properties.get(field)
      if (!baseProp) {
        return yield* Effect.fail(
          new BlueprintSubtypeViolationError({
            blueprintKey: base.key,
            field,
            reason: `Unknown property "${field}" does not exist on base Blueprint ${base.key}`,
          }),
        )
      }

      const propPatch: Record<string, unknown> = {}
      if (baseProp.type) {
        propPatch["type"] = baseProp.type
      }
      if (constraint.title !== undefined) {
        propPatch["title"] = constraint.title
      }
      if (constraint.description !== undefined) {
        propPatch["description"] = constraint.description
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
        const allowedSet = extractBaseAllowedStringLiterals(baseProp)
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
        propPatch["type"] = baseProp.type ?? "string"
        propPatch["enum"] = [...constraint.enum]
      }

      if (constraint.const !== undefined) {
        propPatch["const"] = constraint.const
      }

      const hasMin = constraint.minimum !== undefined
      const hasMax = constraint.maximum !== undefined
      const hasExMin = constraint.exclusiveMinimum !== undefined
      const hasExMax = constraint.exclusiveMaximum !== undefined
      if (hasMin || hasMax || hasExMin || hasExMax) {
        const baseType = baseProp.type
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
        for (const [boundName, boundVal] of [
          ["minimum", constraint.minimum],
          ["maximum", constraint.maximum],
          ["exclusiveMinimum", constraint.exclusiveMinimum],
          ["exclusiveMaximum", constraint.exclusiveMaximum],
        ] as const) {
          if (boundVal !== undefined) {
            if (!Number.isFinite(boundVal) || (isInt && !Number.isInteger(boundVal))) {
              return yield* Effect.fail(
                new BlueprintSubtypeViolationError({
                  blueprintKey: base.key,
                  field,
                  reason: `Override ${boundName} (${String(boundVal)}) must be a finite ${isInt ? "integer" : "number"}`,
                }),
              )
            }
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
        if (hasExMin && hasExMax && constraint.exclusiveMinimum! >= constraint.exclusiveMaximum!) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: `Override exclusiveMinimum (${constraint.exclusiveMinimum}) must be less than exclusiveMaximum (${constraint.exclusiveMaximum})`,
            }),
          )
        }

        const baseMin = baseProp.minimum
        const baseExMin = baseProp.exclusiveMinimum
        const baseMax = baseProp.maximum
        const baseExMax = baseProp.exclusiveMaximum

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
          propPatch["minimum"] = minVal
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
          propPatch["maximum"] = maxVal
        }

        if (hasExMin) {
          const exMinVal = constraint.exclusiveMinimum!
          if (baseExMin !== undefined && exMinVal < baseExMin) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override exclusiveMinimum (${exMinVal}) cannot be lower than base exclusiveMinimum (${baseExMin})`,
              }),
            )
          }
          if (baseMin !== undefined && exMinVal < baseMin) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override exclusiveMinimum (${exMinVal}) cannot be lower than base minimum (${baseMin})`,
              }),
            )
          }
          if (baseMax !== undefined && exMinVal >= baseMax) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override exclusiveMinimum (${exMinVal}) must be less than base maximum (${baseMax})`,
              }),
            )
          }
          propPatch["exclusiveMinimum"] = exMinVal
        }

        if (hasExMax) {
          const exMaxVal = constraint.exclusiveMaximum!
          if (baseExMax !== undefined && exMaxVal > baseExMax) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override exclusiveMaximum (${exMaxVal}) cannot exceed base exclusiveMaximum (${baseExMax})`,
              }),
            )
          }
          if (baseMax !== undefined && exMaxVal > baseMax) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override exclusiveMaximum (${exMaxVal}) cannot exceed base maximum (${baseMax})`,
              }),
            )
          }
          if (baseMin !== undefined && exMaxVal <= baseMin) {
            return yield* Effect.fail(
              new BlueprintSubtypeViolationError({
                blueprintKey: base.key,
                field,
                reason: `Override exclusiveMaximum (${exMaxVal}) must be greater than base minimum (${baseMin})`,
              }),
            )
          }
          propPatch["exclusiveMaximum"] = exMaxVal
        }
      }

      if (constraint.minLength !== undefined) {
        if (!Number.isInteger(constraint.minLength) || constraint.minLength < 0) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: `Override minLength must be a non-negative integer`,
            }),
          )
        }
        if (baseProp.minLength !== undefined && constraint.minLength < baseProp.minLength) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: `Override minLength (${constraint.minLength}) cannot be lower than base minLength (${baseProp.minLength})`,
            }),
          )
        }
        propPatch["minLength"] = constraint.minLength
      }
      if (constraint.maxLength !== undefined) {
        if (!Number.isInteger(constraint.maxLength) || constraint.maxLength < 0) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: `Override maxLength must be a non-negative integer`,
            }),
          )
        }
        if (baseProp.maxLength !== undefined && constraint.maxLength > baseProp.maxLength) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: `Override maxLength (${constraint.maxLength}) cannot exceed base maxLength (${baseProp.maxLength})`,
            }),
          )
        }
        propPatch["maxLength"] = constraint.maxLength
      }
      if (constraint.pattern !== undefined) {
        propPatch["pattern"] = constraint.pattern
      }
      if (constraint.format !== undefined) {
        if (
          baseProp.format &&
          baseProp.format !== constraint.format &&
          !(baseProp.format === "uri" && (constraint.format === "url" || constraint.format === "https-url")) &&
          !(baseProp.format === "url" && constraint.format === "https-url")
        ) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: `Override cannot change base format "${baseProp.format}" to "${constraint.format}"`,
            }),
          )
        }
        propPatch["format"] = constraint.format
      }
      if (constraint.minItems !== undefined) {
        if (baseProp.minItems !== undefined && constraint.minItems < baseProp.minItems) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: `Override minItems (${constraint.minItems}) cannot be lower than base minItems (${baseProp.minItems})`,
            }),
          )
        }
        propPatch["minItems"] = constraint.minItems
      }
      if (constraint.maxItems !== undefined) {
        if (baseProp.maxItems !== undefined && constraint.maxItems > baseProp.maxItems) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field,
              reason: `Override maxItems (${constraint.maxItems}) cannot exceed base maxItems (${baseProp.maxItems})`,
            }),
          )
        }
        propPatch["maxItems"] = constraint.maxItems
      }
      if (constraint.uniqueItems) {
        propPatch["uniqueItems"] = true
      }
      if (constraint.items !== undefined) {
        propPatch["items"] = constraint.items
      }

      patchProperties[field] = propPatch
    }

    for (const [extraKey, extraSpec] of Object.entries(manifest.extraProperties ?? {})) {
      if (normalizedBase.properties.has(extraKey)) {
        return yield* Effect.fail(
          new BlueprintSubtypeViolationError({
            blueprintKey: base.key,
            field: extraKey,
            reason: `extraProperties "${extraKey}" already exists on base Blueprint; use propertyConstraints to narrow it`,
          }),
        )
      }
      patchProperties[extraKey] = { ...extraSpec }
    }

    const patchSchema: Record<string, unknown> = {
      type: "object",
      properties: patchProperties,
    }

    if (manifest.additionalRequiredFields && manifest.additionalRequiredFields.length > 0) {
      const uniqueReq: Array<string> = []
      const seenReq = new Set<string>()
      for (const reqKey of manifest.additionalRequiredFields) {
        const trimmed = reqKey.trim()
        if (!trimmed) continue
        if (!normalizedBase.properties.has(trimmed) && !Object.hasOwn(patchProperties, trimmed)) {
          return yield* Effect.fail(
            new BlueprintSubtypeViolationError({
              blueprintKey: base.key,
              field: trimmed,
              reason: `additionalRequiredFields references unknown property "${trimmed}"`,
            }),
          )
        }
        if (!seenReq.has(trimmed)) {
          seenReq.add(trimmed)
          uniqueReq.push(trimmed)
        }
      }
      if (uniqueReq.length > 0) {
        patchSchema["required"] = uniqueReq
      }
    }

    if (manifest.additionalProperties === false) {
      patchSchema["additionalProperties"] = false
    }

    try {
      parseAndNormalizeBlueprintSchema(patchSchema)
    } catch (err) {
      return yield* Effect.fail(
        new BlueprintSubtypeViolationError({
          blueprintKey: base.key,
          reason: err instanceof Error ? err.message : String(err),
        }),
      )
    }

    return JSON.stringify(patchSchema)
  })

/**
 * Converts a `TenantBlueprintOverrideManifest` into the exact ConnectRPC
 * `ApplyTenantBlueprintOverrideRequest` input payload (with Go-compatible
 * `schemaSubtypePatchJson`, `celGuardExtensions`, and `autonomyCap`) (`K12`).
 */
export const toUpsertTenantBlueprintOverrideInput = (
  base: CompiledBlueprintManifest,
  manifest: TenantBlueprintOverrideManifest,
): Effect.Effect<UpsertTenantBlueprintOverrideInput, BlueprintSubtypeViolationError> =>
  Effect.gen(function* () {
    const { expectedOverrideVersion: version, expectedOverrideId: id } = manifest
    if ((id !== undefined || version !== undefined) &&
        (!id || !isValidUuid(id) || version === undefined ||
          !Number.isInteger(version) || version < 1 || version > MAX_PROTO_INT32)) {
      return yield* Effect.fail(new BlueprintSubtypeViolationError({
        blueprintKey: base.key,
        reason: "To update an override, supply the ID and positive version from the same read.",
      }))
    }
    const schemaSubtypePatchJson = yield* compileTenantOverridePatchJson(base, manifest)

    const hasCel =
      manifest.extraUiVisibilityExpr !== undefined ||
      manifest.extraTransitionGuardExpr !== undefined ||
      manifest.extraTeamRoutingExpr !== undefined ||
      manifest.extraPriorityCalcExpr !== undefined

    return {
      // Keep this input for retries. A fresh edit is a separate command.
      idempotencyKey: manifest.idempotencyKey?.trim() || newUuidV7(),
      expectedOverrideId: id,
      tenantId: manifest.tenantId,
      blueprintKey: manifest.blueprintKey,
      compatibleMajorVersion: manifest.compatibleMajorVersion,
      expectedOverrideVersion: manifest.expectedOverrideVersion,
      schemaSubtypePatchJson,
      celGuardExtensions: hasCel
        ? {
            uiVisibilityExpr: manifest.extraUiVisibilityExpr ?? "",
            transitionGuardExpr: manifest.extraTransitionGuardExpr ?? "",
            teamRoutingExpr: manifest.extraTeamRoutingExpr ?? "",
            priorityCalcExpr: manifest.extraPriorityCalcExpr ?? "",
          }
        : undefined,
      autonomyCap: manifest.autonomyCap,
      enabled: manifest.enabled ?? true,
    }
  })

// =============================================================================
// Canonical Day-1 Reference Blueprints (Effect Schema Powered)
// =============================================================================

export const K8sNamespaceCharacteristics = Schema.Struct({
  namespace_slug: Schema.String.pipe(
    Schema.pattern(/^[a-z0-9][-a-z0-9]{1,30}[a-z0-9]$/),
  ).annotations({
    title: "Namespace name",
    description:
      "Use 3–32 lowercase letters, numbers or hyphens. Start and end with a letter or number.",
  }),
  environment: Schema.Literal("dev", "staging", "production").annotations({
    title: "Environment",
  }),
  cpu_quota_cores: Schema.Number.pipe(
    Schema.int(),
    Schema.greaterThanOrEqualTo(2),
    Schema.lessThanOrEqualTo(64),
  ).annotations({
    title: "CPU quota (cores)",
    description: "Choose a whole number from 2 to 64.",
  }),
  cost_center: Schema.String.pipe(
    Schema.minLength(3),
    Schema.maxLength(24),
  ).annotations({
    title: "Cost center",
    description: "Use the 3–24 character code for your team.",
  }),
})

export const k8sNamespaceBlueprint = defineBlueprint({
  key: "k8s.namespace.provision",
  majorVersion: 1,
  minorVersion: 2,
  kind: BlueprintKind.CATALOG_SPEC,
  title: "Provision Isolated Kubernetes Namespace",
  description:
    "Creates a Kubernetes namespace with a CPU quota, default-deny network policy, ExternalSecret and Argo CD ApplicationSet.",
  characteristicsSchema: K8sNamespaceCharacteristics,
  uiSections: [
    {
      title: "Namespace quota and isolation",
      fields: [
        "namespace_slug",
        "environment",
        "cpu_quota_cores",
        "cost_center",
      ],
    },
  ],
  celRules: {
    transitionGuardExpr: `to_state != "RESOLVED" || fields["namespace_slug"] != ""`,
    teamRoutingExpr: `environment == "production" ? "platform-k8s" : "sre-payments"`,
  },
  fulfillmentWorkflowName: "provisionK8sNamespaceWorkflow",
  maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
  gitopsSourceRef:
    "git::https://github.com/nordiccloud/openmsp-blueprints//catalog/k8s-namespace@v1.2.0",
})

export const ArgoCdRollbackCharacteristics = Schema.Struct({
  target_sid_uri: Schema.String.pipe(Schema.minLength(5)).annotations({
    title: "Target resource SID",
    description: "Copy the resource URI from Topology.",
  }),
  target_revision: Schema.String.pipe(Schema.pattern(/^[a-f0-9]{7,40}$/)).annotations({
    title: "Git commit",
    description: "Use 7 to 40 lowercase hexadecimal characters.",
  }),
  verify_prometheus_query: Schema.String.pipe(Schema.minLength(3)).annotations({
    title: "Prometheus query",
    description: "Enter the PromQL expression used to check recovery.",
  }),
})

export const argoCdRollbackBlueprint = defineBlueprint({
  key: "gitops.argocd.rollback",
  majorVersion: 1,
  minorVersion: 0,
  kind: BlueprintKind.RUNBOOK_WORKFLOW,
  title: "Argo CD rollback and health check",
  description:
    "Identify a known-good revision and the metric to check after rollback.",
  characteristicsSchema: ArgoCdRollbackCharacteristics,
  uiSections: [
    {
      title: "Rollback target",
      fields: ["target_sid_uri", "target_revision", "verify_prometheus_query"],
    },
  ],
  celRules: {
    transitionGuardExpr: `to_state != "CLOSED" || from_state == "RESOLVED"`,
    teamRoutingExpr: `"sre-payments"`,
  },
  fulfillmentWorkflowName: "",
  maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS,
  gitopsSourceRef:
    "git::https://github.com/nordiccloud/openmsp-blueprints//runbooks/argocd-rollback@v1.0.0",
})

export const JitRoleAccessCharacteristics = Schema.Struct({
  role_slug: Schema.Literal(
    "db-readonly",
    "logs-investigator",
    "release-approver",
  ).annotations({ title: "Zitadel role" }),
  duration_hours: Schema.Number.pipe(
    Schema.int(),
    Schema.greaterThanOrEqualTo(1),
    Schema.lessThanOrEqualTo(24),
  ).annotations({
    title: "Duration (hours)",
    description: "Choose a whole number from 1 to 24.",
  }),
  business_reason: Schema.String.pipe(
    Schema.minLength(8),
    Schema.maxLength(240),
  ).annotations({
    title: "Reason for access",
    description: "Explain the task and why you need this role.",
  }),
})

export const jitRoleAccessBlueprint = defineBlueprint({
  key: "iam.zitadel.jit-group",
  majorVersion: 1,
  minorVersion: 1,
  kind: BlueprintKind.CATALOG_SPEC,
  title: "Time-Boxed Zitadel OIDC Role Grant",
  description:
    "Requests temporary group membership from your organization’s access provider. The provider checks eligibility and removes access at expiry.",
  characteristicsSchema: JitRoleAccessCharacteristics,
  uiSections: [
    {
      title: "Temporary access",
      fields: ["role_slug", "duration_hours", "business_reason"],
    },
  ],
  celRules: {
    transitionGuardExpr: "true",
    teamRoutingExpr: `"platform-k8s"`,
  },
  fulfillmentWorkflowName: "grantTimeBoxedRoleWorkflow",
  maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
  gitopsSourceRef:
    "git::https://github.com/nordiccloud/openmsp-blueprints//catalog/jit-role@v1.1.0",
})

// Keep the Go bootstrap and the in-browser demo on the same specifications.
// The generated Go input uses ListBlueprintsResponse's protobuf JSON format.
export function starterBlueprints() {
  const compile = <A, I>(id: string, definition: BlueprintDefinition<A, I>) => {
    const { jsonSchemaObj, ...spec } = Effect.runSync(
      compileBlueprintManifest(definition),
    )
    return { id, ...spec }
  }
  return [
    compile(DEMO_IDS.blueprintK8sNamespace, k8sNamespaceBlueprint),
    compile(DEMO_IDS.blueprintArgoCdRollback, argoCdRollbackBlueprint),
    compile(DEMO_IDS.blueprintJitRoleAccess, jitRoleAccessBlueprint),
  ]
}
