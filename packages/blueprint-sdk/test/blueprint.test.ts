import forms from "../../../internal/blueprint/testdata/layout.json"
import cases from "../../../internal/blueprint/testdata/schema.json"
import generated from "../../../internal/blueprint/starters.json"
import { AutonomyTier, BlueprintKind, DEMO_IDS } from "@openmsp/rpc-contracts"
import { Effect, Either, Schema } from "effect"
import { describe, expect, it } from "vitest"

import {
  BlueprintSchemaUnsupportedError,
  coerceBlueprintFieldValue,
  compileBlueprintManifest,
  compileBlueprintSchema,
  compileTenantOverridePatchJson,
  countUnicodeCodePoints,
  defineBlueprint,
  isValidHostUrl,
  isValidHttpsUrl,
  isValidRfc3986Uri,
  K8sNamespaceCharacteristics,
  k8sNamespaceBlueprint,
  starterBlueprints,
  mergeBlueprintOverride,
  parseAndNormalizeBlueprintSchema,
  parseBlueprintLayout,
  parseBlueprintPayload,
  stringifyBlueprintPayload,
  toUpsertTenantBlueprintOverrideInput,
  typedUniqueItemKey,
  validateBlueprintPayload,
} from "../src/index.js"

describe("@openmsp/blueprint-sdk", () => {
  it("matches the Go bootstrap catalog (regenerate with pnpm catalog:gen)", () => {
    expect(generated.blueprints).toEqual(starterBlueprints())
  })

  it("compiles unnamed Effect Schema blueprints into flat Draft 2020-12 JSON Schema and validates payloads", () => {
    const manifest = Effect.runSync(compileBlueprintManifest(k8sNamespaceBlueprint))
    expect(manifest.key).toBe("k8s.namespace.provision")
    expect(manifest.jsonSchemaObj["$schema"]).toBe(
      "https://json-schema.org/draft/2020-12/schema",
    )
    expect(manifest.jsonSchemaObj["type"]).toBe("object")
    expect(manifest.jsonSchemaObj["$ref"]).toBeUndefined()
    expect(manifest.jsonSchemaObj["definitions"]).toBeUndefined()
    expect(manifest.jsonSchemaObj["required"]).toEqual([
      "namespace_slug",
      "environment",
      "cpu_quota_cores",
      "cost_center",
    ])

    const valid = Schema.decodeUnknownEither(K8sNamespaceCharacteristics)({
      namespace_slug: "payments-stg",
      environment: "staging",
      cpu_quota_cores: 16,
      cost_center: "CC-4100",
    })
    expect(Either.isRight(valid)).toBe(true)

    const payloadCheck = validateBlueprintPayload(manifest.jsonSchema, {})
    expect(payloadCheck.ok).toBe(false)
  })

  it("flattens root $ref definitions on named Effect Schemas while preserving nested $defs (K12)", () => {
    const NamedOnlySchema = K8sNamespaceCharacteristics.annotations({
      identifier: "NamedNamespaceSpec",
    })
    const compiledNamed = Effect.runSync(
      compileBlueprintSchema(NamedOnlySchema, "k8s.namespace.named"),
    )
    expect(compiledNamed["$schema"]).toBe("https://json-schema.org/draft/2020-12/schema")
    expect(compiledNamed["type"]).toBe("object")
    expect(compiledNamed["$ref"]).toBeUndefined()
    // Root def was only referenced at root, so $defs is cleanly pruned
    expect(compiledNamed["$defs"]).toBeUndefined()
    expect(compiledNamed["required"]).toEqual([
      "namespace_slug",
      "environment",
      "cpu_quota_cores",
      "cost_center",
    ])
    expect(compiledNamed["additionalProperties"]).toBe(false)

    // Schema with both a root identifier and nested property identifiers
    const NestedAnnotatedSchema = Schema.Struct({
      environment: Schema.Literal("dev", "staging", "production").annotations({
        identifier: "TargetEnv",
      }),
      cpu_quota_cores: Schema.Number.pipe(
        Schema.int(),
        Schema.greaterThanOrEqualTo(2),
        Schema.lessThanOrEqualTo(64),
      ).annotations({ identifier: "CpuCores" }),
      cost_center: Schema.String.pipe(Schema.minLength(3)),
    }).annotations({ identifier: "NamespaceRootSpec" })

    const manifest = Effect.runSync(
      compileBlueprintManifest(
        defineBlueprint({
          ...k8sNamespaceBlueprint,
          characteristicsSchema: NestedAnnotatedSchema,
          uiSections: [
            {
              title: "Quota",
              fields: ["environment", "cpu_quota_cores", "cost_center"],
            },
          ],
        }),
      ),
    )

    expect(manifest.jsonSchemaObj["type"]).toBe("object")
    expect(manifest.jsonSchemaObj["$ref"]).toBeUndefined()
    expect(manifest.jsonSchemaObj["required"]).toEqual([
      "environment",
      "cpu_quota_cores",
      "cost_center",
    ])
    const defs = manifest.jsonSchemaObj["$defs"] as Record<string, unknown>
    expect(defs).toBeDefined()
    expect(defs["TargetEnv"]).toBeDefined()
    expect(defs["CpuCores"]).toBeDefined()
    expect(defs["NamespaceRootSpec"]).toBeUndefined()
  })

  it("rejects blueprints with invalid versions, unspecified enums, unknown UI fields, or oversized UTF-8 CEL", () => {
    const badUiField = Effect.runSync(
      Effect.either(
        compileBlueprintManifest({
          ...k8sNamespaceBlueprint,
          uiSections: [{ title: "Broken", fields: ["does_not_exist"] }],
        }),
      ),
    )
    expect(Either.isLeft(badUiField)).toBe(true)

    const badKind = Effect.runSync(
      Effect.either(
        compileBlueprintManifest({
          ...k8sNamespaceBlueprint,
          kind: BlueprintKind.UNSPECIFIED,
        }),
      ),
    )
    expect(Either.isLeft(badKind)).toBe(true)

    // 700 3-byte UTF-8 characters = 2100 UTF-8 bytes (> 2048), even though .length === 700
    const multibyteCel = `"${"€".repeat(700)}" != ""`
    const oversizedCel = Effect.runSync(
      Effect.either(
        compileBlueprintManifest({
          ...k8sNamespaceBlueprint,
          celRules: { transitionGuardExpr: multibyteCel },
        }),
      ),
    )
    expect(Either.isLeft(oversizedCel)).toBe(true)
  })

  it("compiles Layer-2 overrides into Go-compatible schemaSubtypePatchJson and ApplyTenantBlueprintOverrideRequest inputs (K12)", () => {
    const AnnotatedSchema = Schema.Struct({
      environment: Schema.Literal("dev", "staging", "production").annotations({
        identifier: "TargetEnv",
      }),
      cpu_quota_cores: Schema.Number.pipe(
        Schema.int(),
        Schema.greaterThanOrEqualTo(2),
        Schema.lessThanOrEqualTo(64),
      ).annotations({ identifier: "CpuCores" }),
      cost_center: Schema.String.pipe(Schema.minLength(3)),
    }).annotations({ identifier: "NamespaceRootSpec" })

    const refBp = defineBlueprint({
      ...k8sNamespaceBlueprint,
      characteristicsSchema: AnnotatedSchema,
      uiSections: [
        {
          title: "Quota",
          fields: ["environment", "cpu_quota_cores", "cost_center"],
        },
      ],
    })
    const manifest = Effect.runSync(compileBlueprintManifest(refBp))

    const overrideManifest = {
      tenantId: DEMO_IDS.tenantFjordBank,
      blueprintKey: "k8s.namespace.provision",
      compatibleMajorVersion: 1,
      autonomyCap: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
      extraTransitionGuardExpr: `fields["cost_center"] != "CC-000"`,
      propertyConstraints: {
        environment: { enum: ["dev", "staging"] as const },
        cpu_quota_cores: { minimum: 4, maximum: 32 },
      },
      extraProperties: {
        compliance_ticket: { type: "string", pattern: "^CHG-[0-9]{4}$" },
      },
      additionalRequiredFields: ["compliance_ticket"],
      additionalProperties: false as const,
    }

    const patchResult = Effect.runSync(
      Effect.either(compileTenantOverridePatchJson(manifest, overrideManifest)),
    )
    expect(Either.isRight(patchResult)).toBe(true)
    if (Either.isRight(patchResult)) {
      const parsed = JSON.parse(patchResult.right) as Record<string, unknown>
      expect(parsed["type"]).toBe("object")
      expect(parsed["compatibleMajorVersion"]).toBeUndefined()
      expect(parsed["propertyConstraints"]).toBeUndefined()
      expect(parsed["autonomyCap"]).toBeUndefined()
      expect(parsed["required"]).toEqual(["compliance_ticket"])
      expect(parsed["additionalProperties"]).toBe(false)
      const props = parsed["properties"] as Record<string, Record<string, unknown>>
      expect(props["environment"]).toEqual({ type: "string", enum: ["dev", "staging"] })
      expect(props["cpu_quota_cores"]).toEqual({ type: "integer", minimum: 4, maximum: 32 })
      expect(props["compliance_ticket"]).toEqual({ type: "string", pattern: "^CHG-[0-9]{4}$" })
    }

    const rpcInputRes = Effect.runSync(
      Effect.either(toUpsertTenantBlueprintOverrideInput(manifest, overrideManifest)),
    )
    expect(Either.isRight(rpcInputRes)).toBe(true)
    if (Either.isRight(rpcInputRes)) {
      expect(rpcInputRes.right.tenantId).toBe(DEMO_IDS.tenantFjordBank)
      expect(rpcInputRes.right.blueprintKey).toBe("k8s.namespace.provision")
      expect(rpcInputRes.right.compatibleMajorVersion).toBe(1)
      expect(rpcInputRes.right.autonomyCap).toBe(AutonomyTier.AUTONOMY_TIER_1_SUPERVISED)
      expect(rpcInputRes.right.celGuardExtensions?.transitionGuardExpr).toBe(
        `fields["cost_center"] != "CC-000"`,
      )
      expect(rpcInputRes.right.enabled).toBe(true)
      const patchObj = JSON.parse(rpcInputRes.right.schemaSubtypePatchJson) as Record<
        string,
        unknown
      >
      expect(patchObj["type"]).toBe("object")
      expect(patchObj["properties"]).toBeDefined()
    }

    const edit = {
      ...overrideManifest,
      expectedOverrideId: DEMO_IDS.tenantFjordBank,
      expectedOverrideVersion: 2,
    }
    const command = Effect.runSync(toUpsertTenantBlueprintOverrideInput(manifest, edit))
    expect(command).toMatchObject({
      expectedOverrideId: edit.expectedOverrideId,
      expectedOverrideVersion: 2,
    })
    const next = Effect.runSync(toUpsertTenantBlueprintOverrideInput(manifest, edit))
    expect(command.idempotencyKey).not.toBe(next.idempotencyKey)
    expect(Effect.runSync(toUpsertTenantBlueprintOverrideInput(manifest, {
      ...edit, idempotencyKey: command.idempotencyKey,
    }))).toEqual(command)
    expect(() => Effect.runSync(toUpsertTenantBlueprintOverrideInput(manifest, {
      ...overrideManifest, expectedOverrideVersion: 1,
    }))).toThrow(/same read/)

    // Reject unknown property name (fail-closed, no silent skip)
    const unknownProp = Effect.runSync(
      Effect.either(
        compileTenantOverridePatchJson(manifest, {
          tenantId: DEMO_IDS.tenantFjordBank,
          blueprintKey: "k8s.namespace.provision",
          compatibleMajorVersion: 1,
          propertyConstraints: {
            cpu_quota_corse_typo: { maximum: 16 },
          },
        }),
      ),
    )
    expect(Either.isLeft(unknownProp)).toBe(true)

    // Reject autonomy escalation & negative/unspecified autonomyCap
    const escalated = Effect.runSync(
      Effect.either(
        compileTenantOverridePatchJson(manifest, {
          tenantId: DEMO_IDS.tenantFjordBank,
          blueprintKey: "k8s.namespace.provision",
          compatibleMajorVersion: 1,
          autonomyCap: AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS,
        }),
      ),
    )
    expect(Either.isLeft(escalated)).toBe(true)

    const negativeCap = Effect.runSync(
      Effect.either(
        compileTenantOverridePatchJson(manifest, {
          tenantId: DEMO_IDS.tenantFjordBank,
          blueprintKey: "k8s.namespace.provision",
          compatibleMajorVersion: 1,
          autonomyCap: -99 as AutonomyTier,
        }),
      ),
    )
    expect(Either.isLeft(negativeCap)).toBe(true)

    // Reject widened enum, empty enum, and enum on non-enum base property
    const widenedEnum = Effect.runSync(
      Effect.either(
        compileTenantOverridePatchJson(manifest, {
          tenantId: DEMO_IDS.tenantFjordBank,
          blueprintKey: "k8s.namespace.provision",
          compatibleMajorVersion: 1,
          propertyConstraints: {
            environment: { enum: ["dev", "dr-shadow"] },
          },
        }),
      ),
    )
    expect(Either.isLeft(widenedEnum)).toBe(true)

    const emptyEnum = Effect.runSync(
      Effect.either(
        compileTenantOverridePatchJson(manifest, {
          tenantId: DEMO_IDS.tenantFjordBank,
          blueprintKey: "k8s.namespace.provision",
          compatibleMajorVersion: 1,
          propertyConstraints: {
            environment: { enum: [] },
          },
        }),
      ),
    )
    expect(Either.isLeft(emptyEnum)).toBe(true)

    const enumOnFreeString = Effect.runSync(
      Effect.either(
        compileTenantOverridePatchJson(manifest, {
          tenantId: DEMO_IDS.tenantFjordBank,
          blueprintKey: "k8s.namespace.provision",
          compatibleMajorVersion: 1,
          propertyConstraints: {
            cost_center: { enum: ["CC-100"] },
          },
        }),
      ),
    )
    expect(Either.isLeft(enumOnFreeString)).toBe(true)

    // Reject NaN, fractional integer bound, inverted min > max, and cross-bound min > baseMax
    for (const badBounds of [
      { minimum: Number.NaN },
      { minimum: 4.5 },
      { minimum: 32, maximum: 8 },
      { minimum: 128 },
      { maximum: 128 },
    ]) {
      const res = Effect.runSync(
        Effect.either(
          compileTenantOverridePatchJson(manifest, {
            tenantId: DEMO_IDS.tenantFjordBank,
            blueprintKey: "k8s.namespace.provision",
            compatibleMajorVersion: 1,
            propertyConstraints: {
              cpu_quota_cores: badBounds,
            },
          }),
        ),
      )
      expect(Either.isLeft(res)).toBe(true)
    }
  })

  it.each(cases)("matches the Go schema contract for $id", (fixture) => {
    const read = () =>
      parseAndNormalizeBlueprintSchema(
        fixture.override
          ? mergeBlueprintOverride(JSON.stringify(fixture.schema), JSON.stringify(fixture.override))
          : fixture.schema,
      )
    if (fixture.expectSchemaError) {
      expect(read).toThrow(BlueprintSchemaUnsupportedError)
      return
    }
    const schema = read()
    for (const value of fixture.validPayloads) {
      expect(validateBlueprintPayload(schema, value)).toEqual({ ok: true, normalized: value })
    }
    for (const value of fixture.invalidPayloads) {
      expect(validateBlueprintPayload(schema, value).ok, JSON.stringify(value)).toBe(false)
    }
  })

  it("coerces form values before validation", () => {
    const boolArraySchema = parseAndNormalizeBlueprintSchema({
      type: "object",
      required: ["flags"],
      properties: {
        flags: {
          type: "array",
          minItems: 1,
          maxItems: 2,
          uniqueItems: true,
          items: { type: "boolean" },
        },
      },
    })
    const flagsSpec = boolArraySchema.properties.get("flags")!
    expect(coerceBlueprintFieldValue(flagsSpec, "true, false")).toEqual({
      ok: true,
      value: [true, false],
    })
    expect(coerceBlueprintFieldValue(flagsSpec, "true, maybe").ok).toBe(false)

    const formResult = validateBlueprintPayload(
      boolArraySchema,
      { flags: "true, false" },
      { coerceFormInput: true },
    )
    expect(formResult.ok).toBe(true)
    if (formResult.ok) {
      expect(formResult.normalized["flags"]).toEqual([true, false])
    }

    // Unicode code-point counting vs UTF-16 .length
    expect("🚀🔥".length).toBe(4)
    expect(countUnicodeCodePoints("🚀🔥")).toBe(2)

    // RFC 3986 URI & HTTPS URL helpers
    expect(isValidRfc3986Uri("sid:cfs:fjordbank:payments")).toBe(true)
    expect(isValidRfc3986Uri("urn:example:123")).toBe(true)
    expect(isValidRfc3986Uri("sid:cfs:bad space")).toBe(false)
    expect(isValidHostUrl("https://console.fjordbank.no")).toBe(true)
    expect(isValidHostUrl("sid:cfs:fjordbank:payments")).toBe(false)
    expect(isValidHttpsUrl("https://console.fjordbank.no/v1")).toBe(true)
    expect(isValidHttpsUrl("http://console.fjordbank.no/v1")).toBe(false)

    // Typed unique keys distinguish string "1", number 1, and boolean true
    expect(typedUniqueItemKey(1)).not.toBe(typedUniqueItemKey("1"))
    expect(typedUniqueItemKey(1)).not.toBe(typedUniqueItemKey(true))
    expect(typedUniqueItemKey(1)).toBe(typedUniqueItemKey(1.0))
  })
})

describe("Blueprint JSON numbers", () => {
  const schema = {
    type: "object",
    properties: {
      ids: { type: "array", items: { type: "integer" }, uniqueItems: true },
      quota: { type: "integer", minimum: 1 },
    },
  }
  it("keeps distinct integers through parsing, form input and JSON serialization", () => {
    const raw =
      '{"ids":[9007199254740993,9007199254740992,-9223372036854775808],"quota":9223372036854775807}'
    const fields = parseBlueprintPayload(raw)
    expect(stringifyBlueprintPayload(fields)).toBe(raw)
    const checked = validateBlueprintPayload(
      schema,
      {
        ids: "9007199254740993, 9.007199254740992e15, -9223372036854775808",
        quota: "9223372036854775807.0",
      },
      { coerceFormInput: true },
    )
    expect(checked).toEqual({ ok: true, normalized: fields })
    expect(validateBlueprintPayload(schema, { quota: -9223372036854775808n }).ok).toBe(false)
    expect(
      validateBlueprintPayload(
        schema,
        { ids: "9223372036854775807,9223372036854775807" },
        { coerceFormInput: true },
      ).ok,
    ).toBe(false)
    expect(validateBlueprintPayload(schema, { quota: Number.MAX_SAFE_INTEGER + 1 }).ok).toBe(false)
  })
  it.each([
    "9223372036854775808",
    "-9223372036854775809",
    "1e400",
    "1e-400",
    "1.00000000000000001",
  ])("rejects an unrepresentable token %s", (value) => {
    expect(() =>
      parseAndNormalizeBlueprintSchema('{"properties":{"quota":{"minimum":' + value + "}}}"),
    ).toThrow(BlueprintSchemaUnsupportedError)
    expect(() => parseBlueprintPayload('{"quota":' + value + "}")).toThrow()
    expect(validateBlueprintPayload(schema, { quota: value }, { coerceFormInput: true }).ok).toBe(
      false,
    )
  })
  it("compares integer literals and nested IDs by value", () => {
    const id = { type: "integer", const: 1 }
    const items = { type: "array", uniqueItems: true }
    const records = [{ id: 9007199254740993n }, { id: 9007199254740992n }]
    const check = (list: typeof records) =>
      validateBlueprintPayload({ properties: { id, items } }, { id: 1n, items: list })
    expect(check(records).ok).toBe(true)
    expect(check([...records, { id: 9007199254740993n }]).ok).toBe(false)
    expect(() =>
      parseAndNormalizeBlueprintSchema({ properties: { id: { default: 9007199254740993n } } }),
    ).toThrow(BlueprintSchemaUnsupportedError)
  })
  it("preserves the types of selections in mixed arrays", () => {
    const choices = { type: "array", items: { enum: ["1", 1, false] }, uniqueItems: true }
    const payload = { choices: ["1", 1, false] }
    const check = (values: unknown) =>
      validateBlueprintPayload({ properties: { choices } }, values as Record<string, unknown>, {
        coerceFormInput: true,
      })
    expect(check(payload)).toEqual({ ok: true, normalized: payload })
    expect(check({ choices: 42 }).ok).toBe(false)
  })
  it("counts UTF-8 bytes for both object and serialized input", () => {
    const notes = "✨".repeat(22000)
    expect(validateBlueprintPayload({}, { notes }).ok).toBe(false)
    for (const input of [{ description: notes }, JSON.stringify({ description: notes })])
      expect(() => parseAndNormalizeBlueprintSchema(input)).toThrow(/bytes/)
  })
})

describe("Effective catalog entries", () => {
  it("keeps an expanded schema within the byte limit without padding every property", () => {
    const properties = Object.fromEntries(
      Array.from({ length: 1000 }, (_, i) => ["field" + i, { type: "string", minLength: 1 }]),
    )
    const json = mergeBlueprintOverride(JSON.stringify({ properties }), '{"required":["field0"]}')
    expect(JSON.parse(json).properties.field0).toEqual({ type: "string", minLength: 1 })
  })
  it("checks the expanded size after resolving definitions", () => {
    const ref = { $ref: "#/$defs/plan" }
    const base = JSON.stringify({
      $defs: { plan: { type: "string", description: "p".repeat(33000) } },
      properties: { a: ref, b: ref },
    })
    expect(() => parseAndNormalizeBlueprintSchema(base)).not.toThrow()
    expect(() => mergeBlueprintOverride(base, '{"required":["a"]}')).toThrow(/bytes/)
  })
  it("checks a tenant constraint against its named property and its array items", () => {
    const base = Effect.runSync(compileBlueprintManifest(k8sNamespaceBlueprint))
    const target = {
      tenantId: DEMO_IDS.tenantFjordBank,
      blueprintKey: base.key,
      compatibleMajorVersion: base.majorVersion,
    }
    for (const constraint of [{ const: 70 }, { anyOf: [{ type: "string" }] }, { minLength: 1 }]) {
      expect(() =>
        Effect.runSync(
          compileTenantOverridePatchJson(base, {
            ...target,
            propertyConstraints: { cpu_quota_cores: constraint },
          }),
        ),
      ).toThrow()
    }
    const mixed = JSON.stringify({
      properties: { ids: { type: "array", items: { enum: [1, "1", false] } } },
    })
    const manifest = { ...base, jsonSchema: mixed, jsonSchemaObj: JSON.parse(mixed) }
    const compile = (choices: unknown[]) =>
      Effect.runSync(
        compileTenantOverridePatchJson(manifest, {
          ...target,
          propertyConstraints: { ids: { items: { enum: choices } } },
        }),
      )
    expect(() => compile([1, true])).toThrow()
    expect(JSON.parse(compile([1, "1"])).properties.ids.items.enum).toEqual([1, "1"])
  })
})

it("rejects an authored field repeated across sections", () => {
  const result = Effect.runSync(
    Effect.either(
      compileBlueprintManifest({
        ...k8sNamespaceBlueprint,
        uiSections: [
          { title: "Resources", fields: ["cpu_quota_cores"] },
          { title: "Cost allocation", fields: ["cost_center", "cpu_quota_cores"] },
        ],
      }),
    ),
  )
  expect(Either.isLeft(result) && result.left.reason).toMatch(/cpu_quota_cores.*more than once/)
})

it.each(forms.cases)("checks form layouts for $name", (example) => {
  const parse = () =>
    parseBlueprintLayout(
      JSON.stringify(example.layout),
      parseAndNormalizeBlueprintSchema(example.schema ?? forms.schema),
    )
  if (example.valid)
    expect(parse()).toEqual((example.layout as { sections?: unknown[] }).sections ?? [])
  else expect(parse).toThrow()
})

it("checks layout size in bytes before publication", () => {
  const schema = parseAndNormalizeBlueprintSchema(forms.schema)
  const raw = JSON.stringify({ sections: [{ title: "ë".repeat(33000), fields: ["cpu"] }] })
  expect(() => parseBlueprintLayout(raw, schema)).toThrow(/bytes/)
})

it("retains provider annotations through references and tenant edits", () => {
  const plan = {
    title: "Plan",
    description: "A & B < C > D\u2028".repeat(3000),
    $comment: "Public plan",
    default: "basic",
    examples: ["basic"],
  }
  const base = JSON.stringify({
    $defs: {
      Record: { title: "Provider", properties: { plan }, $comment: "Use the listed plans." },
    },
    $ref: "#/$defs/Record",
    title: "Choose a plan",
    $id: "urn:example:plans",
  })
  const patch = JSON.stringify({
    required: ["plan"],
    properties: { plan: { title: "", description: "", examples: [], default: null } },
  })
  expect(JSON.parse(mergeBlueprintOverride(base, patch))).toEqual({
    title: "Choose a plan",
    $comment: "Use the listed plans.",
    $id: "urn:example:plans",
    type: "object",
    required: ["plan"],
    properties: { plan },
  })
  const large = JSON.stringify({
    description: "a".repeat(65319),
    properties: { plan: { type: "integer" } },
  })
  expect(() =>
    mergeBlueprintOverride(
      large,
      JSON.stringify({ properties: { plan: { title: "p".repeat(240) } } }),
    ),
  ).toThrow(/bytes/)
})
