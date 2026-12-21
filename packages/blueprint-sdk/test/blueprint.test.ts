import { AutonomyTier, BlueprintKind, DEMO_IDS } from "@openmsp/rpc-contracts"
import { Effect, Either, Schema } from "effect"
import { describe, expect, it } from "vitest"

import {
  compileBlueprintManifest,
  defineBlueprint,
  K8sNamespaceCharacteristics,
  k8sNamespaceBlueprint,
  validateLayer2SubtypeOverride,
} from "../src/index.js"

describe("@openmsp/blueprint-sdk", () => {
  it("compiles Effect Schema blueprints into Draft 2020-12 JSON Schema and validates payloads", () => {
    const manifest = Effect.runSync(compileBlueprintManifest(k8sNamespaceBlueprint))
    expect(manifest.key).toBe("k8s.namespace.provision")
    expect(manifest.jsonSchemaObj["$schema"]).toBe(
      "https://json-schema.org/draft/2020-12/schema",
    )
    expect(manifest.jsonSchemaObj["definitions"]).toBeUndefined()

    const valid = Schema.decodeUnknownEither(K8sNamespaceCharacteristics)({
      namespace_slug: "payments-stg",
      environment: "staging",
      cpu_quota_cores: 16,
      cost_center: "CC-4100",
    })
    expect(Either.isRight(valid)).toBe(true)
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

  it("dereferences $defs/$ref schemas and enforces fail-closed Layer-2 subtype discipline", () => {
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

    // Valid tightening: narrow enum, tighten integer bounds, cap autonomy, and preserve extra CEL guard
    const narrowed = Effect.runSync(
      Effect.either(
        validateLayer2SubtypeOverride(manifest, {
          tenantId: DEMO_IDS.tenantFjordBank,
          blueprintKey: "k8s.namespace.provision",
          compatibleMajorVersion: 1,
          autonomyCap: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
          extraTransitionGuardExpr: `fields["cost_center"] != "CC-000"`,
          propertyConstraints: {
            environment: { enum: ["dev", "staging"] },
            cpu_quota_cores: { minimum: 4, maximum: 32 },
          },
        }),
      ),
    )
    expect(Either.isRight(narrowed)).toBe(true)
    if (Either.isRight(narrowed)) {
      const parsed = JSON.parse(narrowed.right) as Record<string, unknown>
      expect(parsed["autonomyCap"]).toBe(AutonomyTier.AUTONOMY_TIER_1_SUPERVISED)
      expect(parsed["extraTransitionGuardExpr"]).toBe(`fields["cost_center"] != "CC-000"`)
    }

    // Reject unknown property name (fail-closed, no silent skip)
    const unknownProp = Effect.runSync(
      Effect.either(
        validateLayer2SubtypeOverride(manifest, {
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
        validateLayer2SubtypeOverride(manifest, {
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
        validateLayer2SubtypeOverride(manifest, {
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
        validateLayer2SubtypeOverride(manifest, {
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
        validateLayer2SubtypeOverride(manifest, {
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
        validateLayer2SubtypeOverride(manifest, {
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
          validateLayer2SubtypeOverride(manifest, {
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
})
