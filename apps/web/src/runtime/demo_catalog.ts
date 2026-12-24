import {
  starterBlueprints,
  conjoinNormalizedProperties,
  parseAndNormalizeBlueprintSchema,
} from "@openmsp/blueprint-sdk"
import {
  type Blueprint,
  BlueprintSchema,
  BlueprintKind,
  BlueprintStatus,
  type TenantBlueprintOverride,
  AutonomyTier,
  DEMO_IDS,
  newUuidV7,
  type CatalogService,
} from "@openmsp/rpc-contracts"
import { create } from "@bufbuild/protobuf"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import { canonicalizeJsonForCompare } from "./json_compare"
import { publishedEditions, ruleValues } from "./catalog"
import type { ActivePersona } from "./openmsp_data"
import { isMspRole } from "./persona"

function blueprintContent(bp: Blueprint) {
  return canonicalizeJsonForCompare({
    title: bp.title,
    description: bp.description,
    kind: bp.kind,
    schema: JSON.parse(bp.jsonSchema.trim() || "{}"),
    layout: JSON.parse(bp.uiFormLayoutJson.trim() || "{}"),
    visibility: bp.celRules?.uiVisibilityExpr.trim() ?? "",
    priority: bp.celRules?.priorityCalcExpr.trim() ?? "",
    routing: bp.celRules?.teamRoutingExpr.trim() ?? "",
    transition: bp.celRules?.transitionGuardExpr.trim() ?? "",
    workflow: bp.fulfillmentWorkflowName.trim(),
    tier: bp.maxAutonomyTier,
  })
}

function demoPreview(bp: Blueprint, ov: TenantBlueprintOverride): Blueprint {
  const schema = parseAndNormalizeBlueprintSchema(bp.jsonSchema)
  const raw = JSON.parse(ov.schemaSubtypePatchJson || "{}")
  if (!raw || Array.isArray(raw) || typeof raw !== "object")
    throw new ConnectError("Expected a JSON object", Code.InvalidArgument)
  const patch = parseAndNormalizeBlueprintSchema(
    [
      "properties",
      "required",
      "type",
      "additionalProperties",
      "$defs",
      "definitions",
      "$ref",
    ].some((key) => Object.hasOwn(raw, key))
      ? raw
      : { properties: raw },
  )
  if (!schema.additionalProperties && raw.additionalProperties === true)
    throw new ConnectError(
      "Additional properties are disabled for this blueprint",
      Code.InvalidArgument,
    )
  const properties = new Map(schema.properties)
  for (const [name, field] of patch.properties) {
    const prior = properties.get(name)
    properties.set(
      name,
      prior ? conjoinNormalizedProperties(name, prior, field) : field,
    )
  }
  const jsonSchema = JSON.stringify({
    type: "object",
    properties: Object.fromEntries(properties),
    required: Array.from(new Set([...schema.required, ...patch.required])),
    additionalProperties:
      schema.additionalProperties && patch.additionalProperties,
  })
  parseAndNormalizeBlueprintSchema(jsonSchema)
  const base = ruleValues(bp.celRules)
  const extra = ruleValues(ov.celGuardExtensions)
  const combine = (a: string, b: string) =>
    a && b ? "(" + a + ") && (" + b + ")" : a || b
  return {
    ...bp,
    jsonSchema,
    maxAutonomyTier: Math.min(
      ov.autonomyCap || bp.maxAutonomyTier,
      bp.maxAutonomyTier,
    ),
    celRules: {
      $typeName: "openmsp.v1.BlueprintCelRules",
      uiVisibilityExpr: combine(base.uiVisibilityExpr, extra.uiVisibilityExpr),
      transitionGuardExpr: combine(
        base.transitionGuardExpr,
        extra.transitionGuardExpr,
      ),
      teamRoutingExpr: extra.teamRoutingExpr || base.teamRoutingExpr,
      priorityCalcExpr: extra.priorityCalcExpr || base.priorityCalcExpr,
    },
  }
}

export function demoCatalog(
  persona: () => ActivePersona,
  hasGrant: () => boolean,
) {
  const localBlueprints: Array<Blueprint> = starterBlueprints().map((entry) =>
    create(BlueprintSchema, {
      ...entry,
      providerId: DEMO_IDS.providerNordicCloud,
      gitopsManaged: entry.id === DEMO_IDS.blueprintK8sNamespace,
      gitopsManifestSha256:
        entry.id === DEMO_IDS.blueprintK8sNamespace
          ? "a81f2c94d701e3b5c9f1023489ab67cd0123456789abcdef0123456789abcdef"
          : "",
    }),
  )
  const localOverrides: Array<TenantBlueprintOverride> = [
    {
      $typeName: "openmsp.v1.TenantBlueprintOverride",
      id: "23a9df4b-1b4c-5f0d-8e1a-200000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      providerId: DEMO_IDS.providerNordicCloud,
      blueprintKey: "k8s.namespace.provision",
      compatibleMajorVersion: 1,
      overrideVersion: 1,
      schemaSubtypePatchJson: JSON.stringify({
        type: "object",
        properties: {
          cpu_quota_cores: { type: "integer", minimum: 2, maximum: 32 },
        },
      }),
      autonomyCap: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
      enabled: true,
    },
  ]
  const canSee = (tenant: string) => {
    const p = persona()
    return (
      p.role !== "compliance_auditor" &&
      (!tenant ||
        (isMspRole(p.role)
          ? tenant !== DEMO_IDS.tenantNordicDefense || hasGrant()
          : p.boundTenantId === tenant))
    )
  }
  const checkScope = (tenant: string, manage = false) => {
    const p = persona()
    if (
      !tenant ||
      !canSee(tenant) ||
      (manage && !isMspRole(p.role) && p.role !== "client_admin")
    )
      throw new ConnectError("Tenant access required", Code.PermissionDenied)
  }
  const receipts = new Map<string, { payload: string; result: unknown }>()
  function command<T>(
    req: { $typeName: string; idempotencyKey: string },
    write: () => T,
  ): T {
    if (!req.idempotencyKey) return write()
    const key = JSON.stringify([
      persona().actorId,
      req.$typeName,
      req.idempotencyKey,
    ])
    const payload = canonicalizeJsonForCompare(req)
    const prior = receipts.get(key)
    if (prior) {
      if (prior.payload !== payload)
        throw new ConnectError(
          "This request key was already used",
          Code.AlreadyExists,
        )
      return prior.result as T
    }
    const result = write()
    receipts.set(key, { payload, result })
    return result
  }
  const findOverride = (req: {
    tenantId: string
    blueprintKey: string
    compatibleMajorVersion: number
  }) =>
    localOverrides.findIndex(
      (o) =>
        o.tenantId === req.tenantId &&
        o.blueprintKey === req.blueprintKey &&
        o.compatibleMajorVersion === req.compatibleMajorVersion,
    )
  const checkVersion = (req: {
    tenantId: string
    blueprintKey: string
    compatibleMajorVersion: number
    expectedOverrideId: string
    expectedOverrideVersion?: number
  }) => {
    const index = findOverride(req)
    const stored = localOverrides[index]
    if (
      (stored?.id ?? "") !== req.expectedOverrideId ||
      stored?.overrideVersion !== req.expectedOverrideVersion
    )
      throw new ConnectError(
        "This override changed. Reload before saving.",
        Code.Aborted,
      )
    return index
  }
  return {
    listBlueprints: (req) => ({
      blueprints: localBlueprints.filter(
        (bp) =>
          canSee(bp.ownerTenantId) &&
          (!req.tenantId ||
            !bp.ownerTenantId ||
            bp.ownerTenantId === req.tenantId) &&
          (!req.kind || bp.kind === req.kind) &&
          (isMspRole(persona().role) ||
            bp.status === BlueprintStatus.PUBLISHED),
      ),
    }),
    applyBlueprint: (req) => {
      const release = Object.keys(req.releaseGitopsLocks).length > 0
      const p = persona()
      if (
        !isMspRole(p.role) ||
        ((!req.ownerTenantId || release) && p.role !== "msp_lead")
      )
        throw new ConnectError("An MSP lead is required", Code.PermissionDenied)
      if (req.ownerTenantId) checkScope(req.ownerTenantId)
      return command(req, () => {
        const major = req.majorVersion || 1
        const minor = req.minorVersion
        if (!/^[a-z][a-z0-9_.-]{2,63}$/.test(req.key) || major < 1 || minor < 0)
          throw new ConnectError(
            "Invalid blueprint key or version",
            Code.InvalidArgument,
          )
        parseAndNormalizeBlueprintSchema(req.jsonSchema)
        if (req.uiFormLayoutJson) JSON.parse(req.uiFormLayoutJson)
        const managed = localBlueprints.filter(
          (b) =>
            b.ownerTenantId === req.ownerTenantId &&
            b.key === req.key &&
            b.gitopsManaged,
        )
        if (release) {
          if (
            req.gitopsManaged ||
            !managed.some((b) => b.majorVersion === major)
          )
            throw new ConnectError(
              "No matching GitOps lock",
              Code.FailedPrecondition,
            )
          const locked = managed.filter((b) => b.majorVersion === major)
          if (
            locked.length !== Object.keys(req.releaseGitopsLocks).length ||
            locked.some(
              (b) => req.releaseGitopsLocks[b.id] !== b.gitopsManifestSha256,
            )
          )
            throw new ConnectError(
              "GitOps protection changed. Review the current revisions.",
              Code.Aborted,
            )
        } else if (!req.gitopsManaged && managed.length)
          throw new ConnectError(
            "Release all GitOps locks before publishing manually",
            Code.FailedPrecondition,
          )
        const exactIdx = localBlueprints.findIndex(
          (b) =>
            b.ownerTenantId === req.ownerTenantId &&
            b.key === req.key &&
            b.majorVersion === major &&
            b.minorVersion === minor,
        )
        const created: Blueprint = {
          $typeName: "openmsp.v1.Blueprint",
          orderUnavailableReason: "",
          id: exactIdx >= 0 ? localBlueprints[exactIdx]!.id : newUuidV7(),
          providerId: DEMO_IDS.providerNordicCloud,
          ownerTenantId: req.ownerTenantId,
          key: req.key,
          majorVersion: major,
          minorVersion: minor,
          kind: req.kind || BlueprintKind.CATALOG_SPEC,
          status: req.status || BlueprintStatus.PUBLISHED,
          title: req.title,
          description: req.description,
          jsonSchema: req.jsonSchema,
          uiFormLayoutJson: req.uiFormLayoutJson,
          celRules: req.celRules,
          fulfillmentWorkflowName: req.fulfillmentWorkflowName,
          maxAutonomyTier:
            req.maxAutonomyTier ||
            AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
          gitopsSourceRef: req.gitopsSourceRef,
          gitopsManaged: req.gitopsManaged && !release,
          gitopsManifestSha256: release ? "" : req.gitopsManifestSha256,
        }
        const existing = localBlueprints[exactIdx]
        if (
          existing &&
          existing.status !== BlueprintStatus.DRAFT &&
          (created.status === BlueprintStatus.DRAFT ||
            (existing.status === BlueprintStatus.DEPRECATED &&
              created.status !== existing.status) ||
            blueprintContent(existing) !== blueprintContent(created))
        ) {
          throw new ConnectError(
            "Published content is immutable. Publish changes under a new minor version.",
            Code.AlreadyExists,
          )
        }
        if (release) {
          for (let i = 0; i < localBlueprints.length; i++) {
            const b = localBlueprints[i]!
            if (
              b.ownerTenantId === req.ownerTenantId &&
              b.key === req.key &&
              b.majorVersion === major
            ) {
              localBlueprints[i] = {
                ...b,
                gitopsManaged: false,
                gitopsManifestSha256: "",
              }
            }
          }
        }
        if (exactIdx >= 0) {
          localBlueprints[exactIdx] = created
        } else {
          localBlueprints.push(created)
        }
        return {
          blueprint: created,
          auditSeal: {
            action: release
              ? "blueprint.gitops_lock_broken"
              : "blueprint.applied",
            entryHash: "b10e98197a9911002233445566778899",
          },
        }
      })
    },
    listTenantBlueprintOverrides: (req) => {
      checkScope(req.tenantId, true)
      return {
        overrides: localOverrides.filter((ov) => ov.tenantId === req.tenantId),
      }
    },
    applyTenantBlueprintOverride: (req) => {
      checkScope(req.tenantId, true)
      return command(req, () => {
        const index = checkVersion(req)
        const base = publishedEditions(localBlueprints, req.tenantId).find(
          (bp) =>
            bp.key === req.blueprintKey &&
            bp.majorVersion === req.compatibleMajorVersion,
        )
        if (!base)
          throw new ConnectError(
            "No published blueprint for this major version",
            Code.NotFound,
          )
        if (
          req.autonomyCap !== undefined &&
          (req.autonomyCap < 1 || req.autonomyCap > base.maxAutonomyTier)
        )
          throw new ConnectError("Invalid autonomy cap", Code.InvalidArgument)
        const next: TenantBlueprintOverride = {
          $typeName: "openmsp.v1.TenantBlueprintOverride",
          id: req.expectedOverrideId || newUuidV7(),
          tenantId: req.tenantId,
          providerId: base.providerId,
          blueprintKey: base.key,
          compatibleMajorVersion: base.majorVersion,
          overrideVersion: (req.expectedOverrideVersion ?? 0) + 1,
          schemaSubtypePatchJson: req.schemaSubtypePatchJson || "{}",
          celGuardExtensions: req.celGuardExtensions,
          autonomyCap:
            req.autonomyCap ?? AutonomyTier.AUTONOMY_TIER_UNSPECIFIED,
          enabled: req.enabled,
        }
        demoPreview(base, next)
        if (index >= 0) localOverrides[index] = next
        else localOverrides.push(next)
        return { override: next }
      })
    },
    deleteTenantBlueprintOverride: (req) => {
      checkScope(req.tenantId, true)
      return command(req, () => {
        const index = checkVersion(req)
        if (index < 0) throw new ConnectError("Unknown override", Code.NotFound)
        localOverrides.splice(index, 1)
        return { auditSeal: { action: "blueprint.override_deleted" } }
      })
    },
    resolveEffectiveCatalog: (req) => {
      checkScope(req.tenantId)
      return {
        effectiveCatalogSpecs: publishedEditions(
          localBlueprints,
          req.tenantId,
        ).map((bp) => {
          const ov =
            localOverrides[
              findOverride({
                tenantId: req.tenantId,
                blueprintKey: bp.key,
                compatibleMajorVersion: bp.majorVersion,
              })
            ]
          if (!ov?.enabled) return bp
          try {
            return demoPreview(bp, ov)
          } catch {
            return {
              ...bp,
              jsonSchema: "",
              uiFormLayoutJson: "",
              celRules: undefined,
              fulfillmentWorkflowName: "",
              orderUnavailableReason:
                "The tenant override no longer fits this revision. Update or remove the override.",
            }
          }
        }),
      }
    },
  } satisfies Partial<ServiceImpl<typeof CatalogService>>
}
