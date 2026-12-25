import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import {
  DEMO_IDS,
  isUuid,
  newUuidV7,
  type ScimToken,
  type PartyService,
} from "@openmsp/rpc-contracts"
import type { DemoCommand } from "./demo_commands"
import type { ActivePersona } from "./openmsp_data"
import { isMspRole } from "./persona"

export function demoDirectory(
  persona: () => ActivePersona,
  hasTenant: (tenantId: string) => boolean,
  command: DemoCommand,
) {
  const profiles = [
    {
      tenantId: DEMO_IDS.tenantFjordBank,
      subjectPseudonymId: DEMO_IDS.actorHenrik,
      displayName: "Henrik Solberg",
      email: "henrik.solberg@fjordbank.no",
      profileVersion: 1n,
      isShredded: false,
    },
    {
      tenantId: DEMO_IDS.tenantOsloLogistics,
      subjectPseudonymId: DEMO_IDS.actorMaja,
      displayName: "Maja Berg",
      email: "maja.berg@oslologistics.no",
      profileVersion: 1n,
      isShredded: false,
    },
  ]
  const erased = (tenant: string, pid: string) =>
    profiles.some(
      (p) =>
        p.tenantId === tenant && p.subjectPseudonymId === pid && p.isShredded,
    )
  function authorized(tenant: string, write: boolean) {
    const { role } = persona()
    if (
      !hasTenant(tenant) ||
      (!isMspRole(role) &&
        role !== "client_admin" &&
        (write || role !== "client_it_staff"))
    )
      throw new ConnectError("Directory access required", Code.PermissionDenied)
    return profiles.filter((p) => p.tenantId === tenant)
  }
  const tokens: ScimToken[] = [
    {
      $typeName: "openmsp.v1.ScimToken",
      id: "23a9df4b-1b4c-5f0d-8e1a-700000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      description: "FjordBank Entra ID SCIM 2.0 Directory Sync",
      tokenPrefix: "omsp_scim_fb01_9a4c...",
      createdAt: timestampFromMs(Date.now() - 86400_000 * 30),
      expiresAt: timestampFromMs(Date.now() + 86400_000 * 60),
      lastUsedAt: timestampFromMs(Date.now() - 120000),
      createdByPseudonymId: DEMO_IDS.actorAstrid,
    },
  ]
  const party = {
    createScimToken: (req) => {
      authorized(req.tenantId, true)
      if (req.ttlSeconds < 0n || req.ttlSeconds > 9223372036n)
        throw new ConnectError("Invalid token lifetime", Code.InvalidArgument)
      let plaintextBearerToken = ""
      const receipt = command(req, () => {
        const now = Date.now()
        const id = newUuidV7()
        const key = Array.from(
          crypto.getRandomValues(new Uint8Array(24)),
          (b) => b.toString(16).padStart(2, "0"),
        ).join("")
        plaintextBearerToken = `omsp_scim_${req.tenantId}_${key}`
        tokens.unshift({
          $typeName: "openmsp.v1.ScimToken",
          id,
          tenantId: req.tenantId,
          description: req.description.trim() || "SCIM provisioning token",
          tokenPrefix: `omsp_scim_${req.tenantId.slice(0, 8)}_${key.slice(0, 6)}...`,
          createdByPseudonymId: persona().actorId,
          createdAt: timestampFromMs(now),
          ...(req.ttlSeconds > 0n
            ? {
                expiresAt: timestampFromMs(now + Number(req.ttlSeconds) * 1000),
              }
            : {}),
        })
        return {
          tokenId: id,
          auditSeal: { entryHash: "5c1a704e901234567890abcdef123456" },
        }
      })
      return { ...receipt, plaintextBearerToken }
    },
    listScimTokens: (req) => {
      authorized(req.tenantId, true)
      return { tokens: tokens.filter((t) => t.tenantId === req.tenantId) }
    },
    revokeScimToken: (req) => {
      authorized(req.tenantId, true)
      return command(req, () => {
        const token = tokens.find(
          (t) => t.tenantId === req.tenantId && t.id === req.tokenId,
        )
        if (!token)
          throw new ConnectError("SCIM token not found", Code.NotFound)
        token.revokedAt ??= timestampFromMs(Date.now())
        return { auditSeal: { entryHash: "8e704e5c1a1234567890abcdef123456" } }
      })
    },
    batchResolveSubjects: (req) => {
      const visible = authorized(req.tenantId, false)
      const ids = req.subjectPseudonymIds.map((id) => id.toLowerCase())
      if (!ids.every(isUuid))
        throw new ConnectError("Invalid subject UUID", Code.InvalidArgument)
      const email = req.lookupByEmail.trim().toLowerCase()
      return {
        subjects: visible
          .filter(
            (p) =>
              ids.includes(p.subjectPseudonymId) ||
              (email && p.email === email),
          )
          .map(({ tenantId: _, ...person }) => person),
      }
    },
    eraseSubjectPii: (req) => {
      const visible = authorized(req.tenantId, true)
      if (
        !req.gdprRequestReference.trim() ||
        !(req.expectedProfileVersion > 0n) ||
        !isUuid(req.subjectPseudonymId)
      )
        throw new ConnectError(
          "Case reference, subject ID and reviewed version are required",
          Code.InvalidArgument,
        )
      return command(req, () => {
        const person = visible.find(
          (p) => p.subjectPseudonymId === req.subjectPseudonymId.toLowerCase(),
        )
        if (!person) throw new ConnectError("Profile not found", Code.NotFound)
        if (req.expectedProfileVersion !== person.profileVersion)
          throw new ConnectError("The profile changed", Code.Aborted)
        if (!person.isShredded) {
          person.isShredded = true
          person.displayName = "[GDPR-ERASED-SUBJECT]"
          person.email = ""
          person.profileVersion++
        }
        return {
          dekShredded: true,
          auditSeal: { entryHash: "e177a901b2c3d4e5f60718293a4b5c6d" },
        }
      })
    },
  } satisfies Partial<ServiceImpl<typeof PartyService>>
  return { party, erased }
}
