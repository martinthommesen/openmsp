import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import {
  DEMO_IDS,
  isUuid,
  newUuidV7,
  type ScimToken,
  type ScimGroupRoleMapping,
  type PartyRole,
  type PartyService,
} from "@openmsp/rpc-contracts"
import { clientRole, directRole, canAssignDirectRole } from "./client_roles"
import { demoPage } from "./demo_pages"
import type { DemoCommand } from "./demo_commands"
import type { ActivePersona } from "./openmsp_data"
import { canAdministerTenant, isWorkspaceEligibleRole } from "./persona"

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
      (!canAdministerTenant(role) && (write || role !== "client_it_staff"))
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
  const localPartyRoles: Array<PartyRole> = [
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      roleName: "Lead SRE",
      engagedSubjectId: DEMO_IDS.actorAstrid,
      spicedbRelation: "eligible_jit_operator",
      status: "approved",
    },
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000102",
      tenantId: DEMO_IDS.tenantFjordBank,
      roleName: "Peer SRE",
      engagedSubjectId: DEMO_IDS.actorErik,
      spicedbRelation: "eligible_jit_operator",
      status: "approved",
    },
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000103",
      tenantId: DEMO_IDS.tenantFjordBank,
      roleName: "Production approver",
      engagedSubjectId: DEMO_IDS.actorHenrik,
      spicedbRelation: "client_approver",
      status: "approved",
    },
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000201",
      tenantId: DEMO_IDS.tenantOsloLogistics,
      roleName: "Lead SRE",
      engagedSubjectId: DEMO_IDS.actorAstrid,
      spicedbRelation: "eligible_jit_operator",
      status: "approved",
    },
  ]

  const fjord = DEMO_IDS.tenantFjordBank
  const groups = [
    {
      id: "23a9df4b-1b4c-5f0d-8e1a-700000000301",
      displayName: "FjordBank-Prod-Approvers",
      externalId: "entra-prod-approvers",
    },
    {
      id: "23a9df4b-1b4c-5f0d-8e1a-700000000302",
      displayName: "FjordBank-IT-Platform",
      externalId: "entra-it-platform",
    },
  ] as const
  const mappings: ScimGroupRoleMapping[] = groups.map((group, idx) => ({
    $typeName: "openmsp.v1.ScimGroupRoleMapping",
    id: newUuidV7(),
    groupId: group.id,
    tenantId: fjord,
    spicedbRelation: idx === 0 ? "client_approver" : "client_operator",
  }))
  const createdAt = timestampFromMs(Date.now())
  let provider = {
    id: DEMO_IDS.providerNordicCloud,
    slug: "nordiccloud-msp",
    displayName: "NordicCloud Managed Operations",
    rootInfraTenantId: DEMO_IDS.tenantSharedInfra,
    oidcWebClientId: "openmsp-web",
    zitadelProjectId: "zitadel-proj-openmsp-v1",
    updatedAt: createdAt,
    createdAt,
    version: 1n,
  }
  const party = {
    getProvider: () => ({ provider }),
    updateProvider: (req) => {
      if (persona().role !== "msp_lead")
        throw new ConnectError(
          "Provider changes require an MSP lead",
          Code.PermissionDenied,
        )
      const displayName = req.displayName.trim()
      if (
        req.providerId.trim().toLowerCase() !== provider.id ||
        !displayName ||
        displayName.includes("\0") ||
        req.expectedVersion <= 0n
      )
        throw new ConnectError(
          "Supply the current provider, a display name and a positive expected version",
          Code.InvalidArgument,
        )
      return command(req, () => {
        if (req.expectedVersion !== provider.version)
          throw new ConnectError(
            "Provider changed. Reload its current settings.",
            Code.Aborted,
          )
        provider = {
          ...provider,
          displayName,
          version: provider.version + 1n,
          updatedAt: timestampFromMs(Date.now()),
        }
        return {
          provider,
          auditSeal: {
            action: "provider.renamed",
            tenantId: provider.rootInfraTenantId,
            entryHash: newUuidV7(),
          },
        }
      })
    },
    listPartyRoles: (req) => {
      const { role } = persona()
      if (
        !hasTenant(req.tenantId) ||
        (!isWorkspaceEligibleRole(role) && role !== "client_approver")
      )
        throw new ConnectError("Tenant unavailable", Code.PermissionDenied)
      const { rows, page } = demoPage(
        localPartyRoles.filter((r) => r.tenantId === req.tenantId),
        req.page,
      )
      return { partyRoles: rows, page }
    },
    upsertPartyRole: (req) => {
      authorized(req.tenantId, true)
      const user = req.engagedSubjectId.trim().toLowerCase()
      const relation = req.spicedbRelation.trim()
      if (!isUuid(user) || !directRole(relation))
        throw new ConnectError(
          "Select a valid subject and role",
          Code.InvalidArgument,
        )
      if (!canAssignDirectRole(persona().role, relation))
        throw new ConnectError("MSP access required", Code.PermissionDenied)
      return command(req, () => {
        if (erased(req.tenantId, user))
          throw new ConnectError(
            "Subject has been erased",
            Code.FailedPrecondition,
          )
        const index = localPartyRoles.findIndex(
          (r) =>
            r.tenantId === req.tenantId &&
            r.engagedSubjectId === user &&
            r.spicedbRelation === relation &&
            r.status === "approved",
        )
        if (req.createOnly && index >= 0)
          throw new ConnectError(
            "This subject already has the selected direct role",
            Code.AlreadyExists,
          )
        const pr: PartyRole = {
          $typeName: "openmsp.v1.PartyRole",
          id: localPartyRoles[index]?.id ?? newUuidV7(),
          tenantId: req.tenantId,
          roleName: req.roleName.trim(),
          engagedSubjectId: user,
          spicedbRelation: relation,
          status: "approved",
        }
        if (index >= 0) localPartyRoles[index] = pr
        else localPartyRoles.push(pr)
        return { partyRoleId: pr.id, auditSeal: { entryHash: newUuidV7() } }
      })
    },
    revokePartyRole: (req) => {
      authorized(req.tenantId, true)
      return command(req, () => {
        const index = localPartyRoles.findIndex(
          (r) =>
            r.tenantId === req.tenantId &&
            r.id === req.partyRoleId &&
            r.status === "approved",
        )
        if (index < 0) throw new ConnectError("Role unavailable", Code.NotFound)
        localPartyRoles[index] = {
          ...localPartyRoles[index]!,
          status: "revoked",
        }
        return { auditSeal: { entryHash: newUuidV7() } }
      })
    },
    listScimGroupRoleMappings: (req) => {
      authorized(req.tenantId, true)
      return {
        groups: req.tenantId === fjord ? [...groups] : [],
        mappings: mappings.filter((m) => m.tenantId === req.tenantId),
      }
    },
    upsertScimGroupRoleMapping: (req) => {
      authorized(req.tenantId, true)
      return command(req, () => {
        if (!clientRole(req.spicedbRelation))
          throw new ConnectError("Choose a tenant role", Code.InvalidArgument)
        if (req.tenantId !== fjord || !groups.some((g) => g.id === req.groupId))
          throw new ConnectError("Group unavailable", Code.NotFound)
        const index = mappings.findIndex(
          (m) =>
            m.tenantId === req.tenantId &&
            m.groupId === req.groupId &&
            m.spicedbRelation === req.spicedbRelation,
        )
        const mapping: ScimGroupRoleMapping = {
          $typeName: "openmsp.v1.ScimGroupRoleMapping",
          id: mappings[index]?.id ?? newUuidV7(),
          tenantId: req.tenantId,
          groupId: req.groupId,
          spicedbRelation: req.spicedbRelation,
        }
        if (index >= 0) mappings[index] = mapping
        else mappings.push(mapping)
        return { mapping, auditSeal: { entryHash: newUuidV7() } }
      })
    },
    deleteScimGroupRoleMapping: (req) => {
      authorized(req.tenantId, true)
      return command(req, () => {
        const index = mappings.findIndex(
          (m) => m.id === req.mappingId && m.tenantId === req.tenantId,
        )
        if (index < 0)
          throw new ConnectError("Assignment unavailable", Code.NotFound)
        mappings.splice(index, 1)
        return { auditSeal: { entryHash: newUuidV7() } }
      })
    },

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
          for (let i = 0; i < localPartyRoles.length; i++) {
            const row = localPartyRoles[i]!
            if (
              row.tenantId === req.tenantId &&
              row.engagedSubjectId === person.subjectPseudonymId
            )
              localPartyRoles[i] = {
                ...row,
                roleName: "",
                status:
                  row.spicedbRelation === "active_agent"
                    ? row.status
                    : "revoked",
              }
          }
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
  return { party, erased, groups }
}
