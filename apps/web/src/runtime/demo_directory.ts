import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import { DEMO_IDS, isUuid, type PartyService } from "@openmsp/rpc-contracts"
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
  const party = {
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
