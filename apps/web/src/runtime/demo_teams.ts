import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import {
  DEMO_IDS,
  isUuid,
  newUuidV7,
  type PartyService,
  type Team,
} from "@openmsp/rpc-contracts"
import type { DemoCommand } from "./demo_commands"
import { demoPage } from "./demo_pages"
import {
  canAdministerTenant,
  isWorkspaceEligibleRole,
  type OidcPersonaRole,
} from "./persona"
import { teamSlugError, pagingErrors } from "./team_settings"

export function initialTeams(
  groups: readonly { id: string; displayName: string }[],
) {
  const team = (
    id: string,
    tenantId: string,
    slug: string,
    displayName: string,
    scimManaged = false,
  ): Team => ({
    $typeName: "openmsp.v1.Team",
    id,
    tenantId,
    slug,
    displayName,
    scimManaged,
    version: 1n,
    pagingWebhook: "",
    pagingWebhookHost: "",
    pagingWebhookSecretRefUri: "",
  })
  const {
    teamSrePayments,
    teamFjordPlatform,
    teamPlatformK8s,
    teamSreSovereign,
    tenantFjordBank,
    tenantOsloLogistics,
    tenantNordicDefense,
  } = DEMO_IDS
  return [
    team(
      teamSrePayments,
      tenantFjordBank,
      "sre-payments",
      "Payments Reliability Squad",
    ),
    team(
      teamFjordPlatform,
      tenantFjordBank,
      "platform-k8s",
      "Kubernetes Platform Engineering",
    ),
    team(
      teamPlatformK8s,
      tenantOsloLogistics,
      "platform-k8s",
      "Oslo Platform Kubernetes Squad",
    ),
    team(
      teamSreSovereign,
      tenantNordicDefense,
      "sre-sovereign",
      "Sovereign Airgap Operations",
    ),
    ...groups.map((g) =>
      team(
        g.id,
        tenantFjordBank,
        g.displayName.toLowerCase(),
        g.displayName,
        true,
      ),
    ),
  ]
}

function invalid(message: string): never {
  throw new ConnectError(message, Code.InvalidArgument)
}
function manual(team: Team) {
  if (team.scimManaged)
    throw new ConnectError(
      "Change this team in the SCIM directory.",
      Code.FailedPrecondition,
    )
}
export function demoTeams(
  teams: Team[],
  roleFor: (tenant: string) => OidcPersonaRole | undefined,
  command: DemoCommand,
  used: (id: string) => boolean,
  unassign: (team: Team) => void,
) {
  function access(tenant: string, write: boolean) {
    const role = roleFor(tenant)
    if (
      !role ||
      !isWorkspaceEligibleRole(role) ||
      (write && !canAdministerTenant(role))
    )
      throw new ConnectError("Team access required.", Code.PermissionDenied)
    return canAdministerTenant(role)
  }
  function reviewed(tenant: string, id: string, version: bigint) {
    const key = id.trim().toLowerCase()
    if (!isUuid(key) || version < 1n) invalid("Review the team and version.")
    const team = teams.find((t) => t.id === key && t.tenantId === tenant)
    if (!team) throw new ConnectError("Team unavailable.", Code.NotFound)
    manual(team)
    if (team.version !== version)
      throw new ConnectError("The team changed.", Code.Aborted)
    return team
  }
  return {
    listTeams(req) {
      const admin = access(req.tenantId, false)
      const { rows, page } = demoPage(
        teams
          .filter((t) => t.tenantId === req.tenantId)
          .sort((a, b) => (a.slug < b.slug ? -1 : a.slug > b.slug ? 1 : 0)),
        req.page,
      )
      return {
        teams: admin
          ? rows
          : rows.map(({ scimManaged: _, ...t }) => ({
              ...t,
              pagingWebhook: "",
              pagingWebhookSecretRefUri: "",
            })),
        page,
      }
    },
    upsertTeam(req) {
      access(req.tenantId, true)
      return command(req, () => {
        const { tenantId, teamId, expectedVersion } = req
        const slug = req.slug.trim().toLowerCase()
        const pagingWebhook = req.pagingWebhook.trim()
        const pagingWebhookSecretRefUri = req.pagingWebhookSecretRefUri.trim()
        const errors = pagingErrors(
          tenantId,
          pagingWebhook,
          pagingWebhookSecretRefUri,
        )
        const problem =
          teamSlugError(slug) ?? errors.webhook ?? errors.reference
        if (problem) invalid(problem)
        const row =
          teamId === undefined
            ? undefined
            : reviewed(tenantId, teamId, expectedVersion)
        if (!row && expectedVersion !== 0n)
          invalid("Create a team without a version.")
        if (row && row.slug !== slug)
          invalid("A team routing slug cannot change.")
        const other = teams.find(
          (t) => t.tenantId === tenantId && t.slug === slug && t.id !== row?.id,
        )
        if (other) {
          manual(other)
          throw new ConnectError(
            "A team already uses this routing slug.",
            Code.AlreadyExists,
          )
        }
        const team: Team = {
          $typeName: "openmsp.v1.Team",
          id: row?.id ?? newUuidV7(),
          tenantId,
          slug,
          version: expectedVersion + 1n,
          displayName: req.displayName.trim() || slug,
          pagingWebhook,
          pagingWebhookSecretRefUri,
          scimManaged: false,
          pagingWebhookHost: pagingWebhook ? new URL(pagingWebhook).host : "",
          createdAt: row?.createdAt ?? timestampFromMs(Date.now()),
        }
        if (row) teams[teams.indexOf(row)] = team
        else teams.push(team)
        return { team }
      })
    },
    deleteTeam(req) {
      access(req.tenantId, true)
      return command(req, () => {
        const team = reviewed(req.tenantId, req.teamId, req.expectedVersion)
        if (used(team.id))
          throw new ConnectError(
            "Paging configuration or incident history still refers to this team.",
            Code.FailedPrecondition,
          )
        unassign(team)
        teams.splice(teams.indexOf(team), 1)
        return {}
      })
    },
  } satisfies Partial<ServiceImpl<typeof PartyService>>
}
