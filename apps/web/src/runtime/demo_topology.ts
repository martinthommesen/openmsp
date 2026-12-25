import { create } from "@bufbuild/protobuf"
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  AssertionKind,
  DEMO_IDS,
  EntityAliasSchema,
  FreshnessPolicy,
  newUuidV7,
  SidEntityLayer as Layer,
  SidGraphNodeSchema,
  type SidGraphEdge,
  type TopologyService,
} from "@openmsp/rpc-contracts"

import type { DemoCommand } from "./demo_commands"
import { demoPage } from "./demo_pages"
import type { WorkItemRow } from "./openmsp_data"
import { isWorkspaceEligibleRole, type OidcPersonaRole } from "./persona"
import { isTargetUri } from "./topology"

const bank = DEMO_IDS.tenantFjordBank
const serviceNames: Record<string, string> = {
  [bank]: "Vipps & SEPA Instant Checkout",
  [DEMO_IDS.tenantOsloLogistics]: "Nordic Fleet Dispatch API",
  [DEMO_IDS.tenantBergenEnergy]: "Hydro Substation Telemetry Stream",
  [DEMO_IDS.tenantNordicDefense]: "Secure communications",
}
const change = "sid:change:argocd:sync-a81f2c9"
const gateway = "sid:rfs:fjordbank:payment-gateway"
const party = "sid:party:fjordbank-retail"
const database = "sid:resource:rds:payments-pg-primary"

function seedGraph(ticket: WorkItemRow) {
  const { tenantId, primaryResourceUri: resource } = ticket
  const service = ticket.impactedCfsUris[0]!
  const name = serviceNames[tenantId]!
  const checkout = tenantId === bank
  const nodes = new Map<string, ReturnType<typeof makeNode>>()
  const edges: Omit<SidGraphEdge, "$typeName" | "highestSourceConnector">[] = []
  const aliases = new Map<string, ReturnType<typeof makeAlias>>()
  const hops = new Map<string, number>()

  function makeNode(
    sidUri: string,
    sidLayer: Layer,
    displayName: string,
    subtype: string,
  ) {
    return create(SidGraphNodeSchema, {
      tenantId,
      sidUri,
      sidLayer,
      displayName,
      subtype,
      requireClientProdCosign:
        checkout && sidLayer === Layer.CUSTOMER_FACING_SERVICE,
      freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
    })
  }
  function add(
    id: string,
    layer: Layer,
    title: string,
    subtype: string,
    distance: number,
  ) {
    nodes.set(id, makeNode(id, layer, title, subtype))
    hops.set(id, distance)
  }
  function link(sourceUri: string, predicate: string, targetUri: string) {
    edges.push({
      sourceUri,
      predicate,
      targetUri,
      subjectTenantId: tenantId,
      objectTenantId: tenantId,
    })
  }
  function makeAlias(
    aliasUri: string,
    canonicalSidUri: string,
    sourceConnector: string,
  ) {
    return create(EntityAliasSchema, {
      aliasUri,
      canonicalSidUri,
      sourceConnector,
      revision: newUuidV7(),
      updatedAt: timestampFromMs(Date.now()),
    })
  }
  add(service, Layer.CUSTOMER_FACING_SERVICE, name, "Customer service", 0)
  add(
    resource,
    Layer.RESOURCE,
    resource.split(":").at(-1)!,
    "Resource",
    checkout ? 2 : 1,
  )
  if (checkout) {
    add(
      party,
      Layer.PARTY,
      "FjordBank Retail Banking",
      "OrganizationDivision",
      1,
    )
    add(
      gateway,
      Layer.RESOURCE_FACING_SERVICE,
      "Payment Gateway",
      "MicroserviceMeshRFS",
      1,
    )
    add(
      resource,
      Layer.RESOURCE,
      "deploy/checkout-api",
      "KubernetesDeployment",
      2,
    )
    add(
      database,
      Layer.RESOURCE,
      "cnpg/payments-pg-primary",
      "CloudNativePGCluster",
      3,
    )
    add(change, Layer.CHANGE_EVENT, "Argo CD sync #a81f2c9", "ArgoCdSync", 3)
    link(party, "SUBSCRIBES_TO", service)
    link(service, "REALIZED_BY", gateway)
    link(gateway, "DEPENDS_ON", resource)
    link(resource, "DEPENDS_ON", database)
    link(change, "MODIFIED", resource)
    for (const [uri, source] of [
      ["argocd://fjordbank/payments-checkout", "argocd-gitops"],
      [
        "prom://eu-north-1/prod-payments/deploy/checkout-api",
        "prometheus-alertmanager",
      ],
    ] as const)
      aliases.set(uri, makeAlias(uri, resource, source))
  } else link(service, "DEPENDS_ON", resource)
  const resolve = (uri: string) =>
    aliases.get(uri.trim())?.canonicalSidUri ?? uri.trim()
  return {
    tenantId,
    service,
    name,
    resource,
    checkout,
    nodes,
    edges,
    aliases,
    hops,
    makeAlias,
    resolve,
  }
}

export function demoTopology(
  tickets: readonly WorkItemRow[],
  roleFor: (tenant: string) => OidcPersonaRole | undefined,
  execute: DemoCommand,
) {
  const graphs = new Map(tickets.map((t) => [t.tenantId, seedGraph(t)]))
  const occurred = Date.now() - 7 * 60_000
  function scope(
    tenant: string,
    permission: "read" | "write" | "portal" = "read",
  ) {
    const role = roleFor(tenant)
    const graph = graphs.get(tenant)
    if (
      !role ||
      !graph ||
      (permission !== "portal" && role === "client_requester") ||
      (permission === "write" && !isWorkspaceEligibleRole(role))
    )
      throw new ConnectError("Topology access denied", Code.PermissionDenied)
    return graph
  }
  function invalid(message: string): never {
    throw new ConnectError(message, Code.InvalidArgument)
  }
  function conflict(): never {
    throw new ConnectError(
      "The alias changed. Refresh the mappings and retry.",
      Code.Aborted,
    )
  }
  const service = {
    listPortalServices(req) {
      const g = scope(req.tenantId, "portal")
      return { services: [{ sidUri: g.service, displayName: g.name }] }
    },
    getNode(req) {
      const g = scope(req.tenantId)
      const node = g.nodes.get(g.resolve(req.sidUri))
      if (!node) throw new ConnectError("Node not found", Code.NotFound)
      return { node }
    },
    listNodes(req) {
      const g = scope(req.tenantId)
      const records = [...g.nodes.values()]
        .filter(
          (n) =>
            (!req.sidLayer || n.sidLayer === req.sidLayer) &&
            (!req.subtype || n.subtype === req.subtype),
        )
        .sort((a, b) => a.sidUri.localeCompare(b.sidUri))
      const { rows, page } = demoPage(records, req.page)
      return { nodes: rows, page }
    },
    getBlastRadius(req) {
      const g = scope(req.targetTenantId)
      if (!req.targetSidUris.length || req.targetSidUris.some((t) => !t.trim()))
        invalid("Supply a non-empty target URI")
      const targets = new Set(req.targetSidUris.map(g.resolve))
      const known = [...targets].filter((t) => g.nodes.has(t))
      const distances = known.flatMap((t) => g.hops.get(t) ?? [])
      const connected = distances.length > 0
      return {
        redactedSummary: { unresolvedTargetCount: targets.size - known.length },
        authorizedImpactedServices: connected
          ? [
              {
                tenantId: g.tenantId,
                cfsUri: g.service,
                cfsName: g.name,
                environment: g.checkout ? "production" : "",
                slaTier: g.checkout ? "platinum" : "",
                businessCriticality: g.checkout ? "mission_critical" : "",
                vipSubscriber: g.checkout,
                requireClientProdCosign: g.checkout,
                minHopDistance: Math.min(...distances),
              },
            ]
          : [],
        subgraphNodes: [...g.nodes.values()].filter(
          (n) => targets.has(n.sidUri) || (connected && g.hops.has(n.sidUri)),
        ),
        subgraphEdges: connected ? g.edges : [],
      }
    },
    correlateRecentChanges(req) {
      const g = scope(req.tenantId)
      const origin = g.resolve(req.originSidUri)
      const distance = [g.resource, gateway, g.service, party].indexOf(origin)
      if (
        !g.checkout ||
        distance < 0 ||
        distance > (req.maxHops || 4) ||
        Date.now() - occurred > (req.lookbackSeconds || 7200) * 1000
      )
        return { changes: [] }
      return {
        changes: [
          {
            changeTenantId: g.tenantId,
            changeUri: change,
            changeKind: "Argo CD sync",
            commitOrRunId: "a81f2c9",
            repoUrl: "https://github.com/fjordbank/payments-gitops",
            rollbackTarget: "7f3d901",
            occurredAt: timestampFromMs(occurred),
            modifiedNodeUris: [g.resource],
            dependencyHopsFromOrigin: distance,
            authorIdentityUri: "sid:identity:github:dev-release-bot",
          },
        ],
      }
    },
    listEntityAliases(req) {
      const g = scope(req.tenantId)
      const records = [...g.aliases.values()]
        .filter(
          (a) =>
            !req.canonicalSidUri || a.canonicalSidUri === req.canonicalSidUri,
        )
        .sort((a, b) => a.aliasUri.localeCompare(b.aliasUri))
      const { rows, page } = demoPage(records, req.page)
      return { aliases: rows, page }
    },
    upsertEntityAliases(req) {
      const g = scope(req.tenantId, "write")
      return execute(req, () => {
        if (!req.aliases.length) invalid("Supply an alias")
        const view = new Map(g.aliases)
        const seen = new Set<string>()
        for (const a of req.aliases) {
          const key = a.aliasUri.trim(),
            sid = a.canonicalSidUri.trim()
          if (
            !isTargetUri(key) ||
            !isTargetUri(sid) ||
            !sid.startsWith("sid:") ||
            seen.has(key)
          )
            invalid("Invalid or repeated alias")
          if ((g.aliases.get(key)?.revision ?? "") !== a.revision) conflict()
          seen.add(key)
          view.set(
            key,
            g.makeAlias(key, sid, a.sourceConnector.trim() || "manual"),
          )
        }
        for (const a of view.values())
          if (view.has(a.canonicalSidUri))
            invalid("Aliases cannot point to other aliases")
        for (const key of seen) g.aliases.set(key, view.get(key)!)
        return { upsertedCount: seen.size }
      })
    },
    deleteEntityAlias(req) {
      const g = scope(req.tenantId, "write")
      return execute(req, () => {
        const key = req.aliasUri.trim()
        if (g.aliases.get(key)?.revision !== req.expectedRevision) conflict()
        g.aliases.delete(key)
        return {}
      })
    },
    ingestAssertions(req) {
      const g = scope(req.tenantId, "write")
      return execute(req, () => {
        const records = req.assertions.map((a) => {
          const sidUri = g.resolve(a.subjectUri)
          if (
            a.assertionKind !== AssertionKind.NODE_UPSERT ||
            a.subjectLayer !== Layer.RESOURCE ||
            !sidUri.startsWith("sid:resource:") ||
            !isTargetUri(sidUri)
          )
            invalid("The demo supports resource attestations only")
          let displayName: string
          try {
            displayName = JSON.parse(a.attributesJson).display_name?.trim()
          } catch {
            return invalid("Invalid resource attributes")
          }
          if (!displayName) invalid("Supply a display name")
          return create(SidGraphNodeSchema, {
            tenantId: g.tenantId,
            sidUri,
            displayName,
            sidLayer: a.subjectLayer,
            subtype: a.subjectSubtype,
            freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
            updatedAt: timestampFromMs(Date.now()),
            propertiesJson: a.attributesJson,
          })
        })
        for (const n of records) g.nodes.set(n.sidUri, n)
        return { acceptedCount: records.length }
      })
    },
  } satisfies Partial<ServiceImpl<typeof TopologyService>>
  return {
    service,
    subscribed: (tenant: string, uri: string) =>
      scope(tenant, "portal").service === uri,
  }
}
