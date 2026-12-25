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
import { demoInventoryPage } from "./demo_pages"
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

function invalid(message: string): never {
  throw new ConnectError(message, Code.InvalidArgument)
}

function seedGraph(ticket: WorkItemRow) {
  const { tenantId, primaryResourceUri: resource } = ticket
  const service = ticket.impactedCfsUris[0]!
  const name = serviceNames[tenantId]!
  const checkout = tenantId === bank
  const nodes = new Map<string, ReturnType<typeof makeNode>>()
  const edges: Omit<SidGraphEdge, "$typeName" | "highestSourceConnector">[] = []
  const aliases = new Map<string, ReturnType<typeof makeAlias>>()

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
  function add(id: string, layer: Layer, title: string, subtype: string) {
    nodes.set(id, makeNode(id, layer, title, subtype))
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
  add(service, Layer.CUSTOMER_FACING_SERVICE, name, "Customer service")
  if (checkout) {
    add(party, Layer.PARTY, "FjordBank Retail Banking", "OrganizationDivision")
    add(
      gateway,
      Layer.RESOURCE_FACING_SERVICE,
      "Payment Gateway",
      "MicroserviceMeshRFS",
    )
    add(resource, Layer.RESOURCE, "deploy/checkout-api", "KubernetesDeployment")
    add(
      database,
      Layer.RESOURCE,
      "cnpg/payments-pg-primary",
      "CloudNativePGCluster",
    )
    add(change, Layer.CHANGE_EVENT, "Argo CD sync #a81f2c9", "ArgoCdSync")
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
  } else {
    add(resource, Layer.RESOURCE, resource.split(":").at(-1)!, "Resource")
    link(service, "DEPENDS_ON", resource)
  }
  function resolve(uri: string) {
    const trimmed = uri.trim()
    if (!trimmed) invalid("Supply a non-empty SID or alias")
    return aliases.get(trimmed)?.canonicalSidUri ?? trimmed
  }

  // The demo has one tenant per graph. Keep the same path rules as
  // GetBlastRadius (upstream), CorrelateRecentChanges and GetServiceSubgraph.
  function distances(
    origins: string[],
    mode: "impact" | "changes" | "all",
    depth: number,
  ) {
    if (depth < 0 || depth > 6)
      invalid("Traversal depth must be between 0 and 6")
    const hops = new Map<string, number>()
    const queue = origins.filter((uri) => nodes.has(uri))
    for (const target of queue) hops.set(target, 0)
    for (const uri of queue) {
      const next = hops.get(uri)! + 1
      if (next > (depth || 4)) continue
      for (const edge of edges) {
        if (
          mode !== "all" &&
          edge.predicate !== "DEPENDS_ON" &&
          edge.predicate !== "REALIZED_BY"
        )
          continue
        const other =
          edge.targetUri === uri
            ? edge.sourceUri
            : mode !== "impact" && edge.sourceUri === uri
              ? edge.targetUri
              : undefined
        if (!other || hops.has(other) || !nodes.has(other)) continue
        hops.set(other, next)
        queue.push(other)
      }
    }
    return hops
  }

  function subgraph(uris: Iterable<string>) {
    const included = new Set(uris)
    return {
      nodes: [...included].sort().map((id) => nodes.get(id)!),
      edges: edges.filter(
        (e) => included.has(e.sourceUri) && included.has(e.targetUri),
      ),
    }
  }
  function blastGraph(hops: Map<string, number>) {
    const included = new Set(hops.keys())
    for (const edge of edges) {
      if (hops.has(edge.sourceUri)) included.add(edge.targetUri)
      if (hops.has(edge.targetUri)) {
        const layer = nodes.get(edge.sourceUri)?.sidLayer
        if (
          layer === Layer.CHANGE_EVENT ||
          layer === Layer.PARTY ||
          layer === Layer.ALARM
        )
          included.add(edge.sourceUri)
      }
    }
    return subgraph(included)
  }

  return {
    tenantId,
    service,
    name,
    resource,
    checkout,
    nodes,
    edges,
    aliases,
    distances,
    subgraph,
    blastGraph,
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
      if (req.sidLayer && !Layer[req.sidLayer]) invalid("Unsupported SID layer")
      const subtype = req.subtype.trim()
      const records = [...g.nodes.values()].filter(
        (n) =>
          (!req.sidLayer || n.sidLayer === req.sidLayer) &&
          (!subtype || n.subtype === subtype),
      )
      const { rows, page } = demoInventoryPage(
        records,
        req.page,
        {
          list: "nodes",
          tenant: g.tenantId,
          layer: req.sidLayer ? Layer[req.sidLayer]!.toLowerCase() : "",
          filter: subtype,
        },
        (n) => n.sidUri,
      )
      return { nodes: rows, page }
    },
    getServiceSubgraph(req) {
      const g = scope(req.tenantId)
      return g.subgraph(
        g.distances([g.resolve(req.rootSidUri)], "all", req.maxDepth).keys(),
      )
    },
    getBlastRadius(req) {
      const g = scope(req.targetTenantId)
      if (!req.targetSidUris.length) invalid("Supply at least one target URI")
      const targets = [...new Set(req.targetSidUris.map(g.resolve))]
      const matchedTargetSidUris = targets.filter((t) => g.nodes.has(t)).sort()
      const hops = g.distances(matchedTargetSidUris, "impact", 6)
      const graph = g.blastGraph(hops)
      const minHopDistance = hops.get(g.service)
      return {
        matchedTargetSidUris,
        redactedSummary: {
          unresolvedTargetCount: targets.length - matchedTargetSidUris.length,
        },
        authorizedImpactedServices:
          minHopDistance !== undefined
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
                  minHopDistance,
                },
              ]
            : [],
        subgraphNodes: graph.nodes,
        subgraphEdges: graph.edges,
      }
    },
    correlateRecentChanges(req) {
      const g = scope(req.tenantId)
      if (req.lookbackSeconds < 0 || req.lookbackSeconds > 604800)
        invalid("Lookback must be between 0 and 604800 seconds")
      const distance = g
        .distances([g.resolve(req.originSidUri)], "changes", req.maxHops)
        .get(g.resource)
      if (
        !g.checkout ||
        distance === undefined ||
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
      const canonical = req.canonicalSidUri.trim()
      const records = [...g.aliases.values()].filter(
        (a) => !canonical || a.canonicalSidUri === canonical,
      )
      const { rows, page } = demoInventoryPage(
        records,
        req.page,
        { list: "aliases", tenant: g.tenantId, layer: "", filter: canonical },
        (a) => a.aliasUri,
      )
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
