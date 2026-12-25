import { demoAccess } from "./demo_access"
import { bankingPolicyID, demoSla } from "./demo_sla"
import { initialTeams, demoTeams } from "./demo_teams"
import { demoAlarms } from "./demo_alarms"
import { demoOnCall } from "./demo_oncall"
import { demoDirectory } from "./demo_directory"
import { demoKnowledge } from "./demo_knowledge"
import { demoTopology } from "./demo_topology"
import { createDemoCommand } from "./demo_commands"
import { demoAttachments } from "./demo_attachments"
import { demoPage } from "./demo_pages"
import {
  canReadTicket,
  demoTickets,
  resolutionTimer,
  toWorkItemProto,
  type DemoWorkItem,
} from "./demo_tickets"
import { demoTicketLinks } from "./demo_ticket_links"
import { isMspRole } from "./persona"
import { demoCatalog } from "./demo_catalog"
import { demoUsage } from "./demo_usage"
import { demoApprovals, paymentsBinding } from "./demo_approvals"
import { create } from "@bufbuild/protobuf"
import {
  timestampFromMs,
  timestampMs,
} from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect"
import {
  AlarmAckState,
  AlarmLifecycleState,
  AuditService,
  CatalogService,
  CfsHealthSummarySchema,
  type ConnectorBinding,
  ConnectorService,
  DEMO_IDS,
  EventHubService,
  type HubSubscription,
  IntelligenceService,
  type MaintenanceWindow,
  MaintenanceWindowKind,
  makeClientsFromTransport,
  type MerkleAnchorView,
  newUuidV7,
  type OpenMspClients,
  OperationsService,
  OrderItemAction,
  PartyService,
  PolicyOutcome,
  ScopeCollectionCursorSchema,
  SeverityLevel,
  SyncService,
  TopologyService,
  VisibilityTier,
  type WebhookDeliveryRecord,
  WorkItemKind,
} from "@openmsp/rpc-contracts"

import type {
  ActivePersona,
  AlarmRow,
} from "./openmsp_data"

export const DEMO_STORE_EPOCH_ID = "2fd10e94-85e4-57bf-9f5c-3ad607257828"

export const SEEDED_WORK_ITEMS: ReadonlyArray<DemoWorkItem> = [
  {
    id: DEMO_IDS.workItemFjordBank1042,
    slaPolicyId: bankingPolicyID,
    requesterPseudonymId: DEMO_IDS.actorSystem,
    displayKey: "FB-INC-1042",
    tenantId: DEMO_IDS.tenantFjordBank,
    kind: WorkItemKind.TROUBLE_TICKET,
    title: "Checkout API HTTP 5xx Surge (38.4%) - PG Connection Pool Exhausted",
    descriptionMd:
      "Prometheus alert `HighErrorRate5xx` fired in **prod-payments** 7m after ArgoCD sync `a81f2c9` raised per-pod pool size from 25 to 60 across 6 replicas (360 > 200 `max_connections`).",
    lifecycleState: "IN_PROGRESS",
    severity: SeverityLevel.CRITICAL,
    priority: 1,
    visibility: VisibilityTier.PUBLIC_REQUESTER,
    assignedTeamId: DEMO_IDS.teamSrePayments,
    primaryResourceUri:
      "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
    impactedCfsUris: ["sid:cfs:fjordbank:instant-payments"],
    slaTimers: [resolutionTimer(1800, 1410, true)],
    orderItems: [],
    version: 2n,
  },
  {
    id: DEMO_IDS.workItemOsloOrder2018,
    requesterPseudonymId: DEMO_IDS.actorMaja,
    displayKey: "OL-ORD-2018",
    tenantId: DEMO_IDS.tenantOsloLogistics,
    kind: WorkItemKind.SERVICE_ORDER,
    title:
      "Provision Staging Namespace & Telemetry Role for Route-Optimizer v3",
    descriptionMd:
      "Staging namespace and temporary log access for rollout validation.",
    lifecycleState: "COMPLETED",
    severity: SeverityLevel.MINOR,
    priority: 3,
    visibility: VisibilityTier.PUBLIC_REQUESTER,
    assignedTeamId: DEMO_IDS.teamPlatformK8s,
    primaryResourceUri: "sid:resource:k8s:ns/staging-dispatch",
    impactedCfsUris: ["sid:cfs:oslologistics:fleet-routing"],
    slaTimers: [],
    orderItems: ["ns-route-opt-stg", "iam-route-opt-logs"].map((itemCode) => ({
      itemCode,
      orderAction: OrderItemAction.ADD,
      itemState: "COMPLETED",
    })),
    version: 1n,
  },
  {
    id: DEMO_IDS.workItemBergen3009,
    requesterPseudonymId: DEMO_IDS.actorSystem,
    displayKey: "BE-INC-3009",
    tenantId: DEMO_IDS.tenantBergenEnergy,
    kind: WorkItemKind.TROUBLE_TICKET,
    title: "Staging SCADA Telemetry Buffer Consumer Lag > 15s",
    descriptionMd:
      "**Tier 3 Autonomous** remediation scaled consumer partition workers within sliding hourly blast budget (1/6 units used).",
    lifecycleState: "RESOLVED",
    severity: SeverityLevel.WARNING,
    priority: 3,
    visibility: VisibilityTier.TENANT_INTERNAL,
    assignedTeamId: "",
    primaryResourceUri:
      "sid:resource:k8s:bergen-stage:telemetry/deploy/telemetry-buffer",
    impactedCfsUris: ["sid:cfs:bergenenergy:scada-telemetry"],
    slaTimers: [resolutionTimer(3600, 3506, false)],
    orderItems: [],
    version: 2n,
  },
]

export const SEEDED_ND_SOVEREIGN_WORK_ITEM: DemoWorkItem = {
  id: DEMO_IDS.workItemNordicSec881,
  requesterPseudonymId: DEMO_IDS.actorSystem,
  displayKey: "ND-SEC-881",
  tenantId: DEMO_IDS.tenantNordicDefense,
  kind: WorkItemKind.TROUBLE_TICKET,
  title: "Sovereign Airgap Diode Integrity Alert on HSM Boundary",
  descriptionMd:
    "Unidirectional optical diode reported frame parity drift on `sid:resource:hsm:nd-airgap-diode-1`. Requires ticket-verified JIT Break-Glass elevation.",
  lifecycleState: "IN_PROGRESS",
  severity: SeverityLevel.CRITICAL,
  priority: 1,
  visibility: VisibilityTier.TENANT_INTERNAL,
  assignedTeamId: DEMO_IDS.teamSreSovereign,
  primaryResourceUri: "sid:resource:hsm:nd-airgap-diode-1",
  impactedCfsUris: ["sid:cfs:nordicdefense:secure-comms"],
  slaTimers: [resolutionTimer(1800, 900, true)],
  orderItems: [],
  version: 1n,
  ephemeralRamOnly: true,
}

export const SEEDED_ALARMS: ReadonlyArray<AlarmRow> = [
  {
    id: DEMO_IDS.alarm9001,
    tenantId: DEMO_IDS.tenantFjordBank,
    version: 1n,
    alarmType: "QualityOfServiceAlarm",
    severity: SeverityLevel.CRITICAL,
    state: AlarmLifecycleState.RAISED,
    ackState: AlarmAckState.ACKNOWLEDGED,
    ackActorPseudonymId: DEMO_IDS.actorAstrid,
    sourceConnectorBindingId: DEMO_IDS.connectorFjordBankProm,
    probableCause: "ConnectionPoolExhausted",
    specificProblem:
      "HTTP 5xx error ratio 38.4% on deploy/checkout-api (threshold 2.0%)",
    affectedResourceUri:
      "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
    workItemId: DEMO_IDS.workItemFjordBank1042,
  },
  {
    id: DEMO_IDS.alarm9002,
    tenantId: DEMO_IDS.tenantFjordBank,
    version: 1n,
    alarmType: "ProcessingErrorAlarm",
    severity: SeverityLevel.MAJOR,
    state: AlarmLifecycleState.RAISED,
    ackState: AlarmAckState.UNACKNOWLEDGED,
    probableCause: "UpstreamDependencyFailure",
    specificProblem:
      "Vipps & SEPA Instant Checkout fast-burn SLO budget > 14.4x",
    affectedResourceUri: "sid:rfs:fjordbank:payment-gateway",
    workItemId: DEMO_IDS.workItemFjordBank1042,
  },
]

export interface DemoRuntimeHooks {
  readonly getCurrentPersona: () => ActivePersona
}

export const createDemoFallbackClients = (
  hooks: DemoRuntimeHooks,
): OpenMspClients => {
  const demoCommand = createDemoCommand(hooks.getCurrentPersona)
  const access = demoAccess(hooks.getCurrentPersona, demoCommand)
  const { activeOrganizations, roleFor } = access
  const seededTickets = [...SEEDED_WORK_ITEMS, SEEDED_ND_SOVEREIGN_WORK_ITEM]
  const localWorkItems = new Map<string, DemoWorkItem>(
    seededTickets.map((wi) => [wi.id, { ...wi }]),
  )
  function visibleCollections(requested?: readonly string[]) {
    const persona = hooks.getCurrentPersona()
    const tenants = new Set<string>(
      activeOrganizations(requested).map((org) => org.id),
    )
    const permitted = (item: { tenantId: string }) => tenants.has(item.tenantId)
    const requester = persona.role === "client_requester"
    const workItems = Array.from(localWorkItems.values()).filter(
      (wi) => permitted(wi) && canReadTicket(persona, wi),
    )
    return {
      tenants,
      workItems,
      alarms: requester ? [] : [...localAlarms.rows.values()].filter(permitted),
    }
  }
  function findVisibleTicket(tenantId: string, id: string) {
    const found = visibleCollections().workItems.find(
      (wi) =>
        (!tenantId || wi.tenantId === tenantId) &&
        (wi.id === id || wi.displayKey === id),
    )
    if (!found) throw new ConnectError("Ticket not found", Code.NotFound)
    return found
  }
  const localMaintWindows: Array<MaintenanceWindow> = [
    {
      $typeName: "openmsp.v1.MaintenanceWindow",
      id: "23a9df4b-1b4c-5f0d-8e1a-300000000301",
      tenantId: DEMO_IDS.tenantFjordBank,
      title: "Payments database patch",
      windowKind: MaintenanceWindowKind.SUPPRESS_ALARMS,
      affectedSidUris: ["sid:resource:rds:payments-pg-primary"],
      version: 1n,
      startsAt: timestampFromMs(Date.now() + 3600000),
      endsAt: timestampFromMs(Date.now() + 7200000),
      createdByPseudonymId: DEMO_IDS.actorAstrid,
    },
  ]
  const sla = demoSla(roleFor, id => [...localWorkItems.values()].some(w=>w.slaPolicyId===id), demoCommand)
  function bindingIndex(req: {
    tenantId: string
    connectorBindingId: string
    expectedVersion: bigint
  }) {
    const idx = localConnectors.findIndex(
      (b) => b.id === req.connectorBindingId && b.tenantId === req.tenantId,
    )
    if (idx < 0)
      throw new ConnectError("Connector binding not found", Code.NotFound)
    if (localConnectors[idx]!.version !== req.expectedVersion)
      throw new ConnectError("Connector binding changed", Code.Aborted)
    return idx
  }
  function requireSubscription(req: {
    tenantId: string
    subscriptionId: string
  }) {
    const idx = localHubSubs.findIndex(
      (s) => s.id === req.subscriptionId && s.tenantId === req.tenantId,
    )
    if (idx < 0) throw new ConnectError("Subscription not found", Code.NotFound)
    return idx
  }

  const localConnectors: Array<ConnectorBinding> = [
    {
      $typeName: "openmsp.v1.ConnectorBinding",
      id: paymentsBinding,
      tenantId: DEMO_IDS.tenantFjordBank,
      connectorType: "gitops.argocd",
      name: "FjordBank Prod Payments Edge ArgoCD",
      maxSourcePrio: 90,
      executionPlane: "EDGE_MTLS",
      edgeZone: "no-oslo-vpc-prod",
      secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd-token`,
      inboundHmacRef: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd-hmac`,
      configPayloadJson: '{"server":"https://argocd.internal.fjordbank.no"}',
      enabled: true,
      version: 1n,
    },
    {
      $typeName: "openmsp.v1.ConnectorBinding",
      id: "23a9df4b-1b4c-5f0d-8e1a-500000000102",
      tenantId: DEMO_IDS.tenantFjordBank,
      connectorType: "observability.prometheus-alertmanager",
      name: "FjordBank Control Plane Alertmanager",
      maxSourcePrio: 80,
      executionPlane: "CONTROL_PLANE",
      edgeZone: "",
      secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/prom-bearer`,
      inboundHmacRef: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/prom-hmac`,
      configPayloadJson: '{"scrape_interval":"15s"}',
      enabled: true,
      version: 1n,
    },
  ]
  const localHubSubs: Array<HubSubscription> = [
    {
      $typeName: "openmsp.v1.HubSubscription",
      id: "23a9df4b-1b4c-5f0d-8e1a-600000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      tmfApiCode: "TMF621",
      callbackUrl: "https://siem.fjordbank.no/webhooks/tmf621",
      queryFilter: "eventType=TroubleTicketStateChangeEvent",
      active: true,
    },
  ]
  const localDeliveries: Array<WebhookDeliveryRecord> = [
    {
      $typeName: "openmsp.v1.WebhookDeliveryRecord",
      id: 101n,
      subscriptionId: "23a9df4b-1b4c-5f0d-8e1a-600000000101",
      jetstreamSeq: 18n,
      attemptCount: 1,
      status: "delivered",
      lastHttpStatus: 200,
    },
    {
      $typeName: "openmsp.v1.WebhookDeliveryRecord",
      id: 102n,
      subscriptionId: "23a9df4b-1b4c-5f0d-8e1a-600000000101",
      jetstreamSeq: 19n,
      attemptCount: 5,
      status: "dead_letter",
      lastHttpStatus: 503,
    },
  ]
  const localAuditHashes = [
    "3a1f9c02e4b8d1776c9a04e2b3f1d8c7a6b5e4d3c2b1a09f8e7d6c5b4a3f2e1d",
    "7c4e8a91b2d3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7",
    "9f0c81b3a12e7744c0b8f391a6d2e4185566778899aabbccddeeff0011223344",
    "c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a",
  ]
  const localMerkleAnchors: Array<MerkleAnchorView> = [
    {
      $typeName: "openmsp.v1.MerkleAnchorView",
      id: 1n,
      tenantId: DEMO_IDS.tenantFjordBank,
      fromSeq: 1n,
      toSeq: 4n,
      merkleRootSha256:
        "e4a8d91c72b6f03519c4e28a7b6d5f4e3c2b1a0987654321fedcba9876543210",
      openbaoTransitSig:
        "vault:v1:MEUCIQDfjordbankMerkleRootTransitSigBase64==",
      wormObjectUri: `s3://openmsp-audit-worm/merkle-anchors/${DEMO_IDS.tenantFjordBank}/000000000001-000000000004.jcs.json`,
      wormBundleSha256:
        "8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c",
    },
  ]
  const approvals = demoApprovals(
    hooks.getCurrentPersona,
    roleFor,
    (apr) => localConnectors.some(
      (b) =>
        b.tenantId === apr.tenantId &&
        b.id === apr.connectorBindingId &&
        b.enabled &&
        b.version === apr.connectorBindingVersion,
    ),
    demoCommand,
  )
  const directory = demoDirectory(
    hooks.getCurrentPersona,
    (tenant) => roleFor(tenant) !== undefined,
    demoCommand,
  )

  const localTeams = initialTeams(directory.groups)
  const onCall = demoOnCall(
    hooks.getCurrentPersona,
    localTeams,
    visibleCollections,
    demoCommand,
    directory.erased,
  )
  const localAlarms = demoAlarms(
    SEEDED_ALARMS,
    roleFor,
    () => hooks.getCurrentPersona().actorId,
    demoCommand,
    onCall.resolve,
  )
  const teamService = demoTeams(
    localTeams,
    roleFor,
    demoCommand,
    onCall.usesTeam,
    (team) => {
      for (const [id, row] of localWorkItems)
        if (row.tenantId === team.tenantId && row.assignedTeamId === team.id)
          localWorkItems.set(id, {
            ...row,
            assignedTeamId: "",
            version: row.version + 1n,
          })
    },
  )

  const transport = createRouterTransport(({ service }) => {
    service(PartyService, {
      ...access.services(localWorkItems, localAlarms.rows),
      ...directory.party,
      ...teamService,
    })

    const topology = demoTopology(seededTickets, roleFor, demoCommand)
    service(TopologyService, topology.service)

    service(OperationsService, {
      ...demoTickets({
        persona: hooks.getCurrentPersona,
        roleFor,
        rows: localWorkItems,
        teams: localTeams,
        visible: (tenants) => visibleCollections(tenants).workItems,
        find: findVisibleTicket,
        sla,
        resolve: onCall.resolve,
        subscribed: topology.subscribed,
        command: demoCommand,
      }),
      ...localAlarms.operations,
      ...demoTicketLinks(
        roleFor,
        (tenant) => visibleCollections([tenant]).workItems,
        demoCommand,
      ),
      ...demoAttachments(
        hooks.getCurrentPersona,
        findVisibleTicket,
        demoCommand,
        directory.erased,
      ),
      ...onCall.operations,
    })

    service(CatalogService, {
      ...demoCatalog(hooks.getCurrentPersona, roleFor, demoCommand),
      ...sla.catalog,
      listMaintenanceWindows: (req) => {
        const { rows, page } = demoPage(
          localMaintWindows.filter((w) => w.tenantId === req.tenantId),
          req.page,
        )
        return { windows: rows, page }
      },
      upsertMaintenanceWindow: (req) => {
        const prior = req.maintenanceWindowId
          ? localMaintWindows.find(
              (w) =>
                w.tenantId === req.tenantId && w.id === req.maintenanceWindowId,
            )
          : undefined
        if (req.maintenanceWindowId && !prior)
          throw new ConnectError("Window not found", Code.NotFound)
        if ((prior?.version ?? 0n) !== req.expectedVersion)
          throw new ConnectError("This window has changed", Code.Aborted)
        if (
          prior?.cancelledAt ||
          (prior?.startsAt && timestampMs(prior.startsAt) <= Date.now())
        )
          throw new ConnectError(
            "This window cannot be edited",
            Code.FailedPrecondition,
          )
        if (
          !req.startsAt ||
          !req.endsAt ||
          timestampMs(req.endsAt) <=
            Math.max(Date.now(), timestampMs(req.startsAt))
        )
          throw new ConnectError(
            "Check the start and end times",
            Code.InvalidArgument,
          )
        if (
          localMaintWindows.some(
            (w) =>
              w.tenantId === req.tenantId &&
              w.id !== prior?.id &&
              !w.cancelledAt &&
              w.title === req.title &&
              w.startsAt &&
              timestampMs(w.startsAt) === timestampMs(req.startsAt!),
          )
        )
          throw new ConnectError(
            "A window with this title and start is already scheduled",
            Code.AlreadyExists,
          )
        if (
          !req.title.trim() ||
          ![
            MaintenanceWindowKind.SUPPRESS_ALARMS,
            MaintenanceWindowKind.CHANGE_FREEZE,
          ].includes(req.windowKind) ||
          (req.tenantWide
            ? req.windowKind !== MaintenanceWindowKind.CHANGE_FREEZE ||
              req.affectedSidUris.length > 0
            : req.affectedSidUris.length === 0 ||
              req.affectedSidUris.some((uri) => !/^sid:\S+$/.test(uri)))
        )
          throw new ConnectError(
            "Check the title, effect and SID targets",
            Code.InvalidArgument,
          )
        const win: MaintenanceWindow = {
          $typeName: "openmsp.v1.MaintenanceWindow",
          id: prior?.id ?? newUuidV7(),
          tenantId: req.tenantId,
          title: req.title,
          windowKind: req.windowKind,
          affectedSidUris: [...new Set(req.affectedSidUris)].sort(),
          version: (prior?.version ?? 0n) + 1n,
          startsAt: req.startsAt,
          endsAt: req.endsAt,
          createdByPseudonymId:
            prior?.createdByPseudonymId ?? hooks.getCurrentPersona().actorId,
        }
        if (prior) localMaintWindows[localMaintWindows.indexOf(prior)] = win
        else localMaintWindows.push(win)
        return { maintenanceWindow: win }
      },
      cancelMaintenanceWindow: (req) => {
        const win = localMaintWindows.find(
          (w) =>
            w.id === req.maintenanceWindowId && w.tenantId === req.tenantId,
        )
        if (!win) throw new ConnectError("Window not found", Code.NotFound)
        if (win.version !== req.expectedVersion)
          throw new ConnectError("This window has changed", Code.Aborted)
        if (
          win.cancelledAt ||
          !win.endsAt ||
          timestampMs(win.endsAt) <= Date.now()
        )
          throw new ConnectError(
            "This window has ended or was cancelled",
            Code.FailedPrecondition,
          )
        const cancelled = {
          ...win,
          cancelledAt: timestampFromMs(Date.now()),
          version: win.version + 1n,
        }
        localMaintWindows[localMaintWindows.indexOf(win)] = cancelled
        return { maintenanceWindow: cancelled }
      },
      ...demoKnowledge(
        hooks.getCurrentPersona,
        (tenantId) => roleFor(tenantId) !== undefined,
        findVisibleTicket,
        demoCommand,
      ),
      ...demoUsage(access.usageScope, demoCommand),
    })

    service(IntelligenceService, {
      ...approvals.methods,
      evaluateAgentAction: () => ({
        outcome: PolicyOutcome.REQUIRE_HUMAN_APPROVAL,
      }),
    })

    service(ConnectorService, {
      listConnectorBindings: (req) => ({
        bindings: localConnectors.filter((b) => b.tenantId === req.tenantId),
      }),
      registerConnectorBinding: (req) =>
        demoCommand(req, () => {
          if (
            localConnectors.some(
              (b) =>
                b.tenantId === req.tenantId &&
                b.connectorType === req.connectorType &&
                b.name === req.name,
            )
          )
            throw new ConnectError(
              "Choose a different name for this connector type.",
              Code.AlreadyExists,
            )
          const created: ConnectorBinding = {
            $typeName: "openmsp.v1.ConnectorBinding",
            id: newUuidV7(),
            tenantId: req.tenantId,
            connectorType: req.connectorType,
            name: req.name,
            maxSourcePrio: req.executionPlane === "EDGE_MTLS" ? 90 : 80,
            executionPlane: req.executionPlane || "EDGE_MTLS",
            edgeZone: req.edgeZone,
            secretRefUri: req.secretRefUri,
            inboundHmacRef: req.inboundHmacRef,
            configPayloadJson: req.configPayloadJson || "{}",
            enabled: true,
            version: 1n,
          }
          localConnectors.push(created)
          return { binding: created }
        }),
      updateConnectorBinding: (req) =>
        demoCommand(req, () => {
          const idx = bindingIndex(req)
          const prev = localConnectors[idx]!
          const updated: ConnectorBinding = {
            ...prev,
            secretRefUri: req.secretRefUri ?? prev.secretRefUri,
            inboundHmacRef: req.inboundHmacRef ?? prev.inboundHmacRef,
            configPayloadJson: req.configPayloadJson ?? prev.configPayloadJson,
            enabled: req.enabled ?? prev.enabled,
            version: prev.version + 1n,
          }
          localConnectors[idx] = updated
          return { binding: updated }
        }),
      deleteConnectorBinding: (req) =>
        demoCommand(req, () => {
          localConnectors.splice(bindingIndex(req), 1)
          return {}
        }),
    })

    service(EventHubService, {
      listHubSubscriptions: (req) => ({
        subscriptions: localHubSubs.filter((s) => s.tenantId === req.tenantId),
      }),
      registerHubSubscription: (req) =>
        demoCommand(req, () => {
          const created: HubSubscription = {
            $typeName: "openmsp.v1.HubSubscription",
            id: newUuidV7(),
            tenantId: req.tenantId,
            tmfApiCode: req.tmfApiCode || "TMF621",
            callbackUrl: req.callbackUrl,
            queryFilter: req.queryFilter,
            active: true,
          }
          localHubSubs.push(created)
          return { subscription: created }
        }),
      unregisterHubSubscription: (req) => {
        localHubSubs.splice(requireSubscription(req), 1)
        for (let i = localDeliveries.length - 1; i >= 0; i--) {
          if (localDeliveries[i]?.subscriptionId === req.subscriptionId)
            localDeliveries.splice(i, 1)
        }
        return {}
      },
      listWebhookDeliveries: (req) => {
        requireSubscription(req)
        return {
          deliveries: localDeliveries
            .filter(
              (d) =>
                d.subscriptionId === req.subscriptionId &&
                (!req.status || d.status === req.status),
            )
            .reverse(),
        }
      },
      replayDeadLetterDeliveries: (req) =>
        demoCommand(req, () => {
          requireSubscription(req)
          let count = 0
          for (let i = 0; i < localDeliveries.length; i++) {
            const d = localDeliveries[i]!
            if (
              d.status === "dead_letter" &&
              d.subscriptionId === req.subscriptionId
            ) {
              localDeliveries[i] = {
                ...d,
                status: "pending",
                attemptCount: 0,
                lastHttpStatus: 0,
              }
              count++
            }
          }
          return { requeuedCount: count }
        }),
    })

    service(SyncService, {
      issueBrowserCacheSessionKey: () => ({
        tenantScopes: activeOrganizations().map((t) => ({
          tenantId: t.id,
          ephemeralRamOnly: t.autonomyGovernance.requireJitForMsp,
        })),
        leaseExpiresAt: timestampFromMs(Date.now() + 900_000),
        aes256GcmKeyMaterial: new Uint8Array(32).fill(7),
        storeEpochId: DEMO_STORE_EPOCH_ID,
      }),
      bootstrapSyncSnapshot: (req) => {
        const persona = hooks.getCurrentPersona()
        const seeded = visibleCollections(req.tenantIds)
        const workItems = seeded.workItems.map(toWorkItemProto)
        const alarms = seeded.alarms
        const cfsHealth = [
          create(CfsHealthSummarySchema, {
            tenantId: DEMO_IDS.tenantFjordBank,
            cfsUri: "sid:cfs:fjordbank:instant-payments",
            cfsName: "Vipps & SEPA Instant Checkout",
            healthState: "DEGRADED",
            activeAlarmCount: alarms.filter(
              (al) => al.workItemId === DEMO_IDS.workItemFjordBank1042 &&
                al.alarmState !== AlarmLifecycleState.CLEARED,
            ).length,
            slaAtRisk: true,
          }),
        ].filter(
          (c) => isMspRole(persona.role) && seeded.tenants.has(c.tenantId),
        )
        const cursors = Array.from(seeded.tenants).flatMap((tenantId) =>
          req.subscribedCollections.map((collection) =>
            create(ScopeCollectionCursorSchema, {
              tenantId,
              collection,
              lastJetstreamSeq: 10n,
              ephemeralRamOnly: tenantId === DEMO_IDS.tenantNordicDefense,
            }),
          ),
        )
        return {
          storeEpochId: DEMO_STORE_EPOCH_ID,
          cursors,
          workItems,
          alarms,
          approvals: approvals.snapshot(seeded.tenants),
          cfsHealth,
          consistency: {
            storeEpochId: DEMO_STORE_EPOCH_ID,
            watermarkSeq: 10n,
          },
        }
      },
      streamDeltas: async function* () {
        yield {
          deltas: [],
          updatedCursors: [],
          consistency: {
            storeEpochId: DEMO_STORE_EPOCH_ID,
            watermarkSeq: 10n,
          },
        }
      },
    })

    service(AuditService, {
      listAuditEntries: (req) => {
        const allEntries = localAuditHashes.map((h, i) => ({
          seal: {
            tenantId: req.tenantId || DEMO_IDS.tenantFjordBank,
            tenantSeq: BigInt(i + 1),
            prevHash: i === 0 ? "GENESIS" : localAuditHashes[i - 1]!,
            entryHash: h,
            openbaoTransitHmac: `vault:v1:hmac-sha256-${h.slice(0, 16)}`,
            action:
              i === 0
                ? "tenant.bootstrap"
                : i === 1
                  ? "alarm.correlate"
                  : i === 2
                    ? "agent.opa_gate"
                    : "approval.quorum_opened",
            actorPseudonymId:
              i < 2 ? DEMO_IDS.actorSystem : DEMO_IDS.actorAstrid,
          },
          spicedbZedToken: `zed-${100 + i}`,
          opaDecisionId: `opa-dec-${200 + i}`,
          decryptedForensicPayloadJson:
            !roleFor(req.tenantId)
              ? ""
              : JSON.stringify({ seq: i + 1, verified: true }),
        }))
        const fromSeq = req.fromSeq > 0n ? req.fromSeq : 1n
        const toSeq =
          req.toSeq > 0n ? req.toSeq : BigInt(localAuditHashes.length)
        const ranged = allEntries.filter(
          (e) => e.seal.tenantSeq >= fromSeq && e.seal.tenantSeq <= toSeq,
        )
        if (req.descending) ranged.reverse()
        const { rows, page } = demoPage(ranged, req.page, 100)
        return { entries: rows, headSeq: BigInt(localAuditHashes.length), page }
      },
      listMerkleAnchors: (req) => ({
        anchors: localMerkleAnchors.filter(
          (a) => !req.tenantId || a.tenantId === req.tenantId,
        ),
      }),
      sealMerkleAnchor: (req) => {
        const nextHash =
          "5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1908172635445362"
        localAuditHashes.push(nextHash)
        const toSeq = BigInt(localAuditHashes.length)
        const anchor: MerkleAnchorView = {
          $typeName: "openmsp.v1.MerkleAnchorView",
          id: BigInt(localMerkleAnchors.length + 1),
          tenantId: req.tenantId || DEMO_IDS.tenantFjordBank,
          fromSeq: toSeq,
          toSeq,
          merkleRootSha256: nextHash,
          openbaoTransitSig: "vault:v1:MEUCIQDsealedMerkleAnchorSigBase64==",
          wormObjectUri: `s3://openmsp-audit-worm/merkle-anchors/${req.tenantId || DEMO_IDS.tenantFjordBank}/${String(toSeq).padStart(12, "0")}-${String(toSeq).padStart(12, "0")}.jcs.json`,
          wormBundleSha256:
            "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
        }
        localMerkleAnchors.push(anchor)
        return {
          anchor,
          noUnanchoredEntries: false,
        }
      },
      getMerkleProof: (req) => {
        const seqNum = Number(req.tenantSeq || 1n)
        const entryHash =
          localAuditHashes[
            Math.max(0, Math.min(localAuditHashes.length - 1, seqNum - 1))
          ]!
        const anchor = localMerkleAnchors[0]!
        return {
          anchor,
          tenantSeq: req.tenantSeq || 1n,
          entryHashSha256: entryHash,
          leafHashSha256: `00${entryHash.slice(2)}`,
          proofPath: [
            {
              siblingHashSha256:
                "7c4e8a91b2d3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7",
              siblingIsLeft: seqNum % 2 === 0,
            },
            {
              siblingHashSha256:
                "9f0c81b3a12e7744c0b8f391a6d2e4185566778899aabbccddeeff0011223344",
              siblingIsLeft: false,
            },
          ],
          proofVerified: true,
          wormObjectVerified: true,
        }
      },
      verifyAuditChain: () => ({
        chainIntact: true,
        openbaoHmacsVerified: true,
        verifiedEntryCount: BigInt(localAuditHashes.length),
        firstCorruptedSeq: 0n,
        wormAnchorsVerified: true,
        verifiedAnchorCount: BigInt(localMerkleAnchors.length),
        corruptedAnchorId: 0n,
      }),
    })
  })

  return makeClientsFromTransport(transport)
}
