import { starterBlueprints } from "@openmsp/blueprint-sdk"
import { usageStatementSchema, validBillingPeriod } from "./usage_statement"
import { validateAmendmentDraft } from "./approval_payload"
import { computeBytesSha256Hex } from "./digest"
import { canonicalizeJsonForCompare } from "./json_compare"
import { clone, create } from "@bufbuild/protobuf"
import {
  timestampFromDate,
  timestampFromMs,
  timestampMs,
} from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect"
import {
  AlarmAckState,
  AlarmLifecycleState,
  AlarmSchema,
  ApprovalRequestSummarySchema,
  ApprovalDecisionRecordSchema,
  AssertionKind,
  type Attachment,
  AuditService,
  AutonomyTier,
  type Blueprint,
  BlueprintSchema,
  BlueprintKind,
  BlueprintStatus,
  type BusinessCalendar,
  CatalogService,
  CfsHealthSummarySchema,
  type ConnectorBinding,
  ConnectorService,
  DEMO_IDS,
  type EntityAlias,
  type EscalationPolicy,
  EventHubService,
  FreshnessPolicy,
  type HubSubscription,
  type IncidentPage,
  IntelligenceService,
  JitApprovalMode,
  JitGrantState,
  type KnowledgeEntry,
  type MaintenanceWindow,
  MaintenanceWindowKind,
  makeClientsFromTransport,
  type MerkleAnchorView,
  newUuidV7,
  type OnCallOverride,
  type OnCallSchedule,
  type OpenMspClients,
  OperationsService,
  OrderItemAction,
  type PartyRole,
  PartyService,
  PolicyOutcome,
  type ScimGroupRoleMapping,
  type ScimToken,
  ScopeCollectionCursorSchema,
  SeverityLevel,
  SidEntityLayer,
  type SlaPolicy,
  SlaTimerSnapshotSchema,
  SyncService,
  type Team,
  type TenantBlueprintOverride,
  TenantStatus,
  type TenantUsageStatement,
  TopologyService,
  TracePhase,
  VisibilityTier,
  type WebhookDeliveryRecord,
  WorkItemKind,
  WorkItemSchema,
} from "@openmsp/rpc-contracts"

import { remainingSeconds, type SlaTimer } from "./sla"
import { isTerminalWorkItemState } from "./openmsp_data"
import type {
  ActivePersona,
  AlarmRow,
  ApprovalRow,
  WorkItemRow,
} from "./openmsp_data"

export const DEMO_STORE_EPOCH_ID = "2fd10e94-85e4-57bf-9f5c-3ad607257828"

const paymentsBinding = "23a9df4b-1b4c-5f0d-8e1a-500000000101"
export const DEMO_INITIAL_APPROVAL_PAYLOAD =
  '{"application":"payments-checkout","target_sid_uri":"sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api","target_revision":"7f3d901","expected_current_revision":"a81f2c9"}'

function resolutionTimer(
  targetSeconds: number,
  remaining: number,
  running: boolean,
): SlaTimer {
  return {
    metric: "resolution",
    targetSeconds,
    remainingSeconds: remaining,
    deadlineMs: running ? Date.now() + remaining * 1000 : null,
    completedMs: null,
    breached: false,
  }
}

export const SEEDED_WORK_ITEMS: ReadonlyArray<WorkItemRow> = [
  {
    id: DEMO_IDS.workItemFjordBank1042,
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

export const SEEDED_ND_SOVEREIGN_WORK_ITEM: WorkItemRow = {
  id: DEMO_IDS.workItemNordicSec881,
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

export const SEEDED_APPROVALS: ReadonlyArray<ApprovalRow> = [
  {
    id: DEMO_IDS.approvalApr501,
    version: 1n,
    subjectKind: "AGENT_MCP_ACTION",
    requesterPseudonymId: DEMO_IDS.actorAgent,
    modifierPseudonymIds: [],
    voterIds: [],
    requiredServices: ["sid:cfs:fjordbank:instant-payments"],
    coveredServices: [],
    createdAtMs: Date.now(),
    expiresAtMs: Date.now() + 45 * 60_000,
    tenantId: DEMO_IDS.tenantFjordBank,
    workItemId: DEMO_IDS.workItemFjordBank1042,
    agentExecutionId: DEMO_IDS.agentExec701,
    mcpToolName: "argocd.rollbackToRevision",
    connectorBindingId: paymentsBinding,
    connectorBindingVersion: 1n,
    expectedTargetPreconditionRevision: "a81f2c9",
    targetResourceUris: [
      "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
    ],
    currentPayloadJson: DEMO_INITIAL_APPROVAL_PAYLOAD,
    currentPayloadJcsSha256:
      "70299ca5de240a879b0d4bac38e24a9249a9d804320f9e7b520f138c96a9ecd5",
    requireClientProdCosign: true,
    decisionCount: 0,
    status: "PENDING",
    lastModifierPseudonymId: "",
  },
]

const demoCollectionsForPersona = (
  persona: ActivePersona,
  items: ReadonlyArray<WorkItemRow>,
): {
  readonly workItems: ReadonlyArray<WorkItemRow>
  readonly alarms: ReadonlyArray<AlarmRow>
  readonly approvals: ReadonlyArray<ApprovalRow>
} => {
  if (persona.role === "compliance_auditor") {
    return { workItems: [], alarms: [], approvals: [] }
  }
  const workItems = items.filter((wi) => {
    if (
      persona.role !== "msp_operator" &&
      persona.boundTenantId &&
      wi.tenantId !== persona.boundTenantId
    ) {
      return false
    }
    if (
      persona.role === "client_requester" &&
      wi.visibility !== VisibilityTier.PUBLIC_REQUESTER
    ) {
      return false
    }
    if (
      persona.role !== "msp_operator" &&
      wi.visibility === VisibilityTier.MSP_INTERNAL
    ) {
      return false
    }
    return true
  })

  if (persona.role === "client_requester") {
    return { workItems, alarms: [], approvals: [] }
  }

  const alarms = SEEDED_ALARMS.filter(
    (al) =>
      persona.role === "msp_operator" ||
      !persona.boundTenantId ||
      al.tenantId === persona.boundTenantId,
  )
  const approvals = SEEDED_APPROVALS.filter(
    (apr) =>
      persona.role === "msp_operator" ||
      !persona.boundTenantId ||
      apr.tenantId === persona.boundTenantId,
  )
  return { workItems, alarms, approvals }
}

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

export interface DemoRuntimeHooks {
  readonly getCurrentPersona: () => ActivePersona
}

export const createDemoFallbackClients = (
  hooks: DemoRuntimeHooks,
): OpenMspClients => {
  const jitExpires = new Map<string, number>()
  const hasGrant = () => {
    const persona = hooks.getCurrentPersona()
    return (
      persona.role === "msp_operator" &&
      (jitExpires.get(persona.actorId) ?? 0) > Date.now()
    )
  }
  const localWorkItems = new Map<string, WorkItemRow>(
    SEEDED_WORK_ITEMS.map((wi) => [wi.id, { ...wi }]),
  )
  const visibleCollections = () =>
    demoCollectionsForPersona(
      hooks.getCurrentPersona(),
      Array.from(localWorkItems.values()).filter(
        (item) => item.tenantId !== DEMO_IDS.tenantNordicDefense || hasGrant(),
      ),
    )
  const localApprovals = new Map(
    SEEDED_APPROVALS.map((apr) => [
      apr.id,
      create(ApprovalRequestSummarySchema, {
        id: apr.id,
        tenantId: apr.tenantId,
        subjectKind: apr.subjectKind,
        requesterPseudonymId: apr.requesterPseudonymId,
        workItemId: apr.workItemId,
        agentExecutionId: apr.agentExecutionId,
        mcpToolName: apr.mcpToolName,
        connectorBindingId: apr.connectorBindingId,
        connectorBindingVersion: apr.connectorBindingVersion,
        expectedTargetPreconditionRevision: apr.expectedTargetPreconditionRevision,
        targetResourceUris: [...apr.targetResourceUris],
        currentPayloadJson: apr.currentPayloadJson,
        currentPayloadJcsSha256: apr.currentPayloadJcsSha256,
        version: apr.version,
        status: apr.status,
        createdAt: timestampFromMs(apr.createdAtMs!),
        expiresAt: timestampFromMs(apr.expiresAtMs!),
        quorum: {
          requireClientProdCosign: apr.requireClientProdCosign,
          enforceFourEyes: true,
          allProductionCfsUris: [...apr.requiredServices],
        },
      }),
    ]),
  )
  const visibleApprovals = () =>
    visibleCollections().approvals.map((apr) => localApprovals.get(apr.id)!)
  const localAttachments = new Map<string, Attachment>([
    [
      "23a9df4b-1b4c-5f0d-8e1a-100000000801",
      {
        $typeName: "openmsp.v1.Attachment",
        id: "23a9df4b-1b4c-5f0d-8e1a-100000000801",
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        visibility: VisibilityTier.TENANT_INTERNAL,
        uploadStatus: "verified",
        filename: "cnpg-pg-stat-activity.txt",
        contentType: "text/plain",
        byteSize: 4128n,
        sha256Digest:
          "4f91a2c3b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f",
        uploadedByPseudonymId: DEMO_IDS.actorAstrid,
      },
    ],
  ])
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
  const localCalendars: Array<BusinessCalendar> = [
    {
      $typeName: "openmsp.v1.BusinessCalendar",
      id: "23a9df4b-1b4c-5f0d-8e1a-300000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      name: "Nordic Banking 24x7 Platinum",
      ianaTimezone: "Europe/Oslo",
      weeklyWindowsJson: JSON.stringify([
        { days: [1, 2, 3, 4, 5, 6, 7], start: "00:00", end: "23:59" },
      ]),
      holidayIsoDates: [],
    },
    {
      $typeName: "openmsp.v1.BusinessCalendar",
      id: "23a9df4b-1b4c-5f0d-8e1a-300000000102",
      tenantId: DEMO_IDS.tenantOsloLogistics,
      name: "Oslo Business Hours (08:00-17:00 CET)",
      ianaTimezone: "Europe/Oslo",
      weeklyWindowsJson: JSON.stringify([
        { days: [1, 2, 3, 4, 5], start: "08:00", end: "17:00" },
      ]),
      holidayIsoDates: ["2026-05-17", "2026-12-25"],
    },
  ]
  const localSlaPolicies: Array<SlaPolicy> = [
    {
      $typeName: "openmsp.v1.SlaPolicy",
      id: "23a9df4b-1b4c-5f0d-8e1a-300000000201",
      tenantId: DEMO_IDS.tenantFjordBank,
      calendarId: "23a9df4b-1b4c-5f0d-8e1a-300000000101",
      name: "Platinum Instant Payments SLA",
      tierCode: "platinum",
      targetRules: [
        {
          $typeName: "openmsp.v1.SlaTargetRule",
          kind: WorkItemKind.TROUBLE_TICKET,
          priority: 1,
          responseTargetSecs: 300,
          resolutionTargetSecs: 1800,
        },
      ],
      pauseOnStates: ["AWAITING_CLIENT_SIGN_OFF"],
      breachRoutingSpecJson: '{"escalate_team":"sre-payments-lead"}',
      version: 1n,
    },
  ]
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
  const localKnowledge: Array<KnowledgeEntry> = [
    {
      $typeName: "openmsp.v1.KnowledgeEntry",
      id: "23a9df4b-1b4c-5f0d-8e1a-400000000101",
      providerId: DEMO_IDS.providerNordicCloud,
      tenantId: DEMO_IDS.tenantFjordBank,
      entryKind: "RUNBOOK",
      visibility: VisibilityTier.TENANT_INTERNAL,
      title: "CloudNativePG Connection Pool Saturation Rollback Runbook",
      bodyTokenizedMarkdown:
        "Verify `pg_stat_activity` backend count against `max_connections`. When saturation correlates with an ArgoCD `DB_POOL_MAX` bump, execute `argocd.rollbackToRevision` with MSP SRE + Client Prod Owner co-sign.",
      sourceWorkItemId: DEMO_IDS.workItemFjordBank1042,
      relatedCfsUris: ["sid:cfs:fjordbank:instant-payments"],
      version: 2n,
    },
    {
      $typeName: "openmsp.v1.KnowledgeEntry",
      id: "23a9df4b-1b4c-5f0d-8e1a-400000000102",
      providerId: DEMO_IDS.providerNordicCloud,
      tenantId: DEMO_IDS.tenantOsloLogistics,
      entryKind: "FAQ",
      visibility: VisibilityTier.PUBLIC_REQUESTER,
      title: "Requesting Isolated Staging Kubernetes Namespaces & Quotas",
      bodyTokenizedMarkdown:
        "Use the `k8s.namespace.provision` catalog item to provision a NetworkPolicy-isolated namespace with default 12 CPU cores and automatic ArgoCD ApplicationSet registration.",
      sourceWorkItemId: DEMO_IDS.workItemOsloOrder2018,
      relatedCfsUris: ["sid:cfs:oslologistics:fleet-routing"],
      version: 1n,
    },
  ]
  const localAliases: Array<EntityAlias> = [
    {
      $typeName: "openmsp.v1.EntityAlias",
      aliasUri: "prom://eu-north-1/prod-payments/deploy/checkout-api",
      canonicalSidUri:
        "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
      sourceConnector: "prometheus-alertmanager",
    },
    {
      $typeName: "openmsp.v1.EntityAlias",
      aliasUri: "argocd://fjordbank/payments-checkout",
      canonicalSidUri:
        "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
      sourceConnector: "argocd-gitops",
    },
  ]
  const commandReceipts = new Map<
    string,
    { payload: string; response: unknown }
  >()
  function demoCommand<T>(
    req: {
      readonly $typeName: string
      tenantId: string
      idempotencyKey: string
    },
    apply: () => T,
  ): T {
    if (!req.idempotencyKey)
      throw new ConnectError(
        "An idempotency key is required",
        Code.InvalidArgument,
      )
    const key = JSON.stringify([
      req.$typeName,
      req.tenantId,
      hooks.getCurrentPersona().actorId,
      req.idempotencyKey,
    ])
    const payload = JSON.stringify(req, (_, value) =>
      typeof value === "bigint" ? value.toString() : value,
    )
    const saved = commandReceipts.get(key)
    if (saved) {
      if (saved.payload !== payload)
        throw new ConnectError(
          "Request key reused with different data",
          Code.AlreadyExists,
        )
      return saved.response as T
    }
    const response = apply()
    if (commandReceipts.size >= 512)
      commandReceipts.delete(commandReceipts.keys().next().value!)
    commandReceipts.set(key, { payload, response })
    return response
  }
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
  const localTeams: Array<Team> = [
    {
      $typeName: "openmsp.v1.Team",
      id: DEMO_IDS.teamSrePayments,
      tenantId: DEMO_IDS.tenantFjordBank,
      slug: "sre-payments",
      displayName: "Payments & Core Banking SRE",
      pagingWebhook: "https://pager.fjordbank.no/cloudevents/sre-payments",
      pagingWebhookSecretRefUri: "",
    },
    {
      $typeName: "openmsp.v1.Team",
      id: "23a9df4b-1b4c-5f0d-8e1a-600000000102",
      tenantId: DEMO_IDS.tenantFjordBank,
      slug: "platform-k8s",
      displayName: "Kubernetes & Mesh Platform",
      pagingWebhook: "https://pager.fjordbank.no/cloudevents/platform-k8s",
      pagingWebhookSecretRefUri: "",
    },
    {
      $typeName: "openmsp.v1.Team",
      id: DEMO_IDS.teamPlatformK8s,
      tenantId: DEMO_IDS.tenantOsloLogistics,
      slug: "platform-k8s",
      displayName: "Oslo Platform Kubernetes Squad",
      pagingWebhook: "https://pager.oslologistics.no/cloudevents/platform-k8s",
      pagingWebhookSecretRefUri: "",
    },
  ]
  const localPartyRoles: Array<PartyRole> = [
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      roleName: "Astrid Lindqvist (Lead SRE)",
      engagedSubjectId: DEMO_IDS.actorAstrid,
      spicedbRelation: "eligible_jit_operator",
      status: "approved",
    },
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000102",
      tenantId: DEMO_IDS.tenantFjordBank,
      roleName: "Erik Nygaard (Peer SRE)",
      engagedSubjectId: DEMO_IDS.actorErik,
      spicedbRelation: "eligible_jit_operator",
      status: "approved",
    },
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000103",
      tenantId: DEMO_IDS.tenantFjordBank,
      roleName: "Henrik Solberg (Client Prod Approver)",
      engagedSubjectId: DEMO_IDS.actorHenrik,
      spicedbRelation: "client_approver",
      status: "approved",
    },
    {
      $typeName: "openmsp.v1.PartyRole",
      id: "23a9df4b-1b4c-5f0d-8e1a-610000000201",
      tenantId: DEMO_IDS.tenantOsloLogistics,
      roleName: "Astrid Lindqvist (Lead SRE)",
      engagedSubjectId: DEMO_IDS.actorAstrid,
      spicedbRelation: "eligible_jit_operator",
      status: "approved",
    },
  ]
  const localScimTokens: Array<ScimToken> = [
    {
      $typeName: "openmsp.v1.ScimToken",
      id: "23a9df4b-1b4c-5f0d-8e1a-700000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      description: "FjordBank Entra ID SCIM 2.0 Directory Sync",
      tokenPrefix: "omsp_scim_fb01_9a4c",
      createdByPseudonymId: DEMO_IDS.actorAstrid,
    },
  ]
  const localScimMappings: Array<ScimGroupRoleMapping> = [
    {
      $typeName: "openmsp.v1.ScimGroupRoleMapping",
      id: "23a9df4b-1b4c-5f0d-8e1a-700000000201",
      tenantId: DEMO_IDS.tenantFjordBank,
      scimGroupKey: "FjordBank-Prod-Approvers",
      spicedbRelation: "client_approver",
    },
    {
      $typeName: "openmsp.v1.ScimGroupRoleMapping",
      id: "23a9df4b-1b4c-5f0d-8e1a-700000000202",
      tenantId: DEMO_IDS.tenantFjordBank,
      scimGroupKey: "FjordBank-IT-Platform",
      spicedbRelation: "client_operator",
    },
  ]
  const defaultScheduleId = "23a9df4b-1b4c-5f0d-8e1a-800000000101"
  const defaultPolicyId = "23a9df4b-1b4c-5f0d-8e1a-800000000201"
  const localOnCallSchedules: Array<OnCallSchedule> = [
    {
      $typeName: "openmsp.v1.OnCallSchedule",
      id: defaultScheduleId,
      tenantId: DEMO_IDS.tenantFjordBank,
      teamId: DEMO_IDS.teamSrePayments,
      name: "Payments SRE 24x7 Primary & Backup",
      ianaTimezone: "Europe/Oslo",
      layers: [
        {
          $typeName: "openmsp.v1.OnCallRotationLayer",
          name: "L1 Primary Rotation",
          participantPseudonymIds: [DEMO_IDS.actorAstrid, DEMO_IDS.actorErik],
          rotationIntervalHours: 168,
          handoffHourLocal: 9,
        },
        {
          $typeName: "openmsp.v1.OnCallRotationLayer",
          name: "L2 Secondary Backup",
          participantPseudonymIds: [DEMO_IDS.actorErik, DEMO_IDS.actorAstrid],
          rotationIntervalHours: 168,
          handoffHourLocal: 9,
        },
      ],
      version: 1n,
    },
  ]
  const localOnCallOverrides: Array<OnCallOverride> = []
  const localEscalationPolicies: Array<EscalationPolicy> = [
    {
      $typeName: "openmsp.v1.EscalationPolicy",
      id: defaultPolicyId,
      tenantId: DEMO_IDS.tenantFjordBank,
      teamId: DEMO_IDS.teamSrePayments,
      name: "Payments Critical P1/P2 Escalation",
      steps: [
        {
          $typeName: "openmsp.v1.EscalationStep",
          stepNumber: 1,
          delaySeconds: 0,
          targetKind: "schedule",
          targetId: defaultScheduleId,
        },
        {
          $typeName: "openmsp.v1.EscalationStep",
          stepNumber: 2,
          delaySeconds: 300,
          targetKind: "team_lead",
          targetId: DEMO_IDS.teamSrePayments,
        },
      ],
      repeatCycles: 2,
      autoTriggerMaxPriority: 2,
      triggerOnSlaWarning: true,
      version: 1n,
      finalStepTimeoutSeconds: 300,
    },
  ]
  const localIncidentPages: Array<IncidentPage> = [
    {
      $typeName: "openmsp.v1.IncidentPage",
      id: "23a9df4b-1b4c-5f0d-8e1a-800000000301",
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      alarmId: DEMO_IDS.alarm9001,
      escalationPolicyId: defaultPolicyId,
      teamId: DEMO_IDS.teamSrePayments,
      status: "TRIGGERED",
      currentStep: 1,
      currentResponderPseudonymId: DEMO_IDS.actorAstrid,
      temporalWorkflowId: `wf-oncall-${DEMO_IDS.tenantFjordBank}-fb1042`,
      summary: "FB-INC-1042: Checkout API HTTP 5xx Surge (38.4%)",
      triggerReason: "priority_p1_incident",
      acknowledgedByPseudonymId: "",
      visibility: VisibilityTier.TENANT_INTERNAL,
      currentCycle: 1,
      deliveryStatus: "DELIVERED",
      pinnedPolicyVersion: 1n,
    },
  ]
  const pageIdempotencyLedger = new Map<string, IncidentPage>()
  const issuedStatements = new Map<string, TenantUsageStatement>()
  const statementDates = (period: string, generatedAt: Date) => {
    const start = new Date(period + "-01T00:00:00Z")
    const end = new Date(start)
    end.setUTCMonth(end.getUTCMonth() + 1)
    return {
      statementSchema: usageStatementSchema,
      periodStart: timestampFromDate(start),
      periodEnd: timestampFromDate(end),
      generatedAt: timestampFromDate(generatedAt),
    }
  }
  const localUsageStatements: Array<TenantUsageStatement> = [
    {
      $typeName: "openmsp.v1.TenantUsageStatement",
      id: "23a9df4b-1b4c-5f0d-8e1a-900000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      providerId: DEMO_IDS.providerNordicCloud,
      billingPeriod: "2026-12",
      ...statementDates("2026-12", new Date("2027-01-01T00:00:00Z")),
      activeSubjectSeats: 18n,
      workItemsTotal: 24n,
      troubleTicketsCount: 9n,
      serviceOrdersCount: 11n,
      changesCount: 3n,
      problemsCount: 1n,
      p1P2IncidentsCount: 2n,
      slaEvaluatedCount: 22n,
      slaMetCount: 22n,
      slaBreachedCount: 0n,
      slaComplianceBasisPoints: 10000,
      slaBreachedMinutesTotal: 0n,
      agentExecutionsTotal: 31n,
      agentTier0Tier1Count: 14n,
      agentTier2Tier3AutonomousCount: 17n,
      llmPromptTokensTotal: 184200n,
      llmCompletionTokensTotal: 42650n,
      discoveredSidResourcesCount: 64n,
      jcsStatementSha256:
        "6f2a9c08e1d47b35a90c1234567890abcdef1234567890abcdef1234567890ab",
      openbaoTransitHmac:
        "vault:v1:hmac-sha256-openmsp-tmf635-fjordbank-2026-12-verified",
      statementRevision: 1n,
    },
    {
      $typeName: "openmsp.v1.TenantUsageStatement",
      id: "23a9df4b-1b4c-5f0d-8e1a-900000000102",
      tenantId: DEMO_IDS.tenantOsloLogistics,
      providerId: DEMO_IDS.providerNordicCloud,
      billingPeriod: "2026-12",
      ...statementDates("2026-12", new Date("2027-01-01T00:00:00Z")),
      activeSubjectSeats: 11n,
      workItemsTotal: 15n,
      troubleTicketsCount: 4n,
      serviceOrdersCount: 9n,
      changesCount: 2n,
      problemsCount: 0n,
      p1P2IncidentsCount: 1n,
      slaEvaluatedCount: 14n,
      slaMetCount: 14n,
      slaBreachedCount: 0n,
      slaComplianceBasisPoints: 10000,
      slaBreachedMinutesTotal: 0n,
      agentExecutionsTotal: 19n,
      agentTier0Tier1Count: 5n,
      agentTier2Tier3AutonomousCount: 14n,
      llmPromptTokensTotal: 96400n,
      llmCompletionTokensTotal: 21800n,
      discoveredSidResourcesCount: 38n,
      jcsStatementSha256:
        "9c1b8e74a5d320f6b81e2345678901bcdefa2345678901bcdefa2345678901bc",
      openbaoTransitHmac:
        "vault:v1:hmac-sha256-openmsp-tmf635-oslologistics-2026-12-verified",
      statementRevision: 1n,
    },
  ]
  let agentExecStatus = "AWAITING_HUMAN_APPROVAL"
  const shreddedSubjects = new Set<string>()

  const toWorkItemProto = (row: WorkItemRow) =>
    create(WorkItemSchema, {
      id: row.id,
      tenantId: row.tenantId,
      displayKey: row.displayKey,
      kind: row.kind,
      title: row.title,
      descriptionTokenizedMd: row.descriptionMd,
      lifecycleState: row.lifecycleState,
      severity: row.severity,
      priority: row.priority,
      visibility: row.visibility,
      assignedTeamId: row.assignedTeamId,
      primaryResourceUri: row.primaryResourceUri,
      impactedCfsUris: [...row.impactedCfsUris],
      orderItems: [...row.orderItems],
      version: row.version,
      slaTimers: row.slaTimers.map((t) =>
        create(SlaTimerSnapshotSchema, {
          metricKind: t.metric,
          targetDurationSecs: t.targetSeconds,
          accumulatedActiveSecs:
            t.targetSeconds - remainingSeconds(t, Date.now()),
          clockRunning: t.deadlineMs !== null,
          projectedBreachAt:
            t.deadlineMs === null ? undefined : timestampFromMs(t.deadlineMs),
          completedAt:
            t.completedMs === null ? undefined : timestampFromMs(t.completedMs),
          breached: t.breached,
        }),
      ),
    })

  const transport = createRouterTransport(({ service }) => {
    service(PartyService, {
      getProvider: () => ({
        provider: {
          id: DEMO_IDS.providerNordicCloud,
          slug: "nordiccloud-msp",
          displayName: "NordicCloud Managed Operations",
          rootInfraTenantId: DEMO_IDS.tenantSharedInfra,
          oidcWebClientId: "openmsp-web",
          zitadelProjectId: "zitadel-proj-openmsp-v1",
        },
      }),
      listAuthorizedTenants: () => {
        const persona = hooks.getCurrentPersona()
        const operator = persona.role === "msp_operator"
        const active = hasGrant()
        const organizations = [
          {
            id: DEMO_IDS.tenantFjordBank,
            providerId: DEMO_IDS.providerNordicCloud,
            slug: "fjordbank-asa",
            displayName: "FjordBank ASA",
            status: TenantStatus.ACTIVE,
            defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
            autonomyGovernance: {
              requireClientProductionSignoff: true,
              requireJitForMsp: false,
            },
            whiteLabelConfig: {
              brandName: "FjordBank Service Hub",
              customDomain: "service.fjordbank.no",
              primaryColorHex: "#1D4ED8",
            },
          },
          {
            id: DEMO_IDS.tenantOsloLogistics,
            providerId: DEMO_IDS.providerNordicCloud,
            slug: "oslo-logistics",
            displayName: "Oslo Logistics AS",
            status: TenantStatus.ACTIVE,
            defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
            autonomyGovernance: {
              requireClientProductionSignoff: false,
              requireJitForMsp: false,
            },
            whiteLabelConfig: {
              brandName: "Oslo Logistics IT Portal",
              customDomain: "it.oslologistics.no",
              primaryColorHex: "#0369A1",
            },
          },
          {
            id: DEMO_IDS.tenantBergenEnergy,
            providerId: DEMO_IDS.providerNordicCloud,
            slug: "bergen-energy",
            displayName: "Bergen Energy Grid",
            status: TenantStatus.ACTIVE,
            defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS,
            autonomyGovernance: {
              requireClientProductionSignoff: false,
              requireJitForMsp: false,
            },
            whiteLabelConfig: {
              brandName: "Bergen Grid Operations",
              customDomain: "support.bergengrid.no",
              primaryColorHex: "#15803D",
            },
          },
          {
            id: DEMO_IDS.tenantNordicDefense,
            providerId: DEMO_IDS.providerNordicCloud,
            slug: "nordic-defense",
            displayName: "Nordic Defense Systems",
            status: TenantStatus.ACTIVE,
            defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_0_OBSERVE,
            autonomyGovernance: {
              requireClientProductionSignoff: true,
              requireJitForMsp: true,
              jitApprovalMode: JitApprovalMode.SELF_SERVICE_TICKET_VERIFIED,
              maxJitDurationSecs: 3600,
            },
            whiteLabelConfig: {
              brandName: "Nordic Defense Support",
              customDomain: "portal.nordicdefense.no",
              primaryColorHex: "#334155",
            },
          },
        ]
        const restricted = organizations.find(
          (t) => t.id === DEMO_IDS.tenantNordicDefense,
        )!
        return {
          tenants:
            persona.role === "compliance_auditor"
              ? organizations.map(({ id, displayName }) => ({
                  id,
                  displayName,
                }))
              : organizations.filter((t) =>
                  operator
                    ? t.id !== restricted.id || active
                    : t.id === persona.boundTenantId,
                ),
          jitTargets: operator
            ? [
                {
                  id: restricted.id,
                  displayName: restricted.displayName,
                  maxJitDurationSecs:
                    restricted.autonomyGovernance.maxJitDurationSecs,
                  active,
                },
              ]
            : [],
        }
      },
      requestJitElevation: (req) => {
        const ticket = req.verifiedWorkItemId.trim()
        if (
          req.tenantId !== DEMO_IDS.tenantNordicDefense ||
          !req.justification.trim() ||
          (ticket !== "ND-SEC-881" && ticket !== DEMO_IDS.workItemNordicSec881)
        ) {
          throw new Error(
            `Active incident verification failed: ticket "${ticket}" was not found or is resolved in ${req.tenantId}`,
          )
        }
        const expiresAt = Date.now() + req.durationSeconds * 1000
        jitExpires.set(hooks.getCurrentPersona().actorId, expiresAt)
        if (!localWorkItems.has(SEEDED_ND_SOVEREIGN_WORK_ITEM.id)) {
          localWorkItems.set(
            SEEDED_ND_SOVEREIGN_WORK_ITEM.id,
            SEEDED_ND_SOVEREIGN_WORK_ITEM,
          )
        }
        return {
          tenantId: req.tenantId,
          state: JitGrantState.ACTIVE,
          expiresAt: timestampFromDate(new Date(expiresAt)),
          auditSeal: { entryHash: "9f0c81b3a12e7744c0b8f391a6d2e418" },
        }
      },
      revokeJitElevation: (req) => {
        if (req.tenantId === DEMO_IDS.tenantNordicDefense)
          jitExpires.delete(hooks.getCurrentPersona().actorId)
        return {
          auditSeal: { entryHash: "c41d90a8b7e6f51234098765fedcba11" },
        }
      },
      batchResolveSubjects: (req) => ({
        subjects: [
          {
            subjectPseudonymId: DEMO_IDS.actorHenrik,
            displayName: shreddedSubjects.has(DEMO_IDS.actorHenrik)
              ? "[REDACTED GDPR ART.17]"
              : "Henrik Solberg",
            email: shreddedSubjects.has(DEMO_IDS.actorHenrik)
              ? ""
              : "henrik.solberg@fjordbank.no",
            isShredded: shreddedSubjects.has(DEMO_IDS.actorHenrik),
            isExternalGuest: false,
          },
          {
            subjectPseudonymId: DEMO_IDS.actorMaja,
            displayName: shreddedSubjects.has(DEMO_IDS.actorMaja)
              ? "[REDACTED GDPR ART.17]"
              : "Maja Berg",
            email: shreddedSubjects.has(DEMO_IDS.actorMaja)
              ? ""
              : "maja.berg@oslologistics.no",
            isShredded: shreddedSubjects.has(DEMO_IDS.actorMaja),
            isExternalGuest: false,
          },
        ].filter(
          (s) =>
            (!req.lookupByEmail ||
              s.email.toLowerCase() === req.lookupByEmail.toLowerCase()) &&
            (req.subjectPseudonymIds.length === 0 ||
              req.subjectPseudonymIds.includes(s.subjectPseudonymId)),
        ),
      }),
      eraseSubjectPii: (req) => {
        shreddedSubjects.add(req.subjectPseudonymId)
        return {
          dekShredded: true,
          deferredByNis2ForensicHold: false,
          auditSeal: { entryHash: "e177a901b2c3d4e5f60718293a4b5c6d" },
        }
      },
      listTeams: (req) => ({
        teams: localTeams.filter(
          (t) => !req.tenantId || t.tenantId === req.tenantId,
        ),
      }),
      listPartyRoles: (req) => ({
        partyRoles: localPartyRoles.filter(
          (r) => !req.tenantId || r.tenantId === req.tenantId,
        ),
      }),
      upsertPartyRole: (req) => {
        const pr: PartyRole = {
          $typeName: "openmsp.v1.PartyRole",
          id: newUuidV7(),
          tenantId: req.tenantId,
          roleName: req.roleName,
          engagedSubjectId: req.engagedSubjectId,
          spicedbRelation: req.spicedbRelation,
          status: "approved",
        }
        localPartyRoles.push(pr)
        return {
          partyRole: pr,
          auditSeal: { entryHash: "9a877801e5c1a1234567890abcdef123" },
        }
      },
      revokePartyRole: (req) => {
        const found = localPartyRoles.find(
          (r) => r.id === req.partyRoleId && r.tenantId === req.tenantId,
        )
        if (found) {
          found.status = "revoked"
        }
        return {
          auditSeal: { entryHash: "8e704e9a877801234567890abcdef123" },
        }
      },
      createScimToken: (req) => {
        const persona = hooks.getCurrentPersona()
        const id = newUuidV7()
        const secretHex = `${id.replace(/-/g, "")}9a8b7c6d5e4f3a2b`
        const plaintext = `omsp_scim_${req.tenantId}_${secretHex}`
        const created: ScimToken = {
          $typeName: "openmsp.v1.ScimToken",
          id,
          tenantId: req.tenantId,
          description: req.description,
          tokenPrefix: plaintext.slice(0, 20),
          createdByPseudonymId: persona.actorId,
        }
        localScimTokens.unshift(created)
        return {
          token: created,
          plaintextBearerToken: plaintext,
          auditSeal: { entryHash: "5c1a704e901234567890abcdef123456" },
        }
      },
      listScimTokens: (req) => ({
        tokens: localScimTokens.filter(
          (t) => !req.tenantId || t.tenantId === req.tenantId,
        ),
      }),
      revokeScimToken: (req) => {
        const idx = localScimTokens.findIndex((t) => t.id === req.tokenId)
        if (idx >= 0) {
          localScimTokens.splice(idx, 1)
        }
        return {
          auditSeal: { entryHash: "8e704e5c1a1234567890abcdef123456" },
        }
      },
      upsertScimGroupRoleMapping: (req) => {
        const allowed = new Set([
          "client_admin",
          "client_operator",
          "client_approver",
          "client_requester",
          "client_lockbox_approver",
        ])
        if (!allowed.has(req.spicedbRelation)) {
          throw new ConnectError(
            `spicedb_relation "${req.spicedbRelation}" is not an assignable tenant SCIM group relation`,
            Code.InvalidArgument,
          )
        }
        const idx = localScimMappings.findIndex(
          (m) =>
            m.tenantId === req.tenantId && m.scimGroupKey === req.scimGroupKey,
        )
        const next: ScimGroupRoleMapping = {
          $typeName: "openmsp.v1.ScimGroupRoleMapping",
          id: idx >= 0 ? localScimMappings[idx]!.id : newUuidV7(),
          tenantId: req.tenantId,
          scimGroupKey: req.scimGroupKey,
          spicedbRelation: req.spicedbRelation,
        }
        if (idx >= 0) localScimMappings[idx] = next
        else localScimMappings.push(next)
        return {
          mapping: next,
          auditSeal: { entryHash: "68009801e5c1a1234567890abcdef123" },
        }
      },
      listScimGroupRoleMappings: (req) => ({
        mappings: localScimMappings.filter(
          (m) => !req.tenantId || m.tenantId === req.tenantId,
        ),
      }),
      deleteScimGroupRoleMapping: (req) => {
        const idx = localScimMappings.findIndex((m) => m.id === req.mappingId)
        if (idx >= 0) localScimMappings.splice(idx, 1)
        return {
          auditSeal: { entryHash: "de168009801e5c1a1234567890abcdef" },
        }
      },
    })

    service(TopologyService, {
      listPortalServices: (req) => ({
        services:
          req.tenantId === DEMO_IDS.tenantFjordBank
            ? [
                {
                  sidUri: "sid:cfs:fjordbank:instant-payments",
                  displayName: "Vipps & SEPA Instant Checkout",
                },
              ]
            : [],
      }),
      getBlastRadius: () => ({
        authorizedImpactedServices: [
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            cfsUri: "sid:cfs:fjordbank:instant-payments",
            cfsName: "Vipps & SEPA Instant Checkout",
            environment: "production",
            businessCriticality: "mission_critical",
            slaTier: "platinum",
            vipSubscriber: true,
            requireClientProdCosign: true,
            minHopDistance: 2,
          },
        ],
        redactedSummary: {
          redactedTenantCount: 0,
          redactedTotalCfsCount: 0,
        },
        subgraphNodes: [
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:party:fjordbank-retail",
            sidLayer: SidEntityLayer.PARTY,
            subtype: "OrganizationDivision",
            displayName: "FjordBank Retail Banking (VIP)",
          },
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:cfs:fjordbank:instant-payments",
            sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
            subtype: "PaymentProcessingCFS",
            displayName: "Vipps & SEPA Instant Checkout",
            requireClientProdCosign: true,
          },
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:rfs:fjordbank:payment-gateway",
            sidLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
            subtype: "MicroserviceMeshRFS",
            displayName: "Payment Gateway RFS",
          },
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri:
              "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
            sidLayer: SidEntityLayer.RESOURCE,
            subtype: "KubernetesDeployment",
            displayName: "deploy/checkout-api",
          },
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:resource:rds:payments-pg-primary",
            sidLayer: SidEntityLayer.RESOURCE,
            subtype: "CloudNativePGCluster",
            displayName: "cnpg/payments-pg-primary",
          },
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:change:argocd:sync-a81f2c9",
            sidLayer: SidEntityLayer.CHANGE_EVENT,
            subtype: "ArgoCdSync",
            displayName: "ArgoCD Sync #a81f2c9 (-7m)",
          },
        ],
        subgraphEdges: [
          {
            subjectTenantId: DEMO_IDS.tenantFjordBank,
            sourceUri: "sid:party:fjordbank-retail",
            predicate: "SUBSCRIBES_TO",
            objectTenantId: DEMO_IDS.tenantFjordBank,
            targetUri: "sid:cfs:fjordbank:instant-payments",
          },
          {
            subjectTenantId: DEMO_IDS.tenantFjordBank,
            sourceUri: "sid:cfs:fjordbank:instant-payments",
            predicate: "REALIZED_BY",
            objectTenantId: DEMO_IDS.tenantFjordBank,
            targetUri: "sid:rfs:fjordbank:payment-gateway",
          },
          {
            subjectTenantId: DEMO_IDS.tenantFjordBank,
            sourceUri: "sid:rfs:fjordbank:payment-gateway",
            predicate: "DEPENDS_ON",
            objectTenantId: DEMO_IDS.tenantFjordBank,
            targetUri:
              "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
          },
          {
            subjectTenantId: DEMO_IDS.tenantFjordBank,
            sourceUri:
              "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
            predicate: "DEPENDS_ON",
            objectTenantId: DEMO_IDS.tenantFjordBank,
            targetUri: "sid:resource:rds:payments-pg-primary",
          },
          {
            subjectTenantId: DEMO_IDS.tenantFjordBank,
            sourceUri: "sid:change:argocd:sync-a81f2c9",
            predicate: "MODIFIED",
            objectTenantId: DEMO_IDS.tenantFjordBank,
            targetUri:
              "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
          },
        ],
      }),
      correlateRecentChanges: () => ({
        changes: [
          {
            changeTenantId: DEMO_IDS.tenantFjordBank,
            changeUri: "sid:change:argocd:sync-a81f2c9",
            changeKind: "ArgoCdSync",
            commitOrRunId: "a81f2c9",
            repoUrl: "https://github.com/fjordbank/payments-gitops",
            rollbackTarget: "7f3d901",
            modifiedNodeUris: [
              "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
            ],
            dependencyHopsFromOrigin: 0,
            authorIdentityUri: "sid:identity:github:dev-release-bot",
          },
        ],
      }),
      listNodes: (req) => ({
        nodes:
          req.tenantId === DEMO_IDS.tenantOsloLogistics
            ? [
                {
                  tenantId: DEMO_IDS.tenantOsloLogistics,
                  sidUri: "sid:cfs:oslologistics:fleet-routing",
                  sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
                  subtype: "LogisticsTelemetryCFS",
                  displayName: "Nordic Fleet Dispatch API",
                  freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
                },
              ]
            : req.tenantId === DEMO_IDS.tenantBergenEnergy
              ? [
                  {
                    tenantId: DEMO_IDS.tenantBergenEnergy,
                    sidUri: "sid:cfs:bergenenergy:scada-telemetry",
                    sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
                    subtype: "TelemetryIngestionCFS",
                    displayName: "Hydro Substation Telemetry Stream",
                    freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                  },
                ]
              : [
                  {
                    tenantId: DEMO_IDS.tenantFjordBank,
                    sidUri: "sid:cfs:fjordbank:instant-payments",
                    sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
                    subtype: "PaymentProcessingCFS",
                    displayName: "Vipps & SEPA Instant Checkout",
                    requireClientProdCosign: true,
                    freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
                  },
                  ...(req.sidLayer === SidEntityLayer.UNSPECIFIED ||
                  req.sidLayer === SidEntityLayer.RESOURCE
                    ? [
                        {
                          tenantId: DEMO_IDS.tenantFjordBank,
                          sidUri:
                            "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
                          sidLayer: SidEntityLayer.RESOURCE,
                          subtype: "KubernetesDeployment",
                          displayName: "deploy/checkout-api",
                          freshnessPolicy:
                            FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                        },
                        {
                          tenantId: DEMO_IDS.tenantFjordBank,
                          sidUri: "sid:resource:rds:payments-pg-primary",
                          sidLayer: SidEntityLayer.RESOURCE,
                          subtype: "CloudNativePGCluster",
                          displayName: "cnpg/payments-pg-primary",
                          freshnessPolicy:
                            FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
                        },
                      ]
                    : []),
                ],
      }),
      listEntityAliases: () => ({
        aliases: localAliases,
      }),
      upsertEntityAliases: (req) => {
        for (const a of req.aliases) {
          const idx = localAliases.findIndex((x) => x.aliasUri === a.aliasUri)
          const next: EntityAlias = {
            $typeName: "openmsp.v1.EntityAlias",
            aliasUri: a.aliasUri,
            canonicalSidUri: a.canonicalSidUri,
            sourceConnector: a.sourceConnector || "operator-studio",
          }
          if (idx >= 0) localAliases[idx] = next
          else localAliases.push(next)
        }
        return { upsertedCount: req.aliases.length }
      },
      ingestAssertions: (req) => ({
        acceptedCount: req.assertions.filter(
          (a) => a.assertionKind !== AssertionKind.UNSPECIFIED,
        ).length,
        latestJetstreamSeq: 42n,
      }),
    })

    service(OperationsService, {
      getWorkItem: (req) => {
        const key = req.idOrDisplayKey
        const found = visibleCollections().workItems.find(
          (wi) => wi.id === key || wi.displayKey === key,
        )
        if (!found || (req.tenantId && found.tenantId !== req.tenantId)) {
          throw new ConnectError("Work item not found", Code.NotFound)
        }
        return { workItem: toWorkItemProto(found) }
      },
      listWorkItems: (req) => {
        const items = visibleCollections()
          .workItems.filter(
            (wi) =>
              !req.tenantIds.length || req.tenantIds.includes(wi.tenantId),
          )
          .map(toWorkItemProto)
        return { items }
      },
      listTimelineEntries: (req) => {
        const persona = hooks.getCurrentPersona()
        return {
          entries:
            req.workItemId === DEMO_IDS.workItemFjordBank1042
              ? [
                  {
                    id: "23a9df4b-1b4c-5f0d-8e1a-100000000101",
                    tenantId: DEMO_IDS.tenantFjordBank,
                    workItemId: DEMO_IDS.workItemFjordBank1042,
                    entryType: "ALARM_CORRELATED",
                    visibility: VisibilityTier.PUBLIC_REQUESTER,
                    authorPseudonymId: DEMO_IDS.actorSystem,
                    authorKind: "system",
                    bodyTokenizedMd:
                      "Correlated 2 alarms (`HighErrorRate5xx`, `VippsFastBurnSLO`) impacting **Vipps & SEPA Instant Checkout** (Platinum 24x7).",
                  },
                  ...(persona.role === "msp_operator"
                    ? [
                        {
                          id: "23a9df4b-1b4c-5f0d-8e1a-100000000102",
                          tenantId: DEMO_IDS.tenantFjordBank,
                          workItemId: DEMO_IDS.workItemFjordBank1042,
                          entryType: "INTERNAL_SRE_NOTE",
                          visibility: VisibilityTier.MSP_INTERNAL,
                          authorPseudonymId: DEMO_IDS.actorAstrid,
                          authorKind: "msp_operator",
                          bodyTokenizedMd:
                            "**MSP internal check:** Shared EU-North Envoy Gateway is healthy at `0.01%` error rate; fault is isolated to FjordBank `cnpg/payments-pg-primary` saturation.",
                        },
                      ]
                    : []),
                  ...(persona.role !== "client_requester"
                    ? [
                        {
                          id: "23a9df4b-1b4c-5f0d-8e1a-100000000103",
                          tenantId: DEMO_IDS.tenantFjordBank,
                          workItemId: DEMO_IDS.workItemFjordBank1042,
                          entryType: "AGENT_PROPOSAL",
                          visibility: VisibilityTier.TENANT_INTERNAL,
                          authorPseudonymId: DEMO_IDS.actorAgent,
                          authorKind: "agent",
                          bodyTokenizedMd:
                            "**Root-cause match (0.96 confidence):** ArgoCD sync `a81f2c9` modified `deploy/checkout-api` 7m ago. Proposed `argocd.rollbackToRevision` to `7f3d901`.",
                        },
                      ]
                    : []),
                ]
              : [],
        }
      },
      appendTimelineEntry: (req) => {
        const persona = hooks.getCurrentPersona()
        return {
          entry: {
            id: newUuidV7(),
            tenantId: req.tenantId,
            workItemId: req.workItemId,
            entryType: req.entryType,
            visibility: req.visibility,
            authorPseudonymId: persona.actorId,
            authorKind: persona.role,
            bodyTokenizedMd: req.bodyMd,
          },
        }
      },
      transitionWorkItem: (req) => {
        const existing = visibleCollections().workItems.find(
          (item) =>
            item.id === req.workItemId && item.tenantId === req.tenantId,
        )
        if (!existing) throw new ConnectError("Ticket not found", Code.NotFound)
        if (
          req.expectedVersion > 0n &&
          existing.version !== req.expectedVersion
        ) {
          throw new ConnectError(
            `Work item version conflict: expected ${req.expectedVersion}, current ${existing.version}`,
            Code.Aborted,
          )
        }
        if (existing.kind === WorkItemKind.SERVICE_ORDER)
          throw new ConnectError(
            "Fulfillment manages order status.",
            Code.FailedPrecondition,
          )
        const lifecycleState = req.targetLifecycleState
        const terminal = isTerminalWorkItemState(lifecycleState)
        const paused =
          lifecycleState.startsWith("AWAITING_") ||
          lifecycleState.startsWith("WAITING_")
        const now = Date.now()
        const updated: WorkItemRow = {
          ...existing,
          lifecycleState,
          slaTimers: existing.slaTimers.map((t) => {
            if (t.completedMs !== null) return t
            const remaining = remainingSeconds(t, now)
            return {
              ...t,
              remainingSeconds: remaining,
              completedMs: terminal ? now : null,
              breached: t.breached || remaining === 0,
              deadlineMs:
                terminal || paused
                  ? null
                  : (t.deadlineMs ?? now + remaining * 1000),
            }
          }),
          version: existing.version + 1n,
        }
        localWorkItems.set(updated.id, updated)
        return { workItem: toWorkItemProto(updated) }
      },
      createWorkItem: (req) => {
        const id = newUuidV7()
        const displayKey = `${req.kind === WorkItemKind.SERVICE_ORDER ? "ORD" : "INC"}-${Math.floor(3000 + Math.random() * 900)}`
        const targetSeconds =
          req.kind === WorkItemKind.SERVICE_ORDER ? 7200 : 3600
        const created: WorkItemRow = {
          id,
          displayKey,
          tenantId: req.tenantId,
          kind: req.kind,
          title: req.title,
          descriptionMd: req.descriptionMd,
          lifecycleState: "OPEN",
          severity: req.severity || SeverityLevel.MINOR,
          priority: req.priority || 3,
          visibility: req.visibility || VisibilityTier.PUBLIC_REQUESTER,
          assignedTeamId: "",
          primaryResourceUri: req.impactedCfsUris[0] ?? "",
          impactedCfsUris: [...req.impactedCfsUris],
          slaTimers: [resolutionTimer(targetSeconds, targetSeconds, true)],
          orderItems: req.orderItems.map(({ itemCode, orderAction }) => ({
            itemCode,
            orderAction,
            itemState: "ACKNOWLEDGED",
          })),
          version: 1n,
        }
        localWorkItems.set(id, created)
        return { workItem: toWorkItemProto(created) }
      },
      listAttachments: (req) => {
        const persona = hooks.getCurrentPersona()
        return {
          attachments: Array.from(localAttachments.values()).filter(
            (a) =>
              a.tenantId === req.tenantId &&
              a.workItemId === req.workItemId &&
              a.uploadStatus === "verified" &&
              (persona.role === "msp_operator" ||
                a.visibility !== VisibilityTier.MSP_INTERNAL) &&
              (persona.role !== "client_requester" ||
                a.visibility === VisibilityTier.PUBLIC_REQUESTER),
          ),
        }
      },
      createAttachmentUploadUrl: (req) => {
        const persona = hooks.getCurrentPersona()
        const id = newUuidV7()
        localAttachments.set(id, {
          $typeName: "openmsp.v1.Attachment",
          id,
          tenantId: req.tenantId,
          workItemId: req.workItemId,
          visibility: req.visibility || VisibilityTier.PUBLIC_REQUESTER,
          uploadStatus: "pending_upload",
          filename: req.filename,
          contentType: req.contentType,
          byteSize: req.byteSize,
          sha256Digest: req.sha256Digest,
          uploadedByPseudonymId: persona.actorId,
        })
        return {
          attachmentId: id,
          presignedPutUrl: `openmsp-offline-s3://openmsp-attachments/${req.tenantId}/${id}/${encodeURIComponent(req.filename)}`,
        }
      },
      confirmAttachmentUpload: (req) => {
        const existing = localAttachments.get(req.attachmentId)
        if (!existing) {
          throw new Error("Attachment not found")
        }
        const verified: Attachment = {
          ...existing,
          uploadStatus: "verified",
        }
        localAttachments.set(req.attachmentId, verified)
        return {
          attachment: verified,
          auditSeal: { entryHash: verified.sha256Digest.slice(0, 32) },
        }
      },
      createAttachmentDownloadUrl: (req) => {
        const existing = localAttachments.get(req.attachmentId)
        if (!existing) {
          throw new Error("Attachment not found")
        }
        return {
          attachment: existing,
          presignedGetUrl: `openmsp-offline-s3://openmsp-attachments/${existing.tenantId}/${existing.id}/${encodeURIComponent(existing.filename)}`,
        }
      },
      deleteAttachment: (req) => {
        localAttachments.delete(req.attachmentId)
        return {
          auditSeal: { entryHash: "d31e7ea77ac8901234567890abcdef12" },
        }
      },
      listOnCallSchedules: (req) => ({
        schedules: localOnCallSchedules.filter(
          (s) =>
            (!req.tenantId || s.tenantId === req.tenantId) &&
            (!req.teamId || s.teamId === req.teamId),
        ),
      }),
      upsertOnCallSchedule: (req) => {
        const id = req.scheduleId ?? newUuidV7()
        const idx = localOnCallSchedules.findIndex((s) => s.id === id)
        const next: OnCallSchedule = {
          $typeName: "openmsp.v1.OnCallSchedule",
          id,
          tenantId: req.tenantId,
          teamId: req.teamId || DEMO_IDS.teamSrePayments,
          name: req.name,
          ianaTimezone: req.ianaTimezone || "Europe/Oslo",
          layers: [...req.layers],
          version: idx >= 0 ? localOnCallSchedules[idx]!.version + 1n : 1n,
        }
        if (idx >= 0) localOnCallSchedules[idx] = next
        else localOnCallSchedules.push(next)
        return {
          schedule: next,
          auditSeal: { entryHash: "a11ce09c411000112233445566778899" },
        }
      },
      deleteOnCallSchedule: (req) => {
        const idx = localOnCallSchedules.findIndex(
          (s) => s.id === req.scheduleId,
        )
        if (idx >= 0) localOnCallSchedules.splice(idx, 1)
        return {
          auditSeal: { entryHash: "de109c411000112233445566778899aa" },
        }
      },
      listOnCallOverrides: (req) => ({
        overrides: localOnCallOverrides.filter(
          (o) =>
            (!req.tenantId || o.tenantId === req.tenantId) &&
            (!req.scheduleId || o.scheduleId === req.scheduleId),
        ),
      }),
      createOnCallOverride: (req) => {
        const persona = hooks.getCurrentPersona()
        const ov: OnCallOverride = {
          $typeName: "openmsp.v1.OnCallOverride",
          id: newUuidV7(),
          tenantId: req.tenantId,
          scheduleId: req.scheduleId,
          responderPseudonymId: req.responderPseudonymId,
          reason: req.reason,
          startsAt: req.startsAt,
          endsAt: req.endsAt,
          createdByPseudonymId: persona.actorId,
        }
        localOnCallOverrides.unshift(ov)
        return {
          override: ov,
          auditSeal: { entryHash: "07e881de09c411001122334455667788" },
        }
      },
      deleteOnCallOverride: (req) => {
        const idx = localOnCallOverrides.findIndex(
          (o) => o.id === req.overrideId,
        )
        if (idx >= 0) localOnCallOverrides.splice(idx, 1)
        return {
          auditSeal: { entryHash: "de107e881de000112233445566778899" },
        }
      },
      resolveCurrentOnCall: (req) => ({
        responders: localOnCallSchedules
          .filter(
            (s) =>
              (!req.tenantId || s.tenantId === req.tenantId) &&
              (!req.scheduleId || s.id === req.scheduleId) &&
              (!req.teamId || s.teamId === req.teamId),
          )
          .map((s) => {
            const activeOv = localOnCallOverrides.find(
              (o) => o.scheduleId === s.id,
            )
            const l1 =
              s.layers[0]?.participantPseudonymIds[0] ?? DEMO_IDS.actorAstrid
            const l2 =
              s.layers[1]?.participantPseudonymIds[0] ??
              s.layers[0]?.participantPseudonymIds[1] ??
              DEMO_IDS.actorErik
            return {
              scheduleId: s.id,
              scheduleName: s.name,
              teamId: s.teamId,
              primaryResponderPseudonymId: activeOv?.responderPseudonymId ?? l1,
              secondaryResponderPseudonymId: l2,
              activeOverride: Boolean(activeOv),
              activeOverrideId: activeOv?.id ?? "",
            }
          }),
      }),
      listEscalationPolicies: (req) => ({
        policies: localEscalationPolicies.filter(
          (p) =>
            !p.archivedAt &&
            (!req.tenantId || p.tenantId === req.tenantId) &&
            (!req.teamId || p.teamId === req.teamId),
        ),
      }),
      upsertEscalationPolicy: (req) => {
        const id = req.policyId ?? newUuidV7()
        const idx = localEscalationPolicies.findIndex((p) => p.id === id)
        const next: EscalationPolicy = {
          $typeName: "openmsp.v1.EscalationPolicy",
          id,
          tenantId: req.tenantId,
          teamId: req.teamId || DEMO_IDS.teamSrePayments,
          name: req.name,
          steps: [...req.steps],
          repeatCycles: req.repeatCycles,
          autoTriggerMaxPriority: req.autoTriggerMaxPriority,
          triggerOnSlaWarning: req.triggerOnSlaWarning,
          version: idx >= 0 ? localEscalationPolicies[idx]!.version + 1n : 1n,
          finalStepTimeoutSeconds: req.finalStepTimeoutSeconds || 300,
        }
        if (idx >= 0) localEscalationPolicies[idx] = next
        else localEscalationPolicies.push(next)
        return {
          policy: next,
          auditSeal: { entryHash: "e5ca1a7e09c411001122334455667788" },
        }
      },
      deleteEscalationPolicy: (req) => {
        const idx = localEscalationPolicies.findIndex(
          (p) => p.id === req.policyId,
        )
        if (idx >= 0) {
          const hasReferencedPages = localIncidentPages.some(
            (pg) => pg.escalationPolicyId === req.policyId,
          )
          if (hasReferencedPages) {
            localEscalationPolicies[idx] = {
              ...localEscalationPolicies[idx]!,
              archivedAt: {
                $typeName: "google.protobuf.Timestamp",
                seconds: BigInt(Math.floor(Date.now() / 1000)),
                nanos: 0,
              },
            }
          } else {
            localEscalationPolicies.splice(idx, 1)
          }
        }
        return {
          auditSeal: { entryHash: "de1e5ca1a7e000112233445566778899" },
        }
      },
      listIncidentPages: (req) => ({
        pages: localIncidentPages.filter(
          (p) =>
            (!req.tenantId || p.tenantId === req.tenantId) &&
            (!req.statusFilter || p.status === req.statusFilter),
        ),
      }),
      triggerIncidentPage: (req) => {
        const dedupKey = req.idempotencyKey.trim()
          ? `${req.tenantId}|${req.idempotencyKey.trim()}`
          : ""
        if (dedupKey) {
          const existing = pageIdempotencyLedger.get(dedupKey)
          if (existing) {
            return {
              page: existing,
              auditSeal: { entryHash: "9a6e77166e8000112233445566778899" },
            }
          }
        }
        const policy =
          localEscalationPolicies.find(
            (p) => p.id === req.escalationPolicyId,
          ) ?? localEscalationPolicies[0]
        const pageId = newUuidV7()
        const created: IncidentPage = {
          $typeName: "openmsp.v1.IncidentPage",
          id: pageId,
          tenantId: req.tenantId,
          workItemId: req.workItemId,
          alarmId: req.alarmId,
          escalationPolicyId: policy?.id ?? req.escalationPolicyId,
          teamId: policy?.teamId ?? DEMO_IDS.teamSrePayments,
          status: "TRIGGERED",
          currentStep: 1,
          currentResponderPseudonymId: DEMO_IDS.actorAstrid,
          temporalWorkflowId: `wf-oncall-${req.tenantId}-${pageId.slice(0, 8)}`,
          summary: req.summary,
          triggerReason: req.triggerReason || "manual_operator_page",
          acknowledgedByPseudonymId: "",
          visibility: VisibilityTier.TENANT_INTERNAL,
          currentCycle: 1,
          deliveryStatus: "DELIVERED",
          pinnedPolicyVersion: policy?.version ?? 1n,
        }
        localIncidentPages.unshift(created)
        if (dedupKey) {
          pageIdempotencyLedger.set(dedupKey, created)
        }
        return {
          page: created,
          auditSeal: { entryHash: "9a6e77166e8000112233445566778899" },
        }
      },
      acknowledgeIncidentPage: (req) => {
        const persona = hooks.getCurrentPersona()
        const idx = localIncidentPages.findIndex((p) => p.id === req.pageId)
        if (idx < 0) {
          throw new ConnectError("Incident page not found", Code.NotFound)
        }
        const prev = localIncidentPages[idx]!
        if (prev.status === "RESOLVED") {
          return {
            page: prev,
            auditSeal: { entryHash: "ac409c4119a6e0112233445566778899" },
          }
        }
        const updated: IncidentPage = {
          ...prev,
          status: req.resolve ? "RESOLVED" : "ACKNOWLEDGED",
          acknowledgedByPseudonymId: persona.actorId,
        }
        localIncidentPages[idx] = updated
        return {
          page: updated,
          auditSeal: { entryHash: "ac409c4119a6e0112233445566778899" },
        }
      },
    })

    service(CatalogService, {
      listBlueprints: () => ({
        blueprints: localBlueprints,
      }),
      applyBlueprint: (req) => {
        const major = req.majorVersion || 1
        const minor = req.minorVersion || 0
        const existingMajorLocked = localBlueprints.find(
          (b) =>
            b.ownerTenantId === req.ownerTenantId &&
            b.key === req.key &&
            b.majorVersion === major &&
            b.gitopsManaged,
        )
        if (existingMajorLocked && !req.gitopsManaged && !req.breakGitopsLock) {
          throw new ConnectError(
            `Blueprint ${req.key}@v${major} is GitOps-managed; unlock GitOps drift lock or apply via openmsp blueprint apply`,
            Code.FailedPrecondition,
          )
        }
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
          gitopsManaged: req.gitopsManaged && !req.breakGitopsLock,
          gitopsManifestSha256: req.breakGitopsLock
            ? ""
            : req.gitopsManifestSha256,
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
        if (req.breakGitopsLock) {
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
            action: req.breakGitopsLock
              ? "blueprint.gitops_lock_broken"
              : "blueprint.applied",
            entryHash: "b10e98197a9911002233445566778899",
          },
        }
      },
      listTenantBlueprintOverrides: (req) => ({
        overrides: localOverrides.filter((o) => o.tenantId === req.tenantId),
      }),
      applyTenantBlueprintOverride: (req) => {
        const next: TenantBlueprintOverride = {
          $typeName: "openmsp.v1.TenantBlueprintOverride",
          id: newUuidV7(),
          tenantId: req.tenantId,
          providerId: DEMO_IDS.providerNordicCloud,
          blueprintKey: req.blueprintKey,
          compatibleMajorVersion: req.compatibleMajorVersion || 1,
          overrideVersion: (req.expectedOverrideVersion ?? 0) + 1,
          schemaSubtypePatchJson: req.schemaSubtypePatchJson,
          celGuardExtensions: req.celGuardExtensions,
          autonomyCap:
            req.autonomyCap ?? AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
          enabled: req.enabled,
        }
        const idx = localOverrides.findIndex(
          (o) =>
            o.tenantId === req.tenantId &&
            o.blueprintKey === req.blueprintKey &&
            o.compatibleMajorVersion === next.compatibleMajorVersion,
        )
        if (idx >= 0) localOverrides[idx] = next
        else localOverrides.push(next)
        return { override: next }
      },
      resolveEffectiveCatalog: (req) => ({
        effectiveCatalogSpecs: localBlueprints
          .filter((b) => b.kind === BlueprintKind.CATALOG_SPEC)
          .map((bp) => {
            const ov = localOverrides.find(
              (o) =>
                o.enabled &&
                o.tenantId === req.tenantId &&
                o.blueprintKey === bp.key &&
                o.compatibleMajorVersion === bp.majorVersion,
            )
            if (!ov || !ov.schemaSubtypePatchJson) {
              return bp
            }
            try {
              const baseObj = JSON.parse(bp.jsonSchema) as {
                properties?: Record<string, Record<string, unknown>>
                required?: Array<string>
              }
              const patchObj = JSON.parse(ov.schemaSubtypePatchJson) as {
                properties?: Record<string, Record<string, unknown>>
                required?: Array<string>
              }
              const mergedProps = { ...(baseObj.properties ?? {}) }
              for (const [k, v] of Object.entries(patchObj.properties ?? {})) {
                mergedProps[k] = { ...(mergedProps[k] ?? {}), ...v }
              }
              const mergedReq = Array.from(
                new Set([
                  ...(baseObj.required ?? []),
                  ...(patchObj.required ?? []),
                ]),
              )
              return {
                ...bp,
                jsonSchema: JSON.stringify({
                  ...baseObj,
                  properties: mergedProps,
                  required: mergedReq,
                }),
                maxAutonomyTier: ov.autonomyCap || bp.maxAutonomyTier,
              }
            } catch {
              return bp
            }
          }),
      }),
      listBusinessCalendars: (req) => ({
        calendars: localCalendars.filter(
          (c) => !req.tenantId || c.tenantId === req.tenantId,
        ),
      }),
      upsertBusinessCalendar: (req) => {
        const cal: BusinessCalendar = {
          $typeName: "openmsp.v1.BusinessCalendar",
          id: newUuidV7(),
          tenantId: req.tenantId,
          name: req.name,
          ianaTimezone: req.ianaTimezone,
          weeklyWindowsJson: req.weeklyWindowsJson,
          holidayIsoDates: [...req.holidayIsoDates],
        }
        localCalendars.push(cal)
        return { calendar: cal }
      },
      listSlaPolicies: (req) => ({
        slaPolicies: localSlaPolicies.filter(
          (p) => !req.tenantId || p.tenantId === req.tenantId,
        ),
      }),
      upsertSlaPolicy: (req) => {
        const pol: SlaPolicy = {
          $typeName: "openmsp.v1.SlaPolicy",
          id: newUuidV7(),
          tenantId: req.tenantId,
          calendarId: req.calendarId,
          name: req.name,
          tierCode: req.tierCode,
          targetRules: [...req.targetRules],
          pauseOnStates: [...req.pauseOnStates],
          breachRoutingSpecJson: req.breachRoutingSpecJson,
          version: 1n,
        }
        localSlaPolicies.push(pol)
        return { slaPolicy: pol }
      },
      listMaintenanceWindows: (req) => ({
        windows: localMaintWindows.filter(
          (w) => !req.tenantId || w.tenantId === req.tenantId,
        ),
      }),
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
      getKnowledgeEntry: (req) => {
        const found = localKnowledge.find(
          (k) =>
            k.id === req.knowledgeEntryId &&
            (!req.tenantId || k.tenantId === req.tenantId || !k.tenantId),
        )
        if (!found) {
          throw new ConnectError("Knowledge entry not found", Code.NotFound)
        }
        return { entry: found }
      },
      searchKnowledgeEntries: (req) => {
        const persona = hooks.getCurrentPersona()
        const q = req.queryText.trim().toLowerCase()
        const visible = localKnowledge.filter(
          (k) =>
            (!req.tenantId || k.tenantId === req.tenantId || !k.tenantId) &&
            (persona.role === "msp_operator" ||
              k.visibility !== VisibilityTier.MSP_INTERNAL) &&
            (persona.role !== "client_requester" ||
              k.visibility === VisibilityTier.PUBLIC_REQUESTER),
        )
        const scored = visible
          .map((k, idx) => {
            const hay =
              `${k.title} ${k.bodyTokenizedMarkdown} ${k.entryKind}`.toLowerCase()
            const hit =
              q === "" ||
              q.split(/\s+/).some((tok) => tok.length >= 2 && hay.includes(tok))
            return {
              id: k.id,
              entryKind: k.entryKind,
              visibility: k.visibility,
              title: k.title,
              snippetMd: k.bodyTokenizedMarkdown.slice(0, 600),
              similarityScore: hit ? Math.max(0.72, 0.94 - idx * 0.08) : 0.41,
            }
          })
          .sort((a, b) => b.similarityScore - a.similarityScore)
        return { results: scored.slice(0, req.topK || 10) }
      },
      upsertKnowledgeEntry: (req) => {
        const entry: KnowledgeEntry = {
          $typeName: "openmsp.v1.KnowledgeEntry",
          id: req.knowledgeEntryId ?? newUuidV7(),
          providerId: DEMO_IDS.providerNordicCloud,
          tenantId: req.tenantId,
          entryKind: req.entryKind || "RUNBOOK",
          visibility: req.visibility || VisibilityTier.TENANT_INTERNAL,
          title: req.title,
          bodyTokenizedMarkdown: req.bodyMarkdown,
          sourceWorkItemId: req.sourceWorkItemId,
          relatedCfsUris: [...req.relatedCfsUris],
          version: (req.expectedVersion ?? 0n) + 1n,
        }
        const idx = localKnowledge.findIndex((k) => k.id === entry.id)
        if (idx >= 0) localKnowledge[idx] = entry
        else localKnowledge.push(entry)
        return { entry }
      },
      promoteKnowledgeEntry: (req) => {
        const src = localKnowledge.find((k) => k.id === req.knowledgeEntryId)
        if (
          req.expectedSourceVersion !== undefined &&
          src &&
          src.version !== req.expectedSourceVersion
        ) {
          throw new ConnectError(
            `Knowledge source version conflict: expected ${req.expectedSourceVersion}, current ${src.version}`,
            Code.Aborted,
          )
        }
        const promoted: KnowledgeEntry = {
          $typeName: "openmsp.v1.KnowledgeEntry",
          id: newUuidV7(),
          providerId: DEMO_IDS.providerNordicCloud,
          tenantId: "",
          entryKind: "PROVIDER_RUNBOOK",
          visibility: VisibilityTier.MSP_INTERNAL,
          title: src
            ? `[Provider Shared] ${src.title}`
            : "[Provider Shared] Sanitized Runbook",
          bodyTokenizedMarkdown:
            req.sanitizedBodyMarkdown ||
            src?.bodyTokenizedMarkdown ||
            "Sanitized provider runbook",
          sourceWorkItemId: src?.sourceWorkItemId ?? "",
          relatedCfsUris: [],
          version: 1n,
        }
        localKnowledge.push(promoted)
        return { providerEntry: promoted }
      },
      deleteKnowledgeEntry: (req) => {
        const idx = localKnowledge.findIndex(
          (k) => k.id === req.knowledgeEntryId,
        )
        if (idx >= 0) localKnowledge.splice(idx, 1)
        return {}
      },
      routeConversationalIntent: (req) => {
        const persona = hooks.getCurrentPersona()
        const lower = req.userUtterance.toLowerCase()
        const isRole =
          lower.includes("role") ||
          lower.includes("access") ||
          lower.includes("zitadel")
        const isIncident =
          lower.includes("5xx") ||
          lower.includes("error") ||
          lower.includes("outage") ||
          lower.includes("saturation") ||
          lower.includes("slow")
        const cited = localKnowledge
          .filter(
            (k) =>
              persona.role !== "client_requester" ||
              k.visibility === VisibilityTier.PUBLIC_REQUESTER,
          )
          .slice(0, 2)
          .map((k, idx) => ({
            id: k.id,
            entryKind: k.entryKind,
            visibility: k.visibility,
            title: k.title,
            snippetMd: k.bodyTokenizedMarkdown.slice(0, 600),
            similarityScore: 0.91 - idx * 0.07,
          }))
        return {
          recommendedBlueprintId: isRole
            ? DEMO_IDS.blueprintJitRoleAccess
            : DEMO_IDS.blueprintK8sNamespace,
          recommendedWorkItemKind: isIncident
            ? WorkItemKind.TROUBLE_TICKET
            : WorkItemKind.SERVICE_ORDER,
          prefilledFieldsJson: isRole
            ? '{"role_slug":"logs-investigator","duration_hours":4,"business_reason":"Investigate production checkout latency"}'
            : '{"namespace_slug":"payments-sandbox","environment":"staging","cpu_quota_cores":12,"cost_center":"CC-4410"}',
          citedKnowledge: cited,
          assistantReplyMd: isRole
            ? "Matched Time-Boxed Zitadel OIDC Role Grant (iam.zitadel.jit-group@v1.1) and pre-filled 4h logs-investigator access."
            : "Matched Provision Isolated Kubernetes Namespace (k8s.namespace.provision@v1.2) and pre-filled resource quotas.",
        }
      },
      generateTenantUsageStatement: (req) => {
        const persona = hooks.getCurrentPersona()
        if (persona.role !== "msp_operator") {
          throw new ConnectError(
            "TMF635 usage statement generation is restricted to MSP operators",
            Code.PermissionDenied,
          )
        }
        const period =
          req.billingPeriod.trim() || new Date().toISOString().slice(0, 7)
        if (!validBillingPeriod(period)) {
          throw new ConnectError(
            "billing_period must follow canonical YYYY-MM UTC calendar month format",
            Code.InvalidArgument,
          )
        }
        if (!req.idempotencyKey.trim())
          throw new ConnectError(
            "Usage statement issuance requires an idempotency key",
            Code.InvalidArgument,
          )
        const issued = issuedStatements.get(req.idempotencyKey)
        if (issued) {
          if (
            issued.tenantId !== req.tenantId ||
            issued.billingPeriod !== period ||
            (issued.statementRevision > 1n && !req.allowNewRevision)
          ) {
            throw new ConnectError(
              "Statement request changed",
              Code.AlreadyExists,
            )
          }
          return {
            statement: issued,
            auditSeal: { entryHash: issued.jcsStatementSha256.slice(0, 32) },
          }
        }
        const existingForPeriod = localUsageStatements.filter(
          (s) => s.tenantId === req.tenantId && s.billingPeriod === period,
        )
        if (existingForPeriod.length > 0 && !req.allowNewRevision) {
          throw new ConnectError(
            `Statement for ${period} already exists; confirm allowNewRevision to append a new immutable revision`,
            Code.AlreadyExists,
          )
        }
        const nextRev =
          existingForPeriod.reduce(
            (max, s) => (s.statementRevision > max ? s.statementRevision : max),
            0n,
          ) + 1n
        const stmt: TenantUsageStatement = {
          $typeName: "openmsp.v1.TenantUsageStatement",
          id: newUuidV7(),
          tenantId: req.tenantId,
          providerId: DEMO_IDS.providerNordicCloud,
          billingPeriod: period,
          ...statementDates(period, new Date()),
          activeSubjectSeats: 18n,
          workItemsTotal: 25n,
          troubleTicketsCount: 10n,
          serviceOrdersCount: 11n,
          changesCount: 3n,
          problemsCount: 1n,
          p1P2IncidentsCount: 2n,
          slaEvaluatedCount: 23n,
          slaMetCount: 23n,
          slaBreachedCount: 0n,
          slaComplianceBasisPoints: 10000,
          slaBreachedMinutesTotal: 0n,
          agentExecutionsTotal: 32n,
          agentTier0Tier1Count: 14n,
          agentTier2Tier3AutonomousCount: 18n,
          llmPromptTokensTotal: 192400n,
          llmCompletionTokensTotal: 45120n,
          discoveredSidResourcesCount: 68n,
          jcsStatementSha256: `7a3b1c09e2f58d46b01c2345678901bcdef0123456789abcdef0123456789${String(nextRev).padStart(3, "0")}`,
          openbaoTransitHmac: `vault:v1:hmac-sha256-openmsp-tmf635-${period}-rev${nextRev}-verified`,
          statementRevision: nextRev,
        }
        issuedStatements.set(req.idempotencyKey, stmt)
        localUsageStatements.unshift(stmt)
        localUsageStatements.sort((a, b) =>
          b.billingPeriod.localeCompare(a.billingPeriod),
        )
        return {
          statement: stmt,
          auditSeal: { entryHash: stmt.jcsStatementSha256.slice(0, 32) },
        }
      },
      listTenantUsageStatements: (req) => {
        const filtered = localUsageStatements.filter(
          (s) => !req.tenantId || s.tenantId === req.tenantId,
        )
        const pageSize = Math.max(1, Math.min(100, req.page?.pageSize || 50))
        const offset = req.page?.pageToken
          ? Math.max(0, Number.parseInt(req.page.pageToken, 10) || 0)
          : 0
        const slice = filtered.slice(offset, offset + pageSize)
        const nextOffset = offset + slice.length
        return {
          statements: slice,
          page: {
            nextPageToken:
              nextOffset < filtered.length ? String(nextOffset) : "",
            totalCount: BigInt(filtered.length),
          },
        }
      },
      verifyUsageStatementSignature: (req) => {
        const stmt = localUsageStatements.find(
          (s) => s.id === req.statementId && s.tenantId === req.tenantId,
        )
        if (!stmt) {
          throw new ConnectError("Usage statement not found", Code.NotFound)
        }
        return {
          signatureValid: true,
          jcsDigestValid: true,
          computedJcsSha256: stmt.jcsStatementSha256,
          statement: stmt,
        }
      },
    })

    service(IntelligenceService, {
      listAgentExecutions: (req) => ({
        executions:
          req.tenantId === DEMO_IDS.tenantFjordBank &&
          (!req.workItemId || req.workItemId === DEMO_IDS.workItemFjordBank1042)
            ? [
                {
                  id: DEMO_IDS.agentExec701,
                  tenantId: DEMO_IDS.tenantFjordBank,
                  workItemId: DEMO_IDS.workItemFjordBank1042,
                  temporalWorkflowId: "wf-triage-fb-inc-1042",
                  effectiveTier: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
                  llmProviderModel: "ollama-eu-north/qwen2.5-coder:32b",
                  status: agentExecStatus,
                  rootCauseTokenizedMd:
                    "ArgoCD commit a81f2c9 increased DB_POOL_MAX to 60 across 6 pods, exhausting cnpg/payments-pg-primary (max_connections=200).",
                },
              ]
            : [],
      }),
      cancelAgentExecution: (req) => {
        if (
          req.tenantId !== DEMO_IDS.tenantFjordBank ||
          req.agentExecutionId !== DEMO_IDS.agentExec701
        ) {
          throw new ConnectError("Execution not found", Code.NotFound)
        }
        if (agentExecStatus !== "AWAITING_HUMAN_APPROVAL") {
          throw new ConnectError(
            "Execution already finished",
            Code.FailedPrecondition,
          )
        }
        agentExecStatus = "CANCELLED"
        return {
          execution: {
            id: req.agentExecutionId,
            tenantId: req.tenantId,
            workItemId: DEMO_IDS.workItemFjordBank1042,
            temporalWorkflowId: "wf-triage-fb-inc-1042",
            effectiveTier: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
            llmProviderModel: "ollama-eu-north/qwen2.5-coder:32b",
            status: "CANCELLED",
            rootCauseTokenizedMd: `Cancelled by operator: ${req.reason}`,
          },
          auditSeal: { entryHash: "ca9ce11ed000112233445566778899aa" },
        }
      },
      streamAgentTrace: async function* (req) {
        if (
          req.tenantId !== DEMO_IDS.tenantFjordBank ||
          req.agentExecutionId !== DEMO_IDS.agentExec701
        ) {
          throw new ConnectError("Execution not found", Code.NotFound)
        }
        const frames = [
          {
            stepIndex: 1n,
            frameId: "frame-1",
            phase: TracePhase.OBSERVE,
            summary:
              "Queried Prometheus MCP (prometheus.queryRange) & CloudNativePG active backend count (199/200 active).",
          },
          {
            stepIndex: 2n,
            frameId: "frame-2",
            phase: TracePhase.GRAPH_CORRELATE,
            summary:
              "CypherGuard matched ChangeEvent sid:change:argocd:sync-a81f2c9 (1 hop, -7m) and Runbook CloudNativePG Connection Saturation.",
          },
          {
            stepIndex: 3n,
            frameId: "frame-3",
            phase: TracePhase.OPA_GATE,
            summary:
              "OPA Rego v1 evaluated argocd.rollbackToRevision: REQUIRE_HUMAN_APPROVAL (tier_1_supervised, require_client_prod_cosign=true).",
          },
          {
            stepIndex: 4n,
            frameId: "frame-4",
            phase: TracePhase.AWAITING_APPROVAL,
            summary:
              "Awaiting signatures from an MSP operator and the FjordBank production owner.",
          },
        ]
        if (agentExecStatus !== "AWAITING_HUMAN_APPROVAL") {
          const completed = agentExecStatus === "COMPLETED"
          frames.push({
            stepIndex: 5n,
            frameId: "frame-5",
            phase: completed ? TracePhase.COMPLETE : TracePhase.ERROR,
            summary: completed
              ? "Rollback verified after approval."
              : agentExecStatus === "CANCELLED"
                ? "Cancelled by the operator."
                : "Approval rejected.",
          })
        }
        for (const frame of frames) {
          if (frame.stepIndex > req.sinceStepIndex) yield { frame }
        }
      },
      listApprovalRequests: (req) => {
        const items = visibleApprovals().filter(
          (apr) =>
            (!req.tenantIds.length || req.tenantIds.includes(apr.tenantId)) &&
            (!req.status || req.status === apr.status) &&
            (!req.forJitPeerReview ||
              (apr.subjectKind === "JIT_BREAK_GLASS" &&
                !apr.quorum?.requireClientProdCosign &&
                apr.status === "PENDING" &&
                apr.requesterPseudonymId !==
                  hooks.getCurrentPersona().actorId)),
        )
        return { items, page: { totalCount: BigInt(items.length) } }
      },
      decideApprovalRequest: async (req) => {
        const reviewer = hooks.getCurrentPersona().actorId
        const modifying = req.amendOnly || req.modifiedPayloadJson !== undefined
        let amendment: { canonical: string; digest: string } | undefined
        if (modifying) {
          const draft = req.modifiedPayloadJson ?? ""
          const previous = visibleApprovals().find(
            (item) =>
              item.id === req.approvalRequestId &&
              item.tenantId === req.tenantId,
          )
          if (
            previous &&
            previous.currentPayloadJcsSha256 === req.expectedPayloadJcsSha256
          ) {
            const parsed = validateAmendmentDraft(
              draft,
              previous.currentPayloadJson,
            )
            if (!parsed.valid)
              throw new ConnectError(
                parsed.errorMessage ?? "Make a change before saving.",
                Code.InvalidArgument,
              )
            const digest = await computeBytesSha256Hex(
              new TextEncoder().encode(parsed.canonical),
            )
            amendment = { canonical: parsed.canonical, digest }
          }
        }
        if (hooks.getCurrentPersona().actorId !== reviewer)
          throw new ConnectError(
            "The reviewer changed. Reopen the proposal.",
            Code.FailedPrecondition,
          )
        return demoCommand(req, () => {
          const persona = hooks.getCurrentPersona()
          const apr = visibleApprovals().find(
            (a) =>
              a.id === req.approvalRequestId && a.tenantId === req.tenantId,
          )
          const client =
            persona.role === "client_approver" ||
            persona.role === "client_admin"
          if (!apr || (!client && persona.role !== "msp_operator"))
            throw new ConnectError(
              "You cannot review this proposal.",
              Code.PermissionDenied,
            )
          if (
            apr.status !== "PENDING" ||
            !apr.expiresAt ||
            timestampMs(apr.expiresAt) <= Date.now() ||
            apr.currentPayloadJcsSha256 !== req.expectedPayloadJcsSha256
          )
            throw new ConnectError(
              "This proposal changed or closed. Review the current revision.",
              Code.FailedPrecondition,
            )

          if (
            (modifying || req.approved) &&
            apr.connectorBindingId &&
            !localConnectors.some(
              (b) =>
                b.tenantId === apr.tenantId &&
                b.id === apr.connectorBindingId &&
                b.enabled &&
                b.version === apr.connectorBindingVersion,
            )
          )
            throw new ConnectError(
              "The connector changed. Request a new evaluation.",
              Code.FailedPrecondition,
            )
          if (modifying) {
            if (
              persona.role === "client_approver" ||
              apr.subjectKind === "JIT_BREAK_GLASS"
            )
              throw new ConnectError(
                "This request cannot be edited.",
                Code.PermissionDenied,
              )
            if (!amendment)
              throw new ConnectError(
                "Refresh the proposal.",
                Code.FailedPrecondition,
              )
            const edited = clone(ApprovalRequestSummarySchema, apr)
            edited.currentPayloadJson = amendment.canonical
            edited.currentPayloadJcsSha256 = amendment.digest
            edited.lastModifierPseudonymId = persona.actorId
            if (!edited.modifierPseudonymIds.includes(persona.actorId))
              edited.modifierPseudonymIds.push(persona.actorId)
            edited.version++
            if (edited.quorum) edited.quorum.satisfiedCfsUris = []
            edited.decisions = []
            localApprovals.set(apr.id, edited)
            return { quorumFullySatisfied: false, approval: edited }
          }
          if (
            apr.modifierPseudonymIds.includes(persona.actorId) ||
            apr.requesterPseudonymId === persona.actorId ||
            apr.decisions.some((d) => d.approverPseudonymId === persona.actorId)
          ) {
            throw new ConnectError(
              "An independent reviewer is required.",
              Code.PermissionDenied,
            )
          }
          const satisfied =
            req.approved &&
            (!apr.quorum?.requireClientProdCosign ||
              apr.decisions.some(
                (d) => d.approved && d.approverIsClientRole !== client,
              ))
          if (satisfied) agentExecStatus = "COMPLETED"
          if (!req.approved) agentExecStatus = "APPROVAL_REJECTED"
          const services = apr.quorum?.allProductionCfsUris ?? []
          const approval = clone(ApprovalRequestSummarySchema, apr)
          approval.version++
          approval.status = !req.approved
            ? "REJECTED"
            : satisfied
              ? "APPROVED"
              : "PENDING"
          if (approval.quorum && satisfied)
            approval.quorum.satisfiedCfsUris = [...services]
          approval.decisions.push(
            create(ApprovalDecisionRecordSchema, {
              id: newUuidV7(),
              approverPseudonymId: persona.actorId,
              approved: req.approved,
              approverIsClientRole: client,
              approvedPayloadJcsSha256: apr.currentPayloadJcsSha256,
              satisfiedCfsUris: services,
            }),
          )
          localApprovals.set(apr.id, approval)
          return {
            quorumFullySatisfied: satisfied,
            capabilityTokenJti: satisfied ? newUuidV7() : "",
            approval,
          }
        })
      },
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
        tenantScopes: Array.from(
          new Set(visibleCollections().workItems.map((item) => item.tenantId)),
          (tenantId) => ({
            tenantId,
            ephemeralRamOnly: tenantId === DEMO_IDS.tenantNordicDefense,
          }),
        ),
        aes256GcmKeyMaterial: new Uint8Array(32).fill(7),
        storeEpochId: DEMO_STORE_EPOCH_ID,
      }),
      bootstrapSyncSnapshot: (req) => {
        const persona = hooks.getCurrentPersona()
        const seeded = visibleCollections()
        const tenantFilter = new Set(req.tenantIds)
        const matchTenant = (tid: string) =>
          tenantFilter.size === 0 || tenantFilter.has(tid)
        const workItems = seeded.workItems
          .filter((wi) => matchTenant(wi.tenantId))
          .map(toWorkItemProto)
        const alarms = seeded.alarms
          .filter((al) => matchTenant(al.tenantId))
          .map((al) =>
            create(AlarmSchema, {
              id: al.id,
              tenantId: al.tenantId,
              version: al.version,
              alarmType: al.alarmType,
              perceivedSeverity: al.severity,
              alarmState: al.state,
              ackState: al.ackState,
              probableCause: al.probableCause,
              specificProblem: al.specificProblem,
              affectedResourceUri: al.affectedResourceUri,
              workItemId: al.workItemId,
            }),
          )
        const approvals = visibleApprovals().filter((apr) =>
          matchTenant(apr.tenantId),
        )
        const cfsHealth = [
          create(CfsHealthSummarySchema, {
            tenantId: DEMO_IDS.tenantFjordBank,
            cfsUri: "sid:cfs:fjordbank:instant-payments",
            cfsName: "Vipps & SEPA Instant Checkout",
            healthState: "DEGRADED",
            activeAlarmCount: 2,
            slaAtRisk: true,
          }),
        ].filter(
          (c) => persona.role === "msp_operator" && matchTenant(c.tenantId),
        )
        const tenants = new Set(
          [...workItems, ...alarms, ...approvals, ...cfsHealth].map(
            (row) => row.tenantId,
          ),
        )
        const cursors = Array.from(tenants).flatMap((tenantId) =>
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
          approvals,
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
            req.tenantId === DEMO_IDS.tenantNordicDefense && !hasGrant()
              ? ""
              : JSON.stringify({ seq: i + 1, verified: true }),
        }))
        const fromSeq = req.fromSeq > 0n ? req.fromSeq : 1n
        const toSeq =
          req.toSeq > 0n ? req.toSeq : BigInt(localAuditHashes.length)
        const ranged = allEntries.filter(
          (e) => e.seal.tenantSeq >= fromSeq && e.seal.tenantSeq <= toSeq,
        )
        const pageSize = Math.max(1, Math.min(500, req.page?.pageSize || 100))
        const offset = req.page?.pageToken
          ? Math.max(0, Number.parseInt(req.page.pageToken, 10) || 0)
          : 0
        if (req.descending) ranged.reverse()
        const slice = ranged.slice(offset, offset + pageSize)
        const nextOffset = offset + slice.length
        return {
          entries: slice,
          headSeq: BigInt(localAuditHashes.length),
          page: {
            nextPageToken: nextOffset < ranged.length ? String(nextOffset) : "",
            totalCount: BigInt(ranged.length),
          },
        }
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
