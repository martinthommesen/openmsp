import type { AddressInfo } from "node:net"

import { createRouterTransport } from "@connectrpc/connect"
import {
  computeJcsSha256Hex,
  makeScopedMemorySecretVaultLayer,
} from "@openmsp/connector-sdk"
import {
  AlarmLifecycleState,
  AutonomyTier,
  ConnectorService,
  DEMO_IDS,
  IntelligenceService,
  makeClientsFromTransport,
  newUuidV7,
  OpenMspRpc,
  OperationsService,
  PolicyOutcome,
  SeverityLevel,
  TopologyService,
} from "@openmsp/rpc-contracts"
import { Effect, Either, Layer } from "effect"
import { describe, expect, it } from "vitest"

import {
  acquireWorkerHealthServer,
  argoCdConnector,
  cloudEventsConnector,
  datadogConnector,
  DAY1_CONNECTOR_REGISTRY,
  DeterministicSreReasoningLayer,
  grafanaOtelConnector,
  prometheusAlertmanagerConnector,
  runClosedLoopIncidentTriageWorkflow,
} from "../src/index.js"

describe("@openmsp/worker-ts Day-1 Connectors & Closed-Loop Triage", () => {
  it("normalizes multi-alert batches, maps Datadog P1 tags to CRITICAL, rejects malformed payloads, and tenants ArgoCD URIs", async () => {
    expect(DAY1_CONNECTOR_REGISTRY.map((c) => c.id)).toEqual([
      "observability.prometheus-alertmanager",
      "observability.grafana-otel",
      "observability.datadog",
      "observability.cloudevents",
      "gitops.argocd",
      "gitops.github",
      "gitops.gitlab",
      "gitops.opentofu",
      "cloud.kubernetes",
    ])

    // Multi-alert Alertmanager batch: both alerts[0] and alerts[1] must be normalized!
    const promBatch = await Effect.runPromise(
      prometheusAlertmanagerConnector.normalizeInboundAlerts!(
        DEMO_IDS.tenantFjordBank,
        DEMO_IDS.connectorFjordBankProm,
        {
          status: "firing",
          alerts: [
            {
              fingerprint: "88120a",
              startsAt: "2026-12-21T12:00:00Z",
              labels: {
                alertname: "HighErrorRate5xx",
                severity: "critical",
                sid_uri: "sid:resource:k8s:deploy/checkout-api",
              },
              annotations: { summary: "Checkout 5xx > 38%" },
            },
            {
              fingerprint: "99441b",
              startsAt: "2026-12-21T12:00:05Z",
              labels: {
                alertname: "DbPoolExhausted",
                severity: "major",
                namespace: "payments",
                deployment: "ledger-writer",
              },
            },
          ],
        },
      ),
    )
    expect(promBatch).toHaveLength(2)
    expect(promBatch[0]?.perceivedSeverity).toBe(SeverityLevel.CRITICAL)
    expect(promBatch[0]?.alarmState).toBe(AlarmLifecycleState.RAISED)
    expect(promBatch[0]?.affectedResourceUri).toBe(
      "sid:resource:k8s:deploy/checkout-api",
    )
    expect(promBatch[1]?.affectedResourceUri).toBe(
      `sid:resource:prom:${DEMO_IDS.tenantFjordBank}:payments/ledger-writer`,
    )

    // Malformed payload rejected cleanly with ConnectorToolError (never uncaught TypeError)
    const malformedProm = await Effect.runPromise(
      Effect.either(
        prometheusAlertmanagerConnector.normalizeInboundAlert!(
          DEMO_IDS.tenantFjordBank,
          DEMO_IDS.connectorFjordBankProm,
          {} as never,
        ),
      ),
    )
    expect(Either.isLeft(malformedProm)).toBe(true)

    const otelAlarm = await Effect.runPromise(
      grafanaOtelConnector.normalizeInboundAlert!(
        DEMO_IDS.tenantFjordBank,
        newUuidV7(),
        {
          state: "alerting",
          ruleId: "slo-burn-1",
          title: "Fast Burn 14.4x",
          commonLabels: {
            severity: "major",
            sid_uri: "sid:rfs:fjordbank:payment-gateway",
          },
        },
      ),
    )
    expect(otelAlarm.perceivedSeverity).toBe(SeverityLevel.MAJOR)

    // Datadog P1 tag maps to CRITICAL; Recovered maps to CLEARED
    const ddConnId = newUuidV7()
    const ddP1 = await Effect.runPromise(
      datadogConnector.normalizeInboundAlert!(
        DEMO_IDS.tenantOsloLogistics,
        ddConnId,
        {
          id: "9921",
          eventId: "evt-1",
          title: "Core Routing Outage",
          body: "Triggered",
          alertType: "error",
          alertTransition: "Triggered",
          tags: ["priority:p1", "sid_uri:sid:cfs:oslologistics:fleet-routing"],
        },
      ),
    )
    expect(ddP1.perceivedSeverity).toBe(SeverityLevel.CRITICAL)

    const ddCleared = await Effect.runPromise(
      datadogConnector.normalizeInboundAlert!(
        DEMO_IDS.tenantOsloLogistics,
        ddConnId,
        {
          id: "9921",
          eventId: "evt-2",
          title: "Dispatch Queue Lag",
          body: "Recovered",
          alertType: "info",
          alertTransition: "Recovered",
          tags: ["sid_uri:sid:cfs:oslologistics:fleet-routing"],
        },
      ),
    )
    expect(ddCleared.alarmState).toBe(AlarmLifecycleState.CLEARED)
    expect(ddP1.idempotencyKey).not.toBe(ddCleared.idempotencyKey)

    const ceAlarm = await Effect.runPromise(
      cloudEventsConnector.normalizeInboundAlert!(
        DEMO_IDS.tenantBergenEnergy,
        DEMO_IDS.connectorBergenEdgeArgo,
        {
          specversion: "1.0",
          id: "ce-771",
          source: "scada/hydro-west",
          type: "no.bergengrid.telemetry.lag",
          data: {
            severity: "minor",
            summary: "Buffer lag 16s",
            sidUri: "sid:resource:k8s:deploy/telemetry-buffer",
          },
        },
      ),
    )
    expect(ceAlarm.affectedResourceUri).toBe(
      "sid:resource:k8s:deploy/telemetry-buffer",
    )

    // ArgoCD topology assertions include tenantId in every discovered SID URI
    const topo = await Effect.runPromise(
      Effect.scoped(
        argoCdConnector.discoverTopology!(
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "EDGE_MTLS",
            secretRefUri: "edge-secret://argocd-prod-mesh",
          },
          { server: "https://argocd.internal.fjordbank.no" },
        ).pipe(
          Effect.provide(
            makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true }),
          ),
        ),
      ),
    )
    expect(
      topo.every(
        (a) =>
          a.subjectUri?.includes(DEMO_IDS.tenantFjordBank) &&
          (!a.objectUri || a.objectUri.includes(DEMO_IDS.tenantFjordBank)),
      ),
    ).toBe(true)
  })

  it("enforces tainted-by-default webhook safety, Four-Eyes Quorum pause, CONTROL_PLANE single-use JTI RPC consumption, and EDGE_MTLS delegation", async () => {
    let observedTaintedFlag: boolean | undefined
    const consumedTokens = new Set<string>()
    const mockAprId = DEMO_IDS.approvalApr501
    const mockJti = "0193ea40-1111-7000-8000-000000009911"

    const makeMockRpcLayer = (
      outcome: PolicyOutcome,
      plane: "CONTROL_PLANE" | "EDGE_MTLS" = "CONTROL_PLANE",
    ) => {
      let lastMintedInputSha = ""
      const transport = createRouterTransport(({ service }) => {
        service(ConnectorService, {
          getConnectorBinding: (req) => ({
            binding: {
              id: req.connectorBindingId,
              tenantId: req.tenantId,
              connectorType: "gitops.argocd",
              name: "ArgoCD",
              enabled: true,
              executionPlane: plane,
              edgeZone: plane === "EDGE_MTLS" ? "no-oslo-edge-1" : "",
              secretRefUri:
                plane === "EDGE_MTLS"
                  ? "edge-secret://argocd-edge-local"
                  : `openbao://tenants/${req.tenantId}/argocd`,
            },
          }),
        })
        service(OperationsService, {
          ingestAlarm: (req) => ({
            alarm: {
              id: DEMO_IDS.alarm9001,
              tenantId: req.tenantId,
              affectedResourceUri: req.affectedResourceUri,
            },
            correlatedWorkItemId: DEMO_IDS.workItemFjordBank1042,
            deduplicated: false,
            suppressedByMaintenance: false,
          }),
          clearAlarm: (req) => ({
            alarm: { id: req.alarmId, tenantId: req.tenantId },
          }),
          transitionWorkItem: (req) => ({
            workItem: {
              id: req.workItemId,
              tenantId: req.tenantId,
              lifecycleState: req.targetLifecycleState,
            },
          }),
        })
        service(TopologyService, {
          getBlastRadius: (req) => ({
            authorizedImpactedServices: [
              {
                tenantId: req.targetTenantId,
                cfsUri: "sid:cfs:test",
                cfsName: "Test CFS",
                environment:
                  outcome === PolicyOutcome.ALLOW_AUTO ? "staging" : "production",
                slaTier: outcome === PolicyOutcome.ALLOW_AUTO ? "silver" : "platinum",
              },
            ],
          }),
          correlateRecentChanges: (req) => ({
            changes: [
              {
                changeTenantId: req.tenantId,
                changeUri: "sid:change:argocd:sync-a81f2c9",
                changeKind: "ArgoCdSync",
                commitOrRunId: "a81f2c9",
                rollbackTarget: "7f3d901",
                modifiedNodeUris: [req.originSidUri],
                dependencyHopsFromOrigin: 0,
              },
            ],
          }),
        })
        service(IntelligenceService, {
          createAgentExecution: (req) => {
            observedTaintedFlag = req.taintedUntrustedInput
            return {
              execution: {
                id: DEMO_IDS.agentExec701,
                tenantId: req.tenantId,
                workItemId: req.workItemId,
                effectiveTier:
                  outcome === PolicyOutcome.ALLOW_AUTO
                    ? AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS
                    : AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
              },
            }
          },
          appendAgentTraceFrames: (req) => ({
            latestStepIndex: BigInt(req.frames.length),
          }),
          evaluateAgentAction: (req) => {
            lastMintedInputSha = computeJcsSha256Hex(req.proposedToolInputJson)
            return {
              outcome,
              effectiveTier:
                outcome === PolicyOutcome.ALLOW_AUTO
                  ? AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS
                  : AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
              actionCapabilityToken:
                outcome === PolicyOutcome.ALLOW_AUTO ? `cap-token.${mockJti}` : "",
              capabilityTokenJti:
                outcome === PolicyOutcome.ALLOW_AUTO ? mockJti : "",
              approvalRequestId:
                outcome === PolicyOutcome.REQUIRE_HUMAN_APPROVAL ? mockAprId : "",
              temporalApprovalSignalName:
                outcome === PolicyOutcome.REQUIRE_HUMAN_APPROVAL
                  ? `openmsp.approval.${mockAprId}`
                  : "",
              requiredQuorum: {
                requireClientProdCosign:
                  outcome === PolicyOutcome.REQUIRE_HUMAN_APPROVAL,
                enforceFourEyes: true,
              },
            }
          },
          consumeActionCapability: (req) => {
            const actualSha = computeJcsSha256Hex(req.toolInputJson)
            const consumed =
              req.actionCapabilityToken === `cap-token.${mockJti}` &&
              actualSha === lastMintedInputSha &&
              !consumedTokens.has(req.actionCapabilityToken)
            if (consumed) {
              consumedTokens.add(req.actionCapabilityToken)
            }
            return {
              consumed,
              capabilityTokenJti: mockJti,
              verifiedInputJcsSha256: actualSha,
            }
          },
        })
      })
      return Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport))
    }

    const alarmReq = await Effect.runPromise(
      prometheusAlertmanagerConnector.normalizeInboundAlert!(
        DEMO_IDS.tenantFjordBank,
        DEMO_IDS.connectorFjordBankProm,
        {
          status: "firing",
          alerts: [
            {
              fingerprint: "88120a",
              labels: {
                alertname: "HighErrorRate5xx",
                severity: "critical",
                sid_uri: "sid:resource:k8s:deploy/checkout-api",
              },
            },
          ],
        },
      ),
    )

    // Case A: Tier 1 Supervised -> Pauses on Four-Eyes Quorum; tainted defaults to true
    const tier1Result = await Effect.runPromise(
      runClosedLoopIncidentTriageWorkflow({
        alarmRequest: alarmReq,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
      }).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeMockRpcLayer(PolicyOutcome.REQUIRE_HUMAN_APPROVAL, "CONTROL_PLANE"),
            DeterministicSreReasoningLayer,
            makeScopedMemorySecretVaultLayer({
              [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`]: {
                token: "fb-tok",
              },
            }),
          ),
        ),
      ),
    )
    expect(observedTaintedFlag).toBe(true)
    expect(tier1Result.status).toBe("PAUSED_FOR_HUMAN_QUORUM")

    // Case B: Tier 3 Autonomous CONTROL_PLANE -> Consumes single-use JTI via RPC & auto-remediates
    const tier3Result = await Effect.runPromise(
      runClosedLoopIncidentTriageWorkflow({
        alarmRequest: { ...alarmReq, tenantId: DEMO_IDS.tenantBergenEnergy },
        connectorBindingId: DEMO_IDS.connectorBergenEdgeArgo,
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantBergenEnergy}/argocd`,
        taintedUntrustedInput: false,
      }).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeMockRpcLayer(PolicyOutcome.ALLOW_AUTO, "CONTROL_PLANE"),
            DeterministicSreReasoningLayer,
            makeScopedMemorySecretVaultLayer({
              [`openbao://tenants/${DEMO_IDS.tenantBergenEnergy}/argocd`]: {
                token: "be-tok",
              },
            }),
          ),
        ),
      ),
    )
    expect(tier3Result.status).toBe("AUTO_REMEDIATED")
    expect(consumedTokens.has(`cap-token.${mockJti}`)).toBe(true)
    if (tier3Result.status === "AUTO_REMEDIATED") {
      expect(tier3Result.syncedRevision).toBe("7f3d901")
      expect(tier3Result.capabilityTokenJti).toBe(mockJti)
    }

    // Case C: EDGE_MTLS binding -> Dispatches to edge zone instead of executing on control-plane worker
    const edgeResult = await Effect.runPromise(
      runClosedLoopIncidentTriageWorkflow({
        alarmRequest: { ...alarmReq, tenantId: DEMO_IDS.tenantBergenEnergy },
        connectorBindingId: DEMO_IDS.connectorBergenEdgeArgo,
        secretRefUri: "edge-secret://argocd-edge-local",
        taintedUntrustedInput: false,
      }).pipe(
        Effect.provide(
          Layer.mergeAll(
            makeMockRpcLayer(PolicyOutcome.ALLOW_AUTO, "EDGE_MTLS"),
            DeterministicSreReasoningLayer,
            makeScopedMemorySecretVaultLayer({
              "edge-secret://argocd-edge-local": { token: "be-tok" },
            }),
          ),
        ),
      ),
    )
    expect(edgeResult.status).toBe("DISPATCHED_TO_EDGE")
    if (edgeResult.status === "DISPATCHED_TO_EDGE") {
      expect(edgeResult.edgeZone).toBe("no-oslo-edge-1")
    }
  })

  it("serves /livez and /readyz HTTP health probes for Kubernetes liveness/readiness checks", async () => {
    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const srv = yield* acquireWorkerHealthServer(0)
          const addr = srv.address() as AddressInfo
          const liveRes = yield* Effect.promise(() =>
            fetch(`http://127.0.0.1:${addr.port}/livez`),
          )
          expect(liveRes.status).toBe(200)
          const body = (yield* Effect.promise(() => liveRes.json())) as Record<
            string,
            unknown
          >
          expect(body["status"]).toBe("ok")

          const readyRes = yield* Effect.promise(() =>
            fetch(`http://127.0.0.1:${addr.port}/readyz`),
          )
          expect(readyRes.status).toBe(200)
        }),
      ),
    )
  })
})
