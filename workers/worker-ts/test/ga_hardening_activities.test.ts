import { providerJournal } from "./provider_journal.js"
import * as http from "node:http"
import type { AddressInfo } from "node:net"

import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect"
import {
  makeControlPlaneSecretVaultLayer,
  makeScopedMemorySecretVaultLayer,
} from "@openmsp/connector-sdk"
import {
  AssertionKind,
  ConnectorService,
  DEMO_IDS,
  IntelligenceService,
  makeClientsFromTransport,
  OpenMspRpc,
  AlarmLifecycleState,
  OperationsService,
  PolicyOutcome,
  SidEntityLayer,
  TopologyService,
  TracePhase,
} from "@openmsp/rpc-contracts"
import {
  ApplicationFailure,
  ensureApplicationFailure,
} from "@temporalio/common"
import { Effect, Layer } from "effect"
import { describe, expect, it } from "vitest"

import {
  argoCdRollbackTool,
  createOpenMspTemporalActivities,
  githubCreateRollbackPrTool,
  k8sDeletePodTool,
  k8sRolloutRestartTool,
  makePolicyEnforcingDevReasoningLayer,
  makeUnconfiguredObserveOnlyReasoningLayer,
  prometheusAlertmanagerConnector,
  TriageReasoningModel,
} from "../src/index.js"

const startLoopbackServer = async (
  handler: http.RequestListener,
): Promise<{ readonly url: string; readonly close: () => Promise<void> }> => {
  const srv = http.createServer(handler)
  await new Promise<void>((resolve, reject) => {
    srv.once("error", reject)
    srv.listen(0, "127.0.0.1", () => resolve())
  })
  const addr = srv.address() as AddressInfo
  return {
    url: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve) => {
        srv.close(() => resolve())
      }),
  }
}

describe("v1.0.1 GA Activity Hardening (K01-K06, K08-K10, K15, K20-K23, K25-K27)", () => {
  it("K08: unwraps Effect Exit so nonRetryable ApplicationFailure is NEVER hidden inside FiberFailure", async () => {
    const transport = createRouterTransport(({ service }) => {
      service(TopologyService, {
        ingestAssertions: () => ({ acceptedCount: 1 }),
      })
    })
    const acts = createOpenMspTemporalActivities({
      runtimeLayer: Layer.mergeAll(
        Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
        makeUnconfiguredObserveOnlyReasoningLayer(),
        makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true }),
      ),
      controlPlaneUrl: "http://127.0.0.1:1",
      getBearerToken: () => "tok",
    })

    let caught: unknown
    try {
      await acts.fulfillServiceOrderItemActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        parentWorkflowId: "wf-order-k08",
        childWorkflowId: "wf-order-k08-item-1",
        item: {
          itemCode: "bad-item",
          orderAction: "FAIL_PROVISION",
          blueprintId: "bp-1",
          targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:bad`,
          serviceCharacteristicsJson: "{}",
        },
      })
    } catch (err) {
      caught = err
    }

    expect(caught).toBeInstanceOf(ApplicationFailure)
    expect((caught as ApplicationFailure).nonRetryable).toBe(true)
    expect(ensureApplicationFailure(caught).nonRetryable).toBe(true)
    expect((caught as ApplicationFailure).type).toBe(
      "ServiceOrderProvisioningFailed",
    )
  })

  it("K02 & K09: unconfigured LLM fails closed to OBSERVE_ONLY_UNCONFIGURED and emits terminal trace frame with frameId", async () => {
    const recordedFrames: Array<{
      frameId: string
      phase: TracePhase
      detail: Record<string, unknown>
    }> = []

    const transport = createRouterTransport(({ service }) => {
      service(TopologyService, {
        getBlastRadius: () => ({ authorizedImpactedServices: [] }),
        correlateRecentChanges: () => ({ changes: [] }),
      })
      service(IntelligenceService, {
        createAgentExecution: (req) => ({
          execution: {
            id: DEMO_IDS.agentExec701,
            tenantId: req.tenantId,
            workItemId: req.workItemId,
          },
        }),
        appendAgentTraceFrames: (req) => {
          for (const f of req.frames) {
            recordedFrames.push({
              frameId: f.frameId,
              phase: f.phase,
              detail: JSON.parse(f.tokenizedDetailJson || "{}") as Record<
                string,
                unknown
              >,
            })
          }
          return { latestStepIndex: BigInt(recordedFrames.length) }
        },
      })
    })

    // Both default unconfigured layer AND default dev layer (without allowSyntheticDevProposals) fail closed!
    for (const layer of [
      makeUnconfiguredObserveOnlyReasoningLayer(),
      makePolicyEnforcingDevReasoningLayer(),
    ]) {
      recordedFrames.length = 0
      const acts = createOpenMspTemporalActivities({
        runtimeLayer: Layer.mergeAll(
          Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
          layer,
          makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true }),
        ),
        controlPlaneUrl: "http://127.0.0.1:8080",
        getBearerToken: () => "tok",
      })
      const evalRes = await acts.prepareAndEvaluateTriageActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        alarmId: DEMO_IDS.alarm9001,
        connectorBindingId: "",
        affectedResourceUri: "sid:resource:k8s:prod:payments/deploy/checkout",
        probableCause: "5xx",
        specificProblem: "5xx spike",
        severity: "CRITICAL",
        taintedUntrustedInput: true,
        workflowId: `wf-triage-${DEMO_IDS.tenantFjordBank}-${DEMO_IDS.workItemFjordBank1042}`,
        runId: "run-k02",
      })
      expect(evalRes.gateOutcome).toBe("OBSERVE_ONLY_UNCONFIGURED")
      expect(evalRes.proposedMcpTool).toBe("")
      expect(evalRes.denyReasons).toEqual(["OBSERVE_ONLY_UNCONFIGURED"])
      const lastFrame = recordedFrames[recordedFrames.length - 1]
      expect(lastFrame?.phase).toBe(TracePhase.COMPLETE)
      expect(lastFrame?.frameId).toBe(`${DEMO_IDS.agentExec701}:observe-unconfigured`)
      expect(lastFrame?.detail["executionStatus"]).toBe("OBSERVED_NO_ACTION")
    }
  })

  it("K05: resolves remediation binding dynamically from NormalizedInboundAlarm regardless of binding name order and preserves observability provenance", async () => {
    const evaluatedBindings: Array<string> = []
    let swapNames = false

    const makeTransport = () =>
      createRouterTransport(({ service }) => {
        service(ConnectorService, {
          getConnectorBinding: (req) => ({
            binding: {
              id: req.connectorBindingId,
              tenantId: req.tenantId,
              connectorType: "observability.prometheus-alertmanager",
              name: "Prometheus Alertmanager",
              enabled: true,
              executionPlane: "CONTROL_PLANE",
            },
          }),
          listConnectorBindings: (req) => ({
            bindings: [
              {
                id: DEMO_IDS.connectorFjordBankProm,
                tenantId: req.tenantId,
                connectorType: "observability.prometheus-alertmanager",
                name: "00-Alertmanager",
                enabled: true,
                executionPlane: "CONTROL_PLANE",
              },
              {
                id: "0193ea40-0000-7000-8000-00000000a001",
                tenantId: req.tenantId,
                connectorType: "gitops.argocd",
                name: swapNames ? "ZZZ-ArgoCD-Staging" : "AAA-ArgoCD-Staging",
                enabled: true,
                executionPlane: "CONTROL_PLANE",
                configPayloadJson: JSON.stringify({
                  server: "https://argo-staging.example",
                  cluster_name: "staging-cluster",
                }),
              },
              {
                id: "0193ea40-0000-7000-8000-00000000a002",
                tenantId: req.tenantId,
                connectorType: "gitops.argocd",
                name: swapNames ? "AAA-ArgoCD-Prod-Edge" : "ZZZ-ArgoCD-Prod-Edge",
                enabled: true,
                executionPlane: "EDGE_MTLS",
                edgeZone: "no-oslo-edge-1",
                secretRefUri: "edge-secret://argocd-prod",
                configPayloadJson: JSON.stringify({
                  server: "https://argo-prod.example",
                  cluster_name: "prod-cluster",
                }),
              },
            ],
          }),
        })
        service(TopologyService, {
          getBlastRadius: () => ({ authorizedImpactedServices: [] }),
          correlateRecentChanges: () => ({ changes: [] }),
        })
        service(IntelligenceService, {
          createAgentExecution: (req) => ({
            execution: {
              id: DEMO_IDS.agentExec701,
              tenantId: req.tenantId,
              workItemId: req.workItemId,
            },
          }),
          appendAgentTraceFrames: () => ({ latestStepIndex: 1n }),
          evaluateAgentAction: (req) => {
            evaluatedBindings.push(req.connectorBindingId)
            return {
              outcome: PolicyOutcome.REQUIRE_HUMAN_APPROVAL,
              approvalRequestId: "apr-k05-1",
            }
          },
        })
      })

    const modelLayer = Layer.succeed(TriageReasoningModel, {
      modelId: "test/k05-model",
      synthesizeRemediation: () =>
        Effect.succeed({
          rootCauseMarkdown: "ArgoCD rollback needed",
          confidence: 0.95,
          proposedMcpTool: argoCdRollbackTool.name,
          proposedToolInput: {
            application: "payments-checkout",
            target_sid_uri:
              "sid:resource:k8s:prod-cluster:payments/deploy/checkout",
            target_revision: "7f3d901",
            expected_current_revision: "a81f2c9",
          },
        }),
    })

    // Normalize real Alertmanager alert (`connectorBindingId === ""`, `sourceConnectorBindingId === promId`)
    const normalized = await Effect.runPromise(
      prometheusAlertmanagerConnector.normalizeInboundAlert!(
        DEMO_IDS.tenantFjordBank,
        DEMO_IDS.connectorFjordBankProm,
        {
          status: "firing",
          alerts: [
            {
              fingerprint: "fp-k05",
              labels: {
                alertname: "Checkout5xx",
                severity: "critical",
                sid_uri:
                  "sid:resource:k8s:prod-cluster:payments/deploy/checkout",
              },
            },
          ],
        },
      ),
    )
    expect(normalized.connectorBindingId).toBe("")
    expect(normalized.sourceConnectorBindingId).toBe(DEMO_IDS.connectorFjordBankProm)

    // Run twice: once with normal names, once with swapped names -> MUST select identical EDGE_MTLS binding!
    for (const swapped of [false, true]) {
      swapNames = swapped
      const acts = createOpenMspTemporalActivities({
        runtimeLayer: Layer.mergeAll(
          Layer.succeed(OpenMspRpc, makeClientsFromTransport(makeTransport())),
          modelLayer,
          makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true }),
        ),
        controlPlaneUrl: "http://127.0.0.1:8080",
        getBearerToken: () => "tok",
      })
      const evalRes = await acts.prepareAndEvaluateTriageActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        alarmId: DEMO_IDS.alarm9001,
        // Even if legacy caller passed the observability binding ID as connectorBindingId, it resolves remediation cleanly!
        connectorBindingId: swapped ? DEMO_IDS.connectorFjordBankProm : "",
        sourceConnectorBindingId: normalized.sourceConnectorBindingId,
        affectedResourceUri: normalized.affectedResourceUri!,
        probableCause: "5xx",
        specificProblem: "5xx",
        severity: "CRITICAL",
        taintedUntrustedInput: true,
        workflowId: `wf-triage-${DEMO_IDS.tenantFjordBank}-k05`,
        runId: `run-${swapped}`,
      })
      expect(evalRes.gateOutcome).toBe("REQUIRE_HUMAN_APPROVAL")
      expect(evalRes.connectorBindingId).toBe("0193ea40-0000-7000-8000-00000000a002")
      expect(evalRes.executionPlane).toBe("EDGE_MTLS")
      expect(evalRes.edgeZone).toBe("no-oslo-edge-1")
      expect(evalRes.sourceConnectorBindingId).toBe(DEMO_IDS.connectorFjordBankProm)
    }

    expect(evaluatedBindings).toEqual([
      "0193ea40-0000-7000-8000-00000000a002",
      "0193ea40-0000-7000-8000-00000000a002",
    ])
  })

  it("K01, K04, K10, K15: verifies ArgoCD convergence strictly, prevents duplicate POSTs on trace failure retry, keeps PR rollbacks in WAITING_CHANGE, and clears all correlated alarms propagating errors", async () => {
    let argoPostCount = 0
    let bindingVersion = 1n
    let observedId = ""
    let postedId = ""
    let failNextRecord = false
    const journal = providerJournal()
    let argoLiveStatus: {
      syncStatus: string
      revision: string
      health: string
    } = {
      syncStatus: "Synced",
      revision: "a81f2c9",
      health: "Healthy",
    }

    const upstream = await startLoopbackServer((req, res) => {
      if (req.method === "GET" && req.url === "/api/v1/applications/checkout") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            metadata: { name: "checkout" },
            status: {
              ...(observedId
                ? {
                    operationState: {
                      phase: "Succeeded",
                      operation: {
                        sync: { revision: "7654321" },
                        info: [
                          { name: "openmsp-operation-id", value: observedId },
                        ],
                      },
                    },
                  }
                : {}),
              sync: {
                status: argoLiveStatus.syncStatus,
                revision: argoLiveStatus.revision,
              },
              health: { status: argoLiveStatus.health },
            },
          }),
        )
        return
      }
      if (
        req.method === "POST" &&
        req.url === "/api/v1/applications/checkout/sync"
      ) {
        argoPostCount += 1
        postedId = String(req.headers["x-openmsp-idempotency-key"] ?? "")
        // After submit, ArgoCD starts Progressing with old revision initially
        argoLiveStatus = {
          syncStatus: "OutOfSync",
          revision: "a81f2c9",
          health: "Progressing",
        }
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            metadata: { resourceVersion: "rv-99" },
            status: {
              sync: { status: "OutOfSync", revision: "a81f2c9" },
              health: { status: "Progressing" },
            },
          }),
        )
        return
      }
      if (
        req.method === "GET" &&
        req.url === "/repos/fjordbank/gitops/branches/openmsp/revert-a81f2c9"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            name: "openmsp/revert-a81f2c9",
            commit: { sha: "7f3d901abcdef1234567890" },
          }),
        )
        return
      }
      if (
        req.method === "POST" &&
        req.url === "/repos/fjordbank/gitops/pulls"
      ) {
        res.writeHead(201, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            number: 777,
            html_url: "https://github.com/fjordbank/gitops/pull/777",
          }),
        )
        return
      }
      res.writeHead(404).end()
    })

    let failNextTraceAppend = true
    let failResolutionOnce = true
    let failSecondPage = true
    let repeatPage = false
    const transitions: string[] = []
    const clearedAlarms: Array<string> = []
    const workItemStates: Array<string> = []
    const traceEvents: Array<{ phase: TracePhase; frameId: string }> = []

    const transport = createRouterTransport(({ service }) => {
      service(ConnectorService, {
        getConnectorBinding: (req) => ({
          binding: {
            id: req.connectorBindingId,
            tenantId: req.tenantId,
            connectorType:
              req.connectorBindingId === "gh-bind"
                ? "gitops.github"
                : "gitops.argocd",
            name: "Binding",
            version: bindingVersion,
            enabled: true,
            executionPlane: "CONTROL_PLANE",
            secretRefUri: `openbao://tenants/${req.tenantId}/gitops`,
            configPayloadJson: JSON.stringify({ server: upstream.url }),
          },
        }),
      })
      service(IntelligenceService, {
        ...journal,
        recordProviderOutcome: (req) => {
          if (failNextRecord) {
            failNextRecord = false
            throw new ConnectError(
              "receipt storage unavailable",
              Code.Unavailable,
            )
          }
          return journal.recordProviderOutcome(req)
        },
        consumeActionCapability: () => ({
          consumed: true,
          capabilityTokenJti: "jti-k04",
        }),
        appendAgentTraceFrames: (req) => {
          if (failNextTraceAppend) {
            failNextTraceAppend = false
            throw new ConnectError(
              "transient trace rpc outage",
              Code.Unavailable,
            )
          }
          for (const f of req.frames) {
            traceEvents.push({ phase: f.phase, frameId: f.frameId })
          }
          return { latestStepIndex: BigInt(traceEvents.length) }
        },
      })
      service(OperationsService, {
        listAlarms: (req) => {
          expect(req.states).toEqual([
            AlarmLifecycleState.RAISED,
            AlarmLifecycleState.UPDATED,
          ])
          expect(req.workItemId).toBe(DEMO_IDS.workItemFjordBank1042)
          const second = req.page?.pageToken === "later"
          if (second && failSecondPage) {
            failSecondPage = false
            throw new ConnectError("alarm read unavailable", Code.Unavailable)
          }
          return {
            alarms: [
              {
                id: second ? "alarm-3" : "alarm-1",
                tenantId: req.tenantIds[0]!,
                workItemId: req.workItemId,
                alarmState: AlarmLifecycleState.RAISED,
              },
            ],
            page: { nextPageToken: second && !repeatPage ? "" : "later" },
          }
        },
        transitionWorkItem: (req) => {
          transitions.push(req.idempotencyKey)
          if (failResolutionOnce) {
            failResolutionOnce = false
            throw new ConnectError(
              "transient resolution outage",
              Code.Unavailable,
            )
          }
          workItemStates.push(req.targetLifecycleState)
          if (req.targetLifecycleState === "RESOLVED") {
            expect(req.remediation?.verifiedRevision).toBe("7f3d901")
            expect(req.remediation?.agentExecutionId).toBe("exec-k04-1")
            clearedAlarms.push("alarm-1", "alarm-2", "alarm-3")
          } else {
            expect(req.remediation?.pullRequestUrl).toBeTruthy()
          }
          return {
            workItem: {
              id: req.workItemId,
              tenantId: req.tenantId,
              lifecycleState: req.targetLifecycleState,
            },
            clearedAlarmIds: clearedAlarms,
          }
        },
      })
    })

    const runtime = () =>
      createOpenMspTemporalActivities({
        runtimeLayer: Layer.mergeAll(
          Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
          makeUnconfiguredObserveOnlyReasoningLayer(),
          makeScopedMemorySecretVaultLayer({
            [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/gitops`]: {
              token: "live-tok",
            },
          }),
        ),
        controlPlaneUrl: "http://127.0.0.1:8080",
        getBearerToken: () => "tok",
        allowLoopbackForLocalTest: true,
      })

    const acts = runtime()
    try {
      const argoInputJson = JSON.stringify({
        application: "checkout",
        target_sid_uri: "sid:resource:k8s:prod:payments/deploy/checkout",
        target_revision: "7f3d901",
        expected_current_revision: "a81f2c9",
      })

      const retryInput = {
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        agentExecutionId: "exec-k04-1",
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/gitops`,
        mcpToolName: argoCdRollbackTool.name,
        toolInputJson: argoInputJson,
        actionCapabilityToken: "cap-tok-1",
        capabilityTokenJti: "jti-k04",
      }
      await expect(
        acts.submitProviderRemediationActivity(retryInput),
      ).rejects.toThrow(/transient trace rpc outage/)
      expect(argoPostCount).toBe(1)

      // Another process has neither the first worker's heap nor its trace acknowledgement.
      const subOut =
        await runtime().submitProviderRemediationActivity(retryInput)
      await expect(
        runtime().submitProviderRemediationActivity({
          ...retryInput,
          capabilityTokenJti: "changed-authorization",
          toolInputJson: argoInputJson.replace("7f3d901", "7654321"),
        }),
      ).rejects.toThrow(/changed provider intent/)
      expect(argoPostCount).toBe(1) // STRICTLY ONE external POST!
      expect(subOut.outcome).toBe("SUBMITTED")

      const verifyRequest = {
        ...retryInput,
        submission: subOut,
        correlatedAlarmIds: ["alarm-1", "alarm-2"],
      }
      await expect(
        acts.verifyRemediationConvergenceActivity({
          ...verifyRequest,
          toolInputJson: argoInputJson.replace("7f3d901", "7654321"),
        }),
      ).rejects.toThrow(/receipt does not match/)
      await expect(
        acts.verifyRemediationConvergenceActivity({
          ...verifyRequest,
          submission: { ...subOut, targetRevision: "7654321" },
        }),
      ).rejects.toThrow(/receipt does not match/)
      bindingVersion = 2n
      await expect(
        acts.verifyRemediationConvergenceActivity(verifyRequest),
      ).rejects.toThrow(/Connector changed/)
      bindingVersion = 1n
      await expect(
        acts.verifyRemediationConvergenceActivity(verifyRequest),
      ).rejects.toThrow(/alarm read unavailable/)
      repeatPage = true
      await expect(
        acts.verifyRemediationConvergenceActivity(verifyRequest),
      ).rejects.toThrow(/Repeated alarm page/)
      repeatPage = false
      // K01: Progressing -> verifyRemediationConvergenceActivity throws retryable error!
      let progErr: unknown
      try {
        await acts.verifyRemediationConvergenceActivity(verifyRequest)
      } catch (e) {
        progErr = e
      }
      expect(ensureApplicationFailure(progErr).nonRetryable).toBe(false)
      expect(argoPostCount).toBe(1)

      // K01: Degraded -> throws non-retryable ApplicationFailure!
      argoLiveStatus = {
        syncStatus: "Synced",
        revision: "9876543",
        health: "Degraded",
      }
      let degErr: unknown
      try {
        await acts.verifyRemediationConvergenceActivity(verifyRequest)
      } catch (e) {
        degErr = e
      }
      expect(degErr).toBeInstanceOf(ApplicationFailure)
      expect(ensureApplicationFailure(degErr).nonRetryable).toBe(true)

      // K01: Synced @ expectedRevision AND Healthy -> CONVERGED!
      argoLiveStatus = {
        syncStatus: "Synced",
        revision: "7f3d901",
        health: "Healthy",
      }
      const verOut =
        await acts.verifyRemediationConvergenceActivity(verifyRequest)
      expect(verOut.converged).toBe(true)
      expect(verOut.outcome).toBe("CONVERGED")

      expect(new Set(verOut.recoverableAlarmIds)).toEqual(
        new Set(["alarm-1", "alarm-2", "alarm-3"]),
      )
      // The incident transition owns every write, including the final trace.
      await expect(
        acts.finalizeRemediationOutcomeActivity({
          tenantId: DEMO_IDS.tenantFjordBank,
          workItemId: DEMO_IDS.workItemFjordBank1042,
          correlatedAlarmIds: ["alarm-1", "alarm-2"],
          agentExecutionId: "exec-k04-1",
          mcpToolName: argoCdRollbackTool.name,
          rootCauseMarkdown: "RC",
          outcome: "CONVERGED",
          verifiedRevision: "7f3d901",
          summary: verOut.summary,
        }),
      ).rejects.toThrow(/transient resolution outage/)
      expect(workItemStates).toEqual([])
      expect(traceEvents.some((t) => t.phase === TracePhase.COMPLETE)).toBe(
        false,
      )

      // A retry with another correlated alarm reuses the same transaction receipt.
      const finOut = await acts.finalizeRemediationOutcomeActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        correlatedAlarmIds: verOut.recoverableAlarmIds,
        agentExecutionId: "exec-k04-1",
        mcpToolName: argoCdRollbackTool.name,
        rootCauseMarkdown: "RC",
        outcome: "CONVERGED",
        verifiedRevision: "7f3d901",
        summary: verOut.summary,
      })
      expect(finOut.resolved).toBe(true)
      expect(finOut.clearedAlarmIds).toEqual(["alarm-1", "alarm-2", "alarm-3"])
      expect(transitions[0]).toBeTruthy()
      expect(transitions[0]).toBe(transitions[1])
      expect(workItemStates).toEqual(["RESOLVED"])
      expect(traceEvents.some((t) => t.phase === TracePhase.COMPLETE)).toBe(
        false,
      )
      expect(argoPostCount).toBe(1) // Still strictly 1 external POST!

      // K15: GitHub PR rollback -> CHANGE_SUBMITTED -> WAITING_CHANGE, 0 alarms cleared!
      clearedAlarms.length = 0
      workItemStates.length = 0
      const ghSub = await acts.submitProviderRemediationActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        agentExecutionId: "exec-k15-pr",
        connectorBindingId: "gh-bind",
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/gitops`,
        mcpToolName: githubCreateRollbackPrTool.name,
        toolInputJson: JSON.stringify({
          target_sid_uri: "sid:resource:k8s:prod:payments/deploy/checkout",
          repo: "fjordbank/gitops",
          revert_commit_sha: "a81f2c9",
        }),
        actionCapabilityToken: "cap-tok-pr",
        capabilityTokenJti: "jti-pr",
      })
      expect(ghSub.outcome).toBe("CHANGE_SUBMITTED")
      expect(ghSub.awaitingExternalMerge).toBe(true)
      expect(ghSub.pullRequestNumber).toBe(777)

      const ghFin = await acts.finalizeRemediationOutcomeActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        correlatedAlarmIds: ["alarm-pr-1"],
        agentExecutionId: "exec-k15-pr",
        mcpToolName: githubCreateRollbackPrTool.name,
        rootCauseMarkdown: "Opened revert PR",
        outcome: "WAITING_CHANGE",
        pullRequestUrl: ghSub.pullRequestUrl,
        summary: "Awaiting PR merge",
      })
      expect(ghFin.outcome).toBe("WAITING_CHANGE")
      expect(ghFin.resolved).toBe(false)
      expect(clearedAlarms).toEqual([]) // Alarms MUST stay active!
      expect(workItemStates).toEqual(["WAITING_CHANGE"])

      // A second run on this work item can submit its own revision. Lose its
      // receipt and ensure a healthy but unrelated sync is never accepted.
      const nextRun = {
        ...retryInput,
        agentExecutionId: "exec-k04-2",
        capabilityTokenJti: "new-grant",
        toolInputJson: argoInputJson
          .replace("7f3d901", "7654321")
          .replace("a81f2c9", "7f3d901"),
      }
      failNextRecord = true
      await expect(
        runtime().submitProviderRemediationActivity(nextRun),
      ).rejects.toThrow(/receipt storage unavailable/)
      expect(argoPostCount).toBe(2)
      argoLiveStatus = {
        syncStatus: "Synced",
        revision: "7654321",
        health: "Healthy",
      }
      observedId = "unrelated"
      await expect(
        runtime().submitProviderRemediationActivity(nextRun),
      ).rejects.toThrow(/Cannot confirm provider operation/)
      observedId = postedId
      const recovered =
        await runtime().submitProviderRemediationActivity(nextRun)
      expect(recovered.operationId).not.toEqual(subOut.operationId)
      expect(recovered.targetRevision).toBe("7654321")
      expect(argoPostCount).toBe(2)
    } finally {
      await upstream.close()
    }
  })

  it("K22 & K23: verifies Kubernetes rollout readiness (rejecting 0/2 ready) and fails closed on healthy pod deletion", async () => {
    let clusterName = "other"
    let requests = 0
    let deployReadyReplicas = 0
    let deployObservedGen = 3
    let podDeleteCalls = 0
    let podPhase: "healthy" | "crashloop" = "healthy"
    let replacementReady = false

    const mockK8s = await startLoopbackServer((req, res) => {
      requests++
      if (
        req.method === "GET" &&
        req.url === "/apis/apps/v1/namespaces/payments/deployments/api"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            metadata: {
              name: "api",
              namespace: "payments",
              resourceVersion: deployObservedGen >= 4 ? "43" : "42",
              generation: 4,
            },
            spec: { replicas: 2 },
            status: {
              observedGeneration: deployObservedGen,
              replicas: 2,
              updatedReplicas: deployReadyReplicas,
              readyReplicas: deployReadyReplicas,
              availableReplicas: deployReadyReplicas,
            },
          }),
        )
        return
      }
      if (
        req.method === "PATCH" &&
        req.url === "/apis/apps/v1/namespaces/payments/deployments/api"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            metadata: {
              name: "api",
              namespace: "payments",
              resourceVersion: "43",
              generation: 4,
            },
          }),
        )
        return
      }
      if (
        req.method === "GET" &&
        req.url === "/api/v1/namespaces/payments/pods/api-0"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            metadata: {
              name: "api-0",
              namespace: "payments",
              uid: "uid-old-0",
              resourceVersion: "100",
              ownerReferences: [
                {
                  kind: "StatefulSet",
                  name: "api",
                  controller: true,
                  uid: "sts-api",
                },
              ],
            },
            status:
              podPhase === "healthy"
                ? {
                    phase: "Running",
                    conditions: [{ type: "Ready", status: "True" }],
                    containerStatuses: [{ ready: true, state: { running: {} } }],
                  }
                : {
                    phase: "Running",
                    conditions: [{ type: "Ready", status: "False" }],
                    containerStatuses: [
                      {
                        ready: false,
                        state: { waiting: { reason: "CrashLoopBackOff" } },
                      },
                    ],
                  },
          }),
        )
        return
      }
      if (
        req.method === "DELETE" &&
        req.url?.startsWith("/api/v1/namespaces/payments/pods/api-0")
      ) {
        podDeleteCalls += 1
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ status: "Success" }))
        return
      }
      if (
        req.method === "GET" &&
        req.url === "/apis/apps/v1/namespaces/payments/statefulsets/api"
      ) {
        res.end(
          JSON.stringify({
            kind: "StatefulSet",
            metadata: {
              namespace: "payments",
              name: "api",
              uid: "sts-api",
              generation: 2,
            },
            spec: { replicas: 1 },
            status: {
              observedGeneration: 2,
              readyReplicas: replacementReady ? 1 : 0,
            },
          }),
        )
        return
      }
      if (
        req.method === "GET" &&
        req.url?.startsWith("/api/v1/namespaces/payments/pods?")
      ) {
        res.writeHead(200, { "Content-Type": "application/json" })
        const member = (name: string, uid: string) => ({
          name,
          uid,
          namespace: "payments",
          ownerReferences: [
            {
              kind: "StatefulSet",
              name: "api",
              uid: "sts-api",
              controller: true,
            },
          ],
        })
        const items =
          podDeleteCalls === 0
            ? [{ metadata: member("api-0", "uid-old-0") }]
            : replacementReady
              ? [
                  {
                    metadata: member("api-0", "uid-new-1"),
                    status: {
                      phase: "Running",
                      conditions: [{ type: "Ready", status: "True" }],
                      containerStatuses: [
                        { name: "api", ready: true, state: { running: {} } },
                      ],
                    },
                  },
                ]
              : []
        res.end(JSON.stringify({ items }))
        return
      }
      res.writeHead(404).end()
    })

    const transport = createRouterTransport(({ service }) => {
      service(OperationsService, { listAlarms: () => ({ alarms: [] }) })
      service(ConnectorService, {
        getConnectorBinding: (req) => ({
          binding: {
            id: req.connectorBindingId,
            tenantId: req.tenantId,
            connectorType: "cloud.kubernetes",
            name: "K8s Prod",
            version: 1n,
            enabled: true,
            executionPlane: "CONTROL_PLANE",
            secretRefUri: `openbao://tenants/${req.tenantId}/k8s`,
            configPayloadJson: JSON.stringify({
              cluster_name: clusterName,
              api_server_url: mockK8s.url,
              auth_mode: "kubeconfig_bearer_secret",
            }),
          },
        }),
      })
      service(IntelligenceService, {
        ...providerJournal(),
        consumeActionCapability: () => ({
          consumed: true,
          capabilityTokenJti: "jti-k8s",
        }),
        appendAgentTraceFrames: () => ({ latestStepIndex: 1n }),
      })
    })

    const acts = createOpenMspTemporalActivities({
      runtimeLayer: Layer.mergeAll(
        Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
        makeUnconfiguredObserveOnlyReasoningLayer(),
        makeScopedMemorySecretVaultLayer({
          [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s`]: {
            token: "k8s-bearer-tok",
          },
        }),
      ),
      controlPlaneUrl: "http://127.0.0.1:8080",
      getBearerToken: () => "tok",
      allowLoopbackForLocalTest: true,
    })

    try {
      // K22: Rollout restart submits PATCH, then 0/2 ready replicas fails convergence retryably!
      const restartInputJson = JSON.stringify({
        namespace: "payments",
        kind: "Deployment",
        name: "api",
        expected_resource_version: "42",
        target_sid_uri: "sid:resource:k8s:prod:payments/deploy/api",
      })
      const attempt = {
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        agentExecutionId: "exec-k22",
        connectorBindingId: "k8s-bind-1",
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s`,
        mcpToolName: k8sRolloutRestartTool.name,
        toolInputJson: restartInputJson,
        actionCapabilityToken: "cap-k22",
        capabilityTokenJti: "jti-k8s",
      }
      await expect(
        acts.submitProviderRemediationActivity({
          ...attempt,
          agentExecutionId: "changed-binding",
        }),
      ).rejects.toThrow(/cluster/)
      expect(requests).toBe(0)
      clusterName = "prod"
      const subRestart = await acts.submitProviderRemediationActivity(attempt)
      expect(subRestart.outcome).toBe("SUBMITTED")
      expect(subRestart.targetGeneration).toBe(4)

      let notReadyErr: unknown
      try {
        await acts.verifyRemediationConvergenceActivity({
          tenantId: DEMO_IDS.tenantFjordBank,
          workItemId: DEMO_IDS.workItemFjordBank1042,
          agentExecutionId: "exec-k22",
          connectorBindingId: "k8s-bind-1",
          secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s`,
          mcpToolName: k8sRolloutRestartTool.name,
          toolInputJson: restartInputJson,
          submission: subRestart,
          correlatedAlarmIds: [],
        })
      } catch (e) {
        notReadyErr = e
      }
      expect(ensureApplicationFailure(notReadyErr).nonRetryable).toBe(false)

      // Once observedGeneration=4 and 2/2 ready -> CONVERGED!
      deployObservedGen = 4
      deployReadyReplicas = 2
      const readyOut = await acts.verifyRemediationConvergenceActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        agentExecutionId: "exec-k22",
        connectorBindingId: "k8s-bind-1",
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s`,
        mcpToolName: k8sRolloutRestartTool.name,
        toolInputJson: restartInputJson,
        submission: subRestart,
        correlatedAlarmIds: [],
      })
      expect(readyOut.converged).toBe(true)

      // K23: Healthy Running+Ready pod -> MUST fail closed non-retryably with 0 DELETEs!
      const delInputJson = JSON.stringify({
        namespace: "payments",
        pod_name: "api-0",
        target_sid_uri: "sid:resource:k8s:prod:payments/sts/api",
      })
      let healthyErr: unknown
      try {
        await acts.submitProviderRemediationActivity({
          tenantId: DEMO_IDS.tenantFjordBank,
          workItemId: DEMO_IDS.workItemFjordBank1042,
          agentExecutionId: "exec-k23-healthy",
          connectorBindingId: "k8s-bind-1",
          secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s`,
          mcpToolName: k8sDeletePodTool.name,
          toolInputJson: delInputJson,
          actionCapabilityToken: "cap-k23",
          capabilityTokenJti: "jti-k8s",
        })
      } catch (e) {
        healthyErr = e
      }
      expect(healthyErr).toBeInstanceOf(ApplicationFailure)
      expect(ensureApplicationFailure(healthyErr).nonRetryable).toBe(true)
      expect(podDeleteCalls).toBe(0)

      // K23: CrashLoopBackOff pod -> deletes once, then waits until new replacement pod UID is Ready!
      podPhase = "crashloop"
      const delSub = await acts.submitProviderRemediationActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        agentExecutionId: "exec-k23-crash",
        connectorBindingId: "k8s-bind-1",
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s`,
        mcpToolName: k8sDeletePodTool.name,
        toolInputJson: delInputJson,
        actionCapabilityToken: "cap-k23-2",
        capabilityTokenJti: "jti-k8s",
      })
      expect(podDeleteCalls).toBe(1)
      expect(JSON.parse(delSub.providerOutputJson).deletedPodUid).toBe(
        "uid-old-0",
      )

      await expect(
        acts.verifyRemediationConvergenceActivity({
          tenantId: DEMO_IDS.tenantFjordBank,
          workItemId: DEMO_IDS.workItemFjordBank1042,
          agentExecutionId: "exec-k23-crash",
          connectorBindingId: "k8s-bind-1",
          secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s`,
          mcpToolName: k8sDeletePodTool.name,
          toolInputJson: delInputJson,
          submission: delSub,
          correlatedAlarmIds: [],
        }),
      ).rejects.toThrow(/not yet Ready/)

      replacementReady = true
      const repOut = await acts.verifyRemediationConvergenceActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        agentExecutionId: "exec-k23-crash",
        connectorBindingId: "k8s-bind-1",
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s`,
        mcpToolName: k8sDeletePodTool.name,
        toolInputJson: delInputJson,
        submission: delSub,
        correlatedAlarmIds: [],
      })
      expect(repOut.converged).toBe(true)
    } finally {
      await mockK8s.close()
    }
  })

  it("K06, K20, K21: creates tracked DISCOVERY AgentExecution for OpenBao lease, counts actual acceptedCount, and propagates discovery outages without fabricating nodes", async () => {
    const leaseRequests: Array<Record<string, unknown>> = []
    let k8sAll503 = false
    let argoMode: "populated" | "empty" | "401" = "populated"

    const mockCpAndProviders = await startLoopbackServer((req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        if (
          req.method === "POST" &&
          req.url === "/internal/v1/kms/openbao-secret/lease"
        ) {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<
            string,
            unknown
          >
          leaseRequests.push(body)
          if (!body["connector_binding_id"] || !body["agent_execution_id"]) {
            res.writeHead(400, { "Content-Type": "application/json" })
            res.end(
              JSON.stringify({
                message:
                  "connector_binding_id and agent_execution_id are mandatory for OpenBao secret leases",
              }),
            )
            return
          }
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              data: { token: "leased-openbao-token" },
              ttl_seconds: 300,
            }),
          )
          return
        }
        if (req.method === "GET" && req.url === "/api/v1/applications") {
          if (argoMode === "401") {
            res.writeHead(401).end()
            return
          }
          if (argoMode === "empty") {
            res.writeHead(200, { "Content-Type": "application/json" })
            res.end(JSON.stringify({ items: [] }))
            return
          }
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              items: [
                {
                  metadata: { name: "app-1", namespace: "argocd" },
                  spec: { destination: { name: "c1", namespace: "payments" } },
                  status: {
                    sync: { status: "Synced", revision: "abc1234" },
                    health: { status: "Healthy" },
                    resources: [
                      { kind: "Deployment", namespace: "payments", name: "api" },
                    ],
                  },
                },
              ],
            }),
          )
          return
        }
        if (req.url?.startsWith("/api/v1/namespaces") || req.url?.startsWith("/apis/")) {
          if (k8sAll503) {
            res.writeHead(503).end()
            return
          }
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ items: [] }))
          return
        }
        res.writeHead(404).end()
      })
    })

    let ingestCalls = 0
    const createdDiscoveryExecs: Array<string> = []
    const discoveryTracePhases: Array<TracePhase> = []

    const transport = createRouterTransport(({ service }) => {
      service(IntelligenceService, {
        createAgentExecution: (req) => {
          const id = `exec-disc-${createdDiscoveryExecs.length + 1}`
          createdDiscoveryExecs.push(req.llmProviderModel)
          return { execution: { id, tenantId: req.tenantId } }
        },
        appendAgentTraceFrames: (req) => {
          for (const f of req.frames) {
            discoveryTracePhases.push(f.phase)
          }
          return { latestStepIndex: 1n }
        },
      })
      service(TopologyService, {
        ingestAssertions: () => {
          ingestCalls += 1
          // Partial acceptance: Go accepted 2 of 3 submitted assertions (`K06`)!
          return { acceptedCount: 2 }
        },
      })
    })

    const acts = createOpenMspTemporalActivities({
      runtimeLayer: Layer.mergeAll(
        Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
        makeUnconfiguredObserveOnlyReasoningLayer(),
        makeControlPlaneSecretVaultLayer({
          controlPlaneUrl: mockCpAndProviders.url,
          getBearerToken: () => "worker-jwt",
        }),
      ),
      controlPlaneUrl: mockCpAndProviders.url,
      getBearerToken: () => "worker-jwt",
      allowLoopbackForLocalTest: true,
    })

    try {
      // 1. K20 + K06: Populated ArgoCD discovery passes tracked agent_execution_id to OpenBao AND returns exact acceptedCount (2, not 3)!
      const popOut = await acts.runConnectorTopologyDiscoveryActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        connectorType: "gitops.argocd",
        executionPlane: "CONTROL_PLANE",
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
        configPayloadJson: JSON.stringify({ server: mockCpAndProviders.url }),
        workflowId: "wf-disc-1",
        runId: "run-1",
      })
      expect(leaseRequests).toHaveLength(1)
      expect(leaseRequests[0]?.["agent_execution_id"]).toBe("exec-disc-1")
      expect(leaseRequests[0]?.["connector_binding_id"]).toBe(
        DEMO_IDS.connectorFjordBankArgo,
      )
      expect(popOut.submittedCount).toBe(3)
      expect(popOut.assertionsIngested).toBe(2) // Actual acceptedCount from Go!
      expect(discoveryTracePhases).toContain(TracePhase.COMPLETE)

      // 2. K06: Genuine empty 200 { items: [] } submits 0 assertions (NEVER 3 fabricated nodes!)
      argoMode = "empty"
      ingestCalls = 0
      const emptyOut = await acts.runConnectorTopologyDiscoveryActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        connectorType: "gitops.argocd",
        executionPlane: "CONTROL_PLANE",
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
        configPayloadJson: JSON.stringify({ server: mockCpAndProviders.url }),
        workflowId: "wf-disc-1",
        runId: "run-2",
      })
      expect(emptyOut.assertionsIngested).toBe(0)
      expect(ingestCalls).toBe(0)

      // 3. K06: ArgoCD 401 fails non-retryably with 0 assertions ingested and marks discovery execution FAILED
      argoMode = "401"
      let err401: unknown
      try {
        await acts.runConnectorTopologyDiscoveryActivity({
          tenantId: DEMO_IDS.tenantFjordBank,
          connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
          connectorType: "gitops.argocd",
          executionPlane: "CONTROL_PLANE",
          secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
          configPayloadJson: JSON.stringify({ server: mockCpAndProviders.url }),
          workflowId: "wf-disc-1",
          runId: "run-3",
        })
      } catch (e) {
        err401 = e
      }
      expect(err401).toBeInstanceOf(ApplicationFailure)
      expect(ensureApplicationFailure(err401).nonRetryable).toBe(true)
      expect(ingestCalls).toBe(0)
      expect(discoveryTracePhases).toContain(TracePhase.ERROR)

      // 4. K20 + K21: Control-plane Kubernetes discovery obtains OpenBao lease WITH agent_execution_id and fails on total 503 outage (0 ingested!)
      k8sAll503 = true
      let err503: unknown
      try {
        await acts.runConnectorTopologyDiscoveryActivity({
          tenantId: DEMO_IDS.tenantFjordBank,
          connectorBindingId: "0193ea40-0000-7000-8000-000000009876",
          connectorType: "cloud.kubernetes",
          executionPlane: "CONTROL_PLANE",
          secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s`,
          configPayloadJson: JSON.stringify({
            cluster_name: "blue",
            api_server_url: mockCpAndProviders.url,
            auth_mode: "kubeconfig_bearer_secret",
            namespaces: ["payments"],
          }),
          workflowId: "wf-disc-k8s",
          runId: "run-k8s-1",
        })
      } catch (e) {
        err503 = e
      }
      expect(err503).toBeInstanceOf(Error)
      expect(ensureApplicationFailure(err503).nonRetryable).toBe(false)
      expect(ingestCalls).toBe(0)
      expect(
        leaseRequests[leaseRequests.length - 1]?.["agent_execution_id"],
      ).toBe("exec-disc-4")
    } finally {
      await mockCpAndProviders.close()
    }
  })

  it("K03: executes distinct add/modify/delete/noChange behaviors with prior-state rollback restoration and registered webhook provisioner", async () => {
    const graphNodes = new Map<
      string,
      {
        sidUri: string
        sidLayer: SidEntityLayer
        subtype: string
        displayName: string
        propertiesJson: string
      }
    >([
      [
        `sid:cfs:${DEMO_IDS.tenantFjordBank}:existing-svc`,
        {
          sidUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:existing-svc`,
          sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
          subtype: "CoreBankingService",
          displayName: "Existing Core Service",
          propertiesJson: JSON.stringify({
            tier: "platinum",
            replicas: 4,
            environment: "production",
          }),
        },
      ],
    ])

    const assertionLog: Array<{
      kind: AssertionKind
      uri: string
      attrs: Record<string, unknown>
    }> = []

    const webhookCalls: Array<{ method: string; body: Record<string, unknown> }> = []
    const webhookSrv = await startLoopbackServer((req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        webhookCalls.push({
          method: req.method ?? "",
          body: JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as Record<
            string,
            unknown
          >,
        })
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ ok: true }))
      })
    })

    const transport = createRouterTransport(({ service }) => {
      service(TopologyService, {
        getNode: (req) => {
          const found = graphNodes.get(req.sidUri)
          if (!found) {
            throw new ConnectError("node not found", Code.NotFound)
          }
          return { node: found }
        },
        ingestAssertions: (req) => {
          for (const a of req.assertions) {
            const attrs = JSON.parse(a.attributesJson || "{}") as Record<
              string,
              unknown
            >
            assertionLog.push({
              kind: a.assertionKind,
              uri: a.subjectUri,
              attrs,
            })
            if (a.assertionKind === AssertionKind.NODE_UPSERT) {
              graphNodes.set(a.subjectUri, {
                sidUri: a.subjectUri,
                sidLayer: a.subjectLayer,
                subtype: a.subjectSubtype,
                displayName: String(attrs["display_name"] ?? ""),
                propertiesJson: a.attributesJson,
              })
            } else if (a.assertionKind === AssertionKind.NODE_RETIRE) {
              graphNodes.delete(a.subjectUri)
            }
          }
          return { acceptedCount: req.assertions.length }
        },
      })
    })

    const acts = createOpenMspTemporalActivities({
      runtimeLayer: Layer.mergeAll(
        Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
        makeUnconfiguredObserveOnlyReasoningLayer(),
        makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true }),
      ),
      controlPlaneUrl: "http://127.0.0.1:8080",
      getBearerToken: () => "tok",
      allowLoopbackForLocalTest: true,
    })

    try {
      const existingUri = `sid:cfs:${DEMO_IDS.tenantFjordBank}:existing-svc`
      const newUri = `sid:cfs:${DEMO_IDS.tenantFjordBank}:new-svc`

      // 1. `add` -> NODE_UPSERT; compensate -> NODE_RETIRE
      assertionLog.length = 0
      const addItem = {
        itemCode: "item-add",
        orderAction: "add",
        blueprintId: "bp-svc",
        targetCfsUri: newUri,
        serviceCharacteristicsJson: JSON.stringify({
          provisioner: "webhook",
          webhook_url: webhookSrv.url,
          environment: "staging",
        }),
      }
      const addOut = await acts.fulfillServiceOrderItemActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: "wi-k03",
        parentWorkflowId: "wf-order-k03",
        childWorkflowId: "wf-order-k03-add",
        item: addItem,
      })
      expect(addOut.provisionerKind).toBe("webhook")
      await acts.compensateServiceOrderItemActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: "wi-k03",
        item: addItem,
        priorSnapshot: addOut.priorSnapshot,
        reason: "rollback add",
      })
      expect(assertionLog.map((a) => a.kind)).toEqual([
        AssertionKind.NODE_UPSERT,
        AssertionKind.NODE_RETIRE,
      ])
      expect(webhookCalls.map((c) => c.method)).toEqual(["POST", "DELETE"])

      // 2. `modify` -> NODE_UPSERT (merged); compensate -> NODE_UPSERT restoring EXACT prior properties (NEVER NODE_RETIRE!)
      assertionLog.length = 0
      const modItem = {
        itemCode: "item-modify",
        orderAction: "modify",
        blueprintId: "bp-svc",
        targetCfsUri: existingUri,
        serviceCharacteristicsJson: JSON.stringify({ replicas: 8 }),
      }
      const modOut = await acts.fulfillServiceOrderItemActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: "wi-k03",
        parentWorkflowId: "wf-order-k03",
        childWorkflowId: "wf-order-k03-mod",
        item: modItem,
      })
      await acts.compensateServiceOrderItemActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: "wi-k03",
        item: modItem,
        priorSnapshot: modOut.priorSnapshot,
        reason: "rollback modify",
      })
      expect(assertionLog.map((a) => a.kind)).toEqual([
        AssertionKind.NODE_UPSERT,
        AssertionKind.NODE_UPSERT,
      ])
      expect(assertionLog[0]?.attrs["replicas"]).toBe(8)
      expect(assertionLog[0]?.attrs["tier"]).toBe("platinum")
      expect(assertionLog[1]?.attrs["replicas"]).toBe(4) // Exact prior state restored!
      expect(graphNodes.has(existingUri)).toBe(true)

      // 3. `delete` -> NODE_RETIRE; compensate -> NODE_UPSERT restoring prior node!
      assertionLog.length = 0
      const delItem = {
        itemCode: "item-delete",
        orderAction: "delete",
        blueprintId: "bp-svc",
        targetCfsUri: existingUri,
        serviceCharacteristicsJson: "{}",
      }
      const delOut = await acts.fulfillServiceOrderItemActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: "wi-k03",
        parentWorkflowId: "wf-order-k03",
        childWorkflowId: "wf-order-k03-del",
        item: delItem,
      })
      expect(graphNodes.has(existingUri)).toBe(false)
      await acts.compensateServiceOrderItemActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: "wi-k03",
        item: delItem,
        priorSnapshot: delOut.priorSnapshot,
        reason: "rollback delete",
      })
      expect(assertionLog.map((a) => a.kind)).toEqual([
        AssertionKind.NODE_RETIRE,
        AssertionKind.NODE_UPSERT,
      ])
      expect(graphNodes.has(existingUri)).toBe(true)

      // 4. `noChange` -> ZERO mutations on fulfill AND ZERO mutations on compensate!
      assertionLog.length = 0
      const noopItem = {
        itemCode: "item-nochange",
        orderAction: "noChange",
        blueprintId: "bp-svc",
        targetCfsUri: existingUri,
        serviceCharacteristicsJson: "{}",
      }
      const noopOut = await acts.fulfillServiceOrderItemActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: "wi-k03",
        parentWorkflowId: "wf-order-k03",
        childWorkflowId: "wf-order-k03-noop",
        item: noopItem,
      })
      expect(noopOut.mutated).toBe(false)
      await acts.compensateServiceOrderItemActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: "wi-k03",
        item: noopItem,
        reason: "rollback noop",
      })
      expect(assertionLog).toEqual([])

      // 5. `modify` on missing node MUST fail closed non-retryably!
      let missingErr: unknown
      try {
        await acts.fulfillServiceOrderItemActivity({
          tenantId: DEMO_IDS.tenantFjordBank,
          workItemId: "wi-k03",
          parentWorkflowId: "wf-order-k03",
          childWorkflowId: "wf-order-k03-missing",
          item: {
            itemCode: "item-missing",
            orderAction: "modify",
            blueprintId: "bp-svc",
            targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:does-not-exist`,
            serviceCharacteristicsJson: "{}",
          },
        })
      } catch (e) {
        missingErr = e
      }
      expect(missingErr).toBeInstanceOf(ApplicationFailure)
      expect(ensureApplicationFailure(missingErr).nonRetryable).toBe(true)
    } finally {
      await webhookSrv.close()
    }
  })

  it("K25-K27: sends operationId & pinnedTarget on escalation step callback and retries HTTP 503 or DELIVERY_FAILED responses", async () => {
    const receivedBodies: Array<Record<string, unknown>> = []
    let mode: "503" | "delivery_failed" | "ok" | "400" = "503"

    const cpSrv = await startLoopbackServer((req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        receivedBodies.push(
          JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<
            string,
            unknown
          >,
        )
        if (mode === "503") {
          res.writeHead(503, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ message: "pager unavailable" }))
          return
        }
        if (mode === "delivery_failed") {
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              status:
                receivedBodies.at(-1)?.exhausted === true
                  ? "EXHAUSTED"
                  : "TRIGGERED",
              delivery_status: "DELIVERY_FAILED",
              current_step: 2,
              current_cycle: 0,
              already_terminal: receivedBodies.at(-1)?.exhausted === true,
            }),
          )
          return
        }
        if (mode === "400") {
          res.writeHead(400, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ message: "bad page_id" }))
          return
        }
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            status: "TRIGGERED",
            operation_id: receivedBodies.at(-1)?.operation_id,
            delivery_status: "DELIVERED",
            current_step: 2,
            current_cycle: 0,
            already_terminal: false,
          }),
        )
      })
    })

    const transport = createRouterTransport(() => {})
    const acts = createOpenMspTemporalActivities({
      runtimeLayer: Layer.mergeAll(
        Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
        makeUnconfiguredObserveOnlyReasoningLayer(),
        makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true }),
      ),
      controlPlaneUrl: cpSrv.url,
      getBearerToken: () => "worker-jwt",
    })

    const stepReq = {
      tenantId: DEMO_IDS.tenantFjordBank,
      pageId: "page-k25",
      stepNumber: 2,
      cycleIndex: 0,
      operationId: "page-k25:c0:s2",
      exhausted: false,
      pinnedPolicyVersion: 4,
      pinnedTarget: { targetKind: "schedule", targetId: "sched-l2" },
    }

    try {
      // 1. HTTP 503 -> retryable error!
      let err503: unknown
      try {
        await acts.advanceOnCallEscalationStepActivity(stepReq)
      } catch (e) {
        err503 = e
      }
      expect(err503).toBeInstanceOf(Error)
      expect(ensureApplicationFailure(err503).nonRetryable).toBe(false)

      // 2. HTTP 200 with delivery_status: "DELIVERY_FAILED" -> retryable error!
      mode = "delivery_failed"
      let errDelivery: unknown
      try {
        await acts.advanceOnCallEscalationStepActivity(stepReq)
      } catch (e) {
        errDelivery = e
      }
      expect(errDelivery).toBeInstanceOf(Error)
      expect(ensureApplicationFailure(errDelivery).nonRetryable).toBe(false)

      // 3. HTTP 200 DELIVERED -> succeeds and sends operation_id + pinned_target + pinned_policy_version!
      mode = "ok"
      const ok = await acts.advanceOnCallEscalationStepActivity(stepReq)
      expect(ok.operationId).toBe("page-k25:c0:s2")
      expect(ok.deliveryStatus).toBe("DELIVERED")
      expect(receivedBodies[2]).toMatchObject({
        tenant_id: DEMO_IDS.tenantFjordBank,
        page_id: "page-k25",
        step_number: 2,
        cycle_index: 0,
        operation_id: "page-k25:c0:s2",
        pinned_policy_version: 4,
        pinned_target: { target_kind: "schedule", target_id: "sched-l2" },
      })

      mode = "delivery_failed"
      await expect(
        acts.advanceOnCallEscalationStepActivity({
          ...stepReq,
          exhausted: true,
          operationId: stepReq.operationId + ":exhausted",
        }),
      ).rejects.toThrow("delivery receipt")

      // 4. HTTP 400 -> non-retryable ApplicationFailure (unwrapped per K08!)
      mode = "400"
      let err400: unknown
      try {
        await acts.advanceOnCallEscalationStepActivity(stepReq)
      } catch (e) {
        err400 = e
      }
      expect(err400).toBeInstanceOf(ApplicationFailure)
      expect(ensureApplicationFailure(err400).nonRetryable).toBe(true)
    } finally {
      await cpSrv.close()
    }
  })
})

it("reads active discovery settings and distinguishes removal from a failed read", async () => {
  const tenantId = DEMO_IDS.tenantFjordBank
  const connectorBindingId = DEMO_IDS.connectorFjordBankArgo
  let enabled = true
  let failure: Code | undefined
  const transport = createRouterTransport(({ service }) => {
    service(ConnectorService, {
      getConnectorBinding: () => {
        if (failure) throw new ConnectError("binding lookup", failure)
        return {
          binding: {
            id: connectorBindingId,
            tenantId,
            enabled,
            connectorType: "gitops.argocd",
            executionPlane: "CONTROL_PLANE",
            configPayloadJson: '{"generation":2}',
          },
        }
      },
    })
  })
  const activities = createOpenMspTemporalActivities({
    runtimeLayer: Layer.mergeAll(
      Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
      makeUnconfiguredObserveOnlyReasoningLayer(),
      makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true }),
    ),
    controlPlaneUrl: "http://127.0.0.1:1",
    getBearerToken: () => "tok",
  })
  const load = () =>
    activities.loadDiscoveryBindingActivity({ tenantId, connectorBindingId })
  await expect(load()).resolves.toMatchObject({
    tenantId,
    connectorBindingId,
    configPayloadJson: '{"generation":2}',
  })
  enabled = false
  await expect(load()).resolves.toBeNull()
  failure = Code.NotFound
  await expect(load()).resolves.toBeNull()
  failure = Code.Unavailable
  await expect(load()).rejects.toThrow()
})
