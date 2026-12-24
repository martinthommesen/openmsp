import { execFileSync } from "node:child_process"
import { X509Certificate } from "node:crypto"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import * as http from "node:http"
import * as http2 from "node:http2"
import type { AddressInfo } from "node:net"
import * as os from "node:os"
import * as path from "node:path"

import { create, toBinary } from "@bufbuild/protobuf"
import { createRouterTransport } from "@connectrpc/connect"
import {
  computeJcsSha256Hex,
  ConnectorHttpTransportConfig,
  makeScopedMemorySecretVaultLayer,
} from "@openmsp/connector-sdk"
import {
  AlarmLifecycleState,
  AutonomyTier,
  ConnectorService,
  DEMO_IDS,
  GetTenantResponseSchema,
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
  HotReloadingInternalTlsTransportManager,
  prometheusAlertmanagerConnector,
  runClosedLoopIncidentTriageWorkflow,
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

const generateTestSpiffeMtlsBundle = (dir: string) => {
  const runSsl = (args: ReadonlyArray<string>) =>
    execFileSync("openssl", [...args], { stdio: "pipe" })

  const caKey = path.join(dir, "ca.key")
  const caCert = path.join(dir, "ca.crt")
  runSsl([
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    caKey,
    "-out",
    caCert,
    "-days",
    "1",
    "-subj",
    "/CN=openmsp-test-ca",
  ])

  const makeLeaf = (name: string, serialHex: string, ext: string) => {
    const keyPath = path.join(dir, `${name}.key`)
    const csrPath = path.join(dir, `${name}.csr`)
    const certPath = path.join(dir, `${name}.crt`)
    const extPath = path.join(dir, `${name}.ext`)
    writeFileSync(extPath, ext, "utf8")
    runSsl([
      "req",
      "-new",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      csrPath,
      "-subj",
      `/CN=${name}`,
    ])
    runSsl([
      "x509",
      "-req",
      "-in",
      csrPath,
      "-CA",
      caCert,
      "-CAkey",
      caKey,
      "-set_serial",
      serialHex,
      "-out",
      certPath,
      "-days",
      "1",
      "-extfile",
      extPath,
    ])
    const certPem = readFileSync(certPath)
    const keyPem = readFileSync(keyPath)
    return {
      certPath,
      keyPath,
      certPem,
      keyPem,
      serialNumber: new X509Certificate(certPem).serialNumber,
    }
  }

  const server = makeLeaf(
    "server",
    "0x1000",
    "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n",
  )
  const clientA = makeLeaf(
    "worker-a",
    "0x1001",
    "subjectAltName=URI:spiffe://openmsp.local/ns/openmsp/sa/openmsp-worker-ts\nextendedKeyUsage=clientAuth\n",
  )
  const clientB = makeLeaf(
    "worker-b",
    "0x2002",
    "subjectAltName=URI:spiffe://openmsp.local/ns/openmsp/sa/openmsp-worker-ts\nextendedKeyUsage=clientAuth\n",
  )

  return {
    caPath: caCert,
    caPem: readFileSync(caCert),
    server,
    clientA,
    clientB,
  }
}

describe("@openmsp/worker-ts Day-1 Connectors, Closed-Loop Triage & D17 mTLS Hot-Reload", () => {
  it("normalizes multi-alert batches, maps Datadog P1 tags to CRITICAL, rejects malformed payloads, and discovers ArgoCD topology via local loopback fixture", async () => {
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
                sid_uri:
                  "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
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
      "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
    )
    expect(promBatch[0]?.sourceConnectorBindingId).toBe(
      DEMO_IDS.connectorFjordBankProm,
    )
    expect(promBatch[0]?.connectorBindingId).toBe("")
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
            sidUri:
              "sid:resource:k8s:bergen-stage:telemetry/deploy/telemetry-buffer",
          },
        },
      ),
    )
    expect(ceAlarm.affectedResourceUri).toBe(
      "sid:resource:k8s:bergen-stage:telemetry/deploy/telemetry-buffer",
    )

    // Controlled local loopback ArgoCD fixture (eliminates 5s non-local DNS timeout flake!)
    const mockArgo = await startLoopbackServer((req, res) => {
      if (req.method === "GET" && req.url === "/api/v1/applications") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: {
                  name: "payments-checkout",
                  namespace: "argocd",
                  labels: { environment: "production" },
                },
                spec: {
                  destination: {
                    name: "fjord-prod",
                    namespace: "payments",
                  },
                },
                status: {
                  sync: { status: "Synced", revision: "7f3d901" },
                  health: { status: "Healthy" },
                  resources: [
                    {
                      kind: "Deployment",
                      namespace: "payments",
                      name: "checkout-api",
                    },
                  ],
                },
              },
            ],
          }),
        )
        return
      }
      res.writeHead(404).end()
    })

    try {
      const topo = await Effect.runPromise(
        Effect.scoped(
          argoCdConnector.discoverTopology!(
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "EDGE_MTLS",
              secretRefUri: "edge-secret://argocd-prod-mesh",
            },
            { server: mockArgo.url, cluster_name: "fjord-prod" },
          ).pipe(
            Effect.provide(
              Layer.mergeAll(
                makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true }),
                Layer.succeed(ConnectorHttpTransportConfig, {
                  allowLoopbackForLocalTest: true,
                }),
              ),
            ),
          ),
        ),
      )
      expect(topo).toHaveLength(3)
      expect(topo[0]?.subjectUri).toBe(
        "sid:rfs:argocd:fjord-prod:payments/payments-checkout",
      )
      expect(topo[1]?.subjectUri).toBe(
        "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
      )
      expect(topo[2]?.objectTenantId).toBe(DEMO_IDS.tenantFjordBank)
    } finally {
      await mockArgo.close()
    }
  })

  it("enforces tainted-by-default webhook safety, Four-Eyes Quorum pause, verified CONTROL_PLANE remediation, and K18 real edgeTaskId receipt on EDGE_MTLS", async () => {
    let observedTaintedFlag: boolean | undefined
    const consumedTokens = new Set<string>()
    const mockAprId = DEMO_IDS.approvalApr501
    const mockJti = "0193ea40-1111-7000-8000-000000009911"
    let currentArgoRev = "a81f2c9"
    let edgeEnqueueCount = 0

    const mockUpstream = await startLoopbackServer((req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        if (
          req.method === "GET" &&
          req.url === "/api/v1/applications/payments-checkout"
        ) {
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              status: {
                sync: { status: "Synced", revision: currentArgoRev },
                health: { status: "Healthy" },
              },
            }),
          )
          return
        }
        if (
          req.method === "POST" &&
          req.url === "/api/v1/applications/payments-checkout/sync"
        ) {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
            revision?: string
          }
          currentArgoRev = body.revision ?? currentArgoRev
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              status: {
                sync: { status: "Synced", revision: currentArgoRev },
                health: { status: "Healthy" },
              },
            }),
          )
          return
        }
        if (req.method === "POST" && req.url === "/internal/v1/edge/enqueue") {
          edgeEnqueueCount += 1
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              edge_task_id: `edge-task-receipt-${edgeEnqueueCount}`,
            }),
          )
          return
        }
        res.writeHead(404).end()
      })
    })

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
              configPayloadJson: JSON.stringify({ server: mockUpstream.url }),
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

    const loopbackLayer = Layer.succeed(ConnectorHttpTransportConfig, {
      allowLoopbackForLocalTest: true,
    })

    try {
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
                  sid_uri:
                    "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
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
              loopbackLayer,
            ),
          ),
        ),
      )
      expect(observedTaintedFlag).toBe(true)
      expect(tier1Result.status).toBe("PAUSED_FOR_HUMAN_QUORUM")

      // Case B: Tier 3 Autonomous CONTROL_PLANE -> Consumes single-use JTI, verifies convergence, auto-remediates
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
              loopbackLayer,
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

      // Case C (`K18`): EDGE_MTLS binding -> Actually enqueues via `/internal/v1/edge/enqueue` and returns real edgeTaskId!
      const edgeResult = await Effect.runPromise(
        runClosedLoopIncidentTriageWorkflow({
          alarmRequest: { ...alarmReq, tenantId: DEMO_IDS.tenantBergenEnergy },
          connectorBindingId: DEMO_IDS.connectorBergenEdgeArgo,
          secretRefUri: "edge-secret://argocd-edge-local",
          taintedUntrustedInput: false,
          controlPlaneUrl: mockUpstream.url,
          getBearerToken: () => "worker-jwt-k18",
        }).pipe(
          Effect.provide(
            Layer.mergeAll(
              makeMockRpcLayer(PolicyOutcome.ALLOW_AUTO, "EDGE_MTLS"),
              DeterministicSreReasoningLayer,
              makeScopedMemorySecretVaultLayer({
                "edge-secret://argocd-edge-local": { token: "be-tok" },
              }),
              loopbackLayer,
            ),
          ),
        ),
      )
      expect(edgeResult.status).toBe("DISPATCHED_TO_EDGE")
      expect(edgeEnqueueCount).toBe(1)
      if (edgeResult.status === "DISPATCHED_TO_EDGE") {
        expect(edgeResult.edgeZone).toBe("no-oslo-edge-1")
        expect(edgeResult.edgeTaskId).toBe("edge-task-receipt-1")
      }

      // Case D (`K18` fail-closed): EDGE_MTLS WITHOUT controlPlaneUrl or enqueueEdgeTask MUST fail closed (never fabricate receipt!)
      const unbackedEdge = await Effect.runPromise(
        Effect.either(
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
                loopbackLayer,
              ),
            ),
          ),
        ),
      )
      expect(Either.isLeft(unbackedEdge)).toBe(true)
    } finally {
      await mockUpstream.close()
    }
  })

  it("hot-reloads rotated SPIFFE mTLS certificates on ConnectRPC HTTP/2 transport and internal fetch without restart (D17)", async () => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "openmsp-d17-mtls-"))
    const bundle = generateTestSpiffeMtlsBundle(tmpDir)

    const liveCertFile = path.join(tmpDir, "tls.crt")
    const liveKeyFile = path.join(tmpDir, "tls.key")
    writeFileSync(liveCertFile, bundle.clientA.certPem)
    writeFileSync(liveKeyFile, bundle.clientA.keyPem)

    const observedRpcSerials: Array<string> = []
    const observedFetchSerials: Array<string> = []

    const h2Server = http2.createSecureServer(
      {
        key: bundle.server.keyPem,
        cert: bundle.server.certPem,
        ca: bundle.caPem,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
        allowHTTP1: true,
      },
      (req, res) => {
        const tlsSocket = req.socket as unknown as {
          getPeerCertificate?: () => { serialNumber?: string }
        }
        const peerSerial = tlsSocket.getPeerCertificate?.().serialNumber ?? ""
        const chunks: Array<Buffer> = []
        req.on("data", (c: Buffer) => chunks.push(c))
        req.on("end", () => {
          if (req.url === "/openmsp.v1.PartyService/GetTenant") {
            observedRpcSerials.push(peerSerial)
            const encoded = toBinary(
              GetTenantResponseSchema,
              create(GetTenantResponseSchema, {
                tenant: {
                  id: DEMO_IDS.tenantFjordBank,
                  displayName: `peer:${peerSerial}`,
                },
              }),
            )
            res.writeHead(200, { "content-type": "application/proto" })
            res.end(Buffer.from(encoded))
            return
          }
          if (req.url === "/internal/v1/probe") {
            observedFetchSerials.push(peerSerial)
            res.writeHead(200, { "content-type": "application/json" })
            res.end(JSON.stringify({ peerSerial }))
            return
          }
          res.writeHead(404).end()
        })
      },
    )

    await new Promise<void>((resolve, reject) => {
      h2Server.once("error", reject)
      h2Server.listen(0, "127.0.0.1", () => resolve())
    })
    const addr = h2Server.address() as AddressInfo
    const baseUrl = `https://127.0.0.1:${addr.port}`

    let reloadEvents = 0
    let reloadErrors = 0
    const manager = new HotReloadingInternalTlsTransportManager({
      baseUrl,
      httpVersion: "2",
      tlsFiles: {
        certFile: liveCertFile,
        keyFile: liveKeyFile,
        caFile: bundle.caPath,
        servername: "localhost",
      },
      reloadIntervalMs: 50,
      drainGraceMs: 25,
      onReload: () => {
        reloadEvents += 1
      },
      onReloadError: () => {
        reloadErrors += 1
      },
    })

    try {
      expect(manager.getSnapshot().generation).toBe(1)
      expect(manager.getSnapshot().serialNumber).toBe(bundle.clientA.serialNumber)
      expect(manager.getSnapshot().httpVersion).toBe("2")

      // 1. Initial requests over HTTP/2 ConnectRPC AND HTTPS fetch use Client Cert A
      const respA = await manager.clients.party.getTenant({
        tenantId: DEMO_IDS.tenantFjordBank,
      })
      expect(respA.tenant?.displayName).toBe(`peer:${bundle.clientA.serialNumber}`)

      const fetchA = await manager.fetch(`${baseUrl}/internal/v1/probe`)
      expect(fetchA.status).toBe(200)
      expect(((await fetchA.json()) as { peerSerial: string }).peerSerial).toBe(
        bundle.clientA.serialNumber,
      )

      // 2. Partial cert/key rotation skew (Cert B with Key A) MUST NOT swap or crash!
      writeFileSync(liveCertFile, bundle.clientB.certPem)
      expect(manager.reloadIfNeeded({ forceHashCheck: true })).toBe(false)
      expect(reloadErrors).toBeGreaterThanOrEqual(1)
      expect(manager.getSnapshot().generation).toBe(1)
      expect(manager.getSnapshot().serialNumber).toBe(bundle.clientA.serialNumber)

      // 3. Complete atomic rotation (write matching Key B) -> automatic hot-reload swaps HTTP/2 transport!
      manager.startWatching()
      writeFileSync(liveKeyFile, bundle.clientB.keyPem)

      await new Promise<void>((resolve, reject) => {
        const deadline = Date.now() + 3_000
        const check = () => {
          if (manager.getSnapshot().generation >= 2) {
            resolve()
            return
          }
          if (Date.now() > deadline) {
            reject(new Error("Timed out waiting for D17 SPIFFE mTLS hot-reload"))
            return
          }
          setTimeout(check, 25)
        }
        check()
      })

      expect(reloadEvents).toBeGreaterThanOrEqual(1)
      expect(manager.getSnapshot().serialNumber).toBe(bundle.clientB.serialNumber)

      // 4. Subsequent calls on the EXACT SAME client proxy & fetch MUST present Client Cert B!
      const respB = await manager.clients.party.getTenant({
        tenantId: DEMO_IDS.tenantFjordBank,
      })
      expect(respB.tenant?.displayName).toBe(`peer:${bundle.clientB.serialNumber}`)

      const fetchB = await manager.fetch(`${baseUrl}/internal/v1/probe`)
      expect(fetchB.status).toBe(200)
      expect(((await fetchB.json()) as { peerSerial: string }).peerSerial).toBe(
        bundle.clientB.serialNumber,
      )

      expect(observedRpcSerials).toEqual([
        bundle.clientA.serialNumber,
        bundle.clientB.serialNumber,
      ])
      expect(observedFetchSerials).toEqual([
        bundle.clientA.serialNumber,
        bundle.clientB.serialNumber,
      ])
    } finally {
      manager.close()
      await new Promise<void>((resolve) => {
        h2Server.close(() => resolve())
      })
      rmSync(tmpDir, { recursive: true, force: true })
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
