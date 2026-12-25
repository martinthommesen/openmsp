import { execFileSync } from "node:child_process"
import { mkdir, mkdtemp, rm, utimes, writeFile } from "node:fs/promises"
import * as http from "node:http"
import * as http2 from "node:http2"
import { tmpdir } from "node:os"
import * as path from "node:path"

import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { connectNodeAdapter } from "@connectrpc/connect-node"
import {
  argoCdRollbackTool,
  canonicalizeJcs,
  defineMcpTool,
  makeCompositeEdgeSecretVaultLayer,
  makeEd25519CapabilityVerifierLayer,
  mintDualHmacEd25519CapabilityToken,
} from "@openmsp/connector-sdk"
import {
  AssertionKind,
  DEMO_IDS,
  EdgeGatewayService,
  type EdgeTaskEnvelope,
  EdgeTaskResultStatus,
  FreshnessPolicy,
  SidEntityLayer,
} from "@openmsp/rpc-contracts"
import { Duration, Effect, Layer, Schema } from "effect"
import { describe, expect, it } from "vitest"

import {
  extractSpiffeIdentityFromCertPem,
  fetchEdgeGatewayEd25519PublicKey,
  HotReloadingSpiffeRpcManager,
  pollAndExecuteSingleEdgeTask,
  streamEdgeAssertionsToGateway,
} from "../src/index.js"

const generateSpiffePki = async (
  dir: string,
  tenantId: string,
  edgeZone: string,
): Promise<{
  readonly caCertPath: string
  readonly serverCertPath: string
  readonly serverKeyPath: string
  readonly clientCertPath: string
  readonly clientKeyPath: string
}> => {
  const caKeyPath = path.join(dir, "ca.key")
  const caCertPath = path.join(dir, "ca.crt")
  const serverKeyPath = path.join(dir, "server.key")
  const serverCsrPath = path.join(dir, "server.csr")
  const serverCertPath = path.join(dir, "server.crt")
  const serverExtPath = path.join(dir, "server.ext")
  const clientKeyPath = path.join(dir, "client.key")
  const clientCsrPath = path.join(dir, "client.csr")
  const clientCertPath = path.join(dir, "client.crt")
  const clientExtPath = path.join(dir, "client.ext")

  execFileSync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-days",
    "2",
    "-nodes",
    "-keyout",
    caKeyPath,
    "-out",
    caCertPath,
    "-subj",
    "/CN=OpenMSP SPIFFE Root CA",
  ])

  await writeFile(
    serverExtPath,
    [
      "basicConstraints=CA:FALSE",
      "keyUsage=digitalSignature,keyEncipherment",
      "extendedKeyUsage=serverAuth",
      "subjectAltName=IP:127.0.0.1,DNS:localhost",
    ].join("\n"),
  )
  execFileSync("openssl", [
    "req",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    serverKeyPath,
    "-out",
    serverCsrPath,
    "-subj",
    "/CN=openmsp-edge-gateway",
  ])
  execFileSync("openssl", [
    "x509",
    "-req",
    "-in",
    serverCsrPath,
    "-CA",
    caCertPath,
    "-CAkey",
    caKeyPath,
    "-CAcreateserial",
    "-out",
    serverCertPath,
    "-days",
    "2",
    "-extfile",
    serverExtPath,
  ])

  await mintClientSvid(
    caCertPath,
    caKeyPath,
    clientKeyPath,
    clientCsrPath,
    clientCertPath,
    clientExtPath,
    tenantId,
    edgeZone,
  )

  return {
    caCertPath,
    serverCertPath,
    serverKeyPath,
    clientCertPath,
    clientKeyPath,
  }
}

const mintClientSvid = async (
  caCertPath: string,
  caKeyPath: string,
  clientKeyPath: string,
  clientCsrPath: string,
  clientCertPath: string,
  clientExtPath: string,
  tenantId: string,
  edgeZone: string,
) => {
  await writeFile(
    clientExtPath,
    [
      "basicConstraints=CA:FALSE",
      "keyUsage=digitalSignature",
      "extendedKeyUsage=clientAuth",
      `subjectAltName=URI:spiffe://openmsp.local/tenant/${tenantId}/edge/${edgeZone}`,
    ].join("\n"),
  )
  execFileSync("openssl", [
    "req",
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:prime256v1",
    "-nodes",
    "-keyout",
    clientKeyPath,
    "-out",
    clientCsrPath,
    "-subj",
    `/CN=edge-${edgeZone}`,
  ])
  execFileSync("openssl", [
    "x509",
    "-req",
    "-in",
    clientCsrPath,
    "-CA",
    caCertPath,
    "-CAkey",
    caKeyPath,
    "-CAcreateserial",
    "-out",
    clientCertPath,
    "-days",
    "2",
    "-extfile",
    clientExtPath,
  ])
}

describe("@openmsp/edge-worker Zero-Trust SPIFFE mTLS 1.3, Ed25519 Verification & Heartbeat Cancellation", () => {
  it("authenticates over HTTP/2 SPIFFE mTLS 1.3, hot-reloads rotated X.509 SVIDs, verifies Ed25519 capabilities locally, interrupts cancelled tasks, and streams chunked assertions", async () => {
    const tempDir = await mkdtemp(path.join(tmpdir(), "openmsp-edge-worker-test-"))
    const pkiDir = path.join(tempDir, "pki")
    const secretsDir = path.join(tempDir, "projected-secrets")
    await mkdir(pkiDir, { recursive: true })
    await mkdir(path.join(secretsDir, "argocd-edge"), { recursive: true })
    await writeFile(path.join(secretsDir, "argocd-edge", "token"), "edge-vpc-argo-token")

    const pki = await generateSpiffePki(
      pkiDir,
      DEMO_IDS.tenantFjordBank,
      "no-oslo-edge-1",
    )

    // Mock customer-VPC ArgoCD server (reachable only inside customer VPC!)
    let argoRev = "a81f2c9"
    const checkout = () => ({
      metadata: { name: "payments-checkout", namespace: "argocd" },
      spec: {
        destination: { name: "no-oslo-edge-1", namespace: "payments" },
      },
      status: {
        sync: { status: "Synced", revision: argoRev },
        health: { status: "Healthy" },
        resources: [
          { kind: "Deployment", namespace: "payments", name: "checkout-api" },
        ],
      },
    })
    const vpcArgo = http.createServer((req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        if (req.method === "GET" && req.url === "/api/v1/applications") {
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              items: [
                checkout(),
              ],
            }),
          )
          return
        }
        if (
          req.method === "GET" &&
          req.url === "/api/v1/applications/payments-checkout"
        ) {
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(JSON.stringify(checkout()))
          return
        }
        if (
          req.method === "POST" &&
          req.url === "/api/v1/applications/payments-checkout/sync"
        ) {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
            revision?: string
          }
          argoRev = body.revision ?? argoRev
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(JSON.stringify(checkout()))
          return
        }
        res.writeHead(404).end()
      })
    })
    await new Promise<void>((resolve) => vpcArgo.listen(0, "127.0.0.1", () => resolve()))
    const argoPort = (vpcArgo.address() as { port: number }).port

    const cpMasterSecret = "control-plane-capability-master-secret-32b"
    const argoInput = {
      application: "payments-checkout",
      target_sid_uri: "sid:resource:k8s:no-oslo-edge-1:payments/deploy/checkout-api",
      target_revision: "7f3d901",
      expected_current_revision: "a81f2c9",
      endpoint_url: `http://127.0.0.1:${argoPort}`,
    }
    const validMint = mintDualHmacEd25519CapabilityToken(cpMasterSecret, {
      tenantId: DEMO_IDS.tenantFjordBank,
      mcpToolName: argoCdRollbackTool.name,
      canonicalInputJson: canonicalizeJcs(argoInput),
    })

    const queuedTasks: Array<Partial<EdgeTaskEnvelope>> = []
    const completedResults: Array<{
      status: EdgeTaskResultStatus
      output: string
      error: string
    }> = []
    let heartbeatCount = 0
    let shouldCancelOnHeartbeat = false
    let streamedAssertionsCount = 0
    let streamedChunksCount = 0

    const connectHandler = connectNodeAdapter({
      routes: (router) => {
        router.service(EdgeGatewayService, {
          pollEdgeTask: () => {
            const next = queuedTasks.shift()
            if (!next) {
              return { hasTask: false }
            }
            return {
              hasTask: true,
              task: next as EdgeTaskEnvelope,
            }
          },
          heartbeatEdgeTask: () => {
            heartbeatCount += 1
            return {
              cancelRequested: shouldCancelOnHeartbeat && heartbeatCount >= 2,
              leasedUntil: timestampFromMs(Date.now() + 60_000),
            }
          },
          completeEdgeTask: (req) => {
            completedResults.push({
              status: req.status,
              output: req.outputSummaryJson,
              error: req.errorMessage,
            })
            return {}
          },
          streamEdgeAssertions: async (reqs) => {
            let lastChunk = -1
            for await (const frame of reqs) {
              if (frame.idempotencyKey.includes("test-run")) {
                expect(frame.connectorBindingVersion).toBe(4n)
                expect(frame.idempotencyKey).toMatch(new RegExp(`test-run-${frame.chunkIndex}$`))
              } else {
                expect(frame.connectorBindingVersion).toBe(1n)
              }
              streamedChunksCount += 1
              streamedAssertionsCount += frame.assertions.length
              lastChunk = frame.chunkIndex
            }
            return {
              totalAccepted: streamedAssertionsCount,
              lastAckedChunkIndex: lastChunk,
              latestJetstreamSeq: BigInt(streamedChunksCount),
            }
          },
        })
      },
    })
    const fsSync = await import("node:fs")
    const h2Sessions = new Set<http2.ServerHttp2Session>()
    const h2Server = http2.createSecureServer(
      {
        key: fsSync.readFileSync(pki.serverKeyPath),
        cert: fsSync.readFileSync(pki.serverCertPath),
        ca: fsSync.readFileSync(pki.caCertPath),
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
        allowHTTP1: true,
      },
      (req, res) => {
        if (req.url === "/readyz") {
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              status: "ready",
              capability_ed25519_public_key: validMint.ed25519PublicKeyBase64Url,
            }),
          )
          return
        }
        connectHandler(req, res)
      },
    )
    h2Server.on("session", (sess) => {
      h2Sessions.add(sess)
      sess.on("close", () => h2Sessions.delete(sess))
    })
    await new Promise<void>((resolve) => h2Server.listen(0, "127.0.0.1", () => resolve()))
    const h2Port = (h2Server.address() as { port: number }).port
    const gatewayUrl = `https://127.0.0.1:${h2Port}`

    try {
      const spiffeMgr = new HotReloadingSpiffeRpcManager(gatewayUrl, {
        certFile: pki.clientCertPath,
        keyFile: pki.clientKeyPath,
        caFile: pki.caCertPath,
      })

      const loaded1 = spiffeMgr.reloadIfNeeded()
      expect(loaded1.identity.tenantId).toBe(DEMO_IDS.tenantFjordBank)
      expect(loaded1.identity.edgeZone).toBe("no-oslo-edge-1")

      // Bootstrap Ed25519 public key over SPIFFE mTLS 1.3 /readyz
      const advertisedPubKey = await fetchEdgeGatewayEd25519PublicKey(
        gatewayUrl,
        loaded1.mtls,
      )
      expect(advertisedPubKey).toBe(validMint.ed25519PublicKeyBase64Url)

      const edgeLayer = Layer.mergeAll(
        loaded1.rpcLayer,
        makeEd25519CapabilityVerifierLayer(advertisedPubKey),
        makeCompositeEdgeSecretVaultLayer({ mountRootDir: secretsDir }),
      )

      // 1. Valid Ed25519 capability + local projected secret + live ArgoCD rollback -> SUCCEEDED!
      queuedTasks.push({
        expireExecutionAt: timestampFromMs(Date.now() + 300_000),
        connectorBindingVersion: 1n,
        aeadSealedTaskToken: new Uint8Array([1, 2, 3, 4]),
        idempotencyKey: "edge-task-1",
        actionCapabilityToken: validMint.token.pipe((r) => {
          // Unwrap Redacted for wire serialization in mock queue
          return String((r as unknown)) !== "[redacted]" ? "" : ""
        }),
      })
      // Set raw capability token string cleanly:
      const { Redacted } = await import("effect")
      queuedTasks[0] = {
        expireExecutionAt: timestampFromMs(Date.now() + 300_000),
        connectorBindingVersion: 1n,
        aeadSealedTaskToken: new Uint8Array([1, 2, 3, 4]),
        idempotencyKey: "edge-task-1",
        actionCapabilityToken: Redacted.value(validMint.token),
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: argoCdRollbackTool.name,
        secretRefUri: "edge-secret://argocd-edge",
        toolInputJson: JSON.stringify(argoInput),
        expectedTargetPreconditionRevision: "a81f2c9",
      }

      const out1 = await Effect.runPromise(
        pollAndExecuteSingleEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-test-1",
          allowLoopbackForLocalTest: true,
          convergence: { maxAttempts: 2, pollIntervalMs: 10 },
        }).pipe(Effect.provide(edgeLayer)),
      )
      expect(out1.kind).toBe("executed")
      if (out1.kind === "executed") {
        expect(out1.outcome.status).toBe(EdgeTaskResultStatus.SUCCEEDED)
        expect(JSON.parse(out1.outcome.outputSummaryJson).outcome).toBe("CONVERGED")
      }
      expect(argoRev).toBe("7f3d901")
      expect(completedResults[0]?.status).toBe(EdgeTaskResultStatus.SUCCEEDED)

      // 2. Stale precondition task (cluster moved to 7f3d901, task expects a81f2c9) -> PRECONDITION_FAILED_STALE!
      const staleMint = mintDualHmacEd25519CapabilityToken(cpMasterSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: argoCdRollbackTool.name,
        canonicalInputJson: canonicalizeJcs(argoInput),
      })
      queuedTasks.push({
        expireExecutionAt: timestampFromMs(Date.now() + 300_000),
        connectorBindingVersion: 1n,
        aeadSealedTaskToken: new Uint8Array([5, 6, 7]),
        idempotencyKey: "edge-task-stale",
        actionCapabilityToken: Redacted.value(staleMint.token),
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: argoCdRollbackTool.name,
        secretRefUri: "edge-secret://argocd-edge",
        toolInputJson: JSON.stringify(argoInput),
        expectedTargetPreconditionRevision: "a81f2c9",
      })

      const outStale = await Effect.runPromise(
        pollAndExecuteSingleEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-test-1",
          allowLoopbackForLocalTest: true,
        }).pipe(Effect.provide(edgeLayer)),
      )
      expect(outStale.kind).toBe("executed")
      if (outStale.kind === "executed") {
        expect(outStale.outcome.status).toBe(EdgeTaskResultStatus.PRECONDITION_FAILED_STALE)
      }

      // 3. Long-running tool + HeartbeatEdgeTask cancelRequested === true -> Fiber.interrupt -> CANCELLED!
      const slowDiagTool = defineMcpTool({
        name: "edge.slowDiagnostics",
        description: "Long-running diagnostic scan",
        mutationClass: "read_only",
        inputSchema: Schema.Struct({ target_sid_uri: Schema.String }),
        outputSchema: Schema.Struct({ done: Schema.Boolean }),
        resolveTargetUris: (i) => [i.target_sid_uri],
        execute: () =>
          Effect.sleep(Duration.seconds(15)).pipe(Effect.as({ done: true })),
      })

      heartbeatCount = 0
      shouldCancelOnHeartbeat = true
      queuedTasks.push({
        expireExecutionAt: timestampFromMs(Date.now() + 300_000),
        connectorBindingVersion: 1n,
        aeadSealedTaskToken: new Uint8Array([9, 9, 9]),
        idempotencyKey: "edge-task-cancel",
        actionCapabilityToken: "",
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: slowDiagTool.name,
        secretRefUri: "",
        toolInputJson: JSON.stringify({
          target_sid_uri: "sid:resource:k8s:node/oslo-worker-1",
        }),
        expectedTargetPreconditionRevision: "",
      })

      const cancelStart = Date.now()
      const outCancel = await Effect.runPromise(
        pollAndExecuteSingleEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-test-1",
          heartbeatIntervalMs: 30,
          toolRegistry: new Map([[slowDiagTool.name, slowDiagTool]]),
        }).pipe(Effect.provide(edgeLayer)),
      )
      const cancelElapsedMs = Date.now() - cancelStart
      expect(outCancel.kind).toBe("executed")
      if (outCancel.kind === "executed") {
        expect(outCancel.outcome.status).toBe(EdgeTaskResultStatus.CANCELLED)
      }
      expect(cancelElapsedMs).toBeLessThan(2000)
      shouldCancelOnHeartbeat = false

      // 4. HTTP/2 Client-Streaming StreamEdgeAssertions (600 assertions -> 3 chunks of 250/250/100)
      const sampleAssertions = Array.from({ length: 600 }, (_, i) => ({
        assertionKind: AssertionKind.NODE_UPSERT,
        subjectLayer: SidEntityLayer.RESOURCE,
        subjectUri: `sid:resource:k8s:${DEMO_IDS.tenantFjordBank}:pod/app-${i}`,
        subjectSubtype: "KubernetesPod",
        attributesJson: "{}",
        freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
        ttlSeconds: 300,
        confidence: 1.0,
      }))
      const streamRes = await Effect.runPromise(
        streamEdgeAssertionsToGateway({
          connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
          connectorBindingVersion: 4n,
          discoveryKey: "test-run",
          assertions: sampleAssertions,
          maxChunkSize: 250,
        }).pipe(Effect.provide(loaded1.rpcLayer)),
      )
      expect(streamRes.totalAccepted).toBe(600)
      expect(streamRes.lastAckedChunkIndex).toBe(2)
      expect(streamedChunksCount).toBe(3)

      // 5. Hot-reload SVID rotation on disk (`no-oslo-edge-1` -> `no-oslo-edge-2`)
      await mintClientSvid(
        pki.caCertPath,
        path.join(pkiDir, "ca.key"),
        pki.clientKeyPath,
        path.join(pkiDir, "client.csr"),
        pki.clientCertPath,
        path.join(pkiDir, "client.ext"),
        DEMO_IDS.tenantFjordBank,
        "no-oslo-edge-2",
      )
      const future = new Date(Date.now() + 5000)
      await utimes(pki.clientCertPath, future, future)

      const loaded2 = spiffeMgr.reloadIfNeeded()
      expect(loaded2.identity.edgeZone).toBe("no-oslo-edge-2")
      expect(
        extractSpiffeIdentityFromCertPem(fsSync.readFileSync(pki.clientCertPath)).edgeZone,
      ).toBe("no-oslo-edge-2")

      // 6. Built-in `openmsp.discoverTopology` Edge task streams in-VPC ArgoCD assertions!
      streamedAssertionsCount = 0
      streamedChunksCount = 0
      queuedTasks.push({
        expireExecutionAt: timestampFromMs(Date.now() + 300_000),
        connectorBindingVersion: 1n,
        aeadSealedTaskToken: new Uint8Array([10, 11, 12]),
        idempotencyKey: "edge-discover-topology-1",
        actionCapabilityToken: "",
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: "openmsp.discoverTopology",
        secretRefUri: "edge-secret://argocd-edge",
        toolInputJson: JSON.stringify({
          connector_type: "gitops.argocd",
          config_payload_json: JSON.stringify({
            server: `http://127.0.0.1:${argoPort}`,
          }),
        }),
        expectedTargetPreconditionRevision: "",
      })
      const outDisc = await Effect.runPromise(
        pollAndExecuteSingleEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-test-1",
          allowLoopbackForLocalTest: true,
        }).pipe(Effect.provide(edgeLayer)),
      )
      expect(outDisc.kind).toBe("executed")
      if (outDisc.kind === "executed") {
        expect(outDisc.outcome.status).toBe(EdgeTaskResultStatus.SUCCEEDED)
      }
      expect(streamedAssertionsCount).toBeGreaterThanOrEqual(3)

      // 7. Re-polled duplicate idempotencyKey hits local completion cache without re-executing!
      let duplicateToolExecuted = false
      const onceTool = defineMcpTool({
        name: "edge.executeOnce",
        description: "Must only execute once per idempotencyKey",
        mutationClass: "read_only",
        inputSchema: Schema.Struct({ target_sid_uri: Schema.String }),
        outputSchema: Schema.Struct({ count: Schema.Number }),
        resolveTargetUris: (i) => [i.target_sid_uri],
        execute: () =>
          Effect.sync(() => {
            duplicateToolExecuted = true
            return { count: 1 }
          }),
      })
      const dupTask = {
        expireExecutionAt: timestampFromMs(Date.now() + 300_000),
        connectorBindingVersion: 1n,
        aeadSealedTaskToken: new Uint8Array([42, 42]),
        idempotencyKey: "edge-dedup-once-key",
        actionCapabilityToken: "",
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: onceTool.name,
        secretRefUri: "",
        toolInputJson: JSON.stringify({
          target_sid_uri: "sid:resource:k8s:node/oslo-worker-1",
        }),
        expectedTargetPreconditionRevision: "",
      }
      queuedTasks.push(dupTask)
      await Effect.runPromise(
        pollAndExecuteSingleEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-test-1",
          toolRegistry: new Map([[onceTool.name, onceTool]]),
        }).pipe(Effect.provide(edgeLayer)),
      )
      expect(duplicateToolExecuted).toBe(true)

      duplicateToolExecuted = false
      queuedTasks.push(dupTask)
      const cachedReplay = await Effect.runPromise(
        pollAndExecuteSingleEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-test-1",
          toolRegistry: new Map([[onceTool.name, onceTool]]),
        }).pipe(Effect.provide(edgeLayer)),
      )
      expect(cachedReplay.kind).toBe("executed")
      if (cachedReplay.kind === "executed") {
        expect(cachedReplay.outcome.status).toBe(EdgeTaskResultStatus.SUCCEEDED)
      }
      expect(duplicateToolExecuted).toBe(false)

      // 8. Fail-closed when OPENMSP_CAPABILITY_ED25519_PUBLIC_KEY is unset outside k3d-dev!
      const { resolvePinnedOrTofuEd25519VerifierInput, parseStdioAllowlistFromJson } =
        await import("../src/index.js")
      const { Either } = await import("effect")
      const prodTofuBlocked = await Effect.runPromise(
        Effect.either(
          resolvePinnedOrTofuEd25519VerifierInput({
            pinnedPubKeyEnv: undefined,
            pinnedPubKeyRingEnv: undefined,
            profileEnv: "production-ha",
            allowTofuEnv: undefined,
            edgeGatewayUrl: gatewayUrl,
            mtls: loaded1.mtls,
          }),
        ),
      )
      expect(Either.isLeft(prodTofuBlocked)).toBe(true)

      expect(() =>
        parseStdioAllowlistFromJson(
          JSON.stringify({ bad: { command: "relative-bin", args: [] } }),
        ),
      ).toThrow(/absolute filesystem path/)

      // 9. Multi-URI SAN X.509 certificate is rejected per SPIFFE §4.1!
      const multiSanExt = path.join(pkiDir, "multi.ext")
      const multiSanCert = path.join(pkiDir, "multi.crt")
      await writeFile(
        multiSanExt,
        [
          "basicConstraints=CA:FALSE",
          "keyUsage=digitalSignature",
          "extendedKeyUsage=clientAuth",
          `subjectAltName=URI:spiffe://openmsp.local/tenant/${DEMO_IDS.tenantFjordBank}/edge/z1,URI:spiffe://openmsp.local/tenant/${DEMO_IDS.tenantOsloLogistics}/edge/z2`,
        ].join("\n"),
      )
      execFileSync("openssl", [
        "x509",
        "-req",
        "-in",
        path.join(pkiDir, "client.csr"),
        "-CA",
        pki.caCertPath,
        "-CAkey",
        path.join(pkiDir, "ca.key"),
        "-CAcreateserial",
        "-out",
        multiSanCert,
        "-days",
        "2",
        "-extfile",
        multiSanExt,
      ])
      expect(() =>
        extractSpiffeIdentityFromCertPem(fsSync.readFileSync(multiSanCert)),
      ).toThrow(/exactly one URI SAN/)

      spiffeMgr.close()
    } finally {
      for (const sess of h2Sessions) {
        sess.destroy()
      }
      await new Promise<void>((resolve) => h2Server.close(() => resolve()))
      await new Promise<void>((resolve) => vpcArgo.close(() => resolve()))
      await rm(tempDir, { recursive: true, force: true })
    }
  })

  it("enforces K14: full 36-char UUID edge IDs, discriminated idle/error poll results, bounded RPC timeouts, and /readyz 503 degradation on poll or completion ack failures", async () => {
    const { Code, ConnectError, createRouterTransport } = await import("@connectrpc/connect")
    const { makeClientsFromTransport, OpenMspRpc } = await import("@openmsp/rpc-contracts")
    const { makeScopedMemorySecretVaultLayer } = await import("@openmsp/connector-sdk")
    const {
      acquireEdgeHealthServer,
      EdgeReadinessTracker,
      generateDefaultEdgeWorkerId,
    } = await import("../src/index.js")

    // 1. 12 burst default edge worker IDs MUST be 12 distinct full 36-char UUIDs (`edge-<uuid>`)
    const burstIds = Array.from({ length: 12 }, () => generateDefaultEdgeWorkerId())
    expect(new Set(burstIds).size).toBe(12)
    for (const id of burstIds) {
      expect(id).toMatch(
        /^edge-[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
      )
    }

    // 2. Discriminated idle vs error poll results, bounded RPC timeout, and /readyz 503 degradation
    let pollMode: "idle" | "fail" | "hang" | "task" = "idle"
    let completeShouldFail = false
    let staleCompletion = false
    const ackedCompletions: Array<EdgeTaskResultStatus> = []

    const noopTool = defineMcpTool({
      name: "edge.quickRead",
      description: "Quick read tool",
      mutationClass: "read_only",
      inputSchema: Schema.Struct({ target_sid_uri: Schema.String }),
      outputSchema: Schema.Struct({ ok: Schema.Boolean }),
      resolveTargetUris: (i) => [i.target_sid_uri],
      execute: () => Effect.succeed({ ok: true }),
    })

    const transport = createRouterTransport(({ service }) => {
      service(EdgeGatewayService, {
        pollEdgeTask: async (_req, ctx) => {
          if (pollMode === "fail") {
            throw new ConnectError("gateway unavailable", Code.Unavailable)
          }
          if (pollMode === "hang") {
            await new Promise<void>((_, reject) => {
              ctx.signal.addEventListener("abort", () =>
                reject(new ConnectError("aborted by timeout", Code.DeadlineExceeded)),
              )
            })
          }
          if (pollMode === "task") {
            pollMode = "idle"
            return {
              hasTask: true,
              task: {
                expireExecutionAt: timestampFromMs(Date.now() + 300_000),
                connectorBindingVersion: 1n,
                aeadSealedTaskToken: new Uint8Array([7, 7, 7]),
                idempotencyKey: "k14-unacked-task-1",
                actionCapabilityToken: "",
                connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
                mcpToolName: noopTool.name,
                secretRefUri: "",
                toolInputJson: JSON.stringify({
                  target_sid_uri: "sid:resource:k8s:node/oslo-1",
                }),
                expectedTargetPreconditionRevision: "",
              } as EdgeTaskEnvelope,
            }
          }
          return { hasTask: false }
        },
        heartbeatEdgeTask: () => ({ cancelRequested: false, leasedUntil: timestampFromMs(Date.now() + 60_000) }),
        completeEdgeTask: (req) => {
          if (staleCompletion) {
            throw new ConnectError("expired lease", Code.FailedPrecondition)
          }
          if (completeShouldFail) {
            throw new ConnectError("transient complete outage", Code.Unavailable)
          }
          ackedCompletions.push(req.status)
          return {}
        },
        streamEdgeAssertions: async () => ({
          totalAccepted: 0,
          lastAckedChunkIndex: 0,
          latestJetstreamSeq: 0n,
        }),
      })
    })

    const pubMint = mintDualHmacEd25519CapabilityToken("k14-test-cap-secret-32bytes!!!!!", {
      tenantId: DEMO_IDS.tenantFjordBank,
      mcpToolName: "argocd.rollbackToRevision",
      canonicalInputJson: "{}",
    })
    const layer = Layer.mergeAll(
      Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
      makeScopedMemorySecretVaultLayer({}),
      makeEd25519CapabilityVerifierLayer(pubMint.ed25519PublicKeyBase64Url),
    )

    const tracker = new EdgeReadinessTracker({
      maxConsecutivePollErrors: 3,
      maxUnackedCompletions: 1,
      maxPollStalenessMs: 60_000,
    })

    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const healthPort = yield* acquireEdgeHealthServer(
            0,
            () => ({ workerInstanceId: burstIds[0]! }),
            () => tracker.getSnapshot(),
          )
          expect(healthPort).toBeGreaterThan(0)

          const checkProbe = async (p: "/livez" | "/readyz") => {
            const resp = await fetch(`http://127.0.0.1:${healthPort}${p}`)
            const json = (await resp.json()) as Record<string, unknown>
            return { status: resp.status, json }
          }

          const starting = yield * Effect.promise(() => checkProbe("/readyz"))
          expect(starting.status).toBe(503)
          expect(starting.json["lastSuccessfulPollAt"]).toBeNull()
          expect(
            (yield * Effect.promise(() => checkProbe("/livez"))).status,
          ).toBe(200)
          tracker.recordPollError("gateway unavailable")
          expect(tracker.getSnapshot().ready).toBe(false)

          // Idle poll -> { kind: "idle" } and /readyz === 200
          const idleRes = yield* pollAndExecuteSingleEdgeTask({
            tenantId: DEMO_IDS.tenantFjordBank,
            workerInstanceId: burstIds[0]!,
            readinessTracker: tracker,
            toolRegistry: new Map([[noopTool.name, noopTool]]),
          }).pipe(Effect.provide(layer))
          expect(idleRes.kind).toBe("idle")
          const ready1 = yield* Effect.promise(() => checkProbe("/readyz"))
          expect(ready1.status).toBe(200)

          // Bounded RPC timeout aborts hung PollEdgeTask cleanly with kind: "error"
          pollMode = "hang"
          const hangStart = Date.now()
          const hangRes = yield* pollAndExecuteSingleEdgeTask({
            tenantId: DEMO_IDS.tenantFjordBank,
            workerInstanceId: burstIds[0]!,
            pollTimeoutMs: 120,
            readinessTracker: tracker,
          }).pipe(Effect.provide(layer))
          expect(Date.now() - hangStart).toBeLessThan(1_500)
          expect(hangRes.kind).toBe("error")

          // Two more poll failures -> consecutivePollErrors === 3 -> /readyz returns 503 while /livez stays 200!
          pollMode = "fail"
          const fail2 = yield* pollAndExecuteSingleEdgeTask({
            tenantId: DEMO_IDS.tenantFjordBank,
            workerInstanceId: burstIds[0]!,
            readinessTracker: tracker,
          }).pipe(Effect.provide(layer))
          const fail3 = yield* pollAndExecuteSingleEdgeTask({
            tenantId: DEMO_IDS.tenantFjordBank,
            workerInstanceId: burstIds[0]!,
            readinessTracker: tracker,
          }).pipe(Effect.provide(layer))
          expect(fail2.kind).toBe("error")
          expect(fail3.kind).toBe("error")

          const degradedReady = yield* Effect.promise(() => checkProbe("/readyz"))
          const liveDuringOutage = yield* Effect.promise(() => checkProbe("/livez"))
          expect(degradedReady.status).toBe(503)
          expect(degradedReady.json["ready"]).toBe(false)
          expect(degradedReady.json["consecutivePollErrors"]).toBe(3)
          expect(liveDuringOutage.status).toBe(200)

          // Poll recovery resets consecutivePollErrors -> /readyz returns 200
          pollMode = "idle"
          const recovered = yield* pollAndExecuteSingleEdgeTask({
            tenantId: DEMO_IDS.tenantFjordBank,
            workerInstanceId: burstIds[0]!,
            readinessTracker: tracker,
          }).pipe(Effect.provide(layer))
          expect(recovered.kind).toBe("idle")
          const ready2 = yield* Effect.promise(() => checkProbe("/readyz"))
          expect(ready2.status).toBe(200)

          // Unacknowledged completion receipt pushes /readyz to 503 until flushed!
          pollMode = "task"
          completeShouldFail = true
          const execRes = yield* pollAndExecuteSingleEdgeTask({
            tenantId: DEMO_IDS.tenantFjordBank,
            workerInstanceId: burstIds[0]!,
            readinessTracker: tracker,
            completeRetryCount: 1,
            completeRetryBaseMs: 10,
            toolRegistry: new Map([[noopTool.name, noopTool]]),
          }).pipe(Effect.provide(layer))
          expect(execRes.kind).toBe("executed")
          if (execRes.kind === "executed") {
            expect(execRes.outcome.completionAcked).toBe(false)
          }
          const unackedReady = yield* Effect.promise(() => checkProbe("/readyz"))
          expect(unackedReady.status).toBe(503)
          expect(unackedReady.json["unackedCompletionCount"]).toBe(1)

          // A further outage leaves the pending result queued without leasing more work.
          pollMode = "task"
          const whileDown = yield* pollAndExecuteSingleEdgeTask({
            tenantId: DEMO_IDS.tenantFjordBank,
            workerInstanceId: burstIds[0]!,
            readinessTracker: tracker,
          }).pipe(Effect.provide(layer))
          expect(whileDown.kind).toBe("error")
          expect(pollMode).toBe("task")
          pollMode = "idle"
          // Once gateway recovers, next poll cycle flushes pending unacked completion -> /readyz returns 200!
          completeShouldFail = false
          const flushCycle = yield* pollAndExecuteSingleEdgeTask({
            tenantId: DEMO_IDS.tenantFjordBank,
            workerInstanceId: burstIds[0]!,
            readinessTracker: tracker,
          }).pipe(Effect.provide(layer))
          expect(flushCycle.kind).toBe("idle")
          expect(ackedCompletions).toEqual([EdgeTaskResultStatus.SUCCEEDED])
          const readyAfterFlush = yield* Effect.promise(() => checkProbe("/readyz"))
          expect(readyAfterFlush.status).toBe(200)
          expect(readyAfterFlush.json["unackedCompletionCount"]).toBe(0)

          pollMode = "task"
          staleCompletion = true
          const stale = yield* pollAndExecuteSingleEdgeTask({
            tenantId: DEMO_IDS.tenantFjordBank,
            workerInstanceId: burstIds[0]!,
            readinessTracker: tracker,
          }).pipe(Effect.provide(layer))
          expect(stale.kind).toBe("executed")
          if (stale.kind === "executed") expect(stale.outcome.completionAcked).toBe(false)
          expect(tracker.getPendingCompletions()).toHaveLength(0)
          expect(ackedCompletions).toHaveLength(1)
        }),
      ),
    )
  })

  it("enforces K01/K04/K15/K22/K23 on Edge: refuses SUCCEEDED on Progressing/Degraded/unready rollouts, deduplicates submission on convergence retry, propagates CHANGE_SUBMITTED, and blocks healthy pod deletion", async () => {
    const { createRouterTransport } = await import("@connectrpc/connect")
    const {
      githubCreateRollbackPrTool,
      k8sDeletePodTool,
      k8sRolloutRestartTool,
      makeScopedMemorySecretVaultLayer,
    } = await import("@openmsp/connector-sdk")
    const { makeClientsFromTransport, OpenMspRpc } = await import("@openmsp/rpc-contracts")
    const { Redacted } = await import("effect")
    const { executePolledEdgeTask } = await import("../src/index.js")

    let argoSyncPosts = 0
    let argoState: "progressing" | "converged" | "degraded" = "progressing"
    let k8sRestartPatches = 0
    let k8sRolloutReady = false
    let k8sReplacementReady = false
    let k8sDeleteCalls = 0

    const vpcProvider = http.createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1")
      req.resume()
      req.on("end", () => {
        res.setHeader("Content-Type", "application/json")
        // ArgoCD endpoints
        if (
          req.method === "GET" &&
          url.pathname === "/api/v1/applications/edge-app"
        ) {
          res.writeHead(200)
          const state = argoSyncPosts === 0 ? "initial" : argoState
          const old = state === "initial" || state === "degraded"
          res.end(
            JSON.stringify({
              metadata: { name: "edge-app" },
              spec: {
                destination: { name: "fjord-prod", namespace: "prod-payments" },
              },
              status: {
                resources: [{ kind: "Deployment", name: "checkout-api" }],
                sync: {
                  status: state === "degraded" ? "OutOfSync" : "Synced",
                  revision: old ? "a81f2c9" : "7f3d901",
                },
                health: {
                  status:
                    state === "degraded"
                      ? "Degraded"
                      : state === "progressing"
                        ? "Progressing"
                        : "Healthy",
                },
              },
            }),
          )
          return
        }
        if (
          req.method === "POST" &&
          url.pathname === "/api/v1/applications/edge-app/sync"
        ) {
          argoSyncPosts += 1
          res.writeHead(200)
          res.end(
            JSON.stringify({
              metadata: { name: "edge-app" },
              status: {
                sync: { status: "OutOfSync", revision: "a81f2c9" },
                health: { status: "Progressing" },
              },
            }),
          )
          return
        }
        // GitHub endpoints
        if (
          req.method === "GET" &&
          url.pathname ===
            "/repos/fjordbank/gitops/branches/openmsp/revert-a81f2c9"
        ) {
          res.writeHead(200)
          res.end(
            JSON.stringify({
              name: "openmsp/revert-a81f2c9",
              commit: { sha: "beef1234" },
            }),
          )
          return
        }
        if (
          req.method === "POST" &&
          url.pathname === "/repos/fjordbank/gitops/pulls"
        ) {
          res.writeHead(201)
          res.end(
            JSON.stringify({
              number: 777,
              html_url: "https://github.com/fjordbank/gitops/pull/777",
            }),
          )
          return
        }
        const deploymentSpec = {
          replicas: 2,
          template: { spec: { containers: [{ name: "api", image: "payments:v1" }] } },
        }
        if (
          req.method === "GET" &&
          url.pathname ===
            "/apis/apps/v1/namespaces/payments/deployments/checkout-api"
        ) {
          res.writeHead(200)
          if (k8sRestartPatches === 0) {
            res.end(
              JSON.stringify({
                kind: "Deployment",
                spec: deploymentSpec,
                metadata: {
                  name: "checkout-api",
                  namespace: "payments",
                  uid: "app",
                  generation: 2,
                  resourceVersion: "100",
                },
                status: {
                  observedGeneration: 2,
                  replicas: 2,
                  updatedReplicas: 2,
                  readyReplicas: 2,
                  availableReplicas: 2,
                },
              }),
            )
            return
          }
          res.end(
            JSON.stringify({
              kind: "Deployment",
              spec: deploymentSpec,
              metadata: {
                name: "checkout-api",
                namespace: "payments",
                uid: "app",
                generation: 3,
                resourceVersion: "101",
              },
              status: k8sRolloutReady
                ? {
                    observedGeneration: 3,
                    replicas: 2,
                    updatedReplicas: 2,
                    readyReplicas: 2,
                    availableReplicas: 2,
                  }
                : {
                    observedGeneration: 2,
                    replicas: 2,
                    updatedReplicas: 0,
                    readyReplicas: 0,
                    availableReplicas: 0,
                  },
            }),
          )
          return
        }
        if (
          req.method === "PATCH" &&
          url.pathname ===
            "/apis/apps/v1/namespaces/payments/deployments/checkout-api"
        ) {
          k8sRestartPatches += 1
          res.writeHead(200)
          res.end(
            JSON.stringify({
              kind: "Deployment",
              spec: deploymentSpec,
              metadata: {
                name: "checkout-api",
                namespace: "payments",
                uid: "app",
                generation: 3,
                resourceVersion: "101",
              },
            }),
          )
          return
        }
        if (
          req.method === "GET" &&
          url.pathname ===
            "/apis/apps/v1/namespaces/payments/replicasets/checkout-api-rs1"
        ) {
          res.end(
            JSON.stringify({
              kind: "ReplicaSet",
              metadata: {
                generation: 3,
                namespace: "payments",
                name: "checkout-api-rs1",
                uid: "controller",
                ownerReferences: [
                  {
                    kind: "Deployment",
                    name: "checkout-api",
                    uid: "app",
                    controller: true,
                  },
                ],
              },
              spec: { replicas: 1 },
              status: { observedGeneration: 3, readyReplicas: 1 },
            }),
          )
          return
        }
        if (
          req.method === "GET" &&
          url.pathname === "/api/v1/namespaces/payments/pods/healthy-0"
        ) {
          res.writeHead(200)
          res.end(
            JSON.stringify({
              metadata: {
                name: "healthy-0",
                uid: "uid-h0",
                namespace: "payments",
                resourceVersion: "42",
                ownerReferences: [
                  {
                    kind: "ReplicaSet",
                    name: "checkout-api-rs1",
                    uid: "controller",
                    controller: true,
                  },
                ],
              },
              status: {
                phase: "Running",
                conditions: [{ type: "Ready", status: "True" }],
                containerStatuses: [
                  { name: "api", ready: true, state: { running: {} } },
                ],
              },
            }),
          )
          return
        }
        if (
          req.method === "GET" &&
          url.pathname === "/api/v1/namespaces/payments/pods/bad-0"
        ) {
          res.writeHead(200)
          res.end(
            JSON.stringify({
              metadata: {
                name: "bad-0",
                uid: "uid-bad-0",
                namespace: "payments",
                resourceVersion: "42",
                ownerReferences: [
                  {
                    kind: "ReplicaSet",
                    name: "checkout-api-rs1",
                    uid: "controller",
                    controller: true,
                  },
                ],
              },
              status: {
                phase: "Running",
                conditions: [{ type: "Ready", status: "False" }],
                containerStatuses: [
                  {
                    name: "api",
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
          url.pathname.startsWith("/api/v1/namespaces/payments/pods/")
        ) {
          k8sDeleteCalls += 1
          res.writeHead(200)
          res.end(JSON.stringify({ status: "Success" }))
          return
        }
        if (
          req.method === "GET" &&
          url.pathname === "/api/v1/namespaces/payments/pods"
        ) {
          res.writeHead(200)
          const member = (name: string, uid: string) => ({
            name,
            uid,
            namespace: "payments",
            ownerReferences: [
              {
                kind: "ReplicaSet",
                name: "checkout-api-rs1",
                uid: "controller",
                controller: true,
              },
            ],
          })
          const items =
            k8sDeleteCalls === 0
              ? [{ metadata: member("bad-0", "uid-bad-0") }]
              : k8sReplacementReady
                ? [
                    {
                      metadata: member("checkout-api-rs1-rep", "uid-new-1"),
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
    })
    await new Promise<void>((resolve) => vpcProvider.listen(0, "127.0.0.1", () => resolve()))
    const baseUrl = `http://127.0.0.1:${(vpcProvider.address() as { port: number }).port}`

    const capSecret = "edge-convergence-test-secret-key-32bytes"
    const samplePub = mintDualHmacEd25519CapabilityToken(capSecret, {
      tenantId: DEMO_IDS.tenantFjordBank,
      mcpToolName: argoCdRollbackTool.name,
      canonicalInputJson: "{}",
    })

    const transport = createRouterTransport(({ service }) => {
      service(EdgeGatewayService, {
        pollEdgeTask: () => ({ hasTask: false }),
        heartbeatEdgeTask: () => ({ cancelRequested: false, leasedUntil: timestampFromMs(Date.now() + 60_000) }),
        completeEdgeTask: () => ({}),
        streamEdgeAssertions: async () => ({
          totalAccepted: 0,
          lastAckedChunkIndex: 0,
          latestJetstreamSeq: 0n,
        }),
      })
    })
    const layer = Layer.mergeAll(
      Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
      makeScopedMemorySecretVaultLayer({
        "edge-secret://vpc": { token: "vpc-tok" },
      }),
      makeEd25519CapabilityVerifierLayer(samplePub.ed25519PublicKeyBase64Url),
    )

    try {
      // 1. K01 + K04: ArgoCD stays Progressing -> RETRYABLE_ERROR; retry with same idempotencyKey reuses submission receipt (ZERO duplicate POST /sync!) and converges!
      const argoInput = {
        application: "edge-app",
        target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
        target_revision: "7f3d901",
        expected_current_revision: "a81f2c9",
      }
      const argoCap = mintDualHmacEd25519CapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: argoCdRollbackTool.name,
        canonicalInputJson: canonicalizeJcs(argoInput),
      })
      const argoTask = {
        expireExecutionAt: timestampFromMs(Date.now() + 300_000),
        connectorBindingVersion: 1n,
        aeadSealedTaskToken: new Uint8Array([1, 2]),
        idempotencyKey: "edge-k01-argo-retry-1",
        actionCapabilityToken: Redacted.value(argoCap.token),
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: argoCdRollbackTool.name,
        secretRefUri: "edge-secret://vpc",
        configuredEndpointUrl: baseUrl,
        toolInputJson: JSON.stringify(argoInput),
        expectedTargetPreconditionRevision: "a81f2c9",
      } as EdgeTaskEnvelope

      const progOut = await Effect.runPromise(
        executePolledEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-conv-1",
          task: argoTask,
          allowLoopbackForLocalTest: true,
          convergence: { maxAttempts: 2, pollIntervalMs: 10 },
        }).pipe(Effect.provide(layer)),
      )
      expect(progOut.status).toBe(EdgeTaskResultStatus.RETRYABLE_ERROR)
      expect(argoSyncPosts).toBe(1)

      argoState = "converged"
      const convOut = await Effect.runPromise(
        executePolledEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-conv-1",
          task: argoTask,
          allowLoopbackForLocalTest: true,
          convergence: { maxAttempts: 2, pollIntervalMs: 10 },
        }).pipe(Effect.provide(layer)),
      )
      expect(convOut.status).toBe(EdgeTaskResultStatus.SUCCEEDED)
      expect(argoSyncPosts).toBe(1) // ZERO duplicate POST /sync on retry!
      expect(JSON.parse(convOut.outputSummaryJson).outcome).toBe("CONVERGED")

      // 2. K15: GitHub PR propagates CHANGE_SUBMITTED + awaitingExternalMerge: true
      const ghInput = {
        target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
        repo: "fjordbank/gitops",
        revert_commit_sha: "a81f2c9",
      }
      const ghCap = mintDualHmacEd25519CapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: githubCreateRollbackPrTool.name,
        canonicalInputJson: canonicalizeJcs(ghInput),
      })
      const ghOut = await Effect.runPromise(
        executePolledEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-conv-1",
          task: {
            expireExecutionAt: timestampFromMs(Date.now() + 300_000),
            connectorBindingVersion: 1n,
            aeadSealedTaskToken: new Uint8Array([3, 4]),
            idempotencyKey: "edge-k15-pr-1",
            actionCapabilityToken: Redacted.value(ghCap.token),
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            mcpToolName: githubCreateRollbackPrTool.name,
            secretRefUri: "edge-secret://vpc",
            configuredEndpointUrl: baseUrl,
            toolInputJson: JSON.stringify(ghInput),
          } as EdgeTaskEnvelope,
          allowLoopbackForLocalTest: true,
        }).pipe(Effect.provide(layer)),
      )
      expect(ghOut.status).toBe(EdgeTaskResultStatus.SUCCEEDED)
      const ghSummary = JSON.parse(ghOut.outputSummaryJson) as Record<string, unknown>
      expect(ghSummary["outcome"]).toBe("CHANGE_SUBMITTED")
      expect(ghSummary["awaitingExternalMerge"]).toBe(true)
      expect(ghSummary["converged"]).toBe(false)
      expect(ghSummary["pullRequestNumber"]).toBe(777)

      // 3. K22: k8s.rolloutRestart does NOT succeed while readyReplicas === 0; succeeds after convergence without double-PATCH!
      const k8sInput = {
        namespace: "payments",
        kind: "Deployment" as const,
        name: "checkout-api",
        expected_resource_version: "100",
        target_sid_uri: "sid:resource:k8s:prod:payments/deploy/checkout-api",
      }
      const k8sCap = mintDualHmacEd25519CapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: k8sRolloutRestartTool.name,
        canonicalInputJson: canonicalizeJcs(k8sInput),
      })
      const k8sTask = {
        expireExecutionAt: timestampFromMs(Date.now() + 300_000),
        connectorBindingVersion: 1n,
        aeadSealedTaskToken: new Uint8Array([5, 6]),
        idempotencyKey: "edge-k22-restart-1",
        actionCapabilityToken: Redacted.value(k8sCap.token),
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: k8sRolloutRestartTool.name,
        secretRefUri: "edge-secret://vpc",
        configuredEndpointUrl: baseUrl,
        kubernetesScope: { clusterName: "prod", namespaces: ["payments"] },
        toolInputJson: JSON.stringify(k8sInput),
      } as EdgeTaskEnvelope

      const k8sUnready = await Effect.runPromise(
        executePolledEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-conv-1",
          task: k8sTask,
          allowLoopbackForLocalTest: true,
          convergence: { maxAttempts: 2, pollIntervalMs: 10 },
        }).pipe(Effect.provide(layer)),
      )
      expect(k8sUnready.status).toBe(EdgeTaskResultStatus.RETRYABLE_ERROR)
      expect(k8sRestartPatches).toBe(1)

      k8sRolloutReady = true
      const k8sReady = await Effect.runPromise(
        executePolledEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-conv-1",
          task: k8sTask,
          allowLoopbackForLocalTest: true,
          convergence: { maxAttempts: 2, pollIntervalMs: 10 },
        }).pipe(Effect.provide(layer)),
      )
      expect(k8sReady.status).toBe(EdgeTaskResultStatus.SUCCEEDED)
      expect(k8sRestartPatches).toBe(1) // ZERO duplicate PATCH on retry!
      expect(JSON.parse(k8sReady.outputSummaryJson).outcome).toBe("CONVERGED")

      // 4. K23: k8s.deletePod blocks healthy Running+Ready pod (zero DELETE), and verifies replacement on CrashLoopBackOff pod!
      const healthyPodInput = {
        namespace: "payments",
        pod_name: "healthy-0",
        target_sid_uri: "sid:resource:k8s:prod:payments/deploy/checkout-api",
      }
      const healthyCap = mintDualHmacEd25519CapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: k8sDeletePodTool.name,
        canonicalInputJson: canonicalizeJcs(healthyPodInput),
      })
      const healthyPodOut = await Effect.runPromise(
        executePolledEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-conv-1",
          task: {
            expireExecutionAt: timestampFromMs(Date.now() + 300_000),
            connectorBindingVersion: 1n,
            aeadSealedTaskToken: new Uint8Array([7, 8]),
            idempotencyKey: "edge-k23-healthy-pod",
            actionCapabilityToken: Redacted.value(healthyCap.token),
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            mcpToolName: k8sDeletePodTool.name,
            secretRefUri: "edge-secret://vpc",
            configuredEndpointUrl: baseUrl,
            kubernetesScope: { clusterName: "prod", namespaces: ["payments"] },
            toolInputJson: JSON.stringify(healthyPodInput),
          } as EdgeTaskEnvelope,
          allowLoopbackForLocalTest: true,
        }).pipe(Effect.provide(layer)),
      )
      expect(healthyPodOut.status).toBe(EdgeTaskResultStatus.NON_RETRYABLE_ERROR)
      expect(k8sDeleteCalls).toBe(0)

      k8sReplacementReady = true
      const badPodInput = {
        namespace: "payments",
        pod_name: "bad-0",
        target_sid_uri: "sid:resource:k8s:prod:payments/deploy/checkout-api",
      }
      const badCap = mintDualHmacEd25519CapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: k8sDeletePodTool.name,
        canonicalInputJson: canonicalizeJcs(badPodInput),
      })
      const badPodOut = await Effect.runPromise(
        executePolledEdgeTask({
          tenantId: DEMO_IDS.tenantFjordBank,
          workerInstanceId: "edge-conv-1",
          task: {
            expireExecutionAt: timestampFromMs(Date.now() + 300_000),
            connectorBindingVersion: 1n,
            aeadSealedTaskToken: new Uint8Array([9, 10]),
            idempotencyKey: "edge-k23-bad-pod",
            actionCapabilityToken: Redacted.value(badCap.token),
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            mcpToolName: k8sDeletePodTool.name,
            secretRefUri: "edge-secret://vpc",
            configuredEndpointUrl: baseUrl,
            kubernetesScope: { clusterName: "prod", namespaces: ["payments"] },
            toolInputJson: JSON.stringify(badPodInput),
          } as EdgeTaskEnvelope,
          allowLoopbackForLocalTest: true,
          convergence: { maxAttempts: 2, pollIntervalMs: 10 },
        }).pipe(Effect.provide(layer)),
      )
      expect(badPodOut.status).toBe(EdgeTaskResultStatus.SUCCEEDED)
      expect(k8sDeleteCalls).toBe(1)
      expect(JSON.parse(badPodOut.outputSummaryJson).replacementPodName).toBe(
        "checkout-api-rs1-rep",
      )
    } finally {
      await new Promise<void>((resolve) => vpcProvider.close(() => resolve()))
    }
  })
})
