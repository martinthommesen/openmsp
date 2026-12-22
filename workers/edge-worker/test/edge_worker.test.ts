import { execFileSync } from "node:child_process"
import { mkdir, mkdtemp, rm, utimes, writeFile } from "node:fs/promises"
import * as http from "node:http"
import * as http2 from "node:http2"
import { tmpdir } from "node:os"
import * as path from "node:path"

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
    const vpcArgo = http.createServer((req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        if (
          req.method === "GET" &&
          req.url === "/api/v1/applications/payments-checkout"
        ) {
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ status: { sync: { revision: argoRev } } }))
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
          res.end(
            JSON.stringify({
              status: { sync: { revision: argoRev }, health: { status: "Healthy" } },
            }),
          )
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
      target_sid_uri: "sid:resource:k8s:deploy/checkout-api",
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
            }
          },
          completeEdgeTask: (req) => {
            completedResults.push({
              status: req.status,
              output: new TextDecoder().decode(req.outputSummary),
              error: req.errorMessage,
            })
            return {}
          },
          streamEdgeAssertions: async (reqs) => {
            let lastChunk = -1
            for await (const frame of reqs) {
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
        }).pipe(Effect.provide(edgeLayer)),
      )
      expect(out1?.status).toBe(EdgeTaskResultStatus.SUCCEEDED)
      expect(argoRev).toBe("7f3d901")
      expect(completedResults[0]?.status).toBe(EdgeTaskResultStatus.SUCCEEDED)

      // 2. Stale precondition task (cluster moved to 7f3d901, task expects a81f2c9) -> PRECONDITION_FAILED_STALE!
      const staleMint = mintDualHmacEd25519CapabilityToken(cpMasterSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: argoCdRollbackTool.name,
        canonicalInputJson: canonicalizeJcs(argoInput),
      })
      queuedTasks.push({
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
      expect(outStale?.status).toBe(EdgeTaskResultStatus.PRECONDITION_FAILED_STALE)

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
      expect(outCancel?.status).toBe(EdgeTaskResultStatus.CANCELLED)
      expect(cancelElapsedMs).toBeLessThan(2000)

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
      expect(outDisc?.status).toBe(EdgeTaskResultStatus.SUCCEEDED)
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
      expect(cachedReplay?.status).toBe(EdgeTaskResultStatus.SUCCEEDED)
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
})
