import { createHash } from "node:crypto"
import { mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises"
import * as http from "node:http"
import { tmpdir } from "node:os"
import * as path from "node:path"

import { create, fromBinary, toBinary } from "@bufbuild/protobuf"
import {
  DEMO_IDS,
  IngestAlarmRequestSchema,
  isUuid,
  newUuidV7,
  OPENMSP_NAMESPACE_UUID,
} from "@openmsp/rpc-contracts"
import { Effect, Either, Layer, Redacted, Schema } from "effect"
import { describe, expect, it } from "vitest"

import {
  type AllowlistedStdioMcpBinary,
  bridgeExternalMcpToolToGatedDefinition,
  canonicalizeJcs,
  chunkGraphAssertions,
  ConnectorHttpTransportConfig,
  defineMcpTool,
  executeGatedMcpTool,
  listExternalMcpTools,
  makeCompositeEdgeSecretVaultLayer,
  makeControlPlaneSecretVaultLayer,
  makeEd25519CapabilityVerifierLayer,
  makeLocalHmacCapabilityVerifierLayer,
  makeOpenBaoKvSecretVaultLayer,
  makeScopedMemorySecretVaultLayer,
  mintDualHmacEd25519CapabilityToken,
  mintLocalHmacCapabilityToken,
  resolveAndValidateOutboundUrl,
  safeConnectorFetch,
  SecretVault,
  validateOutboundEndpointUrl,
} from "../src/index.js"

const startEphemeralHttpServer = async (
  handler: http.RequestListener,
): Promise<{ readonly port: number; readonly close: () => Promise<void> }> => {
  const srv = http.createServer(handler)
  await new Promise<void>((resolve, reject) => {
    srv.once("error", reject)
    srv.listen(0, "127.0.0.1", () => resolve())
  })
  const addr = srv.address()
  const port = typeof addr === "object" && addr !== null ? addr.port : 0
  return {
    port,
    close: () =>
      new Promise<void>((resolve) => {
        srv.close(() => resolve())
      }),
  }
}

describe("@openmsp/connector-sdk", () => {
  it("blocks cloud IMDS, IPv4-mapped/NAT64 IPv6, trailing-dot FQDN, userinfo, and DNS-rebinding SSRF bypasses", async () => {
    const blockedOnAllPlanes = [
      "http://169.254.169.254/latest/meta-data/",
      "http://168.63.129.16/machine",
      "http://[::ffff:169.254.169.254]/latest/meta-data/",
      "http://[64:ff9b::169.254.169.254]/latest",
      "http://metadata.google.internal./computeMetadata/v1/",
      "https://user:pass@api.datadoghq.eu/api/v2/events",
    ]
    for (const url of blockedOnAllPlanes) {
      const res = Effect.runSync(Effect.either(validateOutboundEndpointUrl(url, "EDGE_MTLS")))
      expect(Either.isLeft(res), `expected ${url} to be blocked on EDGE_MTLS`).toBe(true)
    }

    const blockedOnControlPlane = [
      "http://openmsp-openbao.openmsp.svc.cluster.local.:8200",
      "http://openmsp-openbao:8200",
      "http://localhost.:8080",
      "http://[::ffff:127.0.0.1]:8080",
      "http://0x7f000001:8080",
      "http://0.0.0.0:8080",
      "http://100.64.0.10:9090",
      "http://[fd12:3456::1]:9090",
      "http://[fe80::1]:9090",
    ]
    for (const url of blockedOnControlPlane) {
      const res = Effect.runSync(
        Effect.either(validateOutboundEndpointUrl(url, "CONTROL_PLANE")),
      )
      expect(Either.isLeft(res), `expected ${url} to be blocked on CONTROL_PLANE`).toBe(
        true,
      )
    }

    const privateOnEdge = Effect.runSync(
      Effect.either(
        validateOutboundEndpointUrl("https://10.42.10.15:9090/api/v1/query", "EDGE_MTLS"),
      ),
    )
    expect(Either.isRight(privateOnEdge)).toBe(true)

    // DNS rebinding guard: public hostname resolving to IMDS / loopback is blocked
    const rebindAttempt = await Effect.runPromise(
      Effect.either(
        resolveAndValidateOutboundUrl(
          "https://webhook.evil-rebind.example/hook",
          "CONTROL_PLANE",
          async () => [{ address: "169.254.169.254", family: 4 }],
        ),
      ),
    )
    expect(Either.isLeft(rebindAttempt)).toBe(true)

    const validPublicDns = await Effect.runPromise(
      Effect.either(
        resolveAndValidateOutboundUrl(
          "https://api.datadoghq.eu/api/v2/logs",
          "CONTROL_PLANE",
          async () => [{ address: "3.233.158.10", family: 4 }],
        ),
      ),
    )
    expect(Either.isRight(validPublicDns)).toBe(true)
  })

  it("cryptographically verifies single-use JTI capability tokens, rejects replay/hash tampering, and isolates tenant secrets", async () => {
    const signingSecret = "unit-test-hmac-capability-secret-key-32b"
    const rollbackTool = defineMcpTool({
      name: "argocd.rollbackToRevision",
      description: "Reverts an ArgoCD app",
      mutationClass: "state_mutation",
      inputSchema: Schema.Struct({
        target_sid_uri: Schema.String,
        revision: Schema.String,
      }),
      outputSchema: Schema.Struct({
        syncedRevision: Schema.String,
        usedTokenPrefix: Schema.String,
      }),
      resolveTargetUris: (i) => [i.target_sid_uri],
      execute: (ctx, input) =>
        Effect.gen(function* () {
          const vault = yield* SecretVault
          const lease = yield* vault.leaseSecret(
            ctx.tenantId,
            ctx.secretRefUri,
            ctx.executionPlane,
          )
          const tok = Redacted.value(lease.value)["token"] ?? ""
          return {
            syncedRevision: input.revision,
            usedTokenPrefix: tok.slice(0, 6),
          }
        }),
    })

    const testLayer = Layer.mergeAll(
      makeScopedMemorySecretVaultLayer({
        [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`]: {
          token: "argocd-prod-secret",
        },
        [`openbao://tenants/${DEMO_IDS.tenantOsloLogistics}/argocd`]: {
          token: "oslo-other-secret",
        },
        "edge-secret://argocd-edge-local": { token: "edge-local-secret" },
      }),
      makeLocalHmacCapabilityVerifierLayer(signingSecret),
    )

    const validInput = {
      target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
      revision: "7f3d901",
    }

    // 1. Missing capability token -> rejected
    const unauth = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          rollbackTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "EDGE_MTLS",
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
          },
          validInput,
        ).pipe(Effect.provide(testLayer)),
      ),
    )
    expect(Either.isLeft(unauth)).toBe(true)

    // 2. Forged unsigned capability token string -> rejected by HMAC verification
    const forged = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          rollbackTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "EDGE_MTLS",
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
            actionCapabilityToken: Redacted.make("forged.token"),
          },
          validInput,
        ).pipe(Effect.provide(testLayer)),
      ),
    )
    expect(Either.isLeft(forged)).toBe(true)

    // 3. Signed single-use JTI token bound to JCS input hash -> succeeds once
    const minted = mintLocalHmacCapabilityToken(signingSecret, {
      tenantId: DEMO_IDS.tenantFjordBank,
      mcpToolName: "argocd.rollbackToRevision",
      canonicalInputJson: canonicalizeJcs({
        revision: "7f3d901",
        target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
      }),
    })

    const ok = await Effect.runPromise(
      executeGatedMcpTool(
        rollbackTool,
        {
          tenantId: DEMO_IDS.tenantFjordBank,
          connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
          executionPlane: "EDGE_MTLS",
          secretRefUri: "edge-secret://argocd-edge-local",
          actionCapabilityToken: minted.token,
        },
        validInput,
      ).pipe(Effect.provide(testLayer)),
    )
    expect(ok.syncedRevision).toBe("7f3d901")
    expect(ok.usedTokenPrefix).toBe("edge-l")

    // 3b. edge-secret:// on CONTROL_PLANE -> strictly rejected
    const edgeOnCpMint = mintLocalHmacCapabilityToken(signingSecret, {
      tenantId: DEMO_IDS.tenantFjordBank,
      mcpToolName: "argocd.rollbackToRevision",
      canonicalInputJson: canonicalizeJcs(validInput),
    })
    const edgeOnCp = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          rollbackTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "CONTROL_PLANE",
            secretRefUri: "edge-secret://argocd-edge-local",
            actionCapabilityToken: edgeOnCpMint.token,
          },
          validInput,
        ).pipe(Effect.provide(testLayer)),
      ),
    )
    expect(Either.isLeft(edgeOnCp)).toBe(true)

    // 4. Replaying the exact same single-use JTI token -> rejected
    const replay = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          rollbackTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "EDGE_MTLS",
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
            actionCapabilityToken: minted.token,
          },
          validInput,
        ).pipe(Effect.provide(testLayer)),
      ),
    )
    expect(Either.isLeft(replay)).toBe(true)

    // 5. Cross-tenant secret lease attempt -> rejected by SecretVault
    const crossTenantMint = mintLocalHmacCapabilityToken(signingSecret, {
      tenantId: DEMO_IDS.tenantFjordBank,
      mcpToolName: "argocd.rollbackToRevision",
      canonicalInputJson: canonicalizeJcs(validInput),
    })
    const crossTenantSecret = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          rollbackTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "EDGE_MTLS",
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantOsloLogistics}/argocd`,
            actionCapabilityToken: crossTenantMint.token,
          },
          validInput,
        ).pipe(Effect.provide(testLayer)),
      ),
    )
    expect(Either.isLeft(crossTenantSecret)).toBe(true)

    expect(chunkGraphAssertions([1, 2, 3, 4, 5], 2.9)).toEqual([[1, 2], [3, 4], [5]])
    expect(chunkGraphAssertions([1, 2, 3], Number.NaN)).toEqual([[1, 2, 3]])
  })

  it("executes DNS-pinned safeConnectorFetch, strips Authorization on cross-origin redirect, and blocks 302 -> IMDS SSRF", async () => {
    let secondServerAuthHeader: string | undefined
    const secondary = await startEphemeralHttpServer((req, res) => {
      secondServerAuthHeader = req.headers["authorization"]
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ ok: true, path: req.url }))
    })
    const primary = await startEphemeralHttpServer((req, res) => {
      if (req.url === "/redirect-cross-origin") {
        res.writeHead(302, { Location: `http://127.0.0.1:${secondary.port}/landed` })
        res.end()
        return
      }
      if (req.url === "/redirect-imds") {
        res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" })
        res.end()
        return
      }
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ direct: true }))
    })

    try {
      // Without allowLoopbackForLocalTest, 127.0.0.1 is blocked on CONTROL_PLANE
      const blockedDefault = await Effect.runPromise(
        Effect.either(
          safeConnectorFetch({
            url: `http://127.0.0.1:${primary.port}/direct`,
            plane: "CONTROL_PLANE",
          }),
        ),
      )
      expect(Either.isLeft(blockedDefault)).toBe(true)

      // Cross-origin redirect strips Authorization header
      const crossRedirect = await Effect.runPromise(
        safeConnectorFetch({
          url: `http://127.0.0.1:${primary.port}/redirect-cross-origin`,
          plane: "CONTROL_PLANE",
          headers: { Authorization: "Bearer super-secret-connector-token" },
          allowLoopbackForLocalTest: true,
        }),
      )
      expect(crossRedirect.status).toBe(200)
      expect(secondServerAuthHeader).toBeUndefined()

      // Redirect to AWS/GCP IMDS 169.254.169.254 is strictly blocked even with allowLoopbackForLocalTest
      const imdsRedirect = await Effect.runPromise(
        Effect.either(
          safeConnectorFetch({
            url: `http://127.0.0.1:${primary.port}/redirect-imds`,
            plane: "EDGE_MTLS",
            allowLoopbackForLocalTest: true,
          }),
        ),
      )
      expect(Either.isLeft(imdsRedirect)).toBe(true)
    } finally {
      await primary.close()
      await secondary.close()
    }
  })

  it("leases projected K8s secrets with symlink-escape protection, revokes dynamic OpenBao leases, and verifies Ed25519 public-key capabilities", async () => {
    const tempBase = await mkdtemp(path.join(tmpdir(), "openmsp-vault-test-"))
    const mountRoot = path.join(tempBase, "projected")
    const outsideFile = path.join(tempBase, "host-shadow.txt")
    await mkdir(path.join(mountRoot, "argocd-creds"), { recursive: true })
    await writeFile(path.join(mountRoot, "argocd-creds", "token"), "k8s-projected-argo-tok\n")
    await writeFile(outsideFile, "escaped-host-secret")
    await symlink(outsideFile, path.join(mountRoot, "evil-escape"))

    const revokedLeaseIds: Array<string> = []
    const controlPlaneLeasedRefs: Array<string> = []

    const compositeVault = makeCompositeEdgeSecretVaultLayer({
      mountRootDir: mountRoot,
      edgeOpenBao: {
        openBaoAddr: "http://127.0.0.1:8200",
        getVaultToken: () => "edge-bao-agent-tok",
        fetchFn: (async (input: string | URL | Request, init?: RequestInit) => {
          const urlStr = String(input)
          if (urlStr.endsWith("/v1/sys/leases/revoke")) {
            const parsed = JSON.parse(String(init?.body ?? "{}")) as { lease_id?: string }
            if (parsed.lease_id) {
              revokedLeaseIds.push(parsed.lease_id)
            }
            return new Response("{}", { status: 204 })
          }
          return new Response(
            JSON.stringify({
              lease_id: "secret/dynamic/argo-lease-99",
              lease_duration: 45,
              data: { data: { token: "bao-kv-v2-secret" } },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          )
        }) as typeof globalThis.fetch,
      },
    })

    try {
      // 1. Valid projected K8s secret directory lease + wipe on scope exit
      let capturedRef: Record<string, string> | undefined
      await Effect.runPromise(
        Effect.scoped(
          Effect.gen(function* () {
            const vault = yield* SecretVault
            const lease = yield* vault.leaseSecret(
              DEMO_IDS.tenantFjordBank,
              "edge-secret://argocd-creds",
              "EDGE_MTLS",
            )
            capturedRef = Redacted.value(lease.value)
            expect(capturedRef["token"]).toBe("k8s-projected-argo-tok")
          }),
        ).pipe(Effect.provide(compositeVault)),
      )
      expect(capturedRef).toEqual({})

      // 2. Symlink escape outside mountRootDir is strictly blocked!
      const escapeRes = await Effect.runPromise(
        Effect.either(
          Effect.scoped(
            Effect.gen(function* () {
              const vault = yield* SecretVault
              return yield* vault.leaseSecret(
                DEMO_IDS.tenantFjordBank,
                "edge-secret://evil-escape",
                "EDGE_MTLS",
              )
            }),
          ).pipe(Effect.provide(compositeVault)),
        ),
      )
      expect(Either.isLeft(escapeRes)).toBe(true)

      // 3. OpenBao KV v2 lease + automatic dynamic lease revocation on scope exit
      await Effect.runPromise(
        Effect.scoped(
          Effect.gen(function* () {
            const vault = yield* SecretVault
            const lease = yield* vault.leaseSecret(
              DEMO_IDS.tenantFjordBank,
              `edge-openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
              "EDGE_MTLS",
            )
            expect(Redacted.value(lease.value)["token"]).toBe("bao-kv-v2-secret")
          }),
        ).pipe(Effect.provide(compositeVault)),
      )
      expect(revokedLeaseIds).toEqual(["secret/dynamic/argo-lease-99"])

      // 4. Control-Plane mediated SecretVault calls /internal/v1/kms/openbao-secret/lease (`K20`)
      const controlPlaneLeasePayloads: Array<Record<string, unknown>> = []
      const cpVault = makeControlPlaneSecretVaultLayer({
        controlPlaneUrl: "http://control-plane.internal:8080",
        getBearerToken: () => "worker-jwt-123",
        fetchFn: (async (_input: string | URL | Request, init?: RequestInit) => {
          const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>
          controlPlaneLeasePayloads.push(body)
          controlPlaneLeasedRefs.push(String(body["secret_ref_uri"] ?? ""))
          return new Response(
            JSON.stringify({
              data: { api_key: "cp-mediated-key" },
              lease_duration_secs: 60,
            }),
            { status: 200 },
          )
        }) as typeof globalThis.fetch,
      })

      // Missing agentExecutionId or connectorBindingId -> rejects early BEFORE calling fetchFn!
      const missingExecLease = await Effect.runPromise(
        Effect.either(
          Effect.scoped(
            Effect.gen(function* () {
              const vault = yield* SecretVault
              return yield* vault.leaseSecret(
                DEMO_IDS.tenantFjordBank,
                `openbao://tenants/${DEMO_IDS.tenantFjordBank}/datadog`,
                "CONTROL_PLANE",
                { connectorBindingId: DEMO_IDS.connectorFjordBankArgo },
              )
            }),
          ).pipe(Effect.provide(cpVault)),
        ),
      )
      expect(Either.isLeft(missingExecLease)).toBe(true)
      expect(controlPlaneLeasePayloads).toHaveLength(0)

      await Effect.runPromise(
        Effect.scoped(
          Effect.gen(function* () {
            const vault = yield* SecretVault
            const lease = yield* vault.leaseSecret(
              DEMO_IDS.tenantFjordBank,
              `openbao://tenants/${DEMO_IDS.tenantFjordBank}/datadog`,
              "CONTROL_PLANE",
              {
                connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
                agentExecutionId: DEMO_IDS.agentExec701,
              },
            )
            expect(Redacted.value(lease.value)["api_key"]).toBe("cp-mediated-key")
          }),
        ).pipe(Effect.provide(cpVault)),
      )
      expect(controlPlaneLeasedRefs).toEqual([
        `openbao://tenants/${DEMO_IDS.tenantFjordBank}/datadog`,
      ])
      expect(controlPlaneLeasePayloads[0]?.["connector_binding_id"]).toBe(
        DEMO_IDS.connectorFjordBankArgo,
      )
      expect(controlPlaneLeasePayloads[0]?.["agent_execution_id"]).toBe(
        DEMO_IDS.agentExec701,
      )

      // 5. Asymmetric Ed25519 capability verification (zero shared HMAC secret on Edge!)
      const testTool = defineMcpTool({
        name: "argocd.syncApplication",
        description: "Syncs ArgoCD application",
        mutationClass: "state_mutation",
        inputSchema: Schema.Struct({
          target_sid_uri: Schema.String,
          revision: Schema.String,
        }),
        outputSchema: Schema.Struct({ synced: Schema.Boolean }),
        resolveTargetUris: (i) => [i.target_sid_uri],
        execute: () => Effect.succeed({ synced: true }),
      })

      const inputPayload = {
        target_sid_uri: "sid:resource:k8s:deploy/payments",
        revision: "c0ffee1",
      }
      const dualMinted = mintDualHmacEd25519CapabilityToken(
        "control-plane-master-capability-secret-32b",
        {
          tenantId: DEMO_IDS.tenantFjordBank,
          agentExecutionId: DEMO_IDS.agentExec701,
          mcpToolName: "argocd.syncApplication",
          canonicalInputJson: canonicalizeJcs(inputPayload),
        },
      )

      // Edge verifier holds ONLY the 32-byte Ed25519 public key!
      const edgeLayer = Layer.mergeAll(
        compositeVault,
        makeEd25519CapabilityVerifierLayer(dualMinted.ed25519PublicKeyBase64Url),
      )

      const verifiedOut = await Effect.runPromise(
        executeGatedMcpTool(
          testTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            agentExecutionId: DEMO_IDS.agentExec701,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "EDGE_MTLS",
            secretRefUri: "edge-secret://argocd-creds",
            actionCapabilityToken: dualMinted.token,
          },
          inputPayload,
        ).pipe(Effect.provide(edgeLayer)),
      )
      expect(verifiedOut.synced).toBe(true)

      // Replay with same JTI -> blocked locally on Edge!
      const replayAttempt = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            testTool,
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              agentExecutionId: DEMO_IDS.agentExec701,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "EDGE_MTLS",
              secretRefUri: "edge-secret://argocd-creds",
              actionCapabilityToken: dualMinted.token,
            },
            inputPayload,
          ).pipe(Effect.provide(edgeLayer)),
        ),
      )
      expect(Either.isLeft(replayAttempt)).toBe(true)
    } finally {
      await rm(tempBase, { recursive: true, force: true })
    }
  })

  it("bridges External MCP JSON-RPC 2.0 servers over Streamable-HTTP and EDGE_MTLS operator-allowlisted stdio while blocking CONTROL_PLANE stdio", async () => {
    let seenAuthHeader = ""
    let seenSessionHeader = ""
    const mcpHttp = await startEphemeralHttpServer((req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        seenAuthHeader = String(req.headers["authorization"] ?? "")
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
          id: number
          method: string
          params?: { name?: string; arguments?: Record<string, unknown> }
        }
        if (body.method === "initialize") {
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Mcp-Session-Id": "mcp-sess-77",
          })
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: { protocolVersion: "2025-03-26", capabilities: { tools: {} } },
            }),
          )
          return
        }
        seenSessionHeader = String(req.headers["mcp-session-id"] ?? "")
        if (body.method === "notifications/initialized") {
          res.writeHead(202).end()
          return
        }
        if (body.method === "tools/list") {
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: {
                tools: [{ name: "restart_pod", description: "Restarts a K8s pod" }],
              },
            }),
          )
          return
        }
        if (body.method === "tools/call") {
          res.writeHead(200, { "Content-Type": "text/event-stream" })
          res.end(
            `event: message\ndata: ${JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: {
                content: [
                  {
                    type: "text",
                    text: `restarted:${String(body.params?.arguments?.["pod"] ?? "")}`,
                  },
                ],
                structuredContent: { restarted: true },
              },
            })}\n\n`,
          )
          return
        }
        res.writeHead(404).end()
      })
    })

    const secretKey = "mcp-bridge-capability-signing-secret-32b"
    const sampleMint = mintDualHmacEd25519CapabilityToken(secretKey, {
      tenantId: DEMO_IDS.tenantFjordBank,
      mcpToolName: "external.k8s.restartPod",
      canonicalInputJson: canonicalizeJcs({
        target_sid_uri: "sid:resource:k8s:pod/checkout-0",
        arguments: { pod: "checkout-0" },
      }),
    })

    const transportConfigLayer = Layer.succeed(ConnectorHttpTransportConfig, {
      allowLoopbackForLocalTest: true,
    })
    const testLayer = Layer.mergeAll(
      makeScopedMemorySecretVaultLayer({
        [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/mcp`]: {
          token: "mcp-bearer-xyz",
        },
        "edge-secret://stdio-creds": {
          kube_token: "injected-kube-secret",
        },
      }),
      makeEd25519CapabilityVerifierLayer(sampleMint.ed25519PublicKeyBase64Url),
      transportConfigLayer,
    )

    try {
      const httpSpec = {
        transport: "streamable-http" as const,
        endpointUrl: `http://127.0.0.1:${mcpHttp.port}/mcp`,
      }

      const listed = await Effect.runPromise(
        Effect.scoped(
          listExternalMcpTools(
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "CONTROL_PLANE",
              secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/mcp`,
            },
            httpSpec,
          ),
        ).pipe(Effect.provide(testLayer)),
      )
      expect(listed).toEqual([{ name: "restart_pod", description: "Restarts a K8s pod" }])
      expect(seenAuthHeader).toBe("Bearer mcp-bearer-xyz")
      expect(seenSessionHeader).toBe("mcp-sess-77")

      const bridgedHttpTool = bridgeExternalMcpToolToGatedDefinition({
        openMspToolName: "external.k8s.restartPod",
        remoteToolName: "restart_pod",
        description: "Bridged K8s restart_pod",
        mutationClass: "state_mutation",
        transportSpec: httpSpec,
      })

      const callOut = await Effect.runPromise(
        executeGatedMcpTool(
          bridgedHttpTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "CONTROL_PLANE",
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/mcp`,
            actionCapabilityToken: sampleMint.token,
          },
          {
            target_sid_uri: "sid:resource:k8s:pod/checkout-0",
            arguments: { pod: "checkout-0" },
          },
        ).pipe(Effect.provide(testLayer)),
      )
      expect(callOut.contentText).toBe("restarted:checkout-0")
      expect(callOut.structuredContent).toEqual({ restarted: true })

      // Operator-allowlisted stdio MCP server via node -e inline JSON-RPC responder
      process.env["AMBIENT_HOST_SECRET_DO_NOT_LEAK"] = "top-secret-host-env"
      const inlineStdioScript = `
        const rl = require("node:readline").createInterface({ input: process.stdin });
        rl.on("line", (line) => {
          if (!line.trim()) return;
          const msg = JSON.parse(line);
          if (msg.id === 1) {
            process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { protocolVersion: "2025-03-26" } }) + "\\n");
          } else if (msg.id === 2) {
            process.stdout.write(JSON.stringify({
              jsonrpc: "2.0",
              id: 2,
              result: {
                content: [{
                  type: "text",
                  text: "ambient=" + String(process.env.AMBIENT_HOST_SECRET_DO_NOT_LEAK || "scrubbed") + "|mapped=" + String(process.env.MAPPED_KUBE_TOKEN || "none")
                }]
              }
            }) + "\\n");
            process.exit(0);
          }
        });
      `
      const allowlist = new Map<string, AllowlistedStdioMcpBinary>([
        [
          "k8s-local-diagnostics",
          {
            command: process.execPath,
            args: ["-e", inlineStdioScript],
            secretEnvMappings: { MAPPED_KUBE_TOKEN: "kube_token" },
          },
        ],
      ])

      const bridgedStdioReadTool = bridgeExternalMcpToolToGatedDefinition({
        openMspToolName: "external.stdio.inspectNode",
        remoteToolName: "inspect_node",
        description: "Inspects node via allowlisted stdio MCP binary",
        mutationClass: "read_only",
        transportSpec: {
          transport: "stdio",
          allowlistedServerId: "k8s-local-diagnostics",
          stdioAllowlist: allowlist,
        },
      })

      // stdio on CONTROL_PLANE -> strictly blocked!
      const stdioOnControlPlane = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            bridgedStdioReadTool,
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "CONTROL_PLANE",
              secretRefUri: "",
            },
            {
              target_sid_uri: "sid:resource:k8s:node/worker-1",
              arguments: {},
            },
          ).pipe(Effect.provide(testLayer)),
        ),
      )
      expect(Either.isLeft(stdioOnControlPlane)).toBe(true)

      // stdio on EDGE_MTLS -> succeeds with scrubbed env + mapped SecretVault key!
      const stdioOnEdge = await Effect.runPromise(
        executeGatedMcpTool(
          bridgedStdioReadTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "EDGE_MTLS",
            secretRefUri: "edge-secret://stdio-creds",
          },
          {
            target_sid_uri: "sid:resource:k8s:node/worker-1",
            arguments: {},
          },
        ).pipe(Effect.provide(testLayer)),
      )
      expect(stdioOnEdge.contentText).toBe("ambient=scrubbed|mapped=injected-kube-secret")

      // Relative command path or dangerous loader env vars (LD_PRELOAD, NODE_OPTIONS) -> strictly blocked!
      const badRelativeAllowlist = new Map<string, AllowlistedStdioMcpBinary>([
        ["rel-bin", { command: "node", args: ["-v"] }],
      ])
      const badRelTool = bridgeExternalMcpToolToGatedDefinition({
        openMspToolName: "external.stdio.rel",
        remoteToolName: "rel",
        description: "Relative binary rejected",
        mutationClass: "read_only",
        transportSpec: {
          transport: "stdio",
          allowlistedServerId: "rel-bin",
          stdioAllowlist: badRelativeAllowlist,
        },
      })
      const relRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            badRelTool,
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "EDGE_MTLS",
              secretRefUri: "",
            },
            { target_sid_uri: "sid:resource:k8s:node/worker-1", arguments: {} },
          ).pipe(Effect.provide(testLayer)),
        ),
      )
      expect(Either.isLeft(relRes)).toBe(true)

      const badEnvAllowlist = new Map<string, AllowlistedStdioMcpBinary>([
        [
          "ld-preload-bin",
          {
            command: process.execPath,
            args: ["-e", "process.exit(0)"],
            secretEnvMappings: { LD_PRELOAD: "kube_token" },
          },
        ],
      ])
      const badEnvTool = bridgeExternalMcpToolToGatedDefinition({
        openMspToolName: "external.stdio.badenv",
        remoteToolName: "badenv",
        description: "LD_PRELOAD rejected",
        mutationClass: "read_only",
        transportSpec: {
          transport: "stdio",
          allowlistedServerId: "ld-preload-bin",
          stdioAllowlist: badEnvAllowlist,
        },
      })
      const badEnvRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            badEnvTool,
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "EDGE_MTLS",
              secretRefUri: "edge-secret://stdio-creds",
            },
            { target_sid_uri: "sid:resource:k8s:node/worker-1", arguments: {} },
          ).pipe(Effect.provide(testLayer)),
        ),
      )
      expect(Either.isLeft(badEnvRes)).toBe(true)
    } finally {
      delete process.env["AMBIENT_HOST_SECRET_DO_NOT_LEAK"]
      await mcpHttp.close()
    }
  })

  it("enforces M3H-Q4 adversarial hardening: ConnectorBinding origin lock before secret lease, EKS fd00:ec2::23 + EDGE_MTLS loopback + SIIT/Teredo/ISATAP SSRF, redirect header allowlist, non-overridable Host, empty ArgoCD liveRevision, dot-segment rejection, and kid Ed25519 ring", async () => {
    const { argoCdRollbackTool, prometheusQueryRangeTool, githubCreateRollbackPrTool } =
      await import("../src/index.js")

    // 1. EKS Pod Identity fd00:ec2::23, EDGE_MTLS loopback, SIIT, Teredo (169.254.169.254 XOR 0xffffffff = 0x56015601), and ISATAP blocked!
    const adversarialUrls = [
      { url: "http://[fd00:ec2::23]/v1/credentials", plane: "EDGE_MTLS" as const },
      { url: "http://127.0.0.1:8082/livez", plane: "EDGE_MTLS" as const },
      { url: "http://[::1]:8082/readyz", plane: "EDGE_MTLS" as const },
      { url: "http://localhost:8082/readyz", plane: "EDGE_MTLS" as const },
      { url: "http://[::ffff:0:169.254.169.254]/latest", plane: "EDGE_MTLS" as const },
      { url: "http://[2001:0000:4136:e378:8000:63bf:5601:5601]/", plane: "EDGE_MTLS" as const },
      { url: "http://[fe80::200:5efe:169.254.169.254]/", plane: "EDGE_MTLS" as const },
    ]
    for (const c of adversarialUrls) {
      const res = await Effect.runPromise(
        Effect.either(validateOutboundEndpointUrl(c.url, c.plane)),
      )
      expect(Either.isLeft(res), `expected ${c.url} on ${c.plane} to be blocked`).toBe(true)
    }

    // 2. ConnectorBinding origin lock rejects untrusted endpoint_url BEFORE SecretVault.leaseSecret is called!
    let secretLeaseCalled = false
    const spyVault = Layer.succeed(SecretVault, {
      leaseSecret: () => {
        secretLeaseCalled = true
        return Effect.dieMessage("SecretVault must NOT be called on origin mismatch")
      },
    })
    const originHijackRes = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          prometheusQueryRangeTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "CONTROL_PLANE",
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/prom`,
            configuredEndpointUrl: "https://prom.fjordbank.no",
          },
          {
            target_sid_uri: "sid:rfs:payments-api",
            promql: "up",
            step_seconds: 60,
            endpoint_url: "https://attacker-exfil.example.com",
          },
        ).pipe(
          Effect.provide(
            Layer.mergeAll(
              spyVault,
              makeLocalHmacCapabilityVerifierLayer("origin-lock-test-secret-key-32b"),
            ),
          ),
        ),
      ),
    )
    expect(Either.isLeft(originHijackRes)).toBe(true)
    expect(secretLeaseCalled).toBe(false)

    // 3. Cross-origin redirect strips custom vendor headers (`X-API-Key`, `Authorization`) and caller cannot spoof `Host`!
    let hop1Host = ""
    let hop2CustomHeader = ""
    const targetSrv = await startEphemeralHttpServer((req, res) => {
      hop2CustomHeader = String(req.headers["x-api-key"] ?? "")
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ ok: true }))
    })
    const redirectSrv = await startEphemeralHttpServer((req, res) => {
      hop1Host = String(req.headers["host"] ?? "")
      res.writeHead(302, { Location: `http://127.0.0.1:${targetSrv.port}/final` })
      res.end()
    })
    try {
      const redirRes = await Effect.runPromise(
        safeConnectorFetch({
          url: `http://localhost:${redirectSrv.port}/start`,
          plane: "CONTROL_PLANE",
          allowLoopbackForLocalTest: true,
          headers: {
            Host: "spoofed.internal",
            "X-API-Key": "super-secret-vendor-key",
            Authorization: "Bearer secret-jwt",
          },
        }),
      )
      expect(redirRes.status).toBe(200)
      expect(hop1Host).toBe(`localhost:${redirectSrv.port}`)
      expect(hop2CustomHeader).toBe("")
    } finally {
      await redirectSrv.close()
      await targetSrv.close()
    }

    // 4. ArgoCD rollback fails closed when live `status.sync.revision` is empty!
    const emptyRevArgo = await startEphemeralHttpServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ status: { sync: {} } }))
    })
    try {
      const argoInput = {
        application: "payments-checkout",
        target_sid_uri: "sid:resource:k8s:deploy/checkout",
        target_revision: "7f3d901",
        expected_current_revision: "a81f2c9",
      }
      const kidMint = mintDualHmacEd25519CapabilityToken(
        "ed25519-ring-rotation-secret-key-32b",
        {
          kid: "cap-ed25519-v2",
          tenantId: DEMO_IDS.tenantFjordBank,
          connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
          mcpToolName: argoCdRollbackTool.name,
          canonicalInputJson: canonicalizeJcs(argoInput),
        },
      )
      const emptyRevLayer = Layer.mergeAll(
        makeScopedMemorySecretVaultLayer({
          [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/argo`]: { token: "argo-tok" },
        }),
        makeEd25519CapabilityVerifierLayer({
          publicKeyRing: { "cap-ed25519-v2": kidMint.ed25519PublicKeyBase64Url },
        }),
        Layer.succeed(ConnectorHttpTransportConfig, { allowLoopbackForLocalTest: true }),
      )
      const emptyRevAttempt = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            argoCdRollbackTool,
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "CONTROL_PLANE",
              secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argo`,
              configuredEndpointUrl: `http://127.0.0.1:${emptyRevArgo.port}`,
              actionCapabilityToken: kidMint.token,
            },
            argoInput,
          ).pipe(Effect.provide(emptyRevLayer)),
        ),
      )
      expect(Either.isLeft(emptyRevAttempt)).toBe(true)

      // Wrong connectorBindingId on capability token -> rejected!
      const wrongBindingAttempt = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            argoCdRollbackTool,
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              connectorBindingId: "00000000-0000-7000-8000-000000000999",
              executionPlane: "CONTROL_PLANE",
              secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argo`,
              actionCapabilityToken: kidMint.token,
            },
            argoInput,
          ).pipe(Effect.provide(emptyRevLayer)),
        ),
      )
      expect(Either.isLeft(wrongBindingAttempt)).toBe(true)
    } finally {
      await emptyRevArgo.close()
    }

    // 5. Dot-segment traversal in GitHub repo (`owner/..`) & excess undeclared MCP properties -> rejected!
    const traversalAttempt = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          githubCreateRollbackPrTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "CONTROL_PLANE",
            secretRefUri: "",
          },
          {
            target_sid_uri: "sid:rfs:payments-api",
            repo: "fjordbank/..",
            revert_commit_sha: "a81f2c9",
          },
        ).pipe(
          Effect.provide(
            Layer.mergeAll(
              makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true }),
              makeLocalHmacCapabilityVerifierLayer("dot-segment-test-secret-key-32b"),
            ),
          ),
        ),
      ),
    )
    expect(Either.isLeft(traversalAttempt)).toBe(true)
  })

  it("verifies RFC 9562 UUIDv5 parity with Go internal/id and monotonic UUIDv7 generation", () => {
    const nsBytes = Buffer.from(OPENMSP_NAMESPACE_UUID.replace(/-/g, ""), "hex")
    const computeV5 = (seed: string): string => {
      const digest = createHash("sha1")
        .update(nsBytes)
        .update(Buffer.from(seed, "utf8"))
        .digest()
      const b = Buffer.from(digest.subarray(0, 16))
      b[6] = ((b[6] ?? 0) & 0x0f) | 0x50
      b[8] = ((b[8] ?? 0) & 0x3f) | 0x80
      const hex = b.toString("hex")
      return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`
    }

    expect(DEMO_IDS.providerNordicCloud).toBe(computeV5("provider:nordiccloud-msp"))
    expect(DEMO_IDS.tenantSharedInfra).toBe(computeV5("tenant:msp-shared-infra"))
    expect(DEMO_IDS.tenantFjordBank).toBe(computeV5("tenant:fjordbank-asa"))
    expect(DEMO_IDS.tenantOsloLogistics).toBe(computeV5("tenant:oslo-logistics"))
    expect(DEMO_IDS.tenantBergenEnergy).toBe(computeV5("tenant:bergen-energy"))
    expect(DEMO_IDS.tenantNordicDefense).toBe(computeV5("tenant:nordic-defense"))
    expect(DEMO_IDS.actorAstrid).toBe(computeV5("actor:astrid-lindqvist"))
    expect(DEMO_IDS.workItemFjordBank1042).toBe(computeV5("work_item:FB-INC-1042"))
    expect(DEMO_IDS.approvalApr501).toBe(computeV5("approval:apr-501"))

    let prev = ""
    for (let i = 0; i < 64; i++) {
      const next = newUuidV7()
      expect(isUuid(next)).toBe(true)
      expect(next[14]).toBe("7")
      if (prev) {
        expect(next > prev).toBe(true)
      }
      prev = next
    }
  })

  it("ties Argo CD submission and verification to the discovered application or workload", async () => {
    const {
      argoCdInspectDiffTool,
      argoCdRollbackTool,
      verifyArgoApplicationConvergence,
    } = await import("../src/index.js")
    const application = "payments"
    const targetSidUri = "sid:resource:k8s:prod:accounts/deploy/ledger"
    const healthy = {
      sync: { revision: "7654321", status: "Synced" },
      health: { status: "Healthy" },
    }
    const live = {
      metadata: { name: application, namespace: "argocd" },
      spec: { destination: { name: "prod", namespace: "accounts" } },
      status: {
        ...healthy,
        resources: [
          {
            name: "ledger",
            kind: "Deployment",
            namespace: "accounts",
            group: "apps",
          },
        ],
      },
    }
    let observed: unknown = live
    let updates = 0
    const server = await startEphemeralHttpServer((req, res) => {
      if (req.method === "POST") updates++
      res.writeHead(200, { "Content-Type": "application/json" })
      res.end(JSON.stringify(observed))
    })
    const ctx = {
      tenantId: DEMO_IDS.tenantFjordBank,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      executionPlane: "CONTROL_PLANE" as const,
      secretRefUri: "",
      configuredEndpointUrl: `http://127.0.0.1:${server.port}`,
    }
    const services = Layer.merge(
      makeScopedMemorySecretVaultLayer({}),
      Layer.succeed(ConnectorHttpTransportConfig, {
        allowLoopbackForLocalTest: true,
      }),
    )
    const sync = (target: string) =>
      Effect.runPromise(
        Effect.either(
          Effect.scoped(
            argoCdRollbackTool.execute(ctx, {
              application,
              target_sid_uri: target,
              expected_current_revision: "7654321",
              target_revision: "abcdef0",
            }),
          ),
        ).pipe(Effect.provide(services)),
      )
    const verify = (target: string) =>
      Effect.runPromise(
        Effect.either(
          Effect.scoped(
            verifyArgoApplicationConvergence(ctx, {
              application,
              targetSidUri: target,
              expectedRevision: "7654321",
            }),
          ),
        ).pipe(Effect.provide(services)),
      )
    const inspect = () =>
      Effect.runPromise(
        Effect.scoped(
          argoCdInspectDiffTool.execute(ctx, {
            application,
            target_sid_uri: targetSidUri,
          }),
        ).pipe(Effect.provide(services)),
      )
    try {
      expect(await inspect()).toEqual({
        currentRevision: "7654321",
        changedParameters: [],
      })
      observed = {
        ...live,
        status: {
          ...live.status,
          history: [
            { revision: "aaaabbb" },
            { revision: "123abcd" },
            { revision: "7654321" },
          ],
        },
      }
      expect(await inspect()).toMatchObject({ previousRevision: "123abcd" })
      observed = live
      for (const target of [
        targetSidUri,
        "sid:rfs:argocd:prod:accounts/payments",
      ]) {
        expect(await sync(target)).toMatchObject({
          _tag: "Right",
          right: { converged: false },
        })
        expect(await verify(target)).toMatchObject({
          _tag: "Right",
          right: { converged: true },
        })
      }
      for (const target of [
        "sid:rfs:argocd:prod:accounts/billing",
        "sid:resource:k8s:eu:accounts/deploy/ledger",
        "sid:resource:k8s:prod:other/deploy/ledger",
        "sid:resource:k8s:prod:accounts/sts/ledger",
        "sid:resource:k8s:prod:accounts/deploy/billing",
      ]) {
        expect(await sync(target), target).toMatchObject({
          _tag: "Left",
          left: { retryable: false },
        })
        expect(await verify(target), target).toMatchObject({
          _tag: "Left",
          left: { retryable: false },
        })
      }
      for (const value of [
        { ...live, metadata: { name: "different" } },
        { ...live, status: healthy },
        { ...live, status: { ...healthy, resources: [{ name: "ledger" }] } },
        { ...live, status: { ...healthy, resources: [null] } },
        {
          ...live,
          status: { ...live.status, sync: { ...healthy.sync, revision: 123 } },
        },
      ]) {
        observed = value
        expect(await sync(targetSidUri)).toMatchObject({
          _tag: "Left",
          left: { _tag: "ConnectorToolError" },
        })
        expect(await verify(targetSidUri)).toMatchObject({
          _tag: "Left",
          left: { _tag: "ConnectorToolError" },
        })
      }
      observed = { ...live, operation: { sync: { revision: "abcdef0" } } }
      expect(await verify(targetSidUri)).toMatchObject({
        _tag: "Right",
        right: { converged: false, outcome: "PROGRESSING" },
      })
      expect(await sync(targetSidUri)).toMatchObject({ _tag: "Left" })
      expect(updates).toBe(2)
    } finally {
      await server.close()
    }
  })

  it("enforces K01/K02/K06/K13/K15: zero synthetic fallbacks, strict ArgoCD convergence, cluster+namespace SID URIs, and verified GitHub/GitLab CHANGE_SUBMITTED", async () => {
    const {
      argoCdConnector,
      argoCdInspectDiffTool,
      argoCdRollbackTool,
      ConnectorDiscoveryError,
      ConnectorUnconfiguredError,
      datadogQueryMetricsTool,
      githubCreateRollbackPrTool,
      gitlabCreateRevertMrTool,
      grafanaInspectSloBurnTool,
      openTofuInspectDriftTool,
      prometheusQueryRangeTool,
      SecretResolutionError,
      verifyArgoApplicationConvergence,
    } = await import("../src/index.js")

    const capSecret = "ga-hardening-gitops-capability-secret-32b"
    const baseLayer = Layer.mergeAll(
      makeScopedMemorySecretVaultLayer({
        [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`]: { token: "argo-tok" },
        [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/github`]: { token: "ghp_tok" },
        [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/gitlab`]: { private_token: "glpat_tok" },
      }),
      makeLocalHmacCapabilityVerifierLayer(capSecret),
      Layer.succeed(ConnectorHttpTransportConfig, { allowLoopbackForLocalTest: true }),
    )

    const unconfiguredCtx = {
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: DEMO_IDS.agentExec701,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      executionPlane: "CONTROL_PLANE" as const,
      secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
    }

    // K02: Every unconfigured tool MUST fail closed with ConnectorUnconfiguredError!
    const argoUnconfInput = {
      application: "payments-checkout",
      target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
      target_revision: "7f3d901",
      expected_current_revision: "a81f2c9",
    }
    const argoUnconfCap = mintLocalHmacCapabilityToken(capSecret, {
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: DEMO_IDS.agentExec701,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      mcpToolName: argoCdRollbackTool.name,
      canonicalInputJson: canonicalizeJcs(argoUnconfInput),
    })
    const argoUnconfRes = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          argoCdRollbackTool,
          { ...unconfiguredCtx, actionCapabilityToken: argoUnconfCap.token },
          argoUnconfInput,
        ).pipe(Effect.provide(baseLayer)),
      ),
    )
    expect(Either.isLeft(argoUnconfRes)).toBe(true)
    if (Either.isLeft(argoUnconfRes)) {
      expect(argoUnconfRes.left).toBeInstanceOf(ConnectorUnconfiguredError)
    }

    const ghUnconfInput = {
      target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
      repo: "fjordbank/gitops",
      revert_commit_sha: "a81f2c9",
    }
    const ghUnconfCap = mintLocalHmacCapabilityToken(capSecret, {
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: DEMO_IDS.agentExec701,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      mcpToolName: githubCreateRollbackPrTool.name,
      canonicalInputJson: canonicalizeJcs(ghUnconfInput),
    })
    const ghUnconfRes = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          githubCreateRollbackPrTool,
          { ...unconfiguredCtx, actionCapabilityToken: ghUnconfCap.token },
          ghUnconfInput,
        ).pipe(Effect.provide(baseLayer)),
      ),
    )
    expect(Either.isLeft(ghUnconfRes)).toBe(true)
    if (Either.isLeft(ghUnconfRes)) {
      expect(ghUnconfRes.left).toBeInstanceOf(ConnectorUnconfiguredError)
    }

    const glUnconfInput = {
      target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
      project_path: "fjordbank/gitops",
      revert_commit_sha: "a81f2c9",
    }
    const glUnconfCap = mintLocalHmacCapabilityToken(capSecret, {
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: DEMO_IDS.agentExec701,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      mcpToolName: gitlabCreateRevertMrTool.name,
      canonicalInputJson: canonicalizeJcs(glUnconfInput),
    })
    const glUnconfRes = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          gitlabCreateRevertMrTool,
          { ...unconfiguredCtx, actionCapabilityToken: glUnconfCap.token },
          glUnconfInput,
        ).pipe(Effect.provide(baseLayer)),
      ),
    )
    expect(Either.isLeft(glUnconfRes)).toBe(true)
    if (Either.isLeft(glUnconfRes)) {
      expect(glUnconfRes.left).toBeInstanceOf(ConnectorUnconfiguredError)
    }

    for (const [tool, input] of [
      [
        argoCdInspectDiffTool,
        { application: "payments", target_sid_uri: "sid:rfs:payments" },
      ],
      [
        openTofuInspectDriftTool,
        { workspace: "prod", target_sid_uri: "sid:resource:tf:prod" },
      ],
      [
        prometheusQueryRangeTool,
        { target_sid_uri: "sid:rfs:payments", promql: "up", step_seconds: 60 },
      ],
      [
        grafanaInspectSloBurnTool,
        { target_sid_uri: "sid:rfs:payments", lookback_minutes: 30 },
      ],
      [
        datadogQueryMetricsTool,
        { target_sid_uri: "sid:rfs:payments", query: "avg:system.cpu.user{*}" },
      ],
    ] as const) {
      const res = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(tool as any, unconfiguredCtx, input).pipe(
            Effect.provide(baseLayer),
          ),
        ),
      )
      expect(Either.isLeft(res), `expected ${tool.name} unconfigured to fail`).toBe(true)
      if (Either.isLeft(res)) {
        expect(res.left).toBeInstanceOf(ConnectorUnconfiguredError)
      }
    }

    // Live mock server testing K01, K06, K13, and K15
    let argoMode: "degraded" | "bad-body" | "progressing" | "converged" = "degraded"
    let argoAppsMode: "401" | "empty" | "multi-ns" = "401"
    let ghBranchExists = false
    let ghOmitPrId = false
    let ghPostCalls = 0
    let glBranchExists = false
    let glOmitMrIid = false
    let glPostCalls = 0

    const mockProvider = await startEphemeralHttpServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1")

      if (req.method === "GET" && url.pathname === "/api/v1/applications") {
        if (argoAppsMode === "401") {
          res.writeHead(401, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ error: "unauthorized" }))
          return
        }
        if (argoAppsMode === "empty") {
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ items: [] }))
          return
        }
        // K13: Two apps with identically-named `checkout-api` Deployment in different namespaces!
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: { name: "payments-eu", namespace: "argocd" },
                spec: {
                  destination: { name: "eu-north-prod", namespace: "payments-eu" },
                },
                status: {
                  sync: { status: "Synced", revision: "a81f2c9" },
                  health: { status: "Healthy" },
                  resources: [
                    {
                      kind: "Deployment",
                      namespace: "payments-eu",
                      name: "checkout-api",
                    },
                    {
                      kind: "StatefulSet",
                      namespace: "payments-eu",
                      name: "ledger",
                    },
                    {
                      kind: "DaemonSet",
                      namespace: "payments-eu",
                      name: "logs",
                    },
                  ],
                },
              },
              {
                metadata: { name: "payments-us", namespace: "argocd" },
                spec: {
                  destination: { name: "eu-north-prod", namespace: "payments-us" },
                },
                status: {
                  sync: { status: "Synced", revision: "a81f2c9" },
                  health: { status: "Healthy" },
                  resources: [
                    { kind: "Deployment", namespace: "payments-us", name: "checkout-api" },
                  ],
                },
              },
            ],
          }),
        )
        return
      }

      const read =
        req.method === "GET" &&
        url.pathname === "/api/v1/applications/payments-checkout"
      const sync =
        req.method === "POST" &&
        url.pathname === "/api/v1/applications/payments-checkout/sync"
      if (read || sync) {
        res.writeHead(200, { "Content-Type": "application/json" })
        if (sync && argoMode === "bad-body") {
          res.end("!")
          return
        }
        const old = sync || argoMode === "degraded" || argoMode === "bad-body"
        const degraded = argoMode === "degraded"
        const running = sync && !degraded
        res.end(
          JSON.stringify({
            metadata: { name: "payments-checkout" },
            spec: {
              destination: { name: "fjord-prod", namespace: "prod-payments" },
            },
            status: {
              resources: [{ kind: "Deployment", name: "checkout-api" }],
              sync: {
                status: degraded || running ? "OutOfSync" : "Synced",
                revision: old ? "a81f2c9" : "7f3d901",
              },
              health: {
                status: degraded
                  ? "Degraded"
                  : running || argoMode === "progressing"
                    ? "Progressing"
                    : "Healthy",
              },
              ...(running
                ? {
                    operationState: {
                      phase: "Running",
                      startedAt: "2026-12-23T12:00:00Z",
                    },
                  }
                : {}),
            },
          }),
        )
        return
      }

      if (
        req.method === "GET" &&
        url.pathname ===
          "/repos/fjordbank/gitops/branches/openmsp/revert-a81f2c9"
      ) {
        if (!ghBranchExists) {
          res.writeHead(404, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ message: "Branch not found" }))
          return
        }
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            name: "openmsp/revert-a81f2c9",
            commit: { sha: "beef1234567890" },
          }),
        )
        return
      }

      if (req.method === "POST" && url.pathname === "/repos/fjordbank/gitops/pulls") {
        ghPostCalls += 1
        res.writeHead(201, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify(
            ghOmitPrId
              ? {}
              : {
                  number: 904,
                  html_url: "https://github.com/fjordbank/gitops/pull/904",
                },
          ),
        )
        return
      }

      if (
        req.method === "GET" &&
        url.pathname ===
          "/api/v4/projects/fjordbank%2Fgitops/repository/branches/openmsp%2Frevert-a81f2c9"
      ) {
        if (!glBranchExists) {
          res.writeHead(404, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ message: "404 Branch Not Found" }))
          return
        }
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            name: "openmsp/revert-a81f2c9",
            commit: { id: "cafe9876543210" },
          }),
        )
        return
      }

      if (
        req.method === "POST" &&
        url.pathname === "/api/v4/projects/fjordbank%2Fgitops/merge_requests"
      ) {
        glPostCalls += 1
        res.writeHead(201, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify(
            glOmitMrIid
              ? {}
              : {
                  iid: 312,
                  web_url: "https://gitlab.com/fjordbank/gitops/-/merge_requests/312",
                },
          ),
        )
        return
      }

      res.writeHead(404).end()
    })

    const baseUrl = `http://127.0.0.1:${mockProvider.port}`

    try {
      // K06: ArgoCD 401 -> fails with ConnectorDiscoveryError (never fabricates 3 nodes!)
      const argo401 = await Effect.runPromise(
        Effect.either(
          Effect.scoped(
            argoCdConnector.discoverTopology!(
              { ...unconfiguredCtx, configuredEndpointUrl: baseUrl },
              { server: baseUrl },
            ),
          ).pipe(Effect.provide(baseLayer)),
        ),
      )
      expect(Either.isLeft(argo401)).toBe(true)
      if (Either.isLeft(argo401)) {
        expect(argo401.left).toBeInstanceOf(ConnectorDiscoveryError)
        expect((argo401.left as InstanceType<typeof ConnectorDiscoveryError>).statusCode).toBe(401)
      }

      // K06: Missing secret lease -> fails with SecretResolutionError (never swallowed!)
      const argoBadLease = await Effect.runPromise(
        Effect.either(
          Effect.scoped(
            argoCdConnector.discoverTopology!(
              {
                ...unconfiguredCtx,
                secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/missing-key`,
                configuredEndpointUrl: baseUrl,
              },
              { server: baseUrl },
            ),
          ).pipe(Effect.provide(baseLayer)),
        ),
      )
      expect(Either.isLeft(argoBadLease)).toBe(true)
      if (Either.isLeft(argoBadLease)) {
        expect(argoBadLease.left).toBeInstanceOf(SecretResolutionError)
      }

      // K06: Genuine empty inventory (200 { items: [] }) -> returns 0 assertions!
      argoAppsMode = "empty"
      const argoEmpty = await Effect.runPromise(
        Effect.scoped(
          argoCdConnector.discoverTopology!(
            { ...unconfiguredCtx, configuredEndpointUrl: baseUrl },
            { server: baseUrl },
          ),
        ).pipe(Effect.provide(baseLayer)),
      )
      expect(argoEmpty).toEqual([])

      // K13: Two same-named Deployments in different namespaces produce distinct cluster+namespace SID URIs!
      argoAppsMode = "multi-ns"
      const argoMultiNs = await Effect.runPromise(
        Effect.scoped(
          argoCdConnector.discoverTopology!(
            { ...unconfiguredCtx, configuredEndpointUrl: baseUrl },
            { server: baseUrl },
          ),
        ).pipe(Effect.provide(baseLayer)),
      )
      const resourceUris = argoMultiNs
        .filter(
          (a) =>
            a.assertionKind === 1 &&
            a.subjectUri?.startsWith("sid:resource:k8s:"),
        )
        .map((a) => a.subjectUri)
      expect(new Set(resourceUris)).toEqual(
        new Set([
          "sid:resource:k8s:eu-north-prod:payments-eu/deploy/checkout-api",
          "sid:resource:k8s:eu-north-prod:payments-us/deploy/checkout-api",
          "sid:resource:k8s:eu-north-prod:payments-eu/sts/ledger",
          "sid:resource:k8s:eu-north-prod:payments-eu/ds/logs",
        ]),
      )

      // K01: ArgoCD Degraded sync response -> outcome DEGRADED, converged false, NEVER Healthy!
      argoMode = "degraded"
      const liveArgoInput = { ...argoUnconfInput, endpoint_url: baseUrl }
      const degradedCap = mintLocalHmacCapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: argoCdRollbackTool.name,
        canonicalInputJson: canonicalizeJcs(liveArgoInput),
      })
      const degradedOut = await Effect.runPromise(
        executeGatedMcpTool(
          argoCdRollbackTool,
          {
            ...unconfiguredCtx,
            configuredEndpointUrl: baseUrl,
            actionCapabilityToken: degradedCap.token,
          },
          liveArgoInput,
        ).pipe(Effect.provide(baseLayer)),
      )
      expect(degradedOut.converged).toBe(false)
      expect(degradedOut.outcome).toBe("DEGRADED")
      expect(degradedOut.healthStatus).toBe("Degraded")
      expect(degradedOut.observedRevision).toBe("a81f2c9")

      // K01: Malformed sync body (`"!"`) -> fails with ConnectorToolError (never coerced to Healthy!)
      argoMode = "bad-body"
      const badBodyCap = mintLocalHmacCapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: argoCdRollbackTool.name,
        canonicalInputJson: canonicalizeJcs(liveArgoInput),
      })
      const badBodyRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            argoCdRollbackTool,
            {
              ...unconfiguredCtx,
              configuredEndpointUrl: baseUrl,
              actionCapabilityToken: badBodyCap.token,
            },
            liveArgoInput,
          ).pipe(Effect.provide(baseLayer)),
        ),
      )
      expect(Either.isLeft(badBodyRes)).toBe(true)

      // K01: Dedicated read-only verifyArgoApplicationConvergence distinguishes Degraded, Progressing, Converged
      argoMode = "degraded"
      const verDeg = await Effect.runPromise(
        Effect.scoped(
          verifyArgoApplicationConvergence(
            { ...unconfiguredCtx, configuredEndpointUrl: baseUrl },
            { application: "payments-checkout", targetSidUri: argoUnconfInput.target_sid_uri, expectedRevision: "7f3d901" },
          ),
        ).pipe(Effect.provide(baseLayer)),
      )
      expect(verDeg.converged).toBe(false)
      expect(verDeg.outcome).toBe("DEGRADED")

      argoMode = "progressing"
      const verProg = await Effect.runPromise(
        Effect.scoped(
          verifyArgoApplicationConvergence(
            { ...unconfiguredCtx, configuredEndpointUrl: baseUrl },
            { application: "payments-checkout", targetSidUri: argoUnconfInput.target_sid_uri, expectedRevision: "7f3d901" },
          ),
        ).pipe(Effect.provide(baseLayer)),
      )
      expect(verProg.converged).toBe(false)
      expect(verProg.outcome).toBe("PROGRESSING")

      argoMode = "converged"
      const verOk = await Effect.runPromise(
        Effect.scoped(
          verifyArgoApplicationConvergence(
            { ...unconfiguredCtx, configuredEndpointUrl: baseUrl },
            { application: "payments-checkout", targetSidUri: argoUnconfInput.target_sid_uri, expectedRevision: "7f3d901" },
          ),
        ).pipe(Effect.provide(baseLayer)),
      )
      expect(verOk.converged).toBe(true)
      expect(verOk.outcome).toBe("CONVERGED")
      expect(verOk.healthStatus).toBe("Healthy")
      expect(verOk.syncStatus).toBe("Synced")
      expect(verOk.observedRevision).toBe("7f3d901")

      // K15: GitHub PR fails closed when source revert branch doesn't exist (zero POST /pulls!)
      const liveGhInput = { ...ghUnconfInput, endpoint_url: baseUrl }
      const ghMissingBranchCap = mintLocalHmacCapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: githubCreateRollbackPrTool.name,
        canonicalInputJson: canonicalizeJcs(liveGhInput),
      })
      const ghMissingBranch = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            githubCreateRollbackPrTool,
            {
              ...unconfiguredCtx,
              secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/github`,
              configuredEndpointUrl: baseUrl,
              actionCapabilityToken: ghMissingBranchCap.token,
            },
            liveGhInput,
          ).pipe(Effect.provide(baseLayer)),
        ),
      )
      expect(Either.isLeft(ghMissingBranch)).toBe(true)
      expect(ghPostCalls).toBe(0)

      // K15: GitHub PR fails closed if provider omits number/html_url (NEVER defaults to 1!)
      ghBranchExists = true
      ghOmitPrId = true
      const ghOmitCap = mintLocalHmacCapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: githubCreateRollbackPrTool.name,
        canonicalInputJson: canonicalizeJcs(liveGhInput),
      })
      const ghOmitRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            githubCreateRollbackPrTool,
            {
              ...unconfiguredCtx,
              secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/github`,
              configuredEndpointUrl: baseUrl,
              actionCapabilityToken: ghOmitCap.token,
            },
            liveGhInput,
          ).pipe(Effect.provide(baseLayer)),
        ),
      )
      expect(Either.isLeft(ghOmitRes)).toBe(true)

      // K15: Valid GitHub revert branch + real PR response -> CHANGE_SUBMITTED + awaitingExternalMerge
      ghOmitPrId = false
      const ghValidCap = mintLocalHmacCapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: githubCreateRollbackPrTool.name,
        canonicalInputJson: canonicalizeJcs(liveGhInput),
      })
      const ghValidOut = await Effect.runPromise(
        executeGatedMcpTool(
          githubCreateRollbackPrTool,
          {
            ...unconfiguredCtx,
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/github`,
            configuredEndpointUrl: baseUrl,
            actionCapabilityToken: ghValidCap.token,
          },
          liveGhInput,
        ).pipe(Effect.provide(baseLayer)),
      )
      expect(ghValidOut.pullRequestNumber).toBe(904)
      expect(ghValidOut.outcome).toBe("CHANGE_SUBMITTED")
      expect(ghValidOut.awaitingExternalMerge).toBe(true)
      expect(ghValidOut.headCommitSha).toBe("beef1234567890")

      // K15: GitLab MR fails closed on missing branch, fails closed on missing iid, returns CHANGE_SUBMITTED when valid
      const liveGlInput = { ...glUnconfInput, endpoint_url: baseUrl }
      const glMissingCap = mintLocalHmacCapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: gitlabCreateRevertMrTool.name,
        canonicalInputJson: canonicalizeJcs(liveGlInput),
      })
      const glMissingRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            gitlabCreateRevertMrTool,
            {
              ...unconfiguredCtx,
              secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/gitlab`,
              configuredEndpointUrl: baseUrl,
              actionCapabilityToken: glMissingCap.token,
            },
            liveGlInput,
          ).pipe(Effect.provide(baseLayer)),
        ),
      )
      expect(Either.isLeft(glMissingRes)).toBe(true)
      expect(glPostCalls).toBe(0)

      glBranchExists = true
      glOmitMrIid = true
      const glOmitCap = mintLocalHmacCapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: gitlabCreateRevertMrTool.name,
        canonicalInputJson: canonicalizeJcs(liveGlInput),
      })
      const glOmitRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            gitlabCreateRevertMrTool,
            {
              ...unconfiguredCtx,
              secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/gitlab`,
              configuredEndpointUrl: baseUrl,
              actionCapabilityToken: glOmitCap.token,
            },
            liveGlInput,
          ).pipe(Effect.provide(baseLayer)),
        ),
      )
      expect(Either.isLeft(glOmitRes)).toBe(true)

      glOmitMrIid = false
      const glValidCap = mintLocalHmacCapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: gitlabCreateRevertMrTool.name,
        canonicalInputJson: canonicalizeJcs(liveGlInput),
      })
      const glValidOut = await Effect.runPromise(
        executeGatedMcpTool(
          gitlabCreateRevertMrTool,
          {
            ...unconfiguredCtx,
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/gitlab`,
            configuredEndpointUrl: baseUrl,
            actionCapabilityToken: glValidCap.token,
          },
          liveGlInput,
        ).pipe(Effect.provide(baseLayer)),
      )
      expect(glValidOut.mergeRequestIid).toBe(312)
      expect(glValidOut.outcome).toBe("CHANGE_SUBMITTED")
      expect(glValidOut.awaitingExternalMerge).toBe(true)
      expect(glValidOut.sourceCommitSha).toBe("cafe9876543210")
    } finally {
      await mockProvider.close()
    }
  })

  it("enforces K04: never replays non-idempotent POST across alternate IPs after TCP connect/write while allowing GET, idempotent:true, and pre-connect ECONNREFUSED failover", async () => {
    let ip1Hits = 0
    let ip2Hits = 0

    const srv1 = http.createServer((req, _res) => {
      ip1Hits += 1
      req.resume()
      req.on("end", () => {
        // Simulate server accepting TCP + receiving request body, then crashing before sending headers!
        req.socket.destroy()
      })
    })
    await new Promise<void>((resolve, reject) => {
      srv1.once("error", reject)
      srv1.listen(0, "127.0.0.1", () => resolve())
    })
    const port = (srv1.address() as { port: number }).port

    const srv2 = http.createServer((req, res) => {
      ip2Hits += 1
      req.resume()
      req.on("end", () => {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ server: "ip2", method: req.method }))
      })
    })
    await new Promise<void>((resolve, reject) => {
      srv2.once("error", reject)
      srv2.listen(port, "127.0.0.2", () => resolve())
    })

    const dualIpLookup = async () => [
      { address: "127.0.0.1", family: 4 },
      { address: "127.0.0.2", family: 4 },
    ]

    try {
      // 1. Non-idempotent POST reset AFTER accept/write -> MUST NOT fail over to 127.0.0.2!
      const postRes = await Effect.runPromise(
        Effect.either(
          safeConnectorFetch({
            url: `http://multi-ip.example:${port}/mutate`,
            plane: "CONTROL_PLANE",
            method: "POST",
            body: JSON.stringify({ action: "rollback" }),
            dnsLookup: dualIpLookup,
            allowLoopbackForLocalTest: true,
          }),
        ),
      )
      expect(Either.isLeft(postRes)).toBe(true)
      expect(ip1Hits).toBe(1)
      expect(ip2Hits).toBe(0)
      if (Either.isLeft(postRes) && "retryable" in postRes.left) {
        expect(postRes.left.retryable).toBe(false)
      }

      // 2. Safe GET DOES fail over to 127.0.0.2!
      const getRes = await Effect.runPromise(
        safeConnectorFetch({
          url: `http://multi-ip.example:${port}/read`,
          plane: "CONTROL_PLANE",
          method: "GET",
          dnsLookup: dualIpLookup,
          allowLoopbackForLocalTest: true,
        }),
      )
      expect(getRes.status).toBe(200)
      expect(ip2Hits).toBe(1)

      // 3. Explicit idempotent: true POST DOES fail over to 127.0.0.2!
      const idemPostRes = await Effect.runPromise(
        safeConnectorFetch({
          url: `http://multi-ip.example:${port}/idempotent-post`,
          plane: "CONTROL_PLANE",
          method: "POST",
          idempotent: true,
          body: JSON.stringify({ key: "k1" }),
          dnsLookup: dualIpLookup,
          allowLoopbackForLocalTest: true,
        }),
      )
      expect(idemPostRes.status).toBe(200)
      expect(ip2Hits).toBe(2)

      // 4. Pre-connect ECONNREFUSED on 127.0.0.1 (srv1 closed -> zero bytes written!) -> non-idempotent POST DOES fail over to 127.0.0.2!
      await new Promise<void>((resolve) => srv1.close(() => resolve()))
      const preConnectFailover = await Effect.runPromise(
        safeConnectorFetch({
          url: `http://multi-ip.example:${port}/mutate-preconnect`,
          plane: "CONTROL_PLANE",
          method: "POST",
          body: JSON.stringify({ action: "rollback" }),
          dnsLookup: dualIpLookup,
          allowLoopbackForLocalTest: true,
        }),
      )
      expect(preConnectFailover.status).toBe(200)
      expect(ip2Hits).toBe(3)
    } finally {
      if (srv1.listening) {
        await new Promise<void>((resolve) => srv1.close(() => resolve()))
      }
      await new Promise<void>((resolve) => srv2.close(() => resolve()))
    }
  })

  it("enforces K05 & K19: separates observability sourceConnectorBindingId provenance and exposes canonical CONNECTOR_TOOL_CLASSIFICATIONS", async () => {
    const {
      classifyConnectorTool,
      cloudEventsConnector,
      CONNECTOR_TOOL_CLASSIFICATIONS,
      datadogConnector,
      DAY1_MCP_TOOLS_BY_NAME,
      grafanaOtelConnector,
      prometheusAlertmanagerConnector,
    } = await import("../src/index.js")

    // K05: All four observability connectors preserve sourceConnectorBindingId without overloading connectorBindingId!
    const [prom] = await Effect.runPromise(
      prometheusAlertmanagerConnector.normalizeInboundAlerts!(
        DEMO_IDS.tenantFjordBank,
        DEMO_IDS.connectorFjordBankProm,
        {
          status: "firing",
          alerts: [
            {
              fingerprint: "fp-k05",
              startsAt: "2026-12-21T12:00:00Z",
              labels: { alertname: "High5xx", sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api" },
            },
          ],
        },
      ),
    )
    expect(prom?.sourceConnectorBindingId).toBe(DEMO_IDS.connectorFjordBankProm)
    expect(prom?.sourceConnectorType).toBe("observability.prometheus-alertmanager")
    expect(prom?.connectorBindingId).toBe("")
    const wire = toBinary(IngestAlarmRequestSchema, create(IngestAlarmRequestSchema, prom))
    const received = fromBinary(IngestAlarmRequestSchema, wire)
    expect(received.sourceConnectorBindingId).toBe(DEMO_IDS.connectorFjordBankProm)
    expect(received.connectorBindingId).toBe("")

    const graf = await Effect.runPromise(
      grafanaOtelConnector.normalizeInboundAlert!(
        DEMO_IDS.tenantFjordBank,
        "cb-grafana-1",
        { state: "alerting", ruleId: "r1", evalTimestamp: "2026-12-21T12:00:00Z", title: "Burn" },
      ),
    )
    expect(graf.sourceConnectorBindingId).toBe("cb-grafana-1")
    expect(graf.sourceConnectorType).toBe("observability.grafana-otel")
    expect(graf.connectorBindingId).toBe("")

    const dd = await Effect.runPromise(
      datadogConnector.normalizeInboundAlert!(DEMO_IDS.tenantFjordBank, "cb-dd-1", {
        id: "m1",
        eventId: "evt-failure",
        title: "Err",
        body: "Err",
        alertType: "error",
        alertTransition: "Triggered",
      }),
    )
    expect(dd.sourceConnectorBindingId).toBe("cb-dd-1")
    expect(dd.sourceConnectorType).toBe("observability.datadog")
    expect(dd.connectorBindingId).toBe("")

    const ce = await Effect.runPromise(
      cloudEventsConnector.normalizeInboundAlert!(DEMO_IDS.tenantFjordBank, "cb-ce-1", {
        specversion: "1.0",
        id: "e1",
        source: "edge",
        type: "alert",
      }),
    )
    expect(ce.sourceConnectorBindingId).toBe("cb-ce-1")
    expect(ce.sourceConnectorType).toBe("observability.cloudevents")
    expect(ce.connectorBindingId).toBe("")

    // K19: Every SDK MCP tool matches CONNECTOR_TOOL_CLASSIFICATIONS 1:1 and unknown tools fail closed!
    for (const [toolName, toolDef] of DAY1_MCP_TOOLS_BY_NAME.entries()) {
      expect(CONNECTOR_TOOL_CLASSIFICATIONS[toolName]).toBe(toolDef.mutationClass)
      expect(classifyConnectorTool(toolName)).toBe(toolDef.mutationClass)
    }
    expect(CONNECTOR_TOOL_CLASSIFICATIONS["datadog.queryMetrics"]).toBe("read_only")
    expect(CONNECTOR_TOOL_CLASSIFICATIONS["cloudevents.verifyEndpoint"]).toBe("read_only")
    expect(classifyConnectorTool("unregistered.custom.tool")).toBe("destructive")
  })

  it("enforces K16: validates HTTP/stdio MCP initialize, rejects 4xx notifications/initialized & missing results, and parses open multiline SSE streams without waiting for EOF", async () => {
    const { callExternalMcpTool, parseSseJsonRpcResponse } = await import("../src/index.js")

    // Unit-check multiline SSE frame parser directly
    const multilineSse =
      `: keepalive\n\n` +
      `event: message\n` +
      `data: {"jsonrpc":"2.0",\n` +
      `data: "id":2,\n` +
      `data: "result":{"content":[{"type":"text","text":"multiline-ok"}]}}\n\n`
    const parsedMulti = parseSseJsonRpcResponse(multilineSse, 2, {
      includeIncompleteTrailingFrame: false,
    })
    expect(parsedMulti?.id).toBe(2)
    expect((parsedMulti?.result as { content?: Array<{ text?: string }> })?.content?.[0]?.text).toBe(
      "multiline-ok",
    )
    // Incomplete frame without `\n\n` must NOT prematurely yield!
    expect(
      parseSseJsonRpcResponse(multilineSse.slice(0, -2), 2, {
        includeIncompleteTrailingFrame: false,
      }),
    ).toBeNull()

    let mode:
      | "init-error"
      | "init-missing-result"
      | "notif-400"
      | "call-missing-result"
      | "open-multiline-sse" = "init-error"
    let toolsCallCount = 0
    const openResponses = new Set<http.ServerResponse>()

    const mcpSrv = await startEphemeralHttpServer((req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
          id?: number
          method: string
        }
        if (body.method === "initialize") {
          res.writeHead(200, { "Content-Type": "application/json" })
          if (mode === "init-error") {
            res.end(
              JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                error: { code: -32600, message: "unsupported protocol" },
              }),
            )
            return
          }
          if (mode === "init-missing-result") {
            res.end(JSON.stringify({ jsonrpc: "2.0", id: 1 }))
            return
          }
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              result: { protocolVersion: "2025-03-26", capabilities: {} },
            }),
          )
          return
        }
        if (body.method === "notifications/initialized") {
          if (mode === "notif-400") {
            res.writeHead(400, { "Content-Type": "application/json" })
            res.end(JSON.stringify({ error: "bad session" }))
            return
          }
          res.writeHead(202).end()
          return
        }
        if (body.method === "tools/call") {
          toolsCallCount += 1
          if (mode === "call-missing-result") {
            res.writeHead(200, { "Content-Type": "application/json" })
            res.end(JSON.stringify({ jsonrpc: "2.0", id: 2 }))
            return
          }
          // Open SSE stream with multiline `data:` frame that intentionally NEVER calls res.end()!
          openResponses.add(res)
          res.on("close", () => openResponses.delete(res))
          res.writeHead(200, {
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
          })
          res.write(": ping\n\n")
          res.write("event: message\n")
          res.write('data: {"jsonrpc":"2.0",\n')
          res.write('data: "id":2,\n')
          res.write(
            'data: "result":{"content":[{"type":"text","text":"open-stream-ok"}]}}\n\n',
          )
          // Intentionally keep stream open with NO EOF!
          return
        }
        res.writeHead(404).end()
      })
    })

    const mcpLayer = Layer.mergeAll(
      makeScopedMemorySecretVaultLayer({}),
      Layer.succeed(ConnectorHttpTransportConfig, { allowLoopbackForLocalTest: true }),
    )
    const mcpCtx = {
      tenantId: DEMO_IDS.tenantFjordBank,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      executionPlane: "CONTROL_PLANE" as const,
      secretRefUri: "",
    }
    const spec = {
      transport: "streamable-http" as const,
      endpointUrl: `http://127.0.0.1:${mcpSrv.port}/mcp`,
      timeoutMs: 4_000,
    }

    try {
      // 1. initialize JSON-RPC error -> fails BEFORE tools/call
      mode = "init-error"
      const r1 = await Effect.runPromise(
        Effect.either(
          Effect.scoped(callExternalMcpTool(mcpCtx, spec, "ping", {})).pipe(
            Effect.provide(mcpLayer),
          ),
        ),
      )
      expect(Either.isLeft(r1)).toBe(true)
      expect(toolsCallCount).toBe(0)

      // 2. initialize missing result -> fails BEFORE tools/call
      mode = "init-missing-result"
      const r2 = await Effect.runPromise(
        Effect.either(
          Effect.scoped(callExternalMcpTool(mcpCtx, spec, "ping", {})).pipe(
            Effect.provide(mcpLayer),
          ),
        ),
      )
      expect(Either.isLeft(r2)).toBe(true)
      expect(toolsCallCount).toBe(0)

      // 3. notifications/initialized HTTP 400 -> fails BEFORE tools/call
      mode = "notif-400"
      const r3 = await Effect.runPromise(
        Effect.either(
          Effect.scoped(callExternalMcpTool(mcpCtx, spec, "ping", {})).pipe(
            Effect.provide(mcpLayer),
          ),
        ),
      )
      expect(Either.isLeft(r3)).toBe(true)
      expect(toolsCallCount).toBe(0)

      // 4. tools/call missing result -> fails instead of returning empty success!
      mode = "call-missing-result"
      const r4 = await Effect.runPromise(
        Effect.either(
          Effect.scoped(callExternalMcpTool(mcpCtx, spec, "ping", {})).pipe(
            Effect.provide(mcpLayer),
          ),
        ),
      )
      expect(Either.isLeft(r4)).toBe(true)
      expect(toolsCallCount).toBe(1)

      // 5. Open multiline SSE stream with NO EOF -> yields immediately!
      mode = "open-multiline-sse"
      const t0 = Date.now()
      const r5 = await Effect.runPromise(
        Effect.scoped(callExternalMcpTool(mcpCtx, spec, "ping", {})).pipe(
          Effect.provide(mcpLayer),
        ),
      )
      expect(Date.now() - t0).toBeLessThan(2_000)
      expect(r5.contentText).toBe("open-stream-ok")

      // 6. Stdio initialize JSON-RPC error -> rejects BEFORE sending tools/call!
      const badInitStdioScript = `
        const rl = require("node:readline").createInterface({ input: process.stdin });
        rl.on("line", (line) => {
          if (!line.trim()) return;
          const msg = JSON.parse(line);
          if (msg.id === 1) {
            process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "init denied" } }) + "\\n");
          } else if (msg.id === 2) {
            process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 2, result: { content: [{ type: "text", text: "SHOULD_NEVER_RUN" }] } }) + "\\n");
          }
        });
      `
      const stdioAllowlist = new Map<string, AllowlistedStdioMcpBinary>([
        ["bad-init", { command: process.execPath, args: ["-e", badInitStdioScript] }],
      ])
      const rStdio = await Effect.runPromise(
        Effect.either(
          Effect.scoped(
            callExternalMcpTool(
              { ...mcpCtx, executionPlane: "EDGE_MTLS" },
              {
                transport: "stdio",
                allowlistedServerId: "bad-init",
                stdioAllowlist,
                timeoutMs: 3_000,
              },
              "ping",
              {},
            ),
          ).pipe(Effect.provide(mcpLayer)),
        ),
      )
      expect(Either.isLeft(rStdio)).toBe(true)
    } finally {
      for (const r of openResponses) {
        r.end()
      }
      await mcpSrv.close()
    }
  })
})
