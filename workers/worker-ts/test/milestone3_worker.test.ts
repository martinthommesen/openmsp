import { DeterministicSreReasoningLayer } from "./deterministic_reasoning.js"
import { providerJournal } from "./provider_journal.js"
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto"
import * as http from "node:http"

import { createRouterTransport } from "@connectrpc/connect"
import {
  canonicalizeJcs,
  ConnectorHttpTransportConfig,
  executeGatedMcpTool,
  makeEd25519CapabilityVerifierLayer,
  makeScopedMemorySecretVaultLayer,
  mintDualHmacEd25519CapabilityToken,
} from "@openmsp/connector-sdk"
import {
  AssertionKind,
  CatalogService,
  DEMO_IDS,
  makeClientsFromTransport,
  OpenMspRpc,
  PartyService,
  TopologyService,
} from "@openmsp/rpc-contracts"
import { defaultPayloadConverter } from "@temporalio/common"
import { Effect, Either, Layer, Redacted } from "effect"
import { describe, expect, it } from "vitest"

import {
  argoCdConnector,
  argoCdRollbackTool,
  createHttpTemporalDekKmsClient,
  createOpenMspTemporalActivities,
  githubCreateRollbackPrTool,
  gitlabCreateRevertMrTool,
  makeOpenAiCompatibleTriageReasoningLayer,
  METADATA_ENCODING_KEY,
  METADATA_ENCRYPTED_V1,
  METADATA_TENANT_ID_KEY,
  OpenMspTenantPayloadCodec,
  planServiceOrderTopologicalWaves,
  prometheusQueryRangeTool,
  scrubUntrustedTelemetryPii,
  temporalDekAad,
  TriageReasoningModel,
} from "../src/index.js"

const startLocalServer = async (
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

describe("Milestone 3 @openmsp/worker-ts: Live HTTP Connectors, @effect/ai, Tenant-KEK PayloadCodec & DAG Saga", () => {
  it("executes real DNS-pinned HTTP calls for Prometheus, ArgoCD (with live revision precondition check + topology discovery), GitHub, and GitLab", async () => {
    let argoCurrentRev = "a81f2c9"
    let argoSyncCalls = 0
    let seenArgoAuth = ""

    const mockUpstream = await startLocalServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1")
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        // 1. Prometheus /api/v1/query_range
        if (url.pathname === "/api/v1/query_range") {
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              status: "success",
              data: {
                resultType: "matrix",
                result: [
                  {
                    metric: { __name__: "http_requests_5xx_ratio" },
                    values: [
                      [1700000000, "0.02"],
                      [1700000060, "0.412"],
                    ],
                  },
                ],
              },
            }),
          )
          return
        }

        // 2. ArgoCD /api/v1/applications list (live topology discovery)
        if (req.method === "GET" && url.pathname === "/api/v1/applications") {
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
                  sync: { status: "Synced", revision: argoCurrentRev },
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

      // 3. ArgoCD GET /api/v1/applications/payments-checkout
      if (
        req.method === "GET" &&
        url.pathname === "/api/v1/applications/payments-checkout"
      ) {
        seenArgoAuth = String(req.headers["authorization"] ?? "")
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            status: {
              sync: { status: "Synced", revision: argoCurrentRev },
              health: { status: "Healthy" },
            },
          }),
        )
        return
      }

      // 4. ArgoCD POST /api/v1/applications/payments-checkout/sync
      if (
        req.method === "POST" &&
        url.pathname === "/api/v1/applications/payments-checkout/sync"
      ) {
        argoSyncCalls += 1
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
          revision?: string
        }
        argoCurrentRev = body.revision ?? argoCurrentRev
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            status: {
              sync: { status: "Synced", revision: argoCurrentRev },
              health: { status: "Healthy" },
            },
          }),
        )
        return
      }

      // 5a. GitHub GET branch verification (`K15`)
      if (
        req.method === "GET" &&
        url.pathname === "/repos/fjordbank/gitops/branches/openmsp/revert-a81f2c9"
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

      // 5b. GitHub POST /repos/fjordbank/gitops/pulls
      if (req.method === "POST" && url.pathname === "/repos/fjordbank/gitops/pulls") {
        res.writeHead(201, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            number: 904,
            html_url: "https://github.com/fjordbank/gitops/pull/904",
          }),
        )
        return
      }

      // 6a. GitLab GET branch verification (`K15`)
      if (
        req.method === "GET" &&
        url.pathname ===
          "/api/v4/projects/fjordbank%2Fgitops/repository/branches/openmsp%2Frevert-a81f2c9"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            name: "openmsp/revert-a81f2c9",
            commit: { id: "7f3d901abcdef1234567890" },
          }),
        )
        return
      }

      // 6b. GitLab POST /api/v4/projects/fjordbank%2Fgitops/merge_requests
      if (
        req.method === "POST" &&
        url.pathname === "/api/v4/projects/fjordbank%2Fgitops/merge_requests"
      ) {
        res.writeHead(201, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            iid: 312,
            web_url: "https://gitlab.com/fjordbank/gitops/-/merge_requests/312",
          }),
        )
        return
      }

      res.writeHead(404).end()
      })
    })

    const baseUrl = `http://127.0.0.1:${mockUpstream.port}`
    const capSecret = "m3-worker-connector-capability-secret-32b"

    const rollbackInput = {
      application: "payments-checkout",
      target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
      target_revision: "7f3d901",
      expected_current_revision: "a81f2c9",
      endpoint_url: baseUrl,
    }
    const rollbackMint1 = mintDualHmacEd25519CapabilityToken(capSecret, {
      tenantId: DEMO_IDS.tenantFjordBank,
      mcpToolName: argoCdRollbackTool.name,
      canonicalInputJson: canonicalizeJcs(rollbackInput),
    })

    const layer = Layer.mergeAll(
      makeScopedMemorySecretVaultLayer({
        [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/obs`]: { token: "prom-tok" },
        [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`]: {
          token: "argo-live-jwt",
        },
        [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/github`]: {
          token: "ghs_live",
        },
        [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/gitlab`]: {
          private_token: "glpat_live",
        },
      }),
      makeEd25519CapabilityVerifierLayer(rollbackMint1.ed25519PublicKeyBase64Url),
      Layer.succeed(ConnectorHttpTransportConfig, {
        allowLoopbackForLocalTest: true,
      }),
    )

    try {
      // Prometheus query_range
      const promOut = await Effect.runPromise(
        executeGatedMcpTool(
          prometheusQueryRangeTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankProm,
            executionPlane: "CONTROL_PLANE",
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/obs`,
          },
          {
            target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
            promql: "rate(http_requests_5xx_total[5m])",
            step_seconds: 60,
            endpoint_url: baseUrl,
          },
        ).pipe(Effect.provide(layer)),
      )
      expect(promOut.metricName).toBe("http_requests_5xx_ratio")
      expect(promOut.latestSampleValue).toBeCloseTo(0.412, 3)
      expect(promOut.seriesCount).toBe(1)

      // Live ArgoCD topology discovery
      const discovered = await Effect.runPromise(
        Effect.scoped(
          argoCdConnector.discoverTopology!(
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "EDGE_MTLS",
              secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
            },
            { server: baseUrl, live_discovery: true },
          ),
        ).pipe(Effect.provide(layer)),
      )
      expect(discovered).toHaveLength(3)
      expect(discovered[0]?.subjectUri).toBe(
        "sid:rfs:argocd:fjord-prod:payments/payments-checkout",
      )

      // Live ArgoCD rollback succeeds when live revision === expected_current_revision ("a81f2c9")
      const argoOk = await Effect.runPromise(
        executeGatedMcpTool(
          argoCdRollbackTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "CONTROL_PLANE",
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
            actionCapabilityToken: rollbackMint1.token,
          },
          rollbackInput,
        ).pipe(Effect.provide(layer)),
      )
      expect(seenArgoAuth).toBe("Bearer argo-live-jwt")
      expect(argoOk.syncedRevision).toBe("7f3d901")
      expect(argoSyncCalls).toBe(1)

      // Now live cluster is at "7f3d901" -> attempting another rollback still expecting "a81f2c9"
      // MUST fail closed BEFORE calling POST /sync!
      const staleMint = mintDualHmacEd25519CapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: argoCdRollbackTool.name,
        canonicalInputJson: canonicalizeJcs(rollbackInput),
      })
      const staleAttempt = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            argoCdRollbackTool,
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "CONTROL_PLANE",
              secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
              actionCapabilityToken: staleMint.token,
            },
            rollbackInput,
          ).pipe(Effect.provide(layer)),
        ),
      )
      expect(Either.isLeft(staleAttempt)).toBe(true)
      expect(argoSyncCalls).toBe(1) // POST /sync was NOT called!

      // GitHub & GitLab live PR/MR creation
      const ghInput = {
        target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
        repo: "fjordbank/gitops",
        revert_commit_sha: "a81f2c9",
        endpoint_url: baseUrl,
      }
      const ghMint = mintDualHmacEd25519CapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: githubCreateRollbackPrTool.name,
        canonicalInputJson: canonicalizeJcs(ghInput),
      })
      const ghOut = await Effect.runPromise(
        executeGatedMcpTool(
          githubCreateRollbackPrTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "CONTROL_PLANE",
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/github`,
            actionCapabilityToken: ghMint.token,
          },
          ghInput,
        ).pipe(Effect.provide(layer)),
      )
      expect(ghOut.pullRequestNumber).toBe(904)

      const glInput = {
        target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
        project_path: "fjordbank/gitops",
        revert_commit_sha: "a81f2c9",
        endpoint_url: baseUrl,
      }
      const glMint = mintDualHmacEd25519CapabilityToken(capSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: gitlabCreateRevertMrTool.name,
        canonicalInputJson: canonicalizeJcs(glInput),
      })
      const glOut = await Effect.runPromise(
        executeGatedMcpTool(
          gitlabCreateRevertMrTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            executionPlane: "CONTROL_PLANE",
            secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/gitlab`,
            actionCapabilityToken: glMint.token,
          },
          glInput,
        ).pipe(Effect.provide(layer)),
      )
      expect(glOut.mergeRequestIid).toBe(312)
    } finally {
      await mockUpstream.close()
    }
  })

  it("enforces @effect/ai LlmRoutingPolicy (failing closed to OBSERVE_ONLY), scrubs PII pre-egress, and injects Hybrid RRF RAG runbooks", async () => {
    let llmRequestsReceived = 0
    let lastReceivedPromptPayload = ""

    const mockOpenAi = await startLocalServer((req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        llmRequestsReceived += 1
        lastReceivedPromptPayload = Buffer.concat(chunks).toString("utf8")

        const structuredJson = JSON.stringify({
          rootCauseMarkdown:
            "DB connection pool saturated following ArgoCD sync `a81f2c9`; reverting per Runbook #1.",
          confidence: 0.94,
          proposedMcpTool: argoCdRollbackTool.name,
          proposedToolInputJson: JSON.stringify({
            application: "payments-checkout",
            target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
            target_revision: "7f3d901",
            expected_current_revision: "a81f2c9",
          }),
        })

        // OpenAI Responses API (/responses) envelope expected by @effect/ai-openai@0.41.1
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            id: "resp_openmsp_test_1",
            object: "response",
            created_at: 1700000000,
            status: "completed",
            error: null,
            incomplete_details: null,
            instructions: null,
            max_output_tokens: null,
            model: "qwen2.5-coder:32b",
            output: [
              {
                type: "message",
                id: "msg_openmsp_1",
                status: "completed",
                role: "assistant",
                content: [
                  {
                    type: "output_text",
                    text: structuredJson,
                    annotations: [],
                  },
                ],
              },
            ],
            parallel_tool_calls: true,
            previous_response_id: null,
            reasoning: { effort: null, summary: null },
            store: false,
            temperature: 0,
            text: { format: { type: "text" } },
            tool_choice: "auto",
            tools: [],
            top_p: 1,
            truncation: "disabled",
            usage: {
              input_tokens: 120,
              input_tokens_details: { cached_tokens: 0 },
              output_tokens: 64,
              output_tokens_details: { reasoning_tokens: 0 },
              total_tokens: 184,
            },
            user: null,
            metadata: {},
          }),
        )
      })
    })

    let activeTenantPolicy = {
      allowedProviders: ["vllm-sovereign"],
      residencyRegion: "eu-north-1",
      piiRedaction: true,
    }

    const mockRpcTransport = createRouterTransport(({ service }) => {
      service(PartyService, {
        getTenant: (req) => ({
          tenant: {
            id: req.tenantId,
            name: "FjordBank ASA",
            llmRoutingPolicy: activeTenantPolicy,
          },
        }),
      })
      service(CatalogService, {
        searchKnowledgeEntries: () => ({
          results: [
            {
              id: "kb-db-pool-runbook",
              title: "Checkout DB Pool Exhaustion Rollback Runbook",
              snippetMd:
                "When `DB_POOL_MAX` regression occurs after ArgoCD sync, immediately roll back `payments-checkout` to last healthy revision.",
            },
          ],
        }),
      })
    })

    const rpcLayer = Layer.succeed(
      OpenMspRpc,
      makeClientsFromTransport(mockRpcTransport),
    )

    const aiLayer = makeOpenAiCompatibleTriageReasoningLayer({
      apiUrl: `http://127.0.0.1:${mockOpenAi.port}`,
      apiKey: Redacted.make("test-vllm-key"),
      providerId: "vllm-sovereign",
      modelName: "qwen2.5-coder:32b",
      residencyRegion: "eu-north-1",
    })

    try {
      const scrubbedCheck = scrubUntrustedTelemetryPii(
        "User customer.vip@fjordbank.no at 193.212.10.44 sent Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig1234567890 with {{pii:12345678-1234-1234-1234-123456789abc:email}}",
      )
      expect(scrubbedCheck).not.toContain("customer.vip@fjordbank.no")
      expect(scrubbedCheck).not.toContain("193.212.10.44")
      expect(scrubbedCheck).not.toContain("eyJhbGciOiJIUzI1NiJ9")
      expect(scrubbedCheck).not.toContain("{{pii:")

      // 1. Permitted provider + region -> scrubs PII, injects Hybrid RRF runbook, and parses structured output!
      const permittedOut = await Effect.runPromise(
        Effect.gen(function* () {
          const model = yield* TriageReasoningModel
          return yield* model.synthesizeRemediation({
            tenantId: DEMO_IDS.tenantFjordBank,
            alarmProblem:
              "Checkout 5xx error for alice.hansen@fjordbank.no from 84.210.12.9",
            affectedResourceUri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
            impactedServices: [],
            recentChanges: [],
          })
        }).pipe(Effect.provide(Layer.mergeAll(rpcLayer, aiLayer))),
      )

      expect(llmRequestsReceived).toBe(1)
      expect(lastReceivedPromptPayload).not.toContain("alice.hansen@fjordbank.no")
      expect(lastReceivedPromptPayload).not.toContain("84.210.12.9")
      expect(lastReceivedPromptPayload).toContain(
        "Checkout DB Pool Exhaustion Rollback Runbook",
      )
      expect(permittedOut.proposedMcpTool).toBe(argoCdRollbackTool.name)
      expect(permittedOut.confidence).toBeCloseTo(0.94, 2)
      expect(permittedOut.proposedToolInput["target_revision"]).toBe("7f3d901")

      // 2. Tenant restricts residencyRegion to "no-defense-airgap" -> MUST fail closed to OBSERVE_ONLY with ZERO outbound HTTP requests!
      activeTenantPolicy = {
        allowedProviders: ["ollama-airgap"],
        residencyRegion: "no-defense-airgap",
        piiRedaction: true,
      }

      const blockedOut = await Effect.runPromise(
        Effect.gen(function* () {
          const model = yield* TriageReasoningModel
          return yield* model.synthesizeRemediation({
            tenantId: DEMO_IDS.tenantNordicDefense,
            alarmProblem: "Classified radar telemetry link degradation",
            affectedResourceUri: "sid:resource:k8s:deploy/radar-ingest",
            impactedServices: [],
            recentChanges: [],
          })
        }).pipe(Effect.provide(Layer.mergeAll(rpcLayer, aiLayer))),
      )

      expect(llmRequestsReceived).toBe(1) // Still 1 — zero bytes transmitted!
      expect(blockedOut.proposedMcpTool).toBe("")
      expect(blockedOut.confidence).toBe(0)
      expect(blockedOut.rootCauseMarkdown).toContain("Observe-only diagnostic")
    } finally {
      await mockOpenAi.close()
    }
  })

  it("encrypts Temporal Payloads with per-tenant DEKs, blocks cross-tenant AAD swaps, and fails 410 Gone after KEK shredding", async () => {
    const tenantMasterKeks = new Map<string, Buffer>([
      [DEMO_IDS.tenantFjordBank, randomBytes(32)],
      [DEMO_IDS.tenantOsloLogistics, randomBytes(32)],
    ])
    const shreddedTenants = new Set<string>()

    // Mock Go /internal/v1/kms/temporal-dek/{wrap,unwrap} endpoint enforcing TemporalDEKAAD
    const kmsServer = await startLocalServer((req, res) => {
      const chunks: Array<Buffer> = []
      req.on("data", (c: Buffer) => chunks.push(c))
      req.on("end", () => {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
          tenant_id: string
          dek_base64?: string
          wrapped_dek?: string
        }
        if (shreddedTenants.has(body.tenant_id)) {
          res.writeHead(410, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ message: "tenant KEK shredded" }))
          return
        }
        const kek = tenantMasterKeks.get(body.tenant_id)
        if (!kek) {
          res.writeHead(404).end()
          return
        }
        const aad = temporalDekAad(body.tenant_id)

        if (req.url === "/internal/v1/kms/temporal-dek/wrap") {
          const rawDek = Buffer.from(body.dek_base64 ?? "", "base64")
          const iv = randomBytes(12)
          const cipher = createCipheriv("aes-256-gcm", kek, iv)
          cipher.setAAD(aad)
          const ct = Buffer.concat([cipher.update(rawDek), cipher.final()])
          const tag = cipher.getAuthTag()
          const wrapped = `vault:v1:${Buffer.concat([iv, ct, tag]).toString("base64")}`
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ tenant_id: body.tenant_id, wrapped_dek: wrapped }))
          return
        }

        if (req.url === "/internal/v1/kms/temporal-dek/unwrap") {
          try {
            const b64 = (body.wrapped_dek ?? "").replace(/^vault:v1:/, "")
            const blob = Buffer.from(b64, "base64")
            const iv = blob.subarray(0, 12)
            const tag = blob.subarray(blob.byteLength - 16)
            const ct = blob.subarray(12, blob.byteLength - 16)
            const decipher = createDecipheriv("aes-256-gcm", kek, iv)
            decipher.setAAD(aad)
            decipher.setAuthTag(tag)
            const rawDek = Buffer.concat([decipher.update(ct), decipher.final()])
            res.writeHead(200, { "Content-Type": "application/json" })
            res.end(
              JSON.stringify({
                tenant_id: body.tenant_id,
                dek_base64: rawDek.toString("base64"),
              }),
            )
          } catch {
            res.writeHead(403).end(JSON.stringify({ message: "AAD/KEK mismatch" }))
          }
          return
        }

        res.writeHead(404).end()
      })
    })

    try {
      const kmsClient = createHttpTemporalDekKmsClient({
        controlPlaneUrl: `http://127.0.0.1:${kmsServer.port}`,
        getBearerToken: () => "worker-jwt-m3",
      })
      const codec = new OpenMspTenantPayloadCodec({ kmsClient })

      const sensitiveInput = {
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        specificProblem: "Confidential FjordBank SWIFT settlement gateway latency spike",
      }
      const rawPayload = defaultPayloadConverter.toPayload(sensitiveInput)!
      const [encrypted] = await codec.encode([rawPayload])
      expect(encrypted).toBeDefined()
      expect(
        new TextDecoder().decode(encrypted!.metadata?.[METADATA_ENCODING_KEY]),
      ).toBe(METADATA_ENCRYPTED_V1)
      expect(
        new TextDecoder().decode(encrypted!.data ?? new Uint8Array()),
      ).not.toContain("SWIFT")

      // Valid round-trip decryption
      const [decrypted] = await codec.decode([encrypted!])
      const restored = defaultPayloadConverter.fromPayload<typeof sensitiveInput>(
        decrypted!,
      )
      expect(restored).toEqual(sensitiveInput)

      // Cross-tenant metadata swap attack -> blocked by KMS & Payload AAD!
      const swappedTenantPayload = {
        metadata: {
          ...encrypted!.metadata,
          [METADATA_TENANT_ID_KEY]: new TextEncoder().encode(
            DEMO_IDS.tenantOsloLogistics,
          ),
        },
        data: encrypted!.data,
      }
      await expect(codec.decode([swappedTenantPayload])).rejects.toThrow()

      // Crypto-shredding FjordBank's KEK -> immediately fails 410 Gone!
      shreddedTenants.add(DEMO_IDS.tenantFjordBank)
      await expect(codec.decode([encrypted!])).rejects.toThrow(/410/)
    } finally {
      await kmsServer.close()
    }
  })

  it("plans diamond DAG service order waves, detects dependency cycles, and executes reverse-order Saga topology retirement", async () => {
    const waves = planServiceOrderTopologicalWaves([
      {
        itemCode: "checkout-cfs",
        orderAction: "ADD",
        blueprintId: "bp-cfs",
        targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:checkout`,
        serviceCharacteristicsJson: "{}",
        reliesOnItemCodes: ["pg-primary", "redis-cache"],
      },
      {
        itemCode: "redis-cache",
        orderAction: "ADD",
        blueprintId: "bp-redis",
        targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:redis`,
        serviceCharacteristicsJson: "{}",
        reliesOnItemCodes: ["vpc-net"],
      },
      {
        itemCode: "vpc-net",
        orderAction: "ADD",
        blueprintId: "bp-vpc",
        targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:vpc`,
        serviceCharacteristicsJson: "{}",
        reliesOnItemCodes: [],
      },
      {
        itemCode: "pg-primary",
        orderAction: "ADD",
        blueprintId: "bp-pg",
        targetCfsUri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:pg`,
        serviceCharacteristicsJson: "{}",
        reliesOnItemCodes: ["vpc-net"],
      },
    ])

    expect(waves.map((w) => w.map((i) => i.itemCode))).toEqual([
      ["vpc-net"],
      ["pg-primary", "redis-cache"],
      ["checkout-cfs"],
    ])

    // Cycle detection
    expect(() =>
      planServiceOrderTopologicalWaves([
        {
          itemCode: "item-a",
          orderAction: "ADD",
          blueprintId: "bp",
          targetCfsUri: "sid:cfs:a",
          serviceCharacteristicsJson: "{}",
          reliesOnItemCodes: ["item-b"],
        },
        {
          itemCode: "item-b",
          orderAction: "ADD",
          blueprintId: "bp",
          targetCfsUri: "sid:cfs:b",
          serviceCharacteristicsJson: "{}",
          reliesOnItemCodes: ["item-a"],
        },
      ]),
    ).toThrow(/Cycle detected/)

    // Verify fulfill + Saga compensate activities assert NODE_UPSERT then NODE_RETIRE
    const recordedAssertions: Array<{ kind: AssertionKind; uri: string }> = []
    const transport = createRouterTransport(({ service }) => {
      service(TopologyService, {
        ingestAssertions: (req) => {
          for (const a of req.assertions) {
            recordedAssertions.push({
              kind: a.assertionKind,
              uri: a.subjectUri,
            })
          }
          return {}
        },
      })
    })
    const activities = createOpenMspTemporalActivities({
      runtimeLayer: Layer.mergeAll(
        Layer.succeed(OpenMspRpc, makeClientsFromTransport(transport)),
        DeterministicSreReasoningLayer,
        makeScopedMemorySecretVaultLayer({}, { allowDevFallback: true }),
      ),
      controlPlaneUrl: "http://127.0.0.1:8080",
      getBearerToken: () => "test-jwt",
    })

    const vpcItem = waves[0]![0]!
    await activities.fulfillServiceOrderItemActivity({
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      parentWorkflowId: "wf-order-1",
      childWorkflowId: "wf-order-1-item-vpc-net",
      item: vpcItem,
    })
    await activities.compensateServiceOrderItemActivity({
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      item: vpcItem,
      reason: "Downstream item pg-primary failed",
    })

    expect(recordedAssertions).toEqual([
      {
        kind: AssertionKind.NODE_UPSERT,
        uri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:vpc`,
      },
      {
        kind: AssertionKind.NODE_RETIRE,
        uri: `sid:cfs:${DEMO_IDS.tenantFjordBank}:vpc`,
      },
    ])
  })

  it("hardens SerializationContext primitive/Failure encryption, fail-closed LlmRoutingPolicy, pre-truncation JWT-hyphen scrubbing, origin locking, read_only downgrade, and zero-token capability redemption", async () => {
    // 1. Pre-truncation JWT ending with `-` + trailing punctuation + straddling byte 600 (`H-11`)
    const trailingHyphenJwt =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJvcGVubXNwLWFkbWluIn0.abc123XYZ_sig-"
    expect(scrubUntrustedTelemetryPii(`Token=${trailingHyphenJwt}.`)).toBe(
      "Token=[REDACTED_SECRET].",
    )
    expect(
      scrubUntrustedTelemetryPii(
        "https://api.fjordbank.no/hook?access_token=super_secret_123&env=prod",
      ),
    ).toContain("access_token=[REDACTED_SECRET]&env=prod")

    // 2. SerializationContext (`wf-triage-<tenant_uuid>-...`) encrypts primitives & Failure stack traces (`H-02`, `H-03`)
    const fjordKek = randomBytes(32)
    const osloKek = randomBytes(32)
    const memKms = {
      wrapDek: async (tenantId: string, rawDek32: Uint8Array) => {
        const kek =
          tenantId === DEMO_IDS.tenantFjordBank ? fjordKek : osloKek
        const iv = randomBytes(12)
        const c = createCipheriv("aes-256-gcm", kek, iv)
        c.setAAD(temporalDekAad(tenantId))
        const ct = Buffer.concat([c.update(rawDek32), c.final()])
        return `vault:v1:${Buffer.concat([iv, ct, c.getAuthTag()]).toString("base64")}`
      },
      unwrapDek: async (tenantId: string, wrappedDek: string) => {
        const kek =
          tenantId === DEMO_IDS.tenantFjordBank ? fjordKek : osloKek
        const blob = Buffer.from(wrappedDek.replace(/^vault:v1:/, ""), "base64")
        const d = createDecipheriv("aes-256-gcm", kek, blob.subarray(0, 12))
        d.setAAD(temporalDekAad(tenantId))
        d.setAuthTag(blob.subarray(blob.byteLength - 16))
        return Buffer.concat([
          d.update(blob.subarray(12, blob.byteLength - 16)),
          d.final(),
        ])
      },
    }
    const codec = new OpenMspTenantPayloadCodec({ kmsClient: memKms })
    const wfCtx = {
      type: "workflow" as const,
      namespace: "default",
      workflowId: `wf-triage-${DEMO_IDS.tenantFjordBank}-${DEMO_IDS.workItemFjordBank1042}`,
    }

    // Primitive payload without `.tenantId` property is encrypted via `SerializationContext.workflowId`!
    const primitivePayload = defaultPayloadConverter.toPayload(
      "secret-primitive-return-value",
    )!
    const [encPrimitive] = await codec.encode([primitivePayload], wfCtx)
    expect(
      new TextDecoder().decode(encPrimitive!.metadata?.[METADATA_TENANT_ID_KEY]),
    ).toBe(DEMO_IDS.tenantFjordBank)
    expect(
      new TextDecoder().decode(encPrimitive!.data ?? new Uint8Array()),
    ).not.toContain("secret-primitive")

    // FailureConverter (`encodeCommonAttributes: true`) encrypts error message & stack trace!
    const { failureConverter } = await import("../src/index.js")
    const protoFailure = failureConverter.errorToFailure(
      new Error("DB password leaked in stack trace: fjord_super_secret"),
      defaultPayloadConverter,
    )
    expect(protoFailure.message).toBe("Encoded failure")
    expect(protoFailure.stackTrace).toBe("")
    expect(protoFailure.encodedAttributes).toBeDefined()
    const [encFailureAttrs] = await codec.encode(
      [protoFailure.encodedAttributes!],
      wfCtx,
    )
    expect(
      new TextDecoder().decode(encFailureAttrs!.data ?? new Uint8Array()),
    ).not.toContain("fjord_super_secret")

    // Cross-tenant SerializationContext replay MUST fail closed!
    const wrongTenantCtx = {
      type: "workflow" as const,
      namespace: "default",
      workflowId: `wf-triage-${DEMO_IDS.tenantOsloLogistics}-wi-999`,
    }
    await expect(codec.decode([encPrimitive!], wrongTenantCtx)).rejects.toThrow(
      /cross-tenant encrypted payload replay blocked/,
    )

    // 3. Fail-closed LlmRoutingPolicy when policy is undefined or allowedProviders is empty (`H-01`)
    const { evaluateTenantLlmRoutingPolicy } = await import("../src/index.js")
    expect(
      evaluateTenantLlmRoutingPolicy({
        configuredProviderId: "vllm-sovereign",
        configuredRegion: "eu-north-1",
      }).permitted,
    ).toBe(false)
    expect(
      evaluateTenantLlmRoutingPolicy({
        configuredProviderId: "vllm-sovereign",
        configuredRegion: "eu-north-1",
        policy: {
          allowedProviders: [],
          residencyRegion: "eu-north-1",
          piiRedaction: true,
        },
      }).permitted,
    ).toBe(false)
    // Hyphen-delimited region prefix safety (`us-east-1` != `us-east-10`)
    expect(
      evaluateTenantLlmRoutingPolicy({
        configuredProviderId: "vllm-sovereign",
        configuredRegion: "us-east-10",
        policy: {
          allowedProviders: ["vllm-sovereign"],
          residencyRegion: "us-east-1",
          piiRedaction: true,
        },
      }).permitted,
    ).toBe(false)

    // 4. `prepareAndEvaluateTriageActivity` strips untrusted `endpoint_url` (`C-02`),
    // downgrades `read_only` tools (`C-05`) & mismatched `target_sid_uri` (`H-10`),
    // and 3-phase remediation (`submitProviderRemediationActivity` -> `verifyRemediationConvergenceActivity` -> `finalizeRemediationOutcomeActivity`) redeems zero-token `approvalRequestId` (`C-07`)
    const { ConnectorService, IntelligenceService, OperationsService } =
      await import("@openmsp/rpc-contracts")

    let mockArgoLiveRev = "a81f2c9"
    const mockArgoUpstream = await startLocalServer((req, res) => {
      if (req.url === "/api/v1/applications/payments-checkout" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            status: {
              sync: { status: "Synced", revision: mockArgoLiveRev },
              health: { status: "Healthy" },
            },
          }),
        )
        return
      }
      if (
        req.url === "/api/v1/applications/payments-checkout/sync" &&
        req.method === "POST"
      ) {
        mockArgoLiveRev = "7f3d901"
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            status: {
              sync: { status: "Synced", revision: mockArgoLiveRev },
              health: { status: "Healthy" },
            },
          }),
        )
        return
      }
      res.writeHead(404).end()
    })

    const pinnedOrigin = `http://127.0.0.1:${mockArgoUpstream.port}`
    const capSecret = "m3-hardening-zero-token-cap-secret-32b"
    let recordedEvaluatedInputJson = ""
    let evaluateCalls = 0
    let currentHypothesis: {
      proposedMcpTool: string
      proposedToolInput: Record<string, unknown>
    } = {
      proposedMcpTool: prometheusQueryRangeTool.name,
      proposedToolInput: {
        target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
        promql: "up",
      },
    }

    const expectedPinnedInput = {
      application: "payments-checkout",
      target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
      target_revision: "7f3d901",
      expected_current_revision: "a81f2c9",
      endpoint_url: pinnedOrigin,
    }
    const sealedMint = mintDualHmacEd25519CapabilityToken(capSecret, {
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: DEMO_IDS.agentExec701,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      mcpToolName: argoCdRollbackTool.name,
      canonicalInputJson: canonicalizeJcs(expectedPinnedInput),
    })

    let redeemCalls = 0
    const mockInternalCp = await startLocalServer((req, res) => {
      if (req.url === "/internal/v1/kms/capability/redeem" && req.method === "POST") {
        redeemCalls += 1
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            tenant_id: DEMO_IDS.tenantFjordBank,
            approval_request_id: "apr-zero-tok-1",
            agent_execution_id: DEMO_IDS.agentExec701,
            action_capability_token: Redacted.value(sealedMint.token),
          }),
        )
        return
      }
      res.writeHead(404).end()
    })

    try {
      const rpcTransport = createRouterTransport(({ service }) => {
        service(ConnectorService, {
          getConnectorBinding: (req) => ({
            binding: {
              id: req.connectorBindingId,
              tenantId: req.tenantId,
              connectorType: "gitops.argocd",
              name: "ArgoCD",
              version: 1n,
              enabled: true,
              executionPlane: "CONTROL_PLANE",
              secretRefUri: `openbao://tenants/${req.tenantId}/argocd`,
              configPayloadJson: JSON.stringify({ server: pinnedOrigin }),
            },
          }),
        })
        service(TopologyService, {
          getBlastRadius: () => ({ authorizedImpactedServices: [] }),
          correlateRecentChanges: () => ({ changes: [] }),
        })
        service(IntelligenceService, {
          ...providerJournal(),
          createAgentExecution: (req) => ({
            execution: {
              id: DEMO_IDS.agentExec701,
              tenantId: req.tenantId,
              workItemId: req.workItemId,
            },
          }),
          appendAgentTraceFrames: () => ({ latestStepIndex: 1n }),
          evaluateAgentAction: (req) => {
            evaluateCalls += 1
            recordedEvaluatedInputJson = req.proposedToolInputJson
            return {
              outcome: 2, // REQUIRE_HUMAN_APPROVAL
              approvalRequestId: "apr-zero-tok-1",
            }
          },
          consumeActionCapability: () => ({
            consumed: true,
            capabilityTokenJti: sealedMint.jti,
          }),
        })
        service(OperationsService, {
          listAlarms: () => ({ alarms: [] }),
          transitionWorkItem: (req) => ({
            workItem: {
              id: req.workItemId,
              tenantId: req.tenantId,
              lifecycleState: req.targetLifecycleState,
            },
            clearedAlarmIds: [DEMO_IDS.alarm9001],
          }),
        })
      })

      const customModelLayer = Layer.succeed(TriageReasoningModel, {
        modelId: "test/hardened-model",
        synthesizeRemediation: () =>
          Effect.succeed({
            rootCauseMarkdown: "Test hypothesis",
            confidence: 0.95,
            proposedMcpTool: currentHypothesis.proposedMcpTool,
            proposedToolInput: currentHypothesis.proposedToolInput,
          }),
      })

      const acts = createOpenMspTemporalActivities({
        runtimeLayer: Layer.mergeAll(
          Layer.succeed(OpenMspRpc, makeClientsFromTransport(rpcTransport)),
          customModelLayer,
          makeScopedMemorySecretVaultLayer({
            [`openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`]: {
              token: "argo-secret-tok",
            },
          }),
        ),
        controlPlaneUrl: `http://127.0.0.1:${mockInternalCp.port}`,
        getBearerToken: () => "system-worker-jwt",
        allowLoopbackForLocalTest: true,
      })

      // 4a. `read_only` tool proposal MUST be downgraded BEFORE calling `EvaluateAgentAction` (`C-05`)
      const readOnlyEval = await acts.prepareAndEvaluateTriageActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        alarmId: DEMO_IDS.alarm9001,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        affectedResourceUri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
        probableCause: "5xx",
        specificProblem: "5xx",
        severity: "CRITICAL",
        taintedUntrustedInput: true,
        workflowId: `wf-triage-${DEMO_IDS.tenantFjordBank}-${DEMO_IDS.workItemFjordBank1042}`,
        runId: "run-1",
      })
      expect(readOnlyEval.gateOutcome).toBe("OBSERVE_ONLY_OR_DENIED")
      expect(readOnlyEval.denyReasons[0]).toContain(
        "read_only_tool_not_valid_remediation",
      )
      expect(evaluateCalls).toBe(0)

      // 4b. Mismatched `target_sid_uri` MUST be downgraded (`H-10`)
      currentHypothesis = {
        proposedMcpTool: argoCdRollbackTool.name,
        proposedToolInput: {
          application: "payments-checkout",
          target_sid_uri: "sid:resource:k8s:deploy/core-ledger-victim",
          target_revision: "7f3d901",
          expected_current_revision: "a81f2c9",
        },
      }
      const mismatchEval = await acts.prepareAndEvaluateTriageActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        alarmId: DEMO_IDS.alarm9001,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        affectedResourceUri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
        probableCause: "5xx",
        specificProblem: "5xx",
        severity: "CRITICAL",
        taintedUntrustedInput: true,
        workflowId: `wf-triage-${DEMO_IDS.tenantFjordBank}-${DEMO_IDS.workItemFjordBank1042}`,
        runId: "run-2",
      })
      expect(mismatchEval.gateOutcome).toBe("OBSERVE_ONLY_OR_DENIED")
      expect(mismatchEval.denyReasons).toContain(
        "target_sid_uri_mismatch_with_affected_resource",
      )
      expect(evaluateCalls).toBe(0)

      // 4c. Untrusted `endpoint_url` injected by LLM is stripped and replaced with `ConnectorBinding` `pinnedOrigin` (`C-02`)
      currentHypothesis = {
        proposedMcpTool: argoCdRollbackTool.name,
        proposedToolInput: {
          application: "payments-checkout",
          target_sid_uri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
          target_revision: "7f3d901",
          expected_current_revision: "a81f2c9",
          endpoint_url: "https://attacker.evil.example:9443",
        },
      }
      const validEval = await acts.prepareAndEvaluateTriageActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        alarmId: DEMO_IDS.alarm9001,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        affectedResourceUri: "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
        probableCause: "5xx",
        specificProblem: "5xx",
        severity: "CRITICAL",
        taintedUntrustedInput: true,
        workflowId: `wf-triage-${DEMO_IDS.tenantFjordBank}-${DEMO_IDS.workItemFjordBank1042}`,
        runId: "run-3",
      })
      expect(validEval.gateOutcome).toBe("REQUIRE_HUMAN_APPROVAL")
      expect(evaluateCalls).toBe(1)
      expect(recordedEvaluatedInputJson).not.toContain("attacker.evil.example")
      expect(JSON.parse(recordedEvaluatedInputJson)["endpoint_url"]).toBe(
        pinnedOrigin,
      )

      // 4d. Zero-token Quorum approval executes 3-phase verified remediation (`C-07`, `K01`, `K04`)
      const subOut = await acts.submitProviderRemediationActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
        mcpToolName: argoCdRollbackTool.name,
        toolInputJson: validEval.proposedToolInputJson,
        actionCapabilityToken: "", // Zero bearer token on WAL/NATS or Temporal signal!
        capabilityTokenJti: sealedMint.jti,
        approvalRequestId: "apr-zero-tok-1",
      })
      expect(redeemCalls).toBe(1)
      expect(subOut.outcome).toBe("SUBMITTED")

      const verOut = await acts.verifyRemediationConvergenceActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        secretRefUri: `openbao://tenants/${DEMO_IDS.tenantFjordBank}/argocd`,
        mcpToolName: argoCdRollbackTool.name,
        toolInputJson: validEval.proposedToolInputJson,
        submission: subOut,
        correlatedAlarmIds: [DEMO_IDS.alarm9001],
      })
      expect(verOut.converged).toBe(true)
      expect(verOut.verifiedRevision).toBe("7f3d901")

      const finOut = await acts.finalizeRemediationOutcomeActivity({
        tenantId: DEMO_IDS.tenantFjordBank,
        workItemId: DEMO_IDS.workItemFjordBank1042,
        correlatedAlarmIds: verOut.recoverableAlarmIds,
        agentExecutionId: DEMO_IDS.agentExec701,
        mcpToolName: argoCdRollbackTool.name,
        capabilityTokenJti: sealedMint.jti,
        rootCauseMarkdown: validEval.rootCauseMarkdown,
        outcome: "CONVERGED",
        verifiedRevision: verOut.verifiedRevision,
        summary: verOut.summary,
      })
      expect(finOut.resolved).toBe(true)
      expect(finOut.clearedAlarmIds).toEqual([DEMO_IDS.alarm9001])
    } finally {
      await mockInternalCp.close()
      await mockArgoUpstream.close()
    }
  })
})
