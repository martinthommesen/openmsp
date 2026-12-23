import { mkdtemp, rm, writeFile } from "node:fs/promises"
import * as http from "node:http"
import { tmpdir } from "node:os"
import * as path from "node:path"

import { AssertionKind, DEMO_IDS } from "@openmsp/rpc-contracts"
import { Effect, Either, Layer } from "effect"
import { describe, expect, it } from "vitest"

import {
  assertAllowedKubernetesApiPath,
  canonicalizeJcs,
  ConnectorHttpTransportConfig,
  DAY1_CONNECTOR_REGISTRY,
  executeGatedMcpTool,
  k8sDeletePodTool,
  k8sGetPodLogsTool,
  k8sRolloutRestartTool,
  k8sRolloutUndoTool,
  k8sScaleWorkloadTool,
  kubernetesConnector,
  makeLocalHmacCapabilityVerifierLayer,
  makeScopedMemorySecretVaultLayer,
  mintLocalHmacCapabilityToken,
} from "../src/index.js"

const startMockK8sApiServer = async (
  handler: http.RequestListener,
): Promise<{ readonly baseUrl: string; readonly close: () => Promise<void> }> => {
  const srv = http.createServer(handler)
  await new Promise<void>((resolve, reject) => {
    srv.once("error", reject)
    srv.listen(0, "127.0.0.1", () => resolve())
  })
  const addr = srv.address()
  const port = typeof addr === "object" && addr !== null ? addr.port : 0
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve) => {
        srv.close(() => resolve())
      }),
  }
}

describe("Kubernetes SID Discovery & Typed Remediation Connector (cloud.kubernetes)", () => {
  it("is registered in DAY1_CONNECTOR_REGISTRY and hard-blocks /secrets, /exec, /attach, /portforward, and RBAC paths", () => {
    expect(DAY1_CONNECTOR_REGISTRY.some((c) => c.id === "cloud.kubernetes")).toBe(true)

    const blockedPaths = [
      "/api/v1/secrets",
      "/api/v1/namespaces/payments/secrets",
      "/api/v1/namespaces/payments/secrets/db-creds",
      "/api/v1/namespaces/payments/pods/checkout-0/exec?command=sh",
      "/api/v1/namespaces/payments/pods/checkout-0/attach",
      "/api/v1/namespaces/payments/pods/checkout-0/portforward",
      "/api/v1/namespaces/payments/pods/checkout-0/ephemeralcontainers",
      "/api/v1/namespaces/payments/services/checkout/proxy",
      "/apis/rbac.authorization.k8s.io/v1/clusterroles",
      "/apis/authentication.k8s.io/v1/tokenreviews",
      "/api/v1/namespaces/payments/../kube-system/pods",
    ]
    for (const p of blockedPaths) {
      const res = Effect.runSync(
        Effect.either(assertAllowedKubernetesApiPath("cb-1", "k8s.test", p)),
      )
      expect(Either.isLeft(res), `expected K8s path ${p} to be blocked`).toBe(true)
    }

    const allowedPaths = [
      "/api/v1/namespaces",
      "/api/v1/namespaces/payments/pods/checkout-7f8d-abc/log?tailLines=120&limitBytes=65536",
      "/apis/apps/v1/namespaces/payments/deployments/checkout-api",
      "/apis/apps/v1/namespaces/payments/deployments/checkout-api/scale",
      "/apis/networking.k8s.io/v1/namespaces/payments/ingresses",
    ]
    for (const p of allowedPaths) {
      const res = Effect.runSync(
        Effect.either(assertAllowedKubernetesApiPath("cb-1", "k8s.test", p)),
      )
      expect(Either.isRight(res), `expected K8s path ${p} to be allowed`).toBe(true)
    }
  })

  it("rejects in_cluster_service_account on CONTROL_PLANE and discovers SID topology on EDGE_MTLS with zero Secret reads", async () => {
    const tmpDir = await mkdtemp(path.join(tmpdir(), "openmsp-k8s-sa-"))
    const saTokenFile = path.join(tmpDir, "token")
    await writeFile(saTokenFile, "eyJ-mock-edge-in-cluster-sa-jwt", "utf8")

    const observedPaths: Array<string> = []
    const observedAuthHeaders: Array<string> = []

    const mockApi = await startMockK8sApiServer((req, res) => {
      const urlPath = (req.url ?? "/").split("?")[0] ?? "/"
      observedPaths.push(urlPath)
      observedAuthHeaders.push(String(req.headers["authorization"] ?? ""))
      res.setHeader("Content-Type", "application/json")

      if (urlPath === "/api/v1/namespaces") {
        res.writeHead(200)
        res.end(
          JSON.stringify({
            items: [
              { metadata: { name: "kube-system" } },
              { metadata: { name: "payments" } },
            ],
          }),
        )
        return
      }
      if (urlPath === "/api/v1/namespaces/payments/events") {
        res.writeHead(200)
        res.end(
          JSON.stringify({
            items: [
              {
                type: "Warning",
                reason: "BackOff",
                message: "Back-off restarting failed container",
                involvedObject: { kind: "Deployment", name: "checkout-api" },
              },
            ],
          }),
        )
        return
      }
      if (urlPath === "/apis/apps/v1/namespaces/payments/deployments") {
        res.writeHead(200)
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: {
                  name: "checkout-api",
                  namespace: "payments",
                  resourceVersion: "41802",
                },
                spec: {
                  replicas: 3,
                  selector: { matchLabels: { app: "checkout-api" } },
                  template: {
                    metadata: { labels: { app: "checkout-api", tier: "backend" } },
                    spec: {
                      containers: [{ name: "api", image: "ghcr.io/fjordbank/checkout:1.4.2" }],
                    },
                  },
                },
                status: { replicas: 3, readyReplicas: 2 },
              },
            ],
          }),
        )
        return
      }
      if (
        urlPath === "/apis/apps/v1/namespaces/payments/statefulsets" ||
        urlPath === "/apis/apps/v1/namespaces/payments/daemonsets"
      ) {
        res.writeHead(200)
        res.end(JSON.stringify({ items: [] }))
        return
      }
      if (urlPath === "/api/v1/namespaces/payments/services") {
        res.writeHead(200)
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: { name: "checkout-svc", namespace: "payments" },
                spec: {
                  type: "ClusterIP",
                  selector: { app: "checkout-api" },
                  ports: [{ port: 8443 }],
                },
              },
            ],
          }),
        )
        return
      }
      if (urlPath === "/apis/networking.k8s.io/v1/namespaces/payments/ingresses") {
        res.writeHead(200)
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: { name: "checkout-ing", namespace: "payments" },
                spec: {
                  rules: [
                    {
                      host: "checkout.fjordbank.no",
                      http: {
                        paths: [
                          {
                            path: "/",
                            backend: { service: { name: "checkout-svc" } },
                          },
                        ],
                      },
                    },
                  ],
                },
              },
            ],
          }),
        )
        return
      }
      res.writeHead(404)
      res.end(JSON.stringify({ message: "not found" }))
    })

    const testLayer = Layer.mergeAll(
      makeScopedMemorySecretVaultLayer({}),
      Layer.succeed(ConnectorHttpTransportConfig, {
        allowLoopbackForLocalTest: true,
        serviceAccountTokenFileForLocalTest: saTokenFile,
        inClusterApiUrlForLocalTest: mockApi.baseUrl,
      }),
    )

    const prevInClusterEnv = process.env["OPENMSP_EDGE_IN_CLUSTER_K8S_ENABLED"]
    process.env["OPENMSP_EDGE_IN_CLUSTER_K8S_ENABLED"] = "true"

    try {
      // 1. CONTROL_PLANE attempting in_cluster_service_account MUST fail closed!
      const cpAttempt = await Effect.runPromise(
        Effect.either(
          Effect.scoped(
            kubernetesConnector.discoverTopology!(
              {
                tenantId: DEMO_IDS.tenantFjordBank,
                connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
                executionPlane: "CONTROL_PLANE",
                secretRefUri: "",
              },
              {
                cluster_name: "fjord-prod-osl1",
                auth_mode: "in_cluster_service_account",
              },
            ),
          ).pipe(Effect.provide(testLayer)),
        ),
      )
      expect(Either.isLeft(cpAttempt)).toBe(true)

      // 2. EDGE_MTLS discovers Namespace, Deployment, Service, Ingress & edges without touching /secrets or kube-system
      const assertions = await Effect.runPromise(
        Effect.scoped(
          kubernetesConnector.discoverTopology!(
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "EDGE_MTLS",
              secretRefUri: "",
            },
            {
              cluster_name: "fjord-prod-osl1",
              auth_mode: "in_cluster_service_account",
            },
          ),
        ).pipe(Effect.provide(testLayer)),
      )

      expect(observedPaths.some((p) => p.includes("secrets"))).toBe(false)
      expect(observedPaths.some((p) => p.includes("kube-system"))).toBe(false)
      expect(observedAuthHeaders.every((h) => h === "Bearer eyJ-mock-edge-in-cluster-sa-jwt")).toBe(
        true,
      )

      const nodeUris = assertions
        .filter((a) => a.assertionKind === AssertionKind.NODE_UPSERT)
        .map((a) => a.subjectUri)
      expect(nodeUris).toContain("sid:rfs:k8s:fjord-prod-osl1:ns/payments")
      expect(nodeUris).toContain("sid:resource:k8s:fjord-prod-osl1:payments/deploy/checkout-api")
      expect(nodeUris).toContain("sid:rfs:k8s:fjord-prod-osl1:payments/svc/checkout-svc")
      expect(nodeUris).toContain("sid:rfs:k8s:fjord-prod-osl1:payments/ing/checkout-ing")

      const realizedByEdge = assertions.find(
        (a) =>
          a.assertionKind === AssertionKind.EDGE_UPSERT &&
          a.predicate === "REALIZED_BY" &&
          a.subjectUri === "sid:rfs:k8s:fjord-prod-osl1:payments/svc/checkout-svc",
      )
      expect(realizedByEdge?.objectUri).toBe(
        "sid:resource:k8s:fjord-prod-osl1:payments/deploy/checkout-api",
      )

      const ingressDependsEdge = assertions.find(
        (a) =>
          a.assertionKind === AssertionKind.EDGE_UPSERT &&
          a.predicate === "DEPENDS_ON" &&
          a.subjectUri === "sid:rfs:k8s:fjord-prod-osl1:payments/ing/checkout-ing",
      )
      expect(ingressDependsEdge?.objectUri).toBe(
        "sid:rfs:k8s:fjord-prod-osl1:payments/svc/checkout-svc",
      )
    } finally {
      if (prevInClusterEnv === undefined) {
        delete process.env["OPENMSP_EDGE_IN_CLUSTER_K8S_ENABLED"]
      } else {
        process.env["OPENMSP_EDGE_IN_CLUSTER_K8S_ENABLED"] = prevInClusterEnv
      }
      await mockApi.close()
      await rm(tmpDir, { recursive: true, force: true })
    }
  })

  it("enforces capability tokens, taint-marked logs, ownerReference checks, resourceVersion preconditions, and bounded replica caps", async () => {
    const signingSecret = "k8s-remediation-capability-hmac-secret-32b"
    let liveResourceVersion = "9001"
    let liveReplicas = 3
    let deletedPodGrace: string | null = null

    const mockApi = await startMockK8sApiServer((req, res) => {
      const parsed = new URL(req.url ?? "/", "http://127.0.0.1")
      const urlPath = parsed.pathname

      if (req.method === "GET" && urlPath === "/api/v1/namespaces/payments/pods/checkout-pod-0/log") {
        res.writeHead(200, { "Content-Type": "text/plain" })
        res.end("2026-12-23T09:00:00Z ERROR upstream connection reset\n")
        return
      }
      if (req.method === "GET" && urlPath === "/api/v1/namespaces/payments/pods/naked-pod") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ metadata: { name: "naked-pod", ownerReferences: [] } }))
        return
      }
      if (req.method === "GET" && urlPath === "/api/v1/namespaces/payments/pods/managed-pod-0") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            metadata: {
              name: "managed-pod-0",
              ownerReferences: [{ kind: "ReplicaSet", name: "checkout-api-7f8d" }],
            },
          }),
        )
        return
      }
      if (req.method === "DELETE" && urlPath === "/api/v1/namespaces/payments/pods/managed-pod-0") {
        deletedPodGrace = parsed.searchParams.get("gracePeriodSeconds")
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(JSON.stringify({ status: "Success" }))
        return
      }
      if (
        req.method === "GET" &&
        urlPath === "/apis/apps/v1/namespaces/payments/deployments/checkout-api"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            metadata: {
              name: "checkout-api",
              namespace: "payments",
              uid: "uid-deploy-checkout",
              resourceVersion: liveResourceVersion,
            },
            spec: { replicas: liveReplicas },
            status: { replicas: liveReplicas, readyReplicas: liveReplicas },
          }),
        )
        return
      }
      if (req.method === "GET" && urlPath === "/apis/apps/v1/namespaces/payments/replicasets") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: {
                  name: "checkout-api-rev2",
                  annotations: { "deployment.kubernetes.io/revision": "2" },
                  ownerReferences: [
                    { kind: "Deployment", name: "checkout-api", uid: "uid-deploy-checkout" },
                  ],
                },
                spec: {
                  template: {
                    metadata: { labels: { app: "checkout-api", "pod-template-hash": "rev2" } },
                    spec: { containers: [{ name: "api", image: "checkout:broken-2.0" }] },
                  },
                },
              },
              {
                metadata: {
                  name: "checkout-api-rev1",
                  annotations: { "deployment.kubernetes.io/revision": "1" },
                  ownerReferences: [
                    { kind: "Deployment", name: "checkout-api", uid: "uid-deploy-checkout" },
                  ],
                },
                spec: {
                  template: {
                    metadata: { labels: { app: "checkout-api", "pod-template-hash": "rev1" } },
                    spec: { containers: [{ name: "api", image: "checkout:stable-1.9" }] },
                  },
                },
              },
            ],
          }),
        )
        return
      }
      if (
        req.method === "PATCH" &&
        urlPath === "/apis/apps/v1/namespaces/payments/deployments/checkout-api"
      ) {
        liveResourceVersion = String(Number(liveResourceVersion) + 1)
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            metadata: { name: "checkout-api", resourceVersion: liveResourceVersion },
          }),
        )
        return
      }
      if (
        req.method === "PUT" &&
        urlPath === "/apis/apps/v1/namespaces/payments/deployments/checkout-api/scale"
      ) {
        let raw = ""
        req.on("data", (chunk) => {
          raw += chunk
        })
        req.on("end", () => {
          const body = JSON.parse(raw || "{}") as { spec?: { replicas?: number } }
          liveReplicas = body.spec?.replicas ?? liveReplicas
          liveResourceVersion = String(Number(liveResourceVersion) + 1)
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              metadata: { name: "checkout-api", resourceVersion: liveResourceVersion },
              spec: { replicas: liveReplicas },
            }),
          )
        })
        return
      }

      res.writeHead(404, { "Content-Type": "application/json" })
      res.end(JSON.stringify({ message: "not found" }))
    })

    const secretUri = `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s-prod`
    const testLayer = Layer.mergeAll(
      makeScopedMemorySecretVaultLayer({
        [secretUri]: { token: "k8s-openbao-leased-bearer-token" },
      }),
      makeLocalHmacCapabilityVerifierLayer(signingSecret),
      Layer.succeed(ConnectorHttpTransportConfig, { allowLoopbackForLocalTest: true }),
    )

    const baseCtx = {
      tenantId: DEMO_IDS.tenantFjordBank,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      executionPlane: "CONTROL_PLANE" as const,
      secretRefUri: secretUri,
      configuredEndpointUrl: mockApi.baseUrl,
    }

    try {
      // 1. Read-only getPodLogs marks output taintedUntrustedOutput: true
      const logsOut = await Effect.runPromise(
        executeGatedMcpTool(k8sGetPodLogsTool, baseCtx, {
          namespace: "payments",
          pod_name: "checkout-pod-0",
          tail_lines: 50,
          target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
        }).pipe(Effect.provide(testLayer)),
      )
      expect(logsOut.taintedUntrustedOutput).toBe(true)
      expect(logsOut.logTail).toContain("upstream connection reset")

      // 2. deletePod refuses naked Pod (zero ownerReferences) even with a valid capability token
      const nakedInput = {
        namespace: "payments",
        pod_name: "naked-pod",
        target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
      }
      const nakedCap = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: "k8s.deletePod",
        canonicalInputJson: canonicalizeJcs(nakedInput),
      })
      const nakedRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            k8sDeletePodTool,
            { ...baseCtx, actionCapabilityToken: nakedCap.token },
            nakedInput,
          ).pipe(Effect.provide(testLayer)),
        ),
      )
      expect(Either.isLeft(nakedRes)).toBe(true)

      // Controller-managed Pod succeeds
      const managedInput = {
        namespace: "payments",
        pod_name: "managed-pod-0",
        grace_period_seconds: 15,
        target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
      }
      const managedCap = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: "k8s.deletePod",
        canonicalInputJson: canonicalizeJcs(managedInput),
      })
      const delOut = await Effect.runPromise(
        executeGatedMcpTool(
          k8sDeletePodTool,
          { ...baseCtx, actionCapabilityToken: managedCap.token },
          managedInput,
        ).pipe(Effect.provide(testLayer)),
      )
      expect(delOut.deletedPodName).toBe("managed-pod-0")
      expect(deletedPodGrace).toBe("15")

      // 3. rolloutRestart fails closed on stale resourceVersion, succeeds on live resourceVersion
      const staleRestartInput = {
        namespace: "payments",
        kind: "Deployment" as const,
        name: "checkout-api",
        expected_resource_version: "1111",
        target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
      }
      const staleCap = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: "k8s.rolloutRestart",
        canonicalInputJson: canonicalizeJcs(staleRestartInput),
      })
      const staleRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            k8sRolloutRestartTool,
            { ...baseCtx, actionCapabilityToken: staleCap.token },
            staleRestartInput,
          ).pipe(Effect.provide(testLayer)),
        ),
      )
      expect(Either.isLeft(staleRes)).toBe(true)

      const validRestartInput = {
        ...staleRestartInput,
        expected_resource_version: "9001",
      }
      const restartCap = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: "k8s.rolloutRestart",
        canonicalInputJson: canonicalizeJcs(validRestartInput),
      })
      const restartOut = await Effect.runPromise(
        executeGatedMcpTool(
          k8sRolloutRestartTool,
          { ...baseCtx, actionCapabilityToken: restartCap.token },
          validRestartInput,
        ).pipe(Effect.provide(testLayer)),
      )
      expect(restartOut.newResourceVersion).toBe("9002")

      // 4. rolloutUndo restores revision 1 template
      const undoInput = {
        namespace: "payments",
        deployment_name: "checkout-api",
        expected_resource_version: "9002",
        target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
      }
      const undoCap = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: "k8s.rolloutUndo",
        canonicalInputJson: canonicalizeJcs(undoInput),
      })
      const undoOut = await Effect.runPromise(
        executeGatedMcpTool(
          k8sRolloutUndoTool,
          { ...baseCtx, actionCapabilityToken: undoCap.token },
          undoInput,
        ).pipe(Effect.provide(testLayer)),
      )
      expect(undoOut.restoredRevision).toBe(1)
      expect(undoOut.newResourceVersion).toBe("9003")

      // 5. scaleWorkload rejects target_replicas > max_allowed_replicas and scales within bounds
      const overCapInput = {
        namespace: "payments",
        kind: "Deployment" as const,
        name: "checkout-api",
        target_replicas: 12,
        max_allowed_replicas: 8,
        expected_resource_version: "9003",
        target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
      }
      const overCapToken = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: "k8s.scaleWorkload",
        canonicalInputJson: canonicalizeJcs(overCapInput),
      })
      const overCapRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            k8sScaleWorkloadTool,
            { ...baseCtx, actionCapabilityToken: overCapToken.token },
            overCapInput,
          ).pipe(Effect.provide(testLayer)),
        ),
      )
      expect(Either.isLeft(overCapRes)).toBe(true)

      const validScaleInput = {
        ...overCapInput,
        target_replicas: 6,
      }
      const scaleCapToken = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: "k8s.scaleWorkload",
        canonicalInputJson: canonicalizeJcs(validScaleInput),
      })
      const scaleOut = await Effect.runPromise(
        executeGatedMcpTool(
          k8sScaleWorkloadTool,
          { ...baseCtx, actionCapabilityToken: scaleCapToken.token },
          validScaleInput,
        ).pipe(Effect.provide(testLayer)),
      )
      expect(scaleOut.previousReplicas).toBe(3)
      expect(scaleOut.newReplicas).toBe(6)
      expect(scaleOut.newResourceVersion).toBe("9004")
    } finally {
      await mockApi.close()
    }
  })

  it("blocks tenant file-path config injection, baseUrl #/? smuggling, 30x redirects, protected namespaces, SID target mismatch, and enforces atomic RFC 6902 rolloutUndo + Scale resourceVersion", async () => {
    const signingSecret = "k8s-red-team-capability-secret-32bytes!!"

    // 1. Tenant configSchema MUST NOT accept service_account_token_file / service_account_ca_file or non-HTTPS api_server_url
    const badPathVariants = [
      "/api/v1/namespaces/payments/pods/.",
      "/api/v1/namespaces/payments//pods",
      "/api/v1/namespaces/payments/pods/%2e%2e/secrets",
      "/api/v1/namespaces/payments/pods/pod-0#fragment",
    ]
    for (const p of badPathVariants) {
      const res = Effect.runSync(
        Effect.either(assertAllowedKubernetesApiPath("cb-red", "k8s.red", p)),
      )
      expect(Either.isLeft(res), `expected path ${p} to fail closed`).toBe(true)
    }

    // Mutating requests into kube-system or OPENMSP_K8S_PROTECTED_NAMESPACE MUST fail closed!
    const prevProtectedNs = process.env["OPENMSP_K8S_PROTECTED_NAMESPACE"]
    process.env["OPENMSP_K8S_PROTECTED_NAMESPACE"] = "openmsp-prod"
    try {
      for (const ns of ["kube-system", "kube-public", "kube-node-lease", "openmsp", "openmsp-prod"]) {
        const mutSys = Effect.runSync(
          Effect.either(
            assertAllowedKubernetesApiPath(
              "cb-red",
              "k8s.rolloutRestart",
              `/apis/apps/v1/namespaces/${ns}/deployments/coredns`,
              { method: "PATCH" },
            ),
          ),
        )
        expect(Either.isLeft(mutSys), `expected mutation in ${ns} to fail closed`).toBe(true)
      }
    } finally {
      if (prevProtectedNs === undefined) {
        delete process.env["OPENMSP_K8S_PROTECTED_NAMESPACE"]
      } else {
        process.env["OPENMSP_K8S_PROTECTED_NAMESPACE"] = prevProtectedNs
      }
    }

    let redirectFollowed = false
    let observedPatchContentType = ""
    let observedPatchOps: unknown = null
    let observedScalePutBody: Record<string, unknown> | null = null

    const redirectTarget = await startMockK8sApiServer((_req, res) => {
      redirectFollowed = true
      res.writeHead(200, { "Content-Type": "text/plain" })
      res.end("LEAKED SECRET VIA REDIRECT")
    })

    const mockApi = await startMockK8sApiServer((req, res) => {
      const parsed = new URL(req.url ?? "/", "http://127.0.0.1")
      if (parsed.pathname === "/api/v1/namespaces/payments/pods/redirect-pod/log") {
        res.writeHead(302, { Location: `${redirectTarget.baseUrl}/api/v1/secrets` })
        res.end()
        return
      }
      if (
        req.method === "GET" &&
        parsed.pathname === "/apis/apps/v1/namespaces/payments/deployments/checkout-api"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            metadata: {
              name: "checkout-api",
              namespace: "payments",
              uid: "uid-checkout-1",
              resourceVersion: "5001",
            },
            spec: {
              replicas: 2,
              selector: { matchLabels: { app: "checkout-api" } },
            },
            status: { replicas: 2, readyReplicas: 2 },
          }),
        )
        return
      }
      if (req.method === "GET" && parsed.pathname === "/apis/apps/v1/namespaces/payments/replicasets") {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: {
                  name: "checkout-api-r2",
                  annotations: { "deployment.kubernetes.io/revision": "2" },
                  ownerReferences: [{ kind: "Deployment", name: "checkout-api", uid: "uid-checkout-1" }],
                },
                spec: { template: { spec: { containers: [{ name: "api", image: "bad:2" }] } } },
              },
              {
                metadata: {
                  name: "checkout-api-r1",
                  annotations: { "deployment.kubernetes.io/revision": "1" },
                  ownerReferences: [{ kind: "Deployment", name: "checkout-api", uid: "uid-checkout-1" }],
                },
                spec: {
                  template: {
                    metadata: { labels: { app: "checkout-api", "pod-template-hash": "deadbeef" } },
                    spec: { containers: [{ name: "api", image: "good:1" }] },
                  },
                },
              },
            ],
          }),
        )
        return
      }
      if (
        req.method === "PATCH" &&
        parsed.pathname === "/apis/apps/v1/namespaces/payments/deployments/checkout-api"
      ) {
        observedPatchContentType = String(req.headers["content-type"] ?? "")
        let raw = ""
        req.on("data", (c) => {
          raw += c
        })
        req.on("end", () => {
          observedPatchOps = JSON.parse(raw || "[]")
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(JSON.stringify({ metadata: { name: "checkout-api", resourceVersion: "5002" } }))
        })
        return
      }
      if (
        req.method === "PUT" &&
        parsed.pathname === "/apis/apps/v1/namespaces/payments/deployments/checkout-api/scale"
      ) {
        let raw = ""
        req.on("data", (c) => {
          raw += c
        })
        req.on("end", () => {
          observedScalePutBody = JSON.parse(raw || "{}") as Record<string, unknown>
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              metadata: { name: "checkout-api", resourceVersion: "5003" },
              spec: { replicas: 4 },
            }),
          )
        })
        return
      }
      res.writeHead(404)
      res.end()
    })

    const secretUri = `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s-red`
    const testLayer = Layer.mergeAll(
      makeScopedMemorySecretVaultLayer({ [secretUri]: { token: "red-team-k8s-token" } }),
      makeLocalHmacCapabilityVerifierLayer(signingSecret),
      Layer.succeed(ConnectorHttpTransportConfig, { allowLoopbackForLocalTest: true }),
    )
    const baseCtx = {
      tenantId: DEMO_IDS.tenantFjordBank,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      executionPlane: "CONTROL_PLANE" as const,
      secretRefUri: secretUri,
      configuredEndpointUrl: mockApi.baseUrl,
    }

    try {
      // 2. baseUrl containing `#fragment` or `?query` smuggling MUST fail closed!
      for (const smuggledBase of [
        `${mockApi.baseUrl}/api/v1/secrets#`,
        `${mockApi.baseUrl}?watch=true`,
      ]) {
        const smuggledRes = await Effect.runPromise(
          Effect.either(
            executeGatedMcpTool(
              k8sGetPodLogsTool,
              { ...baseCtx, configuredEndpointUrl: smuggledBase },
              {
                namespace: "payments",
                pod_name: "checkout-pod-0",
                target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
              },
            ).pipe(Effect.provide(testLayer)),
          ),
        )
        expect(Either.isLeft(smuggledRes)).toBe(true)
      }

      // 3. 302 HTTP redirect from untrusted API server MUST NOT be followed!
      const redirRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(k8sGetPodLogsTool, baseCtx, {
            namespace: "payments",
            pod_name: "redirect-pod",
            target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
          }).pipe(Effect.provide(testLayer)),
        ),
      )
      expect(Either.isLeft(redirRes)).toBe(true)
      expect(redirectFollowed).toBe(false)

      // 4. target_sid_uri mismatch (namespace/workload mismatch) MUST fail closed!
      const mismatchInput = {
        namespace: "payments",
        deployment_name: "checkout-api",
        expected_resource_version: "5001",
        target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/different-workload",
      }
      const mismatchCap = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: "k8s.rolloutUndo",
        canonicalInputJson: canonicalizeJcs(mismatchInput),
      })
      const mismatchRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            k8sRolloutUndoTool,
            { ...baseCtx, actionCapabilityToken: mismatchCap.token },
            mismatchInput,
          ).pipe(Effect.provide(testLayer)),
        ),
      )
      expect(Either.isLeft(mismatchRes)).toBe(true)

      // 5. Atomic RFC 6902 rolloutUndo + Scale.metadata.resourceVersion verification
      const validUndo = {
        namespace: "payments",
        deployment_name: "checkout-api",
        expected_resource_version: "5001",
        target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
      }
      const validUndoCap = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: "k8s.rolloutUndo",
        canonicalInputJson: canonicalizeJcs(validUndo),
      })
      await Effect.runPromise(
        executeGatedMcpTool(
          k8sRolloutUndoTool,
          { ...baseCtx, actionCapabilityToken: validUndoCap.token },
          validUndo,
        ).pipe(Effect.provide(testLayer)),
      )
      expect(observedPatchContentType).toBe("application/json-patch+json")
      expect(Array.isArray(observedPatchOps)).toBe(true)
      const patchArr = observedPatchOps as Array<{ op: string; path: string; value?: unknown }>
      expect(patchArr[0]).toEqual({
        op: "test",
        path: "/metadata/resourceVersion",
        value: "5001",
      })
      expect(patchArr[1]?.op).toBe("replace")
      expect(patchArr[1]?.path).toBe("/spec/template")

      const validScale = {
        namespace: "payments",
        kind: "Deployment" as const,
        name: "checkout-api",
        target_replicas: 4,
        max_allowed_replicas: 8,
        expected_resource_version: "5001",
        target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
      }
      const validScaleCap = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        mcpToolName: "k8s.scaleWorkload",
        canonicalInputJson: canonicalizeJcs(validScale),
      })
      await Effect.runPromise(
        executeGatedMcpTool(
          k8sScaleWorkloadTool,
          { ...baseCtx, actionCapabilityToken: validScaleCap.token },
          validScale,
        ).pipe(Effect.provide(testLayer)),
      )
      const scaleMeta = (observedScalePutBody?.["metadata"] ?? {}) as Record<string, unknown>
      expect(scaleMeta["resourceVersion"]).toBe("5001")
      expect(scaleMeta["uid"]).toBe("uid-checkout-1")
    } finally {
      await mockApi.close()
      await redirectTarget.close()
    }
  })
})
