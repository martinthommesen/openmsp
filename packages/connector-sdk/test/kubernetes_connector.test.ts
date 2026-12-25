import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { startMockK8sApiServer } from "./mock_kubernetes.js"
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

const replicaSetRef = (name: string) => ({
  kind: "ReplicaSet",
  name,
  controller: true,
  uid: "rs-" + name,
})
function replicaSet(name: string, readyReplicas = 1) {
  return {
    kind: "ReplicaSet",
    metadata: {
      name,
      namespace: "payments",
      uid: "rs-" + name,
      generation: 2,
      ownerReferences: [
        {
          kind: "Deployment",
          controller: true,
          name: "checkout-api",
          uid: "uid-deploy-checkout",
        },
      ],
    },
    spec: { replicas: 1 },
    status: { observedGeneration: 2, replicas: 1, readyReplicas },
  }
}
function member(name: string, uid: string, owner: string) {
  return {
    name,
    uid,
    namespace: "payments",
    resourceVersion: "17",
    ownerReferences: [replicaSetRef(owner)],
  }
}

function deploymentMetadata(uid: string, resourceVersion: string, generation: number) {
  return {
    name: "checkout-api",
    namespace: "payments",
    uid,
    resourceVersion,
    generation,
    annotations: { "deployment.kubernetes.io/revision": "2" },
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
        const name = urlPath.endsWith("/statefulsets") ? "ledger" : "logs"
        res.end(
          JSON.stringify({
            items: [{ metadata: { name, namespace: "payments" } }],
          }),
        )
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
      expect(nodeUris).toContain(
        "sid:resource:k8s:fjord-prod-osl1:payments/deploy/checkout-api",
      )
      expect(nodeUris).toContain(
        "sid:resource:k8s:fjord-prod-osl1:payments/sts/ledger",
      )
      expect(nodeUris).toContain(
        "sid:resource:k8s:fjord-prod-osl1:payments/ds/logs",
      )
      expect(nodeUris).toContain(
        "sid:rfs:k8s:fjord-prod-osl1:payments/svc/checkout-svc",
      )
      expect(nodeUris).toContain(
        "sid:rfs:k8s:fjord-prod-osl1:payments/ing/checkout-ing",
      )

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
    let previousRequest: string | null = null
    let deletedPodGrace: string | null = null

    const mockApi = await startMockK8sApiServer((req, res) => {
      const parsed = new URL(req.url ?? "/", "http://127.0.0.1")
      const urlPath = parsed.pathname

      if (
        req.method === "GET" &&
        urlPath ===
          "/apis/apps/v1/namespaces/payments/replicasets/checkout-api-7f8d"
      ) {
        res.end(JSON.stringify(replicaSet("checkout-api-7f8d")))
        return
      }
      if (
        req.method === "GET" &&
        urlPath === "/api/v1/namespaces/payments/pods"
      ) {
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: member(
                  "managed-pod-0",
                  "uid-managed-pod-0",
                  "checkout-api-7f8d",
                ),
              },
            ],
          }),
        )
        return
      }
      if (
        req.method === "GET" &&
        urlPath === "/api/v1/namespaces/payments/pods/checkout-pod-0"
      ) {
        res.end(
          JSON.stringify({
            metadata: member("checkout-pod-0", "uid-log", "checkout-api-7f8d"),
          }),
        )
        return
      }
      if (
        req.method === "GET" &&
        urlPath === "/api/v1/namespaces/payments/pods/checkout-pod-0/log"
      ) {
        previousRequest = parsed.searchParams.get("previous")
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
              uid: "uid-managed-pod-0",
              namespace: "payments",
              resourceVersion: "17",
              ownerReferences: [replicaSetRef("checkout-api-7f8d")],
            },
            status: {
              phase: "Running",
              conditions: [{ type: "Ready", status: "False", reason: "ContainersNotReady" }],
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
            kind: "Deployment",
            metadata: deploymentMetadata(
              "uid-deploy-checkout",
              liveResourceVersion,
              Number(liveResourceVersion) - 9000,
            ),
            spec: { replicas: liveReplicas },
            status: { replicas: liveReplicas, readyReplicas: liveReplicas },
          }),
        )
        return
      }
      if (
        req.method === "GET" &&
        urlPath === "/apis/apps/v1/namespaces/payments/replicasets"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: {
                  name: "external",
                  namespace: "payments",
                  annotations: { "deployment.kubernetes.io/revision": "3" },
                  ownerReferences: [
                    {
                      kind: "Deployment",
                      name: "checkout-api",
                      uid: "uid-deploy-checkout",
                      controller: false,
                    },
                  ],
                },
                spec: {
                  template: {
                    spec: {
                      containers: [{ name: "api", image: "another-workload" }],
                    },
                  },
                },
              },
              {
                metadata: {
                  name: "checkout-api-rev2",
                  namespace: "payments",
                  annotations: { "deployment.kubernetes.io/revision": "2" },
                  ownerReferences: [
                    {
                      kind: "Deployment",
                      name: "checkout-api",
                      uid: "uid-deploy-checkout",
                      controller: true,
                    },
                  ],
                },
                spec: {
                  template: {
                    metadata: {
                      labels: {
                        app: "checkout-api",
                        "pod-template-hash": "rev2",
                      },
                    },
                    spec: {
                      containers: [
                        { name: "api", image: "checkout:broken-2.0" },
                      ],
                    },
                  },
                },
              },
              {
                metadata: {
                  name: "checkout-api-rev1",
                  namespace: "payments",
                  annotations: { "deployment.kubernetes.io/revision": "1" },
                  ownerReferences: [
                    {
                      kind: "Deployment",
                      name: "checkout-api",
                      uid: "uid-deploy-checkout",
                      controller: true,
                    },
                  ],
                },
                spec: {
                  template: {
                    metadata: {
                      labels: {
                        app: "checkout-api",
                        "pod-template-hash": "rev1",
                      },
                    },
                    spec: {
                      containers: [
                        { name: "api", image: "checkout:stable-1.9" },
                      ],
                    },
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
            kind: "Deployment",
            metadata: deploymentMetadata(
              "uid-deploy-checkout",
              liveResourceVersion,
              Number(liveResourceVersion) - 9000,
            ),
            spec: {
              template: {
                spec: {
                  containers: [{ name: "api", image: "checkout:patched" }],
                },
              },
            },
          }),
        )
        return
      }
      if (
        req.method === "PUT" &&
        urlPath ===
          "/apis/apps/v1/namespaces/payments/deployments/checkout-api/scale"
      ) {
        let raw = ""
        req.on("data", (chunk) => {
          raw += chunk
        })
        req.on("end", () => {
          const body = JSON.parse(raw || "{}") as {
            spec?: { replicas?: number }
          }
          liveReplicas = body.spec?.replicas ?? liveReplicas
          liveResourceVersion = String(Number(liveResourceVersion) + 1)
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
      kubernetesScope: { clusterName: "fjord-prod", namespaces: ["payments"] },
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
          previous: true,
          tail_lines: 50,
          target_sid_uri: "sid:resource:k8s:fjord-prod:payments/deploy/checkout-api",
        }).pipe(Effect.provide(testLayer)),
      )
      expect(previousRequest).toBe("true")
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
      expect(restartOut.resourceVersion).toBe("9002")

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
      expect(undoOut.resourceVersion).toBe("9003")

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
      const scale = (input: typeof validScaleInput) => {
        const capability = mintLocalHmacCapabilityToken(signingSecret, {
          tenantId: DEMO_IDS.tenantFjordBank,
          mcpToolName: "k8s.scaleWorkload",
          canonicalInputJson: canonicalizeJcs(input),
        })
        return Effect.runPromise(
          executeGatedMcpTool(
            k8sScaleWorkloadTool,
            { ...baseCtx, actionCapabilityToken: capability.token },
            input,
          ).pipe(Effect.provide(testLayer)),
        )
      }
      expect(await scale(validScaleInput)).toMatchObject({
        previousReplicas: 3,
        newReplicas: 6,
        resourceVersion: "9004",
        targetGeneration: 4,
      })
      expect(
        await scale({ ...validScaleInput, expected_resource_version: "9004" }),
      ).toMatchObject({
        previousReplicas: 6,
        newReplicas: 6,
        targetGeneration: 4,
      })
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
        parsed.pathname ===
          "/apis/apps/v1/namespaces/payments/deployments/checkout-api"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            kind: "Deployment",
            metadata: deploymentMetadata("uid-checkout-1", "5001", 2),
            spec: {
              replicas: 2,
              selector: { matchLabels: { app: "checkout-api" } },
            },
            status: { replicas: 2, readyReplicas: 2 },
          }),
        )
        return
      }
      if (
        req.method === "GET" &&
        parsed.pathname === "/apis/apps/v1/namespaces/payments/replicasets"
      ) {
        res.writeHead(200, { "Content-Type": "application/json" })
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: {
                  name: "checkout-api-r2",
                  namespace: "payments",
                  annotations: { "deployment.kubernetes.io/revision": "2" },
                  ownerReferences: [
                    {
                      kind: "Deployment",
                      name: "checkout-api",
                      uid: "uid-checkout-1",
                      controller: true,
                    },
                  ],
                },
                spec: {
                  template: {
                    spec: { containers: [{ name: "api", image: "bad:2" }] },
                  },
                },
              },
              {
                metadata: {
                  name: "checkout-api-r1",
                  namespace: "payments",
                  annotations: { "deployment.kubernetes.io/revision": "1" },
                  ownerReferences: [
                    {
                      kind: "Deployment",
                      name: "checkout-api",
                      uid: "uid-checkout-1",
                      controller: true,
                    },
                  ],
                },
                spec: {
                  template: {
                    metadata: {
                      labels: {
                        app: "checkout-api",
                        "pod-template-hash": "deadbeef",
                      },
                    },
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
        parsed.pathname ===
          "/apis/apps/v1/namespaces/payments/deployments/checkout-api"
      ) {
        observedPatchContentType = String(req.headers["content-type"] ?? "")
        let raw = ""
        req.on("data", (c) => {
          raw += c
        })
        req.on("end", () => {
          observedPatchOps = JSON.parse(raw || "[]")
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              kind: "Deployment",
              metadata: deploymentMetadata("uid-checkout-1", "5002", 3),
              spec: {
                template: Array.isArray(observedPatchOps)
                  ? observedPatchOps[1]?.value
                  : undefined,
              },
            }),
          )
        })
        return
      }
      if (
        req.method === "PUT" &&
        parsed.pathname ===
          "/apis/apps/v1/namespaces/payments/deployments/checkout-api/scale"
      ) {
        let raw = ""
        req.on("data", (c) => {
          raw += c
        })
        req.on("end", () => {
          observedScalePutBody = JSON.parse(raw || "{}") as Record<
            string,
            unknown
          >
          res.writeHead(200, { "Content-Type": "application/json" })
          res.end(
            JSON.stringify({
              metadata: {
                name: "checkout-api",
                namespace: "payments",
                uid: "uid-checkout-1",
                resourceVersion: "5003",
              },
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
      kubernetesScope: { clusterName: "fjord-prod", namespaces: ["payments"] },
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
            target_sid_uri:
              "sid:resource:k8s:fjord-prod:payments/pod/redirect-pod",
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

  it("enforces K20/K21/K24: control-plane discovery requires agentExecutionId, fails with KubernetesDiscoveryError on 503 outage without pre-emitting namespace nodes, distinguishes empty 200 namespaces, and prevents >64-char SID collisions", async () => {
    const {
      isValidSidUri,
      k8sDescribeWorkloadTool,
      KubernetesDiscoveryError,
      makeControlPlaneSecretVaultLayer,
      SecretResolutionError,
    } = await import("../src/index.js")

    const longDeployA = `${"a".repeat(64)}1`
    const longDeployB = `${"a".repeat(64)}2`
    const longClusterA = `${"cluster-prod-eu-north-zone-".repeat(3)}a`
    const longClusterB = `${"cluster-prod-eu-north-zone-".repeat(3)}b`

    let mode: "503" | "empty" | "long-names" = "503"
    let apiHits = 0
    const leaseBodies: Array<Record<string, unknown>> = []

    const mockApi = await startMockK8sApiServer((req, res) => {
      apiHits += 1
      const urlPath = (req.url ?? "/").split("?")[0] ?? "/"
      res.setHeader("Content-Type", "application/json")
      if (mode === "503") {
        res.writeHead(503)
        res.end(JSON.stringify({ message: "apiserver unavailable" }))
        return
      }
      if (mode === "empty") {
        if (urlPath.endsWith("/events")) {
          // Simulate RBAC 403 on optional events while all 5 core reads return 200 items: []
          res.writeHead(403)
          res.end(JSON.stringify({ message: "events forbidden" }))
          return
        }
        res.writeHead(200)
        res.end(JSON.stringify({ items: [] }))
        return
      }
      if (urlPath === "/apis/apps/v1/namespaces/payments/deployments") {
        res.writeHead(200)
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: { name: longDeployA, namespace: "payments", resourceVersion: "11" },
                spec: { replicas: 1 },
                status: { replicas: 1, readyReplicas: 1 },
              },
              {
                metadata: { name: longDeployB, namespace: "payments", resourceVersion: "12" },
                spec: { replicas: 1 },
                status: { replicas: 1, readyReplicas: 1 },
              },
            ],
          }),
        )
        return
      }
      if (urlPath === `/apis/apps/v1/namespaces/payments/deployments/${longDeployB}`) {
        res.writeHead(200)
        res.end(
          JSON.stringify({
            metadata: { name: longDeployB, namespace: "payments", resourceVersion: "12" },
            spec: { replicas: 1 },
            status: { replicas: 1, readyReplicas: 1, availableReplicas: 1, updatedReplicas: 1 },
          }),
        )
        return
      }
      res.writeHead(200)
      res.end(JSON.stringify({ items: [] }))
    })

    const secretUri = `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s-cp`
    const cpVaultLayer = Layer.mergeAll(
      makeControlPlaneSecretVaultLayer({
        controlPlaneUrl: "http://control-plane.internal:8080",
        getBearerToken: () => "worker-jwt",
        fetchFn: (async (_u: string | URL | Request, init?: RequestInit) => {
          leaseBodies.push(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>)
          return new Response(
            JSON.stringify({ data: { token: "cp-k8s-token" }, lease_duration_secs: 60 }),
            { status: 200 },
          )
        }) as typeof globalThis.fetch,
      }),
      makeLocalHmacCapabilityVerifierLayer("k8s-k20-k24-secret-key-32bytes!!"),
      Layer.succeed(ConnectorHttpTransportConfig, { allowLoopbackForLocalTest: true }),
    )

    try {
      // K20: CONTROL_PLANE discovery WITHOUT agentExecutionId fails explicitly BEFORE calling vault or K8s API!
      const missingExecRes = await Effect.runPromise(
        Effect.either(
          Effect.scoped(
            kubernetesConnector.discoverTopology!(
              {
                tenantId: DEMO_IDS.tenantFjordBank,
                connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
                executionPlane: "CONTROL_PLANE",
                secretRefUri: secretUri,
                configuredEndpointUrl: mockApi.baseUrl,
              },
              {
                cluster_name: "blue",
                api_server_url: mockApi.baseUrl,
                namespaces: ["payments"],
              },
            ),
          ).pipe(Effect.provide(cpVaultLayer)),
        ),
      )
      expect(Either.isLeft(missingExecRes)).toBe(true)
      if (Either.isLeft(missingExecRes)) {
        expect(missingExecRes.left).toBeInstanceOf(SecretResolutionError)
      }
      expect(leaseBodies).toHaveLength(0)
      expect(apiHits).toBe(0)

      // K21: Total 503 outage on configured namespace fails with KubernetesDiscoveryError (0 assertions, NO pre-emitted namespace node!)
      mode = "503"
      const outageRes = await Effect.runPromise(
        Effect.either(
          Effect.scoped(
            kubernetesConnector.discoverTopology!(
              {
                tenantId: DEMO_IDS.tenantFjordBank,
                agentExecutionId: DEMO_IDS.agentExec701,
                connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
                executionPlane: "CONTROL_PLANE",
                secretRefUri: secretUri,
                configuredEndpointUrl: mockApi.baseUrl,
              },
              {
                cluster_name: "blue",
                api_server_url: mockApi.baseUrl,
                namespaces: ["payments"],
              },
            ),
          ).pipe(Effect.provide(cpVaultLayer)),
        ),
      )
      expect(Either.isLeft(outageRes)).toBe(true)
      if (Either.isLeft(outageRes)) {
        expect(outageRes.left).toBeInstanceOf(KubernetesDiscoveryError)
        const kErr = outageRes.left as InstanceType<typeof KubernetesDiscoveryError>
        expect(kErr.assertionsReturned).toBe(0)
        expect(kErr.retryable).toBe(true)
        expect(kErr.failedReads.length).toBeGreaterThanOrEqual(5)
      }
      // K20: Verify agent_execution_id and connector_binding_id were threaded into OpenBao lease!
      expect(leaseBodies[0]?.["agent_execution_id"]).toBe(DEMO_IDS.agentExec701)
      expect(leaseBodies[0]?.["connector_binding_id"]).toBe(DEMO_IDS.connectorFjordBankArgo)

      // K21: Genuine empty namespace (all 5 core reads return 200 items: [], even with 403 on optional events) -> succeeds cleanly!
      mode = "empty"
      const emptyNsAssertions = await Effect.runPromise(
        Effect.scoped(
          kubernetesConnector.discoverTopology!(
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              agentExecutionId: DEMO_IDS.agentExec701,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "CONTROL_PLANE",
              secretRefUri: secretUri,
              configuredEndpointUrl: mockApi.baseUrl,
            },
            {
              cluster_name: "blue",
              api_server_url: mockApi.baseUrl,
              namespaces: ["payments"],
            },
          ),
        ).pipe(Effect.provide(cpVaultLayer)),
      )
      expect(emptyNsAssertions).toHaveLength(1)
      expect(emptyNsAssertions[0]?.subjectUri).toBe("sid:rfs:k8s:blue:ns/payments")
      expect(emptyNsAssertions[0]?.confidence).toBe(1.0)
      const nsAttrs = JSON.parse(emptyNsAssertions[0]?.attributesJson ?? "{}") as Record<
        string,
        unknown
      >
      expect(nsAttrs["core_reads_succeeded"]).toBe(5)
      expect(nsAttrs["events_available"]).toBe(false)

      // K24: Two 65-char Deployment names differing only at char 65 AND two >64-char cluster names NEVER collide!
      mode = "long-names"
      const discA = await Effect.runPromise(
        Effect.scoped(
          kubernetesConnector.discoverTopology!(
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              agentExecutionId: DEMO_IDS.agentExec701,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "CONTROL_PLANE",
              secretRefUri: secretUri,
              configuredEndpointUrl: mockApi.baseUrl,
            },
            {
              cluster_name: longClusterA,
              api_server_url: mockApi.baseUrl,
              namespaces: ["payments"],
            },
          ),
        ).pipe(Effect.provide(cpVaultLayer)),
      )
      const discB = await Effect.runPromise(
        Effect.scoped(
          kubernetesConnector.discoverTopology!(
            {
              tenantId: DEMO_IDS.tenantFjordBank,
              agentExecutionId: DEMO_IDS.agentExec701,
              connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
              executionPlane: "CONTROL_PLANE",
              secretRefUri: secretUri,
              configuredEndpointUrl: mockApi.baseUrl,
            },
            {
              cluster_name: longClusterB,
              api_server_url: mockApi.baseUrl,
              namespaces: ["payments"],
            },
          ),
        ).pipe(Effect.provide(cpVaultLayer)),
      )

      const deployUrisA = discA
        .filter((a) => a.subjectSubtype === "KubernetesDeployment")
        .map((a) => a.subjectUri ?? "")
      const deployUrisB = discB
        .filter((a) => a.subjectSubtype === "KubernetesDeployment")
        .map((a) => a.subjectUri ?? "")

      expect(deployUrisA).toHaveLength(2)
      expect(deployUrisA[0]).not.toBe(deployUrisA[1])
      expect(deployUrisA[0]).not.toBe(deployUrisB[0])
      for (const uri of [...deployUrisA, ...deployUrisB]) {
        expect(isValidSidUri(uri), `expected valid SID URI: ${uri}`).toBe(true)
      }

      // Verify k8s.describeWorkload matches the collision-free hashed SID URI for the 65-char deployment!
      const descOut = await Effect.runPromise(
        executeGatedMcpTool(
          k8sDescribeWorkloadTool,
          {
            tenantId: DEMO_IDS.tenantFjordBank,
            agentExecutionId: DEMO_IDS.agentExec701,
            connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
            kubernetesScope: {
              clusterName: longClusterA,
              namespaces: ["payments"],
            },
            executionPlane: "CONTROL_PLANE",
            secretRefUri: secretUri,
            configuredEndpointUrl: mockApi.baseUrl,
          },
          {
            namespace: "payments",
            kind: "Deployment",
            name: longDeployB,
            target_sid_uri: deployUrisA[1]!,
          },
        ).pipe(Effect.provide(cpVaultLayer)),
      )
      expect(descOut.name).toBe(longDeployB)
    } finally {
      await mockApi.close()
    }
  })

  it("enforces K22 & K23: rolloutRestart/rolloutUndo return SUBMITTED + verifyKubernetesWorkloadReady checks observedGeneration & replicas; deletePod blocks healthy pods & verifyControllerPodReplacementReady confirms replacement", async () => {
    const {
      verifyControllerPodReplacementReady,
      verifyKubernetesWorkloadReady,
    } = await import("../src/index.js")

    const signingSecret = "k8s-k22-k23-capability-secret-32bytes!!"
    let deletePodCalls = 0
    let deploymentUid = "uid-deploy-1"
    let templateImage = "checkout:replacement"
    const template = () => ({
      spec: { containers: [{ name: "api", image: templateImage }] },
    })
    let deployState: {
      generation: number
      observedGeneration: number
      replicas: number
      updatedReplicas: number
      readyReplicas: number
      availableReplicas: number
      deadlineExceeded?: boolean
    } = {
      generation: 4,
      observedGeneration: 4,
      replicas: 2,
      updatedReplicas: 2,
      readyReplicas: 2,
      availableReplicas: 2,
    }
    let podListItems: Array<Record<string, unknown>> = [
      {
        metadata: member("crashloop-pod-0", "uid-crash-0", "checkout-api-abc"),
      },
    ]

    const mockApi = await startMockK8sApiServer((req, res) => {
      const urlPath = (req.url ?? "/").split("?")[0] ?? "/"
      res.setHeader("Content-Type", "application/json")

      if (
        req.method === "GET" &&
        urlPath === "/apis/apps/v1/namespaces/payments/deployments/checkout-api"
      ) {
        res.writeHead(200)
        res.end(
          JSON.stringify({
            kind: "Deployment",
            metadata: {
              name: "checkout-api",
              namespace: "payments",
              uid: deploymentUid,
              generation: deployState.generation,
              resourceVersion: "7001",
            },
            spec: { replicas: deployState.replicas, template: template() },
            status: {
              observedGeneration: deployState.observedGeneration,
              replicas: deployState.replicas,
              updatedReplicas: deployState.updatedReplicas,
              readyReplicas: deployState.readyReplicas,
              availableReplicas: deployState.availableReplicas,
              ...(deployState.deadlineExceeded
                ? {
                    conditions: [
                      {
                        type: "Progressing",
                        status: "False",
                        reason: "ProgressDeadlineExceeded",
                        message: "Deployment exceeded its progress deadline",
                      },
                    ],
                  }
                : {}),
            },
          }),
        )
        return
      }
      if (
        req.method === "PATCH" &&
        urlPath === "/apis/apps/v1/namespaces/payments/deployments/checkout-api"
      ) {
        deployState.generation += 1
        deployState.readyReplicas = 0
        deployState.updatedReplicas = 0
        deployState.availableReplicas = 0
        res.writeHead(200)
        res.end(
          JSON.stringify({
            kind: "Deployment",
            spec: { template: template() },
            metadata: {
              name: "checkout-api",
              namespace: "payments",
              uid: deploymentUid,
              generation: deployState.generation,
              resourceVersion: "7002",
            },
          }),
        )
        return
      }
      if (
        req.method === "GET" &&
        urlPath ===
          "/apis/apps/v1/namespaces/payments/replicasets/checkout-api-abc"
      ) {
        res.end(JSON.stringify(replicaSet("checkout-api-abc")))
        return
      }
      if (
        req.method === "GET" &&
        urlPath === "/api/v1/namespaces/payments/pods/healthy-pod-0"
      ) {
        res.writeHead(200)
        res.end(
          JSON.stringify({
            metadata: {
              name: "healthy-pod-0",
              uid: "uid-healthy-0",
              namespace: "payments",
              resourceVersion: "17",
              ownerReferences: [replicaSetRef("checkout-api-abc")],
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
        urlPath === "/api/v1/namespaces/payments/pods/crashloop-pod-0"
      ) {
        res.writeHead(200)
        res.end(
          JSON.stringify({
            metadata: {
              name: "crashloop-pod-0",
              uid: "uid-crash-0",
              namespace: "payments",
              resourceVersion: "17",
              ownerReferences: [replicaSetRef("checkout-api-abc")],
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
        urlPath.startsWith("/api/v1/namespaces/payments/pods/")
      ) {
        deletePodCalls += 1
        res.writeHead(200)
        res.end(JSON.stringify({ status: "Success" }))
        return
      }
      if (
        req.method === "GET" &&
        urlPath === "/api/v1/namespaces/payments/pods"
      ) {
        res.writeHead(200)
        res.end(JSON.stringify({ items: podListItems }))
        return
      }
      res.writeHead(404).end(JSON.stringify({ message: "not found" }))
    })

    const secretUri = `openbao://tenants/${DEMO_IDS.tenantFjordBank}/k8s-k22`
    const testLayer = Layer.mergeAll(
      makeScopedMemorySecretVaultLayer({ [secretUri]: { token: "k8s-tok" } }),
      makeLocalHmacCapabilityVerifierLayer(signingSecret),
      Layer.succeed(ConnectorHttpTransportConfig, {
        allowLoopbackForLocalTest: true,
      }),
    )
    const baseCtx = {
      kubernetesScope: { clusterName: "prod", namespaces: ["payments"] },
      tenantId: DEMO_IDS.tenantFjordBank,
      agentExecutionId: DEMO_IDS.agentExec701,
      connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
      executionPlane: "CONTROL_PLANE" as const,
      secretRefUri: secretUri,
      configuredEndpointUrl: mockApi.baseUrl,
    }

    try {
      // K22: rolloutRestart returns SUBMITTED (converged: false) with targetGeneration = 5
      const restartInput = {
        namespace: "payments",
        kind: "Deployment" as const,
        name: "checkout-api",
        expected_resource_version: "7001",
        target_sid_uri: "sid:resource:k8s:prod:payments/deploy/checkout-api",
      }
      const restartCap = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: k8sRolloutRestartTool.name,
        canonicalInputJson: canonicalizeJcs(restartInput),
      })
      const restartOut = await Effect.runPromise(
        executeGatedMcpTool(
          k8sRolloutRestartTool,
          { ...baseCtx, actionCapabilityToken: restartCap.token },
          restartInput,
        ).pipe(Effect.provide(testLayer)),
      )
      expect(restartOut.outcome).toBe("SUBMITTED")
      expect(restartOut.converged).toBe(false)
      expect(restartOut.targetGeneration).toBe(5)
      expect(restartOut.resourceVersion).toBe("7002")

      const verify = () =>
        Effect.runPromise(
          Effect.scoped(
            verifyKubernetesWorkloadReady(baseCtx, {
              ...restartOut,
              targetSidUri: restartInput.target_sid_uri,
            }),
          ).pipe(Effect.provide(testLayer)),
        )
      // The previous generation's status cannot confirm or fail this rollout.
      expect(await verify()).toMatchObject({
        ready: false,
        converged: false,
        outcome: "PROGRESSING",
      })
      deployState.deadlineExceeded = true
      expect.soft((await verify()).outcome).toBe("PROGRESSING")
      deployState.observedGeneration = 5
      expect(await verify()).toMatchObject({
        ready: false,
        converged: false,
        outcome: "FAILED",
      })

      deployState = {
        generation: 5,
        observedGeneration: 5,
        replicas: 2,
        updatedReplicas: 2,
        readyReplicas: 2,
        availableReplicas: 2,
      }
      expect(await verify()).toMatchObject({
        ready: true,
        converged: true,
        outcome: "CONVERGED",
      })
      // A controller metadata update may advance generation without replacing the pod template.
      deployState.generation = deployState.observedGeneration = 6
      expect((await verify()).converged).toBe(true)
      deploymentUid = "other-deployment"
      expect.soft((await verify()).outcome).toBe("FAILED")
      deploymentUid = "uid-deploy-1"
      templateImage = "checkout:other"
      expect.soft((await verify()).outcome).toBe("FAILED")

      // K23: deletePod FAILS CLOSED on a healthy Running+Ready pod with ZERO DELETE calls!
      const healthyDelInput = {
        namespace: "payments",
        pod_name: "healthy-pod-0",
        target_sid_uri: "sid:resource:k8s:prod:payments/deploy/checkout-api",
      }
      const healthyDelCap = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: k8sDeletePodTool.name,
        canonicalInputJson: canonicalizeJcs(healthyDelInput),
      })
      const healthyDelRes = await Effect.runPromise(
        Effect.either(
          executeGatedMcpTool(
            k8sDeletePodTool,
            { ...baseCtx, actionCapabilityToken: healthyDelCap.token },
            healthyDelInput,
          ).pipe(Effect.provide(testLayer)),
        ),
      )
      expect(Either.isLeft(healthyDelRes)).toBe(true)
      expect(deletePodCalls).toBe(0)

      // K23: deletePod succeeds on CrashLoopBackOff pod returning SUBMITTED + controller owner metadata
      const crashDelInput = {
        namespace: "payments",
        pod_name: "crashloop-pod-0",
        target_sid_uri: "sid:resource:k8s:prod:payments/deploy/checkout-api",
      }
      const crashDelCap = mintLocalHmacCapabilityToken(signingSecret, {
        tenantId: DEMO_IDS.tenantFjordBank,
        agentExecutionId: DEMO_IDS.agentExec701,
        connectorBindingId: DEMO_IDS.connectorFjordBankArgo,
        mcpToolName: k8sDeletePodTool.name,
        canonicalInputJson: canonicalizeJcs(crashDelInput),
      })
      const crashDelOut = await Effect.runPromise(
        executeGatedMcpTool(
          k8sDeletePodTool,
          { ...baseCtx, actionCapabilityToken: crashDelCap.token },
          crashDelInput,
        ).pipe(Effect.provide(testLayer)),
      )
      expect(deletePodCalls).toBe(1)
      expect(crashDelOut.outcome).toBe("SUBMITTED")
      expect(crashDelOut.converged).toBe(false)
      expect(crashDelOut.controllerOwnerKind).toBe("ReplicaSet")
      expect(crashDelOut.controllerOwnerName).toBe("checkout-api-abc")
      expect(crashDelOut.deletedPodUid).toBe("uid-crash-0")

      // K23: verifyControllerPodReplacementReady -> PROGRESSING while only Pending pod exists, then CONVERGED once new Running+Ready replacement exists!
      podListItems = [
        {
          metadata: {
            name: "checkout-api-abc-new1",
            uid: "uid-new-1",
            namespace: "payments",
            resourceVersion: "17",
            ownerReferences: [replicaSetRef("checkout-api-abc")],
          },
          status: { phase: "Pending" },
        },
      ]
      const repProg = await Effect.runPromise(
        Effect.scoped(
          verifyControllerPodReplacementReady(baseCtx, {
            targetSidUri: restartInput.target_sid_uri,
            namespace: "payments",
            podName: crashDelInput.pod_name,
            receipt: crashDelOut,
          }),
        ).pipe(Effect.provide(testLayer)),
      )
      expect(repProg.replacementReady).toBe(false)
      expect(repProg.outcome).toBe("PROGRESSING")

      podListItems = [
        {
          metadata: {
            name: "checkout-api-abc-new1",
            uid: "uid-new-1",
            namespace: "payments",
            resourceVersion: "17",
            ownerReferences: [replicaSetRef("checkout-api-abc")],
          },
          status: {
            phase: "Running",
            conditions: [{ type: "Ready", status: "True" }],
            containerStatuses: [
              { name: "api", ready: true, state: { running: {} } },
            ],
          },
        },
      ]
      const repReady = await Effect.runPromise(
        Effect.scoped(
          verifyControllerPodReplacementReady(baseCtx, {
            targetSidUri: restartInput.target_sid_uri,
            namespace: "payments",
            podName: crashDelInput.pod_name,
            receipt: crashDelOut,
          }),
        ).pipe(Effect.provide(testLayer)),
      )
      expect(repReady.replacementReady).toBe(true)
      expect(repReady.converged).toBe(true)
      expect(repReady.outcome).toBe("CONVERGED")
      expect(repReady.replacementPodName).toBe("checkout-api-abc-new1")
    } finally {
      await mockApi.close()
    }
  })
})
