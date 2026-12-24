import { readdir, readFile, realpath, stat } from "node:fs/promises"
import * as path from "node:path"

import { Clock, Effect, Layer, Redacted } from "effect"

import {
  type ExecutionPlane,
  type LeasedSecret,
  type SecretLeaseOptions,
  SecretResolutionError,
  SecretVault,
  validateSecretUriForTenantAndPlane,
} from "./index.js"

const wipeSecretRecord = (lease: LeasedSecret): Effect.Effect<void> =>
  Effect.sync(() => {
    const raw = Redacted.value(lease.value)
    for (const k of Object.keys(raw)) {
      delete raw[k]
    }
  })

const parseStringRecord = (obj: unknown): Record<string, string> => {
  if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
    return {}
  }
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (typeof v === "string") {
      out[k] = v
    } else if (v !== undefined && v !== null) {
      out[k] = JSON.stringify(v)
    }
  }
  return out
}

const extractOpenBaoSubpath = (tenantId: string, secretRefUri: string): string => {
  const withoutScheme = secretRefUri.replace(/^[a-z0-9+.-]+:\/\//i, "")
  const segs = withoutScheme.split("/").filter((s) => s.length > 0)
  if (segs[0] === "tenants" || segs[0] === "kv") {
    return `tenants/${tenantId.trim()}/${segs.slice(2).join("/")}`
  }
  return `tenants/${tenantId.trim()}/${segs.slice(1).join("/")}`
}

/**
 * Least-Privilege Control-Plane Mediated OpenBao KV v2 `SecretVault` Layer (`M3-Q3` + `M3H-Q1`):
 * `openmsp-worker-ts` pods call `/internal/v1/kms/openbao-secret/lease` on the Go Control Plane
 * (`:8443` SPIFFE mTLS or `system_temporal_worker` JWT) passing `(tenant_id, connector_binding_id, agent_execution_id)`
 * so the Control Plane enforces SpiceDB `acquire_activity_lease` and reads `cb.SecretRefUri` from PostgreSQL.
 */
export const makeControlPlaneSecretVaultLayer = (options: {
  readonly controlPlaneUrl: string
  readonly getBearerToken?: () => string | Promise<string>
  readonly fetchFn?: typeof globalThis.fetch
  readonly timeoutMs?: number
}): Layer.Layer<SecretVault> => {
  const baseUrl = options.controlPlaneUrl.replace(/\/+$/, "")
  const doFetch = options.fetchFn ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? 5_000

  return Layer.succeed(SecretVault, {
    leaseSecret: (
      tenantId,
      secretRefUri,
      plane,
      leaseOpts?: SecretLeaseOptions,
    ) =>
      Effect.acquireRelease(
        Effect.gen(function* () {
          const policyErr = validateSecretUriForTenantAndPlane(tenantId, secretRefUri, plane)
          if (policyErr) {
            return yield* Effect.fail(policyErr)
          }

          const connectorBindingId = leaseOpts?.connectorBindingId?.trim() ?? ""
          const agentExecutionId = leaseOpts?.agentExecutionId?.trim() ?? ""
          if (!connectorBindingId || !agentExecutionId) {
            return yield* Effect.fail(
              new SecretResolutionError({
                secretRefUri,
                reason:
                  "Control-Plane OpenBao secret lease requires non-empty connector_binding_id and agent_execution_id",
              }),
            )
          }

          const jwt = options.getBearerToken
            ? yield* Effect.tryPromise({
                try: async () => (await options.getBearerToken!()).trim(),
                catch: (err) =>
                  new SecretResolutionError({
                    secretRefUri,
                    reason: `Failed to acquire worker Bearer JWT: ${err instanceof Error ? err.message : String(err)}`,
                  }),
              })
            : ""

          const reqHeaders: Record<string, string> = {
            "Content-Type": "application/json",
          }
          if (jwt.length > 0) {
            reqHeaders["Authorization"] = `Bearer ${jwt}`
          }

          const response = yield* Effect.tryPromise({
            try: () =>
              doFetch(`${baseUrl}/internal/v1/kms/openbao-secret/lease`, {
                method: "POST",
                headers: reqHeaders,
                signal: AbortSignal.timeout(timeoutMs),
                body: JSON.stringify({
                  tenant_id: tenantId,
                  secret_ref_uri: secretRefUri,
                  connector_binding_id: connectorBindingId,
                  agent_execution_id: agentExecutionId,
                }),
              }),
            catch: (err) =>
              new SecretResolutionError({
                secretRefUri,
                reason: `Control-Plane secret lease request failed: ${err instanceof Error ? err.message : String(err)}`,
              }),
          })

          if (!response.ok) {
            const errBody = yield* Effect.tryPromise({
              try: () => response.text(),
              catch: () => new SecretResolutionError({ secretRefUri, reason: "HTTP error" }),
            })
            return yield* Effect.fail(
              new SecretResolutionError({
                secretRefUri,
                reason: `Control-Plane secret lease denied (HTTP ${response.status}): ${errBody.slice(0, 240)}`,
              }),
            )
          }

          const json = yield* Effect.tryPromise({
            try: () => response.json() as Promise<Record<string, unknown>>,
            catch: (err) =>
              new SecretResolutionError({
                secretRefUri,
                reason: `Invalid secret lease JSON: ${err instanceof Error ? err.message : String(err)}`,
              }),
          })

          const data = parseStringRecord(json["data"])
          if (Object.keys(data).length === 0) {
            return yield* Effect.fail(
              new SecretResolutionError({
                secretRefUri,
                reason: `Secret "${secretRefUri}" returned empty key-value map`,
              }),
            )
          }

          const nowMs = yield* Clock.currentTimeMillis
          const ttlSec =
            typeof json["lease_duration_secs"] === "number" && json["lease_duration_secs"] > 0
              ? json["lease_duration_secs"]
              : 60

          return {
            secretRefUri,
            value: Redacted.make(data),
            expiresAtEpochMs: nowMs + ttlSec * 1000,
          }
        }),
        wipeSecretRecord,
      ),
  })
}

/**
 * Direct OpenBao HTTP KV v2 / Dynamic Lease `SecretVault` Layer (`edge-openbao://` & `openbao://`):
 * Automatically revokes dynamic `lease_id`s (`/v1/sys/leases/revoke`) and zeroes RAM on scope exit.
 */
export const makeOpenBaoKvSecretVaultLayer = (options: {
  readonly openBaoAddr: string
  readonly getVaultToken: () => string | Promise<string>
  readonly kvMount?: string
  readonly namespace?: string
  readonly fetchFn?: typeof globalThis.fetch
  readonly timeoutMs?: number
}): Layer.Layer<SecretVault> => {
  const baseAddr = options.openBaoAddr.replace(/\/+$/, "")
  const kvMount = (options.kvMount ?? "secret").replace(/^\/+|\/+$/g, "") || "secret"
  const doFetch = options.fetchFn ?? globalThis.fetch
  const timeoutMs = options.timeoutMs ?? 5_000

  interface OpenBaoLease extends LeasedSecret {
    readonly dynamicLeaseId?: string
    readonly vaultTokenForRevoke?: string
  }

  return Layer.succeed(SecretVault, {
    leaseSecret: (tenantId, secretRefUri, plane) =>
      Effect.acquireRelease(
        Effect.gen(function* () {
          const policyErr = validateSecretUriForTenantAndPlane(tenantId, secretRefUri, plane)
          if (policyErr) {
            return yield* Effect.fail(policyErr)
          }

          const vaultToken = yield* Effect.tryPromise({
            try: async () => (await options.getVaultToken()).trim(),
            catch: (err) =>
              new SecretResolutionError({
                secretRefUri,
                reason: `Failed to resolve OpenBao token: ${err instanceof Error ? err.message : String(err)}`,
              }),
          })
          if (!vaultToken) {
            return yield* Effect.fail(
              new SecretResolutionError({
                secretRefUri,
                reason: "Empty OpenBao authentication token",
              }),
            )
          }

          const canonicalSubpath = extractOpenBaoSubpath(tenantId, secretRefUri)
          const encodedSubpath = canonicalSubpath
            .split("/")
            .map((s) => encodeURIComponent(s))
            .join("/")
          const url = `${baseAddr}/v1/${encodeURIComponent(kvMount)}/data/${encodedSubpath}`

          const headers: Record<string, string> = {
            "X-Vault-Token": vaultToken,
            Accept: "application/json",
          }
          if (options.namespace) {
            headers["X-Vault-Namespace"] = options.namespace
          }

          const resp = yield* Effect.tryPromise({
            try: () =>
              doFetch(url, {
                method: "GET",
                headers,
                signal: AbortSignal.timeout(timeoutMs),
              }),
            catch: (err) =>
              new SecretResolutionError({
                secretRefUri,
                reason: `OpenBao KV v2 request failed: ${err instanceof Error ? err.message : String(err)}`,
              }),
          })

          if (!resp.ok) {
            return yield* Effect.fail(
              new SecretResolutionError({
                secretRefUri,
                reason: `OpenBao KV v2 returned HTTP ${resp.status} for "${secretRefUri}"`,
              }),
            )
          }

          const payload = yield* Effect.tryPromise({
            try: () => resp.json() as Promise<Record<string, unknown>>,
            catch: (err) =>
              new SecretResolutionError({
                secretRefUri,
                reason: `OpenBao KV v2 invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
              }),
          })

          const outerData =
            typeof payload["data"] === "object" && payload["data"] !== null
              ? (payload["data"] as Record<string, unknown>)
              : {}
          const kvData = parseStringRecord(outerData["data"] ?? outerData)
          if (Object.keys(kvData).length === 0) {
            return yield* Effect.fail(
              new SecretResolutionError({
                secretRefUri,
                reason: `OpenBao KV v2 secret "${secretRefUri}" contained no keys`,
              }),
            )
          }

          const nowMs = yield* Clock.currentTimeMillis
          const leaseDurationSec =
            typeof payload["lease_duration"] === "number" && payload["lease_duration"] > 0
              ? payload["lease_duration"]
              : 60
          const dynamicLeaseId =
            typeof payload["lease_id"] === "string" && payload["lease_id"].length > 0
              ? payload["lease_id"]
              : undefined

          const lease: OpenBaoLease = {
            secretRefUri,
            value: Redacted.make(kvData),
            expiresAtEpochMs: nowMs + leaseDurationSec * 1000,
            ...(dynamicLeaseId
              ? { dynamicLeaseId, vaultTokenForRevoke: vaultToken }
              : {}),
          }
          return lease
        }),
        (lease: OpenBaoLease) =>
          Effect.gen(function* () {
            yield* wipeSecretRecord(lease)
            if (lease.dynamicLeaseId && lease.vaultTokenForRevoke) {
              const headers: Record<string, string> = {
                "X-Vault-Token": lease.vaultTokenForRevoke,
                "Content-Type": "application/json",
              }
              if (options.namespace) {
                headers["X-Vault-Namespace"] = options.namespace
              }
              yield* Effect.tryPromise({
                try: () =>
                  doFetch(`${baseAddr}/v1/sys/leases/revoke`, {
                    method: "PUT",
                    headers,
                    signal: AbortSignal.timeout(timeoutMs),
                    body: JSON.stringify({ lease_id: lease.dynamicLeaseId }),
                  }),
                catch: () => undefined,
              }).pipe(Effect.ignore)
            }
          }),
      ),
  })
}

/**
 * Customer-VPC Kubernetes Projected Secret Directory `SecretVault` Layer (`M3-Q5`):
 * Resolves `edge-secret://<name>` and `k8s-secret://<tenant_id>/<name>` strictly on `EDGE_MTLS`
 * from a mounted Kubernetes Secret projection directory, verifying `realpath` containment
 * to defeat symlink traversal escapes!
 */
export const makeKubernetesProjectedSecretVaultLayer = (options: {
  readonly mountRootDir: string
}): Layer.Layer<SecretVault> =>
  Layer.succeed(SecretVault, {
    leaseSecret: (tenantId, secretRefUri, plane: ExecutionPlane) =>
      Effect.acquireRelease(
        Effect.gen(function* () {
          const policyErr = validateSecretUriForTenantAndPlane(tenantId, secretRefUri, plane)
          if (policyErr) {
            return yield* Effect.fail(policyErr)
          }

          const schemeMatch = /^([a-z0-9+.-]+):\/\/(.+)$/i.exec(secretRefUri)
          const scheme = (schemeMatch?.[1] ?? "").toLowerCase()
          const rest = schemeMatch?.[2] ?? ""
          if (scheme !== "edge-secret" && scheme !== "k8s-secret") {
            return yield* Effect.fail(
              new SecretResolutionError({
                secretRefUri,
                reason: `KubernetesProjectedSecretVault only resolves edge-secret:// and k8s-secret:// (got "${scheme}://")`,
              }),
            )
          }

          const relTarget =
            scheme === "edge-secret"
              ? rest.trim()
              : rest
                  .split("/")
                  .filter((s) => s.length > 0)
                  .slice(1)
                  .join("/")
          if (!relTarget) {
            return yield* Effect.fail(
              new SecretResolutionError({
                secretRefUri,
                reason: "Malformed projected secret URI: missing secret name segment",
              }),
            )
          }

          const resolvedRoot = yield* Effect.tryPromise({
            try: () => realpath(options.mountRootDir),
            catch: (err) =>
              new SecretResolutionError({
                secretRefUri,
                reason: `Projected secret root "${options.mountRootDir}" unreadable: ${err instanceof Error ? err.message : String(err)}`,
              }),
          })

          const candidatePath = path.resolve(resolvedRoot, relTarget)
          const candidateJsonPath = `${candidatePath}.json`

          const resolvedTarget = yield* Effect.tryPromise({
            try: async () => {
              try {
                return await realpath(candidatePath)
              } catch {
                return await realpath(candidateJsonPath)
              }
            },
            catch: () =>
              new SecretResolutionError({
                secretRefUri,
                reason: `Local projected secret "${relTarget}" not found under "${options.mountRootDir}"`,
              }),
          })

          if (!resolvedTarget.startsWith(`${resolvedRoot}${path.sep}`)) {
            return yield* Effect.fail(
              new SecretResolutionError({
                secretRefUri,
                reason: "Blocked symlink escape outside Kubernetes projected secret mountRootDir",
              }),
            )
          }

          const info = yield* Effect.tryPromise({
            try: () => stat(resolvedTarget),
            catch: (err) =>
              new SecretResolutionError({
                secretRefUri,
                reason: `Failed to stat projected secret: ${err instanceof Error ? err.message : String(err)}`,
              }),
          })

          const data: Record<string, string> = {}
          if (info.isDirectory()) {
            // Standard Kubernetes `Secret` volume projection: each key is a file inside `<mount>/<secretName>/`
            const entries = yield* Effect.tryPromise({
              try: () => readdir(resolvedTarget, { withFileTypes: true }),
              catch: (err) =>
                new SecretResolutionError({
                  secretRefUri,
                  reason: `Failed to read projected secret directory: ${err instanceof Error ? err.message : String(err)}`,
                }),
            })
            for (const entry of entries) {
              if (entry.name.startsWith(".")) {
                continue
              }
              const entryPath = path.join(resolvedTarget, entry.name)
              const realEntry = yield* Effect.tryPromise({
                try: () => realpath(entryPath),
                catch: () => new SecretResolutionError({ secretRefUri, reason: "Unreadable key" }),
              })
              if (!realEntry.startsWith(`${resolvedRoot}${path.sep}`)) {
                return yield* Effect.fail(
                  new SecretResolutionError({
                    secretRefUri,
                    reason: "Blocked symlink escape on projected secret key file",
                  }),
                )
              }
              const keyStat = yield* Effect.tryPromise({
                try: () => stat(realEntry),
                catch: () => new SecretResolutionError({ secretRefUri, reason: "Unreadable key" }),
              })
              if (keyStat.isFile() && keyStat.size <= 256 * 1024) {
                const rawVal = yield* Effect.tryPromise({
                  try: () => readFile(realEntry, "utf8"),
                  catch: () => new SecretResolutionError({ secretRefUri, reason: "Read error" }),
                })
                data[entry.name] = rawVal.trim()
              }
            }
          } else if (info.isFile() && info.size <= 256 * 1024) {
            const rawContent = yield* Effect.tryPromise({
              try: () => readFile(resolvedTarget, "utf8"),
              catch: (err) =>
                new SecretResolutionError({
                  secretRefUri,
                  reason: `Failed to read projected secret file: ${err instanceof Error ? err.message : String(err)}`,
                }),
            })
            const trimmed = rawContent.trim()
            if (trimmed.startsWith("{")) {
              const parsedObj = yield* Effect.try({
                try: () => JSON.parse(trimmed) as unknown,
                catch: (err) =>
                  new SecretResolutionError({
                    secretRefUri,
                    reason: `Projected JSON secret parse error: ${err instanceof Error ? err.message : String(err)}`,
                  }),
              })
              Object.assign(data, parseStringRecord(parsedObj))
            } else {
              data["token"] = trimmed
            }
          }

          if (Object.keys(data).length === 0) {
            return yield* Effect.fail(
              new SecretResolutionError({
                secretRefUri,
                reason: `Projected secret "${secretRefUri}" contained zero readable secret keys`,
              }),
            )
          }

          const nowMs = yield* Clock.currentTimeMillis
          return {
            secretRefUri,
            value: Redacted.make(data),
            expiresAtEpochMs: nowMs + 60_000,
          }
        }),
        wipeSecretRecord,
      ),
  })

/**
 * Customer-VPC Composite Edge `SecretVault` Layer:
 * Dispatches `edge-secret://` and `k8s-secret://` to `KubernetesProjectedSecretVaultLayer`
 * and `edge-openbao://` / `openbao://` to an optional local customer-VPC OpenBao agent.
 */
export const makeCompositeEdgeSecretVaultLayer = (options: {
  readonly mountRootDir: string
  readonly edgeOpenBao?: {
    readonly openBaoAddr: string
    readonly getVaultToken: () => string | Promise<string>
    readonly kvMount?: string
    readonly namespace?: string
    readonly fetchFn?: typeof globalThis.fetch
  }
}): Layer.Layer<SecretVault> => {
  const k8sLayer = makeKubernetesProjectedSecretVaultLayer({
    mountRootDir: options.mountRootDir,
  })
  const baoLayer = options.edgeOpenBao
    ? makeOpenBaoKvSecretVaultLayer(options.edgeOpenBao)
    : undefined

  return Layer.succeed(SecretVault, {
    leaseSecret: (tenantId, secretRefUri, plane, leaseOpts) => {
      const lower = secretRefUri.toLowerCase()
      if (lower.startsWith("edge-openbao://") || lower.startsWith("openbao://")) {
        if (!baoLayer) {
          return Effect.fail(
            new SecretResolutionError({
              secretRefUri,
              reason:
                "Customer-VPC OpenBao is not configured on this Edge Worker instance",
            }),
          )
        }
        return Effect.flatMap(SecretVault, (v) =>
          v.leaseSecret(tenantId, secretRefUri, plane, leaseOpts),
        ).pipe(Effect.provide(baoLayer))
      }
      return Effect.flatMap(SecretVault, (v) =>
        v.leaseSecret(tenantId, secretRefUri, plane, leaseOpts),
      ).pipe(Effect.provide(k8sLayer))
    },
  })
}

