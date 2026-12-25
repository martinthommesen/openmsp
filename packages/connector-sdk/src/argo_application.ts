import { Schema } from "effect"
import {
  kubernetesResourceSid,
  sanitizeCollisionSafeSidSegment,
} from "./sid.js"

const optional = <S extends Schema.Schema.All>(schema: S) =>
  Schema.optionalWith(schema, { nullable: true })
const text = optional(Schema.String)
const operation = Schema.Struct({
  sync: optional(Schema.Struct({ revision: text })),
  info: optional(Schema.Array(Schema.Struct({ name: text, value: text }))),
})
const application = Schema.Struct({
  metadata: Schema.Struct({
    name: Schema.NonEmptyTrimmedString,
    namespace: text,
    resourceVersion: text,
    labels: optional(
      Schema.Record({ key: Schema.String, value: Schema.String }),
    ),
  }),
  spec: optional(
    Schema.Struct({
      destination: optional(
        Schema.Struct({ name: text, server: text, namespace: text }),
      ),
    }),
  ),
  operation: optional(operation),
  status: optional(
    Schema.Struct({
      sync: optional(Schema.Struct({ status: text, revision: text })),
      health: optional(Schema.Struct({ status: text, message: text })),
      operationState: optional(
        Schema.Struct({
          operation: optional(operation),
          phase: text,
          message: text,
          startedAt: text,
        }),
      ),
      history: optional(Schema.Array(Schema.Struct({ revision: text }))),
      changedParameters: optional(Schema.Array(Schema.String)),
      resources: optional(
        Schema.Array(
          Schema.Struct({
            kind: Schema.NonEmptyTrimmedString,
            name: Schema.NonEmptyTrimmedString,
            namespace: text,
            group: text,
          }),
        ),
      ),
    }),
  ),
})
export type ArgoApplicationPayload = typeof application.Type
export const decodeApplication = Schema.decodeUnknownSync(application)
export const decodeApplications = Schema.decodeUnknownSync(
  Schema.Struct({ items: Schema.Array(application) }),
)

export function operationPending(app: ArgoApplicationPayload) {
  const phase = app.status?.operationState?.phase
  // The controller can leave the previous operation's final status in
  // place while the new request is queued at the top level.
  return (
    !!app.operation ||
    phase === "Running" ||
    phase === "Terminating" ||
    phase === "Pending"
  )
}
const deriveArgoClusterSlug = (params: {
  readonly app: ArgoApplicationPayload
  readonly configClusterName?: string
  readonly pinnedServer: string
  readonly connectorBindingId: string
}): { readonly rawCluster: string; readonly clusterSlug: string } => {
  const destName = (params.app.spec?.destination?.name ?? "").trim()
  if (destName) {
    return {
      rawCluster: destName,
      clusterSlug: sanitizeCollisionSafeSidSegment(destName, 64),
    }
  }
  const destServer = (params.app.spec?.destination?.server ?? "").trim()
  if (destServer) {
    try {
      const parsed = new URL(destServer)
      const host = parsed.hostname.toLowerCase()
      const label =
        host === "kubernetes.default.svc" ||
        host === "kubernetes.default.svc.cluster.local"
          ? "in-cluster"
          : parsed.host
      return {
        rawCluster: destServer,
        clusterSlug: sanitizeCollisionSafeSidSegment(label, 64),
      }
    } catch {
      return {
        rawCluster: destServer,
        clusterSlug: sanitizeCollisionSafeSidSegment(destServer, 64),
      }
    }
  }
  if (params.configClusterName && params.configClusterName.trim() !== "") {
    const clean = params.configClusterName.trim()
    return {
      rawCluster: clean,
      clusterSlug: sanitizeCollisionSafeSidSegment(clean, 64),
    }
  }
  try {
    const parsedServer = new URL(params.pinnedServer)
    const fallback = `${parsedServer.hostname}-${params.connectorBindingId}`
    return {
      rawCluster: parsedServer.host,
      clusterSlug: sanitizeCollisionSafeSidSegment(fallback, 64),
    }
  } catch {
    return {
      rawCluster: params.connectorBindingId,
      clusterSlug: sanitizeCollisionSafeSidSegment(
        params.connectorBindingId,
        64,
      ),
    }
  }
}

// Use one projection for topology and for the identity read back from Argo CD.
// The Application object's namespace can differ from its destination namespace.
export function projectApplication(
  app: ArgoApplicationPayload,
  pinnedServer: string,
  connectorBindingId: string,
  configClusterName?: string,
) {
  const { rawCluster, clusterSlug } = deriveArgoClusterSlug({
    app,
    pinnedServer,
    connectorBindingId,
    configClusterName,
  })
  const appNamespace =
    (
      app.spec?.destination?.namespace ??
      app.metadata.namespace ??
      "default"
    ).trim() || "default"
  const rawAppName = app.metadata.name
  const rfsUri = `sid:rfs:argocd:${clusterSlug}:${sanitizeCollisionSafeSidSegment(appNamespace)}/${sanitizeCollisionSafeSidSegment(rawAppName)}`
  const resources = (app.status?.resources ?? []).map((r) => {
    const namespace = (r.namespace ?? appNamespace).trim() || "default"
    const { uri, segment } = kubernetesResourceSid(
      clusterSlug,
      namespace,
      r.kind,
      r.name,
    )
    return { namespace, kind: r.kind, name: r.name, uri, segment }
  })
  return { rawCluster, appNamespace, rawAppName, rfsUri, resources }
}

export function matchesArgoTarget(
  app: ArgoApplicationPayload,
  application: string,
  targetSidUri: string,
  pinnedServer: string,
  connectorBindingId: string,
) {
  if (app.metadata.name !== application) return false
  const dest = app.spec?.destination
  // A fallback cluster can label incomplete inventory for display. It
  // cannot establish that a command will affect a particular destination.
  if (!dest?.name?.trim() && !dest?.server?.trim()) return false
  const projection = projectApplication(app, pinnedServer, connectorBindingId)
  return (
    projection.rfsUri === targetSidUri ||
    projection.resources.some((row) => row.uri === targetSidUri)
  )
}
