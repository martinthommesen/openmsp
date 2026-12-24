import { createHash } from "node:crypto"
import {
  kubernetesName,
  kubernetesNamespace,
  type KubernetesScope,
} from "@openmsp/rpc-contracts"

// Keep short SID-safe names readable. Longer or normalized names also carry
// a digest of the original name to distinguish shared prefixes.
export const sanitizeCollisionSafeSidSegment = (
  raw: string,
  maxLength = 64,
): string => {
  const trimmed = raw.trim()
  if (!trimmed) {
    return "default"
  }
  const clean = trimmed.replace(/[^a-zA-Z0-9._-]/g, "-")
  if (clean.length <= maxLength && clean === trimmed) {
    return clean
  }
  const digest = createHash("sha256")
    .update(trimmed, "utf8")
    .digest("hex")
    .slice(0, 10)
  const prefixBudget = Math.max(1, maxLength - 11)
  const prefix = clean.slice(0, prefixBudget).replace(/-+$/, "") || "res"
  return `${prefix}-${digest}`
}

export const workloadKinds = ["Deployment", "StatefulSet", "DaemonSet"] as const
export type WorkloadKind = (typeof workloadKinds)[number]
const prefixes = {
  Deployment: "deploy",
  StatefulSet: "sts",
  DaemonSet: "ds",
} as const satisfies Record<WorkloadKind, string>
type WorkloadPrefix = (typeof prefixes)[WorkloadKind]

export function kubernetesResourceSid(
  cluster: string,
  namespace: string,
  kind: string,
  name: string,
) {
  const workload = workloadKinds.find((k) => k === kind)
  const segment = workload
    ? prefixes[workload]
    : sanitizeCollisionSafeSidSegment(kind.toLowerCase(), 32)
  const uri = `sid:resource:k8s:${sanitizeCollisionSafeSidSegment(cluster)}:${sanitizeCollisionSafeSidSegment(namespace)}/${segment}/${sanitizeCollisionSafeSidSegment(name)}`
  return { uri, segment }
}

export interface KubernetesTarget {
  readonly cluster: string
  readonly namespace: string
  readonly prefix: WorkloadPrefix | "pod"
  readonly name: string
}

// Only workloads and pods can be targets of the Kubernetes tools.
export function parseKubernetesTarget(
  uri: string,
): KubernetesTarget | undefined {
  const match =
    /^sid:resource:k8s:([a-zA-Z0-9._-]{1,64}):([a-z0-9-]{1,63})\/(\w+)\/([a-zA-Z0-9._-]{1,64})$/.exec(
      uri,
    )
  if (!match) return
  const [, cluster, namespace, kind, name] = match
  const prefix =
    kind === "pod" ? kind : Object.values(prefixes).find((x) => x === kind)
  if (!cluster || !namespace || !prefix || !name) return
  return { cluster, namespace, prefix, name }
}

export type BoundCluster = Pick<KubernetesScope, "clusterName" | "namespaces">

export function scopedKubernetesTarget(
  scope: BoundCluster | undefined,
  targetUri: string,
  namespace: unknown,
): KubernetesTarget | undefined {
  const target = parseKubernetesTarget(targetUri)
  if (
    !scope ||
    !target ||
    !kubernetesName.test(scope.clusterName) ||
    target.cluster !== sanitizeCollisionSafeSidSegment(scope.clusterName) ||
    !kubernetesNamespace.test(target.namespace) ||
    target.namespace !== namespace ||
    (scope.namespaces.length > 0 &&
      !scope.namespaces.includes(target.namespace))
  )
    return
  return target
}
