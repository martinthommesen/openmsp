import { computeJcsSha256Hex } from "./index.js"
import {
  controllingOwner,
  isUid,
  type K8sWorkloadObject,
} from "./kubernetes_pods.js"
import { workloadKinds, type WorkloadKind } from "./sid.js"

type Workload = {
  readonly namespace: string
  readonly kind: WorkloadKind
  readonly name: string
}

type WorkloadIdentity = Workload & {
  readonly workloadUid: string
  readonly targetGeneration: number
}

export type WorkloadExpectation = WorkloadIdentity &
  (
    | { readonly templateSha256: string; readonly expectedReplicas?: never }
    | { readonly expectedReplicas: number; readonly templateSha256?: never }
  )

function count(n: unknown): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0
}
function positive(n: unknown): n is number {
  return count(n) && n > 0
}

export function workloadIdentity(wl: K8sWorkloadObject, target: Workload) {
  const m = wl?.metadata
  if (
    wl?.kind !== target.kind ||
    m?.namespace !== target.namespace ||
    m?.name !== target.name ||
    m.deletionTimestamp ||
    !isUid(m.uid) ||
    !positive(m.generation) ||
    typeof m.resourceVersion !== "string" ||
    !m.resourceVersion.trim()
  )
    return
  return {
    workloadUid: m.uid,
    targetGeneration: m.generation,
    resourceVersion: m.resourceVersion,
  }
}

// Keep the admitted template out of receipts. It can contain literal environment
// values. Hash the full object so a later rollout cannot verify this submission.
function templateDigest(wl: K8sWorkloadObject) {
  const template = wl.spec?.template
  const containers = template?.spec?.containers
  if (!Array.isArray(containers) || !containers.length) return
  return computeJcsSha256Hex(template)
}

export function rolloutReceipt(
  wl: K8sWorkloadObject,
  target: Workload,
  previous: NonNullable<ReturnType<typeof workloadIdentity>>,
) {
  const observed = workloadIdentity(wl, target)
  if (
    !observed ||
    observed.workloadUid !== previous.workloadUid ||
    observed.targetGeneration <= previous.targetGeneration ||
    observed.resourceVersion === previous.resourceVersion
  )
    return
  const templateSha256 = templateDigest(wl)
  if (templateSha256) return { ...observed, templateSha256 }
}

export function isWorkloadMutation(tool: string) {
  return (
    tool === "k8s.rolloutRestart" ||
    tool === "k8s.rolloutUndo" ||
    tool === "k8s.scaleWorkload"
  )
}

// Both workers use the same request/receipt comparison, including when a
// result is loaded from durable storage instead of returned by a live tool.
export function workloadExpectation(
  tool: string,
  request: Readonly<Record<string, unknown>>,
  response: Readonly<Record<string, unknown>>,
): WorkloadExpectation | undefined {
  const undo = tool === "k8s.rolloutUndo"
  const scale = tool === "k8s.scaleWorkload"
  if (!isWorkloadMutation(tool)) return
  const name = request[undo ? "deployment_name" : "name"]
  const kind = undo
    ? "Deployment"
    : workloadKinds.find((k) => k === request.kind)
  const namespace = request.namespace
  const { workloadUid, targetGeneration, templateSha256 } = response
  if (
    typeof name !== "string" ||
    !name ||
    !kind ||
    typeof namespace !== "string" ||
    !namespace ||
    response.name !== name ||
    response.namespace !== namespace ||
    response.kind !== kind ||
    !isUid(workloadUid) ||
    !positive(targetGeneration)
  )
    return
  const target = { name, namespace, kind, workloadUid, targetGeneration }
  if (scale) {
    const expectedReplicas = request.target_replicas
    if (
      kind === "DaemonSet" ||
      !count(expectedReplicas) ||
      response.newReplicas !== expectedReplicas
    )
      return
    return { ...target, expectedReplicas }
  }
  if (
    undo &&
    (!positive(response.restoredRevision) ||
      (request.to_revision !== undefined &&
        request.to_revision !== response.restoredRevision))
  )
    return
  if (
    typeof templateSha256 !== "string" ||
    !/^[a-f0-9]{64}$/.test(templateSha256)
  )
    return
  return { ...target, templateSha256 }
}

function revision(wl: K8sWorkloadObject) {
  const value = wl.metadata?.annotations?.["deployment.kubernetes.io/revision"]
  if (typeof value !== "string" || !/^[1-9]\d*$/.test(value)) return
  const number = Number(value)
  return positive(number) ? number : undefined
}

export function rollbackTarget(
  deployment: K8sWorkloadObject,
  sets: readonly K8sWorkloadObject[],
  requested?: number,
) {
  const current = revision(deployment)
  const meta = deployment.metadata
  if (!current || !meta?.uid || !Array.isArray(sets)) return
  const byRevision = new Map<number, K8sWorkloadObject>()
  for (const rs of sets) {
    if (
      !rs?.metadata ||
      rs.metadata.deletionTimestamp ||
      rs.metadata.namespace !== meta.namespace
    )
      continue
    const owner = controllingOwner(rs.metadata)
    if (
      owner?.kind !== "Deployment" ||
      owner.name !== meta.name ||
      owner.uid !== meta.uid
    )
      continue
    const rev = revision(rs)
    if (
      !rev ||
      rev >= current ||
      (requested !== undefined && rev !== requested)
    )
      continue
    if (byRevision.has(rev)) return
    byRevision.set(rev, rs)
  }
  let selected = requested ?? 0
  if (requested === undefined)
    for (const rev of byRevision.keys()) if (rev > selected) selected = rev
  const rs = byRevision.get(selected)
  const template = rs?.spec?.template
  if (
    !template ||
    !Array.isArray(template.spec?.containers) ||
    !template.spec.containers.length
  )
    return
  const labels = { ...template.metadata?.labels }
  delete labels["pod-template-hash"]
  return {
    revision: selected,
    template: { ...template, metadata: { ...template.metadata, labels } },
  }
}

export type KubernetesRolloutConvergenceOutcome =
  "CONVERGED" | "PROGRESSING" | "FAILED"
export interface KubernetesWorkloadReadinessResult extends WorkloadIdentity {
  readonly observedGeneration: number
  readonly resourceVersion: string
  readonly desiredReplicas: number
  readonly updatedReplicas: number
  readonly readyReplicas: number
  readonly availableReplicas: number
  readonly ready: boolean
  readonly converged: boolean
  readonly outcome: KubernetesRolloutConvergenceOutcome
  readonly reason?: string
}

export function assessWorkload(
  input: WorkloadExpectation,
  wl: K8sWorkloadObject,
): KubernetesWorkloadReadinessResult {
  const {
    name,
    namespace,
    kind,
    workloadUid,
    targetGeneration,
    expectedReplicas,
  } = input
  const live = workloadIdentity(wl, input)
  const status = wl?.status
  const daemon = kind === "DaemonSet"
  const desired = daemon ? status?.desiredNumberScheduled : wl?.spec?.replicas
  // Kubernetes omits zero fields. Ready pods need not yet be available
  // when minReadySeconds is nonzero.
  const desiredReplicas = desired ?? 0
  const observedGeneration = status?.observedGeneration ?? 0
  const updatedReplicas =
    (daemon ? status?.updatedNumberScheduled : status?.updatedReplicas) ?? 0
  const readyReplicas =
    (daemon ? status?.numberReady : status?.readyReplicas) ?? 0
  const availableReplicas =
    (daemon ? status?.numberAvailable : status?.availableReplicas) ?? 0
  const result = (
    outcome: KubernetesRolloutConvergenceOutcome,
    reason?: string,
  ): KubernetesWorkloadReadinessResult => ({
    namespace,
    name,
    kind,
    workloadUid,
    targetGeneration,
    observedGeneration,
    resourceVersion: live?.resourceVersion ?? "",
    desiredReplicas,
    updatedReplicas,
    readyReplicas,
    availableReplicas,
    ready: outcome === "CONVERGED",
    converged: outcome === "CONVERGED",
    outcome,
    ...(reason ? { reason } : {}),
  })
  if (!live || live.workloadUid !== workloadUid)
    return result(
      "FAILED",
      "The original workload was replaced, is terminating or could not be identified",
    )
  if (
    !positive(targetGeneration) ||
    ![
      observedGeneration,
      updatedReplicas,
      readyReplicas,
      availableReplicas,
    ].every(count) ||
    (desired !== undefined && !count(desired))
  )
    return result("FAILED", "Invalid workload generation or replica counts")
  if (live.targetGeneration < targetGeneration)
    return result("PROGRESSING", "Waiting for the submitted generation")
  if (expectedReplicas === undefined) {
    if (!input.templateSha256 || templateDigest(wl) !== input.templateSha256)
      return result(
        "FAILED",
        "The live pod template differs from the submitted rollout",
      )
  } else if (desired !== expectedReplicas) {
    return result(
      "FAILED",
      "The live replica target differs from the submitted scale",
    )
  }

  // Status and failure conditions can still refer to the previous generation.
  if (observedGeneration !== live.targetGeneration)
    return result(
      "PROGRESSING",
      `Observed generation ${observedGeneration}, waiting for ${live.targetGeneration}`,
    )
  const conditions = status?.conditions
  if (conditions !== undefined && !Array.isArray(conditions))
    return result("FAILED", "Invalid workload conditions")
  const failure = conditions?.find(
    (c) =>
      (c?.type === "Progressing" &&
        (c.status === "False" || c.reason === "ProgressDeadlineExceeded")) ||
      (c?.type === "ReplicaFailure" && c.status === "True"),
  )
  if (failure)
    return result(
      "FAILED",
      failure.message || failure.reason || "Kubernetes rollout failed",
    )

  const reasons: string[] = []
  if (!desiredReplicas && expectedReplicas !== 0)
    reasons.push("No desired replicas")
  if (!daemon && (status?.replicas ?? 0) !== desiredReplicas)
    reasons.push("Replica count has not settled")
  if (updatedReplicas !== desiredReplicas)
    reasons.push(`Updated ${updatedReplicas}/${desiredReplicas}`)
  if (readyReplicas !== desiredReplicas)
    reasons.push(`Ready ${readyReplicas}/${desiredReplicas}`)
  if (availableReplicas !== desiredReplicas)
    reasons.push(`Available ${availableReplicas}/${desiredReplicas}`)
  if (
    kind === "StatefulSet" &&
    desiredReplicas > 0 &&
    (!status?.currentRevision ||
      status.currentRevision !== status.updateRevision)
  )
    reasons.push("StatefulSet revisions have not converged")
  if (daemon && status?.numberMisscheduled)
    reasons.push("DaemonSet pods remain on ineligible nodes")
  return reasons.length
    ? result("PROGRESSING", reasons.join(", "))
    : result("CONVERGED")
}
