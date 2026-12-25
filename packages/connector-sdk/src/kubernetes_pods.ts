import { kubernetesName, kubernetesNamespace } from "@openmsp/rpc-contracts"
import { Schema } from "effect"
import { sanitizeCollisionSafeSidSegment } from "./sid.js"

export interface K8sMetadata {
  readonly ownerReferences?: ReadonlyArray<K8sPodOwnerReference>
  readonly name?: string
  readonly namespace?: string
  readonly uid?: string
  readonly generation?: number
  readonly resourceVersion?: string
  readonly deletionTimestamp?: string
  readonly labels?: Readonly<Record<string, string>>
  readonly annotations?: Readonly<Record<string, string>>
}

export interface K8sWorkloadObject {
  readonly kind?: string
  readonly metadata?: K8sMetadata
  readonly spec?: {
    readonly replicas?: number
    readonly selector?: {
      readonly matchLabels?: Readonly<Record<string, string>>
    }
    readonly template?: {
      readonly metadata?: K8sMetadata
      readonly spec?: {
        readonly containers?: ReadonlyArray<{
          readonly name?: string
          readonly image?: string
        }>
      }
    }
  }
  readonly status?: {
    readonly observedGeneration?: number
    readonly replicas?: number
    readonly readyReplicas?: number
    readonly availableReplicas?: number
    readonly updatedReplicas?: number
    readonly currentReplicas?: number
    readonly desiredNumberScheduled?: number
    readonly updatedNumberScheduled?: number
    readonly numberReady?: number
    readonly numberAvailable?: number
    readonly numberMisscheduled?: number
    readonly currentRevision?: string
    readonly updateRevision?: string
    readonly conditions?: ReadonlyArray<{
      readonly type?: string
      readonly status?: string
      readonly reason?: string
      readonly message?: string
    }>
  }
}

interface K8sContainerState {
  readonly waiting?: { readonly reason?: string; readonly message?: string }
  readonly terminated?: {
    readonly reason?: string
    readonly exitCode?: number
    readonly message?: string
  }
  readonly running?: { readonly startedAt?: string }
}

interface K8sContainerStatus {
  readonly name?: string
  readonly ready?: boolean
  readonly restartCount?: number
  readonly state?: K8sContainerState
  readonly lastState?: K8sContainerState
}

export interface K8sPodOwnerReference {
  readonly kind?: string
  readonly name?: string
  readonly uid?: string
  readonly controller?: boolean
}

export interface K8sPodObject {
  readonly spec?: {
    readonly nodeName?: string
    readonly containers?: ReadonlyArray<{ readonly name: string }>
  }
  readonly metadata?: K8sMetadata
  readonly status?: {
    readonly phase?: string
    readonly reason?: string
    readonly message?: string
    readonly conditions?: ReadonlyArray<{
      readonly type?: string
      readonly status?: string
      readonly reason?: string
    }>
    readonly initContainerStatuses?: ReadonlyArray<K8sContainerStatus>
    readonly containerStatuses?: ReadonlyArray<K8sContainerStatus>
  }
}

const UNHEALTHY_CONTAINER_REASONS = new Set([
  "CrashLoopBackOff",
  "ImagePullBackOff",
  "ErrImagePull",
  "OOMKilled",
  "Error",
  "CreateContainerConfigError",
  "CreateContainerError",
  "RunContainerError",
])

const findFailingContainerReason = (pod: K8sPodObject): string | null => {
  const statuses = [
    ...(pod.status?.initContainerStatuses ?? []),
    ...(pod.status?.containerStatuses ?? []),
  ]
  for (const cs of statuses) {
    const waitReason = (cs.state?.waiting?.reason ?? "").trim()
    if (UNHEALTHY_CONTAINER_REASONS.has(waitReason)) {
      return `${cs.name ?? "container"}:${waitReason}`
    }
    const termReason = (cs.state?.terminated?.reason ?? "").trim()
    if (UNHEALTHY_CONTAINER_REASONS.has(termReason)) {
      return `${cs.name ?? "container"}:${termReason}`
    }
    const exitCode = cs.state?.terminated?.exitCode
    if (typeof exitCode === "number" && exitCode !== 0) {
      return `${cs.name ?? "container"}:ExitCode(${exitCode})`
    }
  }
  return null
}

const isPodHealthyAndReady = (pod: K8sPodObject): boolean => {
  if (!pod.status || pod.metadata?.deletionTimestamp) {
    return false
  }
  const phase = (pod.status.phase ?? "").trim()
  if (phase !== "Running") {
    return false
  }
  const readyCond = (pod.status.conditions ?? []).find(
    (c) => c.type === "Ready",
  )
  if (readyCond?.status !== "True") {
    return false
  }
  if (findFailingContainerReason(pod) !== null) {
    return false
  }
  const statuses = pod.status.containerStatuses
  if (!statuses?.length || statuses.some((cs) => cs.ready !== true))
    return false
  const containers = pod.spec?.containers
  return (
    (!containers ||
      containers.every((container) =>
        statuses.some((cs) => cs.name === container.name),
      )) &&
    (pod.status.initContainerStatuses ?? []).every((cs) => cs.ready === true)
  )
}

export const evaluatePodUnhealthyForDeletion = (
  pod: K8sPodObject,
): { readonly allowed: boolean; readonly reason: string } => {
  if (!pod.status) {
    return {
      allowed: false,
      reason:
        "Pod status is missing; refusing blind deletion without live failure evidence",
    }
  }
  const phase = (pod.status.phase ?? "").trim()
  const statusReason = (pod.status.reason ?? "").trim()
  const failingContainer = findFailingContainerReason(pod)
  const readyCond = (pod.status.conditions ?? []).find(
    (c) => c.type === "Ready",
  )
  const statuses = [
    ...(pod.status.initContainerStatuses ?? []),
    ...(pod.status.containerStatuses ?? []),
  ]
  const hasUnreadyContainer = statuses.some((cs) => cs.ready === false)

  if (
    phase === "Running" &&
    readyCond?.status === "True" &&
    !failingContainer &&
    !hasUnreadyContainer
  ) {
    return {
      allowed: false,
      reason: "Pod is currently Running and Ready with no failing containers",
    }
  }
  if (phase === "Succeeded") {
    return {
      allowed: false,
      reason: "Pod completed with phase Succeeded",
    }
  }
  if (statusReason === "Evicted") {
    return { allowed: true, reason: "Evicted" }
  }
  if (phase === "Failed") {
    return { allowed: true, reason: statusReason || "PhaseFailed" }
  }
  if (failingContainer) {
    return { allowed: true, reason: failingContainer }
  }
  if (
    phase === "Running" &&
    (readyCond?.status === "False" || hasUnreadyContainer)
  ) {
    return {
      allowed: true,
      reason: readyCond?.reason
        ? `Unready:${readyCond.reason}`
        : "UnreadyRunningPod",
    }
  }
  if (phase === "Unknown") {
    return { allowed: true, reason: "PhaseUnknown" }
  }
  return {
    allowed: false,
    reason: `Pod phase "${phase || "empty"}" is not in a confirmed unhealthy failure state`,
  }
}

export interface KubernetesPodReplacementReadinessResult {
  readonly namespace: string
  readonly deletedPodName: string
  readonly deletedPodUid: string
  readonly controllerOwnerKind: "ReplicaSet" | "StatefulSet" | "DaemonSet"
  readonly controllerOwnerName: string
  readonly replacementPodName?: string
  readonly replacementPodUid?: string
  readonly replacementReady: boolean
  readonly converged: boolean
  readonly outcome: "CONVERGED" | "PROGRESSING" | "FAILED"
  readonly reason?: string
}

type ControllerKind =
  KubernetesPodReplacementReadinessResult["controllerOwnerKind"]
export type PodController = { kind: ControllerKind; name: string; uid: string }
type Workload = {
  readonly workloadPrefix?: "deploy" | "sts" | "ds"
  readonly workloadName?: string
}

export const isUid = (value: unknown): value is string =>
  typeof value === "string" && /^[a-zA-Z0-9._-]{1,128}$/.test(value)

export function controllingOwner(metadata?: K8sMetadata): K8sPodOwnerReference | undefined {
  if (!Array.isArray(metadata?.ownerReferences)) return
  const refs = metadata.ownerReferences.filter(
    (owner) => owner?.controller === true,
  )
  return refs.length === 1 ? refs[0] : undefined
}

export function podController(pod: K8sPodObject): PodController | undefined {
  const ref = controllingOwner(pod.metadata)
  if (!ref || !isUid(ref.uid) || !ref.name || !kubernetesName.test(ref.name))
    return
  const { kind, name, uid } = ref
  if (kind === "StatefulSet" || kind === "ReplicaSet" || kind === "DaemonSet")
    return { kind, name, uid }
}

export function podOwnedBy(pod: K8sPodObject, owner: PodController) {
  const actual = podController(pod)
  return (
    actual?.uid === owner.uid &&
    actual.kind === owner.kind &&
    actual.name === owner.name
  )
}

// A ReplicaSet's name is not proof of the Deployment that owns it.
export function controllerMatches(
  controller: K8sWorkloadObject,
  owner: PodController,
  namespace: string,
  binding: Workload,
) {
  const meta = controller.metadata
  if (
    controller.kind !== owner.kind ||
    meta?.namespace !== namespace ||
    meta.uid !== owner.uid ||
    meta.name !== owner.name ||
    meta.deletionTimestamp
  )
    return false
  if (!binding.workloadPrefix) return true
  if (binding.workloadPrefix === "deploy") {
    const parent = controllingOwner(meta)
    return (
      owner.kind === "ReplicaSet" &&
      parent?.kind === "Deployment" &&
      !!parent.name &&
      isUid(parent.uid) &&
      sanitizeCollisionSafeSidSegment(parent.name) === binding.workloadName
    )
  }
  return (
    owner.kind ===
      (binding.workloadPrefix === "sts" ? "StatefulSet" : "DaemonSet") &&
    sanitizeCollisionSafeSidSegment(owner.name) === binding.workloadName
  )
}

export const controllerReplicas = (controller: K8sWorkloadObject) =>
  controller.kind === "DaemonSet"
    ? controller.status?.desiredNumberScheduled
    : controller.spec?.replicas

const positive = Schema.Number.pipe(Schema.int(), Schema.positive())
const uid = Schema.String.pipe(Schema.filter(isUid))
const name = Schema.String.pipe(Schema.pattern(kubernetesName))

// Bound the membership evidence carried by the workflow. Only UIDs for the
// affected controller cross the provider boundary, never the full pod list.
export const maxRecordedPodUids = 2048
export const podReceipt = Schema.Struct({
  namespace: Schema.String.pipe(Schema.pattern(kubernetesNamespace)),
  deletedPodName: name,
  deletedPodUid: uid,
  controllerOwnerKind: Schema.Literal("ReplicaSet", "StatefulSet", "DaemonSet"),
  controllerOwnerName: name,
  controllerOwnerUid: uid,
  controllerGeneration: positive,
  desiredReplicas: positive,
  previousPodUids: Schema.Array(uid).pipe(Schema.maxItems(maxRecordedPodUids)),
  deletedPodNode: Schema.optional(name),
})

export type PodReceipt = typeof podReceipt.Type

export function assessReplacement(
  receipt: PodReceipt,
  controller: K8sWorkloadObject,
  members: ReadonlyArray<K8sPodObject>,
): KubernetesPodReplacementReadinessResult {
  const {
    namespace,
    deletedPodName,
    deletedPodUid,
    controllerOwnerKind,
    controllerOwnerName,
    desiredReplicas,
  } = receipt
  const base = {
    namespace,
    deletedPodName,
    deletedPodUid,
    controllerOwnerKind,
    controllerOwnerName,
  }
  const waiting = (
    reason: string,
    outcome: "PROGRESSING" | "FAILED" = "PROGRESSING",
  ): KubernetesPodReplacementReadinessResult => ({
    ...base,
    converged: false,
    replacementReady: false,
    reason,
    outcome,
  })
  if (
    controller.metadata?.generation !== receipt.controllerGeneration ||
    controllerReplicas(controller) !== desiredReplicas
  ) {
    return waiting(
      "The controller generation or desired count changed after deletion",
      "FAILED",
    )
  }
  if (members.some((p) => p.metadata?.uid === deletedPodUid))
    return waiting("The old pod is still present")
  const prior = new Set(receipt.previousPodUids)
  const active = members.filter(
    (p) =>
      !p.metadata?.deletionTimestamp &&
      p.status?.phase !== "Failed" &&
      p.status?.phase !== "Succeeded",
  )
  const candidates = members.filter((p) => {
    if (
      !p.metadata?.name ||
      !isUid(p.metadata.uid) ||
      prior.has(p.metadata.uid) ||
      p.metadata.deletionTimestamp
    )
      return false
    if (controllerOwnerKind === "StatefulSet")
      return p.metadata.name === deletedPodName
    if (controllerOwnerKind === "DaemonSet")
      return (
        !!receipt.deletedPodNode && p.spec?.nodeName === receipt.deletedPodNode
      )
    return true
  })
  if (!candidates.length)
    return waiting("No new pod matches the deleted member")
  const replacement = candidates.find(isPodHealthyAndReady)
  if (!replacement) {
    const failed = candidates.find(
      (p) => p.status?.phase === "Failed" || findFailingContainerReason(p),
    )
    return failed
      ? waiting(
          findFailingContainerReason(failed) ?? "Replacement pod failed",
          "FAILED",
        )
      : waiting("Replacement pod is not yet Running and Ready")
  }
  const ready =
    controllerOwnerKind === "DaemonSet"
      ? controller.status?.numberReady
      : controller.status?.readyReplicas
  if (
    controller.status?.observedGeneration !== receipt.controllerGeneration ||
    ready !== desiredReplicas ||
    active.length !== desiredReplicas ||
    !active.every(isPodHealthyAndReady)
  ) {
    return waiting("Waiting for all desired controller members to be ready")
  }
  return {
    ...base,
    converged: true,
    replacementReady: true,
    outcome: "CONVERGED",
    replacementPodName: replacement.metadata!.name!,
    replacementPodUid: replacement.metadata!.uid!,
  }
}
