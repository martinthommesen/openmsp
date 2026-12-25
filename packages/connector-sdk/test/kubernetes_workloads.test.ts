import { describe, it, expect } from "vitest"
import { computeJcsSha256Hex } from "../src/index.js"
import {
  assessWorkload,
  workloadExpectation,
  rollbackTarget,
  rolloutReceipt,
  workloadIdentity,
} from "../src/kubernetes_workloads.js"

const target = {
  kind: "Deployment",
  name: "worker",
  namespace: "ledger",
} as const
const metadata = {
  name: target.name,
  namespace: target.namespace,
  generation: 7,
  uid: "worker-v1",
  resourceVersion: "17",
  annotations: { "deployment.kubernetes.io/revision": "5" },
}
const template = {
  metadata: { labels: { app: "worker" } },
  spec: { containers: [{ name: "worker", image: "ledger:7" }] },
}
const spec = { replicas: 2, template }
const status = {
  observedGeneration: 7,
  updatedReplicas: 2,
  readyReplicas: 2,
  availableReplicas: 2,
  replicas: 2,
}
const live = { kind: target.kind, metadata, spec, status }
const identity = { ...target, workloadUid: metadata.uid, targetGeneration: 7 }
const rollout = { ...identity, templateSha256: computeJcsSha256Hex(template) }

describe("Kubernetes workload receipts", () => {
  it("records only an admitted change on the intended object and keeps the pod spec out of history", () => {
    const before = {
      workloadUid: metadata.uid,
      targetGeneration: 6,
      resourceVersion: "16",
    }
    expect(rolloutReceipt(live, target, before)).toEqual({
      workloadUid: metadata.uid,
      targetGeneration: 7,
      resourceVersion: "17",
      templateSha256: rollout.templateSha256,
    })
    expect(
      rolloutReceipt({ ...live, spec: { replicas: 2 } }, target, before),
    ).toBeUndefined()
    expect(
      rolloutReceipt(live, target, { ...before, workloadUid: "old" }),
    ).toBeUndefined()
    expect(
      rolloutReceipt(live, target, { ...before, targetGeneration: 7 }),
    ).toBeUndefined()
    for (const change of [
      { deletionTimestamp: "now" },
      { uid: "" },
      { generation: 0 },
      { namespace: "other" },
      { name: "batch" },
      { resourceVersion: "" },
    ]) {
      expect(
        workloadIdentity(
          { ...live, metadata: { ...metadata, ...change } },
          target,
        ),
      ).toBeUndefined()
    }
  })
  it("checks saved receipts against the submitted parameters before continuing", () => {
    const undo = {
      namespace: target.namespace,
      deployment_name: target.name,
      to_revision: 2,
    }
    const receipt = { ...rollout, restoredRevision: 2 }
    expect(workloadExpectation("k8s.rolloutUndo", undo, receipt)).toEqual(
      rollout,
    )
    for (const change of [
      { restoredRevision: 3 },
      { templateSha256: "" },
      { workloadUid: undefined },
      { kind: "DaemonSet" },
      { name: "batch" },
      { targetGeneration: 0 },
    ]) {
      expect(
        workloadExpectation("k8s.rolloutUndo", undo, { ...receipt, ...change }),
      ).toBeUndefined()
    }
    const scale = { ...target, target_replicas: 0 }
    expect(
      workloadExpectation("k8s.scaleWorkload", scale, {
        ...identity,
        newReplicas: 2,
      }),
    ).toBeUndefined()
    expect(
      workloadExpectation("k8s.scaleWorkload", scale, {
        ...identity,
        newReplicas: 0,
      }),
    ).toEqual({ ...identity, expectedReplicas: 0 })
  })
  it("only accepts zero replicas when requested and all old replicas have been removed", () => {
    const zero = { ...identity, expectedReplicas: 0 }
    const scaled = {
      ...live,
      spec: { ...spec, replicas: 0 },
      status: { observedGeneration: 7 },
    }
    expect(assessWorkload(zero, live).outcome).toBe("FAILED")
    expect(
      assessWorkload(zero, {
        ...scaled,
        status: { ...scaled.status, replicas: 1 },
      }).outcome,
    ).toBe("PROGRESSING")
    expect(assessWorkload(zero, scaled).outcome).toBe("CONVERGED")
    expect(assessWorkload(rollout, scaled).converged).toBe(false)
  })
  it("waits for all StatefulSet revisions, replica counts and availability to settle", () => {
    const goal = { ...rollout, kind: "StatefulSet" } as const
    const ready = { ...status, currentRevision: "v7", updateRevision: "v7" }
    const stateful = { ...live, kind: goal.kind, status: ready }
    expect(assessWorkload(goal, stateful).converged).toBe(true)
    for (const change of [
      { replicas: 3 },
      { availableReplicas: 1 },
      { currentRevision: "v6" },
      { updateRevision: "" },
    ]) {
      expect(
        assessWorkload(goal, { ...stateful, status: { ...ready, ...change } })
          .outcome,
      ).toBe("PROGRESSING")
    }
  })
  it("waits for available DaemonSet pods on eligible nodes", () => {
    const goal = { ...rollout, kind: "DaemonSet" } as const
    const ready = {
      observedGeneration: 7,
      desiredNumberScheduled: 2,
      updatedNumberScheduled: 2,
      numberReady: 2,
    }
    const daemon = {
      ...live,
      kind: goal.kind,
      spec: { template },
      status: ready,
    }
    expect(assessWorkload(goal, daemon).outcome).toBe("PROGRESSING")
    const available = { ...ready, numberAvailable: 2 }
    expect(
      assessWorkload(goal, {
        ...daemon,
        status: { ...available, numberMisscheduled: 1 },
      }).converged,
    ).toBe(false)
    expect(
      assessWorkload(goal, { ...daemon, status: available }).converged,
    ).toBe(true)
  })
})

describe("Deployment undo", () => {
  const owner = { ...target, controller: true, uid: metadata.uid }
  const rs = (revision: string, fields = {}) => ({
    metadata: {
      namespace: metadata.namespace,
      ownerReferences: [owner],
      annotations: { "deployment.kubernetes.io/revision": revision },
      ...fields,
    },
    spec: {
      template: {
        ...template,
        metadata: {
          labels: { app: "worker", "pod-template-hash": "generated" },
        },
      },
    },
  })
  it("selects the latest unambiguous earlier controlled revision and strips the controller hash", () => {
    const sets = [
      rs("5"),
      rs("6"),
      rs("4oops"),
      rs("04"),
      rs("4", { deletionTimestamp: "now" }),
      rs("4", { ownerReferences: [{ ...owner, uid: "old" }] }),
      rs("4", { ownerReferences: [owner, owner] }),
      rs("4", { namespace: "other" }),
      rs("3"),
      rs("1"),
    ]
    expect(rollbackTarget(live, sets)).toEqual({ revision: 3, template })
    expect(rollbackTarget(live, sets, 1)).toEqual({ revision: 1, template })
    for (const unavailable of [2, 4, 5, 6])
      expect(rollbackTarget(live, sets, unavailable)).toBeUndefined()
    expect(rollbackTarget(live, [...sets, rs("3")])).toBeUndefined()
    expect(
      rollbackTarget(
        { ...live, metadata: { ...metadata, annotations: {} } },
        sets,
      ),
    ).toBeUndefined()
  })
})
