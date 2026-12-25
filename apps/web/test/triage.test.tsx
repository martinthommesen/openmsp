// @vitest-environment jsdom
import { create } from "@bufbuild/protobuf"
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError } from "@connectrpc/connect"
import {
  AttachmentUploadStatus,
  DEMO_IDS,
  newUuidV7,
  SeverityLevel,
  SidEntityLayer,
  SidGraphEdgeSchema,
  SidGraphNodeSchema,
  VisibilityTier,
  WorkItemKind,
  WorkItemSchema,
} from "@openmsp/rpc-contracts"
import { QueryClientProvider } from "@tanstack/react-query"
import { act } from "react"
import { afterEach, expect, it } from "vitest"
import { BlastRadiusGraph } from "../src/components/BlastRadiusGraph"
import { WorkItemAttachmentsPanel } from "../src/components/WorkItemAttachmentsPanel"
import {
  PERSONA_PRESETS,
  type WorkItemRow,
  workItemsCollection,
} from "../src/runtime/openmsp_data"
import { setControlValue, waitFor, waitForText } from "./dom"
import {
  cleanupTestSession,
  createTestRoot,
  mountAppAt,
  setupTestSessionWithClients,
} from "./workspace"

afterEach(cleanupTestSession)

async function setupOperator() {
  const capturedNotes: Array<Record<string, unknown>> = []
  let releaseNote!: () => void
  const capturedDecisions: Array<Record<string, unknown>> = []
  const capturedTransitions: Array<Record<string, unknown>> = []
  await setupTestSessionWithClients({
    party: {
      listAuthorizedTenants: async () => ({
        tenants: [
          {
            id: DEMO_IDS.tenantFjordBank,
            displayName: "FjordBank ASA",
            defaultAutonomyTier: 1,
          },
          {
            id: DEMO_IDS.tenantOsloLogistics,
            displayName: "Oslo Logistics AS",
            defaultAutonomyTier: 2,
          },
        ],
      }),
    },
    operations: {
      listTimelineEntries: async () => ({ entries: [] }),
      listAttachments: async () => ({ attachments: [] }),
      transitionWorkItem: async (req: Record<string, unknown>) => {
        capturedTransitions.push(req)
        return {
          workItem: create(WorkItemSchema, {
            id: String(req["workItemId"]),
            tenantId: String(req["tenantId"]),
            displayKey: "FB-INC-1042",
            title:
              "Checkout API HTTP 5xx Surge (38.4%) - PG Connection Pool Exhausted",
            kind: WorkItemKind.TROUBLE_TICKET,
            lifecycleState:
              capturedTransitions.length === 1 ? "COMPLETED" : "RESOLVED",
            severity: SeverityLevel.CRITICAL,
            priority: 1,
            visibility: VisibilityTier.PUBLIC_REQUESTER,
            version: BigInt(req["expectedVersion"] as bigint) + 1n,
          }),
        }
      },
      appendTimelineEntry: async (req: Record<string, unknown>) => {
        capturedNotes.push(req)
        if (capturedNotes.length === 1)
          throw new ConnectError("note reply lost", Code.Unavailable)
        await new Promise<void>((resolve) => {
          releaseNote = resolve
        })
        return {
          entry: {
            id: newUuidV7(),
            tenantId: req["tenantId"],
            workItemId: req["workItemId"],
            visibility: req["visibility"],
            entryType: "COMMENT",
          },
        }
      },
    },
    topology: {
      getBlastRadius: async () => {
        throw new ConnectError("Graph unavailable", Code.Unavailable)
      },
      correlateRecentChanges: async () => ({ changes: [] }),
    },
    intelligence: {
      listAgentExecutions: async () => {
        throw new ConnectError("Execution store unavailable", Code.Unavailable)
      },
      decideApprovalRequest: async (req: Record<string, unknown>) => {
        capturedDecisions.push(req)
        return {
          quorumFullySatisfied: false,
          approval: {
            id: String(req["approvalRequestId"]),
            tenantId: String(req["tenantId"]),
            workItemId: DEMO_IDS.workItemFjordBank1042,
            agentExecutionId: DEMO_IDS.agentExec701,
            mcpToolName: "argocd.rollbackToRevision",
            currentPayloadJson: String(req["modifiedPayloadJson"] ?? "{}"),
            version: 2n,
            subjectKind: "AGENT_MCP_ACTION",
            modifierPseudonymIds: [DEMO_IDS.actorAstrid],
            currentPayloadJcsSha256: "new-jcs-sha256-hash",
            status: "PENDING",
            lastModifierPseudonymId: DEMO_IDS.actorAstrid,
            quorum: { requireClientProdCosign: true },
            decisions: [],
          },
        }
      },
    },
    sync: {
      issueBrowserCacheSessionKey: async () => ({
        leaseExpiresAt: timestampFromMs(Date.now() + 900_000),
        aes256GcmKeyMaterial: new Uint8Array(32).fill(7),
        storeEpochId: "epoch-ui-1",
        tenantScopes: [
          { tenantId: DEMO_IDS.tenantFjordBank, ephemeralRamOnly: false },
        ],
      }),
      streamDeltas: async function* () {
        yield { deltas: [], updatedCursors: [] }
      },
    },
  } as never)

  return {
    capturedNotes,
    capturedDecisions,
    capturedTransitions,
    releaseNote: () => releaseNote(),
  }
}

async function openIncident() {
  const calls = await setupOperator()
  const { host, router } = await mountAppAt(
    `/triage?item=${DEMO_IDS.workItemFjordBank1042}&q=FB-INC-1042`,
  )
  await waitForText(host, "FB-INC-1042 Timeline")
  return { host, router, ...calls }
}

it("distinguishes failed queries from empty results and limits shortcuts to the queue", async () => {
  const { host, capturedTransitions } = await openIncident()
  await waitForText(host, "Impact Query Failed")
  await waitForText(host, "Execution Query Failed")
  expect(host.textContent).not.toContain("0 Services Impacted")
  expect(host.textContent).not.toContain("IDLE")

  await act(async () => {
    document.body.dispatchEvent(
      new KeyboardEvent("keydown", { key: "a", bubbles: true }),
    )
  })
  expect(capturedTransitions.length).toBe(0)
})

it("requires a meaningful change and saves an amendment without voting", async () => {
  const { host, capturedDecisions } = await openIncident()
  const modifyBtn = Array.from(host.querySelectorAll("button")).find(
    (b) => b.textContent?.trim() === "Edit proposal",
  )!
  expect(modifyBtn).toBeDefined()
  await act(async () => {
    modifyBtn.click()
  })
  const amendSubmitBtn = Array.from(host.querySelectorAll("button")).find((b) =>
    b.textContent?.includes("Save and reset votes"),
  ) as HTMLButtonElement
  expect(amendSubmitBtn).toBeDefined()
  expect(amendSubmitBtn.disabled).toBe(true)

  const modalTextarea =
    host.querySelector<HTMLTextAreaElement>("dialog textarea")!
  const original = JSON.parse(modalTextarea.value) as Record<string, string>
  expect(modalTextarea.getAttribute("aria-invalid")).toBe("false")
  await act(async () => {
    setControlValue(
      modalTextarea,
      JSON.stringify({
        ...original,
        expected_current_revision: "something-else",
      }),
    )
  })
  expect(amendSubmitBtn.disabled).toBe(true)
  expect(modalTextarea.getAttribute("aria-invalid")).toBe("true")
  expect(host.textContent).toContain("requires a new evaluation")
  await act(async () => {
    setControlValue(modalTextarea, "   ")
  })
  expect(amendSubmitBtn.disabled).toBe(true)
  await act(async () => {
    modalTextarea
      .closest("form")!
      .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
  })
  expect(capturedDecisions.length).toBe(0)

  await act(async () => {
    setControlValue(
      modalTextarea,
      JSON.stringify({ ...original, target_revision: "9c1e222" }),
    )
  })
  expect(amendSubmitBtn.disabled).toBe(false)
  await act(async () => {
    modalTextarea
      .closest("form")!
      .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
  })
  expect(capturedDecisions.length).toBe(1)
  expect(capturedDecisions[0]?.["amendOnly"]).toBe(true)
  expect(capturedDecisions[0]?.["approved"]).toBe(false)
  expect(capturedDecisions[0]?.["approvalRequestId"]).toBe(
    DEMO_IDS.approvalApr501,
  )
})

it("retains the resolution after an unrelated receipt and retries the exact request", async () => {
  const { host, capturedTransitions } = await openIncident()
  const resolveButton = (label: string) =>
    Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === label,
    )!
  const ticket = () => workItemsCollection.get(DEMO_IDS.workItemFjordBank1042)!
  await act(async () => resolveButton("Resolve ticket…").click())
  expect(capturedTransitions).toHaveLength(0)
  const summary = host.querySelector<HTMLTextAreaElement>("dialog textarea")!
  await act(async () => setControlValue(summary, "  Checkout recovered  "))
  await act(async () => resolveButton("Resolve ticket").click())
  await waitForText(host, "Could not confirm the change")
  expect(ticket().version).toBe(2n)
  expect(capturedTransitions.length).toBe(1)
  expect(capturedTransitions[0]).toMatchObject({
    expectedVersion: 2n,
    statusChangeReason: "Checkout recovered",
    targetLifecycleState: "RESOLVED",
  })
  expect(capturedTransitions[0]?.idempotencyKey).toBeTruthy()
  expect(summary.value.trim()).toBe("Checkout recovered")
  await act(async () => resolveButton("Retry change").click())
  expect(capturedTransitions).toHaveLength(2)
  expect(capturedTransitions[1]).toEqual(capturedTransitions[0])
  await waitFor(() =>
    expect(ticket()).toMatchObject({
      lifecycleState: "RESOLVED",
      version: 3n,
      visibility: VisibilityTier.PUBLIC_REQUESTER,
    }),
  )
  expect(
    Array.from(host.querySelectorAll("button")).some(
      (b) => b.textContent === "Resolve ticket…",
    ),
  ).toBe(false)
})

it("keeps a newer draft during a note retry and clears it when opening an order", async () => {
  const { host, router, capturedNotes, releaseNote, capturedTransitions } =
    await openIncident()
  const noteArea = host.querySelector<HTMLTextAreaElement>(
    'textarea[placeholder="Diagnostic finding or client update"]',
  )!
  await act(async () => {
    setControlValue(noteArea, "Private draft for FB-INC-1042")
  })
  expect(noteArea.value).toBe("Private draft for FB-INC-1042")

  const submitNote = () =>
    noteArea
      .closest("form")!
      .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
  await act(async () => {
    submitNote()
  })
  await waitForText(host, "note reply lost")
  await act(async () => {
    submitNote()
    submitNote()
  })
  expect(capturedNotes).toHaveLength(2)
  expect(capturedNotes[0]!["idempotencyKey"]).toBeTruthy()
  expect(capturedNotes[1]).toEqual(capturedNotes[0])
  await act(async () => {
    setControlValue(noteArea, "Newer diagnosis")
  })
  await act(async () => {
    releaseNote()
  })
  await waitForText(host, "Posted timeline note")
  expect(noteArea.value).toBe("Newer diagnosis")
  await act(async () => {
    await router.navigate({
      to: "/triage",
      search: { item: DEMO_IDS.workItemOsloOrder2018, q: "" },
    })
  })
  await waitForText(host, "OL-ORD-2018 Timeline")
  const progress = host.querySelector<HTMLDetailsElement>("details[open]")
  expect(progress?.textContent).toContain("Service order · 2 items")
  expect(progress?.textContent).toContain("ns-route-opt-stg")
  expect(progress?.textContent).toContain("iam-route-opt-logs")
  const orderRow = host.querySelector("tr[data-selected=true]")!
  await act(async () => {
    orderRow.dispatchEvent(
      new KeyboardEvent("keydown", { key: "a", bubbles: true }),
    )
  })
  expect(capturedTransitions).toHaveLength(0)
  expect(host.textContent).toContain("Fulfillment manages order status")
  const noteAreaAfterSwitch = host.querySelector<HTMLTextAreaElement>(
    'textarea[placeholder="Diagnostic finding or client update"]',
  )!
  expect(noteAreaAfterSwitch.value).toBe("")
  await act(async () => {
    await router.navigate({
      to: "/triage",
      search: { item: DEMO_IDS.workItemFjordBank1042 },
    })
  })
  await waitForText(host, "FB-INC-1042 Timeline")
  expect(progress?.isConnected).toBe(false)
  expect(host.textContent).not.toContain("iam-route-opt-logs")
  const drafts = host.querySelectorAll<HTMLTextAreaElement>(
    'textarea[placeholder="Diagnostic finding or client update"]',
  )
  expect(drafts).toHaveLength(1)
  expect(drafts[0]?.value).toBe("Newer diagnosis")
})

it("moves focus with the queue selection and restores the right ticket across filter and priority changes", async () => {
  await setupOperator()
  const { host, router } = await mountAppAt("/triage")
  await waitForText(host, "Triage Queue")
  const tbodyRows = Array.from(
    host.querySelectorAll("tbody tr"),
  ) as Array<HTMLTableRowElement>
  expect(tbodyRows.length).toBeGreaterThanOrEqual(2)
  await act(async () => {
    tbodyRows[0]!.click()
    tbodyRows[0]!.focus()
  })
  await act(async () => {
    tbodyRows[0]!.dispatchEvent(
      new KeyboardEvent("keydown", { key: "j", bubbles: true }),
    )
  })
  expect(tbodyRows[1]!.getAttribute("aria-selected")).toBe("true")
  expect(document.activeElement).toBe(tbodyRows[1]!)

  // A user filter supersedes an excluded selection. A later history
  // entry that omits both keys must reset both, even with no new data.
  const filter = host.querySelector<HTMLInputElement>(
    "main input[type=search]",
  )!
  await act(async () => {
    setControlValue(filter, "no matching work item")
  })
  await waitForText(host, "No matching work items")
  expect(router.state.location.search).toEqual({ q: "no matching work item" })
  expect(host.textContent).not.toContain("is unavailable in the current tenant")
  const setPriority = (item: WorkItemRow, priority: number) =>
    workItemsCollection.update(item.id, (draft) => {
      draft.priority = priority
    })
  const incident = workItemsCollection.get(DEMO_IDS.workItemFjordBank1042)!
  const order = workItemsCollection.get(DEMO_IDS.workItemOsloOrder2018)!
  await act(async () => {
    setPriority(order, 0)
    setPriority(incident, 1)
    await router.navigate({ to: "/triage", search: {} })
  })
  expect(filter.value).toBe("")
  expect(host.querySelectorAll("tbody tr").length).toBeGreaterThanOrEqual(2)

  // The initial ticket follows the priority sort. A missing proto3
  // priority sorts last in either direction. A live update must not
  // move the agent to another ticket mid-draft.
  const queue = () => Array.from(host.querySelectorAll("tr[aria-selected]"))
  const prioritySort = Array.from(
    host.querySelectorAll<HTMLButtonElement>("thead th button"),
  ).find((button) => button.textContent?.includes("Priority"))!
  expect(queue()[0]?.textContent).toContain(incident.displayKey)
  expect(queue()[0]?.getAttribute("aria-selected")).toBe("true")
  expect(queue().at(-1)?.textContent).toContain(order.displayKey)
  expect(host.textContent).not.toContain("P0")
  await act(async () => {
    prioritySort.click()
  })
  expect(queue().at(-1)?.textContent).toContain(order.displayKey)
  await act(async () => {
    setPriority(order, 1)
    setPriority(incident, 4)
  })
  expect(host.textContent).toContain("FB-INC-1042 Timeline")

  await act(async () => {
    await router.navigate({
      to: "/triage",
      search: { item: "non-existent-item-999", q: "" },
    })
  })
  await waitForText(host, "non-existent-item-999 is unavailable")
})

it("cancels a download when switching tickets and ignores a late link", async () => {
  let resolveDelayedDownload!: (url: string) => void
  let canceledDownload = false
  const sampleFile = (id: string) => ({
    id: `att-${id}`,
    tenantId: DEMO_IDS.tenantFjordBank,
    workItemId: id,
    filename: `diag-${id.slice(0, 6)}.log`,
    byteSize: 128n,
    uploadStatus: AttachmentUploadStatus.VERIFIED,
    sha256Digest: "ab".repeat(32),
    visibility: VisibilityTier.TENANT_INTERNAL,
    uploadedByPseudonymId: DEMO_IDS.actorAstrid,
  })

  await setupTestSessionWithClients({
    operations: {
      listAttachments: async (req: { workItemId: string }) => ({
        attachments: [sampleFile(req.workItemId)],
      }),
      createAttachmentDownloadUrl: async (
        _: unknown,
        opts: { signal: AbortSignal },
      ) =>
        new Promise((resolve) => {
          opts.signal.addEventListener("abort", () => {
            canceledDownload = true
          })
          resolveDelayedDownload = (url: string) =>
            resolve({
              attachment: sampleFile(DEMO_IDS.workItemFjordBank1042),
              expiresAt: timestampFromMs(Date.now() + 300000),
              presignedGetUrl: url,
            })
        }),
    },
  } as never)
  const { root, host, queryClient } = createTestRoot()
  const showTicket = (workItemId: string) =>
    act(async () => {
      root.render(
        <QueryClientProvider client={queryClient}>
          <WorkItemAttachmentsPanel
            displayKey="Ticket"
            tenantId={DEMO_IDS.tenantFjordBank}
            workItemId={workItemId}
            persona={PERSONA_PRESETS[0]!}
          />
        </QueryClientProvider>,
      )
    })
  await showTicket(DEMO_IDS.workItemFjordBank1042)
  await waitForText(host, "Download")
  const dlBtn = Array.from(host.querySelectorAll("button")).find(
    (b) => b.textContent?.trim() === "Download",
  )!
  await act(async () => {
    dlBtn.click()
  })
  await showTicket(DEMO_IDS.workItemOsloOrder2018)
  await act(async () => {
    resolveDelayedDownload("https://s3.openmsp.example/ticket-a-secret.log")
  })
  expect(canceledDownload).toBe(true)
  expect(host.querySelector('a[href*="ticket-a-secret"]')).toBeNull()
  expect(host.textContent).not.toContain("Download ready for")
})

it("names both ends of each dependency in the impact graph’s text list", async () => {
  const { root, host } = createTestRoot()
  await act(async () => {
    root.render(
      <BlastRadiusGraph
        nodes={[
          create(SidGraphNodeSchema, {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri: "sid:cfs:fjordbank:payments",
            sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
            subtype: "PaymentCFS",
            displayName: "Instant Checkout",
            requireClientProdCosign: true,
          }),
          create(SidGraphNodeSchema, {
            tenantId: DEMO_IDS.tenantFjordBank,
            sidUri:
              "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
            sidLayer: SidEntityLayer.RESOURCE,
            subtype: "Deployment",
            displayName: "deploy/checkout-api",
          }),
        ]}
        edges={[
          create(SidGraphEdgeSchema, {
            subjectTenantId: DEMO_IDS.tenantFjordBank,
            sourceUri: "sid:cfs:fjordbank:payments",
            predicate: "DEPENDS_ON",
            objectTenantId: DEMO_IDS.tenantFjordBank,
            targetUri:
              "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
          }),
        ]}
        impactedServices={[]}
        primaryTenantId={DEMO_IDS.tenantFjordBank}
        primaryResourceUri="sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api"
      />,
    )
  })
  const relList = host.querySelector("ul")
  expect(relList).not.toBeNull()
  expect(relList?.textContent).toContain("Instant Checkout")
  expect(relList?.textContent).toContain("DEPENDS_ON")
  expect(relList?.textContent).toContain("deploy/checkout-api")
  expect(relList?.textContent).not.toMatch(/→|—/)
})
