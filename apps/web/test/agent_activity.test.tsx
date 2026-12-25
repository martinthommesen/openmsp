// @vitest-environment jsdom
import { Code, ConnectError } from "@connectrpc/connect"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import React, { act } from "react"
import { createRoot } from "react-dom/client"
import { afterEach, expect, it, vi } from "vitest"
import { AgentActivity } from "../src/components/AgentActivity"
import { setCustomRpcClientsForTests } from "../src/runtime/openmsp_data"
import { actions, setControlValue, waitFor, waitForText } from "./dom"

function run(id: string, status = "RUNNING") {
  return {
    id,
    tenantId: "tenant",
    workItemId: "ticket",
    status,
    rootCauseTokenizedMd: "Details for " + id,
  }
}

async function openDrawer(methods: object) {
  setCustomRpcClientsForTests({
    intelligence: {
      listAgentExecutions: async () => ({ executions: [run("chosen")] }),
      getAgentExecution: async ({
        agentExecutionId,
      }: {
        agentExecutionId: string
      }) => ({ execution: run(agentExecutionId) }),
      streamAgentTrace: async function* () {},
      ...methods,
    },
  } as never)
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const host = document.createElement("div")
  document.body.appendChild(host)
  const root = createRoot(host)
  cleanup.push(async () => {
    await act(async () => root.unmount())
    client.clear()
    host.remove()
  })
  const { press, button } = actions(host)
  const onOpenChange = vi.fn()
  await act(async () =>
    root.render(
      <QueryClientProvider client={client}>
        <AgentActivity
          persona={{ actorId: "operator", role: "msp_lead" }}
          tenantId="tenant"
          workItemId="ticket"
          displayKey="INC-7"
          ticketClosed={false}
          onOpenChange={onOpenChange}
        />
      </QueryClientProvider>,
    ),
  )
  await press("View trace")
  await waitFor(() => expect(onOpenChange).toHaveBeenLastCalledWith(true))
  const drawer = host.querySelector("dialog")!
  return { client, host, drawer, press, button, onOpenChange }
}

const cleanup: (() => Promise<void>)[] = []
afterEach(async () => {
  for (const done of cleanup.splice(0)) await done()
  setCustomRpcClientsForTests(null)
})

it("keeps a selected execution and its cancellation pinned when a new run arrives", async () => {
  let latest = "chosen"
  const observed: string[] = []
  const cancelAgentExecution = vi.fn(async () => {
    throw new ConnectError(
      "This run has already finished",
      Code.FailedPrecondition,
    )
  })
  const { client, drawer, press } = await openDrawer({
    listAgentExecutions: async ({ page }: { page: { pageToken: string } }) => {
      if (page.pageToken === "previous")
        return {
          executions: [run("prior", "COMPLETED")],
          page: { nextPageToken: "more" },
        }
      if (page.pageToken === "more")
        return { executions: [run("oldest", "FAILED")] }
      return { executions: [run(latest)], page: { nextPageToken: "previous" } }
    },
    cancelAgentExecution,
    streamAgentTrace: async function* ({
      agentExecutionId,
    }: {
      agentExecutionId: string
    }) {
      observed.push(agentExecutionId)
      yield {
        frame: { stepIndex: 1n, summary: "Trace for " + agentExecutionId },
      }
    },
  })
  await waitForText(drawer, "Trace for chosen")
  await act(async () => drawer.querySelector("summary")!.click())
  latest = "newest"
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["agent-executions"] })
  })
  await waitForText(drawer, "View latest run")
  expect(drawer.textContent).toContain("Details for chosen")
  expect(drawer.querySelector("details")!.open).toBe(true)
  await press("Confirm cancellation")
  await waitForText(drawer, "This run has already finished")
  expect(cancelAgentExecution).toHaveBeenCalledTimes(1)
  expect(cancelAgentExecution).toHaveBeenCalledWith(
    expect.objectContaining({ tenantId: "tenant", agentExecutionId: "chosen" }),
    expect.anything(),
  )
  await press("Load earlier runs")
  await waitForText(drawer, "oldest")
  expect(document.activeElement).toBe(drawer.querySelector("select"))
  await act(async () =>
    setControlValue(drawer.querySelector("select")!, "oldest"),
  )
  await waitForText(drawer, "Trace for oldest")
  expect(drawer.textContent).not.toContain("Trace for chosen")
  expect(drawer.textContent).not.toContain("This run has already finished")
  await press("View latest run")
  await waitForText(drawer, "Trace for newest")
  expect(document.activeElement).toBe(drawer.querySelector("select"))
  expect(observed).toEqual(["chosen", "oldest", "newest"])
})

it("resumes with the last accepted step, retains prior data and limits visible rows", async () => {
  const cursors: bigint[] = []
  const { drawer, press } = await openDrawer({
    streamAgentTrace: async function* ({
      sinceStepIndex,
    }: {
      sinceStepIndex: bigint
    }) {
      cursors.push(sinceStepIndex)
      const frame = (index: bigint) => ({
        frame: { stepIndex: index, summary: "Received " + index + "." },
      })
      if (cursors.length === 1) {
        yield frame(1n)
        yield frame(2n)
        throw new ConnectError("Offline", Code.Unavailable)
      }
      yield frame(2n)
      for (let step = 3n; step <= 74n; step++) yield frame(step)
    },
  })
  await waitForText(drawer, "Retry trace")
  expect(drawer.textContent).toContain("Received 1.")
  await press("Retry trace")
  await waitForText(drawer, "1–25 of 74")
  expect(document.activeElement?.textContent).toBe("Trace steps")
  expect(cursors).toEqual([0n, 2n])
  expect(drawer.querySelectorAll("li")).toHaveLength(25)
  expect(drawer.textContent).toContain("Received 1.")
  await press("Latest steps")
  await waitForText(drawer, "Received 74.")
  expect(document.activeElement?.textContent).toBe("Trace steps")
  expect(drawer.textContent).not.toContain("Received 1.")
  await press("Previous steps")
  await waitForText(drawer, "26–50 of 74")
  await press("Next steps")
  await waitForText(drawer, "51–74 of 74")
})

it("clears a selected run if a refresh returns a different execution", async () => {
  let id = "chosen"
  const stream = vi.fn(async function* () {
    yield { frame: { stepIndex: 1n, summary: "Private details" } }
  })
  const { drawer, client } = await openDrawer({
    getAgentExecution: async () => ({ execution: run(id) }),
    streamAgentTrace: stream,
  })
  await waitForText(drawer, "Private details")
  id = "other"
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["agent-executions"] })
  })
  await waitForText(drawer, "The response did not match the selected run.")
  expect(drawer.textContent).not.toContain("Private details")
  expect(drawer.textContent).not.toContain("Details for")
  expect(drawer.textContent).not.toContain("Cancel execution")
  expect(stream).toHaveBeenCalledTimes(1)
})

it("discards buffered frames when a trace viewer loses access", async () => {
  let allowed = false
  const read = vi.fn(async () => ({ execution: run("chosen") }))
  const { drawer, press } = await openDrawer({
    getAgentExecution: read,
    streamAgentTrace: async function* () {
      if (allowed) {
        yield { frame: { stepIndex: 1n, summary: "Reopened trace" } }
        return
      }
      yield { frame: { stepIndex: 1n, summary: "Protected details" } }
      throw new ConnectError("Access revoked", Code.PermissionDenied)
    },
  })
  await waitForText(drawer, "This trace is no longer available.")
  expect(drawer.textContent).not.toContain("Protected details")
  expect(drawer.textContent).not.toContain("Details for chosen")
  expect(drawer.textContent).not.toContain("Cancel execution")
  expect(read).toHaveBeenCalledTimes(1)
  allowed = true
  await press("Retry run")
  await waitForText(drawer, "Reopened trace")
  expect(read.mock.calls.length).toBeGreaterThan(1)
  expect(drawer.textContent).not.toContain("Protected details")
})

it("keeps confirmation focused on the result and prevents duplicate cancellations", async () => {
  let status = "RUNNING"
  let release!: () => void
  const barrier = new Promise<void>((done) => {
    release = done
  })
  const get = async () => ({ execution: run("chosen", status) })
  const cancelAgentExecution = vi.fn(async () => {
    await barrier
    status = "CANCELLED"
    return get()
  })
  const { drawer, press, button } = await openDrawer({
    listAgentExecutions: async () => ({ executions: [run("chosen", status)] }),
    getAgentExecution: get,
    cancelAgentExecution,
  })
  await waitForText(drawer, "Cancel execution")
  await act(async () => drawer.querySelector("summary")!.click())
  await press("Confirm cancellation")
  await waitForText(drawer, "Cancelling…")
  expect(button("Cancelling…").disabled).toBe(true)
  expect(document.activeElement?.textContent).toBe("Running")
  await act(async () => {
    button("Cancelling…").click()
    release()
  })
  await waitForText(drawer, "Cancelled")
  expect(document.activeElement?.textContent).toBe("Cancelled")
  expect(drawer.textContent).not.toContain("Confirm cancellation")
  expect(cancelAgentExecution).toHaveBeenCalledTimes(1)
})
