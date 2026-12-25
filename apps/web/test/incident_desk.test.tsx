// @vitest-environment jsdom
import { Code, ConnectError } from "@connectrpc/connect"
import { DEMO_IDS, newUuidV7 } from "@openmsp/rpc-contracts"
import { act } from "react"
import { afterEach, expect, it } from "vitest"
import {
  getClients,
  setCustomRpcClientsForTests,
  projectAlarmMutationResponse,
} from "../src/runtime/openmsp_data"
import {
  actions,
  findLabeledControl,
  setControlValue,
  waitFor,
  waitForText,
} from "./dom"
import {
  mountAppAt,
  setupTestSessionWithClients,
  cleanupTestSession,
  selectTargetTenant,
} from "./workspace"
const tenantId = DEMO_IDS.tenantFjordBank
afterEach(cleanupTestSession)

async function desk() {
  const { host } = await mountAppAt("/on-call")
  await selectTargetTenant(host, tenantId)
  await waitForText(host, "Checkout API HTTP 5xx")
  return host
}

it("reads only open pages until history expands and recovers an interrupted history read", async () => {
  await setupTestSessionWithClients(null)
  const clients = getClients()
  const op = clients.operations
  const policy = (await op.listEscalationPolicies({ tenantId })).policies[0]!
  for (let n = 1; n <= 16; n++) {
    const { page } = await op.triggerIncidentPage({
      idempotencyKey: newUuidV7(),
      tenantId,
      summary: "Past incident " + n,
      escalationPolicyId: policy.id,
      expectedPolicyVersion: policy.version,
      expectedTeamVersion: 1n,
    })
    await op.acknowledgeIncidentPage({
      idempotencyKey: newUuidV7(),
      tenantId,
      resolve: true,
      pageId: page!.id,
    })
  }
  let outage = true
  const history: string[] = []
  setCustomRpcClientsForTests({
    ...clients,
    operations: {
      ...op,
      listIncidentPages: async (req, options) => {
        if (req.statuses?.includes("RESOLVED")) {
          expect(req.statuses).toEqual(["RESOLVED"])
          history.push(req.page?.pageToken ?? "")
          if (outage)
            throw new ConnectError("History offline", Code.Unavailable)
        } else {
          expect(req.statuses).toEqual([
            "TRIGGERED",
            "ACKNOWLEDGED",
            "EXHAUSTED",
          ])
        }
        return op.listIncidentPages(req, options)
      },
    },
  })
  const host = await desk()
  const { press } = actions(host)
  expect(history).toHaveLength(0)
  const summary = Array.from(host.querySelectorAll("summary")).find((s) =>
    s.textContent?.includes("Resolved incidents"),
  )!
  await act(async () => summary.click())
  await waitForText(host, "History offline")
  expect(host.textContent).toContain("Checkout API HTTP 5xx")
  outage = false
  await press("Retry Resolved incidents")
  await waitForText(host, "15 of 16")
  await press("Show more resolved incidents")
  await waitForText(host, "16 of 16")
  expect(history.at(-1)).toBeTruthy()
  expect(host.textContent?.match(/Past incident /g)).toHaveLength(16)
  await act(async () => summary.click())
  await waitFor(() => expect(host.textContent).not.toContain("Past incident"))
}, 15000)

it("links a matching ticket, blocks a known duplicate and never turns a cleared alarm into an independent page", async () => {
  await setupTestSessionWithClients(null)
  const clients = getClients()
  const host = await desk()
  const field = (label: string) =>
    findLabeledControl<HTMLSelectElement>(host, label, "select")
  const select = async (label: string, match: string) => {
    const option = await waitFor(() => {
      const item = [...field(label).options].find((o) => o.text.includes(match))
      expect(item).toBeDefined()
      return item!
    })
    await act(async () => setControlValue(field(label), option.value))
  }
  const ref = host.querySelector<HTMLAnchorElement>(
    'a[href*="ticket-' + DEMO_IDS.workItemFjordBank1042 + '"]',
  )
  expect(ref?.textContent).toBe("FB-INC-1042")
  await select("Escalation Policy", "Payments Critical")
  await select(
    "Page target",
    "ALM-" + DEMO_IDS.alarm9002.slice(-6).toUpperCase(),
  )
  await waitForText(host, "already has an active page")
  const { button } = actions(host)
  expect(button("View active page").disabled).toBe(false)
  expect(host.textContent).not.toContain("Send page")
  const clear = await clients.operations.clearAlarm({
    tenantId,
    alarmId: DEMO_IDS.alarm9002,
    clearReason: "Recovered",
    expectedVersion: 1n,
    idempotencyKey: "clear-2",
  })
  await act(async () => {
    await projectAlarmMutationResponse(clear.alarm!)
  })
  await waitForText(host, "This target is no longer available")
  const input = findLabeledControl<HTMLInputElement>(
    host,
    "Incident Page Summary",
    "input",
  )
  await act(async () => setControlValue(input, "Recovery check"))
  expect(button("Send page").disabled).toBe(true)
  await act(async () => setControlValue(field("Page target"), ""))
  await waitFor(() => expect(button("Send page").disabled).toBe(false))
}, 15000)
