// @vitest-environment jsdom
import { Code, ConnectError } from "@connectrpc/connect"
import { AlarmAckState, DEMO_IDS } from "@openmsp/rpc-contracts"
import { act } from "react"
import { afterEach, expect, it } from "vitest"

import {
  alarmsCollection,
  getClients,
  projectAlarmMutationResponse,
  setCustomRpcClientsForTests,
} from "../src/runtime/openmsp_data"
import { actions, waitForText, waitFor } from "./dom"
import {
  mountAppAt,
  setupTestSessionWithClients,
  cleanupTestSession,
} from "./workspace"

afterEach(cleanupTestSession)

it("retries a lost alarm release and keeps a later acknowledgement on screen", async () => {
  await setupTestSessionWithClients(null)
  const clients = getClients()
  const { host } = await mountAppAt(
    "/triage?item=" + DEMO_IDS.workItemFjordBank1042,
  )
  const { button, press } = actions(host)
  const alarmId = DEMO_IDS.alarm9001
  const tenantId = DEMO_IDS.tenantFjordBank
  const id = "ALM-" + alarmId.slice(-6).toUpperCase()
  const keys: string[] = []
  let lost = true
  setCustomRpcClientsForTests({
    ...clients,
    operations: {
      ...clients.operations,
      acknowledgeAlarm: async (req, options) => {
        keys.push(req.idempotencyKey!)
        const reply = await clients.operations.acknowledgeAlarm(req, options)
        if (lost) throw new ConnectError("Lost reply", Code.Unavailable)
        return reply
      },
    },
  })
  await press("Release " + id)
  await press("Release acknowledgement")
  await waitForText(host, "Retry change")
  const next = await clients.operations.acknowledgeAlarm({
    tenantId,
    alarmId,
    expectedVersion: 2n,
    acknowledged: true,
    idempotencyKey: "second-responder",
  })
  await act(async () => {
    await projectAlarmMutationResponse(next.alarm!)
  })
  lost = false
  await press("Retry change")
  await waitForText(host, "Showing the current status.")
  expect(keys.length).toBeGreaterThanOrEqual(2)
  expect(keys[0]).toBeTruthy()
  expect(new Set(keys).size).toBe(1)
  expect(alarmsCollection.get(alarmId)).toMatchObject({
    version: 3n,
    ackState: AlarmAckState.ACKNOWLEDGED,
  })
  expect(button("Release " + id).disabled).toBe(false)
  await press("Clear alarm " + id)
  const change = await clients.operations.acknowledgeAlarm({
    tenantId,
    alarmId,
    expectedVersion: 3n,
    acknowledged: false,
    idempotencyKey: "release",
  })
  await act(async () => {
    await projectAlarmMutationResponse(change.alarm!)
  })
  await waitForText(host, "This alarm changed.")
  expect(button("Clear alarm").disabled).toBe(true)
  await press("Cancel")
  await waitFor(() => expect(button("Acknowledge " + id).disabled).toBe(false))
  await press("Acknowledge " + id)
  const latest = await clients.operations.acknowledgeAlarm({
    tenantId,
    alarmId,
    expectedVersion: 4n,
    acknowledged: true,
    idempotencyKey: "competing",
  })
  await press("Acknowledge alarm")
  await waitForText(host, "Review its latest status")
  expect(alarmsCollection.get(alarmId)?.version).toBe(latest.alarm!.version)
  expect(button("Release " + id).disabled).toBe(false)
}, 15000)
