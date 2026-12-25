// @vitest-environment jsdom
import { DEMO_IDS, TEMPORAL_WORKER_ID } from "@openmsp/rpc-contracts"
import { onlineManager } from "@tanstack/react-query"
import { act } from "react"
import { afterEach, expect, it } from "vitest"
import {
  findLabeledControl,
  setControlValue,
  waitFor,
  waitForText,
} from "./dom"
import {
  cleanupTestSession,
  mountAppAt,
  selectTargetTenant,
  setupTestSessionWithClients,
} from "./workspace"

afterEach(async () => {
  await cleanupTestSession()
  onlineManager.setOnline(true)
})

it("rechecks a direct grant, blocks offline confirmation and keeps the section but clears the draft when switching tenants", async () => {
  await setupTestSessionWithClients(null)
  const { host } = await mountAppAt("/governance-audit")
  function button(name: string) {
    const b = Array.from(host.querySelectorAll("button")).find(
      (el) =>
        el.getAttribute("aria-label") === name ||
        el.textContent?.trim() === name,
    )
    expect(b, name).toBeDefined()
    return b!
  }
  const press = async (name: string) => {
    const b = await waitFor(() => {
      const b = button(name)
      expect(b.disabled).toBe(false)
      return b
    })
    await act(async () => b.click())
  }
  await press("Direct access")
  await selectTargetTenant(host, DEMO_IDS.tenantFjordBank)
  await waitForText(host, "Current assignments")
  const role = () =>
    findLabeledControl<HTMLSelectElement>(host, "Role", "select")
  const worker = () =>
    findLabeledControl<HTMLInputElement>(host, "Worker principal ID", "input")
  await act(async () => setControlValue(role(), "active_agent"))
  await press("Use OpenMSP worker")
  expect(worker().value).toBe(TEMPORAL_WORKER_ID)
  await act(async () => onlineManager.setOnline(false))
  await press("Review assignment")
  const dialog = host.querySelector("dialog[open]")!
  expect(dialog.textContent).toContain(TEMPORAL_WORKER_ID)
  await waitForText(host, "Waiting for a connection")
  expect(button("Assign role").disabled).toBe(true)
  await act(async () => onlineManager.setOnline(true))
  await press("Assign role")
  await waitForText(host, "Assigned Worker to")
  await act(async () => setControlValue(role(), "active_agent"))
  await press("Use OpenMSP worker")
  expect(button("Review assignment").disabled).toBe(true)
  await press("Remove Worker from " + TEMPORAL_WORKER_ID)
  expect(host.querySelector("dialog[open]")!.textContent).toContain(
    "automatic access",
  )
  await press("Remove role")
  await waitForText(host, "Removed Worker from")
  expect(worker().value).toBe(TEMPORAL_WORKER_ID)
  await selectTargetTenant(host, DEMO_IDS.tenantOsloLogistics)
  await press("Discard Drafts & Switch")
  await waitFor(() => expect(role().value).toBe(""))
  expect(button("Direct access").getAttribute("aria-selected")).toBe("true")
  expect(host.textContent).not.toContain(TEMPORAL_WORKER_ID)
})
