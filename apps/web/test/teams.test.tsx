// @vitest-environment jsdom
import { DEMO_IDS } from "@openmsp/rpc-contracts"
import { onlineManager } from "@tanstack/react-query"
import { act } from "react"
import { afterEach, expect, it } from "vitest"
import {
  actions,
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

it("checks routing, confirms the destination, and keeps the Teams tab without carrying the old draft", async () => {
  await setupTestSessionWithClients(null)
  const { host } = await mountAppAt("/on-call")
  const { button, press } = actions(host)
  const field = (name: string) =>
    findLabeledControl<HTMLInputElement>(host, name, "input")
  const fill = async (name: string, value: string) =>
    act(async () => setControlValue(field(name), value))
  const tab = () =>
    Array.from(host.querySelectorAll<HTMLButtonElement>("[role=tab]")).find(
      (el) => el.textContent?.startsWith("Teams"),
    )!
  await selectTargetTenant(host, DEMO_IDS.tenantFjordBank)
  await act(async () => tab().click())
  await waitForText(host, "Managed by SCIM")
  await press("New team")
  await fill("Team name", "Customer support")
  await fill("Routing slug", "platform-K8S")
  expect(field("Routing slug").validationMessage).toContain("in use")
  await fill("Routing slug", "customer-IT")
  await fill("Webhook URL", "https://pager.example.test/hooks/routing")
  await fill(
    "Signing reference",
    "openbao://tenants/" + DEMO_IDS.tenantOsloLogistics + "/private",
  )
  expect(field("Signing reference").validationMessage).toContain(
    DEMO_IDS.tenantFjordBank,
  )
  await fill("Signing reference", "")
  await act(async () => onlineManager.setOnline(false))
  await press("Review team")
  await waitForText(host, "Waiting for a connection")
  expect(button("Create team").disabled).toBe(true)
  await act(async () => onlineManager.setOnline(true))
  await press("Create team")
  await waitForText(host, "Created “Customer support”")
  await fill("Find a team", "customer-it")
  await press("Edit Customer support (customer-it)")
  expect(field("Webhook URL").value).toBe(
    "https://pager.example.test/hooks/routing",
  )
  await fill("Team name", "Unsaved name")
  await selectTargetTenant(host, DEMO_IDS.tenantOsloLogistics)
  await press("Discard Drafts & Switch")
  await waitForText(host, "Oslo Platform Kubernetes Squad")
  expect(tab().getAttribute("aria-selected")).toBe("true")
  expect(field("Find a team").value).toBe("")
  expect(host.textContent).not.toContain("Customer support")
  expect(host.querySelector('input[type="url"]')).toBeNull()
  await selectTargetTenant(host, DEMO_IDS.tenantFjordBank)
  await press("Edit Customer support (customer-it)")
  await press("Remove team")
  await waitForText(host, "tickets become unassigned")
  await press("Remove team")
  await waitForText(host, "Removed “Customer support”")
  await waitFor(() =>
    expect(
      host.querySelector('[aria-label="Tenant teams"]')!.textContent,
    ).not.toContain("Customer support"),
  )
})
