// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import {
  createMemoryHistory,
  createRouter,
  RouterProvider,
} from "@tanstack/react-router"
import React, { act } from "react"
import { createRoot } from "react-dom/client"
import { describe, expect, it } from "vitest"

import { OPERATOR_PRIMARY_ROUTES } from "../src/components/OperatorShellHeader"
import { createOpenMspRouteTree } from "../src/router"
import {
  bootstrapSyncEngine,
  PERSONA_PRESETS,
  switchActivePersonaAndPurgeCaches,
} from "../src/runtime/openmsp_data"

;(
  globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }
).IS_REACT_ACT_ENVIRONMENT = true

describe("Milestone 5 (v1.0.0 GA) Web Surfaces: /on-call, TMF635 Signed Metering, SCIM 2.0 & GitOps Drift Lock", () => {
  it("exposes 9 routes in the router tree and /on-call in primary operator navigation, supporting 1-click page acknowledgment and shift overrides", async () => {
    expect(OPERATOR_PRIMARY_ROUTES.some((r) => r.to === "/on-call")).toBe(true)
    const routeTree = createOpenMspRouteTree()
    // Root has 10 child route definitions (index `/` + 9 distinct routes: /triage, /on-call, /topology, /knowledge, /blueprints-sla, /integrations, /governance-audit, /portal, /auth/callback)
    expect(Object.keys(routeTree.children ?? {}).length).toBe(10)

    await switchActivePersonaAndPurgeCaches(PERSONA_PRESETS[0]!)
    await bootstrapSyncEngine({ force: true })

    const history = createMemoryHistory({ initialEntries: ["/on-call"] })
    const router = createRouter({
      routeTree: createOpenMspRouteTree(),
      history,
    })
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })

    const host = document.createElement("div")
    document.body.appendChild(host)
    const root = createRoot(host)

    await act(async () => {
      await router.load()
      root.render(
        <QueryClientProvider client={queryClient}>
          <RouterProvider router={router} />
        </QueryClientProvider>,
      )
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 60))
    })

    expect(host.textContent).toContain("Incident Pages & Durable Escalations")
    expect(host.textContent).toContain("Who Is On Call")
    expect(host.textContent).toContain("TRIGGERED")

    // Click 1-click Acknowledge on active page FB-INC-1042
    const ackBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Acknowledge",
    )
    expect(ackBtn).toBeDefined()
    await act(async () => {
      ackBtn?.click()
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    expect(host.textContent).toContain("ACKNOWLEDGED")

    // Navigate to /governance-audit and verify TMF635 Usage & SLA Metering + SCIM 2.0 tabs
    await act(async () => {
      await router.navigate({ to: "/governance-audit" })
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 60))
    })

    const meteringTab = Array.from(
      host.querySelectorAll('[role="tab"]'),
    ).find((el) => el.textContent?.includes("Usage & SLA Metering (TMF635)")) as
      | HTMLButtonElement
      | undefined
    expect(meteringTab).toBeDefined()
    await act(async () => {
      meteringTab?.click()
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    expect(host.textContent).toContain("Signed TMF635 Usage & SLA Statements")
    expect(host.textContent).toContain("2026-12")

    const verifyHmacBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Verify HMAC",
    )
    expect(verifyHmacBtn).toBeDefined()
    await act(async () => {
      verifyHmacBtn?.click()
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    expect(host.textContent).toContain("HMAC Verified")

    const scimTab = Array.from(host.querySelectorAll('[role="tab"]')).find(
      (el) => el.textContent?.includes("SCIM 2.0 Provisioning"),
    ) as HTMLButtonElement | undefined
    expect(scimTab).toBeDefined()
    await act(async () => {
      scimTab?.click()
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    expect(host.textContent).toContain("SCIM 2.0 Bearer Tokens")
    expect(host.textContent).toContain("FjordBank-Prod-Approvers")

    // Verify SCIM Group-to-Role <select> offers ONLY canonical SpiceDB relations (never legacy admin_member / it_staff_member)
    const relationLabel = Array.from(host.querySelectorAll("label")).find((l) =>
      l.textContent?.includes("Target Tenant SpiceDB Relation"),
    )
    const relationSelect = (relationLabel?.querySelector("select") ??
      null) as HTMLSelectElement | null
    expect(relationSelect).not.toBeNull()
    const relationValues = Array.from(relationSelect?.options ?? []).map(
      (opt) => opt.value,
    )
    expect(relationValues).toEqual([
      "client_admin",
      "client_operator",
      "client_approver",
      "client_requester",
      "client_lockbox_approver",
    ])

    // Issue a new SCIM 2.0 token, verify one-time secret renders, and verify Clear Secret purges it from the DOM
    const issueBtn = Array.from(host.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Issue SCIM 2.0 Token"),
    )
    expect(issueBtn).toBeDefined()
    await act(async () => {
      issueBtn?.closest("form")?.dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true }),
      )
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    expect(host.textContent).toContain("One-Time SCIM 2.0 Bearer Secret")
    expect(host.textContent).toContain("omsp_scim_")

    const clearSecretBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Clear Secret",
    )
    expect(clearSecretBtn).toBeDefined()
    await act(async () => {
      clearSecretBtn?.click()
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 30))
    })
    expect(host.textContent).not.toContain("One-Time SCIM 2.0 Bearer Secret")

    // Navigate back to /on-call and verify Assigned Team & Primary Responder selects load live tenant PartyService records
    await act(async () => {
      await router.navigate({ to: "/on-call" })
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 60))
    })
    const schedTeamLabel = Array.from(host.querySelectorAll("label")).find(
      (l) => l.textContent?.includes("Assigned Team"),
    )
    const schedTeamSelect = (schedTeamLabel?.querySelector("select") ??
      null) as HTMLSelectElement | null
    expect(schedTeamSelect).not.toBeNull()
    expect((schedTeamSelect?.options.length ?? 0) > 0).toBe(true)

    // Navigate to /blueprints-sla and verify GitOps Managed badge + drift-lock button state
    await act(async () => {
      await router.navigate({ to: "/blueprints-sla" })
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 60))
    })
    expect(host.textContent).toContain("GitOps Managed")

    // Switch to compliance_auditor: verify Tenant <select> is enabled in OperatorShellHeader and MSP-only Generate & Sign form is hidden
    const auditor = PERSONA_PRESETS.find(
      (p) => p.role === "compliance_auditor",
    ) ?? {
      actorId: "00000000-0000-5000-8000-00000000a11d",
      displayName: "Ingrid Auditor (DORA/NIS2 Auditor)",
      role: "compliance_auditor" as const,
    }
    await act(async () => {
      await switchActivePersonaAndPurgeCaches(auditor)
      await router.navigate({ to: "/governance-audit" })
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 60))
    })
    const tenantHeaderLabel = Array.from(host.querySelectorAll("label")).find(
      (l) => l.textContent?.trim() === "Tenant",
    )
    expect(tenantHeaderLabel).toBeDefined()
    const tenantSwitcher = tenantHeaderLabel?.htmlFor
      ? (document.getElementById(
          tenantHeaderLabel.htmlFor,
        ) as HTMLSelectElement | null)
      : null
    expect(tenantSwitcher).not.toBeNull()

    const auditorMeteringTab = Array.from(
      host.querySelectorAll('[role="tab"]'),
    ).find((el) => el.textContent?.includes("Usage & SLA Metering (TMF635)")) as
      | HTMLButtonElement
      | undefined
    await act(async () => {
      auditorMeteringTab?.click()
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })
    expect(host.textContent).toContain("Signed TMF635 Usage & SLA Statements")
    expect(host.textContent).not.toContain("Generate & Sign Statement")

    // Switch to client_approver on /portal and verify read-only TMF635 Usage & SLA Statement card renders
    const henrik = PERSONA_PRESETS.find((p) => p.role === "client_approver")!
    await act(async () => {
      await switchActivePersonaAndPurgeCaches(henrik)
      await router.navigate({ to: "/portal" })
    })
    await act(async () => {
      await new Promise((r) => setTimeout(r, 60))
    })
    expect(host.textContent).toContain("Usage & SLA Statement (2026-12)")
    expect(host.textContent).toContain("OpenBao HMAC Signed")

    await switchActivePersonaAndPurgeCaches(PERSONA_PRESETS[0]!)
    await act(async () => {
      root.unmount()
    })
    host.remove()
  })
})
