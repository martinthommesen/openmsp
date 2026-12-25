// @vitest-environment jsdom
import { timestampFromDate } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, createRouterTransport } from "@connectrpc/connect"
import {
  AuditService,
  AutonomyTier,
  type ApplyTenantBlueprintOverrideRequest,
  type DeleteTenantBlueprintOverrideRequest,
  type Blueprint,
  BlueprintKind,
  BlueprintStatus,
  CatalogService,
  MaintenanceWindowKind,
  ConnectorService,
  DEMO_IDS,
  EventHubService,
  type IncidentPage,
  IntelligenceService,
  type DecideApprovalRequestRequest,
  type ListApprovalRequestsRequest,
  JitGrantState,
  type RequestJitElevationRequest,
  makeClientsFromTransport,
  OperationsService,
  PartyService,
  TenantStatus,
  type TenantUsageStatement,
  TopologyService,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
import { act } from "react"
import { afterEach, describe, expect, it } from "vitest"

import { OPERATOR_PRIMARY_ROUTES } from "../src/components/OperatorShellHeader"
import { createOpenMspRouteTree } from "../src/router"
import {
  PERSONA_PRESETS,
  approvalsCollection,
  purgeTenantScopeFromClient,
  switchActivePersonaAndPurgeCaches,
} from "../src/runtime/openmsp_data"
import { findLabeledControl, linkedDescriptions, setControlValue, waitFor } from "./dom"
import {
  cleanupTestSession,
  mountAppAt,
  selectTargetTenant,
  setupTestSessionWithClients,
} from "./workspace"

const TENANT_A = "00000000-0000-5000-8000-000000000101"
const TENANT_B = "00000000-0000-5000-8000-000000000102"

const FIXTURE_TENANTS = [
  {
    id: TENANT_A,
    providerId: DEMO_IDS.providerNordicCloud,
    slug: "alpha-bank",
    displayName: "Alpha Bank AS",
    status: TenantStatus.ACTIVE,
    defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
    isProviderRootInfra: false,
  },
  {
    id: TENANT_B,
    providerId: DEMO_IDS.providerNordicCloud,
    slug: "beta-energy",
    displayName: "Beta Energy ASA",
    status: TenantStatus.ACTIVE,
    defaultAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
    isProviderRootInfra: false,
  },
]

afterEach(cleanupTestSession)

describe("Milestone 5 & v1.0.1 GA Hardened Web Workspaces", () => {
  it("requires a tenant selection before acknowledging a demo page", async () => {
    expect(OPERATOR_PRIMARY_ROUTES.some((r) => r.to === "/on-call")).toBe(true)
    const routeTree = createOpenMspRouteTree()
    expect(Object.keys(routeTree.children ?? {}).length).toBe(10)

    await setupTestSessionWithClients(null)

    const { host } = await mountAppAt("/on-call")

    // W06: Unbound MSP operator starts in aggregate read-only mode until Target Tenant is chosen.
    await waitFor(() => {
      expect(host.textContent).toContain("Incident pages")
      expect(host.textContent).toContain("Choose a target tenant")
      expect(host.textContent).toContain("Aggregate Read-Only")
    })

    await selectTargetTenant(host, DEMO_IDS.tenantFjordBank)

    await waitFor(() => {
      expect(host.textContent).toContain("On call now")
      expect(host.textContent).toContain("Triggered")
    })

    // Click 1-click Acknowledge on active page
    const ackBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Acknowledge",
    )
    expect(ackBtn).toBeDefined()
    await act(async () => {
      ackBtn?.click()
    })
    await waitFor(() => {
      expect(host.textContent).toContain("Acknowledged")
    })
  })

  it("verifies the signed statement after navigating from on-call to governance", async () => {
    await setupTestSessionWithClients(null)
    const { host, router } = await mountAppAt("/on-call")
    await waitFor(() => expect(host.textContent).toContain("Aggregate Read-Only"))
    await act(async () => {
      await router.navigate({ to: "/governance-audit" })
    })
    await waitFor(() => {
      expect(host.textContent).toContain("Choose a target tenant to inspect audit history")
    })
    await selectTargetTenant(host, DEMO_IDS.tenantFjordBank)
    await waitFor(() => {
      expect(host.textContent).toContain("Sealed batches (1)")
      expect(host.textContent).toContain("head #5")
    })

    const meteringTab = await waitFor(() => {
      const tab = Array.from(host.querySelectorAll('[role="tab"]')).find((el) =>
        el.textContent?.includes("Usage & SLA Metering (TMF635)"),
      ) as HTMLButtonElement | undefined
      expect(tab).toBeDefined()
      return tab!
    })
    await act(async () => {
      meteringTab.click()
    })
    await waitFor(() => {
      expect(host.textContent).toContain("Signed TMF635 Usage & SLA Statements")
    })

    const verifyHmacBtn = await waitFor(() => {
      const btn = Array.from(host.querySelectorAll("button")).find(
        (b) => b.textContent?.trim() === "Verify HMAC",
      )
      expect(btn).toBeDefined()
      return btn!
    })
    await act(async () => {
      verifyHmacBtn.click()
    })
    await waitFor(() => {
      expect(host.textContent).toContain("HMAC Verified")
    })
  })

  async function openProvisioning() {
    await setupTestSessionWithClients(null)
    const { host } = await mountAppAt("/governance-audit")
    await selectTargetTenant(host, DEMO_IDS.tenantFjordBank)
    const scimTab = Array.from(host.querySelectorAll('[role="tab"]')).find(
      (el) => el.textContent?.includes("SCIM 2.0 Provisioning"),
    ) as HTMLButtonElement | undefined
    expect(scimTab).toBeDefined()
    await act(async () => {
      scimTab?.click()
    })
    await waitFor(() => {
      expect(host.textContent).toContain("SCIM tokens")
      expect(host.textContent).toContain("FjordBank-Prod-Approvers")
    })

    return { host, prompt: () => host.querySelector("dialog[open]") }
  }

  it("reviews group access before assigning and removing a directory role", async () => {
    const { host, prompt } = await openProvisioning()
    const groupSelect = findLabeledControl<HTMLSelectElement>(
      host,
      "Directory group",
      "select",
    )
    const relationSelect = findLabeledControl<HTMLSelectElement>(
      host,
      "Tenant role",
      "select",
    )
    expect(Array.from(relationSelect.options).map((o) => o.value)).toEqual([
      "",
      "client_requester",
      "client_operator",
      "client_approver",
      "client_lockbox_approver",
      "client_admin",
    ])
    const roleButton = (label: string) =>
      Array.from(host.querySelectorAll("button")).find(
        (b) => b.textContent === label,
      )!
    const review = roleButton("Review assignment")
    expect(groupSelect.value).toBe("")
    expect(relationSelect.value).toBe("")
    expect(review.disabled).toBe(true)
    const platform = Array.from(groupSelect.options).find((o) =>
      o.textContent?.includes("FjordBank-IT-Platform"),
    )!
    await act(async () => {
      setControlValue(groupSelect, platform.value)
      setControlValue(relationSelect, "client_operator")
    })
    expect(review.disabled).toBe(true)
    expect(host.textContent).toContain("This group already has this role")
    await act(async () => setControlValue(relationSelect, "client_requester"))
    await waitFor(() => expect(review.disabled).toBe(false))
    await act(async () => review.click())
    expect(prompt()?.textContent).toContain("Assign group role?")
    expect(prompt()?.textContent).toContain(platform.value)
    expect(prompt()?.textContent).toContain("Current and future members")
    await act(async () => roleButton("Cancel").click())
    expect(prompt()).toBeNull()
    expect(groupSelect.value).toBe(platform.value)
    await waitFor(() => expect(review.disabled).toBe(false))
    await act(async () => review.click())
    await waitFor(() => expect(roleButton("Assign role").disabled).toBe(false))
    await act(async () => roleButton("Assign role").click())
    const removeRequester = () =>
      host.querySelector<HTMLButtonElement>(
        'button[aria-label^="Remove Requester from FjordBank-IT-Platform"]',
      )
    await waitFor(() => expect(removeRequester()?.disabled).toBe(false))
    expect(groupSelect.value).toBe("")
    expect(relationSelect.value).toBe("")
    await act(async () => removeRequester()!.click())
    expect(prompt()?.textContent).toContain("Remove group role?")
    await waitFor(() => expect(roleButton("Remove role").disabled).toBe(false))
    await act(async () => roleButton("Remove role").click())
    await waitFor(() => expect(removeRequester()).toBeNull())
    expect(host.textContent).toContain("Removed Requester from FjordBank-IT-Platform")
  })

  it("issues, hides and revokes a one-time SCIM credential", async () => {
    const { host, prompt } = await openProvisioning()
    const issueBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent === "Issue token",
    )!
    expect(issueBtn.disabled).toBe(true)
    const tokenName = findLabeledControl<HTMLInputElement>(
      host,
      "Token name",
      "input",
    )
    await act(async () => setControlValue(tokenName, "Managed directory"))
    await act(async () => issueBtn.click())
    await waitFor(() => {
      expect(prompt()?.textContent).toContain("Save your SCIM token")
      expect(prompt()?.textContent).toContain("Managed directory")
      expect(prompt()?.querySelector("textarea")).toBeNull()
    })
    const action = (label: string) =>
      Array.from(prompt()!.querySelectorAll("button")).find(
        (b) => b.textContent === label,
      )!
    await act(async () => action("Show token").click())
    const secret = prompt()!.querySelector("textarea")!.value
    expect(secret).toMatch(/^omsp_scim_/)
    await act(async () => action("Done").click())
    await waitFor(() => {
      expect(prompt()).toBeNull()
      expect(host.innerHTML).not.toContain(secret)
      expect(tokenName.value).toBe("")
    })
    const revoke = () => host.querySelector<HTMLButtonElement>(
      'button[aria-label^="Revoke Managed directory"]',
    )
    await waitFor(() => expect(revoke()).toBeTruthy())
    await act(async () => revoke()!.click())
    expect(prompt()?.textContent).toContain("Revoke SCIM token?")
    await act(async () => action("Cancel").click())
    expect(revoke()).toBeTruthy()
    await act(async () => revoke()!.click())
    await act(async () => action("Revoke token").click())
    await waitFor(() => {
      expect(revoke()).toBeNull()
      expect(host.textContent).toContain("Revoked Managed directory.")
    })
  })

  it("identifies managed blueprints and restricts billing actions on an auditor switch", async () => {
    await setupTestSessionWithClients(null)
    const { host, router } = await mountAppAt("/governance-audit")
    await selectTargetTenant(host, DEMO_IDS.tenantFjordBank)
    await act(async () => {
      await router.navigate({ to: "/blueprints-sla" })
    })
    await waitFor(() => {
      expect(host.textContent).toContain("GitOps managed")
    })

    // Switch to compliance_auditor: verify Tenant switcher exists & MSP-only Generate form is hidden
    const auditor = {
      actorId: "00000000-0000-5000-8000-00000000a11d",
      displayName: "Ingrid Auditor (DORA/NIS2 Auditor)",
      role: "compliance_auditor" as const,
    }
    await act(async () => {
      await switchActivePersonaAndPurgeCaches(auditor)
      await router.navigate({ to: "/governance-audit" })
    })
    await waitFor(() => {
      const tenantHeaderLabel = Array.from(host.querySelectorAll("label")).find(
        (l) => l.textContent?.trim() === "Tenant",
      )
      expect(tenantHeaderLabel).toBeDefined()
    })

    const auditorMeteringTab = Array.from(
      host.querySelectorAll('[role="tab"]'),
    ).find((el) =>
      el.textContent?.includes("Usage & SLA Metering (TMF635)"),
    ) as HTMLButtonElement | undefined
    await act(async () => {
      auditorMeteringTab?.click()
    })
    await waitFor(() => {
      expect(host.textContent).toContain("Signed TMF635 Usage & SLA Statements")
      expect(host.textContent).not.toContain("Generate Billing Period Statement")
    })
  })

  it("separates choosing a portal persona from reviewing and signing a specific change", async () => {
    await setupTestSessionWithClients(null)
    for (const role of ["msp_operator", "client_approver"]) {
      const persona = PERSONA_PRESETS.find((p) => p.role === role)!
      await switchActivePersonaAndPurgeCaches(persona)
      const mounted = await mountAppAt("/portal")
      const { host } = mounted
      const button = (text: string) =>
        Array.from(host.querySelectorAll("button")).find(
          (b) => b.textContent === text,
        )
      try {
        if (role === "msp_operator")
          await selectTargetTenant(host, DEMO_IDS.tenantFjordBank, "Organization")
        await waitFor(() =>
          expect(host.textContent).toContain("argocd.rollbackToRevision"),
        )
        expect(host.textContent).not.toContain("Switch to Approver & Co-Sign")
        if (role === "msp_operator") {
          expect(button("Review change")).toBeUndefined()
          continue
        }
        await act(async () => {
          button("Review change")!.click()
        })
        const modal = host.querySelector("dialog[open]")!
        expect(modal.textContent).toContain("target_revision")
        await act(async () => {
          button("Back to list")!.click()
        })
        expect(host.querySelector("dialog[open]")).toBeNull()
        await act(async () => {
          button("Review change")!.click()
        })
        await act(async () => {
          button("Co-sign change")!.click()
        })
        await waitFor(() =>
          expect(host.textContent).toContain("Your vote was recorded"),
        )
        expect(host.querySelector("dialog[open]")).toBeNull()
      } finally {
        await mounted.unmount()
      }
    }
  })

  it("reviews peer requests in memory without a tenant data grant and retries only the reviewed decision", async () => {
    const pages: ListApprovalRequestsRequest[] = []
    const decisions: DecideApprovalRequestRequest[] = []
    const proposal = {
      id: "peer-request",
      tenantId: TENANT_B,
      version: 1n,
      subjectKind: "JIT_BREAK_GLASS",
      status: "PENDING",
      requesterPseudonymId: "requester",
      currentPayloadJcsSha256: "reviewed",
      quorum: { enforceFourEyes: true },
      currentPayloadJson: JSON.stringify({
        tenant_id: TENANT_B,
        requester_subject_id: "requester",
        verified_ticket_ref: "active-alarm",
        duration_seconds: 900,
        justification: "Restore the connection",
      }),
      expiresAt: timestampFromDate(new Date(Date.now() + 300_000)),
    }
    let resolved = false
    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => ({ tenants: FIXTURE_TENANTS }),
      })
      service(IntelligenceService, {
        listApprovalRequests: (req) => {
          pages.push(req)
          if (resolved) return { items: [], page: { totalCount: 0n } }
          if (req.page?.pageToken === "older")
            return { items: [proposal], page: { totalCount: 11n } }
          return {
            items: Array.from({ length: 10 }, (_, i) => ({
              ...proposal,
              id: "newer-" + i,
            })),
            page: { totalCount: 11n, nextPageToken: "older" },
          }
        },
        decideApprovalRequest: (req) => {
          decisions.push(req)
          if (decisions.length === 1)
            throw new ConnectError("response lost", Code.Unavailable)
          if (decisions.length === 2)
            return {
              approval: {
                ...proposal,
                version: 2n,
                status: "REJECTED",
                currentPayloadJcsSha256: "not-reviewed",
              },
            }
          resolved = true
          return { approval: { ...proposal, version: 2n, status: "REJECTED" } }
        },
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))
    const mounted = await mountAppAt("/governance-audit")
    const { host } = mounted
    const button = (name: string) =>
      Array.from(host.querySelectorAll("button")).find(
        (b) => b.textContent === name,
      )!
    try {
      const tab = await waitFor(() => {
        const el =
          host.querySelector<HTMLButtonElement>(
            '[role="tab"][id$="-tab-jit"]',
          ) ??
          Array.from(host.querySelectorAll("button")).find((b) =>
            b.textContent?.includes("JIT Lockbox & Elevation"),
          )
        expect(el).toBeTruthy()
        return el!
      })
      expect(pages).toHaveLength(0)
      await act(async () => tab.click())
      await waitFor(() => expect(button("Review access")).toBeTruthy())
      expect(pages[0]).toMatchObject({
        forJitPeerReview: true,
        tenantIds: [],
        page: { pageSize: 10 },
      })
      const queue = Array.from(host.querySelectorAll("h2")).find(
        (h) => h.textContent === "Peer requests",
      )!
      const section = queue.closest("section")!
      const label = button("Review access").getAttribute("aria-describedby")!
      expect(document.getElementById(label)?.textContent).toContain(
        "Beta Energy ASA",
      )
      expect(section.textContent).toContain("10 of 11 requests")
      expect(section.textContent).toContain("Restore the connection")
      const goToOlder = async () => {
        const next = Array.from(section.querySelectorAll("button")).find(
          (button) => button.textContent === "Next",
        )!
        await act(async () => next.click())
        await waitFor(() => expect(section.textContent).toContain("Page 2"))
        expect(pages.at(-1)?.page?.pageToken).toBe("older")
        expect(document.activeElement).toBe(queue)
      }
      await goToOlder()
      await act(async () => button("Refresh from start").click())
      await waitFor(() => expect(section.textContent).toContain("Page 1"))
      expect(pages.at(-1)?.page?.pageToken).toBe("")
      await goToOlder()
      await act(async () => button("Review access").click())
      const dialog = host.querySelector("dialog[open]")!
      for (const text of [
        "Beta Energy ASA",
        "Restore the connection",
        "active-alarm",
        "15 minutes",
      ])
        expect(dialog.textContent).toContain(text)
      expect(decisions).toHaveLength(0)
      await act(async () => button("Reject request").click())
      await waitFor(() => expect(dialog.textContent).toContain("response lost"))
      await act(async () => button("Reject request").click())
      await waitFor(() =>
        expect(dialog.textContent).toContain("could not be confirmed"),
      )
      await act(async () => button("Reject request").click())
      await waitFor(() =>
        expect(host.textContent).toContain("No peer requests are waiting."),
      )
      expect(pages.at(-1)?.page?.pageToken).toBe("")
      expect(document.activeElement).toBe(queue)
      expect(decisions).toHaveLength(3)
      expect(decisions[2]).toEqual(decisions[0])
      expect(decisions[0]).toMatchObject({
        tenantId: TENANT_B,
        expectedPayloadJcsSha256: "reviewed",
        approvalRequestId: proposal.id,
        approved: false,
      })
      expect(decisions[1]?.idempotencyKey).toBeTruthy()
      expect(decisions[1]?.idempotencyKey).toBe(decisions[0]?.idempotencyKey)
      expect(approvalsCollection.has(proposal.id)).toBe(false)
      expect(host.querySelector("dialog[open]")).toBeNull()
    } finally {
      await mounted.unmount()
    }
  })

  it("separates requestable tenants, keeps granted tenants usable and removes the last scope when a refresh fails", async () => {
    let revoked = false
    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => {
          if (revoked)
            throw new ConnectError("Directory unavailable", Code.Unavailable)
          return {
            tenants: [
              {
                ...FIXTURE_TENANTS[0]!,
                autonomyGovernance: { requireJitForMsp: true },
              },
            ],
            jitTargets: FIXTURE_TENANTS.map(({ id, displayName }) => ({
              id,
              displayName,
              maxJitDurationSecs: 600,
              active: id === TENANT_A,
            })),
          }
        },
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))
    const mounted = await mountAppAt("/integrations")
    const { host } = mounted
    try {
      const header = await waitFor(() => {
        const el = findLabeledControl<HTMLSelectElement>(
          host,
          "Tenant",
          "select",
        )
        expect(el.querySelector("optgroup")?.label).toBe(
          "Request temporary access",
        )
        expect(el.querySelector("optgroup")?.textContent).toContain(
          "Beta Energy",
        )
        const target = findLabeledControl<HTMLSelectElement>(
          host,
          "Target Tenant",
          "select",
        )
        expect(Array.from(target.options, (o) => o.value)).toEqual([
          "",
          TENANT_A,
        ])
        return el
      })
      await act(async () => setControlValue(header, TENANT_A))
      await waitFor(() => {
        expect(host.querySelector("dialog[open]")).toBeNull()
        expect(header.value).toBe(TENANT_A)
        expect(header.selectedOptions[0]?.textContent).toContain(
          "temporary access",
        )
      })
      revoked = true
      await act(async () => {
        await purgeTenantScopeFromClient(TENANT_A)
      })
      await waitFor(() => {
        expect(host.textContent).toContain("Could not refresh tenant access")
        const el = findLabeledControl<HTMLSelectElement>(
          host,
          "Tenant",
          "select",
        )
        expect(el.value).toBe("ALL")
        expect(el.textContent).not.toContain("Alpha Bank")
        expect(
          findLabeledControl<HTMLSelectElement>(host, "Target Tenant", "select")
            .options.length,
        ).toBe(1)
      })
    } finally {
      await mounted.unmount()
    }
  })

  it("parks portal work on revocation until the operator explicitly chooses a different organization", async () => {
    let revoked = false
    let lookups = 0
    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => {
          lookups++
          return { tenants: revoked ? [FIXTURE_TENANTS[1]!] : FIXTURE_TENANTS }
        },
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))
    const mounted = await mountAppAt("/portal")
    const { host } = mounted
    try {
      await waitFor(() => {
        expect(
          findLabeledControl<HTMLSelectElement>(host, "Organization", "select")
            .value,
        ).toBe(TENANT_A)
      })
      expect(lookups).toBe(1)
      const input = () =>
        host.querySelector<HTMLInputElement>('input[type="search"]')
      await act(async () =>
        setControlValue(input()!, "Private instructions for Alpha"),
      )
      revoked = true
      await act(async () => {
        await purgeTenantScopeFromClient(TENANT_A)
      })
      const select = await waitFor(() => {
        expect(host.textContent).toContain(
          "Access to this organization has ended",
        )
        expect(input()).toBeNull()
        const el = findLabeledControl<HTMLSelectElement>(
          host,
          "Organization",
          "select",
        )
        expect(el.value).toBe("")
        return el
      })
      await act(async () => setControlValue(select, TENANT_B))
      await waitFor(() => {
        expect(host.querySelector("h1")?.textContent).toContain("Beta Energy")
        expect(input()?.value).toBe("")
      })
    } finally {
      await mounted.unmount()
    }
  })

  it("requires fresh access details and retries a lost response without switching on pending approval", async () => {
    const attempts: RequestJitElevationRequest[] = []
    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => ({
          tenants: [],
          jitTargets: FIXTURE_TENANTS.map(({ id, displayName }) => ({
            id,
            displayName,
            maxJitDurationSecs: 900,
            active: false,
          })),
        }),
        requestJitElevation: (req) => {
          attempts.push(req)
          if (attempts.length === 1)
            throw new ConnectError("response lost", Code.Unavailable)
          return {
            tenantId: req.tenantId,
            state: JitGrantState.PENDING_MSP_PEER_APPROVAL,
            pendingApprovalRequestId: "review-42",
          }
        },
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))
    const mounted = await mountAppAt("/governance-audit")
    const { host } = mounted
    try {
      const header = await waitFor(() => {
        const select = host.querySelector<HTMLSelectElement>("header select")!
        expect(
          Array.from(select.options).some((t) => t.value === TENANT_B),
        ).toBe(true)
        return select
      })
      const open = async (id: string) => {
        await act(async () => setControlValue(header, id))
        return waitFor(() => {
          const dialog = host.querySelector<HTMLElement>("dialog[open]")!
          const ticket = dialog.querySelector("input")!
          const reason = dialog.querySelector("textarea")!
          const button = dialog.querySelector<HTMLButtonElement>(
            "button[type=submit]",
          )!
          expect(ticket.value).toBe("")
          expect(reason.value).toBe("")
          expect(button.disabled).toBe(true)
          return { dialog, ticket, reason, button }
        })
      }
      const form = await open(TENANT_A)
      expect(form.dialog.textContent).toContain("Alpha Bank")
      expect(form.dialog.textContent).toContain("15 minutes")
      await act(async () => {
        setControlValue(form.ticket, "  INC-123 ")
        setControlValue(form.reason, "   ")
      })
      expect(form.button.disabled).toBe(true)
      await act(async () =>
        setControlValue(form.reason, " Investigate failures "),
      )
      await act(async () => form.button.click())
      await waitFor(() =>
        expect(
          form.dialog.querySelector('[role="alert"]')?.textContent,
        ).toContain("response lost"),
      )
      await act(async () => form.button.click())
      await waitFor(() =>
        expect(host.textContent).toContain("awaiting MSP peer approval"),
      )
      expect(attempts).toHaveLength(2)
      expect(attempts[0]!.idempotencyKey).toBeTruthy()
      expect(attempts[1]).toMatchObject({
        tenantId: TENANT_A,
        verifiedWorkItemId: "INC-123",
        justification: "Investigate failures",
        durationSeconds: 900,
        idempotencyKey: attempts[0]!.idempotencyKey,
      })
      expect(header.value).toBe("ALL")
      const next = await open(TENANT_B)
      expect(next.dialog.textContent).toContain("Beta Energy")
    } finally {
      await mounted.unmount()
    }
  })

  it("W06 & W08: enforces aggregate guard + dirty switch prompt, exact EDGE_MTLS/CONTROL_PLANE enum, blank optional inbound & hub HMAC refs, and tenant-scoped OpenBao validation", async () => {
    const registrationKeys: string[] = []
    const subscriptionKeys: string[] = []
    const registeredConnectors: Array<{
      tenantId: string
      executionPlane: string
      inboundHmacRef: string
      secretRefUri: string
    }> = []
    const registeredSubs: Array<{
      tenantId: string
      hmacSecretRefUri: string
    }> = []
    const listedTenants: Array<string> = []

    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => ({ tenants: FIXTURE_TENANTS }),
      })
      service(ConnectorService, {
        listConnectorBindings: (req) => {
          listedTenants.push(req.tenantId)
          return { bindings: [] }
        },
        registerConnectorBinding: (req) => {
          registrationKeys.push(req.idempotencyKey)
          registeredConnectors.push({
            tenantId: req.tenantId,
            executionPlane: req.executionPlane,
            inboundHmacRef: req.inboundHmacRef,
            secretRefUri: req.secretRefUri,
          })
          return {
            binding: {
              id: "conn-1",
              tenantId: req.tenantId,
              connectorType: req.connectorType,
              name: req.name,
              executionPlane: req.executionPlane,
              edgeZone: req.edgeZone,
              secretRefUri: req.secretRefUri,
              inboundHmacRef: req.inboundHmacRef,
              configPayloadJson: req.configPayloadJson,
              enabled: true,
              version: 1n,
            },
          }
        },
      })
      service(EventHubService, {
        listHubSubscriptions: () => ({ subscriptions: [] }),
        listWebhookDeliveries: () => ({ deliveries: [] }),
        registerHubSubscription: (req) => {
          subscriptionKeys.push(req.idempotencyKey)
          registeredSubs.push({
            tenantId: req.tenantId,
            hmacSecretRefUri: req.hmacSecretRefUri,
          })
          return {
            subscription: {
              id: "sub-1",
              tenantId: req.tenantId,
              tmfApiCode: req.tmfApiCode,
              callbackUrl: req.callbackUrl,
              queryFilter: req.queryFilter,
              active: true,
            },
          }
        },
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))

    const mounted = await mountAppAt("/integrations")
    const { host } = mounted

    // W06: Aggregate mode MUST NOT query tenants[0] and MUST disable Register Connector Binding
    await waitFor(() => {
      expect(host.textContent).toContain("Aggregate Read-Only")
    })
    expect(listedTenants).toEqual([])
    const registerBtnInitial = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.includes("Register Connector Binding"),
    ) as HTMLButtonElement | undefined
    expect(registerBtnInitial?.disabled).toBe(true)

    // W08: Execution plane enum options are strictly EDGE_MTLS and CONTROL_PLANE (never CLOUD_DIRECT)
    const planeSelect = findLabeledControl<HTMLSelectElement>(
      host,
      "Execution Plane",
      "select",
    )
    expect(Array.from(planeSelect.options).map((o) => o.value)).toEqual([
      "EDGE_MTLS",
      "CONTROL_PLANE",
    ])

    // W08: Inbound HMAC ref defaults to blank "" and is editable
    const inboundHmacInput = () => findLabeledControl<HTMLInputElement>(
      host,
      "Inbound Webhook HMAC Secret Reference",
      "input",
    )
    expect(inboundHmacInput().value).toBe("")

    // Select Target Tenant A explicitly
    await selectTargetTenant(host, TENANT_A)
    await waitFor(() => {
      expect(listedTenants).toContain(TENANT_A)
    })

    // Submit default Kubernetes preset -> sends EDGE_MTLS with blank inboundHmacRef
    const connForm = () => inboundHmacInput().closest("form")!
    const submitConnector = () =>
      act(async () => {
        connForm().dispatchEvent(
          new Event("submit", { bubbles: true, cancelable: true }),
        )
      })
    const zone = findLabeledControl<HTMLInputElement>(
      host,
      "SPIFFE Edge Zone",
      "input",
    )
    const scope = () =>
      findLabeledControl<HTMLTextAreaElement>(
        host,
        "Discovery & Remediation Scope",
        "textarea",
      )
    expect(zone.value).toBe("")
    expect(scope().value).not.toContain("fjord")
    expect(scope().getAttribute("aria-invalid")).toBe("false")
    await submitConnector()
    expect(registeredConnectors).toHaveLength(0)
    expect(host.textContent).toContain("SPIFFE Edge Zone is required")
    await act(async () => {
      setControlValue(zone, "edge-test")
      setControlValue(
        scope(),
        JSON.stringify({
          cluster_name: "eu",
          namespaces: ["NOT VALID"],
          auth_mode: "in_cluster_service_account",
        }),
      )
    })
    await submitConnector()
    expect(registeredConnectors).toHaveLength(0)
    expect(host.textContent).toContain("valid Kubernetes namespace")
    await act(async () =>
      setControlValue(
        scope(),
        JSON.stringify({
          cluster_name: "eu",
          namespaces: ["team"],
          auth_mode: "in_cluster_service_account",
        }),
      ),
    )
    await act(async () => {
      connForm().dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true }),
      )
    })
    await waitFor(() => {
      expect(registeredConnectors.length).toBe(1)
    })
    expect(registeredConnectors[0]).toEqual({
      tenantId: TENANT_A,
      executionPlane: "EDGE_MTLS",
      inboundHmacRef: "",
      secretRefUri: "",
    })

    // Non-tenant-qualified inbound HMAC ref is rejected client-side
    await act(async () => {
      setControlValue(
        inboundHmacInput(),
        "openbao://transit/hmac/default-connector",
      )
    })
    await waitFor(() => {
      expect(host.textContent).toContain(
        `openbao://tenants/${TENANT_A}/`,
      )
    })
    const regBtnInvalid = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.includes("Register Connector Binding"),
    ) as HTMLButtonElement | undefined
    expect(regBtnInvalid?.disabled).toBe(false)
    await submitConnector()
    expect(inboundHmacInput().getAttribute("aria-invalid")).toBe("true")
    expect(registeredConnectors).toHaveLength(1)

    // W06: Switching target tenant while form is dirty prompts confirmation dialog!
    const targetTenantSelect = findLabeledControl<HTMLSelectElement>(
      host,
      "Target Tenant",
      "select",
    )
    await act(async () => {
      setControlValue(targetTenantSelect, TENANT_B)
    })
    await waitFor(() => {
      expect(host.textContent).toContain("Discard Unsaved Integration Drafts?")
    })
    const discardBtn = Array.from(host.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Discard Drafts & Switch"),
    )
    await act(async () => {
      discardBtn?.click()
    })
    await waitFor(() => {
      expect(findLabeledControl<HTMLSelectElement>(host, "Target Tenant", "select").value).toBe(TENANT_B)
      expect(inboundHmacInput().value).toBe("")
    })

    // Control plane preset on Tenant B submits CONTROL_PLANE with tenant-scoped secret
    const cpPresetBtn = Array.from(host.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Control Plane Preset"),
    )
    await act(async () => {
      cpPresetBtn?.click()
    })
    const secret = findLabeledControl<HTMLInputElement>(
      host,
      "Secret Reference URI",
      "input",
    )
    expect(secret.value).toBe("")
    await act(async () => {
      setControlValue(secret, "openbao://tenants/" + TENANT_B + "/prom-api")
      setControlValue(
        scope(),
        JSON.stringify({ endpoint_url: "https://metrics.example.com" }),
      )
    })
    await act(async () => {
      connForm().dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true }),
      )
    })
    await waitFor(() => {
      expect(registeredConnectors.length).toBe(2)
    })
    expect(registeredConnectors[1]?.executionPlane).toBe("CONTROL_PLANE")
    expect(registeredConnectors[1]?.tenantId).toBe(TENANT_B)
    expect(registeredConnectors[1]?.secretRefUri).toBe(
      `openbao://tenants/${TENANT_B}/prom-api`,
    )

    const loadOrders = async (label: string) => act(async () => {
      Array.from(host.querySelectorAll("button")).find((b) =>
        b.textContent?.trim() === label,
      )!.click()
    })
    await loadOrders("Namespace orders")
    expect(JSON.parse(scope().value).catalog_keys).toEqual(["k8s.namespace.provision"])
    expect(scope().validationMessage).toContain("api_server_url")
    await loadOrders("Webhook orders")
    expect(scope().validationMessage).toContain("catalog_keys")
    await act(async () => {
      setControlValue(scope(), JSON.stringify({
        catalog_keys: ["iam.zitadel.jit-group"],
        endpoint_url: "https://orders.example.test/roles",
      }))
    })
    expect(scope().checkValidity()).toBe(true)

    // W08: Webhook Hub Subscription defaults HMAC secret ref to "" (valid SQL NULL)
    const webhooksTab = Array.from(host.querySelectorAll('[role="tab"]')).find(
      (el) => el.textContent?.includes("Webhooks"),
    ) as HTMLButtonElement | undefined
    await act(async () => {
      webhooksTab?.click()
    })
    const hubSecretInput = findLabeledControl<HTMLInputElement>(
      host,
      "HMAC Signing Secret Reference",
      "input",
    )
    expect(hubSecretInput.value).toBe("")
    const callback = findLabeledControl<HTMLInputElement>(
      host,
      "HTTPS Callback URL",
      "input",
    )
    const filter = findLabeledControl<HTMLInputElement>(
      host,
      "Event data contains",
      "input",
    )
    expect(callback.value).toBe("")
    expect(filter.value).toBe("")
    for (const invalid of [
      "",
      "http://metrics.example.com",
      "https://user@events.example.com",
    ]) {
      await act(async () => setControlValue(callback, invalid))
      await act(async () => {
        callback.form!.dispatchEvent(
          new Event("submit", { bubbles: true, cancelable: true }),
        )
      })
      expect(callback.getAttribute("aria-invalid")).toBe("true")
      expect(registeredSubs).toHaveLength(0)
    }
    await act(async () =>
      setControlValue(callback, "https://events.example.com/hook"),
    )
    await act(async () => {
      hubSecretInput
        .closest("form")
        ?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    await waitFor(() => {
      expect(registeredSubs.length).toBe(1)
    })
    expect(registeredSubs[0]).toEqual({
      tenantId: TENANT_B,
      hmacSecretRefUri: "",
    })

    expect([...registrationKeys, ...subscriptionKeys].every(Boolean)).toBe(true)
    expect(new Set([...registrationKeys, ...subscriptionKeys]).size).toBe(3)
    await mounted.unmount()
  })

  it("loads and replays only the chosen tenant subscription, retaining the request key after a lost reply", async () => {
    const reads: string[] = []
    const replays: { subscriptionId: string; tenantId: string; key: string }[] =
      []
    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => ({ tenants: FIXTURE_TENANTS }),
      })
      service(ConnectorService, {
        listConnectorBindings: () => ({ bindings: [] }),
      })
      service(EventHubService, {
        listHubSubscriptions: (req) => ({
          subscriptions: ["first", "second"].map((id) => ({
            id,
            tenantId: req.tenantId,
            tmfApiCode: "TMF621",
            callbackUrl: "https://events.example.com/" + id + "?token=private",
            active: true,
          })),
        }),
        listWebhookDeliveries: (req) => {
          reads.push(req.subscriptionId)
          return {
            deliveries: [
              {
                id: 1n,
                subscriptionId: req.subscriptionId,
                status: "dead_letter",
                lastHttpStatus: 503,
                attemptCount: 3,
              },
            ],
          }
        },
        replayDeadLetterDeliveries: (req) => {
          replays.push({
            subscriptionId: req.subscriptionId,
            tenantId: req.tenantId,
            key: req.idempotencyKey,
          })
          if (replays.length === 1)
            throw new ConnectError("reply lost", Code.Unavailable)
          return { requeuedCount: 1 }
        },
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))
    const mounted = await mountAppAt("/integrations")
    const host = mounted.host
    const button = (name: string) =>
      Array.from(host.querySelectorAll("button")).find(
        (b) => b.textContent?.trim() === name,
      )!
    await selectTargetTenant(host, TENANT_A)
    await act(async () => {
      Array.from(host.querySelectorAll('[role="tab"]'))
        .find((el) => el.textContent?.includes("Webhooks"))
        ?.dispatchEvent(new MouseEvent("click", { bubbles: true }))
    })
    const selection = () =>
      findLabeledControl<HTMLSelectElement>(host, "Subscription", "select")
    await waitFor(() => expect(selection().options).toHaveLength(3))
    expect(reads).toEqual([])
    expect(host.textContent).not.toContain("token=private")
    await act(async () => setControlValue(selection(), "second"))
    await waitFor(() => expect(host.textContent).toContain("HTTP 503"))
    await act(async () => button("Replay Dead Letters").click())
    expect(replays).toHaveLength(0)
    expect(button("Confirm replay").closest("dialog")?.textContent).toContain(
      "events.example.com/second",
    )
    await act(async () => button("Confirm replay").click())
    await waitFor(() => expect(host.textContent).toContain("reply lost"))
    await act(async () => button("Confirm replay").click())
    await waitFor(() =>
      expect(host.textContent).toContain("Requeued 1 delivery."),
    )
    expect(replays).toHaveLength(2)
    expect(replays[0]).toEqual(replays[1])
    expect(replays[0]).toMatchObject({
      tenantId: TENANT_A,
      subscriptionId: "second",
    })
    expect(replays[0]?.key).toBeTruthy()
    expect(new Set(reads)).toEqual(new Set(["second"]))
    await mounted.unmount()
  })

  it("keeps tenant-owned revisions and incident drafts inside a single tenant", async () => {
    const writes: string[] = []
    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => ({ tenants: FIXTURE_TENANTS }),
      })
      service(OperationsService, {
        listEscalationPolicies: req => ({
          policies: [{ tenantId: req.tenantId, id: "operations", name: "Operations", version: 1n }],
        }),
        triggerIncidentPage: req => { writes.push(req.tenantId); return {} },
      })
      service(CatalogService, {
        listBlueprints: () => ({
          blueprints: [{ id: "a-only", key: "scope.private", ownerTenantId: TENANT_A, majorVersion: 2, minorVersion: 4, title: "A confidential service", jsonSchema: '{"type":"object"}' }],
        }),
        applyBlueprint: req => { writes.push(req.ownerTenantId); return {} },
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))
    const mounted = await mountAppAt("/on-call")
    const { host } = mounted
    const field = (label: string) => findLabeledControl<HTMLInputElement>(host, label, "input")
    const select = (label: string) => findLabeledControl<HTMLSelectElement>(host, label, "select")
    const header = () => host.querySelector("header")!
    const changeHeader = async (tenant: string) => act(async () => {
      setControlValue(findLabeledControl<HTMLSelectElement>(header(), "Tenant", "select"), tenant)
    })
    const choose = async (label: string) => {
      const button = Array.from(host.querySelectorAll<HTMLButtonElement>("dialog[open] button")).find(b => b.textContent?.includes(label))
      expect(button).toBeDefined()
      await act(async () => { button!.click() })
    }
    await selectTargetTenant(host, TENANT_A)
    await waitFor(() => expect(select("Escalation Policy").options.length).toBe(2))
    await act(async () => {
      setControlValue(field("Incident Page Summary"), "Tenant A outage")
      setControlValue(select("Escalation Policy"), "operations")
    })
    await changeHeader(TENANT_B)
    await choose("Keep Editing")
    expect(select("Target Tenant").value).toBe(TENANT_A)
    expect(field("Incident Page Summary").value).toBe("Tenant A outage")
    await selectTargetTenant(host, TENANT_B)
    await choose("Discard Drafts")
    expect(select("Target Tenant").value).toBe(TENANT_B)
    expect(field("Incident Page Summary").value).toBe("")
    expect(select("Escalation Policy").value).toBe("")
    await act(async () => { setControlValue(field("Incident Page Summary"), "Tenant B outage") })
    await changeHeader(TENANT_A)
    await choose("Discard Drafts")
    expect(field("Incident Page Summary").value).toBe("")
    expect(select("Escalation Policy").value).toBe("")
    expect(field("Incident Page Summary").closest("form")?.querySelector<HTMLButtonElement>('[type="submit"]')?.disabled).toBe(true)

    await act(async () => { await mounted.router.navigate({ to: "/blueprints-sla" }) })
    const globalTenant = () => findLabeledControl<HTMLSelectElement>(header(), "Tenant", "select")
    await waitFor(() => expect(globalTenant().value).toBe(TENANT_A))
    expect(host.querySelector('[aria-label="Target tenant scope"]')).toBeNull()
    const revision = await waitFor(() => {
      const option = Array.from(select("Load stored revision").options)
        .find(o => o.textContent?.includes("scope.private"))
      expect(option).toBeDefined()
      return option!.value
    })
    await act(async () => { setControlValue(select("Load stored revision"), revision) })
    expect(field("Blueprint title").value).toBe("A confidential service")
    expect(select("Owner scope").value).toBe("tenant")
    await changeHeader(TENANT_B)
    await choose("Discard Drafts")
    expect(globalTenant().value).toBe(TENANT_B)
    expect(field("Blueprint key").value).toBe("")
    expect(field("Blueprint title").value).toBe("")
    expect(field("Minor version").value).toBe("0")
    expect(select("Load stored revision").value).toBe("")
    expect(host.textContent).not.toContain("scope.private")
    await act(async () => {
      field("Blueprint key").closest("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    expect(writes).toEqual([])
    await mounted.unmount()
  })

  it("keeps raw revisions, previews and versioned override drafts separate", async () => {
    const raw = {
      id: "rev-1",
      ownerTenantId: "",
      key: "portal.report",
      title: "Report",
      majorVersion: 1,
      minorVersion: 2,
      kind: BlueprintKind.CATALOG_SPEC,
      status: BlueprintStatus.PUBLISHED,
      fulfillmentWorkflowName: "recordInventoryWorkflow",
      jsonSchema:
        '{"type":"object","properties":{"size":{"type":"integer","maximum":9}}}',
      maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
    }
    const second = { ...raw, id: "rev-2", majorVersion: 2, minorVersion: 0 }
    const override = {
      id: "override-a",
      tenantId: TENANT_A,
      blueprintKey: raw.key,
      compatibleMajorVersion: 1,
      overrideVersion: 4,
      enabled: true,
      schemaSubtypePatchJson: '{"properties":{"size":{"maximum":4}}}',
      celGuardExtensions: {
        teamRoutingExpr: '"reporting"',
        uiVisibilityExpr: "false",
        transitionGuardExpr: "true",
        priorityCalcExpr: "2",
      },
      autonomyCap: AutonomyTier.AUTONOMY_TIER_0_OBSERVE,
    }
    const writes: ApplyTenantBlueprintOverrideRequest[] = []
    const deletes: DeleteTenantBlueprintOverrideRequest[] = []
    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => ({ tenants: FIXTURE_TENANTS }),
      })
      service(CatalogService, {
        listBlueprints: () => ({ blueprints: [raw, second] }),
        resolveEffectiveCatalog: () => ({
          effectiveCatalogSpecs: [
            {
              ...raw,
              jsonSchema: raw.jsonSchema.replace("9", "4"),
              maxAutonomyTier: override.autonomyCap,
            },
            second,
          ],
        }),
        listTenantBlueprintOverrides: () => ({
          overrides: deletes.length ? [] : [override],
        }),
        applyTenantBlueprintOverride: (req) => {
          writes.push(req)
          override.overrideVersion++
          override.enabled = req.enabled
          return { override }
        },
        deleteTenantBlueprintOverride: (req) => {
          deletes.push(req)
          return {}
        },
        listBusinessCalendars: () => ({}),
        listSlaPolicies: () => ({}),
        listMaintenanceWindows: () => ({}),
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))
    const { host, queryClient, unmount } = await mountAppAt("/blueprints-sla")
    const select = (label: string) =>
      findLabeledControl<HTMLSelectElement>(host, label, "select")
    const field = (label: string) =>
      findLabeledControl<HTMLInputElement>(host, label, "input")
    const area = (label: string) =>
      findLabeledControl<HTMLTextAreaElement>(host, label, "textarea")
    const button = (label: string, root: Element = host) =>
      Array.from(root.querySelectorAll("button")).find(
        (b) => b.textContent?.trim() === label,
      )!
    const change = (
      el: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement,
      value: string,
    ) =>
      act(async () => {
        setControlValue(el, value)
      })
    const click = (el: HTMLButtonElement) =>
      act(async () => {
        el.click()
      })
    await selectTargetTenant(host, TENANT_A)
    await waitFor(() =>
      expect(area("Schema patch").value).toBe(override.schemaSubtypePatchJson),
    )
    await change(field("Blueprint title"), "An unsaved local title")
    await change(field("Blueprint key"), raw.key)
    expect(field("Blueprint title").value).toBe("An unsaved local title")
    await click(button("Use stored portal.report v1.2"))
    expect(host.textContent).toContain("Discard blueprint draft?")
    await click(button("Discard draft"))
    const schema = area("JSON schema")
    expect(schema.value).toBe(raw.jsonSchema)
    const layout = area("Form layout JSON")
    const disclosure = layout.closest("details")!
    await change(layout, '{"sections":[{"title":"Report","fields":["unknown"]}]}')
    expect(disclosure.open).toBe(false)
    expect(layout.getAttribute("aria-invalid")).toBe("false")
    await click(button("Publish blueprint"))
    expect(disclosure.open).toBe(true)
    expect(layout.getAttribute("aria-invalid")).toBe("true")
    expect(linkedDescriptions(layout).at(-1)).toContain('unknown field "unknown"')
    await change(layout, '{"sections":[{"title":"Report","fields":["size"]}]}')
    expect(layout.getAttribute("aria-invalid")).toBe("false")
    await change(schema, '{"required":["count"]}')
    await click(button("Publish blueprint"))
    expect(linkedDescriptions(schema).at(-1)).toContain('required field "count"')
    await change(schema, raw.jsonSchema)
    expect(schema.getAttribute("aria-invalid")).toBe("false")
    const patch = area("Schema patch")
    await change(patch, '{"properties":{"size":{"maximum":20}}}')
    await click(button("Save override"))
    expect(linkedDescriptions(patch).at(-1)).toContain("cannot widen")
    expect(writes).toEqual([])
    await change(patch, override.schemaSubtypePatchJson)
    expect(patch.getAttribute("aria-invalid")).toBe("false")
    expect(select("Maximum autonomy").value).toBe(String(raw.maxAutonomyTier))
    expect(select("Autonomy cap").value).toBe(String(override.autonomyCap))
    await change(select("Override status"), "off")
    await change(select("Published blueprint"), second.id)
    expect(button("Save override").disabled).toBe(true)
    await change(select("Published blueprint"), raw.id)
    override.overrideVersion++
    await act(async () => {
      await queryClient.invalidateQueries({ queryKey: ["studio-overrides"] })
    })
    await waitFor(() =>
      expect(host.textContent).toContain("This override changed"),
    )
    expect(button("Save override").disabled).toBe(true)
    expect(select("Override status").value).toBe("off")
    expect(writes).toEqual([])
    await click(button("Discard changes"))
    await click(button("Discard draft"))
    expect(select("Override status").value).toBe("on")
    await change(select("Override status"), "off")
    await click(button("Save override"))
    await waitFor(() =>
      expect(host.textContent).toContain("Saved the portal.report v1 override"),
    )
    expect(writes).toHaveLength(1)
    expect(writes[0]).toMatchObject({
      tenantId: TENANT_A,
      blueprintKey: raw.key,
      compatibleMajorVersion: 1,
      enabled: false,
      expectedOverrideVersion: 5,
      expectedOverrideId: override.id,
      autonomyCap: override.autonomyCap,
      celGuardExtensions: override.celGuardExtensions,
      schemaSubtypePatchJson: override.schemaSubtypePatchJson,
    })
    expect(writes[0]?.idempotencyKey).toBeTruthy()
    await click(button("Remove override"))
    expect(deletes).toEqual([])
    await click(button("Remove override", host.querySelector("dialog[open]")!))
    await waitFor(() =>
      expect(host.textContent).toContain("Removed the portal.report v1 override"),
    )
    expect(deletes[0]).toMatchObject({
      expectedOverrideId: override.id,
      expectedOverrideVersion: 6,
      tenantId: TENANT_A,
      blueprintKey: raw.key,
    })
    expect(deletes[0]?.idempotencyKey).toBeTruthy()
    expect(area("Schema patch").value).toBe("{}")
    await unmount()
  })

  it("keeps a stale policy draft visible and reloads the latest version only after cancellation", async () => {
    let version = 3n
    const writes: bigint[] = []
    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => ({ tenants: FIXTURE_TENANTS }),
      })
      service(CatalogService, {
        listBlueprints: () => ({ blueprints: [] }),
        resolveEffectiveCatalog: () => ({ effectiveCatalogSpecs: [] }),
        listTenantBlueprintOverrides: () => ({ overrides: [] }),
        listBusinessCalendars: () => ({ calendars: [] }),
        listMaintenanceWindows: () => ({ windows: [] }),
        listSlaPolicies: () => ({
          slaPolicies: [
            {
              id: "policy",
              tenantId: TENANT_A,
              version,
              tierCode: "silver",
              name: "Coverage " + version,
              targetRules: [{ priority: 1, responseTargetSecs: 61 }],
              pauseOnStates: ["awaiting_review"],
              breachRoutingSpecJson: '{"team":"support"}',
            },
          ],
        }),
        upsertSlaPolicy: (req) => {
          expect(req.idempotencyKey).toBeTruthy()
          expect(req.slaPolicyId).toBe("policy")
          expect(req.targetRules[0]?.responseTargetSecs).toBe(61)
          expect(req.pauseOnStates).toEqual(["awaiting_review"])
          expect(req.breachRoutingSpecJson).toBe('{"team":"support"}')
          writes.push(req.expectedVersion!)
          version++
          return { slaPolicy: { id: "policy", tenantId: TENANT_A, version } }
        },
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))
    const { host } = await mountAppAt("/blueprints-sla")
    await selectTargetTenant(host, TENANT_A)
    const tab = Array.from(
      host.querySelectorAll<HTMLButtonElement>('[role="tab"]'),
    ).find((el) => el.textContent?.includes("SLA Policies"))!
    await act(async () => {
      tab.click()
    })
    const action = (name: string) => {
      const button = Array.from(host.querySelectorAll("button")).find(
        (el) =>
          !el.closest("[hidden]") &&
          (el.getAttribute("aria-label") ?? el.textContent?.trim()) === name,
      )
      expect(button, name).toBeDefined()
      return button!
    }
    const name = () =>
      findLabeledControl<HTMLInputElement>(host, "Policy Name", "input")
    const edit = await waitFor(() => action("Edit Coverage 3"))
    await act(async () => {
      edit.click()
    })
    await act(async () => {
      setControlValue(name(), "My draft")
    })
    version++
    await act(async () => {
      action("Refresh").click()
    })
    await waitFor(() =>
      expect(host.textContent).toContain("This record changed"),
    )
    expect(name().value).toBe("My draft")
    expect(action("Save SLA Policy").disabled).toBe(true)
    expect(writes).toEqual([])
    await act(async () => {
      action("Cancel edit").click()
    })
    const next = action("Edit Coverage 4")
    expect(document.activeElement).toBe(next)
    await act(async () => {
      next.click()
    })
    expect(name().value).toBe("Coverage 4")
    await act(async () => {
      action("Save SLA Policy").click()
    })
    await waitFor(() => expect(writes).toEqual([4n]))
    await waitFor(() => action("Edit Coverage 5"))
  })

  it("W09 & W30: submits typed weekly calendar windows, explicit SLA calendar + 4 SQL tiers, SQL maintenance kinds + timestamps, and loads exact v2.4 blueprint revision on GitOps unlock", async () => {
    const appliedBlueprints: Array<{
      ownerTenantId: string
      key: string
      majorVersion: number
      minorVersion: number
      uiFormLayoutJson: string
      teamRoutingExpr: string
      releaseGitopsLocks: Record<string,string>
    }> = []
    const savedCalendars: Array<{ weeklyWindowsJson: string }> = []
    const savedSlas: Array<{ calendarId: string; tierCode: string }> = []
    const savedMaint: Array<{
      tenantWide:boolean
      windowKind: MaintenanceWindowKind
      hasStartsAt: boolean
      hasEndsAt: boolean
    }> = []

    const v24Blueprint: Blueprint = {
      $typeName: "openmsp.v1.Blueprint",
      orderUnavailableReason: "",
      id: "bp-v24",
      providerId: DEMO_IDS.providerNordicCloud,
      ownerTenantId: "",
      key: "payments.ledger.provision",
      majorVersion: 2,
      minorVersion: 4,
      kind: BlueprintKind.CATALOG_SPEC,
      status: BlueprintStatus.PUBLISHED,
      title: "Payments Ledger v2.4",
      description: "",
      jsonSchema: '{"type":"object","properties":{"shard_count":{"type":"integer"}}}',
      uiFormLayoutJson: '{"sections":[{"title":"Ledger Shards","fields":["shard_count"]}]}',
      celRules: {
        $typeName: "openmsp.v1.BlueprintCelRules",
        uiVisibilityExpr: "true",
        priorityCalcExpr: "1",
        teamRoutingExpr: '"payments-sre"',
        transitionGuardExpr: "",
      },
      fulfillmentWorkflowName: "provisionWebhookWorkflow",
      maxAutonomyTier: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
      gitopsSourceRef: "git://ops/payments-ledger.ts",
      gitopsManaged: true,
      gitopsManifestSha256: "abcdef1234567890abcdef1234567890",
    }

    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => ({ tenants: FIXTURE_TENANTS }),
      })
      service(CatalogService, {
        listBlueprints: () => ({ blueprints: [v24Blueprint] }),
        resolveEffectiveCatalog: () => ({
          effectiveCatalogSpecs: [v24Blueprint],
        }),
        listTenantBlueprintOverrides: () => ({ overrides: [] }),
        applyBlueprint: (req) => {
          expect(req.description).toBe("")
          expect(req.fulfillmentWorkflowName).toBe("provisionWebhookWorkflow")
          expect(req.gitopsSourceRef).toBe(v24Blueprint.gitopsSourceRef)
          expect(req.jsonSchema).toBe(v24Blueprint.jsonSchema)
          expect(req.celRules?.uiVisibilityExpr).toBe("true")
          expect(req.idempotencyKey).toBeTruthy()
          expect(req.celRules?.transitionGuardExpr).toBe("")
          appliedBlueprints.push({
            ownerTenantId: req.ownerTenantId,
            key: req.key,
            majorVersion: req.majorVersion,
            minorVersion: req.minorVersion,
            uiFormLayoutJson: req.uiFormLayoutJson,
            teamRoutingExpr: req.celRules?.teamRoutingExpr ?? "",
            releaseGitopsLocks: req.releaseGitopsLocks,
          })
          return {
            blueprint: {
              ...v24Blueprint,
              majorVersion: req.majorVersion,
              minorVersion: req.minorVersion,
              gitopsManaged: Object.keys(req.releaseGitopsLocks).length===0,
            },
          }
        },
        listBusinessCalendars: () => ({
          calendars: [
            {
              id: "cal-oslo-1",
              version: 1n,
              tenantId: TENANT_A,
              name: "Oslo Standard",
              ianaTimezone: "Europe/Oslo",
              weeklyWindowsJson:
                '[{"days":[1,2,3,4,5],"start":"08:00","end":"17:00"}]',
              holidayIsoDates: [],
            },
          ],
        }),
        upsertBusinessCalendar: (req) => {
          savedCalendars.push({ weeklyWindowsJson: req.weeklyWindowsJson })
          return {
            calendar: {
              id: "cal-new",
              tenantId: req.tenantId,
              name: req.name,
              ianaTimezone: req.ianaTimezone,
              weeklyWindowsJson: req.weeklyWindowsJson,
              holidayIsoDates: [...req.holidayIsoDates],
            },
          }
        },
        listSlaPolicies: () => ({ slaPolicies: [] }),
        upsertSlaPolicy: (req) => {
          savedSlas.push({
            calendarId: req.calendarId,
            tierCode: req.tierCode,
          })
          return {
            slaPolicy: {
              id: "sla-new",
              tenantId: req.tenantId,
              calendarId: req.calendarId,
              name: req.name,
              tierCode: req.tierCode,
              targetRules: [...req.targetRules],
              pauseOnStates: [...req.pauseOnStates],
              breachRoutingSpecJson: req.breachRoutingSpecJson,
              version: 1n,
            },
          }
        },
        listMaintenanceWindows: () => ({ windows: [] }),
        upsertMaintenanceWindow: (req) => {
          savedMaint.push({
            tenantWide: req.tenantWide,
            windowKind: req.windowKind,
            hasStartsAt: Boolean(req.startsAt),
            hasEndsAt: Boolean(req.endsAt),
          })
          return {
            maintenanceWindow: {
              id: "mw-new",
              tenantId: req.tenantId,
              title: req.title,
              windowKind: req.windowKind,
              affectedSidUris: [...req.affectedSidUris],
              startsAt: req.startsAt,
              endsAt: req.endsAt,
              version:1n,
              createdByPseudonymId: PERSONA_PRESETS[0]!.actorId,
            },
          }
        },
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))

    const mounted = await mountAppAt("/blueprints-sla")
    const { host } = mounted
    await selectTargetTenant(host, TENANT_A)

    // W30: Load exact v2.4 revision into editor, unlock GitOps lock via confirmation modal
    const editRevBtn = await waitFor(() => {
      const btn = host.querySelector(
        'button[aria-label*="payments.ledger.provision v2.4"]',
      ) as HTMLButtonElement | null
      expect(btn).not.toBeNull()
      return btn!
    })
    await act(async () => {
      editRevBtn.click()
    })

    const majorInput = findLabeledControl<HTMLInputElement>(
      host,
      "Major version",
      "input",
    )
    const minorInput = findLabeledControl<HTMLInputElement>(
      host,
      "Minor version",
      "input",
    )
    const teamRoutingInput = findLabeledControl<HTMLInputElement>(
      host,
      "Team routing expression",
      "input",
    )
    expect(majorInput.value).toBe("2")
    expect(minorInput.value).toBe("5")
    expect(teamRoutingInput.value).toBe('"payments-sre"')

    const workflow = findLabeledControl<HTMLSelectElement>(host, "Order fulfillment", "select")
    expect(workflow.value).toBe("provisionWebhookWorkflow")
    await act(async () => { setControlValue(workflow, "recordInventoryWorkflow") })
    expect(host.textContent).toContain("No infrastructure will be provisioned.")
    const findAction = (label: string) =>
      Array.from(host.querySelectorAll("button")).find(b=>b.textContent?.trim()===label)!
    expect(findAction("Publish blueprint").disabled).toBe(true)
    const release = findAction("Release GitOps lock on v2")
    await act(async () => { release.click() })
    await waitFor(() => {
      const dialog = Array.from(host.querySelectorAll("dialog")).find(d => d.textContent?.includes("Release GitOps lock?"))
      expect(dialog?.textContent).toContain("Release GitOps lock?")
      expect(dialog?.textContent).toContain("payments.ledger.provision")
      expect(dialog?.textContent).toContain("Provider-wide")
      expect(dialog?.textContent).toContain("v2.4")
    })
    expect(appliedBlueprints).toHaveLength(0)
    await act(async () => { findAction("Release v2 lock").click() })
    await waitFor(() => expect(appliedBlueprints).toHaveLength(1))
    expect(workflow.value).toBe("recordInventoryWorkflow")
    expect(minorInput.value).toBe("5")
    expect(appliedBlueprints[0]).toEqual({
      ownerTenantId: "",
      key: "payments.ledger.provision",
      majorVersion: 2,
      minorVersion: 4,
      uiFormLayoutJson:
        '{"sections":[{"title":"Ledger Shards","fields":["shard_count"]}]}',
      teamRoutingExpr: '"payments-sre"',
      releaseGitopsLocks: {[v24Blueprint.id]:v24Blueprint.gitopsManifestSha256},
    })

    // W09: Business Calendar submits array of typed weekly windows
    const calTab = Array.from(host.querySelectorAll('[role="tab"]')).find((el) =>
      el.textContent?.includes("Business Calendars"),
    ) as HTMLButtonElement
    await act(async () => {
      calTab.click()
    })
    await act(async () => {
      setControlValue(
        findLabeledControl<HTMLInputElement>(host, "Calendar Name", "input"),
        "Support hours",
      )
    })
    const saveCalBtn = Array.from(host.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Save Business Calendar"),
    )
    await act(async () => {
      saveCalBtn
        ?.closest("form")
        ?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    await waitFor(() => {
      expect(savedCalendars.length).toBe(1)
    })
    const parsedWindows = JSON.parse(
      savedCalendars[0]!.weeklyWindowsJson,
    ) as Array<{ days: Array<number>; start: string; end: string }>
    expect(Array.isArray(parsedWindows)).toBe(true)
    expect(parsedWindows[0]).toEqual({
      days: [1, 2, 3, 4, 5],
      start: "08:00",
      end: "17:00",
    })

    // W09: SLA Policy exposes explicit calendar picker (not auto calendars[0]) and 4 SQL tiers
    const slaTab = Array.from(host.querySelectorAll('[role="tab"]')).find((el) =>
      el.textContent?.includes("SLA Policies"),
    ) as HTMLButtonElement
    await act(async () => {
      slaTab.click()
    })
    const slaCalSelect = findLabeledControl<HTMLSelectElement>(
      host,
      "Business Calendar",
      "select",
    )
    expect(slaCalSelect.value).toBe("")
    const slaTierSelect = findLabeledControl<HTMLSelectElement>(
      host,
      "SLA Tier",
      "select",
    )
    expect(Array.from(slaTierSelect.options).map((o) => o.value)).toEqual([
      "platinum",
      "gold",
      "silver",
      "bronze",
    ])
    await act(async () => {
      setControlValue(
        findLabeledControl<HTMLInputElement>(host, "Policy Name", "input"),
        "Support agreement",
      )
      setControlValue(slaCalSelect, "cal-oslo-1")
      setControlValue(slaTierSelect, "platinum")
    })
    await act(async () => {
      slaTierSelect
        .closest("form")
        ?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    await waitFor(() => {
      expect(savedSlas.length).toBe(1)
    })
    expect(savedSlas[0]).toEqual({
      calendarId: "cal-oslo-1",
      tierCode: "platinum",
    })

    // W09: Maintenance Window exposes SQL-valid kinds + required startsAt/endsAt validation
    const maintTab = Array.from(host.querySelectorAll('[role="tab"]')).find(
      (el) => el.textContent?.includes("Maintenance Windows"),
    ) as HTMLButtonElement
    await act(async () => {
      maintTab.click()
    })
    const maintKindSelect = await waitFor(() =>
      findLabeledControl<HTMLSelectElement>(host, "Effect", "select"),
    )
    expect(
      Array.from(maintKindSelect.options).map((o) => Number(o.value)),
    ).toEqual([
      MaintenanceWindowKind.SUPPRESS_ALARMS,
      MaintenanceWindowKind.CHANGE_FREEZE,
    ])
    const startsInput = findLabeledControl<HTMLInputElement>(
      host,
      "Starts",
      "input",
    )
    const endsInput = findLabeledControl<HTMLInputElement>(
      host,
      "Ends",
      "input",
    )
    await act(async () => {
      setControlValue(
        findLabeledControl<HTMLInputElement>(host, "Window title", "input"),
        "Network upgrade",
      )
      setControlValue(
        findLabeledControl<HTMLInputElement>(host, "Affected SID URI", "input"),
        "sid:rfs:alpha:gateway",
      )
    })
    // Invalid range (endsAt <= startsAt) disables submit
    await act(async () => {
      setControlValue(startsInput, "2099-01-10T10:00")
      setControlValue(endsInput, "2099-01-10T09:00")
    })
    const schedMaintBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.includes("Schedule window"),
    ) as HTMLButtonElement
    expect(schedMaintBtn.disabled).toBe(true)

    await act(async () => {
      setControlValue(endsInput, "2099-01-10T12:00")
      setControlValue(
        maintKindSelect,
        String(MaintenanceWindowKind.CHANGE_FREEZE),
      )
    })
    expect(schedMaintBtn.disabled).toBe(false)
    await act(async () => {
      maintKindSelect
        .closest("form")
        ?.dispatchEvent(
          new Event("submit", { bubbles: true, cancelable: true }),
        )
    })
    await waitFor(() => {
      expect(savedMaint.length).toBe(1)
    })
    expect(savedMaint[0]).toEqual({
      tenantWide: false,
      windowKind: MaintenanceWindowKind.CHANGE_FREEZE,
      hasStartsAt: true,
      hasEndsAt: true,
    })

    await mounted.unmount()
  })

  it("W10, W19 & W23: fetches full KB article + pins expectedSourceVersion on promotion, debounces KB search, syncs route query params, and avoids keystroke blast-radius queries", async () => {
    const longFullBody = `${"A".repeat(650)}\nFINAL-STEP-99-VERIFY-PRIMARY-FAILOVER`
    const shortSnippet = longFullBody.slice(0, 600)
    const searchCalls: Array<string> = []
    let getEntryCalls = 0
    const promotedPayloads: Array<{
      sanitizedTitle: string
      sanitizedBodyMarkdown: string
      expectedSourceVersion?: bigint
    }> = []
    const blastCalls: Array<string> = []

    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => ({ tenants: FIXTURE_TENANTS }),
      })
      service(CatalogService, {
        searchKnowledgeEntries: (req) => {
          searchCalls.push(req.queryText)
          return {
            results: [
              {
                id: "kb-long-1",
                tenantId: req.tenantId,
                version: 7n,
                entryKind: "runbook",
                visibility: VisibilityTier.TENANT_INTERNAL,
                title: "Long Failover Runbook",
                snippetMd: shortSnippet,
                similarityScore: 0.96,
              },
            ],
          }
        },
        getKnowledgeEntry: (req) => {
          getEntryCalls += 1
          return {
            entry: {
              id: req.knowledgeEntryId,
              providerId: DEMO_IDS.providerNordicCloud,
              tenantId: req.tenantId,
              entryKind: "runbook",
              visibility: VisibilityTier.TENANT_INTERNAL,
              title: "Long Failover Runbook",
              bodyTokenizedMarkdown: longFullBody,
              version: 7n,
            },
            providerDraft: {
              title: "Failover [REDACTED_EMAIL]",
              bodyMarkdown: longFullBody,
            },
          }
        },
        promoteKnowledgeEntry: (req) => {
          promotedPayloads.push({
            sanitizedTitle: req.sanitizedTitle,
            sanitizedBodyMarkdown: req.sanitizedBodyMarkdown,
            expectedSourceVersion: req.expectedSourceVersion,
          })
          return {
            knowledgeEntryId: "kb-prov-1",
            version: 1n,
          }
        },
      })
      service(TopologyService, {
        listNodes: () => ({ nodes: [] }),
        listEntityAliases: () => ({ aliases: [] }),
        getBlastRadius: (req) => {
          blastCalls.push(req.targetSidUris[0] ?? "")
          return {
            subgraphNodes: [],
            subgraphEdges: [],
            authorizedImpactedServices: [],
          }
        },
        correlateRecentChanges: () => ({ changes: [] }),
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))

    const mounted = await mountAppAt("/knowledge?q=initial-search")
    const { host, router } = mounted
    await selectTargetTenant(host, TENANT_A)

    await waitFor(() => {
      expect(host.textContent).toContain("Long Failover Runbook")
    })
    expect(searchCalls).toEqual(["initial-search"])

    // W23: Typing rapid characters must NOT immediately fire per-keystroke searches
    const searchInput = findLabeledControl<HTMLInputElement>(
      host,
      "Search articles",
      "input",
    )
    await act(async () => {
      setControlValue(searchInput, "p")
      setControlValue(searchInput, "pg")
      setControlValue(searchInput, "pgb")
      setControlValue(searchInput, "pgbo")
      setControlValue(searchInput, "pgbouncer")
    })
    expect(searchCalls.length).toBe(1)

    // W19: Navigating with updated ?q param reactively syncs input & executes search
    await act(async () => {
      await router.navigate({
        to: "/knowledge",
        search: { q: "route-synced-term" },
      })
    })
    await waitFor(() => {
      expect(searchInput.value).toBe("route-synced-term")
      expect(searchCalls).toContain("route-synced-term")
    })

    const click = async (text: string) => {
      const button = await waitFor(() => {
        const match = Array.from(host.querySelectorAll("button")).find((b) =>
          b.textContent?.includes(text),
        )
        expect(match?.disabled).toBe(false)
        return match!
      })
      await act(async () => button.click())
    }
    await click("Long Failover Runbook")
    await waitFor(() => {
      expect(getEntryCalls).toBe(1)
      expect(host.querySelector("dialog[open]")?.textContent).toContain(
        "FINAL-STEP-99-VERIFY-PRIMARY-FAILOVER",
      )
    })
    await click("Review provider copy")
    expect(host.textContent).toContain("Version 7")
    const promoTitle = findLabeledControl<HTMLInputElement>(host, "Title", "input")
    expect(promoTitle.value).toBe("Failover [REDACTED_EMAIL]")
    await act(async () => setControlValue(promoTitle, "Reviewed failover procedure"))
    const promoTextarea = findLabeledControl<HTMLTextAreaElement>(
      host, "Article text (Markdown)", "textarea",
    )
    expect(promoTextarea.value).toBe(longFullBody)
    await click("Share with MSP")
    await waitFor(() => {
      expect(promotedPayloads).toEqual([{
        sanitizedBodyMarkdown: longFullBody,
        sanitizedTitle: "Reviewed failover procedure",
        expectedSourceVersion: 7n,
      }])
    })

    // W19 & W23 on /topology: typing partial URI prefixes triggers ZERO blast-radius RPCs until explicit submit
    await act(async () => {
      await router.navigate({
        to: "/topology",
        search: { uri: "sid:resource:k8s:deploy/alpha-api" },
      })
    })
    await waitFor(() => {
      expect(host.textContent).toContain("Blast Radius & Changes")
    })
    await selectTargetTenant(host, TENANT_A)
    await waitFor(() => {
      expect(blastCalls).toContain("sid:resource:k8s:deploy/alpha-api")
    })
    const countBeforeTyping = blastCalls.length
    const uriInput = findLabeledControl<HTMLInputElement>(
      host,
      "Origin SID Resource URI",
      "input",
    )
    await act(async () => {
      setControlValue(uriInput, "sid:res")
      setControlValue(uriInput, "sid:resource:k8s:deploy/check")
      setControlValue(uriInput, "sid:resource:k8s:deploy/checkout-v2")
    })
    // Still zero new calls on keystroke
    expect(blastCalls.length).toBe(countBeforeTyping)

    // Explicit form submit triggers query for the complete URI
    await act(async () => {
      uriInput
        .closest("form")
        ?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    await waitFor(() => {
      expect(blastCalls).toContain("sid:resource:k8s:deploy/checkout-v2")
    })

    // W19: Route ?uri change reactively updates topology target URI
    await act(async () => {
      await router.navigate({
        to: "/topology",
        search: { uri: "sid:resource:k8s:deploy/from-route-nav" },
      })
    })
    await waitFor(() => {
      expect(uriInput.value).toBe("sid:resource:k8s:deploy/from-route-nav")
      expect(blastCalls).toContain("sid:resource:k8s:deploy/from-route-nav")
    })

    await act(async () => {
      await router.navigate({ to: "/topology", search: { uri: undefined } })
    })
    await waitFor(() => {
      expect(uriInput.value).toBe("")
      expect(host.textContent).not.toContain("Results for")
      expect(host.textContent).not.toContain("No known impact")
    })

    await mounted.unmount()
  })

  it("W11, W17, W28, W29 & W31: GDPR confirm + truthful DEFERRED/EXECUTED announcements, audit seq >100 + stale proof/CSV discard, revision-keyed HMAC invalidation, autonomous vs total runs, UTC default & >50 statement pagination", {timeout: 20_000}, async () => {
    const erasureKeys: string[] = []
    const privacyLookups: string[] = []
    const reviewedVersions: bigint[] = []
    const subjectId = "c7604602-3540-4585-8351-20c171a6f194"
    let staleProfile = true
    let deferNextErasure = true
    let resolveDelayedProofA: ((value: unknown) => void) | null = null
    let failNextStatementVerify = false
    const issueKeys: string[] = []
    let currentStatementRev = 1n
    let currentStatementDigest = "digest-rev-1-aaa"
    const generatedReqs: Array<{
      billingPeriod: string
      allowNewRevision: boolean
    }> = []

    const makeStatement = (
      idx: number,
      rev: bigint,
      digest: string,
    ): TenantUsageStatement => {
      const year = 2022 + Math.floor(idx / 12)
      const month = String((idx % 12) + 1).padStart(2, "0")
      const billingPeriod = idx === 0 ? "2026-11" : `${year}-${month}`
      const start = new Date(billingPeriod + "-01T00:00:00Z")
      const end = new Date(start)
      end.setUTCMonth(end.getUTCMonth() + 1)
      return {
        $typeName: "openmsp.v1.TenantUsageStatement",
        id: `stmt-${idx}`,
        tenantId: TENANT_A,
        providerId: DEMO_IDS.providerNordicCloud,
        billingPeriod,
        periodStart: timestampFromDate(start),
        periodEnd: timestampFromDate(end),
        generatedAt: timestampFromDate(end),
        activeSubjectSeats: 12n,
        workItemsTotal: 20n,
        troubleTicketsCount: 10n,
        serviceOrdersCount: 8n,
        changesCount: 1n,
        problemsCount: 1n,
        p1P2IncidentsCount: 2n,
        slaEvaluatedCount: 18n,
        slaMetCount: 18n,
        slaBreachedCount: 0n,
        slaComplianceBasisPoints: 10000,
        slaBreachedMinutesTotal: 0n,
        agentExecutionsTotal: 17n,
        agentTier0Tier1Count: 15n,
        agentTier2Tier3AutonomousCount: 2n,
        llmPromptTokensTotal: 1000n,
        llmCompletionTokensTotal: 500n,
        discoveredSidResourcesCount: 44n,
        jcsStatementSha256: digest,
        openbaoTransitHmac: `vault:v1:hmac-${digest}`,
        statementRevision: rev,
        statementSchema: "openmsp.tmf635.usage_statement.v2",
      }
    }

    const usageTotals: boolean[] = []
    const statements51: Array<TenantUsageStatement> = Array.from(
      { length: 51 },
      (_, idx) => makeStatement(idx, 1n, `digest-${idx}`),
    )
    statements51[0] = makeStatement(0, currentStatementRev, currentStatementDigest)

    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => ({ tenants: FIXTURE_TENANTS }),
        listScimTokens: () => ({ tokens: [] }),
        listScimGroupRoleMappings: () => ({ mappings: [] }),
        batchResolveSubjects: (req) => {
          privacyLookups.push(req.lookupByEmail)
          return {
            subjects: [
              {
                subjectPseudonymId: subjectId,
                displayName: "Henrik Solberg",
                email: "henrik@alpha.example",
                isShredded: false,
                profileVersion: 2n,
              },
            ],
          }
        },
        eraseSubjectPii: (req) => {
          if (staleProfile) throw new ConnectError("Changed profile", Code.Aborted)
          reviewedVersions.push(req.expectedProfileVersion)
          erasureKeys.push(req.idempotencyKey)
          return {
            dekShredded: !deferNextErasure,
            deferredByNis2ForensicHold: deferNextErasure,
          }
        },
      })
      service(AuditService, {
        listAuditEntries: (req) => {
          if (req.tenantId === TENANT_A) {
            const headSeq = 10005n
            const start = req.descending ? headSeq : req.fromSeq
            const size = Math.min(req.page?.pageSize || 0, 1000)
            const entries = Array.from({length: size}, (_, i) => {
              const tenantSeq = start + (req.descending ? -1n : 1n) * BigInt(i)
              return { seal: { tenantId: TENANT_A, tenantSeq, action: "work_item.updated", entryHash: "hash-a-" + tenantSeq } }
            }).filter(entry => !req.toSeq || entry.seal.tenantSeq <= req.toSeq)
            return { headSeq, entries }
          }
          return {
            headSeq: 1n,
            entries: [
              {
                seal: {
                  tenantId: TENANT_B,
                  tenantSeq: 1n,
                  action: "work_item.created",
                  entryHash: "hash-b-1",
                },
              },
            ],
          }
        },
        listMerkleAnchors: () => ({ anchors: [] }),
        getMerkleProof: async (req) => {
          if (req.tenantId === TENANT_A) {
            await new Promise((resolve) => {
              resolveDelayedProofA = resolve
            })
            return {
              tenantSeq: req.tenantSeq,
              leafHashSha256: "leaf-tenant-a-stale",
              entryHashSha256: "hash-a-" + req.tenantSeq,
              anchor: { tenantId: TENANT_A, id: 1n, fromSeq: 9906n, toSeq: 10005n, merkleRootSha256: "root-a", wormObjectUri: "s3://archive/a" },
              proofPath: [],
              proofVerified: true,
              wormObjectVerified: true,
            }
          }
          return {
            tenantSeq: req.tenantSeq,
            leafHashSha256: "leaf-tenant-b",
            entryHashSha256: "hash-b-1",
            anchor: { tenantId: TENANT_B, id: 1n, fromSeq: 1n, toSeq: 1n, merkleRootSha256: "root-b", wormObjectUri: "s3://archive/b" },
            proofPath: [],
            proofVerified: true,
            wormObjectVerified: true,
          }
        },
      })
      service(CatalogService, {
        listTenantUsageStatements: (req) => {
          if (req.tenantId !== TENANT_A) {
            return { statements: [], page: { totalCount: 0n } }
          }
          const offset = Number(req.page?.pageToken || "0")
          const size = req.page?.pageSize || 50
          usageTotals.push(!!req.page?.includeTotalCount)
          const slice = statements51.slice(offset, offset + size)
          const nextPageToken =
            offset + size < statements51.length ? String(offset + size) : ""
          return {
            statements: slice,
            page: {
              nextPageToken,
              totalCount: req.page?.includeTotalCount ? BigInt(statements51.length) : 0n,
            },
          }
        },
        generateTenantUsageStatement: (req) => {
          issueKeys.push(req.idempotencyKey)
          if (issueKeys.length === 1)
            throw new ConnectError("Issuance reply lost", Code.Unavailable)
          generatedReqs.push({
            billingPeriod: req.billingPeriod,
            allowNewRevision: req.allowNewRevision,
          })
          currentStatementRev += 1n
          currentStatementDigest = `digest-rev-${String(currentStatementRev)}-zzz`
          const updated = makeStatement(
            0,
            currentStatementRev,
            currentStatementDigest,
          )
          statements51[0] = updated
          return { statement: updated }
        },
        verifyUsageStatementSignature: () => {
          if (failNextStatementVerify) {
            return {
              signatureValid: false,
              jcsDigestValid: false,
              computedJcsSha256: "mismatch",
              statement: statements51[0],
            }
          }
          return {
            signatureValid: true,
            jcsDigestValid: true,
            computedJcsSha256: statements51[0]!.jcsStatementSha256,
            statement: statements51[0],
          }
        },
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))

    const mounted = await mountAppAt("/governance-audit")
    const { host } = mounted
    await selectTargetTenant(host, TENANT_A)

    const proofs = () => Array.from(host.querySelectorAll<HTMLButtonElement>('button[aria-label^="Inspect Proof for sequence"]'))
    await waitFor(() => {
      expect(host.textContent).toContain("head #10005")
      expect(proofs()).toHaveLength(100)
    })
    expect(proofs()[0]?.getAttribute("aria-label")).toBe("Inspect Proof for sequence 9906")
    expect(proofs()[99]?.getAttribute("aria-label")).toBe("Inspect Proof for sequence 10005")
    const shift = async (label: string) => {
      const btn = Array.from(host.querySelectorAll("button")).find(b => b.textContent?.trim() === label)
      expect(btn?.disabled).toBe(false)
      await act(async () => { btn!.click() })
    }
    await shift("Previous 100")
    await waitFor(() => expect(proofs()[99]?.getAttribute("aria-label")).toBe("Inspect Proof for sequence 9905"))
    await shift("Next 100")
    await waitFor(() => expect(proofs()[0]?.getAttribute("aria-label")).toBe("Inspect Proof for sequence 9906"))
    const inspectBtn = proofs()[99]!
    await act(async () => {
      inspectBtn.click()
    })
    await waitFor(() => expect(resolveDelayedProofA).toBeTypeOf("function"))
    await selectTargetTenant(host, TENANT_B)
    await act(async () => {
      resolveDelayedProofA?.(undefined)
    })
    await waitFor(() => {
      expect(host.textContent).toContain("Scoped: Beta Energy ASA")
    })
    await waitFor(() => expect(proofs()[0]?.getAttribute("aria-label")).toBe("Inspect Proof for sequence 1"))
    expect(host.querySelector("dialog[open]")).toBeNull()
    expect(host.textContent).not.toContain("leaf-tenant-a-stale")

    // Switch back to Tenant A and check Metering (W28, W29, W31)
    await selectTargetTenant(host, TENANT_A)
    const meteringTab = Array.from(host.querySelectorAll('[role="tab"]')).find(
      (el) => el.textContent?.includes("Usage & SLA Metering (TMF635)"),
    ) as HTMLButtonElement
    await act(async () => {
      meteringTab.click()
    })
    await waitFor(() => {
      expect(host.textContent).toContain("2026-11")
      expect(host.textContent).toContain("Load Older Statements")
    })

    // W31: Billing period defaults to current UTC YYYY-MM
    const periodInput = findLabeledControl<HTMLInputElement>(
      host,
      "Billing Period (YYYY-MM UTC)",
      "input",
    )
    expect(periodInput.value).toBe(new Date().toISOString().slice(0, 7))

    // W29: Autonomous Agent Runs shows 2 (agentTier2Tier3AutonomousCount), Total Agent Runs shows 17!
    const metricLabels = Array.from(host.querySelectorAll("span"))
    const autoLabel = metricLabels.find(
      (el) => el.textContent?.trim() === "Autonomous Agent Runs",
    )
    const totalLabel = metricLabels.find(
      (el) => el.textContent?.trim() === "Total Agent Runs",
    )
    expect(autoLabel?.nextElementSibling?.textContent?.trim()).toBe("2")
    expect(totalLabel?.nextElementSibling?.textContent?.trim()).toBe("17")

    expect(host.textContent).toContain("Signed TMF635 Usage & SLA Statements (50 of 51)")
    // The last page replaces the trigger. Keyboard focus should move to the first new month.
    const loadOlderBtn = Array.from(host.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Load Older Statements"),
    )
    await act(async () => {
      loadOlderBtn?.focus()
      loadOlderBtn?.click()
    })
    await waitFor(() => {
      expect(host.textContent).toContain("Signed TMF635 Usage & SLA Statements (51)")
    })

    expect(usageTotals.slice(-2)).toEqual([true, false])
    expect(document.activeElement?.textContent).toContain(statements51[50]!.billingPeriod)

    // W28: Verify rev 1 -> HMAC Verified; regenerate existing period (confirm allowNewRevision: true) -> badge cleared!
    const verifyRev1Btn = host.querySelector(
      'button[aria-label="Verify HMAC for 2026-11 rev 1"]',
    ) as HTMLButtonElement
    await act(async () => {
      verifyRev1Btn.click()
    })
    await waitFor(() => {
      expect(
        host.querySelector('button[aria-label="HMAC Verified for 2026-11 rev 1"]'),
      ).not.toBeNull()
    })

    await act(async () => {
      setControlValue(periodInput, "2026-11")
    })
    await act(async () => {
      periodInput
        .closest("form")
        ?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    await waitFor(() => {
      expect(host.textContent).toContain("Create New Usage Statement Revision?")
    })
    const confirmNewRevBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Create New Revision",
    )
    await act(async () => {
      confirmNewRevBtn?.click()
    })
    await waitFor(() => {
      expect(
        confirmNewRevBtn?.closest("dialog")?.textContent,
      ).toContain("Issuance reply lost")
    })
    await act(async () => {
      confirmNewRevBtn?.click()
    })
    await waitFor(() => {
      expect(issueKeys[0]).toBeTruthy()
      expect(issueKeys).toEqual([issueKeys[0], issueKeys[0]])
      expect(generatedReqs.length).toBe(1)
      expect(generatedReqs[0]).toEqual({
        billingPeriod: "2026-11",
        allowNewRevision: true,
      })
      expect(
        host.querySelector('button[aria-label="Verify HMAC for 2026-11 rev 2"]'),
      ).not.toBeNull()
    })

    await waitFor(() => {
      expect(document.activeElement?.textContent).toBe("Statement 2026-11 rev 2")
    })

    // W28: Failed verification clears badge and never shows HMAC Verified
    failNextStatementVerify = true
    const verifyRev2Btn = host.querySelector(
      'button[aria-label="Verify HMAC for 2026-11 rev 2"]',
    ) as HTMLButtonElement
    await act(async () => {
      verifyRev2Btn.click()
    })
    await waitFor(() => {
      expect(host.textContent).toContain("Verification FAILED")
    })
    expect(
      host.querySelector('button[aria-label="HMAC Verified for 2026-11 rev 2"]'),
    ).toBeNull()

    // W11: GDPR Art. 17 erasure requires entered reference, confirmation modal, and honest DEFERRED vs EXECUTED announcement
    const gdprTab = Array.from(host.querySelectorAll('[role="tab"]')).find(
      (el) => el.textContent?.includes("GDPR Subject Privacy"),
    ) as HTMLButtonElement
    await act(async () => {
      gdprTab.click()
    })
    const search = findLabeledControl<HTMLInputElement>(
      host,
      "Exact email or subject ID",
      "input",
    )
    const button = (label: string) =>
      Array.from(host.querySelectorAll("button")).find(
        (b) => b.textContent?.trim() === label,
      )!
    async function confirmErasure() {
      const before = privacyLookups.length
      await act(async () => setControlValue(search, "henrik@alpha.example"))
      expect(privacyLookups).toHaveLength(before)
      await act(async () => button("Find person").click())
      await waitFor(() => expect(host.textContent).toContain(subjectId))
      const caseNumber = findLabeledControl<HTMLInputElement>(
        host,
        "GDPR Art. 17 request reference",
        "input",
      )
      expect(caseNumber.value).toBe("")
      expect(button("Review erasure").disabled).toBe(true)
      await act(async () => setControlValue(caseNumber, "GDPR-TICKET-2026-777"))
      await act(async () => button("Review erasure").click())
      const modal = host.querySelector("dialog[open]")
      expect(modal?.textContent).toContain("Erase personal data?")
      expect(modal?.textContent).toContain(subjectId)
      expect(modal?.textContent).toContain("GDPR-TICKET-2026-777")
      expect(modal?.textContent).toContain("Henrik Solberg")
      expect(document.activeElement?.textContent).toBe("Cancel")
      const confirm = button("Erase personal data")
      await act(async () => {
        confirm.click()
        confirm.click()
      })
      await waitFor(() => expect(host.querySelector("dialog[open]")).toBeNull())
      expect(search.value).toBe("")
      expect(host.textContent).not.toContain("henrik@alpha.example")
      expect(host.textContent).not.toContain("GDPR-TICKET-2026-777")
    }

    expect(privacyLookups).toEqual([])
    await confirmErasure()
    expect(host.textContent).toContain("review the latest details")
    expect(host.textContent).not.toContain("Personal data erased in")
    staleProfile = false
    await confirmErasure()
    expect(host.textContent).toContain("No data was erased. An NIS2 forensic hold")
    expect(host.textContent).not.toContain("Personal data erased in")
    deferNextErasure = false
    await confirmErasure()
    expect(host.textContent).toContain("Personal data erased in")
    expect(privacyLookups).toEqual(Array(3).fill("henrik@alpha.example"))
    expect(reviewedVersions).toEqual([2n, 2n])
    expect(erasureKeys).toHaveLength(2)
    expect(erasureKeys.every(Boolean)).toBe(true)
    expect(erasureKeys[1]).not.toBe(erasureKeys[0])

    await mounted.unmount()
  })

  it("W14, W24, W25, W26, W27 & W32: OnCallWorkspace surfaces read errors, filters responders per layer with handoff preview, scopes policy schedules to selected team + finalStepTimeoutSeconds, refreshes on shiftEndsAt boundary, deduplicates double-click manual pages, and announces truthful delivery/resolved state", {timeout: 20_000}, async () => {
    let failInitialReads = true
    let resolveRosterCount = 0
    const createdSchedules: Array<{
      teamId: string
      layers: ReadonlyArray<{ name: string; participants: ReadonlyArray<string> }>
    }> = []
    const createdPolicies: Array<{
      teamId: string
      finalStepTimeoutSeconds: number
      steps: ReadonlyArray<{
        stepNumber: number
        delaySeconds: number
        targetKind: string
        targetId: string
      }>
    }> = []
    const scheduleKeys: string[] = []
    const policyKeys: string[] = []
    const triggerCalls: Array<{ idempotencyKey: string; summary: string; version: bigint }> = []
    let releaseTriggerRpc: (() => void) | null = null
    let failNextTrigger = false
    let pageStatusOnAck = "RESOLVED"

    const TEAM_OPS = "00000000-0000-5000-8000-00000000t001"
    const TEAM_SALES = "00000000-0000-5000-8000-00000000t002"
    const SCHED_SALES = "00000000-0000-5000-8000-00000000s002"
    const POL_OPS = "00000000-0000-5000-8000-00000000p001"
    const SUB_SRE_1 = "00000000-0000-5000-8000-00000000a001"
    const SUB_SRE_2 = "00000000-0000-5000-8000-00000000a002"
    const SUB_REQUESTER = "00000000-0000-5000-8000-00000000r001"
    const SUB_SALES = "00000000-0000-5000-8000-00000000s999"

    const transport = createRouterTransport(({ service }) => {
      service(PartyService, {
        listAuthorizedTenants: () => ({ tenants: FIXTURE_TENANTS }),
        listTeams: () => ({
          teams: [
            { id: TEAM_OPS, tenantId: TENANT_A, version: 3n, slug: "ops", displayName: "Operations" },
            { id: TEAM_SALES, tenantId: TENANT_A, version: 1n, slug: "sales", displayName: "Sales" },
          ],
        }),
        listPartyRoles: (req) => req.page?.pageToken === "operators" ? ({
          page: { totalCount: 5n },
          partyRoles: [
            {
              id: "pr-1",
              tenantId: TENANT_A,
              engagedSubjectId: SUB_SRE_1,
              roleName: "Alice SRE",
              spicedbRelation: "eligible_jit_operator",
              status: "approved",
            },
            {
              id: "pr-2",
              tenantId: TENANT_A,
              engagedSubjectId: SUB_SRE_2,
              roleName: "Bob SRE",
              spicedbRelation: "client_operator",
              status: "approved",
            },
            {
              id: "pr-3",
              tenantId: TENANT_A,
              engagedSubjectId: SUB_REQUESTER,
              roleName: "Maja Customer Requester",
              spicedbRelation: "client_requester",
              status: "approved",
            },
          ],
        }) : ({
          page: { nextPageToken: "operators", totalCount: 5n },
          partyRoles: [
            { id: "revoked", tenantId: TENANT_A, engagedSubjectId: SUB_SALES, spicedbRelation: "client_operator", status: "revoked" },
            { id: "foreign", tenantId: TENANT_B, engagedSubjectId: SUB_REQUESTER, spicedbRelation: "client_operator", status: "approved" },
          ],
        }),
      })
      service(OperationsService, {
        listOnCallSchedules: () => ({
          schedules: [
            {
              id: SCHED_SALES,
              tenantId: TENANT_A,
              teamId: TEAM_SALES,
              name: "Sales Desk Rotation",
              ianaTimezone: "Europe/Oslo",
              layers: [
                {
                  name: "Sales L1",
                  participantPseudonymIds: [SUB_SALES],
                  rotationIntervalHours: 168,
                  handoffHourLocal: 9,
                },
              ],
              version: 1n,
            },
          ],
        }),
        listOnCallOverrides: () => ({ overrides: [] }),
        resolveCurrentOnCall: () => {
          resolveRosterCount += 1
          if (failInitialReads) {
            throw new ConnectError("Roster backend 503", Code.Unavailable)
          }
          const nextBoundary = new Date(Date.now() + 250)
          return {
            responders: [
              {
                scheduleId: SCHED_SALES,
                scheduleName: "Sales Desk Rotation",
                teamId: TEAM_SALES,
                primaryResponderPseudonymId:
                  resolveRosterCount > 2 ? SUB_SRE_2 : SUB_SRE_1,
                secondaryResponderPseudonymId: SUB_SRE_2,
                activeOverride: false,
                activeOverrideId: "",
                shiftEndsAt:
                  resolveRosterCount <= 2
                    ? timestampFromDate(nextBoundary)
                    : undefined,
              },
            ],
          }
        },
        listEscalationPolicies: () => ({
          policies: [
            {
              id: POL_OPS,
              tenantId: TENANT_A,
              teamId: TEAM_OPS,
              name: "Operations P1 Policy",
              steps: [
                {
                  stepNumber: 1,
                  delaySeconds: 0,
                  targetKind: "team_lead",
                  targetId: TEAM_OPS,
                },
              ],
              repeatCycles: 2,
              autoTriggerMaxPriority: 2,
              triggerOnSlaWarning: true,
              finalStepTimeoutSeconds: 300,
              version: 1n,
            },
          ],
        }),
        listIncidentPages: () => {
          if (failInitialReads) {
            throw new ConnectError("Incident pages 503", Code.Unavailable)
          }
          const activePage: IncidentPage = {
            $typeName: "openmsp.v1.IncidentPage",
            id: "page-existing-1",
            tenantId: TENANT_A,
            workItemId: "",
            alarmId: "",
            escalationPolicyId: POL_OPS,
            teamId: TEAM_OPS,
            status: "TRIGGERED",
            currentStep: 1,
            currentCycle: 1,
            deliveryStatus: "DELIVERED",
            pinnedPolicyVersion: 1n,
            currentResponderPseudonymId: SUB_SRE_1,
            temporalWorkflowId: "wf-oncall-1",
            summary: "Primary DB Connection Drop",
            triggerReason: "manual_operator_page",
            acknowledgedByPseudonymId: "",
            visibility: VisibilityTier.TENANT_INTERNAL,
          }
          return { pages: [activePage] }
        },
        triggerIncidentPage: async (req) => {
          expect(req.expectedTeamVersion).toBe(3n)
          triggerCalls.push({
            idempotencyKey: req.idempotencyKey,
            summary: req.summary,
            version: req.expectedPolicyVersion,
          })
          if (failNextTrigger) {
            throw new ConnectError("Gateway timeout", Code.DeadlineExceeded)
          }
          await new Promise<void>((resolve) => {
            releaseTriggerRpc = resolve
          })
          return {
            page: {
              id: "page-new-1",
              tenantId: req.tenantId,
              escalationPolicyId: req.escalationPolicyId,
              teamId: TEAM_OPS,
              status: "TRIGGERED",
              currentStep: 1,
              currentCycle: 1,
              deliveryStatus: "DELIVERY_PENDING",
              pinnedPolicyVersion: 1n,
              currentResponderPseudonymId: SUB_SRE_1,
              temporalWorkflowId: "wf-oncall-new",
              summary: req.summary,
              triggerReason: req.triggerReason,
              visibility: VisibilityTier.TENANT_INTERNAL,
            },
          }
        },
        acknowledgeIncidentPage: (req) => ({
          page: {
            id: req.pageId,
            tenantId: req.tenantId,
            escalationPolicyId: POL_OPS,
            teamId: TEAM_OPS,
            status: pageStatusOnAck,
            currentStep: 1,
            currentCycle: 1,
            deliveryStatus: "DELIVERED",
            pinnedPolicyVersion: 1n,
            currentResponderPseudonymId: SUB_SRE_1,
            temporalWorkflowId: "wf-oncall-1",
            summary: "Primary DB Connection Drop",
            triggerReason: "manual_operator_page",
            visibility: VisibilityTier.TENANT_INTERNAL,
          },
        }),
        upsertOnCallSchedule: (req) => {
          scheduleKeys.push(req.idempotencyKey)
          if (scheduleKeys.length === 1) return {}
          createdSchedules.push({
            teamId: req.teamId,
            layers: req.layers.map((l) => ({
              name: l.name,
              participants: [...l.participantPseudonymIds],
            })),
          })
          return {
            schedule: {
              id: "sched-ops-new",
              tenantId: req.tenantId,
              teamId: req.teamId,
              name: req.name,
              ianaTimezone: req.ianaTimezone,
              layers: [...req.layers],
              version: 1n,
            },
          }
        },
        upsertEscalationPolicy: (req) => {
          policyKeys.push(req.idempotencyKey)
          if (policyKeys.length === 1)
            throw new ConnectError("No reply from policy service", Code.Unavailable)
          createdPolicies.push({
            teamId: req.teamId,
            finalStepTimeoutSeconds: req.finalStepTimeoutSeconds,
            steps: req.steps.map((s) => ({
              stepNumber: s.stepNumber,
              delaySeconds: s.delaySeconds,
              targetKind: s.targetKind,
              targetId: s.targetId,
            })),
          })
          return {
            policy: {
              id: "pol-new",
              tenantId: req.tenantId,
              teamId: req.teamId,
              name: req.name,
              steps: [...req.steps],
              repeatCycles: req.repeatCycles,
              autoTriggerMaxPriority: req.autoTriggerMaxPriority,
              triggerOnSlaWarning: req.triggerOnSlaWarning,
              finalStepTimeoutSeconds: req.finalStepTimeoutSeconds,
              version: 1n,
            },
          }
        },
      })
    })
    await setupTestSessionWithClients(makeClientsFromTransport(transport))

    const mounted = await mountAppAt("/on-call")
    const { host } = mounted
    await selectTargetTenant(host, TENANT_A)

    // W14: Failed reads render explicit error states instead of silent empty lists
    await waitFor(() => {
      expect(host.textContent).toContain("Incident pages 503")
      expect(host.textContent).toContain("Roster backend 503")
    })

    // Recover reads & retry
    failInitialReads = false
    const retryPagesBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Retry Pages",
    )
    const retryRosterBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Retry Roster",
    )
    await act(async () => {
      retryPagesBtn?.click()
      retryRosterBtn?.click()
    })
    await waitFor(() => {
      expect(host.textContent).toContain("Primary DB Connection Drop")
      expect(host.textContent).toContain("Alice SRE")
    })

    // W26: Shift boundary timer automatically refetches ResolveCurrentOnCall after shiftEndsAt passes!
    await waitFor(() => {
      expect(resolveRosterCount).toBeGreaterThan(2)
    }, 2500)

    // W32: Clicking Acknowledge when server returns already-RESOLVED page announces "already resolved" (NEVER claiming acknowledgement/signal!)
    pageStatusOnAck = "RESOLVED"
    const ackExistingBtn = host.querySelector(
      'button[aria-label="Acknowledge Primary DB Connection Drop"]',
    ) as HTMLButtonElement
    await act(async () => {
      ackExistingBtn.click()
    })
    await waitFor(() => {
      const liveRegion = host.querySelector('[role="status"][aria-live="polite"]')
      expect(liveRegion?.textContent).toContain("already resolved")
      expect(liveRegion?.textContent).not.toContain("signaled Temporal")
      expect(host.textContent).toContain("already resolved")
    })

    // W27: Retry after failed manual page reuses same deterministic idempotencyKey; double-click sends only ONE request!
    const summaryInput = findLabeledControl<HTMLInputElement>(
      host,
      "Incident Page Summary",
      "input",
    )
    const triggerForm = summaryInput.closest("form")!
    const policy = findLabeledControl<HTMLSelectElement>(host, "Escalation Policy", "select")
    expect(policy.value).toBe("")
    expect(summaryInput.value).toBe("")
    await act(async () => {
      setControlValue(policy, POL_OPS)
      setControlValue(summaryInput, "A service needs help")
    })
    failNextTrigger = true
    await act(async () => {
      triggerForm.dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true }),
      )
    })
    await waitFor(() => {
      expect(triggerCalls.length).toBe(1)
      expect(host.textContent).toContain("Gateway timeout")
      expect(triggerForm.querySelector<HTMLButtonElement>('button[type="submit"]')?.disabled).toBe(false)
    })
    expect(triggerCalls[0]?.version).toBe(1n)
    const firstAttemptKey = triggerCalls[0]!.idempotencyKey
    expect(firstAttemptKey.length).toBeGreaterThan(10)

    // Retry same intent with double submit while in flight -> reuses firstAttemptKey AND ignores 2nd concurrent submit!
    failNextTrigger = false
    await act(async () => {
      triggerForm.dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true }),
      )
      triggerForm.dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true }),
      )
    })
    await waitFor(() => expect(triggerCalls.length).toBe(2))
    expect(triggerCalls[1]!.idempotencyKey).toBe(firstAttemptKey)
    const triggerBtnWhilePending = triggerForm.querySelector(
      'button[type="submit"]',
    ) as HTMLButtonElement
    expect(triggerBtnWhilePending.disabled).toBe(true)

    // W32: Release trigger returning DELIVERY_PENDING -> announces delivery pending (not confirmed dispatch!)
    await act(async () => {
      releaseTriggerRpc?.()
    })
    await waitFor(() => {
      const liveRegion = triggerForm.querySelector('[role="status"][aria-live="polite"]')
      expect(liveRegion?.textContent).toContain("delivery pending")
      expect(liveRegion?.textContent).not.toContain("delivery confirmed")
    })

    // W24: Schedule creation filters out client_requester AND Sales schedule participant, supports independent Primary/Backup ordering + preview
    const schedTab = Array.from(host.querySelectorAll('[role="tab"]')).find(
      (el) => el.textContent?.includes("Rotations & Overrides"),
    ) as HTMLButtonElement
    await act(async () => {
      schedTab.click()
    })
    const clickButton = async (label: string) => {
      const button = Array.from(host.querySelectorAll("button")).find(
        (b) => b.textContent?.trim() === label,
      )
      expect(button?.disabled).toBe(false)
      await act(async () => { button!.click() })
    }
    const fill = async (label: string, value: string, type = "input") => {
      const el = findLabeledControl<HTMLInputElement | HTMLSelectElement>(host, label, type)
      await act(async () => { setControlValue(el, value) })
    }
    await clickButton("New rotation")
    await fill("Rotation team", TEAM_OPS, "select")
    await fill("Rotation name", "Primary weekend")
    const primarySelect = findLabeledControl<HTMLSelectElement>(
      host,
      "Eligible Primary Responder",
      "select",
    )
    const eligibleIds = Array.from(primarySelect.options).map((o) => o.value)
    expect(eligibleIds).toContain(SUB_SRE_1)
    expect(eligibleIds).toContain(SUB_SRE_2)
    expect(eligibleIds).not.toContain(SUB_REQUESTER)
    expect(eligibleIds).not.toContain(SUB_SALES)

    const addPrimaryBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Add to Primary",
    )
    await act(async () => {
      setControlValue(primarySelect, SUB_SRE_1)
    })
    await act(async () => {
      addPrimaryBtn?.click()
    })
    await act(async () => {
      setControlValue(primarySelect, SUB_SRE_2)
    })
    await act(async () => {
      addPrimaryBtn?.click()
    })
    // Reorder Primary so SUB_SRE_2 moves first
    const moveBobUpBtn = host.querySelector(
      'button[aria-label*="Bob SRE"][aria-label*="up in Primary"]',
    ) as HTMLButtonElement
    await act(async () => {
      moveBobUpBtn.click()
    })
    expect(document.activeElement?.getAttribute("aria-label")).toContain("Bob SRE down in Primary")
    // Add independent Backup (only SUB_SRE_1)
    await clickButton("Add backup layer")
    const backupSelect = findLabeledControl<HTMLSelectElement>(
      host,
      "Eligible Backup Responder",
      "select",
    )
    const addBackupBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Add to Backup",
    )
    await act(async () => {
      setControlValue(backupSelect, SUB_SRE_1)
    })
    await act(async () => {
      addBackupBtn?.click()
    })

    await waitFor(() => {
      expect(host.textContent).toContain("First scheduled handoff")
    })
    const saveSchedBtn = Array.from(host.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Save rotation"),
    )
    await act(async () => {
      saveSchedBtn
        ?.closest("form")
        ?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    await waitFor(() => expect(host.textContent).toContain("The rotation could not be confirmed"))
    await clickButton("Retry save")
    await waitFor(() => expect(createdSchedules).toHaveLength(1))
    expect(scheduleKeys[0]).toBeTruthy()
    expect(scheduleKeys[1]).toBe(scheduleKeys[0])
    expect(createdSchedules[0]).toEqual({
      teamId: TEAM_OPS,
      layers: [
        { name: "L1 Primary Rotation", participants: [SUB_SRE_2, SUB_SRE_1] },
        { name: "L2 Secondary Backup", participants: [SUB_SRE_1] },
      ],
    })

    // W25: Escalation Policy builder filters schedules strictly to selected team (Operations has NO schedule; MUST NOT use Sales!)
    const polTab = Array.from(host.querySelectorAll('[role="tab"]')).find(
      (el) => el.textContent?.includes("Escalation Policies"),
    ) as HTMLButtonElement
    await act(async () => {
      polTab.click()
    })
    await clickButton("New policy")
    await fill("Policy team", TEAM_OPS, "select")
    await fill("Policy name", "Weekend incidents")
    await clickButton("Add step")
    const step1SchedSelect = findLabeledControl<HTMLSelectElement>(
      host,
      "Step 1 rotation",
      "select",
    )
    expect(Array.from(step1SchedSelect.options).map((o) => o.value)).not.toContain(
      SCHED_SALES,
    )
    const savePolBtn = Array.from(host.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Save policy"),
    ) as HTMLButtonElement
    expect(savePolBtn.disabled).toBe(true)

    // Explicitly switch Step 1 to team_lead, set Wait before dispatching step 2 & Final Step Timeout
    const step1KindSelect = findLabeledControl<HTMLSelectElement>(
      host,
      "Step 1 target",
      "select",
    )
    const step2DelayInput = findLabeledControl<HTMLInputElement>(
      host,
      "Wait before step 2 (seconds)",
      "input",
    )
    const finalTimeoutInput = findLabeledControl<HTMLInputElement>(
      host,
      "Final wait (seconds)",
      "input",
    )
    await act(async () => {
      setControlValue(step1KindSelect, "team_lead")
      setControlValue(step2DelayInput, "180")
      setControlValue(finalTimeoutInput, "420")
    })
    expect(savePolBtn.disabled).toBe(false)
    await act(async () => {
      savePolBtn
        .closest("form")
        ?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    await waitFor(() => expect(host.textContent).toContain("No reply from policy service"))
    await clickButton("Retry save")
    await waitFor(() => expect(createdPolicies).toHaveLength(1))
    expect(policyKeys[0]).toBeTruthy()
    expect(policyKeys[1]).toBe(policyKeys[0])
    expect(createdPolicies[0]).toEqual({
      teamId: TEAM_OPS,
      finalStepTimeoutSeconds: 420,
      steps: [
        {
          stepNumber: 1,
          delaySeconds: 0,
          targetKind: "team_lead",
          targetId: TEAM_OPS,
        },
        {
          stepNumber: 2,
          delaySeconds: 180,
          targetKind: "team_lead",
          targetId: TEAM_OPS,
        },
      ],
    })

    await mounted.unmount()
  })
})
