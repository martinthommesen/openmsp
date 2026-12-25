import { type makeClientsFromTransport } from "@openmsp/rpc-contracts"
import { DbProvider } from "@tanstack/react-db"
import { QueryClientProvider } from "@tanstack/react-query"
import {
  createMemoryHistory,
  createRouter,
  RouterProvider,
} from "@tanstack/react-router"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { expect, vi } from "vitest"
import { createWorkspaceClients } from "../src/runtime/workspaceClients"
import { createOpenMspRouteTree } from "../src/router"
import {
  bootstrapSyncEngine,
  enableTestDemoMode,
  PERSONA_PRESETS,
  setCustomRpcClientsForTests,
  switchActivePersonaAndPurgeCaches,
} from "../src/runtime/openmsp_data"
import { findLabeledControl, setControlValue, waitFor } from "./dom"

// jsdom supports focus but has no layout or scrolling. Keep the router
// and heading scroll calls observable without replacing native focus.
window.scrollTo = vi.fn()
Element.prototype.scrollIntoView = vi.fn()

export async function selectTargetTenant(
  host: HTMLElement,
  tenantId: string,
  label: "Target Tenant" | "Organization" = "Target Tenant",
) {
  const select = await waitFor(() => {
    const el = findLabeledControl<HTMLSelectElement>(host, label, "select")
    expect(Array.from(el.options).some((o) => o.value === tenantId)).toBe(true)
    return el
  })
  await act(async () => {
    setControlValue(select, tenantId)
  })
}

const mountedApps = new Set<() => Promise<void>>()

export function createTestRoot(dispose?: () => void) {
  const { queryClient, dbClient } = createWorkspaceClients()
  const host = document.createElement("div")
  document.body.appendChild(host)
  const root = createRoot(host)
  const unmount = async () => {
    if (!mountedApps.delete(unmount)) return
    try {
      await act(async () => root.unmount())
    } finally {
      queryClient.clear()
      await dbClient.cleanup()
      dispose?.()
      host.remove()
    }
  }
  mountedApps.add(unmount)
  return { root, queryClient, dbClient, host, unmount }
}

export async function mountAppAt(initialPath: string) {
  const history = createMemoryHistory({ initialEntries: [initialPath] })
  const { root, queryClient, dbClient, host, unmount } = createTestRoot(() =>
    history.destroy(),
  )
  const router = createRouter({ routeTree: createOpenMspRouteTree(), history })
  await act(async () => {
    await router.load()
    root.render(
      <QueryClientProvider client={queryClient}>
        <DbProvider client={dbClient}>
          <RouterProvider router={router} />
        </DbProvider>
      </QueryClientProvider>,
    )
  })
  return { host, router, queryClient, unmount }
}

export async function setupTestSessionWithClients(
  clients: ReturnType<typeof makeClientsFromTransport> | null,
) {
  setCustomRpcClientsForTests(null)
  await enableTestDemoMode(true)
  await switchActivePersonaAndPurgeCaches(PERSONA_PRESETS[0]!)
  await bootstrapSyncEngine({ force: true })
  if (clients) {
    setCustomRpcClientsForTests(clients)
  }
}

export async function cleanupTestSession() {
  // A failed assertion must not leave a query observer or router mounted
  // while the next test switches persona.
  for (const unmount of mountedApps) await unmount()
  setCustomRpcClientsForTests(null)
  await enableTestDemoMode(false)
}
