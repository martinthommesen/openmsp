import { AppThemeRoot, type ColorSchemePreference } from "@openmsp/ui"
import { useQueryClient } from "@tanstack/react-query"
import {
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
} from "@tanstack/react-router"
import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react"

import {
  type ActivePersona,
  bootstrapSyncEngine,
  type BrowserRamSessionVault,
  getEncryptedEnvelopeSnapshotCount,
  isDevAuthEnabled,
  PERSONA_PRESETS,
  switchActivePersonaAndPurgeCaches,
} from "./runtime/openmsp_data"
import { ClientPortal } from "./surfaces/ClientPortal"
import { OperatorConsole } from "./surfaces/OperatorConsole"

const SCHEME_STORAGE_KEY = "openmsp:color-scheme"

const readStoredScheme = (): ColorSchemePreference => {
  if (typeof window === "undefined") return "system"
  try {
    const raw = window.localStorage.getItem(SCHEME_STORAGE_KEY)
    if (raw === "light" || raw === "dark") return raw
  } catch {
    // Storage restricted
  }
  return "system"
}

export interface ShellContextValue {
  readonly scheme: ColorSchemePreference
  readonly setScheme: (next: ColorSchemePreference) => void
  readonly sessionVault: BrowserRamSessionVault | null
  readonly persona: ActivePersona
  readonly devAuthEnabled: boolean
  readonly switchPersona: (next: ActivePersona) => Promise<void>
}

const ShellContext = createContext<ShellContextValue>({
  scheme: "system",
  setScheme: () => {},
  sessionVault: null,
  persona: PERSONA_PRESETS[0]!,
  devAuthEnabled: true,
  switchPersona: async () => {},
})

export const useShellContext = () => useContext(ShellContext)

function RootShell() {
  const queryClient = useQueryClient()
  const [scheme, setSchemeState] = useState<ColorSchemePreference>(readStoredScheme)
  const [sessionVault, setSessionVault] =
    useState<BrowserRamSessionVault | null>(null)
  const [persona, setPersona] = useState<ActivePersona>(PERSONA_PRESETS[0]!)
  const [devAuth, setDevAuth] = useState<boolean>(true)

  const setScheme = useCallback((next: ColorSchemePreference) => {
    setSchemeState(next)
    if (typeof window === "undefined") return
    try {
      if (next === "system") {
        window.localStorage.removeItem(SCHEME_STORAGE_KEY)
      } else {
        window.localStorage.setItem(SCHEME_STORAGE_KEY, next)
      }
    } catch {
      // Storage restricted
    }
  }, [])

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === SCHEME_STORAGE_KEY) {
        setSchemeState(
          e.newValue === "light" || e.newValue === "dark"
            ? e.newValue
            : "system",
        )
      }
    }
    window.addEventListener("storage", onStorage)
    return () => window.removeEventListener("storage", onStorage)
  }, [])

  useEffect(() => {
    let active = true
    bootstrapSyncEngine()
      .then((vault) => {
        if (active) {
          setSessionVault(vault)
          setDevAuth(isDevAuthEnabled())
        }
      })
      .catch(() => {})
    return () => {
      active = false
    }
  }, [])

  const switchPersona = useCallback(
    async (next: ActivePersona) => {
      setPersona(next)
      await switchActivePersonaAndPurgeCaches(next)
      queryClient.clear()
      setSessionVault((prev) =>
        prev
          ? {
              ...prev,
              encryptedSnapshotsCount: getEncryptedEnvelopeSnapshotCount(),
            }
          : prev,
      )
    },
    [queryClient],
  )

  return (
    <ShellContext.Provider
      value={{
        scheme,
        setScheme,
        sessionVault,
        persona,
        devAuthEnabled: devAuth,
        switchPersona,
      }}
    >
      <AppThemeRoot scheme={scheme}>
        <Outlet />
      </AppThemeRoot>
    </ShellContext.Provider>
  )
}

function OperatorRouteView() {
  const { scheme, setScheme, sessionVault } = useShellContext()
  return (
    <OperatorConsole
      scheme={scheme}
      onChangeScheme={setScheme}
      sessionVault={sessionVault}
    />
  )
}

function PortalRouteView() {
  const { scheme, setScheme } = useShellContext()
  return <ClientPortal scheme={scheme} onChangeScheme={setScheme} />
}

const rootRoute = createRootRoute({
  component: RootShell,
})

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  component: OperatorRouteView,
})

const portalRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/portal",
  component: PortalRouteView,
})

const routeTree = rootRoute.addChildren([indexRoute, portalRoute])

export const appRouter = createRouter({
  routeTree,
})

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof appRouter
  }
}
