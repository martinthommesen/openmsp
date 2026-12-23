import type { Tenant } from "@openmsp/rpc-contracts"
import {
  AppThemeRoot,
  Button,
  type ColorSchemePreference,
  InlineAlert,
  StatusBadge,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import {
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  useLocation,
  useNavigate,
} from "@tanstack/react-router"
import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  useSyncExternalStore,
} from "react"

import {
  type ActivePersona,
  beginOidcPkceAuthorizeFlow,
  bootstrapSyncEngine,
  type BrowserRamSessionVault,
  getActivePersona,
  getControlPlaneAuthConfig,
  getEncryptedEnvelopeSnapshotCount,
  isComplianceAuditorRole,
  isDevAuthEnabled,
  isPortalOnlyRole,
  isWorkspaceEligibleRole,
  logoutAndShredBrowserSession,
  type OidcPersonaRole,
  PERSONA_PRESETS,
  registerUiQueryCachePurgeListener,
  runWithResilientRpc,
  subscribeAuthState,
  switchActivePersonaAndPurgeCaches,
} from "./runtime/openmsp_data"
import { BlueprintsSlaWorkspace } from "./surfaces/BlueprintsSlaWorkspace"
import { ClientPortal } from "./surfaces/ClientPortal"
import { GovernanceAuditWorkspace } from "./surfaces/GovernanceAuditWorkspace"
import { IntegrationsWorkspace } from "./surfaces/IntegrationsWorkspace"
import { KnowledgeWorkspace } from "./surfaces/KnowledgeWorkspace"
import { OidcCallbackView } from "./surfaces/OidcCallbackView"
import { OnCallWorkspace } from "./surfaces/OnCallWorkspace"
import { OperatorConsole } from "./surfaces/OperatorConsole"
import { TopologyWorkspace } from "./surfaces/TopologyWorkspace"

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

export const defaultHomeRouteForRole = (role: OidcPersonaRole): string => {
  if (isPortalOnlyRole(role)) {
    return "/portal"
  }
  if (isComplianceAuditorRole(role)) {
    return "/governance-audit"
  }
  return "/triage"
}

const gateStyles = stylex.create({
  page: {
    minHeight: "100dvh",
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    padding: "1.5rem",
    backgroundColor: tokens.bgCanvas,
  },
  card: {
    width: "100%",
    maxWidth: "28rem",
    display: "flex",
    flexDirection: "column",
    gap: "0.875rem",
    padding: "1.25rem",
    backgroundColor: tokens.bgSurface,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    borderRadius: tokens.radiusMd,
  },
  header: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
  },
  title: {
    margin: 0,
    fontSize: "1rem",
    fontWeight: 700,
  },
  body: {
    margin: 0,
    fontSize: "0.8125rem",
    color: tokens.textSecondary,
  },
  actions: {
    display: "flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
})

export interface ShellContextValue {
  readonly scheme: ColorSchemePreference
  readonly setScheme: (next: ColorSchemePreference) => void
  readonly sessionVault: BrowserRamSessionVault | null
  readonly persona: ActivePersona
  readonly devAuthEnabled: boolean
  readonly selectedTenantId: string
  readonly setSelectedTenantId: (tenantId: string) => void
  readonly authorizedTenants: ReadonlyArray<Tenant>
  readonly effectiveTenantId: string
  readonly switchPersona: (next: ActivePersona) => Promise<void>
  readonly signOut: () => Promise<void>
  readonly notifyOidcSessionReady: (persona: ActivePersona) => void
}

const ShellContext = createContext<ShellContextValue>({
  scheme: "system",
  setScheme: () => {},
  sessionVault: null,
  persona: PERSONA_PRESETS[0]!,
  devAuthEnabled: true,
  selectedTenantId: "ALL",
  setSelectedTenantId: () => {},
  authorizedTenants: [],
  effectiveTenantId: "",
  switchPersona: async () => {},
  signOut: async () => {},
  notifyOidcSessionReady: () => {},
})

export const useShellContext = () => useContext(ShellContext)

function OidcSignInGateCard(props: { readonly returnToPath: string }) {
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [starting, setStarting] = useState(false)

  const handleStartOidc = async () => {
    setErrorMsg(null)
    setStarting(true)
    try {
      const redirectUri = `${window.location.origin}/auth/callback`
      const flow = await beginOidcPkceAuthorizeFlow({
        redirectUri,
        returnToPath: props.returnToPath,
      })
      window.location.assign(flow.authorizationUrl)
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : "Failed to initiate OIDC PKCE sign-in.",
      )
      setStarting(false)
    }
  }

  return (
    <main {...stylex.props(gateStyles.page)}>
      <section {...stylex.props(gateStyles.card)}>
        <div {...stylex.props(gateStyles.header)}>
          <h1 {...stylex.props(gateStyles.title)}>OpenMSP Sign In Required</h1>
          <StatusBadge tone="accent">OIDC PKCE S256</StatusBadge>
        </div>
        <p {...stylex.props(gateStyles.body)}>
          Authenticate with your organization identity provider. Access and
          refresh tokens stay exclusively in volatile browser RAM.
        </p>
        {errorMsg ? (
          <InlineAlert
            tone="error"
            message={errorMsg}
            onDismiss={() => setErrorMsg(null)}
          />
        ) : null}
        <div {...stylex.props(gateStyles.actions)}>
          <Button
            variant="primary"
            disabled={starting}
            onClick={() => void handleStartOidc()}
          >
            {starting ? "Redirecting to Identity Provider…" : "Sign in with OIDC"}
          </Button>
        </div>
      </section>
    </main>
  )
}

function SurfaceDisabledGateCard(props: { readonly surfaceLabel: string }) {
  return (
    <main {...stylex.props(gateStyles.page)}>
      <section {...stylex.props(gateStyles.card)}>
        <div {...stylex.props(gateStyles.header)}>
          <h1 {...stylex.props(gateStyles.title)}>Surface Disabled</h1>
          <StatusBadge tone="neutral">Endpoint Policy</StatusBadge>
        </div>
        <p {...stylex.props(gateStyles.body)}>
          {props.surfaceLabel} is disabled by administrator configuration on
          this endpoint.
        </p>
      </section>
    </main>
  )
}

function GuardedWorkspaceOutlet(props: {
  readonly scheme: ColorSchemePreference
  readonly setScheme: (next: ColorSchemePreference) => void
  readonly sessionVault: BrowserRamSessionVault | null
  readonly devAuth: boolean
  readonly persona: ActivePersona
}) {
  const location = useLocation()
  const navigate = useNavigate()
  const pathname = location.pathname
  const searchSuffix =
    typeof location.searchStr === "string" ? location.searchStr : ""
  const authCfg = getControlPlaneAuthConfig()

  const isCallbackRoute = pathname === "/auth/callback"
  const isPortalRoute = pathname === "/portal"
  const isGovernanceRoute = pathname === "/governance-audit"

  const requiresOidcGate =
    !isCallbackRoute &&
    props.sessionVault !== null &&
    !props.devAuth &&
    !props.sessionVault.oidcAuthenticated

  const isAuthenticated =
    props.devAuth || Boolean(props.sessionVault?.oidcAuthenticated)

  useEffect(() => {
    if (isCallbackRoute || requiresOidcGate || !isAuthenticated) {
      return
    }
    if (
      isPortalRoute &&
      authCfg.client_portal_enabled === false &&
      authCfg.operator_console_enabled !== false &&
      isWorkspaceEligibleRole(props.persona.role)
    ) {
      void navigate({ to: "/triage", replace: true })
      return
    }
    if (
      !isPortalRoute &&
      authCfg.operator_console_enabled === false &&
      authCfg.client_portal_enabled !== false
    ) {
      void navigate({ to: "/portal", replace: true })
      return
    }
    if (isPortalOnlyRole(props.persona.role) && !isPortalRoute) {
      void navigate({ to: "/portal", replace: true })
      return
    }
    if (isComplianceAuditorRole(props.persona.role) && !isGovernanceRoute) {
      void navigate({ to: "/governance-audit", replace: true })
    }
  }, [
    isCallbackRoute,
    isPortalRoute,
    isGovernanceRoute,
    requiresOidcGate,
    isAuthenticated,
    authCfg.client_portal_enabled,
    authCfg.operator_console_enabled,
    props.persona.role,
    navigate,
  ])

  if (isCallbackRoute) {
    return <Outlet />
  }

  if (props.sessionVault === null && !props.devAuth) {
    return null
  }

  if (requiresOidcGate) {
    return <OidcSignInGateCard returnToPath={`${pathname}${searchSuffix}`} />
  }

  if (isPortalRoute && authCfg.client_portal_enabled === false) {
    return <SurfaceDisabledGateCard surfaceLabel="Client Portal" />
  }

  if (!isPortalRoute && authCfg.operator_console_enabled === false) {
    if (authCfg.client_portal_enabled !== false) {
      return (
        <ClientPortal scheme={props.scheme} onChangeScheme={props.setScheme} />
      )
    }
    return <SurfaceDisabledGateCard surfaceLabel="Operator Console" />
  }

  if (isAuthenticated && isPortalOnlyRole(props.persona.role) && !isPortalRoute) {
    return (
      <ClientPortal scheme={props.scheme} onChangeScheme={props.setScheme} />
    )
  }

  if (
    isAuthenticated &&
    isComplianceAuditorRole(props.persona.role) &&
    !isGovernanceRoute
  ) {
    return <GovernanceAuditWorkspace initialTab="audit" />
  }

  return <Outlet />
}

function RootShell() {
  const queryClient = useQueryClient()
  const location = useLocation()
  const [scheme, setSchemeState] =
    useState<ColorSchemePreference>(readStoredScheme)
  const [sessionVault, setSessionVault] =
    useState<BrowserRamSessionVault | null>(null)
  const persona = useSyncExternalStore(
    subscribeAuthState,
    getActivePersona,
    getActivePersona,
  )
  const devAuth = useSyncExternalStore(
    subscribeAuthState,
    isDevAuthEnabled,
    isDevAuthEnabled,
  )
  const [selectedTenantId, setSelectedTenantId] = useState<string>("ALL")

  const canQueryTenants =
    location.pathname !== "/auth/callback" &&
    (devAuth || Boolean(sessionVault?.oidcAuthenticated))

  const tenantsQuery = useQuery({
    queryKey: ["tenants", persona.actorId, persona.role],
    enabled: canQueryTenants,
    queryFn: () =>
      runWithResilientRpc("PartyService.ListAuthorizedTenants", (c, signal) =>
        c.party.listAuthorizedTenants({}, { signal }),
      ),
  })

  const authorizedTenants = tenantsQuery.data?.tenants ?? []
  const effectiveTenantId =
    selectedTenantId !== "ALL" &&
    (authorizedTenants.length === 0 ||
      authorizedTenants.some((t) => t.id === selectedTenantId))
      ? selectedTenantId
      : (persona.boundTenantId ??
        authorizedTenants.find((t) => !t.isProviderRootInfra)?.id ??
        authorizedTenants[0]?.id ??
        "")

  useEffect(() => {
    if (
      persona.role !== "msp_operator" &&
      effectiveTenantId !== "" &&
      (selectedTenantId === "ALL" ||
        (authorizedTenants.length > 0 &&
          !authorizedTenants.some((t) => t.id === selectedTenantId)))
    ) {
      setSelectedTenantId(effectiveTenantId)
    }
  }, [persona.role, effectiveTenantId, selectedTenantId, authorizedTenants])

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
    return registerUiQueryCachePurgeListener((scope) => {
      if (scope.type === "all") {
        queryClient.clear()
      } else {
        queryClient.removeQueries({
          predicate: (query) =>
            Array.isArray(query.queryKey) &&
            query.queryKey.includes(scope.tenantId),
        })
      }
    })
  }, [queryClient])

  useEffect(() => {
    if (location.pathname === "/auth/callback" || sessionVault !== null) {
      return
    }
    let active = true
    bootstrapSyncEngine()
      .then((vault) => {
        if (active) {
          setSessionVault(vault)
        }
      })
      .catch(() => {})
    return () => {
      active = false
    }
  }, [location.pathname, sessionVault])

  const switchPersona = useCallback(
    async (next: ActivePersona) => {
      setSelectedTenantId(next.boundTenantId ?? "ALL")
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

  const signOut = useCallback(async () => {
    await logoutAndShredBrowserSession()
    queryClient.clear()
    setSessionVault((prev) =>
      prev
        ? {
            ...prev,
            cryptoKeyPresent: false,
            encryptedSnapshotsCount: 0,
            oidcAuthenticated: false,
          }
        : prev,
    )
  }, [queryClient])

  const notifyOidcSessionReady = useCallback(
    (nextPersona: ActivePersona) => {
      setSelectedTenantId(nextPersona.boundTenantId ?? "ALL")
      queryClient.clear()
      setSessionVault((prev) => ({
        storeEpochId: prev?.storeEpochId ?? "",
        cryptoKeyPresent: !isComplianceAuditorRole(nextPersona.role),
        connectionMode: prev?.connectionMode ?? "live-connectrpc",
        devAuthEnabled: false,
        encryptedSnapshotsCount: getEncryptedEnvelopeSnapshotCount(),
        oidcAuthenticated: true,
      }))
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
        selectedTenantId,
        setSelectedTenantId,
        authorizedTenants,
        effectiveTenantId,
        switchPersona,
        signOut,
        notifyOidcSessionReady,
      }}
    >
      <AppThemeRoot scheme={scheme}>
        <GuardedWorkspaceOutlet
          scheme={scheme}
          setScheme={setScheme}
          sessionVault={sessionVault}
          devAuth={devAuth}
          persona={persona}
        />
      </AppThemeRoot>
    </ShellContext.Provider>
  )
}

const rootRoute = createRootRoute({
  component: RootShell,
})

function TriageRouteView() {
  const navigate = useNavigate()
  const search = triageRoute.useSearch()
  return (
    <OperatorConsole
      initialSearchQuery={search.q}
      initialSelectedItemId={search.item}
      onSearchSync={(next) => {
        void navigate({
          to: "/triage",
          search: next,
          replace: true,
        })
      }}
    />
  )
}

function IndexRouteView() {
  return <OperatorConsole />
}

function TopologyRouteView() {
  const search = topologyRoute.useSearch()
  return <TopologyWorkspace initialTargetUri={search.uri} />
}

function KnowledgeRouteView() {
  const search = knowledgeRoute.useSearch()
  return <KnowledgeWorkspace initialQuery={search.q} />
}

function PortalRouteView() {
  const { scheme, setScheme } = useShellContext()
  return <ClientPortal scheme={scheme} onChangeScheme={setScheme} />
}

function AuthCallbackRouteView() {
  const search = authCallbackRoute.useSearch()
  return (
    <OidcCallbackView
      code={search.code}
      state={search.state}
      error={search.error}
      errorDescription={search.error_description}
    />
  )
}

const indexRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  component: IndexRouteView,
})

export const triageRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/triage",
  validateSearch: (
    raw: Record<string, unknown>,
  ): { q?: string; item?: string } => ({
    ...(typeof raw["q"] === "string" ? { q: raw["q"] } : {}),
    ...(typeof raw["item"] === "string" ? { item: raw["item"] } : {}),
  }),
  component: TriageRouteView,
})

export const onCallRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/on-call",
  component: OnCallWorkspace,
})

export const topologyRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/topology",
  validateSearch: (raw: Record<string, unknown>): { uri?: string } => ({
    ...(typeof raw["uri"] === "string" ? { uri: raw["uri"] } : {}),
  }),
  component: TopologyRouteView,
})

export const knowledgeRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/knowledge",
  validateSearch: (raw: Record<string, unknown>): { q?: string } => ({
    ...(typeof raw["q"] === "string" ? { q: raw["q"] } : {}),
  }),
  component: KnowledgeRouteView,
})

export const blueprintsSlaRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/blueprints-sla",
  component: BlueprintsSlaWorkspace,
})

export const integrationsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/integrations",
  component: IntegrationsWorkspace,
})

export const governanceAuditRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/governance-audit",
  component: GovernanceAuditWorkspace,
})

export const portalRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/portal",
  component: PortalRouteView,
})

export const authCallbackRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/auth/callback",
  validateSearch: (
    raw: Record<string, unknown>,
  ): {
    code?: string
    state?: string
    error?: string
    error_description?: string
  } => ({
    ...(typeof raw["code"] === "string" ? { code: raw["code"] } : {}),
    ...(typeof raw["state"] === "string" ? { state: raw["state"] } : {}),
    ...(typeof raw["error"] === "string" ? { error: raw["error"] } : {}),
    ...(typeof raw["error_description"] === "string"
      ? { error_description: raw["error_description"] }
      : {}),
  }),
  component: AuthCallbackRouteView,
})

export const createOpenMspRouteTree = () =>
  rootRoute.addChildren([
    indexRoute,
    triageRoute,
    onCallRoute,
    topologyRoute,
    knowledgeRoute,
    blueprintsSlaRoute,
    integrationsRoute,
    governanceAuditRoute,
    portalRoute,
    authCallbackRoute,
  ])

export const routeTree = createOpenMspRouteTree()

export const appRouter = createRouter({
  routeTree,
})

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof appRouter
  }
}
