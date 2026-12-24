import { isMspRole } from "./runtime/persona"
import {
  type TenantDirectory,
  useTenantDirectory,
} from "./runtime/useTenantDirectory"
import {
  AppThemeRoot,
  Button,
  type ColorSchemePreference,
  InlineAlert,
  ProgressBar,
} from "@openmsp/ui"
import { SessionPage } from "./components/SessionPage"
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
  lazy,
  Suspense,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react"

import {
  type ActivePersona,
  beginOidcPkceAuthorizeFlow,
  bootstrapSyncEngine,
  type BrowserRamSessionVault,
  type BrowserSessionState,
  getControlPlaneAuthConfig,
  getSessionState,
  getSyncRuntimeStatus,
  isComplianceAuditorRole,
  isPortalOnlyRole,
  isWorkspaceEligibleRole,
  logoutAndShredBrowserSession,
  type OidcPersonaRole,
  PERSONA_PRESETS,
  subscribeSessionState,
  subscribeSyncStatus,
  switchActivePersonaAndPurgeCaches,
  type SyncRuntimeStatus,
} from "./runtime/openmsp_data"

// W22: Lazy-load all workspace routes so initial entry bundles stay lean
const BlueprintsSlaWorkspace = lazy(() =>
  import("./surfaces/BlueprintsSlaWorkspace").then((m) => ({
    default: m.BlueprintsSlaWorkspace,
  })),
)
const ClientPortal = lazy(() =>
  import("./surfaces/ClientPortal").then((m) => ({
    default: m.ClientPortal,
  })),
)
const GovernanceAuditWorkspace = lazy(() =>
  import("./surfaces/GovernanceAuditWorkspace").then((m) => ({
    default: m.GovernanceAuditWorkspace,
  })),
)
const IntegrationsWorkspace = lazy(() =>
  import("./surfaces/IntegrationsWorkspace").then((m) => ({
    default: m.IntegrationsWorkspace,
  })),
)
const KnowledgeWorkspace = lazy(() =>
  import("./surfaces/KnowledgeWorkspace").then((m) => ({
    default: m.KnowledgeWorkspace,
  })),
)
const OidcCallbackView = lazy(() =>
  import("./surfaces/OidcCallbackView").then((m) => ({
    default: m.OidcCallbackView,
  })),
)
const OnCallWorkspace = lazy(() =>
  import("./surfaces/OnCallWorkspace").then((m) => ({
    default: m.OnCallWorkspace,
  })),
)
const OperatorConsole = lazy(() =>
  import("./surfaces/OperatorConsole").then((m) => ({
    default: m.OperatorConsole,
  })),
)
const TopologyWorkspace = lazy(() =>
  import("./surfaces/TopologyWorkspace").then((m) => ({
    default: m.TopologyWorkspace,
  })),
)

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

export interface ShellContextValue extends TenantDirectory {
  readonly scheme: ColorSchemePreference
  readonly setScheme: (next: ColorSchemePreference) => void
  readonly sessionVault: BrowserRamSessionVault | null
  readonly sessionState: BrowserSessionState
  readonly syncStatus: SyncRuntimeStatus
  readonly persona: ActivePersona
  readonly devAuthEnabled: boolean
  readonly selectedTenantId: string
  readonly setSelectedTenantId: (tenantId: string) => void
  readonly isAllTenantsAggregate: boolean
  readonly activeTenantId: string
  readonly effectiveTenantId: string
  readonly selectedMutationTenantId: string
  readonly switchPersona: (next: ActivePersona) => Promise<void>
  readonly signOut: () => Promise<void>
  readonly retryBootstrap: () => Promise<void>
}

const DEFAULT_SESSION_STATE: BrowserSessionState = {
  status: "PENDING",
  persona: PERSONA_PRESETS[0]!,
  devAuthEnabled: false,
  demoMode: false,
  oidcAuthenticated: false,
  errorMessage: null,
  vault: null,
}

const DEFAULT_SYNC_STATUS: SyncRuntimeStatus = {
  status: "LOADING",
  connectionMode: "disconnected",
  lastSyncedAtMs: null,
  errorMessage: null,
  storeEpochId: "",
  cryptoKeyPresent: false,
  usingPollingFallback: false,
}

const ShellContext = createContext<ShellContextValue>({
  scheme: "system",
  setScheme: () => {},
  sessionVault: null,
  sessionState: DEFAULT_SESSION_STATE,
  syncStatus: DEFAULT_SYNC_STATUS,
  persona: PERSONA_PRESETS[0]!,
  devAuthEnabled: false,
  selectedTenantId: "ALL",
  setSelectedTenantId: () => {},
  authorizedTenants: [],
  jitTargets: [],
  directoryStatus: "pending",
  refreshDirectory: async () => false,
  isAllTenantsAggregate: true,
  activeTenantId: "",
  effectiveTenantId: "",
  selectedMutationTenantId: "",
  switchPersona: async () => {},
  signOut: async () => {},
  retryBootstrap: async () => {},
})

export const useShellContext = () => useContext(ShellContext)

function WorkspaceLoadingCard(props: { readonly label?: string }) {
  return (
    <SessionPage title="OpenMSP">
      <ProgressBar
        label={props.label ?? "Loading your workspace"}
        indeterminate
      />
    </SessionPage>
  )
}

function SessionBootstrapErrorCard(props: {
  readonly errorMessage: string
  readonly onRetry: () => Promise<void>
}) {
  const [retrying, setRetrying] = useState(false)
  const handleRetry = async () => {
    setRetrying(true)
    try {
      await props.onRetry()
    } finally {
      setRetrying(false)
    }
  }

  return (
    <SessionPage
      title="Could not connect to OpenMSP"
      description="Check your connection and try again. If the problem continues, share the error below with your administrator."
    >
      <InlineAlert tone="error" message={props.errorMessage} />
      <Button
        variant="primary"
        disabled={retrying}
        onClick={() => void handleRetry()}
      >
        {retrying ? "Reconnecting…" : "Retry connection"}
      </Button>
    </SessionPage>
  )
}

function OidcSignInGateCard(props: {
  readonly returnToPath: string
  readonly expired?: boolean
  readonly notice?: string | null
  readonly resumeDevelopmentSession?: () => Promise<void>
}) {
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [starting, setStarting] = useState(false)

  const handleStartOidc = async () => {
    setErrorMsg(null)
    setStarting(true)
    try {
      if (props.resumeDevelopmentSession)
        return await props.resumeDevelopmentSession()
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
          : "Could not start sign-in. Try again.",
      )
      setStarting(false)
    }
  }

  return (
    <SessionPage
      title={
        props.expired ? "Your OpenMSP session expired" : "Sign in to OpenMSP"
      }
      description={
        props.resumeDevelopmentSession
          ? "Reconnect to the development workspace with the selected persona."
          : props.expired
            ? "Sign in again with your organization’s account to continue."
            : "Use your organization’s account. You’ll return to this page after signing in."
      }
    >
      {props.notice && !props.expired ? (
        <InlineAlert tone="warning" message={props.notice} />
      ) : null}
      {errorMsg ? (
        <InlineAlert
          tone="error"
          message={errorMsg}
          onDismiss={() => setErrorMsg(null)}
        />
      ) : null}
      <Button
        variant="primary"
        disabled={starting}
        onClick={() => void handleStartOidc()}
      >
        {props.resumeDevelopmentSession
          ? "Reconnect"
          : starting
            ? "Redirecting…"
            : "Continue to sign in"}
      </Button>
    </SessionPage>
  )
}

function SurfaceDisabledGateCard(props: { readonly surfaceLabel: string }) {
  return (
    <SessionPage
      title={`${props.surfaceLabel} is unavailable`}
      description="Your administrator has disabled this workspace on this site. Contact them for access."
    />
  )
}

function GuardedWorkspaceOutlet(props: {
  readonly sessionState: BrowserSessionState
  readonly retryBootstrap: () => Promise<void>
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

  const isAuthenticated = props.sessionState.status === "AUTHENTICATED"
  const persona = props.sessionState.persona

  useEffect(() => {
    if (isCallbackRoute || !isAuthenticated) {
      return
    }
    if (
      isPortalRoute &&
      authCfg.client_portal_enabled === false &&
      authCfg.operator_console_enabled !== false &&
      isWorkspaceEligibleRole(persona.role)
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
    if (isPortalOnlyRole(persona.role) && !isPortalRoute) {
      void navigate({ to: "/portal", replace: true })
      return
    }
    if (isComplianceAuditorRole(persona.role) && !isGovernanceRoute) {
      void navigate({ to: "/governance-audit", replace: true })
    }
  }, [
    isCallbackRoute,
    isPortalRoute,
    isGovernanceRoute,
    isAuthenticated,
    authCfg.client_portal_enabled,
    authCfg.operator_console_enabled,
    persona.role,
    navigate,
  ])

  if (isCallbackRoute) {
    return (
      <Suspense fallback={<WorkspaceLoadingCard label="Finishing sign-in" />}>
        <Outlet />
      </Suspense>
    )
  }

  if (props.sessionState.status === "PENDING") {
    return <WorkspaceLoadingCard label="Connecting to OpenMSP session" />
  }

  if (props.sessionState.status === "ERROR") {
    return (
      <SessionBootstrapErrorCard
        errorMessage={
          props.sessionState.errorMessage ??
          "Failed to connect to the OpenMSP control plane."
        }
        onRetry={props.retryBootstrap}
      />
    )
  }

  if (
    props.sessionState.status === "EXPIRED" ||
    props.sessionState.status === "SIGNED_OUT"
  ) {
    return (
      <OidcSignInGateCard
        returnToPath={`${pathname}${searchSuffix}`}
        expired={props.sessionState.status === "EXPIRED"}
        notice={props.sessionState.errorMessage}
        resumeDevelopmentSession={
          props.sessionState.devAuthEnabled ? props.retryBootstrap : undefined
        }
      />
    )
  }

  if (isPortalRoute && authCfg.client_portal_enabled === false) {
    return <SurfaceDisabledGateCard surfaceLabel="Client Portal" />
  }

  if (!isPortalRoute && authCfg.operator_console_enabled === false) {
    if (authCfg.client_portal_enabled !== false) {
      return (
        <Suspense
          fallback={<WorkspaceLoadingCard label="Loading Client Portal" />}
        >
          <ClientPortal />
        </Suspense>
      )
    }
    return <SurfaceDisabledGateCard surfaceLabel="Operator Console" />
  }

  if (isAuthenticated && isPortalOnlyRole(persona.role) && !isPortalRoute) {
    return (
      <Suspense
        fallback={<WorkspaceLoadingCard label="Loading Client Portal" />}
      >
        <ClientPortal />
      </Suspense>
    )
  }

  if (
    isAuthenticated &&
    isComplianceAuditorRole(persona.role) &&
    !isGovernanceRoute
  ) {
    return (
      <Suspense
        fallback={<WorkspaceLoadingCard label="Loading Governance Workspace" />}
      >
        <GovernanceAuditWorkspace initialTab="audit" />
      </Suspense>
    )
  }

  return (
    <Suspense fallback={<WorkspaceLoadingCard />}>
      <Outlet />
    </Suspense>
  )
}

function RootShell() {
  const location = useLocation()
  const [scheme, setSchemeState] =
    useState<ColorSchemePreference>(readStoredScheme)

  // W16: Single reactive session observable shared across tabs, expiry, and bootstrap errors
  const sessionState = useSyncExternalStore(
    subscribeSessionState,
    getSessionState,
    getSessionState,
  )
  const syncStatus = useSyncExternalStore(
    subscribeSyncStatus,
    getSyncRuntimeStatus,
    getSyncRuntimeStatus,
  )

  const persona = sessionState.persona
  const devAuth = sessionState.devAuthEnabled
  const sessionVault = sessionState.vault

  const [selectedTenantId, setSelectedTenantId] = useState<string>(
    persona.boundTenantId ?? "ALL",
  )
  const bootstrapInitiatedRef = useRef(false)

  const canQueryTenants =
    location.pathname !== "/auth/callback" &&
    sessionState.status === "AUTHENTICATED"

  const directory = useTenantDirectory(persona, canQueryTenants)
  const { authorizedTenants, directoryStatus } = directory
  const operator = isMspRole(persona.role) && !persona.boundTenantId
  const requested = persona.boundTenantId ?? selectedTenantId
  const selected = authorizedTenants.find((tenant) => tenant.id === requested)
  const activeTenantId =
    selected?.id ??
    (operator || persona.boundTenantId
      ? ""
      : (authorizedTenants.find((t) => !t.isProviderRootInfra)?.id ??
        authorizedTenants[0]?.id ??
        ""))
  const isAllTenantsAggregate = operator && !activeTenantId

  useEffect(() => {
    setSelectedTenantId(persona.boundTenantId ?? "ALL")
  }, [persona.actorId, persona.role, persona.boundTenantId])

  useEffect(() => {
    if (directoryStatus === "pending" || persona.boundTenantId) return
    if (operator && !selected && selectedTenantId !== "ALL") {
      setSelectedTenantId("ALL")
    } else if (
      !operator &&
      activeTenantId &&
      activeTenantId !== selectedTenantId
    ) {
      setSelectedTenantId(activeTenantId)
    }
  }, [
    directoryStatus,
    persona.boundTenantId,
    operator,
    selected,
    activeTenantId,
    selectedTenantId,
  ])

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
    if (location.pathname === "/auth/callback") {
      return
    }
    if (sessionState.status !== "PENDING" || bootstrapInitiatedRef.current) {
      return
    }
    bootstrapInitiatedRef.current = true
    bootstrapSyncEngine().catch(() => {
      // Error state is recorded in sessionState ("ERROR") for the retry screen.
    })
  }, [location.pathname, sessionState.status])

  const retryBootstrap = useCallback(async () => {
    bootstrapInitiatedRef.current = true
    await bootstrapSyncEngine({ force: true }).catch(() => {
      // Error remains surfaced on the SessionBootstrapErrorCard.
    })
  }, [])

  const switchPersona = useCallback(async (next: ActivePersona) => {
    setSelectedTenantId(next.boundTenantId ?? "ALL")
    await switchActivePersonaAndPurgeCaches(next).catch(() => {
      // The bootstrap error page lets the selected persona retry.
    })
  }, [])

  const signOut = useCallback(async () => {
    await logoutAndShredBrowserSession()
  }, [])

  return (
    <ShellContext.Provider
      value={{
        scheme,
        setScheme,
        sessionVault,
        sessionState,
        syncStatus,
        persona,
        devAuthEnabled: devAuth,
        selectedTenantId,
        setSelectedTenantId,
        ...directory,
        isAllTenantsAggregate,
        activeTenantId,
        effectiveTenantId: activeTenantId,
        selectedMutationTenantId: activeTenantId,
        switchPersona,
        signOut,
        retryBootstrap,
      }}
    >
      <AppThemeRoot scheme={scheme}>
        <GuardedWorkspaceOutlet
          key={
            location.pathname === "/auth/callback"
              ? "callback"
              : JSON.stringify([
                  persona.actorId,
                  persona.role,
                  persona.boundTenantId,
                ])
          }
          sessionState={sessionState}
          retryBootstrap={retryBootstrap}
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

function OnCallRouteView() {
  return <OnCallWorkspace />
}

function TopologyRouteView() {
  const search = topologyRoute.useSearch()
  return <TopologyWorkspace initialTargetUri={search.uri} />
}

function KnowledgeRouteView() {
  const search = knowledgeRoute.useSearch()
  return <KnowledgeWorkspace initialQuery={search.q} />
}

function BlueprintsSlaRouteView() {
  return <BlueprintsSlaWorkspace />
}

function IntegrationsRouteView() {
  return <IntegrationsWorkspace />
}

function GovernanceAuditRouteView() {
  return <GovernanceAuditWorkspace />
}

function PortalRouteView() {
  return <ClientPortal />
}

function AuthCallbackRouteView() {
  const search = authCallbackRoute.useSearch()
  return (
    <OidcCallbackView
      code={search.code}
      state={search.state}
      error={search.error}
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
  component: OnCallRouteView,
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
  component: BlueprintsSlaRouteView,
})

export const integrationsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/integrations",
  component: IntegrationsRouteView,
})

export const governanceAuditRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/governance-audit",
  component: GovernanceAuditRouteView,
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
  } => ({
    ...(typeof raw["code"] === "string" ? { code: raw["code"] } : {}),
    ...(typeof raw["state"] === "string" ? { state: raw["state"] } : {}),
    ...(typeof raw["error"] === "string" ? { error: raw["error"] } : {}),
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
