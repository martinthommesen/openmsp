import type { Tenant } from "@openmsp/rpc-contracts"
import {
  AppThemeRoot,
  Button,
  type ColorSchemePreference,
  InlineAlert,
  ProgressBar,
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
  registerUiQueryCachePurgeListener,
  runWithResilientRpc,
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
  readonly sessionState: BrowserSessionState
  readonly syncStatus: SyncRuntimeStatus
  readonly persona: ActivePersona
  readonly devAuthEnabled: boolean
  readonly selectedTenantId: string
  readonly setSelectedTenantId: (tenantId: string) => void
  readonly authorizedTenants: ReadonlyArray<Tenant>
  readonly isAllTenantsAggregate: boolean
  readonly activeTenantId: string
  readonly effectiveTenantId: string
  readonly selectedMutationTenantId: string
  readonly switchPersona: (next: ActivePersona) => Promise<void>
  readonly signOut: () => Promise<void>
  readonly retryBootstrap: () => Promise<void>
  readonly notifyOidcSessionReady: (persona: ActivePersona) => void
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
  isAllTenantsAggregate: true,
  activeTenantId: "",
  effectiveTenantId: "",
  selectedMutationTenantId: "",
  switchPersona: async () => {},
  signOut: async () => {},
  retryBootstrap: async () => {},
  notifyOidcSessionReady: () => {},
})

export const useShellContext = () => useContext(ShellContext)

function WorkspaceLoadingCard(props: { readonly label?: string }) {
  return (
    <main {...stylex.props(gateStyles.page)}>
      <section {...stylex.props(gateStyles.card)}>
        <div {...stylex.props(gateStyles.header)}>
          <h1 {...stylex.props(gateStyles.title)}>OpenMSP</h1>
          <StatusBadge tone="neutral">Loading</StatusBadge>
        </div>
        <ProgressBar
          label={props.label ?? "Loading workspace module"}
          indeterminate
        />
      </section>
    </main>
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
    <main {...stylex.props(gateStyles.page)}>
      <section {...stylex.props(gateStyles.card)}>
        <div {...stylex.props(gateStyles.header)}>
          <h1 {...stylex.props(gateStyles.title)}>
            Control Plane Unavailable
          </h1>
          <StatusBadge tone="critical">Sync Offline</StatusBadge>
        </div>
        <InlineAlert
          tone="error"
          message={props.errorMessage}
        />
        <p {...stylex.props(gateStyles.body)}>
          OpenMSP does not fall back to synthetic demo records during outages.
          Retry once the control plane endpoint is reachable.
        </p>
        <div {...stylex.props(gateStyles.actions)}>
          <Button
            variant="primary"
            disabled={retrying}
            onClick={() => void handleRetry()}
          >
            {retrying ? "Retrying Connection..." : "Retry Connection"}
          </Button>
        </div>
      </section>
    </main>
  )
}

function OidcSignInGateCard(props: {
  readonly returnToPath: string
  readonly expired?: boolean
  readonly notice?: string | null
}) {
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
          <h1 {...stylex.props(gateStyles.title)}>
            {props.expired
              ? "OpenMSP Session Expired"
              : "OpenMSP Sign In Required"}
          </h1>
          <StatusBadge tone={props.expired ? "warning" : "accent"}>
            {props.expired ? "Re-Authentication Needed" : "OIDC PKCE S256"}
          </StatusBadge>
        </div>
        {props.notice ? (
          <InlineAlert
            tone={props.expired ? "warning" : "info"}
            message={props.notice}
          />
        ) : null}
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
            {starting ? "Redirecting to Identity Provider..." : "Sign in with OIDC"}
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
      <Suspense fallback={<WorkspaceLoadingCard label="Completing OIDC handshake" />}>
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
      />
    )
  }

  if (isPortalRoute && authCfg.client_portal_enabled === false) {
    return <SurfaceDisabledGateCard surfaceLabel="Client Portal" />
  }

  if (!isPortalRoute && authCfg.operator_console_enabled === false) {
    if (authCfg.client_portal_enabled !== false) {
      return (
        <Suspense fallback={<WorkspaceLoadingCard label="Loading Client Portal" />}>
          <ClientPortal scheme={props.scheme} onChangeScheme={props.setScheme} />
        </Suspense>
      )
    }
    return <SurfaceDisabledGateCard surfaceLabel="Operator Console" />
  }

  if (isAuthenticated && isPortalOnlyRole(persona.role) && !isPortalRoute) {
    return (
      <Suspense fallback={<WorkspaceLoadingCard label="Loading Client Portal" />}>
        <ClientPortal scheme={props.scheme} onChangeScheme={props.setScheme} />
      </Suspense>
    )
  }

  if (
    isAuthenticated &&
    isComplianceAuditorRole(persona.role) &&
    !isGovernanceRoute
  ) {
    return (
      <Suspense fallback={<WorkspaceLoadingCard label="Loading Governance Workspace" />}>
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
  const queryClient = useQueryClient()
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

  const tenantsQuery = useQuery({
    queryKey: ["tenants", persona.actorId, persona.role],
    enabled: canQueryTenants,
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "PartyService.ListAuthorizedTenants",
        (c, rpcSignal) =>
          c.party.listAuthorizedTenants({}, { signal: rpcSignal }),
        { signal },
      ),
  })

  const authorizedTenants = tenantsQuery.data?.tenants ?? []

  // W06: Never silently fall back to tenants[0] when MSP operator is in All Authorized Tenants aggregate view!
  const isAllTenantsAggregate =
    persona.role === "msp_operator" &&
    !persona.boundTenantId &&
    selectedTenantId === "ALL"

  const resolvedSingleTenantId =
    selectedTenantId !== "ALL" &&
    (authorizedTenants.length === 0 ||
      authorizedTenants.some((t) => t.id === selectedTenantId))
      ? selectedTenantId
      : persona.boundTenantId
        ? persona.boundTenantId
        : persona.role !== "msp_operator"
          ? (authorizedTenants.find((t) => !t.isProviderRootInfra)?.id ??
            authorizedTenants[0]?.id ??
            "")
          : ""

  const activeTenantId = isAllTenantsAggregate ? "" : resolvedSingleTenantId
  const effectiveTenantId = activeTenantId
  const selectedMutationTenantId = activeTenantId

  useEffect(() => {
    setSelectedTenantId(persona.boundTenantId ?? "ALL")
  }, [persona.actorId, persona.role, persona.boundTenantId])

  useEffect(() => {
    if (
      persona.role === "msp_operator" &&
      !persona.boundTenantId &&
      selectedTenantId !== "ALL" &&
      authorizedTenants.length > 0 &&
      !authorizedTenants.some((t) => t.id === selectedTenantId)
    ) {
      setSelectedTenantId("ALL")
      return
    }
    if (
      persona.role !== "msp_operator" &&
      resolvedSingleTenantId !== "" &&
      (selectedTenantId === "ALL" ||
        (authorizedTenants.length > 0 &&
          !authorizedTenants.some((t) => t.id === selectedTenantId)))
    ) {
      setSelectedTenantId(resolvedSingleTenantId)
    }
  }, [
    persona.role,
    persona.boundTenantId,
    resolvedSingleTenantId,
    selectedTenantId,
    authorizedTenants,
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

  const switchPersona = useCallback(
    async (next: ActivePersona) => {
      setSelectedTenantId(next.boundTenantId ?? "ALL")
      await switchActivePersonaAndPurgeCaches(next)
      queryClient.clear()
    },
    [queryClient],
  )

  const signOut = useCallback(async () => {
    await logoutAndShredBrowserSession()
    queryClient.clear()
  }, [queryClient])

  const notifyOidcSessionReady = useCallback(
    (nextPersona: ActivePersona) => {
      setSelectedTenantId(nextPersona.boundTenantId ?? "ALL")
      queryClient.clear()
    },
    [queryClient],
  )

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
        authorizedTenants,
        isAllTenantsAggregate,
        activeTenantId,
        effectiveTenantId,
        selectedMutationTenantId,
        switchPersona,
        signOut,
        retryBootstrap,
        notifyOidcSessionReady,
      }}
    >
      <AppThemeRoot scheme={scheme}>
        <GuardedWorkspaceOutlet
          scheme={scheme}
          setScheme={setScheme}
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
