import { AutonomyTier, JitGrantState } from "@openmsp/rpc-contracts"
import {
  Button,
  type ColorSchemePreference,
  KbdShortcut,
  ModalDialog,
  StatusBadge,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useLiveQuery } from "@tanstack/react-db"
import { useQueryClient } from "@tanstack/react-query"
import { Link, useLocation, useNavigate } from "@tanstack/react-router"
import React, { useEffect, useId, useState } from "react"

import { useShellContext } from "../router"
import {
  beginOidcPkceAuthorizeFlow,
  getControlPlaneAuthConfig,
  isComplianceAuditorRole,
  PERSONA_PRESETS,
  refreshCollectionsFromStream,
  runWithResilientRpc,
  workItemsCollection,
} from "../runtime/openmsp_data"

export const OPERATOR_PRIMARY_ROUTES = [
  { to: "/triage", label: "Triage" },
  { to: "/on-call", label: "On-Call" },
  { to: "/topology", label: "Topology" },
  { to: "/knowledge", label: "Knowledge" },
  { to: "/blueprints-sla", label: "Blueprints & SLA" },
  { to: "/integrations", label: "Integrations" },
  { to: "/governance-audit", label: "Governance & Audit" },
] as const

const styles = stylex.create({
  headerWrap: {
    display: "flex",
    flexDirection: "column",
    backgroundColor: tokens.bgSurface,
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  topBar: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.75rem",
    flexWrap: "wrap",
    paddingBlock: "0.5625rem",
    paddingInline: "1rem",
  },
  brandCluster: {
    display: "flex",
    alignItems: "center",
    gap: "0.625rem",
    flexWrap: "wrap",
  },
  appTitle: {
    margin: 0,
    fontSize: "0.9375rem",
    fontWeight: 700,
    letterSpacing: "-0.01em",
  },
  controlCluster: {
    display: "flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  inlineControlGroup: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.375rem",
  },
  inlineControlLabel: {
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
    whiteSpace: "nowrap",
  },
  select: {
    minHeight: "1.9375rem",
    paddingBlock: "0.25rem",
    paddingInline: "0.5625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgSurface,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.78125rem",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  primaryNav: {
    display: "flex",
    alignItems: "center",
    gap: "0.25rem",
    flexWrap: "wrap",
    paddingInline: "1rem",
    borderTopWidth: "1px",
    borderTopStyle: "solid",
    borderTopColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
  },
  navLink: {
    display: "inline-flex",
    alignItems: "center",
    minHeight: "2.1875rem",
    paddingInline: "0.75rem",
    marginBottom: "-1px",
    borderBottomWidth: "2px",
    borderBottomStyle: "solid",
    borderBottomColor: "transparent",
    color: tokens.textSecondary,
    textDecoration: "none",
    fontSize: "0.78125rem",
    fontWeight: 550,
    whiteSpace: "nowrap",
    ":hover": {
      color: tokens.textPrimary,
      backgroundColor: tokens.bgSubtle,
    },
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineOffset: "-2px",
      outlineColor: tokens.focusRing,
    },
  },
  navLinkCurrent: {
    color: tokens.textPrimary,
    fontWeight: 650,
    borderBottomColor: tokens.accent,
  },
  portalLink: {
    display: "inline-flex",
    alignItems: "center",
    minHeight: "1.9375rem",
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    color: tokens.textPrimary,
    textDecoration: "none",
    fontSize: "0.78125rem",
    fontWeight: 550,
    ":hover": {
      backgroundColor: tokens.bgSubtle,
    },
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  fieldLabel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
  },
  input: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "2.125rem",
    paddingBlock: "0.375rem",
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.8125rem",
  },
  formStack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.625rem",
  },
  paletteList: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    marginTop: "0.625rem",
  },
  buttonRow: {
    display: "flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
})

const formatTierShort = (tier: AutonomyTier | undefined) => {
  switch (tier) {
    case AutonomyTier.AUTONOMY_TIER_0_OBSERVE:
      return "Tier 0 Observe"
    case AutonomyTier.AUTONOMY_TIER_1_SUPERVISED:
      return "Tier 1 Supervised"
    case AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT:
      return "Tier 2 Autopilot"
    case AutonomyTier.AUTONOMY_TIER_3_AUTONOMOUS:
      return "Tier 3 Autonomous"
    default:
      return "Disabled"
  }
}

export function OperatorShellHeader(props: {
  readonly onTenantChange?: (tenantId: string, after?: () => void) => void
  readonly onBannerMessage?: (banner: {
    readonly tone: "info" | "error"
    readonly message: string
  }) => void
}) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const location = useLocation()
  const {
    scheme,
    setScheme,
    sessionVault,
    syncStatus,
    persona,
    devAuthEnabled,
    selectedTenantId,
    setSelectedTenantId,
    authorizedTenants,
    isAllTenantsAggregate,
    effectiveTenantId,
    switchPersona,
    signOut,
  } = useShellContext()

  const authCfg = getControlPlaneAuthConfig()
  const isAuditor = isComplianceAuditorRole(persona.role)
  const visiblePrimaryRoutes = isAuditor
    ? OPERATOR_PRIMARY_ROUTES.filter((r) => r.to === "/governance-audit")
    : OPERATOR_PRIMARY_ROUTES

  const personaSelectId = useId()
  const tenantSelectId = useId()
  const schemeSelectId = useId()
  const paletteInputId = useId()
  const jitTicketInputId = useId()
  const jitReasonInputId = useId()

  const [paletteOpen, setPaletteOpen] = useState(false)
  const [paletteQuery, setPaletteQuery] = useState("")
  const [jitModalTenantId, setJitModalTenantId] = useState<string | null>(null)
  const [jitTicketKey, setJitTicketKey] = useState("ND-SEC-881")
  const [jitReason, setJitReason] = useState(
    "Investigate sovereign airgap alert ND-SEC-881",
  )

  const { data: liveWorkItems } = useLiveQuery(workItemsCollection)
  const tenants = authorizedTenants

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        (e.metaKey || e.ctrlKey) &&
        !e.altKey &&
        e.key.toLowerCase() === "k"
      ) {
        e.preventDefault()
        setPaletteOpen((prev) => !prev)
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [])

  const requestTenant = (tenantId: string, after?: () => void) => {
    if (props.onTenantChange) props.onTenantChange(tenantId, after)
    else {
      setSelectedTenantId(tenantId)
      after?.()
    }
  }

  const handleTenantSelect = (nextTenantId: string) => {
    if (nextTenantId !== "ALL") {
      const tenant = tenants.find((t) => t.id === nextTenantId)
      if (
        persona.role === "msp_operator" &&
        tenant?.autonomyGovernance?.requireJitForMsp
      ) {
        setJitModalTenantId(nextTenantId)
        return
      }
    }
    requestTenant(nextTenantId)
  }

  const handleRequestJit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!jitModalTenantId) return
    try {
      const res = await runWithResilientRpc(
        "PartyService.RequestJitElevation",
        (c, signal) =>
          c.party.requestJitElevation(
            {
              tenantId: jitModalTenantId,
              verifiedWorkItemId: jitTicketKey,
              durationSeconds: 1800,
              justification: jitReason,
            },
            { signal },
          ),
      )
      const isPending = res.state !== JitGrantState.ACTIVE
      props.onBannerMessage?.({
        tone: "info",
        message: isPending
          ? `JIT Break-Glass pending approval (${res.pendingApprovalRequestId}) on ${res.tenantId}.`
          : `JIT Break-Glass granted on ${res.tenantId} (audit seal ${res.auditSeal?.entryHash.slice(0, 14) ?? "verified"}).`,
      })
      if (!isPending) {
        requestTenant(jitModalTenantId)
      }
      setJitModalTenantId(null)
      await queryClient.invalidateQueries({ queryKey: ["tenants"] })
      await refreshCollectionsFromStream()
    } catch (err) {
      props.onBannerMessage?.({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "JIT break-glass verification failed",
      })
    }
  }

  const handleOidcSignIn = async () => {
    try {
      const redirectUri = `${window.location.origin}/auth/callback`
      const searchSuffix =
        typeof location.searchStr === "string" ? location.searchStr : ""
      const flow = await beginOidcPkceAuthorizeFlow({
        redirectUri,
        returnToPath: `${location.pathname}${searchSuffix}`,
      })
      window.location.assign(flow.authorizationUrl)
    } catch (err) {
      props.onBannerMessage?.({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "Failed to start OIDC PKCE login",
      })
    }
  }

  const currentPath =
    location.pathname === "/" ? "/triage" : location.pathname

  const syncBadgeMeta = (() => {
    switch (syncStatus.status) {
      case "LIVE":
      case "VERIFIED_EMPTY":
        return {
          tone: "accent" as const,
          label: syncStatus.usingPollingFallback
            ? "ConnectRPC Live (Polling)"
            : "ConnectRPC Live",
        }
      case "STALE":
        return { tone: "warning" as const, label: "Sync Stale" }
      case "SYNC_ERROR":
        return { tone: "critical" as const, label: "Sync Failed" }
      case "DEMO":
        return { tone: "neutral" as const, label: "Demo Mode" }
      default:
        return { tone: "neutral" as const, label: "Connecting Sync" }
    }
  })()

  return (
    <>
      <header {...stylex.props(styles.headerWrap)}>
        <div {...stylex.props(styles.topBar)}>
          <div {...stylex.props(styles.brandCluster)}>
            <h1 {...stylex.props(styles.appTitle)}>OpenMSP Command Console</h1>
            <StatusBadge tone={syncBadgeMeta.tone}>
              {syncBadgeMeta.label}
            </StatusBadge>
            <StatusBadge
              tone={
                syncStatus.cryptoKeyPresent || sessionVault?.cryptoKeyPresent
                  ? "healthy"
                  : "neutral"
              }
            >
              {syncStatus.cryptoKeyPresent || sessionVault?.cryptoKeyPresent
                ? "RAM AES-256-GCM Vault"
                : "RAM Vault Pending"}
            </StatusBadge>
          </div>

          <div {...stylex.props(styles.controlCluster)}>
            {devAuthEnabled ? (
              <div {...stylex.props(styles.inlineControlGroup)}>
                <label
                  htmlFor={personaSelectId}
                  {...stylex.props(styles.inlineControlLabel)}
                >
                  Persona
                </label>
                <select
                  id={personaSelectId}
                  value={persona.actorId}
                  onChange={(e) => {
                    const next =
                      PERSONA_PRESETS.find(
                        (p) => p.actorId === e.target.value,
                      ) ?? PERSONA_PRESETS[0]!
                    void switchPersona(next)
                  }}
                  {...stylex.props(styles.select)}
                >
                  {PERSONA_PRESETS.map((p) => (
                    <option key={p.actorId} value={p.actorId}>
                      {p.displayName}
                    </option>
                  ))}
                </select>
              </div>
            ) : sessionVault?.oidcAuthenticated ? (
              <div {...stylex.props(styles.inlineControlGroup)}>
                <StatusBadge tone="healthy">{persona.displayName}</StatusBadge>
                <Button compact onClick={() => void signOut()}>
                  Sign Out
                </Button>
              </div>
            ) : (
              <Button
                compact
                variant="primary"
                onClick={() => void handleOidcSignIn()}
              >
                Sign in with OIDC
              </Button>
            )}

            <div {...stylex.props(styles.inlineControlGroup)}>
              <label
                htmlFor={tenantSelectId}
                {...stylex.props(styles.inlineControlLabel)}
              >
                Tenant
              </label>
              <select
                id={tenantSelectId}
                value={
                  persona.role === "msp_operator"
                    ? selectedTenantId
                    : effectiveTenantId
                }
                onChange={(e) => handleTenantSelect(e.target.value)}
                {...stylex.props(styles.select)}
              >
                {persona.role === "msp_operator" ? (
                  <option value="ALL">All Authorized Tenants</option>
                ) : null}
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.displayName} ({formatTierShort(t.defaultAutonomyTier)}
                    {t.autonomyGovernance?.requireJitForMsp
                      ? ", JIT Lockbox"
                      : ""}
                    )
                  </option>
                ))}
              </select>
              {isAllTenantsAggregate ? (
                <StatusBadge tone="neutral">Aggregate Read-Only</StatusBadge>
              ) : null}
            </div>

            <Button compact onClick={() => setPaletteOpen(true)}>
              Commands <KbdShortcut keys="⌘K" />
            </Button>

            {!isAuditor && authCfg.client_portal_enabled !== false ? (
              <Link to="/portal" {...stylex.props(styles.portalLink)}>
                Client Portal
              </Link>
            ) : null}

            <div {...stylex.props(styles.inlineControlGroup)}>
              <label
                htmlFor={schemeSelectId}
                {...stylex.props(styles.inlineControlLabel)}
              >
                Theme
              </label>
              <select
                id={schemeSelectId}
                value={scheme}
                onChange={(e) =>
                  setScheme(e.target.value as ColorSchemePreference)
                }
                {...stylex.props(styles.select)}
              >
                <option value="system">System</option>
                <option value="light">Light</option>
                <option value="dark">Dark</option>
              </select>
            </div>
          </div>
        </div>

        <nav aria-label="Primary" {...stylex.props(styles.primaryNav)}>
          {visiblePrimaryRoutes.map((route) => {
            const isCurrent = currentPath === route.to
            return (
              <Link
                key={route.to}
                to={route.to}
                aria-current={isCurrent ? "page" : undefined}
                {...stylex.props(
                  styles.navLink,
                  isCurrent && styles.navLinkCurrent,
                )}
              >
                {route.label}
              </Link>
            )
          })}
        </nav>
      </header>

      <ModalDialog
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        title="Command Palette"
      >
        <search>
          <label htmlFor={paletteInputId} {...stylex.props(styles.fieldLabel)}>
            <span>Jump to workspace or work item</span>
            <input
              id={paletteInputId}
              type="search"
              autoFocus
              data-autofocus=""
              value={paletteQuery}
              onChange={(e) => setPaletteQuery(e.target.value)}
              placeholder="Search routes or FB-INC-1042"
              {...stylex.props(styles.input)}
            />
          </label>
        </search>
        <div {...stylex.props(styles.paletteList)}>
          {visiblePrimaryRoutes
            .filter(
              (r) =>
                !paletteQuery.trim() ||
                r.label.toLowerCase().includes(paletteQuery.toLowerCase()),
            )
            .map((r) => (
              <Button
                key={r.to}
                onClick={() => {
                  setPaletteOpen(false)
                  setPaletteQuery("")
                  void navigate({ to: r.to })
                }}
              >
                Open {r.label}
              </Button>
            ))}
          {!isAuditor
            ? (liveWorkItems ?? [])
                .filter(
                  (wi) =>
                    !paletteQuery.trim() ||
                    `${wi.displayKey} ${wi.title}`
                      .toLowerCase()
                      .includes(paletteQuery.toLowerCase()),
                )
                .slice(0, 5)
                .map((wi) => (
                  <Button
                    key={wi.id}
                    onClick={() => {
                      setPaletteOpen(false)
                      setPaletteQuery("")
                      const openItem = () => {
                        void navigate({
                          to: "/triage",
                          search: { item: wi.id, q: "" },
                        })
                      }
                      if (
                        persona.role === "msp_operator" &&
                        selectedTenantId !== "ALL" &&
                        selectedTenantId !== wi.tenantId
                      ) {
                        requestTenant("ALL", openItem)
                      } else {
                        openItem()
                      }
                    }}
                  >
                    {wi.displayKey}: {wi.title}
                  </Button>
                ))
            : null}
        </div>
      </ModalDialog>

      <ModalDialog
        open={jitModalTenantId !== null}
        onClose={() => setJitModalTenantId(null)}
        allowBackdropDismiss={false}
        title="Ticket-Verified JIT Break-Glass"
      >
        <form onSubmit={handleRequestJit} {...stylex.props(styles.formStack)}>
          <label htmlFor={jitTicketInputId} {...stylex.props(styles.fieldLabel)}>
            <span>Active Incident Display Key or UUID</span>
            <input
              id={jitTicketInputId}
              type="text"
              autoFocus
              data-autofocus=""
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={jitTicketKey}
              onChange={(e) => setJitTicketKey(e.target.value)}
              {...stylex.props(styles.input)}
            />
          </label>
          <label htmlFor={jitReasonInputId} {...stylex.props(styles.fieldLabel)}>
            <span>Forensic Audit Justification</span>
            <input
              id={jitReasonInputId}
              type="text"
              value={jitReason}
              onChange={(e) => setJitReason(e.target.value)}
              {...stylex.props(styles.input)}
            />
          </label>
          <div {...stylex.props(styles.buttonRow)}>
            <Button type="submit" variant="primary">
              Verify Ticket &amp; Elevate (30m)
            </Button>
            <Button onClick={() => setJitModalTenantId(null)}>Cancel</Button>
          </div>
        </form>
      </ModalDialog>
    </>
  )
}
