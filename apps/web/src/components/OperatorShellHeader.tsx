import { AutonomyTier, JitGrantState } from "@openmsp/rpc-contracts"
import { Button, KbdShortcut, ModalDialog, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useLiveQuery } from "@tanstack/react-db"
import { useQueryClient } from "@tanstack/react-query"
import { Link, useLocation, useNavigate } from "@tanstack/react-router"
import React, {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from "react"

import { AccountControls } from "./AccountControls"
import { ui } from "./workspace.styles"
import { useShellContext } from "../router"
import {
  getControlPlaneAuthConfig,
  isComplianceAuditorRole,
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
    backgroundColor: tokens.bgSurface,
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  toolbar: {
    boxSizing: "border-box",
    display: "flex",
    alignItems: "center",
    flexWrap: "wrap",
    gap: "0.625rem",
    paddingBlockStart: "0.75rem",
    paddingInline: "clamp(0.75rem, 2vw, 2rem)",
    marginInline: "auto",
    inlineSize: "min(100%, 108rem)",
  },
  compactToolbar: {
    paddingBlockEnd: "0.75rem",
    justifyContent: "space-between",
  },
  appTitle: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.5rem",
    fontSize: "1.125rem",
    fontWeight: 750,
    letterSpacing: "-0.025em",
  },
  tenant: {
    flex: "1 1 13rem",
  },
  tenantSelect: {
    flex: "1 1 auto",
    maxInlineSize: "23rem",
  },
  inline: {
    display: "contents",
  },
  menuButton: {
    anchorName: "--workspace-menu",
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    gap: "0.375rem",
    minBlockSize: "2.75rem",
    paddingInline: "0.75rem",
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderStrong,
    borderRadius: tokens.radiusSm,
    backgroundColor: tokens.bgSurface,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.875rem",
    fontWeight: 600,
    cursor: "pointer",
    ":hover": { backgroundColor: tokens.bgSubtle },
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineOffset: "2px",
      outlineColor: tokens.focusRing,
    },
  },
  popover: {
    position: "fixed",
    inset: "auto",
    insetBlockStart: stylex.firstThatWorks(
      "min(anchor(--workspace-menu bottom), 25dvh)",
      "min(4rem, 25dvh)",
    ),
    insetInlineEnd: "0.75rem",
    boxSizing: "border-box",
    margin: 0,
    marginBlockStart: "0.375rem",
    padding: "0.875rem",
    inlineSize: "min(25rem, 100dvw - 1.5rem)",
    maxBlockSize: "calc(75dvh - 1.125rem)",
    overflow: "auto",
    overscrollBehavior: "contain",
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderStrong,
    borderRadius: tokens.radiusLg,
    color: tokens.textPrimary,
    backgroundColor: tokens.bgSurface,
  },
  primaryNav: {
    minInlineSize: 0,
    flex: "1 1 100%",
    display: "flex",
    alignItems: "center",
    flexWrap: "wrap",
    gap: "0.25rem",
    borderTopWidth: "1px",
    borderTopStyle: "solid",
    borderTopColor: tokens.borderDefault,
  },
  stackedNav: {
    marginBlockStart: "0.75rem",
    paddingBlockStart: "0.5rem",
    flexDirection: "column",
    alignItems: "stretch",
  },
  navLink: {
    display: "inline-flex",
    alignItems: "center",
    minBlockSize: "2.625rem",
    paddingInline: "0.75rem",
    borderBottomWidth: "3px",
    borderBottomStyle: "solid",
    borderBottomColor: "transparent",
    color: tokens.textSecondary,
    textDecoration: "none",
    fontSize: "0.875rem",
    fontWeight: 550,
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
    fontWeight: 700,
    borderBottomColor: {
      default: tokens.accent,
      "@media (forced-colors: active)": "Highlight",
    },
  },
  portalLink: {
    marginInlineStart: "auto",
  },
  paletteList: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    marginTop: "0.625rem",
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
      return "Automation off"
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
    sessionVault,
    syncStatus,
    persona,
    selectedTenantId,
    setSelectedTenantId,
    authorizedTenants,
    effectiveTenantId,
  } = useShellContext()

  const authCfg = getControlPlaneAuthConfig()
  const isAuditor = isComplianceAuditorRole(persona.role)
  const visiblePrimaryRoutes = isAuditor
    ? OPERATOR_PRIMARY_ROUTES.filter((r) => r.to === "/governance-audit")
    : OPERATOR_PRIMARY_ROUTES

  const tenantSelectId = useId()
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

  const menuId = useId()
  const menu = useRef<HTMLDivElement>(null)
  const nav = useRef<HTMLElement>(null)
  const toolbar = useRef<HTMLDivElement>(null)
  const [compact, setCompact] = useState(false)
  const navWidth = useRef(0)
  const closeMenu = () => {
    if (
      menu.current?.hasAttribute("popover") &&
      menu.current.matches(":popover-open")
    )
      menu.current.hidePopover()
  }

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        (e.metaKey || e.ctrlKey) &&
        !e.altKey &&
        e.key.toLowerCase() === "k"
      ) {
        if (e.repeat || e.isComposing || e.defaultPrevented) return
        if (!paletteOpen && document.querySelector("dialog[open]")) return
        e.preventDefault()
        closeMenu()
        setPaletteOpen(!paletteOpen)
      }
    }
    window.addEventListener("keydown", onKeyDown)
    return () => window.removeEventListener("keydown", onKeyDown)
  }, [paletteOpen])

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

  useLayoutEffect(() => {
    const links = nav.current
    const bar = toolbar.current
    // Wrap the links in flow if native popovers are unavailable.
    if (
      !links ||
      !bar ||
      !("popover" in HTMLElement.prototype) ||
      typeof ResizeObserver === "undefined"
    )
      return

    const measure = () => {
      const style = getComputedStyle(bar)
      const available =
        bar.clientWidth -
        parseFloat(style.paddingInlineStart) -
        parseFloat(style.paddingInlineEnd)
      if (!compact) {
        const items = Array.from(links.children)
        const gap = parseFloat(getComputedStyle(links).columnGap)
        navWidth.current =
          items.reduce(
            (sum, item) => sum + item.getBoundingClientRect().width,
            0,
          ) +
          gap * Math.max(0, items.length - 1)
      }
      setCompact(available < Math.ceil(navWidth.current))
    }
    const observer = new ResizeObserver(measure)
    measure()
    observer.observe(bar)
    observer.observe(links)
    return () => observer.disconnect()
  }, [compact, isAuditor, authCfg.client_portal_enabled])

  const currentPath = location.pathname === "/" ? "/triage" : location.pathname

  const search = paletteQuery.trim().toLowerCase()
  const matchedRoutes = visiblePrimaryRoutes.filter((route) =>
    route.label.toLowerCase().includes(search),
  )
  const matchedItems = isAuditor
    ? []
    : (liveWorkItems ?? [])
        .filter((item) =>
          `${item.displayKey} ${item.title}`.toLowerCase().includes(search),
        )
        .slice(0, 5)

  const syncBadgeMeta = (() => {
    switch (syncStatus.status) {
      case "LIVE":
      case "VERIFIED_EMPTY":
        return {
          tone: "accent" as const,
          label: syncStatus.usingPollingFallback ? "Polling" : "Live",
        }
      case "STALE":
        return { tone: "warning" as const, label: "Sync Stale" }
      case "SYNC_ERROR":
        return { tone: "critical" as const, label: "Sync Failed" }
      case "DEMO":
        return { tone: "neutral" as const, label: "Demo Mode" }
      default:
        return { tone: "neutral" as const, label: "Connecting" }
    }
  })()

  return (
    <>
      <header {...stylex.props(styles.headerWrap)}>
        <div
          ref={toolbar}
          {...stylex.props(styles.toolbar, compact && styles.compactToolbar)}
        >
          <div {...stylex.props(ui.brand)}>
            <span {...stylex.props(styles.appTitle)}>OpenMSP</span>
            <StatusBadge tone={syncBadgeMeta.tone}>
              {syncBadgeMeta.label}
            </StatusBadge>
            <span {...stylex.props(ui.meta)}>
              {syncStatus.cryptoKeyPresent || sessionVault?.cryptoKeyPresent
                ? "Vault ready"
                : "Vault pending"}
            </span>
          </div>
          <div {...stylex.props(ui.control, styles.tenant)}>
            <label htmlFor={tenantSelectId} {...stylex.props(ui.controlLabel)}>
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
              {...stylex.props(ui.field, styles.tenantSelect)}
            >
              {persona.role === "msp_operator" ? (
                <option value="ALL">
                  {selectedTenantId === "ALL"
                    ? "Aggregate Read-Only · All tenants"
                    : "All authorized tenants"}
                </option>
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
          </div>
          {compact ? (
            <button
              type="button"
              popoverTarget={menuId}
              aria-controls={menuId}
              {...stylex.props(styles.menuButton)}
            >
              Menu
            </button>
          ) : null}
          <div
            id={menuId}
            ref={menu}
            popover={compact ? "auto" : undefined}
            {...stylex.props(compact ? styles.popover : styles.inline)}
          >
            <div {...stylex.props(ui.actions)}>
              <Button
                onClick={() => {
                  closeMenu()
                  setPaletteOpen(true)
                }}
              >
                Commands <KbdShortcut keys="Ctrl / ⌘ K" />
              </Button>
              <AccountControls
                onError={(message) =>
                  props.onBannerMessage?.({ tone: "error", message })
                }
              />
            </div>

            <nav
              aria-label="Primary"
              ref={nav}
              {...stylex.props(styles.primaryNav, compact && styles.stackedNav)}
            >
              {visiblePrimaryRoutes.map((route) => {
                const isCurrent = currentPath === route.to
                return (
                  <Link
                    key={route.to}
                    to={route.to}
                    aria-current={isCurrent ? "page" : undefined}
                    onClick={closeMenu}
                    {...stylex.props(
                      styles.navLink,
                      isCurrent && styles.navLinkCurrent,
                    )}
                  >
                    {route.label}
                  </Link>
                )
              })}
              {!isAuditor && authCfg.client_portal_enabled !== false ? (
                <Link
                  to="/portal"
                  onClick={closeMenu}
                  {...stylex.props(
                    styles.navLink,
                    !compact && styles.portalLink,
                  )}
                >
                  Client Portal
                </Link>
              ) : null}
            </nav>
          </div>
        </div>
      </header>

      <ModalDialog
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        title="Command Palette"
      >
        <search>
          <label htmlFor={paletteInputId} {...stylex.props(ui.label)}>
            <span>Jump to workspace or work item</span>
            <input
              id={paletteInputId}
              type="search"
              autoFocus
              data-autofocus=""
              value={paletteQuery}
              onChange={(e) => setPaletteQuery(e.target.value)}
              placeholder="Workspace, ticket key or summary"
              {...stylex.props(ui.field, ui.full)}
            />
          </label>
        </search>
        <div {...stylex.props(styles.paletteList)}>
          {matchedRoutes.length === 0 && matchedItems.length === 0 && (
            <p role="status" {...stylex.props(ui.meta)}>
              No matches. Try a workspace name or ticket key.
            </p>
          )}
          {matchedRoutes.map((r) => (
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
          {matchedItems.map((wi) => (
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
          ))}
        </div>
      </ModalDialog>

      <ModalDialog
        open={jitModalTenantId !== null}
        onClose={() => setJitModalTenantId(null)}
        allowBackdropDismiss={false}
        title="Ticket-Verified JIT Break-Glass"
      >
        <form onSubmit={handleRequestJit} {...stylex.props(ui.formStack)}>
          <label htmlFor={jitTicketInputId} {...stylex.props(ui.label)}>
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
              {...stylex.props(ui.field, ui.full)}
            />
          </label>
          <label htmlFor={jitReasonInputId} {...stylex.props(ui.label)}>
            <span>Forensic Audit Justification</span>
            <input
              id={jitReasonInputId}
              type="text"
              value={jitReason}
              onChange={(e) => setJitReason(e.target.value)}
              {...stylex.props(ui.field, ui.full)}
            />
          </label>
          <div {...stylex.props(ui.actions)}>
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
