import { Button, ModalDialog, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import React, {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from "react"

import { useShellContext } from "../router"
import { ui } from "./workspace.styles"

export interface TenantScope {
  readonly activeTenantId: string
  readonly isAggregateScope: boolean
  readonly selectTarget: (tenantId: string) => void
}

export function WorkspaceHeading({
  title,
  scope,
  onTargetChange,
  aggregateLabel,
}: {
  readonly aggregateLabel?: string
  readonly title: string
  readonly scope: TenantScope
  readonly onTargetChange: (tenantId: string) => void
}) {
  const { authorizedTenants } = useShellContext()
  const { activeTenantId, isAggregateScope } = scope
  const tenant = authorizedTenants.find((entry) => entry.id === activeTenantId)
  const targetId = useId()
  return (
    <div {...stylex.props(ui.rowBetween)}>
      <h1 {...stylex.props(ui.title)}>{title}</h1>
      {isAggregateScope ? (
        <section aria-label="Target tenant scope" {...stylex.props(ui.actions)}>
          <div {...stylex.props(ui.control)}>
            <label htmlFor={targetId} {...stylex.props(ui.controlLabel)}>
              Target Tenant
            </label>
            <select
              id={targetId}
              value={activeTenantId}
              onChange={(event) => onTargetChange(event.target.value)}
              {...stylex.props(ui.field)}
            >
              <option value="">Choose for this workspace</option>
              {authorizedTenants.map((entry) => (
                <option key={entry.id} value={entry.id}>
                  {entry.displayName} ({entry.id.slice(0, 8)})
                </option>
              ))}
            </select>
          </div>
          {tenant ? (
            <StatusBadge tone="healthy">
              Scoped: {tenant.displayName}
            </StatusBadge>
          ) : (
            <StatusBadge tone={aggregateLabel ? "neutral" : "warning"}>
              {aggregateLabel ?? "Aggregate Read-Only"}
            </StatusBadge>
          )}
        </section>
      ) : tenant ? (
        <span {...stylex.props(ui.meta)}>
          {tenant.displayName} <code>{tenant.id.slice(0, 8)}</code>
        </span>
      ) : null}
    </div>
  )
}

type WorkspaceProps = {
  readonly children: (scope: TenantScope) => React.ReactNode
}

export function TenantWorkspace({ children }: WorkspaceProps) {
  const { persona, selectedTenantId } = useShellContext()
  const identity = [
    persona.actorId,
    persona.role,
    persona.boundTenantId,
    selectedTenantId,
  ]
  return (
    <TargetSelection key={JSON.stringify(identity)}>{children}</TargetSelection>
  )
}

export type TenantTabProps<Tab extends string> = {
  readonly scope: TenantScope
  readonly activeTab: Tab
  readonly setActiveTab: (tab: Tab) => void
}

// Only navigation survives a tenant change. The editor and its drafts still
// belong to the exact actor and target selected by TenantWorkspace.
export function TabbedTenantWorkspace<Tab extends string>({
  initialTab,
  editor: Editor,
}: {
  readonly initialTab: Tab
  readonly editor: React.ComponentType<TenantTabProps<Tab>>
}) {
  const [activeTab, setActiveTab] = useState(initialTab)
  return (
    <TenantWorkspace>
      {(scope) => (
        <Editor
          scope={scope}
          activeTab={activeTab}
          setActiveTab={setActiveTab}
        />
      )}
    </TenantWorkspace>
  )
}

function TargetSelection({ children }: WorkspaceProps) {
  const { persona, selectedTenantId, setSelectedTenantId, authorizedTenants } =
    useShellContext()
  const [target, setTarget] = useState("")
  const isAggregateScope = selectedTenantId === "ALL" && !persona.boundTenantId
  const requested =
    persona.boundTenantId ?? (isAggregateScope ? target : selectedTenantId)
  const activeTenantId = authorizedTenants.some((t) => t.id === requested)
    ? requested
    : ""

  useEffect(() => {
    if (!activeTenantId) setTarget("")
  }, [activeTenantId])

  // Losing access must also unmount the old editor, even when a confirmation is open.
  return (
    <React.Fragment key={activeTenantId}>
      {children({
        activeTenantId,
        isAggregateScope,
        selectTarget: isAggregateScope ? setTarget : setSelectedTenantId,
      })}
    </React.Fragment>
  )
}

// A save only settles the edits present when it started, independently of other forms.
export function useDraft() {
  const [revision, setRevision] = useState<symbol | null>(null)
  return {
    dirty: revision !== null,
    edit: () => setRevision(Symbol()),
    saved: () =>
      setRevision((current) => (current === revision ? null : current)),
  }
}

const styles = stylex.create({
  actions: {
    display: "flex",
    justifyContent: "flex-end",
    gap: "0.75rem",
    flexWrap: "wrap",
  },
})

type Switch = { readonly tenantId: string; readonly apply: () => void }

export function useTenantSwitch(
  scope: TenantScope,
  dirty: boolean,
  workspace: string,
) {
  const { setSelectedTenantId, selectedTenantId, authorizedTenants } =
    useShellContext()
  const [pending, setPending] = useState<Switch | null>(null)
  // A delayed JIT approval may arrive after another edit or after leaving this workspace.
  const state = useRef<boolean | null>(null)
  useLayoutEffect(() => {
    state.current = dirty
    return () => {
      state.current = null
    }
  }, [dirty])
  const request = (change: Switch) => {
    if (state.current === null) return
    if (state.current) setPending(change)
    else change.apply()
  }
  const requestHeaderTenantChange = (tenantId: string, after?: () => void) => {
    if (tenantId === selectedTenantId) {
      after?.()
      return
    }
    request({
      tenantId,
      apply: () => {
        setSelectedTenantId(tenantId)
        after?.()
      },
    })
  }
  const requestTargetTenantChange = (tenantId: string) => {
    if (tenantId === scope.activeTenantId) return
    request({ tenantId, apply: () => scope.selectTarget(tenantId) })
  }
  const destination =
    pending?.tenantId === "ALL"
      ? "All Authorized Tenants"
      : (authorizedTenants.find((t) => t.id === pending?.tenantId)
          ?.displayName ??
        (pending?.tenantId || "aggregate view"))
  const switchDialog = (
    <ModalDialog
      open={pending !== null}
      onClose={() => setPending(null)}
      title={`Discard Unsaved ${workspace} Drafts?`}
      allowBackdropDismiss={false}
    >
      <p>
        Switching to {destination} will discard unsaved changes in this
        workspace.
      </p>
      <div {...stylex.props(styles.actions)}>
        <Button data-autofocus="true" onClick={() => setPending(null)}>
          Keep Editing
        </Button>
        <Button
          variant="danger"
          onClick={() => {
            setPending(null)
            pending?.apply()
          }}
        >
          Discard Drafts &amp; Switch
        </Button>
      </div>
    </ModalDialog>
  )
  return { requestTargetTenantChange, requestHeaderTenantChange, switchDialog }
}
