import { Button, ModalDialog } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import React, { useEffect, useLayoutEffect, useRef, useState } from "react"

import { useShellContext } from "../router"

export interface TenantScope {
  readonly activeTenantId: string
  readonly isAggregateScope: boolean
  readonly selectTarget: (tenantId: string) => void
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

function TargetSelection({ children }: WorkspaceProps) {
  const { persona, selectedTenantId, setSelectedTenantId, authorizedTenants } =
    useShellContext()
  const [target, setTarget] = useState("")
  const isAggregateScope = selectedTenantId === "ALL" && !persona.boundTenantId
  const requested = isAggregateScope ? target : selectedTenantId
  const activeTenantId =
    persona.boundTenantId ||
    (authorizedTenants.some((t) => t.id === requested) ? requested : "")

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
