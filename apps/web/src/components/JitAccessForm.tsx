import { Code } from "@connectrpc/connect"
import { timestampDate } from "@bufbuild/protobuf/wkt"
import {
  JitGrantState,
  RpcCallError,
  type Tenant,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useQueryClient } from "@tanstack/react-query"
import React, { useId, useState } from "react"

import { useShellContext } from "../router"
import {
  activateJitScope,
  isTenantEphemeralInRam,
  purgeTenantScopeFromClient,
  runWithResilientRpc,
} from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { accessDuration } from "../runtime/time"
import { ui } from "./workspace.styles"

type Result = { message: string; active: boolean }
type Props = {
  readonly onResult: (result: Result) => void
} & (
  | { readonly tenant: Tenant; readonly onClose: () => void }
  | { readonly onDirty: (dirty: boolean) => void }
)

export function JitAccessForm(props: Props) {
  const queryClient = useQueryClient()
  const { persona, selectedTenantId, setSelectedTenantId, authorizedTenants } =
    useShellContext()
  const id = useId()
  const commands = useCommandAttempts(persona.actorId)
  const [selected, setSelected] = useState("")
  const [ticket, setTicket] = useState("")
  const [reason, setReason] = useState("")
  const [error, setError] = useState("")
  const restricted = authorizedTenants.filter(
    (t) =>
      t.autonomyGovernance?.requireJitForMsp || isTenantEphemeralInRam(t.id),
  )
  const tenant =
    "tenant" in props ? props.tenant : restricted.find((t) => t.id === selected)
  const ceiling = tenant?.autonomyGovernance?.maxJitDurationSecs ?? 0
  const durationSeconds = ceiling > 0 ? Math.min(1800, ceiling) : 1800
  const pending = commands.pending("access")
  const ready = !!tenant && !!ticket.trim() && !!reason.trim()

  const edit = (nextTicket: string, nextReason: string) => {
    setError("")
    setTicket(nextTicket)
    setReason(nextReason)
    if ("onDirty" in props) props.onDirty(Boolean(nextTicket || nextReason))
  }

  const refreshTenants = () =>
    Promise.all(
      ["tenants", "portal-tenants"].map((key) =>
        queryClient.invalidateQueries({ queryKey: [key] }),
      ),
    )

  const request = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!tenant || !ready || pending) return
    const tenantId = tenant.id
    setError("")
    try {
      const result = await commands.run(
        "access",
        {
          tenantId,
          verifiedWorkItemId: ticket.trim(),
          justification: reason.trim(),
          durationSeconds,
        },
        async (body, signal): Promise<Result> => {
          const grant = await runWithResilientRpc(
            "PartyService.RequestJitElevation",
            (c, rpcSignal) =>
              c.party.requestJitElevation(body, { signal: rpcSignal }),
            signal,
          )
          if (grant.tenantId !== tenantId)
            throw new Error(
              "The response did not match this tenant. Access has not been confirmed.",
            )
          if (grant.state === JitGrantState.ACTIVE) {
            const expires = grant.expiresAt && timestampDate(grant.expiresAt)
            if (
              !expires ||
              !Number.isFinite(expires.getTime()) ||
              expires.getTime() <= Date.now()
            ) {
              throw new Error(
                "The grant has no valid time remaining. Check access before making another request.",
              )
            }
            try {
              await Promise.all([
                activateJitScope(tenantId, signal),
                refreshTenants(),
              ])
            } catch {
              throw new Error(
                "The grant was issued, but access could not be refreshed. Retry this request unchanged to check again.",
              )
            }
            return {
              active: true,
              message:
                "Access to " +
                tenant.displayName +
                " is active until " +
                expires.toLocaleString() +
                ".",
            }
          }
          const approval =
            grant.state === JitGrantState.PENDING_MSP_PEER_APPROVAL
              ? "MSP peer"
              : grant.state === JitGrantState.PENDING_CUSTOMER_LOCKBOX
                ? "customer"
                : null
          if (!approval || !grant.pendingApprovalRequestId.trim()) {
            throw new Error(
              "The server did not confirm the request status. Retry with the same details.",
            )
          }
          return {
            active: false,
            message:
              "Request " +
              grant.pendingApprovalRequestId +
              " for " +
              tenant.displayName +
              " is awaiting " +
              approval +
              " approval.",
          }
        },
      )
      if (!result) return
      edit("", "")
      props.onResult(result)
    } catch (err) {
      setError(
        err instanceof RpcCallError &&
          (err.code === Code.Unavailable || err.code === Code.DeadlineExceeded)
          ? err.message + ". Retry with the same details to check this request."
          : err instanceof Error
            ? err.message
            : "Could not confirm access. Retry with the same details.",
      )
    }
  }

  const revoke = async () => {
    if (!tenant || pending) return
    const tenantId = tenant.id
    setError("")
    try {
      const revoked = await commands.run(
        "access",
        { tenantId },
        async (body, signal) => {
          await runWithResilientRpc(
            "PartyService.RevokeJitElevation",
            (c, rpcSignal) =>
              c.party.revokeJitElevation(body, { signal: rpcSignal }),
            signal,
          )
          await Promise.all([
            purgeTenantScopeFromClient(tenantId),
            refreshTenants(),
          ])
          return true
        },
      )
      if (!revoked) return
      edit("", "")
      if (selectedTenantId === tenantId) setSelectedTenantId("ALL")
      props.onResult({
        active: false,
        message: "Temporary access to " + tenant.displayName + " was revoked.",
      })
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not confirm revocation.",
      )
    }
  }

  if (!("tenant" in props) && !restricted.length)
    return (
      <p {...stylex.props(ui.meta)}>
        None of your tenants require temporary access.
      </p>
    )

  return (
    <form onSubmit={request} {...stylex.props(ui.formStack)}>
      {"tenant" in props ? (
        <strong>{tenant?.displayName}</strong>
      ) : (
        <label htmlFor={id + "-tenant"} {...stylex.props(ui.label)}>
          <span>Tenant for temporary access</span>
          <select
            id={id + "-tenant"}
            disabled={pending}
            required
            value={tenant?.id ?? ""}
            onChange={(e) => {
              setSelected(e.target.value)
              edit("", "")
            }}
            {...stylex.props(ui.field, ui.full)}
          >
            <option value="">Choose a tenant</option>
            {restricted.map((t) => (
              <option key={t.id} value={t.id}>
                {t.displayName} ({t.id.slice(0, 8)})
              </option>
            ))}
          </select>
        </label>
      )}
      <p {...stylex.props(ui.description)}>
        Request up to {accessDuration(durationSeconds)} of access. The reference
        and reason are recorded in the audit log.
      </p>
      <label htmlFor={id + "-ticket"} {...stylex.props(ui.label)}>
        <span>Active ticket key, ticket ID or alarm ID</span>
        <input
          id={id + "-ticket"}
          required
          disabled={!tenant || pending}
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="none"
          spellCheck={false}
          data-autofocus={"tenant" in props ? "" : undefined}
          value={ticket}
          onChange={(e) => edit(e.target.value, reason)}
          {...stylex.props(ui.field, ui.full)}
        />
      </label>
      <label htmlFor={id + "-reason"} {...stylex.props(ui.label)}>
        <span>Reason for access</span>
        <textarea
          id={id + "-reason"}
          required
          disabled={!tenant || pending}
          autoComplete="off"
          value={reason}
          onChange={(e) => edit(ticket, e.target.value)}
          {...stylex.props(ui.field, ui.textarea)}
        />
      </label>
      {error && <InlineAlert tone="error" message={error} />}
      {pending && (
        <p role="status" {...stylex.props(ui.meta)}>
          Waiting for confirmation. Closing this view will not withdraw the
          request.
        </p>
      )}
      <div {...stylex.props(ui.actions)}>
        <Button type="submit" variant="primary" disabled={!ready || pending}>
          Request access
        </Button>
        {"onClose" in props ? (
          !pending && <Button onClick={props.onClose}>Cancel</Button>
        ) : (
          <Button
            variant="danger"
            disabled={
              !tenant || pending || tenant.autonomyGovernance?.requireJitForMsp
            }
            onClick={() => void revoke()}
          >
            Revoke my access
          </Button>
        )}
      </div>
    </form>
  )
}
