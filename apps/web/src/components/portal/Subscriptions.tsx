import { useQuery } from "@tanstack/react-query"
import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import { WorkItemKind } from "@openmsp/rpc-contracts"
import * as stylex from "@stylexjs/stylex"
import { useId, useMemo } from "react"
import {
  isTerminalWorkItemState,
  runWithResilientRpc,
  type ActivePersona,
  type WorkItemRow,
} from "../../runtime/openmsp_data"
import { topologyScope } from "../../runtime/topology"
import { ui } from "../workspace.styles"

const styles = stylex.create({
  row: {
    display: "flex",
    gap: "0.5rem",
    flexWrap: "wrap",
    alignItems: "center",
    justifyContent: "space-between",
    fontSize: "0.875rem",
  },
  note: { fontWeight: 400, overflowWrap: "anywhere" },
})

export function usePortalServices(persona: ActivePersona, tenantId: string) {
  const query = useQuery({
    queryKey: [...topologyScope(persona, tenantId), "portal-services"],
    enabled: !!tenantId,
    queryFn: ({ signal }) =>
      runWithResilientRpc(
        "TopologyService.ListPortalServices",
        (c, rpcSignal) =>
          c.topology.listPortalServices({ tenantId }, { signal: rpcSignal }),
        { signal },
      ),
  })
  const checking = query.isFetching || query.isPending
  const services = query.data?.services ?? []
  const refresh = () => void query.refetch()
  // Never turn an unverified reference into an empty one. Even a temporary
  // change to the payload would give a lost-response retry a new key.
  function association(uri: string) {
    const missing = !!uri && !services.some((s) => s.sidUri === uri)
    const problem = !uri
      ? undefined
      : checking
        ? "Checking the selected subscription…"
        : query.isError
          ? "We couldn’t check this subscription. Refresh services or choose no specific service."
          : missing
            ? "This organization is no longer subscribed to this service. Choose a current service or no specific service."
            : undefined
    return { uri, services, missing, problem, checking, failed: query.isError }
  }
  return { services, checking, failed: query.isError, refresh, association }
}
type Subscriptions = ReturnType<typeof usePortalServices>
export type ServiceSelection = ReturnType<Subscriptions["association"]>

export function ServiceAssociation({
  label,
  selection,
  disabled,
  onChange,
}: {
  label: string
  selection: ServiceSelection
  disabled: boolean
  onChange: (uri: string) => void
}) {
  const id = useId()
  const { uri, services, checking, failed, problem, missing } = selection
  if (!services.length && !uri) return null
  const invalid = !!problem && !checking
  return (
    <div {...stylex.props(ui.label)}>
      <label htmlFor={id}>{label} (optional)</label>
      <select
        id={id}
        value={uri}
        disabled={disabled || checking}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={invalid}
        aria-describedby={id + "-hint"}
        {...stylex.props(ui.field, ui.full)}
      >
        <option value="">No specific service</option>
        {missing && (
          <option disabled value={uri}>
            Previous selection · {uri}
          </option>
        )}
        {services.map((service) => (
          <option key={service.sidUri} value={service.sidUri} disabled={failed}>
            {service.displayName || service.sidUri}
          </option>
        ))}
      </select>
      <span
        role="status"
        id={id + "-hint"}
        {...stylex.props(invalid ? ui.error : ui.meta, styles.note)}
      >
        {problem ??
          "Links this request to an existing service. The service stays unchanged."}
      </span>
    </div>
  )
}

export function SubscriptionList({
  subscriptions,
  tickets,
}: {
  subscriptions: Subscriptions
  tickets: readonly WorkItemRow[]
}) {
  const { checking, services, failed, refresh } = subscriptions
  const affected = useMemo(() => {
    const ids = new Set<string>()
    for (const item of tickets) {
      if (
        item.kind === WorkItemKind.TROUBLE_TICKET &&
        !isTerminalWorkItemState(item.lifecycleState)
      )
        for (const uri of item.impactedCfsUris) ids.add(uri)
    }
    return ids
  }, [tickets])
  return (
    <>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 id="portal-services" tabIndex={-1} {...stylex.props(ui.heading)}>
          Subscribed services
        </h2>
        <Button compact disabled={checking} onClick={refresh}>
          {checking ? "Checking services…" : "Refresh services"}
        </Button>
      </div>
      {failed ? (
        <InlineAlert
          tone="error"
          message={
            services.length
              ? "Could not refresh services. Showing the last successful list."
              : "Could not load subscriptions. You can still open a ticket without a service."
          }
        />
      ) : null}
      {!failed && !checking && !services.length && (
        <p {...stylex.props(ui.meta)}>
          This organization has no subscriptions yet.
        </p>
      )}
      {services.map((service) => {
        const linked = affected.has(service.sidUri)
        return (
          <div key={service.sidUri} {...stylex.props(styles.row)}>
            <div {...stylex.props(ui.wrap)}>
              <strong>{service.displayName || service.sidUri}</strong>
              {service.displayName &&
                service.displayName !== service.sidUri && (
                  <div {...stylex.props(ui.meta)}>{service.sidUri}</div>
                )}
            </div>
            {linked && <StatusBadge tone="warning">Open incident</StatusBadge>}
          </div>
        )
      })}
    </>
  )
}
