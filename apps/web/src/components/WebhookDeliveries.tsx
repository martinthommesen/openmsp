import type { HubSubscription } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query"
import { useId, useRef, useState } from "react"
import { describeEvents } from "../runtime/webhook_events"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import {
  inventoryStyles,
  type useIntegrationInventory,
} from "./IntegrationInventory"
import { LoadMore } from "./LoadMore"
import { EventTime } from "./EventTime"
import { ui } from "./workspace.styles"

function destination(sub: HubSubscription) {
  try {
    const { origin, pathname } = new URL(sub.callbackUrl)
    return origin + pathname
  } catch {
    return "Invalid destination"
  }
}

type Props = {
  tenantId: string
  tenantName: string
  inventory: ReturnType<typeof useIntegrationInventory>["subscriptions"]
  onRemove: (id: string) => Promise<void>
  canManage: boolean
  active: boolean
  selection: string
  onSelect: (id: string) => void
  announce: (message: string) => void
}

export function WebhookDeliveries({
  tenantId,
  tenantName,
  inventory,
  onRemove,
  canManage,
  active,
  selection,
  onSelect,
  announce,
}: Props) {
  const { persona } = useShellContext()
  const client = useQueryClient()
  const selectId = useId()
  const subscriptions = inventory.items
  const selector = useRef<HTMLSelectElement>(null)
  const list = useRef<HTMLOListElement>(null)
  const selected = subscriptions.find((sub) => sub.id === selection)
  const rules =
    selected && describeEvents(selected.tmfApiCode, selected.queryFilter)
  const commands = useCommandAttempts(tenantId)
  const [review, setReview] = useState<{
    sub: HubSubscription
    action: "remove" | "replay"
  } | null>(null)
  const [error, setError] = useState("")
  const [notice, setNotice] = useState<{ id: string; text: string } | null>(
    null,
  )
  const message = notice?.id === selected?.id ? notice?.text : ""
  const busy = !!review && commands.pending(review.action + ":" + review.sub.id)
  const removing = review?.action === "remove"
  const current =
    review &&
    review.sub.id === selected?.id &&
    review.sub.tmfApiCode === selected.tmfApiCode &&
    review.sub.callbackUrl === selected.callbackUrl &&
    review.sub.queryFilter === selected.queryFilter &&
    review.sub.active === selected.active
  const queryKey = [
    "integrations-deliveries",
    persona.actorId,
    persona.role,
    tenantId,
    selected?.id,
  ]
  const history = useInfiniteQuery({
    queryKey,
    enabled: !!selected && active,
    gcTime: 0,
    staleTime: 0,
    refetchOnWindowFocus: "always",
    initialPageParam: "",
    queryFn: async ({ pageParam, signal }) => {
      if (!selected) throw new Error("Select a subscription first.")
      const response = await runWithResilientRpc(
        "EventHubService.ListWebhookDeliveries",
        (c, rpcSignal) =>
          c.eventHub.listWebhookDeliveries(
            {
              tenantId,
              subscriptionId: selected.id,
              page: { pageSize: 25, pageToken: pageParam },
            },
            { signal: rpcSignal },
          ),
        signal,
      )
      if (
        response.deliveries.some((item) => item.subscriptionId !== selected.id)
      )
        throw new Error("Delivery history did not match the subscription.")
      return response
    },
    getNextPageParam: (page) => page.page?.nextPageToken || undefined,
  })
  const deliveries = history.data?.pages.flatMap((p) => p.deliveries) ?? []
  const canReplay =
    selected?.active &&
    canManage &&
    !history.isLoading &&
    !history.isRefetching &&
    !history.isLoadingError &&
    !history.isRefetchError &&
    !inventory.stale
  const canConfirm =
    current && canManage && !busy && !inventory.stale && (removing || canReplay)
  function open(sub: HubSubscription, action: "remove" | "replay") {
    setReview({ sub, action })
    setError("")
    setNotice(null)
  }
  async function confirm() {
    if (!review || !canConfirm) return
    setError("")
    const slot = review.action + ":" + review.sub.id
    const target = { tenantId, subscriptionId: review.sub.id }
    try {
      if (removing) {
        const result = await commands.run(
          slot,
          target,
          async (body, signal) => {
            const { auditSeal } = await runWithResilientRpc(
              "EventHubService.UnregisterHubSubscription",
              (c, s) =>
                c.eventHub.unregisterHubSubscription(body, { signal: s }),
              signal,
            )
            if (
              auditSeal?.tenantId !== tenantId ||
              auditSeal.action !== "hub.unsubscribed" ||
              auditSeal.targetUri !== "openmsp://hub/" + target.subscriptionId
            )
              throw new Error(
                "Removal was not confirmed. Retry with this subscription or refresh the list.",
              )
            return auditSeal
          },
        )
        if (!result) return
        setReview(null)
        await onRemove(target.subscriptionId)
        return
      }
      const result = await commands.run(slot, target, (body, signal) =>
        runWithResilientRpc(
          "EventHubService.ReplayDeadLetterDeliveries",
          (c, rpcSignal) =>
            c.eventHub.replayDeadLetterDeliveries(body, {
              signal: rpcSignal,
            }),
          signal,
        ),
      )
      if (!result) return
      setReview(null)
      const text =
        result.requeuedCount === 0
          ? "No dead letters to replay."
          : "Requeued " +
            result.requeuedCount +
            (result.requeuedCount === 1 ? " delivery." : " deliveries.")
      announce(text)
      setNotice({ id: review.sub.id, text })
      await client.invalidateQueries({ queryKey })
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Request failed. Retry for this subscription.",
      )
    }
  }
  return (
    <>
      <label htmlFor={selectId} {...stylex.props(ui.label)}>
        Subscription
        <select
          ref={selector}
          id={selectId}
          {...stylex.props(ui.field, ui.full)}
          disabled={busy}
          value={selected?.id ?? ""}
          onChange={(e) => {
            onSelect(e.target.value)
            setNotice(null)
          }}
        >
          {(!selected ||
            subscriptions.length > 1 ||
            inventory.query.hasNextPage) && (
            <option value="">Choose a subscription</option>
          )}
          {subscriptions.map((sub) => (
            <option key={sub.id} value={sub.id}>
              {sub.tmfApiCode} · {sub.id.slice(-8)} · {destination(sub)}
            </option>
          ))}
        </select>
      </label>
      <LoadMore
        query={inventory.query}
        count={subscriptions.length}
        active={active}
        noun="subscriptions"
        focus={() => selector.current?.focus()}
      />
      {selection && !selected && (
        <InlineAlert
          tone="warning"
          message={
            inventory.query.hasNextPage
              ? "The selected subscription is outside these results. Load more subscriptions or choose another."
              : "The selected subscription is no longer listed. Choose another."
          }
        />
      )}
      {selected && (
        <>
          <div {...stylex.props(ui.formStack, ui.wrap)}>
            <div {...stylex.props(ui.rowBetween)}>
              <div {...stylex.props(ui.buttonRow)}>
                <strong>{selected.tmfApiCode}</strong>
                {rules ? (
                  <StatusBadge tone={selected.active ? "healthy" : "neutral"}>
                    {selected.active ? "Active" : "Paused"}
                  </StatusBadge>
                ) : (
                  <StatusBadge tone="warning">Needs review</StatusBadge>
                )}
              </div>
              {canManage && (
                <Button
                  compact
                  disabled={inventory.stale || busy}
                  onClick={() => open(selected, "remove")}
                >
                  Unsubscribe
                </Button>
              )}
            </div>
            <div {...stylex.props(ui.mono, ui.wrap)}>
              {destination(selected)}
            </div>
            {rules ? (
              <p {...stylex.props(ui.meta)}>{rules}</p>
            ) : (
              <InlineAlert
                tone="warning"
                message="This API or filter no longer matches new events. Review the history before replacing this subscription."
              />
            )}
          </div>
          <div {...stylex.props(ui.rowBetween)}>
            <h3 {...stylex.props(ui.heading)}>Delivery queue</h3>
            <div {...stylex.props(ui.buttonRow)}>
              <Button
                compact
                disabled={history.isFetching || busy}
                onClick={() => void history.refetch()}
              >
                {history.isLoadingError || history.isRefetchError
                  ? "Retry"
                  : "Refresh"}
              </Button>
              {canManage && (
                <Button
                  compact
                  disabled={!canReplay || busy}
                  onClick={() => open(selected, "replay")}
                >
                  Replay Dead Letters
                </Button>
              )}
            </div>
          </div>
          {message && <InlineAlert tone="healthy" message={message} />}
          {history.isLoadingError || history.isRefetchError ? (
            <InlineAlert
              tone="error"
              message="Could not refresh deliveries. Retry to see the latest status."
            />
          ) : history.isLoading ? (
            <p {...stylex.props(ui.meta)}>Loading deliveries…</p>
          ) : !deliveries.length ? (
            <p {...stylex.props(ui.meta)}>
              No deliveries yet for this subscription.
            </p>
          ) : null}
          {deliveries.length > 0 && (
            <ol
              ref={list}
              role="list"
              aria-label="Webhook deliveries"
              {...stylex.props(inventoryStyles.list)}
            >
              {deliveries.map((d) => (
                <li
                  tabIndex={-1}
                  key={String(d.id)}
                  {...stylex.props(inventoryStyles.row)}
                >
                  <div {...stylex.props(ui.rowBetween)}>
                    <strong>Delivery #{String(d.id)}</strong>
                    <StatusBadge
                      tone={
                        d.status === "delivered"
                          ? "healthy"
                          : d.status === "dead_letter"
                            ? "critical"
                            : "warning"
                      }
                    >
                      {d.status === "delivered"
                        ? "Delivered"
                        : d.status === "dead_letter"
                          ? "Dead letter"
                          : d.status === "pending"
                            ? "Pending"
                            : d.status || "Unknown"}
                    </StatusBadge>
                  </div>
                  <p {...stylex.props(ui.meta)}>
                    Sequence {String(d.jetstreamSeq)} · {d.attemptCount}{" "}
                    {d.attemptCount === 1 ? "attempt" : "attempts"}
                    {d.lastHttpStatus
                      ? " · HTTP " + d.lastHttpStatus
                      : d.attemptCount > 0 && d.status !== "delivered"
                        ? " · No HTTP response"
                        : ""}
                  </p>
                  {d.status === "pending" && d.nextAttemptAt && (
                    <p {...stylex.props(ui.meta)}>
                      Next attempt <EventTime at={d.nextAttemptAt} />
                    </p>
                  )}
                </li>
              ))}
            </ol>
          )}
          <LoadMore
            query={history}
            count={deliveries.length}
            active={active}
            noun="deliveries"
            focus={(index) =>
              list.current?.querySelectorAll("li")[index]?.focus()
            }
          />
        </>
      )}
      <ModalDialog
        open={!!review}
        onClose={() => {
          if (!busy) setReview(null)
        }}
        title={
          removing ? "Remove webhook subscription?" : "Replay dead letters?"
        }
        allowBackdropDismiss={false}
      >
        {review && (
          <div {...stylex.props(ui.formStack, ui.wrap)}>
            {removing ? (
              <p>
                Stop sending {review.sub.tmfApiCode} events for{" "}
                <strong>{tenantName}</strong> to this receiver? This deletes the
                subscription, queued deliveries and delivery history. Requests
                already sent may still arrive.
              </p>
            ) : (
              <p>
                Requeue all failed {review.sub.tmfApiCode} deliveries marked as
                dead letters for <strong>{tenantName}</strong> on this
                subscription, including earlier pages. Delivery can start
                immediately.
              </p>
            )}
            <div {...stylex.props(ui.mono, ui.wrap)}>
              {destination(review.sub)}
            </div>
            <p {...stylex.props(ui.meta)}>Subscription {review.sub.id}</p>
            {review.sub.queryFilter && (
              <p {...stylex.props(ui.meta)}>
                {describeEvents(
                  review.sub.tmfApiCode,
                  review.sub.queryFilter,
                ) ?? review.sub.queryFilter}
              </p>
            )}
            {error && <InlineAlert tone="error" message={error} />}
            {!current && (
              <InlineAlert
                tone="warning"
                message="This subscription changed or is no longer available."
              />
            )}
            {(inventory.query.isRefetchError ||
              (!removing && history.isRefetchError)) && (
              <InlineAlert
                tone="warning"
                message="Close this dialog and refresh the subscription before continuing."
              />
            )}
            <div {...stylex.props(ui.buttonRow)}>
              <Button
                data-autofocus
                disabled={busy}
                onClick={() => setReview(null)}
              >
                Cancel
              </Button>
              <Button
                variant={removing ? "danger" : "primary"}
                disabled={!canConfirm}
                onClick={() => void confirm()}
              >
                {removing
                  ? busy
                    ? "Removing…"
                    : "Confirm removal"
                  : busy
                    ? "Requeuing…"
                    : "Confirm replay"}
              </Button>
            </div>
          </div>
        )}
      </ModalDialog>
    </>
  )
}
