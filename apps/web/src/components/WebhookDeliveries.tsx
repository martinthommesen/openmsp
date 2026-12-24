import { timestampDate } from "@bufbuild/protobuf/wkt"
import type { HubSubscription } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useInfiniteQuery, useQueryClient } from "@tanstack/react-query"
import { useId, useState } from "react"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { ui } from "./workspace.styles"

function destination(sub: HubSubscription) {
  return sub.callbackUrl.split(/[?#]/)[0]
}

type Props = {
  tenantId: string
  tenantName: string
  subscriptions: HubSubscription[]
  canManage: boolean
  active: boolean
  selection: string
  onSelect: (id: string) => void
  announce: (message: string) => void
}

export function WebhookDeliveries({
  tenantId,
  tenantName,
  subscriptions,
  canManage,
  active,
  selection,
  onSelect,
  announce,
}: Props) {
  const { persona } = useShellContext()
  const client = useQueryClient()
  const selectId = useId()
  const selected = subscriptions.find((sub) => sub.id === selection)
  const commands = useCommandAttempts(tenantId)
  const [review, setReview] = useState<HubSubscription | null>(null)
  const [error, setError] = useState("")
  const [notice, setNotice] = useState<{ id: string; text: string } | null>(
    null,
  )
  const message = notice?.id === selected?.id ? notice?.text : ""
  const replaying = !!review && commands.pending(review.id)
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
    initialPageParam: "",
    queryFn: async ({ pageParam, signal }) => {
      if (!selected) throw new Error("Select a subscription first.")
      return runWithResilientRpc(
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
    },
    getNextPageParam: (page) => page.page?.nextPageToken || undefined,
  })
  const deliveries = (history.data?.pages ?? [])
    .flatMap((page) => page.deliveries)
    .filter((item) => item.subscriptionId === selected?.id)
  const canReplay = selected?.active && canManage && !history.isError
  async function replay() {
    if (!review || review.id !== selected?.id || !canReplay || replaying) return
    setError("")
    try {
      const result = await commands.run(
        review.id,
        { tenantId, subscriptionId: review.id },
        (body, signal) =>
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
      setNotice({ id: review.id, text })
      await client.invalidateQueries({ queryKey })
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Replay failed. Retry for this subscription.",
      )
    }
  }
  return (
    <>
      <label htmlFor={selectId} {...stylex.props(ui.label)}>
        Subscription
        <select
          id={selectId}
          {...stylex.props(ui.field, ui.full)}
          disabled={replaying}
          value={selected?.id ?? ""}
          onChange={(e) => {
            onSelect(e.target.value)
            setNotice(null)
          }}
        >
          {(!selected || subscriptions.length > 1) && (
            <option value="">Choose a subscription</option>
          )}
          {subscriptions.map((sub) => (
            <option key={sub.id} value={sub.id}>
              {sub.tmfApiCode} · {destination(sub)} · {sub.id.slice(-8)}
            </option>
          ))}
        </select>
      </label>
      {selected && (
        <>
          <div {...stylex.props(ui.listItem)}>
            <div {...stylex.props(ui.rowBetween)}>
              <strong>{selected.tmfApiCode}</strong>
              <StatusBadge tone={selected.active ? "healthy" : "neutral"}>
                {selected.active ? "Active" : "Paused"}
              </StatusBadge>
            </div>
            <div {...stylex.props(ui.mono)}>{destination(selected)}</div>
            <p {...stylex.props(ui.meta)}>
              {selected.queryFilter
                ? "Filter · " + selected.queryFilter
                : "All events for this API"}
            </p>
          </div>
          <div {...stylex.props(ui.rowBetween)}>
            <h3 {...stylex.props(ui.heading)}>Delivery queue</h3>
            <div {...stylex.props(ui.buttonRow)}>
              <Button
                compact
                disabled={history.isFetching || replaying}
                onClick={() => void history.refetch()}
              >
                {history.isError ? "Retry" : "Refresh"}
              </Button>
              {canManage && (
                <Button
                  compact
                  disabled={!canReplay || replaying || history.isLoading}
                  onClick={() => {
                    setReview(selected)
                    setError("")
                    setNotice(null)
                  }}
                >
                  Replay Dead Letters
                </Button>
              )}
            </div>
          </div>
          {message && <InlineAlert tone="healthy" message={message} />}
          {history.isError ? (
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
          {deliveries.map((d) => (
            <div key={String(d.id)} {...stylex.props(ui.listItem)}>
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
                  Next attempt {timestampDate(d.nextAttemptAt).toLocaleString()}
                </p>
              )}
            </div>
          ))}
          {history.hasNextPage && (
            <Button
              compact
              disabled={history.isFetching}
              onClick={() => void history.fetchNextPage()}
            >
              {history.isFetchingNextPage ? "Loading…" : "Load more deliveries"}
            </Button>
          )}
        </>
      )}
      <ModalDialog
        open={!!review}
        onClose={() => {
          if (!replaying) setReview(null)
        }}
        title="Replay dead letters?"
        allowBackdropDismiss={false}
      >
        {review && (
          <div {...stylex.props(ui.formStack)}>
            <p>
              Requeue all failed {review.tmfApiCode} deliveries marked as dead
              letters for <strong>{tenantName}</strong> on this subscription,
              including earlier pages. Delivery can start immediately.
            </p>
            <div {...stylex.props(ui.mono)}>{destination(review)}</div>
            <p {...stylex.props(ui.meta)}>Subscription {review.id}</p>
            {error && <InlineAlert tone="error" message={error} />}
            {selected?.id !== review.id && (
              <InlineAlert
                tone="warning"
                message="This subscription is no longer available."
              />
            )}
            <div {...stylex.props(ui.buttonRow)}>
              <Button disabled={replaying} onClick={() => setReview(null)}>
                Cancel
              </Button>
              <Button
                variant="primary"
                disabled={!canReplay || replaying || selected?.id !== review.id}
                onClick={() => void replay()}
              >
                {replaying ? "Requeuing…" : "Confirm replay"}
              </Button>
            </div>
          </div>
        )}
      </ModalDialog>
    </>
  )
}
