import { Button, InlineAlert } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useLayoutEffect, useRef } from "react"
import { ui } from "./workspace.styles"

type MoreQuery = {
  hasNextPage: boolean
  isFetching: boolean
  isFetchingNextPage: boolean
  isFetchNextPageError: boolean
  isRefetchError: boolean
  fetchNextPage: (options: { cancelRefetch: boolean }) => Promise<unknown>
}

export function LoadMore({
  query,
  count,
  noun,
  active,
  focus,
}: {
  query: MoreQuery
  count: number
  noun: string
  active: boolean
  focus: (rowIndex: number) => void
}) {
  const pending = useRef<{ index: number; button: HTMLButtonElement } | null>(
    null,
  )
  useLayoutEffect(() => {
    if (!active) pending.current = null
    const request = pending.current
    if (!request || query.isFetching) return
    pending.current = null
    const current = document.activeElement
    if (current !== request.button && current !== document.body) return
    if (count > request.index) focus(request.index)
    else if (request.button.isConnected) request.button.focus()
    // The final page may be empty after a concurrent removal.
    else if (count) focus(count - 1)
  }, [active, count, query.isFetching, focus])
  if (!query.hasNextPage) return null
  return (
    <div {...stylex.props(ui.formStack)}>
      {query.isFetchNextPageError && (
        <InlineAlert
          tone="error"
          message={`Could not load more ${noun}. The items above are still available.`}
        />
      )}
      <div>
        <Button
          compact
          disabled={query.isFetching || query.isRefetchError}
          onClick={(e) => {
            pending.current = { index: count, button: e.currentTarget }
            void query.fetchNextPage({ cancelRefetch: false })
          }}
        >
          {query.isFetchingNextPage
            ? "Loading…"
            : query.isFetchNextPageError
              ? "Retry loading " + noun
              : "Load more " + noun}
        </Button>
      </div>
    </div>
  )
}
