export type EventPage<T> = { events: T[]; next: string; total: number }

// Read pages in order. A repeated ID or non-advancing cursor means the
// caller needs a fresh read before it can present a continuous history.
export function collectEvents<T>(
  pages: readonly EventPage<T>[],
  id: (row: T) => string,
  name: string,
) {
  const ids = new Set<string>()
  const cursors = new Set<string>()
  const rows: T[] = []
  const changed = () => new Error(name + " changed. Refresh to try again.")
  for (const page of pages) {
    if (page.next && (!page.events.length || cursors.has(page.next)))
      throw changed()
    cursors.add(page.next)
    for (const event of page.events) {
      const key = id(event)
      if (!key || ids.has(key)) throw changed()
      ids.add(key)
      rows.push(event)
    }
  }
  return { rows, total: pages[0]?.total ?? 0 }
}
