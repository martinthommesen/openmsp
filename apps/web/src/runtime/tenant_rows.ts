type Row = { id: string; tenantId: string }
type Page = { pageToken: string; pageSize: number; includeTotalCount: true }

export async function tenantRows<T extends Row>(
  tenant: string,
  fetchPage: (page: Page) => Promise<{
    rows: readonly T[]
    page?: { nextPageToken?: string; totalCount?: bigint } | undefined
  }>,
): Promise<T[]> {
  const items: T[] = []
  const seen = new Set<string>()
  const ids = new Set<string>()
  let pageToken = ""
  let total: bigint | undefined
  do {
    if (seen.has(pageToken))
      throw new Error("Repeated page. Refresh to try again.")
    seen.add(pageToken)
    const { rows, page } = await fetchPage({
      pageToken,
      pageSize: 250,
      includeTotalCount: true,
    })
    for (const row of rows) {
      if (ids.has(row.id))
        throw new Error(
          "The list changed during loading. Refresh to try again.",
        )
      ids.add(row.id)
      if (row.tenantId === tenant) items.push(row)
    }
    pageToken = page?.nextPageToken ?? ""
    total ??= page?.totalCount
    if (total !== undefined) {
      if (
        (page?.totalCount !== undefined && page.totalCount !== total) ||
        (pageToken ? BigInt(ids.size) >= total : BigInt(ids.size) !== total)
      ) {
        throw new Error(
          "The list changed during loading. Refresh to try again.",
        )
      }
    }
    if (pageToken && !rows.length)
      throw new Error("Incomplete list. Refresh to try again.")
  } while (pageToken)
  return items
}
