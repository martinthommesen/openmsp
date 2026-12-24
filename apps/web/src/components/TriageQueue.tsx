import { SeverityLevel, WorkItemKind } from "@openmsp/rpc-contracts"
import {
  ResponsiveTableRegion,
  SortableTh,
  StatusBadge,
  VisuallyHidden,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  type SortingState,
  useReactTable,
} from "@tanstack/react-table"
import { useVirtualizer } from "@tanstack/react-virtual"
import React, {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react"

import {
  computeLiveSlaRemainingSecs,
  isTerminalWorkItemState,
  type WorkItemRow,
} from "../runtime/openmsp_data"
import { ui } from "./workspace.styles"

const NARROW = "@container (inline-size < 54rem)"
const styles = stylex.create({
  wrapper: {
    containerType: "inline-size",
    minInlineSize: 0,
  },
  compactSort: {
    display: { default: "none", [NARROW]: "flex" },
    alignItems: "center",
    gap: "0.625rem",
    marginBlockEnd: "0.625rem",
  },
  table: {
    inlineSize: "100%",
    borderCollapse: "separate",
    borderSpacing: 0,
    tableLayout: "fixed",
    display: { default: "table", [NARROW]: "block" },
  },
  head: { display: { default: "table-header-group", [NARROW]: "none" } },
  body: { display: { default: "table-row-group", [NARROW]: "block" } },
  spacer: { display: { default: "table-row", [NARROW]: "block" } },
  spacerTd: (height: number) => ({
    display: { default: "table-cell", [NARROW]: "block" },
    height: height + "px",
    padding: 0,
    borderWidth: 0,
  }),
  row: {
    display: { default: "table-row", [NARROW]: "grid" },
    gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1fr)",
    gap: "0.375rem 0.625rem",
    padding: { default: 0, [NARROW]: "0.75rem" },
    alignItems: "center",
    borderBottomWidth: { default: 0, [NARROW]: "1px" },
  },
  cell: {
    minInlineSize: 0,
    paddingBlock: { default: "0.625rem", [NARROW]: 0 },
    paddingInline: { default: "0.75rem", [NARROW]: 0 },
    fontSize: "0.8125rem",
    lineHeight: 1.4,
    overflowWrap: "anywhere",
    borderBottomWidth: { default: "1px", [NARROW]: 0 },
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
    textAlign: "start",
    fontWeight: 400,
  },
  summary: {
    gridColumn: "1 / -1",
    fontWeight: 600,
    fontSize: "0.875rem",
  },
  key: {
    fontFamily: tokens.fontMono,
    fontWeight: 650,
  },
  alignEnd: { textAlign: { default: "start", [NARROW]: "end" } },
  narrowLabel: { display: { default: "none", [NARROW]: "inline" } },
  detail: { color: tokens.textSecondary },
  empty: {
    padding: "1rem",
    textAlign: "center",
    color: tokens.textSecondary,
    display: { default: "table-cell", [NARROW]: "block" },
  },
  columnKey: { width: "15%" },
  columnPriority: { width: "12%" },
  columnSummary: { width: "24%" },
  columnTenant: { width: "12%" },
  columnType: { width: "11%" },
  columnState: { width: "13%" },
  columnSla: { width: "13%" },
})

const collator = new Intl.Collator("en", { numeric: true, sensitivity: "base" })
const columnHelper = createColumnHelper<
  WorkItemRow & { sortSeconds?: number | undefined }
>()
const kindName = (kind: WorkItemKind) =>
  kind === WorkItemKind.SERVICE_ORDER ? "Service Order" : "Incident Ticket"
const Clock = React.createContext(0)

function SlaCell({ item }: { readonly item: WorkItemRow }) {
  const remaining = computeLiveSlaRemainingSecs(item, React.useContext(Clock))
  if (remaining === null) return "No SLA"
  if (item.slaBreached)
    return <StatusBadge tone="critical">Breached</StatusBadge>
  return (
    formatDuration(remaining) + (item.slaClockRunning ? " active" : " paused")
  )
}

export const formatDuration = (secs: number) => {
  const clamped = Math.max(0, Math.floor(secs))
  const m = Math.floor(clamped / 60)
  const s = clamped % 60
  return `${m}m ${String(s).padStart(2, "0")}s`
}

export const severityTone = (sev: SeverityLevel) => {
  if (sev === SeverityLevel.CRITICAL || sev === SeverityLevel.MAJOR)
    return "critical" as const
  if (sev === SeverityLevel.MINOR || sev === SeverityLevel.WARNING)
    return "warning" as const
  return "healthy" as const
}

export function TriageQueue({
  filteredItems,
  activeWorkItem,
  tenantNameById,
  slaNowMs,
  syncState,
  selectWorkItem,
  setLiveStatus,
  onAcknowledge,
  onFocusQuorum,
  anyModalOpen,
}: {
  readonly filteredItems: WorkItemRow[]
  readonly activeWorkItem: WorkItemRow | undefined
  readonly tenantNameById: ReadonlyMap<string, string>
  readonly slaNowMs: number
  readonly syncState: string
  readonly selectWorkItem: (id: string) => void
  readonly setLiveStatus: (message: string) => void
  readonly onAcknowledge: (item: WorkItemRow) => void
  readonly onFocusQuorum: () => void
  readonly anyModalOpen: boolean
}) {
  const tableCaptionId = useId()
  const sortId = useId()
  const tableContainerRef = useRef<HTMLDivElement>(null)
  const header = useRef<HTMLTableSectionElement>(null)
  const rowRefs = useRef(new Map<string, HTMLTableRowElement>())
  const pendingFocusRowIdRef = useRef<string | null>(null)
  const [sorting, setSorting] = useState<SortingState>([
    { id: "priority", desc: false },
  ])
  const [headerHeight, setHeaderHeight] = useState(0)

  useLayoutEffect(() => {
    const element = header.current
    if (!element || typeof ResizeObserver === "undefined") return
    const observer = new ResizeObserver(() =>
      setHeaderHeight(element.offsetHeight),
    )
    observer.observe(element)
    setHeaderHeight(element.offsetHeight)
    return () => observer.disconnect()
  }, [])

  const columns = useMemo(
    () => [
      columnHelper.accessor("displayKey", {
        header: "Key",
        sortingFn: (a, b) =>
          collator.compare(a.original.displayKey, b.original.displayKey),
      }),
      columnHelper.accessor("priority", {
        header: "Priority",
        sortingFn: "basic",
        cell: (info) => (
          <StatusBadge tone={severityTone(info.row.original.severity)}>
            P{info.getValue()}
          </StatusBadge>
        ),
      }),
      columnHelper.accessor("title", {
        header: "Summary",
        sortingFn: (a, b) =>
          collator.compare(a.original.title, b.original.title),
      }),
      columnHelper.accessor("tenantId", {
        header: "Tenant",
        sortingFn: (a, b) =>
          collator.compare(
            tenantNameById.get(a.original.tenantId) ?? a.original.tenantId,
            tenantNameById.get(b.original.tenantId) ?? b.original.tenantId,
          ),
        cell: (info) => tenantNameById.get(info.getValue()) ?? info.getValue(),
      }),
      columnHelper.accessor("kind", {
        header: "Type",
        sortingFn: (a, b) =>
          collator.compare(
            kindName(a.original.kind),
            kindName(b.original.kind),
          ),
        cell: (info) => kindName(info.getValue()),
      }),
      columnHelper.accessor("lifecycleState", {
        header: "State",
        sortingFn: (a, b) =>
          collator.compare(
            a.original.lifecycleState,
            b.original.lifecycleState,
          ),
        cell: (info) => (
          <StatusBadge
            tone={
              isTerminalWorkItemState(info.getValue()) ? "healthy" : "neutral"
            }
          >
            {info.getValue()}
          </StatusBadge>
        ),
      }),
      columnHelper.accessor("sortSeconds", {
        id: "slaRemainingSecs",
        header: "SLA Clock",
        sortUndefined: "last",
        sortingFn: "basic",
        cell: (info) => <SlaCell item={info.row.original} />,
      }),
    ],
    [tenantNameById],
  )
  // A running timer can pass a paused one between server snapshots.
  const sortNow = sorting[0]?.id === "slaRemainingSecs" ? slaNowMs : undefined
  const data = useMemo(
    () =>
      sortNow === undefined
        ? filteredItems
        : filteredItems.map((item) => ({
            ...item,
            sortSeconds:
              computeLiveSlaRemainingSecs(item, sortNow) ?? undefined,
          })),
    [filteredItems, sortNow],
  )
  const table = useReactTable({
    data,
    getRowId: (item) => item.id,
    enableSortingRemoval: false,
    sortDescFirst: false,
    columns,
    state: { sorting },
    onSortingChange: (updater) => {
      const next = typeof updater === "function" ? updater(sorting) : updater
      setSorting(next)
      if (next[0]) {
        setLiveStatus(
          `Sorted triage queue by ${table.getColumn(next[0].id)?.columnDef.header ?? next[0].id}, ${next[0].desc ? "descending" : "ascending"}, ${filteredItems.length} rows`,
        )
      }
    },
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  })

  const { rows } = table.getRowModel()
  const getItemKey = useCallback((index: number) => rows[index]!.id, [rows])
  const rowVirtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => tableContainerRef.current,
    getItemKey,
    estimateSize: () => (headerHeight ? 48 : 142),
    scrollMargin: headerHeight,
    scrollPaddingStart: headerHeight,
    overscan: 6,
  })
  const virtualRows = rowVirtualizer.getVirtualItems()
  const totalSize = rowVirtualizer.getTotalSize()
  const paddingTop =
    virtualRows.length > 0
      ? Math.max(0, (virtualRows[0]?.start ?? 0) - headerHeight)
      : 0
  const paddingBottom =
    virtualRows.length > 0
      ? totalSize +
        headerHeight -
        (virtualRows[virtualRows.length - 1]?.end ?? 0)
      : 0

  const firstVisible = rowVirtualizer.range?.startIndex ?? 0
  const lastVisible = rowVirtualizer.range?.endIndex ?? rows.length - 1
  const activeInRange = rows
    .slice(firstVisible, lastVisible + 1)
    .some((row) => row.id === activeWorkItem?.id)

  // The next keyboard target can lie outside the rendered window.
  useEffect(() => {
    const targetId = pendingFocusRowIdRef.current
    if (!targetId) return
    const el = rowRefs.current.get(targetId)
    if (el) {
      el.focus()
      pendingFocusRowIdRef.current = null
    }
  }, [virtualRows, activeWorkItem?.id])

  const handleQueueKeyDown = (e: React.KeyboardEvent<HTMLTableElement>) => {
    if (anyModalOpen || e.metaKey || e.ctrlKey || e.altKey) {
      return
    }
    const targetEl = e.target as HTMLElement | null
    const tag = targetEl?.tagName
    if (
      tag === "INPUT" ||
      tag === "TEXTAREA" ||
      tag === "SELECT" ||
      tag === "BUTTON" ||
      targetEl?.isContentEditable
    ) {
      return
    }
    const keyLower = e.key.toLowerCase()
    if (
      keyLower === "j" ||
      keyLower === "k" ||
      e.key === "ArrowDown" ||
      e.key === "ArrowUp"
    ) {
      if (rows.length === 0) return
      e.preventDefault()
      const baseIdx = Number(
        targetEl?.closest("tr")?.dataset.index ?? firstVisible,
      )
      const moveDown = keyLower === "j" || e.key === "ArrowDown"
      const nextIdx = moveDown
        ? Math.min(rows.length - 1, baseIdx + 1)
        : Math.max(0, baseIdx - 1)
      const target = rows[nextIdx]?.original
      if (target) {
        selectWorkItem(target.id)
        pendingFocusRowIdRef.current = target.id
        rowVirtualizer.scrollToIndex(nextIdx, { align: "auto" })
        const existingEl = rowRefs.current.get(target.id)
        if (existingEl) {
          existingEl.focus()
          pendingFocusRowIdRef.current = null
        }
        setLiveStatus(`Selected ${target.displayKey}`)
      }
    } else if (keyLower === "s") {
      e.preventDefault()
      onFocusQuorum()
    } else if (
      keyLower === "a" &&
      activeWorkItem &&
      targetEl?.closest("tr")?.dataset.selected === "true" &&
      !e.repeat
    ) {
      e.preventDefault()
      onAcknowledge(activeWorkItem)
    }
  }

  const sorted = sorting[0]!
  return (
    <div {...stylex.props(styles.wrapper)}>
      <div {...stylex.props(styles.compactSort)}>
        <label htmlFor={sortId} {...stylex.props(ui.controlLabel)}>
          Sort by
        </label>
        <select
          id={sortId}
          value={sorted.id + (sorted.desc ? "-desc" : "-asc")}
          onChange={(event) => {
            const [id, dir] = event.target.value.split("-")
            if (id) table.setSorting([{ id, desc: dir === "desc" }])
          }}
          {...stylex.props(ui.field, ui.full)}
        >
          {table.getAllLeafColumns().map((column) => (
            <React.Fragment key={column.id}>
              <option value={column.id + "-asc"}>
                {String(column.columnDef.header)} ascending
              </option>
              <option value={column.id + "-desc"}>
                {String(column.columnDef.header)} descending
              </option>
            </React.Fragment>
          ))}
        </select>
      </div>
      <Clock.Provider value={slaNowMs}>
        <ResponsiveTableRegion
          ariaLabelledBy={tableCaptionId}
          maxHeight="clamp(16rem, 42dvh, 28rem)"
          containerRef={tableContainerRef}
        >
          <table
            aria-rowcount={rows.length + 1}
            onKeyDown={handleQueueKeyDown}
            {...stylex.props(styles.table)}
          >
            <VisuallyHidden as="caption" id={tableCaptionId}>
              Cross-tenant incident and service order triage queue
            </VisuallyHidden>
            <colgroup>
              <col {...stylex.props(styles.columnKey)} />
              <col {...stylex.props(styles.columnPriority)} />
              <col {...stylex.props(styles.columnSummary)} />
              <col {...stylex.props(styles.columnTenant)} />
              <col {...stylex.props(styles.columnType)} />
              <col {...stylex.props(styles.columnState)} />
              <col {...stylex.props(styles.columnSla)} />
            </colgroup>
            <thead ref={header} {...stylex.props(styles.head)}>
              {table.getHeaderGroups().map((hg) => (
                <tr key={hg.id}>
                  {hg.headers.map((header) => {
                    const sorted = header.column.getIsSorted()
                    const dir =
                      sorted === "asc"
                        ? "ascending"
                        : sorted === "desc"
                          ? "descending"
                          : "none"
                    return (
                      <SortableTh
                        key={header.id}
                        label={String(header.column.columnDef.header)}
                        sortDirection={dir}
                        onToggleSort={
                          header.column.getCanSort()
                            ? () => header.column.toggleSorting()
                            : undefined
                        }
                      />
                    )
                  })}
                </tr>
              ))}
            </thead>
            <tbody {...stylex.props(styles.body)}>
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={columns.length} {...stylex.props(styles.empty)}>
                    {syncState === "LOADING"
                      ? "Loading triage queue from control plane..."
                      : syncState === "SYNC_ERROR"
                        ? "Unable to load work items while sync is offline."
                        : "No matching work items in this scope."}
                  </td>
                </tr>
              ) : (
                <>
                  {paddingTop > 0 ? (
                    <tr aria-hidden="true" {...stylex.props(styles.spacer)}>
                      <td
                        colSpan={columns.length}
                        {...stylex.props(styles.spacerTd(paddingTop))}
                      />
                    </tr>
                  ) : null}
                  {(virtualRows.length > 0
                    ? virtualRows.map((vr) => ({
                        row: rows[vr.index]!,
                        rowIndex: vr.index,
                      }))
                    : rows.map((row, rowIndex) => ({ row, rowIndex }))
                  ).map(({ row, rowIndex }) => {
                    const isSelected = row.original.id === activeWorkItem?.id
                    const isFocusable = activeInRange
                      ? isSelected
                      : rowIndex === firstVisible
                    return (
                      <tr
                        key={row.id}
                        data-index={rowIndex}
                        aria-rowindex={rowIndex + 2}
                        ref={(el) => {
                          rowVirtualizer.measureElement(el)
                          if (el) {
                            rowRefs.current.set(row.original.id, el)
                          } else {
                            rowRefs.current.delete(row.original.id)
                          }
                        }}
                        tabIndex={isFocusable ? 0 : -1}
                        aria-selected={isSelected ? "true" : "false"}
                        data-selected={isSelected ? "true" : undefined}
                        onClick={() => selectWorkItem(row.original.id)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault()
                            selectWorkItem(row.original.id)
                          }
                        }}
                        {...stylex.props(
                          ui.selectableRow,
                          styles.row,
                          isSelected && ui.selectedRow,
                        )}
                      >
                        {row.getVisibleCells().map((cell) => {
                          const id = cell.column.id
                          const Cell = id === "displayKey" ? "th" : "td"
                          return (
                            <Cell
                              key={cell.id}
                              scope={Cell === "th" ? "row" : undefined}
                              {...stylex.props(
                                styles.cell,
                                id === "displayKey" && styles.key,
                                id === "title" && styles.summary,
                                (id === "tenantId" || id === "kind") &&
                                  styles.detail,
                                (id === "kind" ||
                                  id === "priority" ||
                                  id === "slaRemainingSecs") &&
                                  styles.alignEnd,
                              )}
                            >
                              <span {...stylex.props(styles.narrowLabel)}>
                                <VisuallyHidden>
                                  {String(cell.column.columnDef.header)}{" "}
                                </VisuallyHidden>
                              </span>
                              {flexRender(
                                cell.column.columnDef.cell,
                                cell.getContext(),
                              )}
                            </Cell>
                          )
                        })}
                      </tr>
                    )
                  })}
                  {paddingBottom > 0 ? (
                    <tr aria-hidden="true" {...stylex.props(styles.spacer)}>
                      <td
                        colSpan={columns.length}
                        {...stylex.props(styles.spacerTd(paddingBottom))}
                      />
                    </tr>
                  ) : null}
                </>
              )}
            </tbody>
          </table>
        </ResponsiveTableRegion>
      </Clock.Provider>
    </div>
  )
}
