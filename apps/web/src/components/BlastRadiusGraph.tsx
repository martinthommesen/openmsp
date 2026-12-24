import {
  type AnonymizedBlastRadiusSummary,
  type CorrelatedChangeEvent,
  type ImpactedCustomerService,
  SidEntityLayer,
  type SidGraphEdge,
  type SidGraphNode,
} from "@openmsp/rpc-contracts"
import { StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import React, { useEffect, useId, useMemo, useState } from "react"

const styles = stylex.create({
  wrapper: {
    display: "flex",
    flexDirection: "column",
    gap: "0.75rem",
  },
  canvasFrame: {
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    borderRadius: tokens.radiusMd,
    backgroundColor: tokens.bgCanvas,
    padding: "0.625rem",
    overflowX: "auto",
  },
  svg: (heightPx: number) => ({
    display: "block",
    width: "100%",
    minWidth: "28.75rem",
    height: `${heightPx}px`,
  }),
  edgeLine: {
    stroke: tokens.borderStrong,
    strokeWidth: 1.5,
  },
  edgeSuspect: {
    stroke: tokens.criticalText,
    strokeWidth: 2,
    strokeDasharray: "4 3",
  },
  edgeLabel: {
    fill: tokens.textMuted,
    fontSize: "0.625rem",
    fontFamily: tokens.fontMono,
  },
  nodeGroup: {
    cursor: "pointer",
    outlineOffset: "3px",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  nodeRect: {
    fill: tokens.bgSurface,
    stroke: tokens.borderStrong,
    strokeWidth: 1.25,
  },
  nodeRectSelected: {
    stroke: tokens.accent,
    strokeWidth: 2.25,
  },
  nodeRectSuspect: {
    fill: tokens.criticalBg,
    stroke: tokens.criticalText,
    strokeWidth: 1.75,
  },
  nodeRectCfs: {
    fill: tokens.bgSelected,
    stroke: tokens.accent,
    strokeWidth: 1.5,
  },
  nodeLayerText: {
    fill: tokens.textMuted,
    fontSize: "0.59375rem",
    fontFamily: tokens.fontMono,
    fontWeight: 600,
  },
  nodeTitleText: {
    fill: tokens.textPrimary,
    fontSize: "0.6875rem",
    fontFamily: tokens.fontSans,
    fontWeight: 600,
  },
  detailCard: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusMd,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgSubtle,
  },
  detailHeader: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  monoUri: {
    fontFamily: tokens.fontMono,
    fontSize: "0.6875rem",
    color: tokens.textSecondary,
    wordBreak: "break-all",
  },
  changeRow: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    flexWrap: "wrap",
    padding: "0.5rem 0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.criticalBorder,
    backgroundColor: tokens.criticalBg,
    color: tokens.criticalText,
    fontSize: "0.75rem",
  },
  relationshipSection: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusMd,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
  },
  relationshipHeading: {
    margin: 0,
    fontSize: "0.75rem",
    fontWeight: 650,
    color: tokens.textSecondary,
  },
  relationshipList: {
    margin: 0,
    paddingLeft: "1.125rem",
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    color: tokens.textPrimary,
  },
  predicateTag: {
    fontFamily: tokens.fontMono,
    fontSize: "0.6875rem",
    fontWeight: 650,
    color: tokens.textSecondary,
    paddingInline: "0.25rem",
  },
})

interface PositionedNode {
  readonly node: SidGraphNode
  readonly col: number
  readonly x: number
  readonly y: number
  readonly layerTag: string
}

const layerColumn = (layer: SidEntityLayer): { col: number; tag: string } => {
  switch (layer) {
    case SidEntityLayer.PARTY:
      return { col: 0, tag: "SID:PARTY" }
    case SidEntityLayer.AGREEMENT:
      return { col: 0, tag: "SID:SLA" }
    case SidEntityLayer.CUSTOMER_FACING_SERVICE:
      return { col: 1, tag: "SID:CFS" }
    case SidEntityLayer.RESOURCE_FACING_SERVICE:
      return { col: 2, tag: "SID:RFS" }
    case SidEntityLayer.CHANGE_EVENT:
      return { col: 3, tag: "GITOPS:CHG" }
    default:
      return { col: 3, tag: "SID:RES" }
  }
}

const truncateLabel = (text: string, max = 23) =>
  text.length > max ? `${text.slice(0, max - 1)}...` : text

export function BlastRadiusGraph(props: {
  readonly nodes: ReadonlyArray<SidGraphNode>
  readonly edges: ReadonlyArray<SidGraphEdge>
  readonly impactedServices: ReadonlyArray<ImpactedCustomerService>
  readonly redactedSummary?: AnonymizedBlastRadiusSummary
  readonly correlatedChanges: ReadonlyArray<CorrelatedChangeEvent>
  readonly primaryResourceUri: string
}) {
  const relationshipHeadingId = useId()
  const [selectedUri, setSelectedUri] = useState<string>(
    props.primaryResourceUri,
  )

  useEffect(() => {
    setSelectedUri(props.primaryResourceUri)
  }, [props.primaryResourceUri])

  const { positioned, svgHeight } = useMemo(() => {
    const colCounts = [0, 0, 0, 0]
    const items: Array<PositionedNode> = props.nodes.map((node) => {
      const { col, tag } = layerColumn(node.sidLayer)
      const rowIdx = colCounts[col] ?? 0
      colCounts[col] = rowIdx + 1
      return {
        node,
        col,
        x: 16 + col * 145,
        y: 22 + rowIdx * 76,
        layerTag: tag,
      }
    })
    const maxRows = Math.max(1, ...colCounts)
    return {
      positioned: items,
      svgHeight: Math.max(248, 36 + maxRows * 76),
    }
  }, [props.nodes])

  const posByUri = useMemo(() => {
    const map = new Map<string, PositionedNode>()
    for (const p of positioned) {
      map.set(p.node.sidUri, p)
    }
    return map
  }, [positioned])

  const activeNode =
    posByUri.get(selectedUri)?.node ??
    posByUri.get(props.primaryResourceUri)?.node ??
    props.nodes[0]

  const redactedCount = props.redactedSummary?.redactedTotalCfsCount ?? 0

  return (
    <div {...stylex.props(styles.wrapper)}>
      {props.correlatedChanges.map((chg) => (
        <div key={chg.changeUri} {...stylex.props(styles.changeRow)}>
          <span>
            Correlated {chg.changeKind} <strong>#{chg.commitOrRunId}</strong> (
            {chg.dependencyHopsFromOrigin} hops from fault)
          </span>
          <span>Rollback target: {chg.rollbackTarget || "n/a"}</span>
        </div>
      ))}

      <div {...stylex.props(styles.canvasFrame)}>
        <svg
          viewBox={`0 0 600 ${svgHeight}`}
          role="group"
          aria-label="Service and resource blast-radius dependency graph"
          {...stylex.props(styles.svg(svgHeight))}
        >
          {props.edges.map((edge) => {
            const src = posByUri.get(edge.sourceUri)
            const dst = posByUri.get(edge.targetUri)
            if (!src || !dst) return null
            const isChange = edge.predicate === "MODIFIED"
            const sameColumn = src.col === dst.col

            let x1: number
            let y1: number
            let x2: number
            let y2: number
            if (sameColumn) {
              const srcAbove = src.y <= dst.y
              x1 = src.x + 64
              y1 = srcAbove ? src.y + 48 : src.y
              x2 = dst.x + 64
              y2 = srcAbove ? dst.y : dst.y + 48
            } else {
              const leftToRight = src.x < dst.x
              x1 = leftToRight ? src.x + 128 : src.x
              y1 = src.y + 24
              x2 = leftToRight ? dst.x : dst.x + 128
              y2 = dst.y + 24
            }

            return (
              <g
                key={`${edge.sourceUri}-${edge.predicate}-${edge.targetUri}`}
                aria-hidden="true"
              >
                <line
                  x1={x1}
                  y1={y1}
                  x2={x2}
                  y2={y2}
                  {...stylex.props(
                    styles.edgeLine,
                    isChange && styles.edgeSuspect,
                  )}
                />
                <text
                  x={sameColumn ? x1 + 6 : (x1 + x2) / 2}
                  y={(y1 + y2) / 2 - (sameColumn ? 0 : 4)}
                  textAnchor={sameColumn ? "start" : "middle"}
                  {...stylex.props(styles.edgeLabel)}
                >
                  {edge.predicate}
                </text>
              </g>
            )
          })}

          {positioned.map((item) => {
            const isSelected = activeNode?.sidUri === item.node.sidUri
            const isSuspect =
              item.node.sidLayer === SidEntityLayer.CHANGE_EVENT ||
              item.node.sidUri === props.primaryResourceUri
            const isCfs =
              item.node.sidLayer === SidEntityLayer.CUSTOMER_FACING_SERVICE

            return (
              <g
                key={item.node.sidUri}
                transform={`translate(${item.x}, ${item.y})`}
                tabIndex={0}
                role="button"
                aria-pressed={isSelected}
                aria-label={`${item.layerTag} ${item.node.displayName}`}
                onClick={() => setSelectedUri(item.node.sidUri)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault()
                    setSelectedUri(item.node.sidUri)
                  }
                }}
                {...stylex.props(styles.nodeGroup)}
              >
                <rect
                  width={128}
                  height={48}
                  rx={6}
                  {...stylex.props(
                    styles.nodeRect,
                    isCfs && styles.nodeRectCfs,
                    isSuspect && styles.nodeRectSuspect,
                    isSelected && styles.nodeRectSelected,
                  )}
                />
                <text x={8} y={16} {...stylex.props(styles.nodeLayerText)}>
                  {item.layerTag}
                </text>
                <text x={8} y={34} {...stylex.props(styles.nodeTitleText)}>
                  {truncateLabel(item.node.displayName, 19)}
                </text>
              </g>
            )
          })}
        </svg>
      </div>

      {activeNode ? (
        <div {...stylex.props(styles.detailCard)}>
          <div {...stylex.props(styles.detailHeader)}>
            <strong>{activeNode.displayName}</strong>
            <StatusBadge
              tone={activeNode.requireClientProdCosign ? "warning" : "neutral"}
            >
              {activeNode.requireClientProdCosign
                ? "Client Prod Co-Sign Required"
                : activeNode.subtype || "SID Entity"}
            </StatusBadge>
          </div>
          <div {...stylex.props(styles.monoUri)}>{activeNode.sidUri}</div>
          {redactedCount > 0 ? (
            <StatusBadge tone="warning">
              Shared infrastructure impacts {redactedCount} redacted
              sibling-tenant services
            </StatusBadge>
          ) : null}
        </div>
      ) : null}

      {/* W20: Accessible textual relationship list with complete source, predicate, and target endpoints */}
      {props.edges.length > 0 ? (
        <section
          aria-labelledby={relationshipHeadingId}
          {...stylex.props(styles.relationshipSection)}
        >
          <h4
            id={relationshipHeadingId}
            {...stylex.props(styles.relationshipHeading)}
          >
            Dependency Relationships ({props.edges.length})
          </h4>
          <ul {...stylex.props(styles.relationshipList)}>
            {props.edges.map((edge) => {
              const srcNode = posByUri.get(edge.sourceUri)?.node
              const dstNode = posByUri.get(edge.targetUri)?.node
              const srcLabel = srcNode
                ? `${srcNode.displayName} (${edge.sourceUri})`
                : edge.sourceUri
              const dstLabel = dstNode
                ? `${dstNode.displayName} (${edge.targetUri})`
                : edge.targetUri
              return (
                <li
                  key={`rel-${edge.sourceUri}-${edge.predicate}-${edge.targetUri}`}
                >
                  <strong>{srcLabel}</strong>
                  <span {...stylex.props(styles.predicateTag)}>
                    {edge.predicate}
                  </span>
                  <strong>{dstLabel}</strong>
                </li>
              )
            })}
          </ul>
        </section>
      ) : null}
    </div>
  )
}
