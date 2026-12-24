import { timestampDate } from "@bufbuild/protobuf/wkt"
import type {
  GetKnowledgeEntryResponse,
  KnowledgeEntry,
  KnowledgeEntrySummary,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery } from "@tanstack/react-query"
import { type ReactNode } from "react"

import { useShellContext } from "../router"
import {
  articleKinds,
  articleScope,
  audiences,
  isVisibleArticle,
} from "../runtime/knowledge"
import { getKnowledgeEntry } from "../runtime/openmsp_data"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  row: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    alignItems: "stretch",
    textAlign: "start",
    minInlineSize: 0,
    inlineSize: "100%",
    boxSizing: "border-box",
    paddingBlock: "0.875rem",
    paddingInline: "clamp(0.75rem,1.6vw,1.25rem)",
    position: "relative",
    backgroundColor: tokens.bgSurface,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    cursor: "pointer",
    overflowWrap: "anywhere",
    ":hover": { backgroundColor: tokens.bgSubtle },
    ":focus-within": {
      outlineColor: tokens.focusRing,
      outlineOffset: "-3px",
      outlineWidth: "2px",
      outlineStyle: "solid",
      backgroundColor: tokens.bgSubtle,
    },
  },
  kind: { color: tokens.accent, fontWeight: 650 },
  target: { position: "absolute", inset: 0 },
  title: {
    cursor: "pointer",
    fontFamily: "inherit",
    textAlign: "start",
    backgroundColor: "transparent",
    borderWidth: 0,
    padding: 0,
    color: tokens.textPrimary,
    overflowWrap: "anywhere",
    ":focus-visible": { outlineStyle: "none" },
    ":hover": {
      textDecorationLine: "underline",
      textUnderlineOffset: "0.16em",
    },
    fontSize: "1rem",
    lineHeight: 1.35,
    fontWeight: 650,
    letterSpacing: "-0.01em",
  },
  snippet: {
    display: "-webkit-box",
    WebkitBoxOrient: "vertical",
    WebkitLineClamp: 2,
    overflow: "hidden",
    fontSize: "0.875rem",
    lineHeight: 1.5,
    maxInlineSize: "90ch",
    color: tokens.textSecondary,
  },
  text: {
    margin: 0,
    fontSize: "0.9375rem",
    lineHeight: 1.65,
    whiteSpace: "pre-wrap",
    overflowWrap: "anywhere",
  },
  heading: { fontSize: "1.25rem", overflowWrap: "anywhere" },
})
const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" })

function ArticleMetadata({
  article,
}: {
  article: KnowledgeEntry | KnowledgeEntrySummary
}) {
  const updated = article.updatedAt && timestampDate(article.updatedAt)
  return (
    <span {...stylex.props(ui.rowBetween, ui.meta)}>
      <span {...stylex.props(ui.actions)}>
        <span {...stylex.props(styles.kind)}>
          {articleKinds.get(article.entryKind) ??
            (article.tenantId ? "Article" : "Provider runbook")}
        </span>
        <span>{audiences.get(article.visibility)}</span>
      </span>
      {updated && (
        <time dateTime={updated.toISOString()} title={updated.toLocaleString()}>
          Updated {date.format(updated)}
        </time>
      )}
    </span>
  )
}

export function ArticleResult({
  article,
  onRead,
}: {
  article: KnowledgeEntrySummary
  onRead: () => void
}) {
  return (
    <div {...stylex.props(styles.row)}>
      <ArticleMetadata article={article} />
      <button
        type="button"
        aria-haspopup="dialog"
        onClick={onRead}
        {...stylex.props(styles.title)}
      >
        {article.title}
        <span aria-hidden="true" {...stylex.props(styles.target)} />
      </button>
      <span {...stylex.props(styles.snippet)}>{article.snippetMd}</span>
    </div>
  )
}

export function ArticleReader({
  tenantId,
  id,
  onClose,
  actions,
}: {
  tenantId: string
  id: string
  onClose: () => void
  actions?: (
    entry: KnowledgeEntry,
    draft: GetKnowledgeEntryResponse["providerDraft"],
  ) => ReactNode
}) {
  const { persona } = useShellContext()
  const query = useQuery({
    queryKey: [...articleScope(persona, tenantId), "article", id],
    queryFn: async ({ signal }) => {
      const { entry, providerDraft } = await getKnowledgeEntry(
        tenantId,
        id,
        signal,
      )
      if (
        !entry ||
        entry.id !== id ||
        entry.version < 1n ||
        !isVisibleArticle(entry, persona.role, tenantId)
      )
        throw new Error("Article unavailable.")
      return { entry, providerDraft }
    },
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
  })
  return (
    <ModalDialog open title="Knowledge article" onClose={onClose}>
      <div {...stylex.props(ui.formStack)}>
        {query.isPending ? (
          <span role="status">Opening article…</span>
        ) : query.isError ? (
          <>
            <InlineAlert
              tone="error"
              message="Could not open this article. It may have moved or you may no longer have access."
            />
            <div>
              <Button
                disabled={query.isFetching}
                onClick={() => void query.refetch()}
              >
                Try again
              </Button>
            </div>
          </>
        ) : (
          <>
            <ArticleMetadata article={query.data.entry} />
            <h2 {...stylex.props(ui.heading, styles.heading)}>
              {query.data.entry.title}
            </h2>
            {actions?.(query.data.entry, query.data.providerDraft)}
            <p {...stylex.props(styles.text)}>
              {query.data.entry.bodyTokenizedMarkdown}
            </p>
          </>
        )}
      </div>
    </ModalDialog>
  )
}
