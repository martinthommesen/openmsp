import { Button, InlineAlert, LiveStatusRegion } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ComponentProps,
} from "react"

import { ArticleReader, ArticleResult } from "../components/KnowledgeArticle"
import { ui } from "../components/workspace.styles"
import {
  TenantWorkspace,
  WorkspaceHeading,
  type TenantScope,
  useTenantSwitch,
} from "../components/TenantWorkspace"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import {
  articleKinds,
  articleScope,
  isVisibleArticle,
} from "../runtime/knowledge"
import { searchKnowledgeEntries } from "../runtime/openmsp_data"
import { isMspRole, isWorkspaceEligibleRole } from "../runtime/persona"
import { ArticleCommand, type ArticleAction } from "./ArticleCommand"

const SEARCH_LIMIT = 50
const styles = stylex.create({
  main: { maxInlineSize: "71rem" },
  toolbar: {
    display: "flex",
    gap: "1rem",
    flexWrap: "wrap",
    alignItems: "end",
    justifyContent: "space-between",
  },
  search: {
    display: "flex",
    gap: "0.5rem",
    alignItems: "end",
    flex: "1 1 22rem",
    maxInlineSize: "41rem",
    minInlineSize: 0,
  },
  list: {
    listStyle: "none",
    padding: 0,
    margin: 0,
    overflow: "hidden",
    borderColor: tokens.borderDefault,
    borderRadius: tokens.radiusLg,
    borderWidth: "1px",
    borderStyle: "solid",
  },
  item: {
    ":not(:first-child)": {
      borderTopColor: tokens.borderDefault,
      borderTopWidth: "1px",
      borderTopStyle: "solid",
    },
  },
  heading: { marginTop: "0.625rem" },
})

export function KnowledgeWorkspace({
  initialQuery = "",
}: {
  initialQuery?: string
}) {
  return (
    <TenantWorkspace>
      {(scope) => <Library scope={scope} initialQuery={initialQuery} />}
    </TenantWorkspace>
  )
}

function Library({
  scope,
  initialQuery,
}: {
  scope: TenantScope
  initialQuery: string
}) {
  const tenantId = scope.activeTenantId
  const { persona } = useShellContext()
  const canWrite = isWorkspaceEligibleRole(persona.role)
  const msp = isMspRole(persona.role)
  const client = useQueryClient()
  const searchId = useId()
  const searchInput = useRef<HTMLInputElement>(null)
  const [text, setText] = useState(initialQuery)
  const [term, setTerm] = useState(initialQuery.trim())
  const [dialog, setDialog] = useState<
    ArticleAction | { mode: "read"; id: string }
  >()
  const [notice, setNotice] =
    useState<Pick<ComponentProps<typeof InlineAlert>, "tone" | "message">>()
  const { requestTargetTenantChange, requestHeaderTenantChange, switchDialog } =
    useTenantSwitch(scope, !!dialog && dialog.mode !== "read", "Knowledge")

  useEffect(() => {
    setText(initialQuery)
    setTerm(initialQuery.trim())
  }, [initialQuery])
  useEffect(() => {
    if (text.trim() === term) return
    const timer = window.setTimeout(() => setTerm(text.trim()), 300)
    return () => window.clearTimeout(timer)
  }, [text, term])

  const key = articleScope(persona, tenantId)
  const query = useQuery({
    queryKey: [...key, "search", term],
    enabled: !!tenantId,
    queryFn: async ({ signal }) => {
      const result = await searchKnowledgeEntries(
        { tenantId, queryText: term, topK: SEARCH_LIMIT },
        signal,
      )
      return result.results.filter((entry) =>
        isVisibleArticle(entry, persona.role, tenantId),
      )
    },
    gcTime: 0,
    retry: false,
  })
  const articles = query.data ?? []
  const searching = term !== text.trim() || query.isPending
  const count =
    articles.length === SEARCH_LIMIT
      ? `Showing the first ${SEARCH_LIMIT} articles`
      : `${articles.length} ${articles.length === 1 ? "article" : "articles"}`
  // The reader, editor and discard prompt can all unmount together. Restore
  // focus to the original result once every dialog has closed.
  const returnTo = useRef<HTMLElement | null>(null)
  useLayoutEffect(() => {
    if (dialog || !returnTo.current) return
    const target = returnTo.current
    returnTo.current = null
    if (target.isConnected) target.focus()
    else searchInput.current?.focus()
  }, [dialog])
  function open(next: NonNullable<typeof dialog>) {
    if (!dialog)
      returnTo.current =
        document.activeElement instanceof HTMLButtonElement
          ? document.activeElement
          : searchInput.current
    setNotice(undefined)
    setDialog(next)
  }
  function complete(message: string) {
    if (dialog?.mode === "delete" || dialog?.mode === "edit")
      returnTo.current = searchInput.current
    setNotice({ tone: "healthy", message })
    setDialog(undefined)
    void client.invalidateQueries({
      queryKey: dialog?.mode === "share" ? ["knowledge"] : key,
    })
  }

  return (
    <div {...stylex.props(ui.page)}>
      <OperatorShellHeader
        onTenantChange={requestHeaderTenantChange}
        onBannerMessage={setNotice}
      />
      <main {...stylex.props(ui.main, styles.main)}>
        {notice && (
          <InlineAlert {...notice} onDismiss={() => setNotice(undefined)} />
        )}
        <WorkspaceHeading
          title="Knowledge"
          scope={scope}
          onTargetChange={requestTargetTenantChange}
        />
        {!tenantId ? (
          <p {...stylex.props(ui.meta)}>
            Choose a tenant to browse its knowledge library.
          </p>
        ) : (
          <>
            <div {...stylex.props(styles.toolbar)}>
              <form
                role="search"
                {...stylex.props(styles.search)}
                onSubmit={(e) => {
                  e.preventDefault()
                  if (text.trim() === term) void query.refetch()
                  else setTerm(text.trim())
                }}
              >
                <div {...stylex.props(ui.label, ui.grow)}>
                  <label htmlFor={searchId}>Search articles</label>
                  <input
                    ref={searchInput}
                    id={searchId}
                    type="search"
                    autoComplete="off"
                    placeholder="Search by topic or error message"
                    value={text}
                    onChange={(e) => setText(e.target.value)}
                    {...stylex.props(ui.field, ui.full)}
                  />
                </div>
                <Button
                  type="submit"
                  disabled={query.isFetching && text.trim() === term}
                >
                  Search
                </Button>
              </form>
              {canWrite && (
                <Button
                  variant="primary"
                  aria-haspopup="dialog"
                  onClick={() => open({ mode: "create" })}
                >
                  New article
                </Button>
              )}
            </div>

            <div {...stylex.props(ui.rowBetween, styles.heading)}>
              <h2 {...stylex.props(ui.heading)}>
                {text.trim() ? "Search results" : "Recent articles"}
              </h2>
              {text.trim() && (
                <Button
                  compact
                  onClick={() => {
                    setTerm("")
                    setText("")
                    searchInput.current?.focus()
                  }}
                >
                  Clear search
                </Button>
              )}
            </div>
            <LiveStatusRegion
              message={searching || query.isError ? "" : count}
            />
            {searching ? (
              <p role="status" {...stylex.props(ui.meta)}>
                {text.trim() ? "Searching…" : "Loading articles…"}
              </p>
            ) : query.isError ? (
              <div {...stylex.props(ui.formStack)}>
                <InlineAlert
                  tone="error"
                  message="Could not load articles. Check your connection and try again."
                />
                <div>
                  <Button
                    disabled={query.isFetching}
                    onClick={() => void query.refetch()}
                  >
                    Try again
                  </Button>
                </div>
              </div>
            ) : !articles.length ? (
              <p {...stylex.props(ui.meta)}>
                {term
                  ? "No articles found. Try fewer words or clear the search."
                  : "No articles are available for this tenant yet."}
              </p>
            ) : (
              <>
                <ul {...stylex.props(styles.list)}>
                  {articles.map((article) => (
                    <li key={article.id} {...stylex.props(styles.item)}>
                      <ArticleResult
                        article={article}
                        onRead={() => open({ mode: "read", id: article.id })}
                      />
                    </li>
                  ))}
                </ul>
                {articles.length === SEARCH_LIMIT && (
                  <p {...stylex.props(ui.meta)}>
                    {count}. Narrow your search to find more.
                  </p>
                )}
              </>
            )}
          </>
        )}
      </main>
      {dialog?.mode === "read" ? (
        <ArticleReader
          tenantId={tenantId}
          id={dialog.id}
          onClose={() => setDialog(undefined)}
          actions={(entry, draft) =>
            canWrite &&
            entry.tenantId === tenantId &&
            articleKinds.has(entry.entryKind) && (
              <div {...stylex.props(ui.rowBetween)}>
                <div {...stylex.props(ui.actions)}>
                  <Button onClick={() => open({ mode: "edit", entry })}>
                    Edit article
                  </Button>
                  {msp && draft && (
                    <Button
                      onClick={() => open({ mode: "share", entry, draft })}
                    >
                      Review provider copy
                    </Button>
                  )}
                </div>
                {(msp || persona.role === "client_admin") && (
                  <Button
                    variant="danger"
                    onClick={() => open({ mode: "delete", entry })}
                  >
                    Delete
                  </Button>
                )}
              </div>
            )
          }
        />
      ) : (
        dialog && (
          <ArticleCommand
            action={dialog}
            tenantId={tenantId}
            close={() => setDialog(undefined)}
            complete={complete}
          />
        )
      )}
      {switchDialog}
    </div>
  )
}
