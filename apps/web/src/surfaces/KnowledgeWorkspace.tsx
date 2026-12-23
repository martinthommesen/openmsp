import { DEMO_IDS, VisibilityTier } from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  StatusBadge,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useId, useState } from "react"

import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"

const styles = stylex.create({
  page: {
    display: "flex",
    flexDirection: "column",
    minHeight: "100dvh",
  },
  main: {
    display: "flex",
    flexDirection: "column",
    gap: "0.875rem",
    padding: "0.875rem 1rem",
    flex: 1,
  },
  twoCol: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(22rem, 1fr))",
    gap: "0.875rem",
    alignItems: "start",
  },
  card: {
    display: "flex",
    flexDirection: "column",
    gap: "0.75rem",
    padding: "0.875rem",
    backgroundColor: tokens.bgSurface,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    borderRadius: tokens.radiusMd,
  },
  cardHeader: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    paddingBottom: "0.5rem",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  heading: {
    margin: 0,
    fontSize: "0.875rem",
    fontWeight: 650,
  },
  searchRow: {
    display: "flex",
    alignItems: "flex-end",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  fieldLabel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
    flex: "1 1 12rem",
  },
  input: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "2.0625rem",
    paddingBlock: "0.3125rem",
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.8125rem",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  textarea: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "7rem",
    padding: "0.5rem 0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    color: tokens.textPrimary,
    fontFamily: tokens.fontMono,
    fontSize: "0.78125rem",
    resize: "vertical",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  resultCard: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
  },
  resultHeader: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  snippet: {
    margin: 0,
    fontSize: "0.8125rem",
    color: tokens.textPrimary,
  },
  buttonRow: {
    display: "flex",
    alignItems: "center",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  formStack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.625rem",
  },
})

const visibilityText = (v: VisibilityTier) => {
  if (v === VisibilityTier.MSP_INTERNAL) return "MSP Internal"
  if (v === VisibilityTier.TENANT_INTERNAL) return "Tenant IT"
  return "Public Requester"
}

export function KnowledgeWorkspace(props: { readonly initialQuery?: string }) {
  const queryClient = useQueryClient()
  const { persona, selectedTenantId } = useShellContext()
  const effectiveTenantId =
    selectedTenantId !== "ALL"
      ? selectedTenantId
      : (persona.boundTenantId ?? DEMO_IDS.tenantFjordBank)

  const searchInputId = useId()
  const titleInputId = useId()
  const kindSelectId = useId()
  const visSelectId = useId()
  const bodyTextareaId = useId()

  const [queryText, setQueryText] = useState(
    props.initialQuery ?? "CloudNativePG connection saturation",
  )
  const [entryTitle, setEntryTitle] = useState("")
  const [entryKind, setEntryKind] = useState("RUNBOOK")
  const [entryVisibility, setEntryVisibility] = useState<VisibilityTier>(
    VisibilityTier.TENANT_INTERNAL,
  )
  const [entryBody, setEntryBody] = useState("")
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "error"
    readonly message: string
  } | null>(null)

  const searchQuery = useQuery({
    queryKey: [
      "knowledge-search",
      persona.actorId,
      persona.role,
      effectiveTenantId,
      queryText,
    ],
    queryFn: () =>
      runWithResilientRpc(
        "CatalogService.SearchKnowledgeEntries",
        (c, signal) =>
          c.catalog.searchKnowledgeEntries(
            {
              tenantId: effectiveTenantId,
              queryText,
              topK: 12,
            },
            { signal },
          ),
      ),
  })

  const results = searchQuery.data?.results ?? []

  const handleSaveRunbook = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!entryTitle.trim() || !entryBody.trim()) return
    try {
      const res = await runWithResilientRpc(
        "CatalogService.UpsertKnowledgeEntry",
        (c, signal) =>
          c.catalog.upsertKnowledgeEntry(
            {
              tenantId: effectiveTenantId,
              entryKind,
              visibility: entryVisibility,
              title: entryTitle.trim(),
              bodyMarkdown: entryBody.trim(),
            },
            { signal },
          ),
      )
      setEntryTitle("")
      setEntryBody("")
      setStatusMsg(`Indexed knowledge entry ${res.entry?.title ?? ""}`)
      setBanner({
        tone: "info",
        message: `Indexed "${res.entry?.title ?? "Runbook"}" into hybrid pgvector + FTS search.`,
      })
      await queryClient.invalidateQueries({ queryKey: ["knowledge-search"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "Failed to save knowledge entry",
      })
    }
  }

  const handlePromote = async (entryId: string, snippetMd: string) => {
    try {
      const res = await runWithResilientRpc(
        "CatalogService.PromoteKnowledgeEntry",
        (c, signal) =>
          c.catalog.promoteKnowledgeEntry(
            {
              sourceTenantId: effectiveTenantId,
              knowledgeEntryId: entryId,
              sanitizedBodyMarkdown: snippetMd,
            },
            { signal },
          ),
      )
      setStatusMsg("Promoted sanitized runbook to provider library")
      setBanner({
        tone: "info",
        message: `Promoted sanitized runbook "${res.providerEntry?.title ?? entryId}" to MSP provider library.`,
      })
      await queryClient.invalidateQueries({ queryKey: ["knowledge-search"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "Runbook promotion failed",
      })
    }
  }

  const handleDelete = async (entryId: string) => {
    try {
      await runWithResilientRpc(
        "CatalogService.DeleteKnowledgeEntry",
        (c, signal) =>
          c.catalog.deleteKnowledgeEntry(
            {
              tenantId: effectiveTenantId,
              knowledgeEntryId: entryId,
            },
            { signal },
          ),
      )
      setStatusMsg("Deleted knowledge entry")
      await queryClient.invalidateQueries({ queryKey: ["knowledge-search"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to delete knowledge entry",
      })
    }
  }

  return (
    <div {...stylex.props(styles.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader onBannerMessage={setBanner} />

      <main {...stylex.props(styles.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone === "error" ? "error" : "healthy"}
            message={banner.message}
            onDismiss={() => setBanner(null)}
          />
        ) : null}

        <div {...stylex.props(styles.twoCol)}>
          <section {...stylex.props(styles.card)}>
            <div {...stylex.props(styles.cardHeader)}>
              <h2 {...stylex.props(styles.heading)}>
                Hybrid RRF Knowledge Search ({results.length})
              </h2>
              <StatusBadge tone="accent">bge-m3 1024d + FTS</StatusBadge>
            </div>

            <search>
              <div {...stylex.props(styles.searchRow)}>
                <label
                  htmlFor={searchInputId}
                  {...stylex.props(styles.fieldLabel)}
                >
                  <span>Semantic &amp; Lexical Query</span>
                  <input
                    id={searchInputId}
                    type="search"
                    value={queryText}
                    onChange={(e) => setQueryText(e.target.value)}
                    placeholder="Search runbooks, postmortems, or error signatures"
                    {...stylex.props(styles.input)}
                  />
                </label>
              </div>
            </search>

            {results.map((item) => (
              <article key={item.id} {...stylex.props(styles.resultCard)}>
                <div {...stylex.props(styles.resultHeader)}>
                  <strong>{item.title}</strong>
                  <div {...stylex.props(styles.buttonRow)}>
                    <StatusBadge tone="neutral">{item.entryKind}</StatusBadge>
                    <StatusBadge tone="accent">
                      RRF {item.similarityScore.toFixed(2)}
                    </StatusBadge>
                    <StatusBadge
                      tone={
                        item.visibility === VisibilityTier.MSP_INTERNAL
                          ? "warning"
                          : "neutral"
                      }
                    >
                      {visibilityText(item.visibility)}
                    </StatusBadge>
                  </div>
                </div>
                <p {...stylex.props(styles.snippet)}>{item.snippetMd}</p>
                {persona.role === "msp_operator" ? (
                  <div {...stylex.props(styles.buttonRow)}>
                    <Button
                      compact
                      onClick={() =>
                        void handlePromote(item.id, item.snippetMd)
                      }
                    >
                      Promote to Provider Runbook
                    </Button>
                    <Button
                      compact
                      variant="danger"
                      onClick={() => void handleDelete(item.id)}
                    >
                      Delete Entry
                    </Button>
                  </div>
                ) : null}
              </article>
            ))}
          </section>

          <section {...stylex.props(styles.card)}>
            <div {...stylex.props(styles.cardHeader)}>
              <h2 {...stylex.props(styles.heading)}>Author Runbook or FAQ</h2>
            </div>

            <form
              onSubmit={handleSaveRunbook}
              {...stylex.props(styles.formStack)}
            >
              <label
                htmlFor={titleInputId}
                {...stylex.props(styles.fieldLabel)}
              >
                <span>Title</span>
                <input
                  id={titleInputId}
                  type="text"
                  required
                  value={entryTitle}
                  onChange={(e) => setEntryTitle(e.target.value)}
                  placeholder="ArgoCD Sync Quota Exhaustion Recovery"
                  {...stylex.props(styles.input)}
                />
              </label>

              <div {...stylex.props(styles.searchRow)}>
                <label
                  htmlFor={kindSelectId}
                  {...stylex.props(styles.fieldLabel)}
                >
                  <span>Entry Kind</span>
                  <select
                    id={kindSelectId}
                    value={entryKind}
                    onChange={(e) => setEntryKind(e.target.value)}
                    {...stylex.props(styles.input)}
                  >
                    <option value="RUNBOOK">RUNBOOK</option>
                    <option value="POSTMORTEM">POSTMORTEM</option>
                    <option value="FAQ">FAQ</option>
                  </select>
                </label>

                <label
                  htmlFor={visSelectId}
                  {...stylex.props(styles.fieldLabel)}
                >
                  <span>Visibility Tier</span>
                  <select
                    id={visSelectId}
                    value={entryVisibility}
                    onChange={(e) =>
                      setEntryVisibility(
                        Number(e.target.value) as VisibilityTier,
                      )
                    }
                    {...stylex.props(styles.input)}
                  >
                    {persona.role === "msp_operator" ? (
                      <option value={VisibilityTier.MSP_INTERNAL}>
                        MSP Internal Only
                      </option>
                    ) : null}
                    <option value={VisibilityTier.TENANT_INTERNAL}>
                      Tenant IT Staff
                    </option>
                    <option value={VisibilityTier.PUBLIC_REQUESTER}>
                      Public Requester (Deflection Eligible)
                    </option>
                  </select>
                </label>
              </div>

              <label
                htmlFor={bodyTextareaId}
                {...stylex.props(styles.fieldLabel)}
              >
                <span>Tokenized Markdown Body</span>
                <textarea
                  id={bodyTextareaId}
                  required
                  value={entryBody}
                  onChange={(e) => setEntryBody(e.target.value)}
                  placeholder="Step-by-step verification and rollback commands"
                  {...stylex.props(styles.textarea)}
                />
              </label>

              <div>
                <Button type="submit" variant="primary">
                  Publish Knowledge Entry
                </Button>
              </div>
            </form>
          </section>
        </div>
      </main>
    </div>
  )
}
