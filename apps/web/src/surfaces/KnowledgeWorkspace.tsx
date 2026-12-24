import { type KnowledgeEntry, VisibilityTier } from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  ModalDialog,
  StatusBadge,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useEffect, useId, useRef, useState } from "react"

import { ui } from "../components/workspace.styles"
import {
  TenantWorkspace,
  WorkspaceHeading,
  type TenantScope,
  useTenantSwitch,
} from "../components/TenantWorkspace"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"

const SEARCH_DEBOUNCE_MS = 300

const linkAbortSignals = (
  primary: AbortSignal,
  secondary?: AbortSignal,
): AbortSignal => {
  if (!secondary) return primary
  if (typeof AbortSignal.any === "function") {
    return AbortSignal.any([primary, secondary])
  }
  if (primary.aborted) return primary
  if (secondary.aborted) return secondary
  const ac = new AbortController()
  const onAbort = () => ac.abort()
  primary.addEventListener("abort", onAbort, { once: true })
  secondary.addEventListener("abort", onAbort, { once: true })
  return ac.signal
}

const styles = stylex.create({
  promoTextarea: {
    minHeight: "12rem",
  },
})

const visibilityText = (v: VisibilityTier) => {
  if (v === VisibilityTier.MSP_INTERNAL) return "MSP Internal"
  if (v === VisibilityTier.TENANT_INTERNAL) return "Tenant IT"
  return "Public Requester"
}

export function KnowledgeWorkspace(props: { readonly initialQuery?: string }) {
  return (
    <TenantWorkspace>
      {(scope) => <KnowledgeEditor {...props} scope={scope} />}
    </TenantWorkspace>
  )
}

function KnowledgeEditor(
  props: { readonly scope: TenantScope } & { readonly initialQuery?: string },
) {
  const { activeTenantId } = props.scope
  const queryClient = useQueryClient()
  const { persona, authorizedTenants } = useShellContext()

  const searchInputId = useId()
  const titleInputId = useId()
  const kindSelectId = useId()
  const visSelectId = useId()
  const bodyTextareaId = useId()
  const promoBodyId = useId()

  const initialQueryValue =
    props.initialQuery ?? "CloudNativePG connection saturation"
  const [queryText, setQueryText] = useState(initialQueryValue)
  const [debouncedQueryText, setDebouncedQueryText] =
    useState(initialQueryValue)

  const [entryTitle, setEntryTitle] = useState("")
  const [entryKind, setEntryKind] = useState("RUNBOOK")
  const [entryVisibility, setEntryVisibility] = useState<VisibilityTier>(
    VisibilityTier.TENANT_INTERNAL,
  )
  const [entryBody, setEntryBody] = useState("")
  const [savingEntry, setSavingEntry] = useState(false)

  const [loadingPromotionId, setLoadingPromotionId] = useState<string | null>(
    null,
  )
  const [promotionCandidate, setPromotionCandidate] = useState<{
    readonly sourceTenantId: string
    readonly entry: KnowledgeEntry
    readonly candidateMarkdown: string
  } | null>(null)
  const [confirmingPromotion, setConfirmingPromotion] = useState(false)

  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "warning" | "error" | "healthy"
    readonly message: string
  } | null>(null)

  const activeTenantRef = useRef(activeTenantId)
  activeTenantRef.current = activeTenantId
  const promoLoadSeqRef = useRef(0)

  const isFormDirty =
    entryTitle.trim() !== "" ||
    entryBody.trim() !== "" ||
    entryKind !== "RUNBOOK" ||
    entryVisibility !== VisibilityTier.TENANT_INTERNAL ||
    promotionCandidate !== null

  // W19: Sync search input & executed query whenever route query parameters change.
  useEffect(() => {
    if (props.initialQuery !== undefined) {
      setQueryText(props.initialQuery)
      setDebouncedQueryText(props.initialQuery)
    }
  }, [props.initialQuery])

  // W23: Debounce knowledge search typing so intermediate keystrokes do not fire embedding RPCs.
  useEffect(() => {
    if (queryText === debouncedQueryText) return
    const timer = window.setTimeout(() => {
      setDebouncedQueryText(queryText)
    }, SEARCH_DEBOUNCE_MS)
    return () => {
      window.clearTimeout(timer)
    }
  }, [queryText, debouncedQueryText])

  const { requestTargetTenantChange, requestHeaderTenantChange, switchDialog } =
    useTenantSwitch(props.scope, isFormDirty, "Knowledge")

  const searchQuery = useQuery({
    queryKey: [
      "knowledge-search",
      persona.actorId,
      persona.role,
      activeTenantId,
      debouncedQueryText,
    ],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.SearchKnowledgeEntries",
        (c, rpcSignal) =>
          c.catalog.searchKnowledgeEntries(
            {
              tenantId: activeTenantId,
              queryText: debouncedQueryText,
              topK: 12,
            },
            { signal: linkAbortSignals(rpcSignal, querySignal) },
          ),
        querySignal,
      ),
  })

  const results = activeTenantId ? (searchQuery.data?.results ?? []) : []

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    setDebouncedQueryText(queryText)
  }

  const handleSaveRunbook = async (e: React.FormEvent) => {
    e.preventDefault()
    if (
      !activeTenantId ||
      !entryTitle.trim() ||
      !entryBody.trim() ||
      savingEntry
    ) {
      return
    }
    setSavingEntry(true)
    try {
      const res = await runWithResilientRpc(
        "CatalogService.UpsertKnowledgeEntry",
        (c, signal) =>
          c.catalog.upsertKnowledgeEntry(
            {
              tenantId: activeTenantId,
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
        tone: "healthy",
        message: `Indexed "${res.entry?.title ?? "Runbook"}" into hybrid pgvector + FTS search.`,
      })
      await queryClient.invalidateQueries({ queryKey: ["knowledge-search"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to save knowledge entry",
      })
    } finally {
      setSavingEntry(false)
    }
  }

  // W10: Fetch the FULL knowledge entry via GetKnowledgeEntry before opening promotion review.
  const handleStartPromotionReview = async (entryId: string) => {
    if (!activeTenantId || loadingPromotionId !== null) return
    const reqTenant = activeTenantId
    const seq = ++promoLoadSeqRef.current
    setLoadingPromotionId(entryId)
    try {
      const res = await runWithResilientRpc(
        "CatalogService.GetKnowledgeEntry",
        (c, signal) =>
          c.catalog.getKnowledgeEntry(
            {
              tenantId: reqTenant,
              knowledgeEntryId: entryId,
            },
            { signal },
          ),
      )
      if (
        seq !== promoLoadSeqRef.current ||
        activeTenantRef.current !== reqTenant
      ) {
        return
      }
      const fullEntry = res.entry
      if (!fullEntry) {
        setBanner({
          tone: "error",
          message:
            "Unable to load full knowledge article body for promotion review.",
        })
        return
      }
      setPromotionCandidate({
        sourceTenantId: reqTenant,
        entry: fullEntry,
        candidateMarkdown: fullEntry.bodyTokenizedMarkdown,
      })
      setStatusMsg(
        `Loaded full article "${fullEntry.title}" (version ${String(fullEntry.version)}) for promotion review`,
      )
    } catch (err) {
      if (seq !== promoLoadSeqRef.current) return
      setBanner({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "Failed to fetch full knowledge entry for promotion",
      })
    } finally {
      if (seq === promoLoadSeqRef.current) {
        setLoadingPromotionId(null)
      }
    }
  }

  const handleConfirmPromote = async () => {
    if (!promotionCandidate || confirmingPromotion) return
    const { sourceTenantId, entry, candidateMarkdown } = promotionCandidate
    if (!candidateMarkdown.trim()) return
    setConfirmingPromotion(true)
    try {
      const res = await runWithResilientRpc(
        "CatalogService.PromoteKnowledgeEntry",
        (c, signal) =>
          c.catalog.promoteKnowledgeEntry(
            {
              sourceTenantId,
              knowledgeEntryId: entry.id,
              sanitizedBodyMarkdown: candidateMarkdown,
              expectedSourceVersion: entry.version,
            },
            { signal },
          ),
      )
      setPromotionCandidate(null)
      const msg = `Promoted full sanitized runbook "${res.providerEntry?.title ?? entry.title}" (from v${String(entry.version)}) to MSP provider library.`
      setStatusMsg(msg)
      setBanner({ tone: "healthy", message: msg })
      await queryClient.invalidateQueries({ queryKey: ["knowledge-search"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Runbook promotion failed",
      })
    } finally {
      setConfirmingPromotion(false)
    }
  }

  const handleDelete = async (entryId: string) => {
    if (!activeTenantId) return
    try {
      await runWithResilientRpc(
        "CatalogService.DeleteKnowledgeEntry",
        (c, signal) =>
          c.catalog.deleteKnowledgeEntry(
            {
              tenantId: activeTenantId,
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
          err instanceof Error
            ? err.message
            : "Failed to delete knowledge entry",
      })
    }
  }

  const tenantNameById = (id: string) =>
    authorizedTenants.find((t) => t.id === id)?.displayName ??
    (id || "Aggregate Read-Only")

  return (
    <div {...stylex.props(ui.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader
        onTenantChange={requestHeaderTenantChange}
        onBannerMessage={(msg) => setBanner(msg)}
      />

      <main {...stylex.props(ui.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone}
            message={banner.message}
            onDismiss={() => setBanner(null)}
          />
        ) : null}

        <WorkspaceHeading
          title="Knowledge"
          scope={props.scope}
          onTargetChange={requestTargetTenantChange}
        />

        {!activeTenantId ? (
          <InlineAlert
            tone="info"
            message="Header scope is All Authorized Tenants. Choose an explicit Target Tenant above to search tenant knowledge and enable publishing or promotion."
          />
        ) : null}

        <div {...stylex.props(ui.columns)}>
          <section {...stylex.props(ui.panel)}>
            <div {...stylex.props(ui.panelHeader)}>
              <h2 {...stylex.props(ui.heading)}>
                Hybrid RRF Knowledge Search ({results.length})
              </h2>
              <StatusBadge tone="accent">bge-m3 1024d + FTS</StatusBadge>
            </div>

            <search>
              <form
                onSubmit={handleSearchSubmit}
                {...stylex.props(ui.fieldRow)}
              >
                <label
                  htmlFor={searchInputId}
                  {...stylex.props(ui.label, ui.grow)}
                >
                  <span>Semantic &amp; Lexical Query</span>
                  <input
                    id={searchInputId}
                    type="search"
                    value={queryText}
                    onChange={(e) => setQueryText(e.target.value)}
                    placeholder="Search runbooks, postmortems, or error signatures"
                    {...stylex.props(ui.field, ui.full)}
                  />
                </label>
                <Button type="submit" disabled={!activeTenantId}>
                  Search
                </Button>
              </form>
            </search>

            {searchQuery.isError ? (
              <div {...stylex.props(ui.formStack)}>
                <InlineAlert
                  tone="error"
                  message={
                    searchQuery.error instanceof Error
                      ? searchQuery.error.message
                      : "Knowledge search failed."
                  }
                />
                <div>
                  <Button compact onClick={() => void searchQuery.refetch()}>
                    Retry Search
                  </Button>
                </div>
              </div>
            ) : null}

            {!activeTenantId ? (
              <p {...stylex.props(ui.meta)}>
                Select a Target Tenant to search knowledge entries.
              </p>
            ) : searchQuery.isLoading ? (
              <p {...stylex.props(ui.meta)}>Searching knowledge base...</p>
            ) : results.length === 0 && !searchQuery.isError ? (
              <p {...stylex.props(ui.meta)}>
                No matching knowledge entries found.
              </p>
            ) : null}

            {results.map((item) => (
              <article key={item.id} {...stylex.props(ui.listItem)}>
                <div {...stylex.props(ui.rowBetween)}>
                  <strong>{item.title}</strong>
                  <div {...stylex.props(ui.actions)}>
                    {item.entryKind ? (
                      <StatusBadge tone="neutral">{item.entryKind}</StatusBadge>
                    ) : null}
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
                <p {...stylex.props(ui.description)}>{item.snippetMd}</p>
                {persona.role === "msp_operator" ? (
                  <div {...stylex.props(ui.actions)}>
                    <Button
                      compact
                      disabled={!activeTenantId || loadingPromotionId !== null}
                      onClick={() => void handleStartPromotionReview(item.id)}
                    >
                      {loadingPromotionId === item.id
                        ? "Loading Full Article..."
                        : "Promote to Provider Runbook"}
                    </Button>
                    <Button
                      compact
                      variant="danger"
                      disabled={!activeTenantId}
                      onClick={() => void handleDelete(item.id)}
                    >
                      Delete Entry
                    </Button>
                  </div>
                ) : null}
              </article>
            ))}
          </section>

          <section {...stylex.props(ui.panel)}>
            <div {...stylex.props(ui.panelHeader)}>
              <h2 {...stylex.props(ui.heading)}>Author Runbook or FAQ</h2>
            </div>

            <form onSubmit={handleSaveRunbook} {...stylex.props(ui.formStack)}>
              <label
                htmlFor={titleInputId}
                {...stylex.props(ui.label, ui.grow)}
              >
                <span>Title</span>
                <input
                  id={titleInputId}
                  type="text"
                  required
                  value={entryTitle}
                  onChange={(e) => setEntryTitle(e.target.value)}
                  placeholder="ArgoCD Sync Quota Exhaustion Recovery"
                  {...stylex.props(ui.field, ui.full)}
                />
              </label>

              <div {...stylex.props(ui.fieldRow)}>
                <label
                  htmlFor={kindSelectId}
                  {...stylex.props(ui.label, ui.grow)}
                >
                  <span>Entry Kind</span>
                  <select
                    id={kindSelectId}
                    value={entryKind}
                    onChange={(e) => setEntryKind(e.target.value)}
                    {...stylex.props(ui.field, ui.full)}
                  >
                    <option value="RUNBOOK">RUNBOOK</option>
                    <option value="POSTMORTEM">POSTMORTEM</option>
                    <option value="FAQ">FAQ</option>
                  </select>
                </label>

                <label
                  htmlFor={visSelectId}
                  {...stylex.props(ui.label, ui.grow)}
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
                    {...stylex.props(ui.field, ui.full)}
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
                {...stylex.props(ui.label, ui.grow)}
              >
                <span>Tokenized Markdown Body</span>
                <textarea
                  id={bodyTextareaId}
                  rows={6}
                  required
                  value={entryBody}
                  onChange={(e) => setEntryBody(e.target.value)}
                  placeholder="Step-by-step verification and rollback commands"
                  {...stylex.props(ui.field, ui.textarea, ui.codeInput)}
                />
              </label>

              <div>
                <Button
                  type="submit"
                  variant="primary"
                  disabled={
                    !activeTenantId ||
                    savingEntry ||
                    !entryTitle.trim() ||
                    !entryBody.trim()
                  }
                >
                  {savingEntry ? "Publishing..." : "Publish Knowledge Entry"}
                </Button>
              </div>
            </form>
          </section>
        </div>
      </main>

      <ModalDialog
        open={promotionCandidate !== null}
        onClose={() => {
          if (!confirmingPromotion) setPromotionCandidate(null)
        }}
        title="Review Full Runbook Before Provider Promotion"
        allowBackdropDismiss={false}
      >
        {promotionCandidate ? (
          <div {...stylex.props(ui.formStack)}>
            <p {...stylex.props(ui.meta)}>
              Promoting <strong>{promotionCandidate.entry.title}</strong> from{" "}
              {tenantNameById(promotionCandidate.sourceTenantId)} (pinned source
              version v{String(promotionCandidate.entry.version)},{" "}
              {promotionCandidate.candidateMarkdown.length} characters). Verify
              no tenant-confidential details remain before publishing to the
              MSP-wide library.
            </p>
            <div {...stylex.props(ui.mono)}>
              Entry ID: {promotionCandidate.entry.id} | Pinned Source Version: v
              {String(promotionCandidate.entry.version)}
            </div>
            <label htmlFor={promoBodyId} {...stylex.props(ui.label, ui.grow)}>
              <span>Full Sanitized Candidate Markdown</span>
              <textarea
                id={promoBodyId}
                value={promotionCandidate.candidateMarkdown}
                onChange={(e) =>
                  setPromotionCandidate((prev) =>
                    prev
                      ? { ...prev, candidateMarkdown: e.target.value }
                      : prev,
                  )
                }
                {...stylex.props(
                  ui.field,
                  ui.textarea,
                  ui.codeInput,
                  styles.promoTextarea,
                )}
              />
            </label>
            <div {...stylex.props(ui.actions)}>
              <Button
                data-autofocus="true"
                disabled={confirmingPromotion}
                onClick={() => setPromotionCandidate(null)}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                disabled={
                  confirmingPromotion ||
                  !promotionCandidate.candidateMarkdown.trim()
                }
                onClick={() => void handleConfirmPromote()}
              >
                {confirmingPromotion
                  ? "Promoting..."
                  : "Confirm Promotion to Provider Library"}
              </Button>
            </div>
          </div>
        ) : null}
      </ModalDialog>

      {switchDialog}
    </div>
  )
}
