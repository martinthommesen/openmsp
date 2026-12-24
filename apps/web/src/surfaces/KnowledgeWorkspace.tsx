import {
  type KnowledgeEntry,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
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
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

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
  scopeBar: {
    display: "flex",
    alignItems: "flex-end",
    justifyContent: "space-between",
    gap: "0.75rem",
    flexWrap: "wrap",
    padding: "0.625rem 0.875rem",
    backgroundColor: tokens.bgSurface,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    borderRadius: tokens.radiusMd,
  },
  scopeSelectWrap: {
    minWidth: "16rem",
    flex: "0 1 24rem",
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
    flexWrap: "wrap",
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
  promoTextarea: {
    minHeight: "12rem",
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
  metaText: {
    margin: 0,
    fontSize: "0.78125rem",
    color: tokens.textSecondary,
  },
  mono: {
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
    color: tokens.textSecondary,
    wordBreak: "break-all",
  },
})

const visibilityText = (v: VisibilityTier) => {
  if (v === VisibilityTier.MSP_INTERNAL) return "MSP Internal"
  if (v === VisibilityTier.TENANT_INTERNAL) return "Tenant IT"
  return "Public Requester"
}

export function KnowledgeWorkspace(props: { readonly initialQuery?: string }) {
  const queryClient = useQueryClient()
  const { persona, selectedTenantId, setSelectedTenantId, authorizedTenants } =
    useShellContext()

  const isAggregateScope =
    selectedTenantId === "ALL" && !persona.boundTenantId
  const [explicitTargetTenantId, setExplicitTargetTenantId] = useState("")
  const [pendingTenantSwitch, setPendingTenantSwitch] = useState<string | null>(
    null,
  )

  const activeTenantId = useMemo(() => {
    if (persona.boundTenantId) return persona.boundTenantId
    if (!isAggregateScope) {
      if (
        authorizedTenants.length === 0 ||
        authorizedTenants.some((t) => t.id === selectedTenantId)
      ) {
        return selectedTenantId
      }
      return ""
    }
    if (
      explicitTargetTenantId &&
      authorizedTenants.some((t) => t.id === explicitTargetTenantId)
    ) {
      return explicitTargetTenantId
    }
    return ""
  }, [
    persona.boundTenantId,
    isAggregateScope,
    authorizedTenants,
    selectedTenantId,
    explicitTargetTenantId,
  ])

  const targetTenantSelectId = useId()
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
    promotionCandidate !== null

  const resetFormDrafts = () => {
    setEntryTitle("")
    setEntryKind("RUNBOOK")
    setEntryVisibility(VisibilityTier.TENANT_INTERNAL)
    setEntryBody("")
    setPromotionCandidate(null)
    setLoadingPromotionId(null)
    promoLoadSeqRef.current += 1
  }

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

  const prevTenantRef = useRef(activeTenantId)
  const isDirtyRef = useRef(isFormDirty)
  isDirtyRef.current = isFormDirty

  useEffect(() => {
    if (prevTenantRef.current !== activeTenantId) {
      const hadPrev = prevTenantRef.current !== ""
      prevTenantRef.current = activeTenantId
      promoLoadSeqRef.current += 1
      setPromotionCandidate(null)
      setLoadingPromotionId(null)
      if (hadPrev && isDirtyRef.current) {
        resetFormDrafts()
        setBanner({
          tone: "warning",
          message:
            "Target tenant changed. Unsaved knowledge drafts and pending promotion reviews were discarded.",
        })
      }
    }
  }, [activeTenantId])

  useEffect(() => {
    if (!isAggregateScope) {
      setExplicitTargetTenantId("")
    }
  }, [isAggregateScope])

  const requestTargetTenantChange = (nextTenantId: string) => {
    if (nextTenantId === activeTenantId) return
    if (isFormDirty) {
      setPendingTenantSwitch(nextTenantId)
      return
    }
    if (isAggregateScope) {
      setExplicitTargetTenantId(nextTenantId)
    } else if (nextTenantId) {
      setSelectedTenantId(nextTenantId)
    }
  }

  const confirmTargetTenantSwitch = () => {
    if (pendingTenantSwitch === null) return
    const next = pendingTenantSwitch
    setPendingTenantSwitch(null)
    resetFormDrafts()
    if (isAggregateScope) {
      setExplicitTargetTenantId(next)
    } else if (next) {
      setSelectedTenantId(next)
    }
    setStatusMsg("Discarded knowledge drafts and switched target tenant")
  }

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
    if (!activeTenantId || !entryTitle.trim() || !entryBody.trim() || savingEntry) {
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
          err instanceof Error
            ? err.message
            : "Failed to save knowledge entry",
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
      if (seq !== promoLoadSeqRef.current || activeTenantRef.current !== reqTenant) {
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
    <div {...stylex.props(styles.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader onBannerMessage={(msg) => setBanner(msg)} />

      <main {...stylex.props(styles.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone}
            message={banner.message}
            onDismiss={() => setBanner(null)}
          />
        ) : null}

        <section
          aria-label="Target tenant scope"
          {...stylex.props(styles.scopeBar)}
        >
          <div {...stylex.props(styles.scopeSelectWrap)}>
            <label
              htmlFor={targetTenantSelectId}
              {...stylex.props(styles.fieldLabel)}
            >
              <span>Target Tenant</span>
              <select
                id={targetTenantSelectId}
                value={activeTenantId}
                disabled={Boolean(persona.boundTenantId)}
                onChange={(e) => requestTargetTenantChange(e.target.value)}
                {...stylex.props(styles.input)}
              >
                {isAggregateScope ? (
                  <option value="">
                    Select target tenant (aggregate view is read-only)
                  </option>
                ) : null}
                {authorizedTenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.displayName} ({t.id.slice(0, 8)})
                  </option>
                ))}
              </select>
            </label>
          </div>
          <StatusBadge tone={activeTenantId ? "healthy" : "warning"}>
            {activeTenantId
              ? `Scoped: ${tenantNameById(activeTenantId)}`
              : "Aggregate Read-Only"}
          </StatusBadge>
        </section>

        {!activeTenantId ? (
          <InlineAlert
            tone="info"
            message="Header scope is All Authorized Tenants. Choose an explicit Target Tenant above to search tenant knowledge and enable publishing or promotion."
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
              <form
                onSubmit={handleSearchSubmit}
                {...stylex.props(styles.searchRow)}
              >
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
                <Button type="submit" disabled={!activeTenantId}>
                  Search
                </Button>
              </form>
            </search>

            {searchQuery.isError ? (
              <div {...stylex.props(styles.formStack)}>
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
              <p {...stylex.props(styles.metaText)}>
                Select a Target Tenant to search knowledge entries.
              </p>
            ) : searchQuery.isLoading ? (
              <p {...stylex.props(styles.metaText)}>
                Searching knowledge base...
              </p>
            ) : results.length === 0 && !searchQuery.isError ? (
              <p {...stylex.props(styles.metaText)}>
                No matching knowledge entries found.
              </p>
            ) : null}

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
          <div {...stylex.props(styles.formStack)}>
            <p {...stylex.props(styles.metaText)}>
              Promoting <strong>{promotionCandidate.entry.title}</strong> from{" "}
              {tenantNameById(promotionCandidate.sourceTenantId)} (pinned source
              version v{String(promotionCandidate.entry.version)},{" "}
              {promotionCandidate.candidateMarkdown.length} characters). Verify
              no tenant-confidential details remain before publishing to the
              MSP-wide library.
            </p>
            <div {...stylex.props(styles.mono)}>
              Entry ID: {promotionCandidate.entry.id} | Pinned Source Version: v
              {String(promotionCandidate.entry.version)}
            </div>
            <label htmlFor={promoBodyId} {...stylex.props(styles.fieldLabel)}>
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
                {...stylex.props(styles.textarea, styles.promoTextarea)}
              />
            </label>
            <div {...stylex.props(styles.buttonRow)}>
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

      <ModalDialog
        open={pendingTenantSwitch !== null}
        onClose={() => setPendingTenantSwitch(null)}
        title="Discard Unsaved Knowledge Drafts?"
        allowBackdropDismiss={false}
      >
        <p {...stylex.props(styles.metaText)}>
          You have unsaved knowledge drafts for {tenantNameById(activeTenantId)}
          . Switching Target Tenant to{" "}
          {tenantNameById(pendingTenantSwitch ?? "")} will discard them.
        </p>
        <div {...stylex.props(styles.buttonRow)}>
          <Button
            data-autofocus="true"
            onClick={() => setPendingTenantSwitch(null)}
          >
            Keep Editing
          </Button>
          <Button variant="danger" onClick={confirmTargetTenantSwitch}>
            Discard Drafts &amp; Switch
          </Button>
        </div>
      </ModalDialog>
    </div>
  )
}
