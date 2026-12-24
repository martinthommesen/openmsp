import { Button, InlineAlert } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useQuery } from "@tanstack/react-query"
import React, { useState } from "react"
import { useShellContext } from "../router"
import {
  projectApprovalFromProto,
  runWithResilientRpc,
} from "../runtime/openmsp_data"
import { ApprovalInbox } from "./ApprovalInbox"
import { ui } from "./workspace.styles"

export function PeerAccessRequests({
  tenantId,
  onResult,
}: {
  tenantId: string
  onResult: (message: string) => void
}) {
  const { persona, authorizedTenants } = useShellContext()
  const [pages, setPages] = useState([""])
  const token = pages[pages.length - 1]!
  const scope = authorizedTenants.find((t) => t.id === tenantId)?.displayName
  const query = useQuery({
    queryKey: ["jit-peer-requests", persona.actorId, tenantId, token],
    gcTime: 0,
    retry: false,
    queryFn: async ({ signal }) => {
      const result = await runWithResilientRpc(
        "IntelligenceService.ListApprovalRequests",
        (clients, rpcSignal) =>
          clients.intelligence.listApprovalRequests(
            {
              tenantIds: tenantId ? [tenantId] : [],
              forJitPeerReview: true,
              page: { pageSize: 10, pageToken: token, includeTotalCount: true },
            },
            { signal: rpcSignal },
          ),
        signal,
      )
      const requests = result.items.map((apr) => {
        if (
          (tenantId && apr.tenantId !== tenantId) ||
          apr.status !== "PENDING" ||
          apr.subjectKind !== "JIT_BREAK_GLASS" ||
          !apr.quorum ||
          apr.quorum.requireClientProdCosign ||
          apr.requesterPseudonymId === persona.actorId
        )
          throw new Error(
            "Unexpected access request. Refresh to load the current list.",
          )
        return projectApprovalFromProto(apr, { ephemeralRamOnly: true })
      })
      return { requests, next: result.page?.nextPageToken }
    },
  })
  const next = query.data?.next
  const requests = query.isError ? [] : (query.data?.requests ?? [])
  return (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 {...stylex.props(ui.heading)}>Peer requests</h2>
        <Button
          compact
          disabled={query.isFetching}
          onClick={() => void query.refetch()}
        >
          Refresh
        </Button>
      </div>
      <p {...stylex.props(ui.description)}>
        {tenantId
          ? "Requests from other operators for " + (scope || tenantId) + "."
          : "Requests from other operators across tenants you can review."}
      </p>
      {query.isError ? (
        <InlineAlert
          tone="error"
          message="Could not load peer requests. Refresh to try again."
        />
      ) : query.isFetching ? (
        <p role="status" {...stylex.props(ui.meta)}>
          Checking for requests…
        </p>
      ) : (
        !requests.length && (
          <p role="status" {...stylex.props(ui.meta)}>
            {token
              ? "No requests remain on this page."
              : "No peer requests are waiting."}
          </p>
        )
      )}
      <ApprovalInbox
        requests={requests}
        canReview
        refreshing={query.isFetching}
        onResult={(message) => {
          if (token) setPages([""])
          onResult(message)
        }}
      />
      {(token || next) && (
        <nav aria-label="Peer request pages" {...stylex.props(ui.rowBetween)}>
          <Button
            compact
            disabled={!token || query.isFetching}
            onClick={() => setPages((p) => p.slice(0, -1))}
          >
            Previous
          </Button>
          <span {...stylex.props(ui.meta)}>Page {pages.length}</span>
          <Button
            compact
            disabled={!next || query.isFetching || query.isError}
            onClick={() => next && setPages((p) => [...p, next])}
          >
            Next
          </Button>
        </nav>
      )}
    </section>
  )
}
