import { Button, InlineAlert, ModalDialog } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import React, { useId, useState } from "react"

import { useShellContext } from "../router"
import {
  accessDetails,
  approvalBlock,
  deadline,
  isAccessRequest,
  sameRevision,
  useApprovalClock,
} from "../runtime/approvals"
import type { ApprovalRow } from "../runtime/openmsp_data"
import { accessDuration } from "../runtime/time"
import { useApprovalDecision } from "../runtime/useApprovalDecision"
import { ui } from "./workspace.styles"

const styles = stylex.create({
  inbox: { minInlineSize: 0, overflowWrap: "anywhere" },
  requests: { margin: 0, padding: 0, listStyle: "none" },
  body: { flex:"1 1 18rem",minInlineSize: 0, display: "grid", gap: "0.25rem" },
  row: {
    paddingBlock: "0.75rem",
    borderBottomColor: tokens.borderDefault,
    borderBottomStyle: "solid",
    borderBottomWidth: "1px",
    ":last-child": { borderBottomWidth: 0 },
  },
  fields: {
    display: "grid",
    margin: 0,
    rowGap: "0.75rem",
    columnGap: "1rem",
    gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 15rem), 1fr))",
  },
  pair: { minInlineSize: 0 },
  wide: { gridColumn: "1 / -1" },
  value: {
    margin: 0,
    marginTop: "0.1875rem",
    lineHeight: 1.45,
    whiteSpace: "pre-wrap",
    fontVariantNumeric: "tabular-nums",
  },
  summary: { cursor: "pointer", paddingBlock: "0.5rem" },
  reason: {
    borderInlineStartWidth: "3px",
    borderInlineStartStyle: "solid",
    borderInlineStartColor: tokens.borderStrong,
    paddingInlineStart: "0.75rem",
  },
})

function RequestDetails({
  request,
  tenant,
}: {
  request: ApprovalRow
  tenant: string
}) {
  const access = accessDetails(request)
  const temporary = isAccessRequest(request)
  const revision = (
    <>
      <div {...stylex.props(ui.meta)}>Proposal {request.id}</div>
      <div {...stylex.props(ui.mono)}>
        SHA-256 {request.currentPayloadJcsSha256}
      </div>
      <pre {...stylex.props(ui.codeBlock)}>{request.currentPayloadJson}</pre>
    </>
  )
  return (
    <>
      <div>
        <strong>
          <bdi>{tenant}</bdi>
        </strong>
        {tenant !== request.tenantId && (
          <div {...stylex.props(ui.meta)}>{request.tenantId}</div>
        )}
      </div>
      {access && (
        <div {...stylex.props(styles.reason)}>
          <div {...stylex.props(ui.meta)}>Reason for access</div>
          <p dir="auto" {...stylex.props(styles.value)}>
            {access.justification}
          </p>
        </div>
      )}
      <dl {...stylex.props(styles.fields)}>
        {access && (
          <div {...stylex.props(styles.pair)}>
            <dt {...stylex.props(ui.meta)}>Access duration</dt>
            <dd {...stylex.props(styles.value)}>
              <strong>{accessDuration(access.seconds)}</strong>
            </dd>
          </div>
        )}
        <div {...stylex.props(styles.pair)}>
          <dt {...stylex.props(ui.meta)}>Decide by</dt>
          <dd {...stylex.props(styles.value)}>
            {deadline(request) ?? "Unavailable"}
          </dd>
        </div>
        <div {...stylex.props(styles.pair)}>
          <dt {...stylex.props(ui.meta)}>Requester ID</dt>
          <dd {...stylex.props(styles.value)}>
            <bdi>{request.requesterPseudonymId}</bdi>
          </dd>
        </div>
        {access ? (
          <div {...stylex.props(styles.pair)}>
            <dt {...stylex.props(ui.meta)}>
              {access.reference === request.workItemId
                ? "Ticket ID"
                : "Alarm ID"}
            </dt>
            <dd {...stylex.props(styles.value)}>
              <bdi>{access.reference}</bdi>
            </dd>
          </div>
        ) : (
          !temporary && (
            <div {...stylex.props(styles.pair)}>
              <dt {...stylex.props(ui.meta)}>Proposed action</dt>
              <dd {...stylex.props(styles.value)}>{request.mcpToolName}</dd>
            </div>
          )
        )}
        {!temporary && request.targetResourceUris.length > 0 && (
          <div {...stylex.props(styles.wide)}>
            <dt {...stylex.props(ui.meta)}>Target resources</dt>
            {request.targetResourceUris.map((uri) => (
              <dd key={uri} {...stylex.props(styles.value)}>
                <bdi>{uri}</bdi>
              </dd>
            ))}
          </div>
        )}
        {!temporary && request.expectedTargetPreconditionRevision && (
          <div {...stylex.props(styles.pair)}>
            <dt {...stylex.props(ui.meta)}>Expected resource revision</dt>
            <dd {...stylex.props(styles.value)}>
              <bdi>{request.expectedTargetPreconditionRevision}</bdi>
            </dd>
          </div>
        )}
        {!temporary && request.connectorBindingId && (
          <div {...stylex.props(styles.pair)}>
            <dt {...stylex.props(ui.meta)}>Connector binding</dt>
            <dd {...stylex.props(styles.value)}>
              Version {request.connectorBindingVersion.toString()}
              <div {...stylex.props(ui.meta)}>{request.connectorBindingId}</div>
            </dd>
          </div>
        )}
        {!temporary && request.requiredServices.length > 0 && (
          <div {...stylex.props(styles.wide)}>
            <dt {...stylex.props(ui.meta)}>Production services</dt>
            {request.requiredServices.map((service) => (
              <dd key={service} {...stylex.props(styles.value)}>
                {service}
              </dd>
            ))}
          </div>
        )}
      </dl>
      {!temporary && (
        <p {...stylex.props(ui.description)}>
          {request.requireClientProdCosign
            ? request.requiredServices.length > 0
              ? "Each production service needs both MSP and client approval."
              : "One MSP reviewer and one client approver must agree."
            : request.requiredServices.length > 0
              ? "Every production service needs independent approval."
              : "One independent approval is required."}
        </p>
      )}
      {temporary ? (
        <details>
          <summary {...stylex.props(styles.summary)}>
            Request ID and original data
          </summary>
          {revision}
        </details>
      ) : (
        revision
      )}
      <p {...stylex.props(ui.description)}>
        {temporary
          ? "Approval grants the requester immediate access to this tenant for the duration shown. Rejection closes only this request."
          : "Approval may authorize immediate execution. Rejection stops the proposed change."}
      </p>
    </>
  )
}

type InboxProps = {
  requests: readonly ApprovalRow[]
  onResult: (message: string) => void
  canReview: boolean
  refreshing?: boolean
  onAmend?: (apr: ApprovalRow) => void
}

export function ApprovalInbox({
  requests,
  onResult,
  onAmend,
  canReview,
  refreshing,
}: InboxProps) {
  const { persona, authorizedTenants } = useShellContext()
  const prefix = useId()
  const decisions = useApprovalDecision(persona.actorId)
  const [review, setReview] = useState<ApprovalRow>()
  const [error, setError] = useState("")
  const [busy, setBusy] = useState<"approve" | "reject">()
  const now = useApprovalClock(requests)
  const tenantName = (id: string) =>
    authorizedTenants.find((t) => t.id === id)?.displayName || id

  const current = review && requests.find((apr) => sameRevision(apr, review))
  const temporary = review && isAccessRequest(review)
  const cosign =
    review?.requireClientProdCosign && persona.role.startsWith("client_")
  const blocked =
    !current || !canReview
      ? "This proposal changed or closed. Return to the list to review the current revision."
      : approvalBlock(current, persona, now)
  async function submit(approved: boolean) {
    if (
      !review ||
      !current ||
      blocked ||
      busy ||
      refreshing ||
      decisions.pending(review.id)
    )
      return
    const reason = approvalBlock(current, persona, Date.now())
    if (reason) {
      setError(reason)
      return
    }
    setError("")
    setBusy(approved ? "approve" : "reject")
    try {
      const result = await decisions.decide({
        tenantId: review.tenantId,
        approvalRequestId: review.id,
        expectedPayloadJcsSha256: review.currentPayloadJcsSha256,
        approved,
        amendOnly: false,
        decisionReason: temporary
          ? approved
            ? "Approved temporary access"
            : "Declined temporary access"
          : approved
            ? cosign
              ? "Co-signed production change"
              : "Approved proposed action"
            : "Rejected proposed action",
      })
      if (!result) return
      setReview(undefined)
      onResult(
        !approved
          ? "Request rejected for " + tenantName(review.tenantId) + "."
          : !result.quorumFullySatisfied
            ? "Your vote was recorded. Waiting for the remaining approvals."
            : temporary
              ? "Temporary access granted for " +
                tenantName(review.tenantId) +
                "."
              : "Approval complete for " + tenantName(review.tenantId) + ".",
      )
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not confirm the decision. Retry with the same details.",
      )
    } finally {
      setBusy(undefined)
    }
  }
  if (!requests.length && !review && !busy && !error) return null
  return (
    <div {...stylex.props(styles.inbox)}>
      {!review && busy && (
        <p role="status" {...stylex.props(ui.meta)}>
          Recording your decision…
        </p>
      )}
      {!review && error && (
        <InlineAlert
          tone="error"
          message={error}
          onDismiss={() => setError("")}
        />
      )}
      {requests.length > 0 && (
        <ul {...stylex.props(styles.requests)}>
          {requests.map((apr) => {
            const titleId = prefix + apr.id
            const access = accessDetails(apr)
            const isJit = isAccessRequest(apr)
            const reason = approvalBlock(apr, persona, now)
            const due = deadline(apr)
            return (
              <li key={apr.id} {...stylex.props(ui.rowBetween, styles.row)}>
                <div {...stylex.props(styles.body)}>
                  <strong id={titleId}>
                    {isJit ? (
                      <>
                        <bdi>{tenantName(apr.tenantId)}</bdi> ·{" "}
                        {access
                          ? accessDuration(access.seconds) + " of access"
                          : "Temporary access"}
                      </>
                    ) : (
                      apr.mcpToolName
                    )}
                  </strong>
                  {access && (
                    <div dir="auto" {...stylex.props(ui.snippet)}>
                      {access.justification}
                    </div>
                  )}
                  {!isJit && (
                    <div {...stylex.props(ui.meta)}>
                      {apr.requireClientProdCosign
                        ? "MSP and client approval"
                        : "Independent approval"}{" "}
                      · {apr.decisionCount}{" "}
                      {apr.decisionCount === 1 ? "vote" : "votes"}
                      {apr.requiredServices.length > 0 &&
                        " · " +
                          apr.coveredServices.length +
                          "/" +
                          apr.requiredServices.length +
                          " services covered"}
                    </div>
                  )}
                  {!isJit && requests.length > 1 && (
                    <div {...stylex.props(ui.mono)}>Request {apr.id}</div>
                  )}
                  <div {...stylex.props(ui.meta)}>
                    {due ? "Decide by " + due : "Deadline unavailable"}
                  </div>
                  {canReview && reason && (
                    <p {...stylex.props(ui.meta)}>{reason}</p>
                  )}
                </div>
                <div {...stylex.props(ui.actions)}>
                  {onAmend &&
                    canReview &&
                    !isJit &&
                    apr.status === "PENDING" &&
                    !!apr.expiresAtMs &&
                    apr.expiresAtMs > now &&
                    !!due &&
                    !!apr.currentPayloadJcsSha256 && (
                      <Button
                        compact
                        aria-describedby={titleId}
                        disabled={!!busy || refreshing}
                        onClick={() => onAmend(apr)}
                      >
                        Edit proposal
                      </Button>
                    )}
                  {canReview && !reason ? (
                    <Button
                      compact
                      aria-describedby={titleId}
                      disabled={!!busy || refreshing}
                      onClick={() => {
                        setError("")
                        setReview(apr)
                      }}
                    >
                      {isJit ? "Review access" : "Review change"}
                    </Button>
                  ) : (
                    !canReview && (
                      <span {...stylex.props(ui.meta)}>
                        {onAmend
                          ? "Waiting for an authorized reviewer."
                          : "Waiting for a client approver."}
                      </span>
                    )
                  )}
                </div>
              </li>
            )
          })}
        </ul>
      )}
      <ModalDialog
        open={!!review}
        title={
          temporary
            ? "Review temporary access"
            : review?.requireClientProdCosign
              ? "Review production change"
              : "Review proposed action"
        }
        onClose={() => {
          setReview(undefined)
          setError("")
        }}
        allowBackdropDismiss={false}
      >
        {review && (
          <div {...stylex.props(ui.formStack, styles.inbox)}>
            {current && canReview && (
              <RequestDetails
                request={current}
                tenant={tenantName(current.tenantId)}
              />
            )}
            {!busy && blocked && <InlineAlert tone="warning" message={blocked} />}
            {error && <InlineAlert tone="error" message={error} />}
            <div {...stylex.props(ui.rowBetween)}>
              <Button
                onClick={() => {
                  setReview(undefined)
                  setError("")
                }}
              >
                Back to list
              </Button>
              <div {...stylex.props(ui.actions)}>
                <Button
                  variant="danger"
                  disabled={!!busy || !!blocked || refreshing}
                  onClick={() => void submit(false)}
                >
                  {busy === "reject" ? "Rejecting…" : "Reject request"}
                </Button>
                <Button
                  variant="primary"
                  disabled={!!busy || !!blocked || refreshing}
                  onClick={() => void submit(true)}
                >
                  {busy === "approve"
                    ? "Recording…"
                    : temporary
                      ? "Grant access"
                      : cosign
                        ? "Co-sign change"
                        : "Approve action"}
                </Button>
              </div>
            </div>
          </div>
        )}
      </ModalDialog>
    </div>
  )
}
