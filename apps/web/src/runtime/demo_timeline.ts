import { create, type MessageInitShape } from "@bufbuild/protobuf"
import { timestampFromMs, timestampNow } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  DEMO_IDS,
  TEMPORAL_WORKER_ID,
  type OperationsService,
  newUuidV7,
  TimelineEntrySchema,
  type TransitionWorkItemRequest,
  VisibilityTier,
} from "@openmsp/rpc-contracts"
import type { DemoCommand } from "./demo_commands"
import { orderedTimeline } from "./timeline"
import type { ActivePersona, WorkItemRow } from "./openmsp_data"
import { canViewTier, ticketAudiences } from "./visibility"

type Ticket = Pick<WorkItemRow, "id" | "tenantId" | "lifecycleState">

export function demoTimeline(
  persona: () => ActivePersona,
  ticket: (tenant: string, key: string) => Ticket,
  command: DemoCommand,
) {
  const now = Date.now()
  const initial: MessageInitShape<typeof TimelineEntrySchema>[] = [
    {
      createdAt: timestampFromMs(now - 6 * 60000),
      id: "23a9df4b-1b4c-5f0d-8e1a-100000000101",
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      entryType: "COMMENT",
      visibility: VisibilityTier.PUBLIC_REQUESTER,
      authorPseudonymId: DEMO_IDS.actorSystem,
      authorKind: "system",
      bodyTokenizedMd:
        "Correlated 2 alarms (`HighErrorRate5xx`, `VippsFastBurnSLO`) impacting **Vipps & SEPA Instant Checkout** (Platinum 24x7).",
    },
    {
      createdAt: timestampFromMs(now - 5 * 60000),
      id: "23a9df4b-1b4c-5f0d-8e1a-100000000102",
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      entryType: "COMMENT",
      visibility: VisibilityTier.MSP_INTERNAL,
      authorPseudonymId: DEMO_IDS.actorAstrid,
      authorKind: "human",
      bodyTokenizedMd:
        "**MSP internal check:** Shared EU-North Envoy Gateway is healthy at `0.01%` error rate; fault is isolated to FjordBank `cnpg/payments-pg-primary` saturation.",
    },
    {
      createdAt: timestampFromMs(now - 4 * 60000),
      id: "23a9df4b-1b4c-5f0d-8e1a-100000000103",
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      entryType: "AGENT_DIAGNOSTIC",
      visibility: VisibilityTier.TENANT_INTERNAL,
      authorPseudonymId: TEMPORAL_WORKER_ID,
      authorKind: "ai_agent",
      bodyTokenizedMd:
        "**Root-cause match (0.96 confidence):** ArgoCD sync `a81f2c9` modified `deploy/checkout-api` 7m ago. Proposed `argocd.rollbackToRevision` to `7f3d901`.",
    },
  ]
  const entries = initial.map((item) => create(TimelineEntrySchema, item))

  function audience(tier: VisibilityTier) {
    if (!tier || !ticketAudiences.has(tier))
      throw new ConnectError(
        "Select an audience for the comment.",
        Code.InvalidArgument,
      )
    if (!canViewTier(persona().role, tier))
      throw new ConnectError(
        "Cannot post to that audience.",
        Code.PermissionDenied,
      )
    return tier
  }

  function post(
    item: Ticket,
    message: MessageInitShape<typeof TimelineEntrySchema>,
  ) {
    if (
      message.emailMessageId &&
      entries.some(
        (entry) =>
          entry.tenantId === item.tenantId &&
          entry.emailMessageId === message.emailMessageId,
      )
    )
      throw new ConnectError(
        "That email message has already been recorded.",
        Code.AlreadyExists,
      )
    const entry = create(TimelineEntrySchema, {
      ...message,
      id: newUuidV7(),
      tenantId: item.tenantId,
      workItemId: item.id,
      authorKind: "human",
      authorPseudonymId: persona().actorId,
      createdAt: timestampNow(),
    })
    entries.push(entry)
    return { entry }
  }

  const operations = {
    async listTimelineEntries(req) {
      const item = ticket(req.tenantId, req.workItemId)
      const events = await orderedTimeline(
        entries,
        { tenantId: item.tenantId, workItemId: item.id },
        persona().role,
      )
      const page = req.page
      const size = Math.min(500, page?.pageSize || 100)
      let start = page?.offset ?? 0
      if (page?.pageToken) {
        if (start)
          throw new ConnectError(
            "Cannot combine a timeline token and offset",
            Code.InvalidArgument,
          )
        start = events.findIndex(({ entry }) => entry.id === page.pageToken) + 1
        if (!start)
          throw new ConnectError("Invalid timeline token", Code.InvalidArgument)
      }
      if (start < 0 || size < 0)
        throw new ConnectError(
          "Invalid page size or offset",
          Code.InvalidArgument,
        )
      const rows = events.slice(start, start + size).map(({ entry }) => entry)
      return {
        entries: rows,
        page: {
          totalCount: page?.includeTotalCount ? BigInt(events.length) : 0n,
          nextPageToken: start + size < events.length ? rows.at(-1)!.id : "",
        },
      }
    },
    appendTimelineEntry(req) {
      if (!req.tenantId || !req.bodyMd.trim())
        throw new ConnectError(
          "Choose a tenant and enter a comment.",
          Code.InvalidArgument,
        )
      const item = ticket(req.tenantId, req.workItemId)
      const visibility = audience(req.visibility)
      return command(req, () =>
        post(item, {
          entryType: "COMMENT",
          visibility,
          bodyTokenizedMd: req.bodyMd.trim(),
          emailMessageId: req.emailMessageId.trim(),
          emailInReplyTo: req.emailInReplyTo.trim(),
          externalChatThreadId: req.externalChatThreadId.trim(),
        }),
      )
    },
  } satisfies Partial<ServiceImpl<typeof OperationsService>>
  function transition(item: Ticket, req: TransitionWorkItemRequest) {
    post(item, {
      entryType: "STATE_TRANSITION",
      fromLifecycleState: item.lifecycleState,
      toLifecycleState: req.targetLifecycleState,
      statusChangeReason: req.statusChangeReason,
      bodyTokenizedMd: req.commentMd,
      visibility: audience(
        !req.commentMd && !req.commentVisibility
          ? VisibilityTier.PUBLIC_REQUESTER
          : req.commentVisibility,
      ),
    })
  }
  return { operations, transition }
}
