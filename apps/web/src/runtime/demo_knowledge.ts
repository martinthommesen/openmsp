import { canViewTier } from "./visibility"
import { create } from "@bufbuild/protobuf"
import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { Code, ConnectError, type ServiceImpl } from "@connectrpc/connect"
import {
  DEMO_IDS,
  KnowledgeEntrySchema,
  newUuidV7,
  VisibilityTier,
  WorkItemKind,
  type CatalogService,
  type KnowledgeEntry,
} from "@openmsp/rpc-contracts"
import type { DemoCommand } from "./demo_commands"
import { articleKinds, isVisibleArticle } from "./knowledge"
import type { ActivePersona } from "./openmsp_data"
import { isMspRole, isWorkspaceEligibleRole } from "./persona"

function redact(value: string) {
  return value
    .replace(/\{\{(?:pii|subject):[^}]+\}\}/gi, "[REDACTED_SHARED_RUNBOOK]")
    .replace(/[^\s@]+@[^\s@]+/g, "[REDACTED_EMAIL]")
    .replace(
      /\bbearer\s+\S+|\beyJ[\w-]+\.[\w-]+\.[\w-]+/gi,
      "[REDACTED_CREDENTIAL]",
    )
}

function shareable(article: KnowledgeEntry) {
  return (
    !!article.tenantId &&
    (article.entryKind === "runbook" || article.entryKind === "postmortem")
  )
}

export function demoKnowledge(
  persona: () => ActivePersona,
  allowed: (tenant: string) => boolean,
  ticket: (tenant: string, id: string) => unknown,
  command: DemoCommand,
) {
  const localKnowledge: Array<KnowledgeEntry> = [
    {
      $typeName: "openmsp.v1.KnowledgeEntry",
      id: "23a9df4b-1b4c-5f0d-8e1a-400000000101",
      providerId: DEMO_IDS.providerNordicCloud,
      tenantId: DEMO_IDS.tenantFjordBank,
      entryKind: "runbook",
      updatedAt: timestampFromMs(Date.now() - 1800000),
      visibility: VisibilityTier.TENANT_INTERNAL,
      title: "CloudNativePG Connection Pool Saturation Rollback Runbook",
      bodyTokenizedMarkdown:
        "Verify `pg_stat_activity` backend count against `max_connections`. When saturation correlates with an ArgoCD `DB_POOL_MAX` bump, execute `argocd.rollbackToRevision` with MSP SRE + Client Prod Owner co-sign.",
      sourceWorkItemId: DEMO_IDS.workItemFjordBank1042,
      relatedCfsUris: ["sid:cfs:fjordbank:instant-payments"],
      version: 2n,
    },
    {
      $typeName: "openmsp.v1.KnowledgeEntry",
      id: "23a9df4b-1b4c-5f0d-8e1a-400000000102",
      providerId: DEMO_IDS.providerNordicCloud,
      tenantId: DEMO_IDS.tenantOsloLogistics,
      entryKind: "faq",
      updatedAt: timestampFromMs(Date.now() - 86400000),
      visibility: VisibilityTier.PUBLIC_REQUESTER,
      title: "Requesting Isolated Staging Kubernetes Namespaces & Quotas",
      bodyTokenizedMarkdown:
        "Use the `k8s.namespace.provision` catalog item to provision a NetworkPolicy-isolated namespace with default 12 CPU cores and automatic ArgoCD ApplicationSet registration.",
      sourceWorkItemId: DEMO_IDS.workItemOsloOrder2018,
      relatedCfsUris: ["sid:cfs:oslologistics:fleet-routing"],
      version: 1n,
    },
  ]

  function roleFor(tenant: string, write = false) {
    const { role } = persona()
    if (
      !tenant ||
      !allowed(tenant) ||
      (write && !isWorkspaceEligibleRole(role))
    )
      throw new ConnectError("Tenant unavailable.", Code.PermissionDenied)
    return role
  }

  function read(tenant: string, id: string) {
    const role = roleFor(tenant)
    const article = localKnowledge.find(
      (e) => e.id === id && isVisibleArticle(e, role, tenant),
    )
    if (!article) throw new ConnectError("Article unavailable.", Code.NotFound)
    return article
  }
  function review(tenant: string, id: string, version: bigint | undefined) {
    const article = read(tenant, id)
    if (!article.tenantId)
      throw new ConnectError("Read-only article.", Code.PermissionDenied)
    if (!version)
      throw new ConnectError(
        "Specify the article version.",
        Code.InvalidArgument,
      )
    if (article.version !== version)
      throw new ConnectError("The article changed.", Code.Aborted)
    return article
  }

  function search(tenant: string, query: string, limit: number) {
    const role = roleFor(tenant)
    const terms = query.trim().toLowerCase().split(/\s+/)
    return localKnowledge
      .filter((e) => isVisibleArticle(e, role, tenant))
      .filter((e) =>
        terms.every((term) =>
          (e.title + " " + e.bodyTokenizedMarkdown)
            .toLowerCase()
            .includes(term),
        ),
      )
      .sort(
        (a, b) =>
          Number((b.updatedAt?.seconds ?? 0n) - (a.updatedAt?.seconds ?? 0n)) ||
          (b.updatedAt?.nanos ?? 0) - (a.updatedAt?.nanos ?? 0) ||
          a.id.localeCompare(b.id),
      )
      .slice(0, limit > 0 ? Math.min(50, limit) : 20)
      .map(
        ({
          id,
          title,
          tenantId,
          visibility,
          entryKind,
          version,
          updatedAt,
          bodyTokenizedMarkdown,
        }) => ({
          id,
          title,
          tenantId,
          visibility,
          entryKind,
          version,
          updatedAt,
          snippetMd: Array.from(bodyTokenizedMarkdown).slice(0, 600).join(""),
        }),
      )
  }
  return {
    getKnowledgeEntry(req) {
      const entry = read(req.tenantId, req.knowledgeEntryId)
      return {
        entry,
        providerDraft:
          isMspRole(persona().role) && shareable(entry)
            ? {
                title: redact(entry.title),
                bodyMarkdown: redact(entry.bodyTokenizedMarkdown),
              }
            : undefined,
      }
    },
    searchKnowledgeEntries(req) {
      return { results: search(req.tenantId, req.queryText, req.topK) }
    },
    upsertKnowledgeEntry(req) {
      const role = roleFor(req.tenantId, true)
      const visibility = req.visibility || VisibilityTier.TENANT_INTERNAL
      if (!canViewTier(role, visibility))
        throw new ConnectError(
          "Select another audience.",
          Code.PermissionDenied,
        )
      const entryKind = req.entryKind.trim().toLowerCase()
      if (
        !articleKinds.has(entryKind) ||
        !req.title.trim() ||
        !req.bodyMarkdown.trim() ||
        (req.knowledgeEntryId === undefined) !==
          (req.expectedVersion === undefined)
      )
        throw new ConnectError("Invalid article.", Code.InvalidArgument)
      return command(req, () => {
        const prior =
          req.knowledgeEntryId === undefined
            ? undefined
            : review(req.tenantId, req.knowledgeEntryId, req.expectedVersion)
        if (req.sourceWorkItemId) ticket(req.tenantId, req.sourceWorkItemId)
        const entry = create(KnowledgeEntrySchema, {
          id: prior?.id ?? newUuidV7(),
          providerId: DEMO_IDS.providerNordicCloud,
          tenantId: req.tenantId,
          entryKind,
          visibility,
          title: req.title.trim(),
          bodyTokenizedMarkdown: req.bodyMarkdown,
          sourceWorkItemId: req.sourceWorkItemId,
          relatedCfsUris: req.relatedCfsUris,
          version: (prior?.version ?? 0n) + 1n,
          updatedAt: timestampFromMs(Date.now()),
        })
        if (prior) localKnowledge[localKnowledge.indexOf(prior)] = entry
        else localKnowledge.push(entry)
        return { knowledgeEntryId: entry.id, version: entry.version }
      })
    },
    promoteKnowledgeEntry(req) {
      if (!isMspRole(roleFor(req.sourceTenantId, true)))
        throw new ConnectError(
          "Only MSP operators can share articles.",
          Code.PermissionDenied,
        )
      if (!req.sanitizedTitle.trim() || !req.sanitizedBodyMarkdown.trim())
        throw new ConnectError(
          "Title and text are required.",
          Code.InvalidArgument,
        )
      return command(req, () => {
        const source = review(
          req.sourceTenantId,
          req.knowledgeEntryId,
          req.expectedSourceVersion,
        )
        if (!shareable(source))
          throw new ConnectError(
            "Select a runbook or postmortem.",
            Code.FailedPrecondition,
          )
        const providerEntry = create(KnowledgeEntrySchema, {
          id: newUuidV7(),
          providerId: DEMO_IDS.providerNordicCloud,
          entryKind: "provider_shared_runbook",
          visibility: VisibilityTier.MSP_INTERNAL,
          title: redact(req.sanitizedTitle.trim()),
          bodyTokenizedMarkdown: redact(req.sanitizedBodyMarkdown),
          version: 1n,
          updatedAt: timestampFromMs(Date.now()),
        })
        localKnowledge.push(providerEntry)
        return {
          knowledgeEntryId: providerEntry.id,
          version: providerEntry.version,
        }
      })
    },
    deleteKnowledgeEntry(req) {
      const role = roleFor(req.tenantId, true)
      if (!isMspRole(role) && role !== "client_admin")
        throw new ConnectError("Admin access required.", Code.PermissionDenied)
      return command(req, () => {
        const entry = review(
          req.tenantId,
          req.knowledgeEntryId,
          req.expectedVersion,
        )
        localKnowledge.splice(localKnowledge.indexOf(entry), 1)
        return {}
      })
    },
    routeConversationalIntent: (req) => {
      const lower = req.userUtterance.toLowerCase()
      const isRole =
        lower.includes("role") ||
        lower.includes("access") ||
        lower.includes("zitadel")
      const isIncident =
        lower.includes("5xx") ||
        lower.includes("error") ||
        lower.includes("outage") ||
        lower.includes("saturation") ||
        lower.includes("slow")
      const cited = search(req.tenantId, req.userUtterance, 3)
      return {
        recommendedBlueprintId: isRole
          ? DEMO_IDS.blueprintJitRoleAccess
          : DEMO_IDS.blueprintK8sNamespace,
        recommendedWorkItemKind: isIncident
          ? WorkItemKind.TROUBLE_TICKET
          : WorkItemKind.SERVICE_ORDER,
        prefilledFieldsJson: isRole
          ? '{"role_slug":"logs-investigator","duration_hours":4,"business_reason":"Investigate production checkout latency"}'
          : '{"namespace_slug":"payments-sandbox","environment":"staging","cpu_quota_cores":12,"cost_center":"CC-4410"}',
        citedKnowledge: cited,
        assistantReplyMd: isIncident
          ? "This looks like an incident. Review the support ticket below."
          : isRole
            ? "Matched Time-Boxed Zitadel OIDC Role Grant (iam.zitadel.jit-group@v1.1) and pre-filled 4h logs-investigator access."
            : "Matched Provision Isolated Kubernetes Namespace (k8s.namespace.provision@v1.2) and pre-filled resource quotas.",
      }
    },
  } satisfies Partial<ServiceImpl<typeof CatalogService>>
}
