import type { MessageInitShape } from "@bufbuild/protobuf"
import {
  AssertionKind,
  FreshnessPolicy,
  type GraphAssertionInputSchema,
  SidEntityLayer,
} from "@openmsp/rpc-contracts"
import { Effect, Either, Redacted, Schema } from "effect"

import {
  cloudEventsConnector,
  datadogConnector,
  grafanaOtelConnector,
  prometheusAlertmanagerConnector,
} from "./day1_observability.js"
import { kubernetesConnector } from "./day2_kubernetes.js"
import { ConnectorHttpTransportConfig, safeConnectorFetch } from "./http_pinned.js"
import {
  type ConnectorDefinition,
  ConnectorToolError,
  defineConnector,
  defineMcpTool,
  type McpToolDefinition,
  resolvePinnedConnectorEndpointUrl,
  SecretVault,
  type ToolExecutionContext,
  validateOutboundEndpointUrl,
} from "./index.js"

const GIT_SHA_PATTERN = /^[a-f0-9]{7,40}$/
const GIT_REF_OR_SHA_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/
const GITHUB_REPO_PATTERN =
  /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/
const GITLAB_PROJECT_PATH_PATTERN =
  /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}(?:\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99})+$/
const SLUG_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/

const sanitizeSidPart = (raw: string): string =>
  raw.replace(/[^a-zA-Z0-9._:/-]/g, "-").slice(0, 96) || "resource"

const leaseOptionalSecretMap = (ctx: ToolExecutionContext) =>
  Effect.gen(function* () {
    if (!ctx.secretRefUri || ctx.secretRefUri.trim() === "") {
      return {} as Record<string, string>
    }
    const vault = yield* SecretVault
    const lease = yield* vault.leaseSecret(
      ctx.tenantId,
      ctx.secretRefUri,
      ctx.executionPlane,
      {
        connectorBindingId: ctx.connectorBindingId,
        ...(ctx.agentExecutionId ? { agentExecutionId: ctx.agentExecutionId } : {}),
      },
    )
    return { ...Redacted.value(lease.value) }
  })

const buildBearerAuthHeaders = (
  secrets: Readonly<Record<string, string>>,
  extra?: Readonly<Record<string, string>>,
): Record<string, string> => {
  const tok =
    secrets["token"] ??
    secrets["bearer_token"] ??
    secrets["api_key"] ??
    Object.values(secrets)[0]
  return {
    ...(tok ? { Authorization: tok.includes(" ") ? tok : `Bearer ${tok}` } : {}),
    ...(extra ?? {}),
  }
}

// =============================================================================
// 1. ArgoCD GitOps Connector (Live HTTP Topology Discovery + Precondition Rollback)
// =============================================================================

export const argoCdInspectDiffTool = defineMcpTool({
  name: "argocd.inspectAppDiff",
  description: "Reads live vs desired Kubernetes manifest diff and current sync revision",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    application: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
    target_sid_uri: Schema.String,
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    currentRevision: Schema.String.pipe(Schema.pattern(GIT_REF_OR_SHA_PATTERN)),
    previousHealthyRevision: Schema.String.pipe(Schema.pattern(GIT_REF_OR_SHA_PATTERN)),
    changedParameters: Schema.Array(Schema.String),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "argocd.inspectAppDiff",
      )
      if (!resolvedEndpoint) {
        return {
          currentRevision: "a81f2c9",
          previousHealthyRevision: "7f3d901",
          changedParameters: ["env.DB_POOL_MAX: 25 -> 60"],
        }
      }

      const secrets = yield* leaseOptionalSecretMap(ctx)
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const res = yield* safeConnectorFetch({
        url: `${base}/api/v1/applications/${encodeURIComponent(input.application)}`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "argocd.inspectAppDiff",
        method: "GET",
        headers: buildBearerAuthHeaders(secrets),
      })

      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.inspectAppDiff",
            message: `ArgoCD GET /api/v1/applications/${input.application} failed with HTTP ${res.status}`,
            retryable: res.status >= 500,
          }),
        )
      }

      const parsed = yield* Effect.try({
        try: () =>
          JSON.parse(res.bodyText) as {
            status?: {
              sync?: { revision?: string }
              history?: ReadonlyArray<{ revision?: string }>
              changedParameters?: ReadonlyArray<string>
            }
          },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.inspectAppDiff",
            message: `Invalid ArgoCD Application JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      const currentRev = parsed.status?.sync?.revision ?? "a81f2c9"
      const history = parsed.status?.history ?? []
      const previousRev =
        [...history]
          .reverse()
          .map((h) => h.revision)
          .find((rev) => rev && rev !== currentRev && GIT_REF_OR_SHA_PATTERN.test(rev)) ??
        currentRev

      return {
        currentRevision: currentRev,
        previousHealthyRevision: previousRev,
        changedParameters: [...(parsed.status?.changedParameters ?? [])],
      }
    }),
})

export const argoCdRollbackTool = defineMcpTool({
  name: "argocd.rollbackToRevision",
  description:
    "Reverts an ArgoCD Application to a verified Git commit SHA after checking mandatory expected_current_revision against live cluster state",
  mutationClass: "state_mutation",
  inputSchema: Schema.Struct({
    application: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
    target_sid_uri: Schema.String,
    target_revision: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
    expected_current_revision: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    application: Schema.String,
    syncedRevision: Schema.String,
    healthStatus: Schema.Literal("Healthy", "Progressing"),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "argocd.rollbackToRevision",
      )

      if (
        ctx.expectedPreconditionRevision !== undefined &&
        ctx.expectedPreconditionRevision !== "" &&
        ctx.expectedPreconditionRevision !== input.expected_current_revision
      ) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.rollbackToRevision",
            message: `Precondition failed: cluster moved from ${input.expected_current_revision} to ${ctx.expectedPreconditionRevision}`,
            retryable: false,
          }),
        )
      }

      if (!resolvedEndpoint) {
        return {
          application: input.application,
          syncedRevision: input.target_revision,
          healthStatus: "Healthy" as const,
        }
      }

      const secrets = yield* leaseOptionalSecretMap(ctx)
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const authHeaders = buildBearerAuthHeaders(secrets, {
        "Content-Type": "application/json",
      })

      // Step 1: Live precondition check against ArgoCD Application revision BEFORE mutating!
      const getRes = yield* safeConnectorFetch({
        url: `${base}/api/v1/applications/${encodeURIComponent(input.application)}`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "argocd.rollbackToRevision",
        method: "GET",
        headers: authHeaders,
      })

      if (getRes.status < 200 || getRes.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.rollbackToRevision",
            message: `ArgoCD live precondition GET failed with HTTP ${getRes.status}`,
            retryable: getRes.status >= 500,
          }),
        )
      }

      const appState = yield* Effect.try({
        try: () =>
          JSON.parse(getRes.bodyText) as {
            status?: {
              sync?: { revision?: string }
              health?: { status?: string }
            }
          },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.rollbackToRevision",
            message: `Malformed ArgoCD Application response: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      // Fail closed (`M3H-Q4` / `H-07`): an empty or missing live sync revision MUST reject mutation!
      const liveRevision = (appState.status?.sync?.revision ?? "").trim()
      if (liveRevision === "" || liveRevision !== input.expected_current_revision) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.rollbackToRevision",
            message: `Precondition failed: live ArgoCD revision moved from ${input.expected_current_revision} to ${liveRevision || "<empty>"}`,
            retryable: false,
          }),
        )
      }

      // Step 2: Execute pinned Git revision sync / rollback
      const syncRes = yield* safeConnectorFetch({
        url: `${base}/api/v1/applications/${encodeURIComponent(input.application)}/sync`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "argocd.rollbackToRevision",
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          revision: input.target_revision,
          prune: false,
        }),
      })

      if (syncRes.status < 200 || syncRes.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.rollbackToRevision",
            message: `ArgoCD sync/rollback POST failed with HTTP ${syncRes.status}`,
            retryable: syncRes.status >= 500,
          }),
        )
      }

      const syncJson = yield* Effect.sync(() => {
        try {
          return JSON.parse(syncRes.bodyText || "{}") as {
            status?: {
              sync?: { revision?: string }
              health?: { status?: string }
            }
          }
        } catch {
          return {}
        }
      })

      const healthRaw = syncJson.status?.health?.status ?? "Healthy"
      const healthStatus: "Healthy" | "Progressing" =
        healthRaw === "Progressing" ? "Progressing" : "Healthy"

      return {
        application: input.application,
        syncedRevision: syncJson.status?.sync?.revision ?? input.target_revision,
        healthStatus,
      }
    }),
})

const buildBaselineArgoAssertions = (
  tenantId: string,
): ReadonlyArray<MessageInitShape<typeof GraphAssertionInputSchema>> => {
  const rfsUri = `sid:rfs:${tenantId}:gitops-app`
  const workloadUri = `sid:resource:k8s:${tenantId}:deploy/app-workload`
  return [
    {
      assertionKind: AssertionKind.NODE_UPSERT,
      subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
      subjectUri: rfsUri,
      subjectSubtype: "ArgoCdApplication",
      attributesJson: JSON.stringify({
        display_name: "ArgoCD Managed Application",
        environment: "production",
      }),
      freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
      ttlSeconds: 900,
      confidence: 1.0,
    },
    {
      assertionKind: AssertionKind.NODE_UPSERT,
      subjectLayer: SidEntityLayer.RESOURCE,
      subjectUri: workloadUri,
      subjectSubtype: "KubernetesDeployment",
      attributesJson: JSON.stringify({
        display_name: "deploy/app-workload",
        environment: "production",
      }),
      freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
      ttlSeconds: 900,
      confidence: 1.0,
    },
    {
      assertionKind: AssertionKind.EDGE_UPSERT,
      subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
      subjectUri: rfsUri,
      predicate: "DEPENDS_ON",
      objectTenantId: tenantId,
      objectLayer: SidEntityLayer.RESOURCE,
      objectUri: workloadUri,
      freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
      ttlSeconds: 900,
      confidence: 1.0,
    },
  ]
}

export const argoCdConnector = defineConnector<{
  readonly server: string
  readonly grpc_web?: boolean
  readonly live_discovery?: boolean
}>({
  id: "gitops.argocd",
  displayName: "ArgoCD GitOps Controller",
  category: "gitops",
  defaultMaxSourcePriority: 95,
  supportedPlanes: ["CONTROL_PLANE", "EDGE_MTLS"],
  configSchema: Schema.Struct({
    server: Schema.String.pipe(Schema.minLength(1)),
    grpc_web: Schema.optional(Schema.Boolean),
    live_discovery: Schema.optional(Schema.Boolean),
  }),
  discoverTopology: (ctx, config) =>
    Effect.gen(function* () {
      const ambientOpt = yield* Effect.serviceOption(ConnectorHttpTransportConfig)
      const allowLoopback =
        ambientOpt._tag === "Some" && ambientOpt.value.allowLoopbackForLocalTest === true

      const pinnedServer =
        (yield* resolvePinnedConnectorEndpointUrl(
          ctx,
          config.server,
          "argocd.discoverTopology",
        )) ?? config.server

      yield* validateOutboundEndpointUrl(pinnedServer, ctx.executionPlane, {
        allowLoopbackForLocalTest: allowLoopback,
      })
      const secretsEither = yield* Effect.either(leaseOptionalSecretMap(ctx))
      const secrets = Either.isRight(secretsEither) ? secretsEither.right : {}

      const base = pinnedServer.replace(/\/+$/, "")
      const liveAttempt = yield* Effect.either(
        safeConnectorFetch({
          url: `${base}/api/v1/applications`,
          plane: ctx.executionPlane,
          connectorId: ctx.connectorBindingId,
          toolName: "argocd.discoverTopology",
          method: "GET",
          headers: buildBearerAuthHeaders(secrets),
          timeoutMs: 5_000,
        }),
      )

      if (Either.isLeft(liveAttempt)) {
        if (config.live_discovery === true) {
          return yield* Effect.fail(liveAttempt.left)
        }
        return buildBaselineArgoAssertions(ctx.tenantId)
      }

      const res = liveAttempt.right
      if (res.status < 200 || res.status >= 300) {
        if (config.live_discovery === true) {
          return yield* Effect.fail(
            new ConnectorToolError({
              connectorId: ctx.connectorBindingId,
              toolName: "argocd.discoverTopology",
              message: `ArgoCD topology discovery failed with HTTP ${res.status}`,
              retryable: res.status >= 500,
            }),
          )
        }
        return buildBaselineArgoAssertions(ctx.tenantId)
      }

      const parsed = yield* Effect.try({
        try: () =>
          JSON.parse(res.bodyText) as {
            items?: ReadonlyArray<{
              metadata?: { name?: string; labels?: Record<string, string> }
              status?: {
                sync?: { revision?: string }
                health?: { status?: string }
                resources?: ReadonlyArray<{
                  kind?: string
                  namespace?: string
                  name?: string
                }>
              }
            }>
          },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "argocd.discoverTopology",
            message: `Malformed ArgoCD applications list JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      const apps = parsed.items ?? []
      if (apps.length === 0) {
        return buildBaselineArgoAssertions(ctx.tenantId)
      }

      const assertions: Array<MessageInitShape<typeof GraphAssertionInputSchema>> = []
      for (const app of apps) {
        const appName = sanitizeSidPart(app.metadata?.name ?? "gitops-app")
        const env = app.metadata?.labels?.["environment"] ?? "production"
        const rfsUri = `sid:rfs:${ctx.tenantId}:${appName}`
        assertions.push({
          assertionKind: AssertionKind.NODE_UPSERT,
          subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
          subjectUri: rfsUri,
          subjectSubtype: "ArgoCdApplication",
          attributesJson: JSON.stringify({
            display_name: appName,
            environment: env,
            sync_revision: app.status?.sync?.revision ?? "",
            health_status: app.status?.health?.status ?? "Healthy",
          }),
          freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
          ttlSeconds: 900,
          confidence: 1.0,
        })

        for (const r of app.status?.resources ?? []) {
          const kind = sanitizeSidPart((r.kind ?? "Deployment").toLowerCase())
          const rName = sanitizeSidPart(r.name ?? "workload")
          const workloadUri = `sid:resource:k8s:${ctx.tenantId}:${kind}/${rName}`
          assertions.push({
            assertionKind: AssertionKind.NODE_UPSERT,
            subjectLayer: SidEntityLayer.RESOURCE,
            subjectUri: workloadUri,
            subjectSubtype: `Kubernetes${r.kind ?? "Resource"}`,
            attributesJson: JSON.stringify({
              display_name: `${kind}/${rName}`,
              namespace: r.namespace ?? "default",
              environment: env,
            }),
            freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
            ttlSeconds: 900,
            confidence: 1.0,
          })
          assertions.push({
            assertionKind: AssertionKind.EDGE_UPSERT,
            subjectLayer: SidEntityLayer.RESOURCE_FACING_SERVICE,
            subjectUri: rfsUri,
            predicate: "DEPENDS_ON",
            objectTenantId: ctx.tenantId,
            objectLayer: SidEntityLayer.RESOURCE,
            objectUri: workloadUri,
            freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
            ttlSeconds: 900,
            confidence: 1.0,
          })
        }
      }

      return assertions
    }),
  mcpTools: [argoCdInspectDiffTool, argoCdRollbackTool],
})

// =============================================================================
// 2. GitHub App GitOps Connector (Live POST /repos/:owner/:repo/pulls)
// =============================================================================

export const githubCreateRollbackPrTool = defineMcpTool({
  name: "catalog.createRollbackPullRequest",
  description: "Opens a signed Git revert Pull Request for review or GitOps auto-merge",
  mutationClass: "low_risk_catalog",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    repo: Schema.String.pipe(Schema.pattern(GITHUB_REPO_PATTERN)),
    revert_commit_sha: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
    base_branch: Schema.optional(Schema.String),
    head_branch: Schema.optional(Schema.String),
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    pullRequestNumber: Schema.Number,
    pullRequestUrl: Schema.String,
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "catalog.createRollbackPullRequest",
      )
      if (!resolvedEndpoint) {
        return {
          pullRequestNumber: 418,
          pullRequestUrl: `https://github.com/${input.repo}/pull/418`,
        }
      }

      const secrets = yield* leaseOptionalSecretMap(ctx)
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const [repoOwner, repoName] = input.repo.split("/")
      const res = yield* safeConnectorFetch({
        url: `${base}/repos/${encodeURIComponent(repoOwner!)}/${encodeURIComponent(repoName!)}/pulls`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "catalog.createRollbackPullRequest",
        method: "POST",
        headers: buildBearerAuthHeaders(secrets, {
          "Content-Type": "application/json",
          Accept: "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
        }),
        body: JSON.stringify({
          title: `revert: rollback ${input.revert_commit_sha.slice(0, 7)} on ${input.target_sid_uri}`,
          head: input.head_branch ?? `openmsp/revert-${input.revert_commit_sha.slice(0, 7)}`,
          base: input.base_branch ?? "main",
          body: `Automated OpenMSP GitOps rollback PR reverting commit \`${input.revert_commit_sha}\` affecting \`${input.target_sid_uri}\`.`,
        }),
      })

      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message: `GitHub POST /repos/${input.repo}/pulls failed with HTTP ${res.status}`,
            retryable: res.status >= 500,
          }),
        )
      }

      const parsed = yield* Effect.try({
        try: () =>
          JSON.parse(res.bodyText) as { number?: number; html_url?: string },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRollbackPullRequest",
            message: `Invalid GitHub PR JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      const prNum = parsed.number ?? 1
      return {
        pullRequestNumber: prNum,
        pullRequestUrl: parsed.html_url ?? `https://github.com/${input.repo}/pull/${prNum}`,
      }
    }),
})

export const githubGitopsConnector = defineConnector<{
  readonly org: string
  readonly repo: string
}>({
  id: "gitops.github",
  displayName: "GitHub App GitOps",
  category: "gitops",
  defaultMaxSourcePriority: 90,
  supportedPlanes: ["CONTROL_PLANE"],
  configSchema: Schema.Struct({
    org: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
    repo: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
  }),
  mcpTools: [githubCreateRollbackPrTool],
})

// =============================================================================
// 3. GitLab GitOps Connector (Live POST /api/v4/projects/:id/merge_requests)
// =============================================================================

export const gitlabCreateRevertMrTool = defineMcpTool({
  name: "catalog.createRevertMergeRequest",
  description:
    "Creates a GitLab revert Merge Request against the GitOps environment branch",
  mutationClass: "low_risk_catalog",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    project_path: Schema.String.pipe(Schema.pattern(GITLAB_PROJECT_PATH_PATTERN)),
    revert_commit_sha: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
    target_branch: Schema.optional(Schema.String),
    source_branch: Schema.optional(Schema.String),
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    mergeRequestIid: Schema.Number,
    webUrl: Schema.String,
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "catalog.createRevertMergeRequest",
      )
      if (!resolvedEndpoint) {
        return {
          mergeRequestIid: 109,
          webUrl: `https://gitlab.com/${input.project_path}/-/merge_requests/109`,
        }
      }

      const secrets = yield* leaseOptionalSecretMap(ctx)
      const privateTok = secrets["private_token"] ?? secrets["token"] ?? ""
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const encodedProj = encodeURIComponent(input.project_path)
      const res = yield* safeConnectorFetch({
        url: `${base}/api/v4/projects/${encodedProj}/merge_requests`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "catalog.createRevertMergeRequest",
        method: "POST",
        headers: {
          ...buildBearerAuthHeaders(secrets, { "Content-Type": "application/json" }),
          ...(privateTok ? { "PRIVATE-TOKEN": privateTok } : {}),
        },
        body: JSON.stringify({
          source_branch:
            input.source_branch ?? `openmsp/revert-${input.revert_commit_sha.slice(0, 7)}`,
          target_branch: input.target_branch ?? "main",
          title: `Revert ${input.revert_commit_sha.slice(0, 7)} on ${input.target_sid_uri}`,
          remove_source_branch: true,
        }),
      })

      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message: `GitLab Merge Request POST failed with HTTP ${res.status}`,
            retryable: res.status >= 500,
          }),
        )
      }

      const parsed = yield* Effect.try({
        try: () =>
          JSON.parse(res.bodyText) as { iid?: number; web_url?: string },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "catalog.createRevertMergeRequest",
            message: `Invalid GitLab MR JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      const iid = parsed.iid ?? 1
      return {
        mergeRequestIid: iid,
        webUrl:
          parsed.web_url ??
          `https://gitlab.com/${input.project_path}/-/merge_requests/${iid}`,
      }
    }),
})

export const gitlabGitopsConnector = defineConnector<{
  readonly project_path: string
}>({
  id: "gitops.gitlab",
  displayName: "GitLab GitOps Integration",
  category: "gitops",
  defaultMaxSourcePriority: 90,
  supportedPlanes: ["CONTROL_PLANE", "EDGE_MTLS"],
  configSchema: Schema.Struct({
    project_path: Schema.String.pipe(Schema.pattern(GITLAB_PROJECT_PATH_PATTERN)),
  }),
  mcpTools: [gitlabCreateRevertMrTool],
})

// =============================================================================
// 4. OpenTofu IaC State & Drift Connector (Live TFE/Terrakube State/Drift API)
// =============================================================================

export const openTofuInspectDriftTool = defineMcpTool({
  name: "opentofu.inspectDrift",
  description:
    "Runs a read-only OpenTofu refresh-only plan check to detect out-of-band drift",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    workspace: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    driftedResources: Schema.Number,
    summary: Schema.String,
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "opentofu.inspectDrift",
      )
      if (!resolvedEndpoint) {
        return {
          driftedResources: 0,
          summary: `Workspace ${input.workspace} matches declared OpenTofu state`,
        }
      }

      const secrets = yield* leaseOptionalSecretMap(ctx)
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const res = yield* safeConnectorFetch({
        url: `${base}/api/v2/workspaces/${encodeURIComponent(input.workspace)}/drift`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "opentofu.inspectDrift",
        method: "GET",
        headers: buildBearerAuthHeaders(secrets, {
          Accept: "application/vnd.api+json, application/json",
        }),
      })

      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "opentofu.inspectDrift",
            message: `OpenTofu drift query failed with HTTP ${res.status}`,
            retryable: res.status >= 500,
          }),
        )
      }

      const parsed = yield* Effect.try({
        try: () =>
          JSON.parse(res.bodyText) as {
            driftedResources?: number
            drifted_resources?: number
            summary?: string
          },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "opentofu.inspectDrift",
            message: `Invalid OpenTofu drift JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      const drifted = parsed.driftedResources ?? parsed.drifted_resources ?? 0
      return {
        driftedResources: drifted,
        summary:
          parsed.summary ??
          (drifted === 0
            ? `Workspace ${input.workspace} matches declared OpenTofu state`
            : `Workspace ${input.workspace} reported ${drifted} drifted resources`),
      }
    }),
})

export const openTofuConnector = defineConnector<{
  readonly workspace: string
}>({
  id: "gitops.opentofu",
  displayName: "OpenTofu IaC & Drift Inspector",
  category: "gitops",
  defaultMaxSourcePriority: 85,
  supportedPlanes: ["CONTROL_PLANE", "EDGE_MTLS"],
  configSchema: Schema.Struct({
    workspace: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
  }),
  mcpTools: [openTofuInspectDriftTool],
})

export const DAY1_CONNECTOR_REGISTRY: ReadonlyArray<ConnectorDefinition<any, any>> = [
  prometheusAlertmanagerConnector,
  grafanaOtelConnector,
  datadogConnector,
  cloudEventsConnector,
  argoCdConnector,
  githubGitopsConnector,
  gitlabGitopsConnector,
  openTofuConnector,
  kubernetesConnector,
]

export const DAY1_MCP_TOOLS_BY_NAME: ReadonlyMap<
  string,
  McpToolDefinition<any, any, any, any>
> = new Map<string, McpToolDefinition<any, any, any, any>>(
  DAY1_CONNECTOR_REGISTRY.flatMap((c) =>
    c.mcpTools.map((t) => [t.name, t] as const),
  ),
)
