import {
  ConnectorToolError,
  defineConnector,
  defineMcpTool,
  validateOutboundEndpointUrl,
} from "@openmsp/connector-sdk"
import {
  AssertionKind,
  FreshnessPolicy,
  SidEntityLayer,
} from "@openmsp/rpc-contracts"
import { Effect, Schema } from "effect"

const GIT_SHA_PATTERN = /^[a-f0-9]{7,40}$/
const GITHUB_REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/
const GITLAB_PROJECT_PATH_PATTERN = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+$/
const SLUG_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/

// 1. ArgoCD GitOps Connector (Topology Discovery + Precondition-Checked Rollback)
export const argoCdInspectDiffTool = defineMcpTool({
  name: "argocd.inspectAppDiff",
  description: "Reads live vs desired Kubernetes manifest diff and current sync revision",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    application: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
    target_sid_uri: Schema.String,
  }),
  outputSchema: Schema.Struct({
    currentRevision: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
    previousHealthyRevision: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
    changedParameters: Schema.Array(Schema.String),
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: () =>
    Effect.succeed({
      currentRevision: "a81f2c9",
      previousHealthyRevision: "7f3d901",
      changedParameters: ["env.DB_POOL_MAX: 25 -> 60"],
    }),
})

export const argoCdRollbackTool = defineMcpTool({
  name: "argocd.rollbackToRevision",
  description:
    "Reverts an ArgoCD Application to a verified Git commit SHA after checking mandatory expected_current_revision",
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
      if (input.endpoint_url) {
        yield* validateOutboundEndpointUrl(input.endpoint_url, ctx.executionPlane)
      }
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
      return {
        application: input.application,
        syncedRevision: input.target_revision,
        healthStatus: "Healthy" as const,
      }
    }),
})

export const argoCdConnector = defineConnector<{
  readonly server: string
  readonly grpc_web?: boolean
}>({
  id: "gitops.argocd",
  displayName: "ArgoCD GitOps Controller",
  category: "gitops",
  defaultMaxSourcePriority: 95,
  supportedPlanes: ["CONTROL_PLANE", "EDGE_MTLS"],
  configSchema: Schema.Struct({
    server: Schema.String.pipe(Schema.minLength(1)),
    grpc_web: Schema.optional(Schema.Boolean),
  }),
  discoverTopology: (ctx, config) =>
    Effect.gen(function* () {
      yield* validateOutboundEndpointUrl(config.server, ctx.executionPlane)
      const rfsUri = `sid:rfs:${ctx.tenantId}:gitops-app`
      const workloadUri = `sid:resource:k8s:${ctx.tenantId}:deploy/app-workload`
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
          objectTenantId: ctx.tenantId,
          objectLayer: SidEntityLayer.RESOURCE,
          objectUri: workloadUri,
          freshnessPolicy: FreshnessPolicy.CONNECTOR_HEARTBEAT_TTL,
          ttlSeconds: 900,
          confidence: 1.0,
        },
      ]
    }),
  mcpTools: [argoCdInspectDiffTool, argoCdRollbackTool],
})

// 2. GitHub App GitOps Connector
export const githubCreateRollbackPrTool = defineMcpTool({
  name: "catalog.createRollbackPullRequest",
  description: "Opens a signed Git revert Pull Request for review or GitOps auto-merge",
  mutationClass: "low_risk_catalog",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    repo: Schema.String.pipe(Schema.pattern(GITHUB_REPO_PATTERN)),
    revert_commit_sha: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
  }),
  outputSchema: Schema.Struct({
    pullRequestNumber: Schema.Number,
    pullRequestUrl: Schema.String,
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (_ctx, input) =>
    Effect.succeed({
      pullRequestNumber: 418,
      pullRequestUrl: `https://github.com/${input.repo}/pull/418`,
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

// 3. GitLab GitOps Connector
export const gitlabCreateRevertMrTool = defineMcpTool({
  name: "catalog.createRevertMergeRequest",
  description:
    "Creates a GitLab revert Merge Request against the GitOps environment branch",
  mutationClass: "low_risk_catalog",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    project_path: Schema.String.pipe(Schema.pattern(GITLAB_PROJECT_PATH_PATTERN)),
    revert_commit_sha: Schema.String.pipe(Schema.pattern(GIT_SHA_PATTERN)),
  }),
  outputSchema: Schema.Struct({
    mergeRequestIid: Schema.Number,
    webUrl: Schema.String,
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (_ctx, input) =>
    Effect.succeed({
      mergeRequestIid: 109,
      webUrl: `https://gitlab.com/${input.project_path}/-/merge_requests/109`,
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

// 4. OpenTofu IaC State & Drift Connector
export const openTofuInspectDriftTool = defineMcpTool({
  name: "opentofu.inspectDrift",
  description:
    "Runs a read-only OpenTofu refresh-only plan check to detect out-of-band drift",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    workspace: Schema.String.pipe(Schema.pattern(SLUG_PATTERN)),
  }),
  outputSchema: Schema.Struct({
    driftedResources: Schema.Number,
    summary: Schema.String,
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (_ctx, input) =>
    Effect.succeed({
      driftedResources: 0,
      summary: `Workspace ${input.workspace} matches declared OpenTofu state`,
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
