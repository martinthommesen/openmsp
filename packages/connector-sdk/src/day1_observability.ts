import { sanitizeCollisionSafeSidSegment } from "./sid.js"
import { AlarmLifecycleState, SeverityLevel } from "@openmsp/rpc-contracts"
import { Effect, Redacted, Schema } from "effect"

import { safeConnectorFetch } from "./http_pinned.js"
import {
  ConnectorToolError,
  ConnectorUnconfiguredError,
  defineConnector,
  defineMcpTool,
  isValidSidUri,
  type NormalizedInboundAlarm,
  resolvePinnedConnectorEndpointUrl,
  SecretVault,
  type ToolExecutionContext,
  validateOutboundEndpointUrl,
} from "./index.js"

const sanitizeSidSegment = (raw: string): string =>
  sanitizeCollisionSafeSidSegment(raw, 64)

const resolveValidatedSidUri = (
  candidate: string | undefined,
  fallbackSidUri: string,
): string =>
  candidate && isValidSidUri(candidate) ? candidate : fallbackSidUri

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
        ...(ctx.agentExecutionId
          ? { agentExecutionId: ctx.agentExecutionId }
          : {}),
      },
    )
    return { ...Redacted.value(lease.value) }
  })

const buildBearerHeaders = (
  secretMap: Readonly<Record<string, string>>,
): Record<string, string> => {
  const tok =
    secretMap["token"] ??
    secretMap["bearer_token"] ??
    secretMap["api_key"] ??
    Object.values(secretMap)[0]
  return tok ? { Authorization: tok.includes(" ") ? tok : `Bearer ${tok}` } : {}
}

const eventField = Schema.String.pipe(Schema.pattern(/\S/))

// Count UTF-8 bytes to match the control plane's CloudEvents keys.
const part = (value: string) => `${Buffer.byteLength(value)}:${value}`

// For sources with a status field, severity labels cannot clear a firing alert.
const activeSeverity = (
  raw: string | undefined,
  tags?: ReadonlyArray<string>,
): SeverityLevel => {
  if (tags && tags.length > 0) {
    for (const rawTag of tags) {
      const t = rawTag.toLowerCase()
      if (
        t === "priority:p1" ||
        t === "severity:critical" ||
        t === "sev:1" ||
        t === "p1"
      ) {
        return SeverityLevel.CRITICAL
      }
      if (t === "priority:p2" || t === "severity:major" || t === "sev:2") {
        return SeverityLevel.MAJOR
      }
    }
  }
  switch ((raw ?? "").trim().toLowerCase()) {
    case "critical":
    case "p1":
    case "page":
      return SeverityLevel.CRITICAL
    case "major":
    case "high":
    case "error":
    case "p2":
      return SeverityLevel.MAJOR
    case "indeterminate":
      return SeverityLevel.INDETERMINATE
    case "minor":
    case "medium":
    case "p3":
      return SeverityLevel.MINOR
    default:
      return SeverityLevel.WARNING
  }
}

// =============================================================================
// 1. Prometheus & Alertmanager v4 Connector (Live HTTP /api/v1/query_range)
// =============================================================================

export const AlertmanagerWebhookSchema = Schema.Struct({
  status: Schema.Literal("firing", "resolved"),
  groupKey: Schema.optional(Schema.String),
  alerts: Schema.Array(
    Schema.Struct({
      status: Schema.optional(Schema.Literal("firing", "resolved")),
      fingerprint: eventField,
      startsAt: eventField,
      endsAt: Schema.optional(Schema.String),
      labels: Schema.Record({ key: Schema.String, value: Schema.String }),
      annotations: Schema.optional(
        Schema.Record({ key: Schema.String, value: Schema.String }),
      ),
    }),
  ),
})

export type AlertmanagerWebhookPayload = Schema.Schema.Type<
  typeof AlertmanagerWebhookSchema
>

export const prometheusQueryRangeTool = defineMcpTool({
  name: "prometheus.queryRange",
  description:
    "Executes a bounded read-only PromQL range query against a tenant Prometheus endpoint",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    promql: Schema.String.pipe(Schema.minLength(1), Schema.maxLength(4096)),
    step_seconds: Schema.Number.pipe(
      Schema.int(),
      Schema.greaterThanOrEqualTo(15),
      Schema.lessThanOrEqualTo(3600),
    ),
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    metricName: Schema.String,
    latestSampleValue: Schema.Number,
    seriesCount: Schema.Number,
  }),
  resolveTargetUris: (input) => [input.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "prometheus.queryRange",
      )
      if (!resolvedEndpoint) {
        return yield* Effect.fail(
          new ConnectorUnconfiguredError({
            connectorId: ctx.connectorBindingId,
            toolName: "prometheus.queryRange",
            message:
              "Prometheus connector endpoint is not configured; refusing synthetic query result",
            retryable: false,
          }),
        )
      }

      const secrets = yield* leaseOptionalSecretMap(ctx)
      const nowSec = Math.floor(Date.now() / 1000)
      const startSec = nowSec - Math.max(300, input.step_seconds * 10)
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const queryUrl = `${base}/api/v1/query_range?query=${encodeURIComponent(input.promql)}&start=${startSec}&end=${nowSec}&step=${input.step_seconds}`

      const res = yield* safeConnectorFetch({
        url: queryUrl,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "prometheus.queryRange",
        method: "GET",
        headers: buildBearerHeaders(secrets),
      })

      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "prometheus.queryRange",
            message: `Prometheus query_range failed with HTTP ${res.status}`,
            retryable: res.status >= 500,
          }),
        )
      }

      const parsed = yield* Effect.try({
        try: () =>
          JSON.parse(res.bodyText) as {
            status?: string
            data?: {
              result?: ReadonlyArray<{
                metric?: Record<string, string>
                values?: ReadonlyArray<readonly [number, string]>
                value?: readonly [number, string]
              }>
            }
          },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "prometheus.queryRange",
            message: `Invalid Prometheus JSON response: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      const series = parsed.data?.result ?? []
      const firstSeries = series[0]
      const metricName =
        firstSeries?.metric?.["__name__"] ??
        (input.promql.includes("5xx")
          ? "http_requests_5xx_ratio"
          : "promql_series")
      const samples =
        firstSeries?.values ?? (firstSeries?.value ? [firstSeries.value] : [])
      const lastSampleRaw = samples[samples.length - 1]?.[1]
      const latestSampleValue =
        lastSampleRaw !== undefined && Number.isFinite(Number(lastSampleRaw))
          ? Number(lastSampleRaw)
          : 0

      return {
        metricName,
        latestSampleValue,
        seriesCount: series.length,
      }
    }),
})

const normalizeAlertmanagerBatch = (
  tenantId: string,
  sourceConnectorBindingId: string,
  rawPayload: unknown,
): Effect.Effect<ReadonlyArray<NormalizedInboundAlarm>, ConnectorToolError> =>
  Effect.gen(function* () {
    const payload = yield* Schema.decodeUnknown(AlertmanagerWebhookSchema)(
      rawPayload,
    ).pipe(
      Effect.mapError(
        (err) =>
          new ConnectorToolError({
            connectorId: sourceConnectorBindingId,
            toolName: "normalizeInboundAlerts",
            message: `Invalid Alertmanager v4 payload: ${err.message}`,
            retryable: false,
          }),
      ),
    )

    if (payload.alerts.length === 0) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: sourceConnectorBindingId,
          toolName: "normalizeInboundAlerts",
          message: "Alertmanager webhook contained zero alerts",
          retryable: false,
        }),
      )
    }

    return payload.alerts.map((item) => {
      const effectiveStatus = item.status ?? payload.status
      const isResolved = effectiveStatus === "resolved"
      const ns = sanitizeSidSegment(item.labels["namespace"] ?? "default")
      const workload = sanitizeSidSegment(
        item.labels["deployment"] ?? item.labels["service"] ?? "unknown",
      )
      const fallbackUri = `sid:resource:prom:${sanitizeSidSegment(tenantId)}:${ns}/${workload}`
      const resourceUri = resolveValidatedSidUri(
        item.labels["sid_uri"],
        fallbackUri,
      )

      return {
        idempotencyKey: `prom-${part(item.fingerprint)}${effectiveStatus}-${part(item.startsAt)}`,
        tenantId,
        // Keep alert-source provenance separate (`K05`): never overload `connectorBindingId`
        // for downstream remediation tool routing.
        connectorBindingId: "",
        sourceConnectorBindingId,
        sourceConnectorType: "observability.prometheus-alertmanager",
        externalAlarmId: `alertmanager-${item.fingerprint}`,
        dedupFingerprint: `prom-${item.fingerprint}`,
        alarmType: "QualityOfServiceAlarm",
        perceivedSeverity: isResolved
          ? SeverityLevel.CLEARED
          : activeSeverity(item.labels["severity"]),
        alarmState: isResolved
          ? AlarmLifecycleState.CLEARED
          : AlarmLifecycleState.RAISED,
        probableCause: item.labels["alertname"] ?? "ThresholdCrossed",
        specificProblem:
          item.annotations?.["summary"] ??
          item.annotations?.["description"] ??
          `Alert ${item.labels["alertname"] ?? item.fingerprint}`,
        affectedResourceUri: resourceUri,
      }
    })
  })

export const prometheusAlertmanagerConnector = defineConnector<
  { readonly url: string },
  AlertmanagerWebhookPayload
>({
  id: "observability.prometheus-alertmanager",
  displayName: "Prometheus & Alertmanager",
  category: "observability",
  defaultMaxSourcePriority: 80,
  supportedPlanes: ["CONTROL_PLANE", "EDGE_MTLS"],
  configSchema: Schema.Struct({ url: Schema.String.pipe(Schema.minLength(1)) }),
  normalizeInboundAlerts: (tenantId, connectorBindingId, payload) =>
    normalizeAlertmanagerBatch(tenantId, connectorBindingId, payload),
  normalizeInboundAlert: (tenantId, connectorBindingId, payload) =>
    normalizeAlertmanagerBatch(tenantId, connectorBindingId, payload).pipe(
      Effect.flatMap((batch) =>
        batch.length === 1
          ? Effect.succeed(batch[0]!)
          : Effect.fail(
              new ConnectorToolError({
                connectorId: connectorBindingId,
                toolName: "normalizeInboundAlert",
                message: "Use normalizeInboundAlerts for a batch of alerts",
                retryable: false,
              }),
            ),
      ),
    ),
  mcpTools: [prometheusQueryRangeTool],
})

// =============================================================================
// 2. Grafana Unified Alerting & OpenTelemetry SLO Connector
// =============================================================================

export const GrafanaOtelWebhookSchema = Schema.Struct({
  state: Schema.Literal("alerting", "ok"),
  ruleId: eventField,
  title: Schema.String.pipe(Schema.minLength(1)),
  evalTimestamp: eventField,
  message: Schema.optional(Schema.String),
  commonLabels: Schema.optional(
    Schema.Record({ key: Schema.String, value: Schema.String }),
  ),
})

export type GrafanaOtelWebhookPayload = Schema.Schema.Type<
  typeof GrafanaOtelWebhookSchema
>

export const grafanaInspectSloBurnTool = defineMcpTool({
  name: "grafana.inspectSloBurn",
  description:
    "Reads multi-window OTel error-budget burn rates and exemplar trace IDs",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    lookback_minutes: Schema.Number.pipe(
      Schema.int(),
      Schema.greaterThanOrEqualTo(5),
      Schema.lessThanOrEqualTo(10_080),
    ),
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    fastBurnMultiplier: Schema.Number,
    exemplarTraceId: Schema.String,
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "grafana.inspectSloBurn",
      )
      if (!resolvedEndpoint) {
        return yield* Effect.fail(
          new ConnectorUnconfiguredError({
            connectorId: ctx.connectorBindingId,
            toolName: "grafana.inspectSloBurn",
            message:
              "Grafana connector endpoint is not configured; refusing synthetic SLO burn result",
            retryable: false,
          }),
        )
      }

      const secrets = yield* leaseOptionalSecretMap(ctx)
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const res = yield* safeConnectorFetch({
        url: `${base}/api/slo/v1/burn?target_sid_uri=${encodeURIComponent(input.target_sid_uri)}&lookback_minutes=${input.lookback_minutes}`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "grafana.inspectSloBurn",
        method: "GET",
        headers: buildBearerHeaders(secrets),
      })

      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "grafana.inspectSloBurn",
            message: `Grafana SLO burn query failed with HTTP ${res.status}`,
            retryable: res.status >= 500,
          }),
        )
      }

      const parsed = yield* Effect.try({
        try: () =>
          JSON.parse(res.bodyText) as {
            fastBurnMultiplier?: number
            fast_burn_multiplier?: number
            exemplarTraceId?: string
            exemplar_trace_id?: string
          },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "grafana.inspectSloBurn",
            message: `Invalid Grafana SLO JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      return {
        fastBurnMultiplier:
          parsed.fastBurnMultiplier ?? parsed.fast_burn_multiplier ?? 1.0,
        exemplarTraceId:
          parsed.exemplarTraceId ??
          parsed.exemplar_trace_id ??
          "00000000000000000000000000000000",
      }
    }),
})

const normalizeGrafanaSingle = (
  tenantId: string,
  sourceConnectorBindingId: string,
  rawPayload: unknown,
): Effect.Effect<NormalizedInboundAlarm, ConnectorToolError> =>
  Effect.gen(function* () {
    const payload = yield* Schema.decodeUnknown(GrafanaOtelWebhookSchema)(
      rawPayload,
    ).pipe(
      Effect.mapError(
        (err) =>
          new ConnectorToolError({
            connectorId: sourceConnectorBindingId,
            toolName: "normalizeInboundAlert",
            message: `Invalid Grafana OTel payload: ${err.message}`,
            retryable: false,
          }),
      ),
    )

    const fallbackUri = `sid:rfs:${sanitizeSidSegment(tenantId)}:unmapped-otel-service`

    return {
      idempotencyKey: `grafana-${part(payload.ruleId)}${payload.state}-${part(payload.evalTimestamp)}`,
      tenantId,
      connectorBindingId: "",
      sourceConnectorBindingId,
      sourceConnectorType: "observability.grafana-otel",
      externalAlarmId: `grafana-${payload.ruleId}`,
      dedupFingerprint: `grafana-${payload.ruleId}`,
      alarmType: "ProcessingErrorAlarm",
      perceivedSeverity:
        payload.state === "ok"
          ? SeverityLevel.CLEARED
          : activeSeverity(payload.commonLabels?.["severity"] ?? "major"),
      alarmState:
        payload.state === "ok"
          ? AlarmLifecycleState.CLEARED
          : AlarmLifecycleState.RAISED,
      probableCause: payload.commonLabels?.["slo"] ?? "SloFastBurn",
      specificProblem: payload.message ?? payload.title,
      affectedResourceUri: resolveValidatedSidUri(
        payload.commonLabels?.["sid_uri"],
        fallbackUri,
      ),
    }
  })

export const grafanaOtelConnector = defineConnector<
  { readonly otlp_endpoint: string },
  GrafanaOtelWebhookPayload
>({
  id: "observability.grafana-otel",
  displayName: "Grafana LGTM & OpenTelemetry",
  category: "observability",
  defaultMaxSourcePriority: 80,
  supportedPlanes: ["CONTROL_PLANE", "EDGE_MTLS"],
  configSchema: Schema.Struct({
    otlp_endpoint: Schema.String.pipe(Schema.minLength(1)),
  }),
  normalizeInboundAlert: normalizeGrafanaSingle,
  normalizeInboundAlerts: (tenantId, connectorBindingId, rawPayload) =>
    normalizeGrafanaSingle(tenantId, connectorBindingId, rawPayload).pipe(
      Effect.map((single) => [single]),
    ),
  mcpTools: [grafanaInspectSloBurnTool],
})

// =============================================================================
// 3. Datadog Monitor Connector (Webhook Normalization + Live /api/v1/query)
// =============================================================================

export const DatadogWebhookSchema = Schema.Struct({
  id: eventField,
  eventId: eventField,
  title: Schema.String.pipe(Schema.minLength(1)),
  body: Schema.String,
  alertType: Schema.Literal("error", "warning", "info", "success"),
  alertTransition: Schema.Literal("Triggered", "Recovered"),
  tags: Schema.optional(Schema.Array(Schema.String)),
})

export type DatadogWebhookPayload = Schema.Schema.Type<
  typeof DatadogWebhookSchema
>

export const datadogQueryMetricsTool = defineMcpTool({
  name: "datadog.queryMetrics",
  description:
    "Executes a read-only Datadog timeseries query (/api/v1/query) using leased DD-API-KEY & DD-APPLICATION-KEY",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    query: Schema.String.pipe(Schema.minLength(1), Schema.maxLength(2048)),
    lookback_seconds: Schema.optional(
      Schema.Number.pipe(
        Schema.int(),
        Schema.greaterThanOrEqualTo(60),
        Schema.lessThanOrEqualTo(86_400),
      ),
    ),
    endpoint_url: Schema.optional(Schema.String),
  }),
  outputSchema: Schema.Struct({
    seriesCount: Schema.Number,
    latestPointValue: Schema.Number,
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint = yield* resolvePinnedConnectorEndpointUrl(
        ctx,
        input.endpoint_url,
        "datadog.queryMetrics",
      )
      if (!resolvedEndpoint) {
        return yield* Effect.fail(
          new ConnectorUnconfiguredError({
            connectorId: ctx.connectorBindingId,
            toolName: "datadog.queryMetrics",
            message:
              "Datadog connector endpoint is not configured; refusing synthetic metric query result",
            retryable: false,
          }),
        )
      }
      const secrets = yield* leaseOptionalSecretMap(ctx)
      const headers: Record<string, string> = {}
      if (secrets["dd_api_key"] ?? secrets["api_key"] ?? secrets["token"]) {
        headers["DD-API-KEY"] = (secrets["dd_api_key"] ??
          secrets["api_key"] ??
          secrets["token"])!
      }
      if (secrets["dd_app_key"] ?? secrets["app_key"]) {
        headers["DD-APPLICATION-KEY"] = (secrets["dd_app_key"] ??
          secrets["app_key"])!
      }

      const toSec = Math.floor(Date.now() / 1000)
      const fromSec =
        toSec - Math.max(60, Math.trunc(input.lookback_seconds ?? 300))
      const base = resolvedEndpoint.replace(/\/+$/, "")
      const res = yield* safeConnectorFetch({
        url: `${base}/api/v1/query?from=${fromSec}&to=${toSec}&query=${encodeURIComponent(input.query)}`,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "datadog.queryMetrics",
        method: "GET",
        headers,
      })

      if (res.status < 200 || res.status >= 300) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "datadog.queryMetrics",
            message: `Datadog /api/v1/query failed with HTTP ${res.status}`,
            retryable: res.status >= 500,
          }),
        )
      }

      const parsed = yield* Effect.try({
        try: () =>
          JSON.parse(res.bodyText) as {
            series?: ReadonlyArray<{
              pointlist?: ReadonlyArray<readonly [number, number | null]>
            }>
          },
        catch: (err) =>
          new ConnectorToolError({
            connectorId: ctx.connectorBindingId,
            toolName: "datadog.queryMetrics",
            message: `Invalid Datadog JSON: ${err instanceof Error ? err.message : String(err)}`,
            retryable: false,
          }),
      })

      const series = parsed.series ?? []
      const points = series[0]?.pointlist ?? []
      const lastPoint = points[points.length - 1]?.[1]
      return {
        seriesCount: series.length,
        latestPointValue: typeof lastPoint === "number" ? lastPoint : 0,
      }
    }),
})

const normalizeDatadogSingle = (
  tenantId: string,
  sourceConnectorBindingId: string,
  rawPayload: unknown,
): Effect.Effect<NormalizedInboundAlarm, ConnectorToolError> =>
  Effect.gen(function* () {
    const payload = yield* Schema.decodeUnknown(DatadogWebhookSchema)(
      rawPayload,
    ).pipe(
      Effect.mapError(
        (err) =>
          new ConnectorToolError({
            connectorId: sourceConnectorBindingId,
            toolName: "normalizeInboundAlert",
            message: `Invalid Datadog webhook payload: ${err.message}`,
            retryable: false,
          }),
      ),
    )

    const sidTag = payload.tags?.find((t) => t.startsWith("sid_uri:"))
    const candidateUri = sidTag ? sidTag.slice("sid_uri:".length) : undefined
    const fallbackUri = `sid:resource:datadog:${sanitizeSidSegment(tenantId)}:unmapped`
    const cleared = payload.alertTransition === "Recovered"

    return {
      idempotencyKey: `dd-${part(payload.id)}${part(payload.eventId)}`,
      tenantId,
      connectorBindingId: "",
      sourceConnectorBindingId,
      sourceConnectorType: "observability.datadog",
      externalAlarmId: `dd-${payload.id}`,
      dedupFingerprint: `dd-${payload.id}`,
      alarmType: "QualityOfServiceAlarm",
      perceivedSeverity: cleared
        ? SeverityLevel.CLEARED
        : activeSeverity(payload.alertType, payload.tags),
      alarmState: cleared
        ? AlarmLifecycleState.CLEARED
        : AlarmLifecycleState.RAISED,
      probableCause: "DatadogMonitorThreshold",
      specificProblem: payload.title,
      affectedResourceUri: resolveValidatedSidUri(candidateUri, fallbackUri),
    }
  })

export const datadogConnector = defineConnector<
  { readonly site: string },
  DatadogWebhookPayload
>({
  id: "observability.datadog",
  displayName: "Datadog Telemetry Webhook",
  category: "observability",
  defaultMaxSourcePriority: 80,
  supportedPlanes: ["CONTROL_PLANE"],
  configSchema: Schema.Struct({
    site: Schema.String.pipe(Schema.minLength(1)),
  }),
  normalizeInboundAlert: normalizeDatadogSingle,
  normalizeInboundAlerts: (tenantId, connectorBindingId, rawPayload) =>
    normalizeDatadogSingle(tenantId, connectorBindingId, rawPayload).pipe(
      Effect.map((single) => [single]),
    ),
  mcpTools: [datadogQueryMetricsTool],
})

// =============================================================================
// 4. CNCF CloudEvents v1.0 Generic Alarm & Probe Connector
// =============================================================================

export const CloudEventV1Schema = Schema.Struct({
  specversion: Schema.Literal("1.0"),
  id: eventField,
  source: eventField,
  type: eventField,
  tenantid: Schema.optional(Schema.String),
  subject: Schema.optional(Schema.String),
  data: Schema.optional(
    Schema.Struct({
      tenantId: Schema.optional(Schema.String),
      severity: Schema.optional(Schema.String),
      cleared: Schema.optional(Schema.Boolean),
      probableCause: Schema.optional(Schema.String),
      summary: Schema.optional(Schema.String),
      sidUri: Schema.optional(Schema.String),
    }),
  ),
})

export type CloudEventV1Payload = Schema.Schema.Type<typeof CloudEventV1Schema>

export const cloudEventsVerifyEndpointTool = defineMcpTool({
  name: "cloudevents.verifyEndpoint",
  description:
    "Executes a CloudEvents HTTP 1.0 WebHook-Request-Origin OPTIONS handshake probe against an event endpoint",
  mutationClass: "read_only",
  inputSchema: Schema.Struct({
    target_sid_uri: Schema.String,
    endpoint_url: Schema.String,
  }),
  outputSchema: Schema.Struct({
    allowedOrigin: Schema.String,
    statusCode: Schema.Number,
  }),
  resolveTargetUris: (i) => [i.target_sid_uri],
  execute: (ctx, input) =>
    Effect.gen(function* () {
      const resolvedEndpoint =
        (yield* resolvePinnedConnectorEndpointUrl(
          ctx,
          input.endpoint_url,
          "cloudevents.verifyEndpoint",
        )) ?? input.endpoint_url.trim()
      if (!resolvedEndpoint) {
        return yield* Effect.fail(
          new ConnectorUnconfiguredError({
            connectorId: ctx.connectorBindingId,
            toolName: "cloudevents.verifyEndpoint",
            message: "CloudEvents connector endpoint_url is required",
            retryable: false,
          }),
        )
      }
      yield* validateOutboundEndpointUrl(resolvedEndpoint, ctx.executionPlane)
      // Never attach leased bearer tokens unless the ConnectorBinding explicitly pinned the origin!
      const secrets = ctx.configuredEndpointUrl?.trim()
        ? yield* leaseOptionalSecretMap(ctx)
        : {}
      const res = yield* safeConnectorFetch({
        url: resolvedEndpoint,
        plane: ctx.executionPlane,
        connectorId: ctx.connectorBindingId,
        toolName: "cloudevents.verifyEndpoint",
        method: "OPTIONS",
        headers: {
          ...buildBearerHeaders(secrets),
          "WebHook-Request-Origin": "openmsp.control-plane",
        },
      })
      return {
        allowedOrigin: res.headers["webhook-allowed-origin"] ?? "",
        statusCode: res.status,
      }
    }),
})

const normalizeCloudEventsSingle = (
  tenantId: string,
  sourceConnectorBindingId: string,
  rawPayload: unknown,
): Effect.Effect<NormalizedInboundAlarm, ConnectorToolError> =>
  Effect.gen(function* () {
    const payload = yield* Schema.decodeUnknown(CloudEventV1Schema)(
      rawPayload,
    ).pipe(
      Effect.mapError(
        (err) =>
          new ConnectorToolError({
            connectorId: sourceConnectorBindingId,
            toolName: "normalizeInboundAlert",
            message: `Invalid CloudEvents v1.0 payload: ${err.message}`,
            retryable: false,
          }),
      ),
    )

    for (const declared of [payload.tenantid, payload.data?.tenantId]) {
      if (declared?.trim() && declared.trim() !== tenantId) {
        return yield* Effect.fail(
          new ConnectorToolError({
            connectorId: sourceConnectorBindingId,
            toolName: "normalizeInboundAlert",
            message: "The CloudEvent tenant must match the connector tenant",
            retryable: false,
          }),
        )
      }
    }
    const severity = payload.data?.severity?.trim().toLowerCase() ?? ""
    const cleared =
      payload.data?.cleared === true ||
      ["cleared", "ok", "resolved"].includes(severity)
    const subject = payload.subject?.trim() ?? ""
    const sid = payload.data?.sidUri?.trim() ?? ""
    const kind = sid || subject ? "" : payload.type
    const origin = `ce-${part(payload.source)}`
    const fingerprint = `${origin}${part(subject)}${part(sid)}${kind}`
    const fallbackUri = `sid:resource:cloudevents:${sanitizeSidSegment(tenantId)}:${sanitizeSidSegment(fingerprint)}`

    return {
      idempotencyKey: `${origin}${part(payload.id)}`,
      tenantId,
      connectorBindingId: "",
      sourceConnectorBindingId,
      sourceConnectorType: "observability.cloudevents",
      externalAlarmId: payload.id,
      dedupFingerprint: fingerprint,
      alarmType: "EquipmentAlarm",
      perceivedSeverity: cleared
        ? SeverityLevel.CLEARED
        : activeSeverity(severity),
      alarmState: cleared
        ? AlarmLifecycleState.CLEARED
        : AlarmLifecycleState.RAISED,
      probableCause: payload.data?.probableCause?.trim() || payload.type,
      specificProblem:
        payload.data?.summary?.trim() ||
        `${payload.type} from ${payload.source}`,
      affectedResourceUri: resolveValidatedSidUri(sid || subject, fallbackUri),
    }
  })

export const cloudEventsConnector = defineConnector<
  { readonly specversion: "1.0" },
  CloudEventV1Payload
>({
  id: "observability.cloudevents",
  displayName: "CNCF CloudEvents v1.0 Gateway",
  category: "observability",
  defaultMaxSourcePriority: 80,
  supportedPlanes: ["CONTROL_PLANE", "EDGE_MTLS"],
  configSchema: Schema.Struct({ specversion: Schema.Literal("1.0") }),
  normalizeInboundAlert: normalizeCloudEventsSingle,
  normalizeInboundAlerts: (tenantId, connectorBindingId, rawPayload) =>
    normalizeCloudEventsSingle(tenantId, connectorBindingId, rawPayload).pipe(
      Effect.map((single) => [single]),
    ),
  mcpTools: [cloudEventsVerifyEndpointTool],
})
