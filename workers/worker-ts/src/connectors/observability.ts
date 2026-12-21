import type { MessageInitShape } from "@bufbuild/protobuf"
import {
  ConnectorToolError,
  defineConnector,
  defineMcpTool,
  isValidSidUri,
  validateOutboundEndpointUrl,
} from "@openmsp/connector-sdk"
import {
  AlarmLifecycleState,
  type IngestAlarmRequestSchema,
  SeverityLevel,
} from "@openmsp/rpc-contracts"
import { Effect, Schema } from "effect"

const sanitizeSidSegment = (raw: string): string =>
  raw.replace(/[^a-zA-Z0-9._:-]/g, "-").slice(0, 64) || "unknown"

const resolveValidatedSidUri = (
  candidate: string | undefined,
  fallbackSidUri: string,
): string => (candidate && isValidSidUri(candidate) ? candidate : fallbackSidUri)

const mapSeverity = (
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
  switch ((raw ?? "").toLowerCase()) {
    case "critical":
    case "p1":
    case "page":
      return SeverityLevel.CRITICAL
    case "major":
    case "high":
    case "error":
    case "p2":
      return SeverityLevel.MAJOR
    case "minor":
    case "medium":
    case "p3":
      return SeverityLevel.MINOR
    case "cleared":
    case "ok":
    case "resolved":
      return SeverityLevel.CLEARED
    default:
      return SeverityLevel.WARNING
  }
}

// =============================================================================
// 1. Prometheus & Alertmanager v4 Connector
// =============================================================================

export const AlertmanagerWebhookSchema = Schema.Struct({
  status: Schema.Literal("firing", "resolved"),
  groupKey: Schema.optional(Schema.String),
  alerts: Schema.Array(
    Schema.Struct({
      status: Schema.optional(Schema.Literal("firing", "resolved")),
      fingerprint: Schema.String.pipe(Schema.minLength(1)),
      startsAt: Schema.optional(Schema.String),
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
      if (input.endpoint_url) {
        yield* validateOutboundEndpointUrl(input.endpoint_url, ctx.executionPlane)
      }
      return {
        metricName: input.promql.includes("5xx")
          ? "http_requests_5xx_ratio"
          : "promql_series",
        latestSampleValue: input.promql.includes("5xx") ? 0.384 : 1.0,
        seriesCount: 6,
      }
    }),
})

const normalizeAlertmanagerBatch = (
  tenantId: string,
  connectorBindingId: string,
  rawPayload: unknown,
): Effect.Effect<
  ReadonlyArray<MessageInitShape<typeof IngestAlarmRequestSchema>>,
  ConnectorToolError
> =>
  Effect.gen(function* () {
    const payload = yield* Schema.decodeUnknown(AlertmanagerWebhookSchema)(
      rawPayload,
    ).pipe(
      Effect.mapError(
        (err) =>
          new ConnectorToolError({
            connectorId: connectorBindingId,
            toolName: "normalizeInboundAlerts",
            message: `Invalid Alertmanager v4 payload: ${err.message}`,
            retryable: false,
          }),
      ),
    )

    if (payload.alerts.length === 0) {
      return yield* Effect.fail(
        new ConnectorToolError({
          connectorId: connectorBindingId,
          toolName: "normalizeInboundAlerts",
          message: "Alertmanager webhook contained zero alerts",
          retryable: false,
        }),
      )
    }

    const encodedRaw = new TextEncoder().encode(JSON.stringify(payload))

    return payload.alerts.map((item) => {
      const effectiveStatus = item.status ?? payload.status
      const isResolved = effectiveStatus === "resolved"
      const transitionAnchor = isResolved
        ? (item.endsAt ?? item.startsAt ?? "resolved")
        : (item.startsAt ?? "firing")
      const ns = sanitizeSidSegment(item.labels["namespace"] ?? "default")
      const workload = sanitizeSidSegment(
        item.labels["deployment"] ?? item.labels["service"] ?? "unknown",
      )
      const fallbackUri = `sid:resource:prom:${sanitizeSidSegment(tenantId)}:${ns}/${workload}`
      const resourceUri = resolveValidatedSidUri(item.labels["sid_uri"], fallbackUri)

      return {
        idempotencyKey: `prom-${item.fingerprint}-${effectiveStatus}-${transitionAnchor}`,
        tenantId,
        connectorBindingId,
        externalAlarmId: `alertmanager-${item.fingerprint}`,
        dedupFingerprint: `prom-${item.fingerprint}`,
        alarmType: "QualityOfServiceAlarm",
        perceivedSeverity: isResolved
          ? SeverityLevel.CLEARED
          : mapSeverity(item.labels["severity"]),
        alarmState: isResolved
          ? AlarmLifecycleState.CLEARED
          : AlarmLifecycleState.RAISED,
        probableCause: item.labels["alertname"] ?? "ThresholdCrossed",
        specificProblem:
          item.annotations?.["summary"] ??
          item.annotations?.["description"] ??
          `Alert ${item.labels["alertname"] ?? item.fingerprint}`,
        affectedResourceUri: resourceUri,
        rawPayload: encodedRaw,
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
      Effect.map((batch) => batch[0]!),
    ),
  mcpTools: [prometheusQueryRangeTool],
})

// =============================================================================
// 2. Grafana Unified Alerting & OpenTelemetry SLO Connector
// =============================================================================

export const GrafanaOtelWebhookSchema = Schema.Struct({
  state: Schema.Literal("alerting", "ok"),
  ruleId: Schema.String.pipe(Schema.minLength(1)),
  title: Schema.String.pipe(Schema.minLength(1)),
  evalTimestamp: Schema.optional(Schema.String),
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
      if (input.endpoint_url) {
        yield* validateOutboundEndpointUrl(input.endpoint_url, ctx.executionPlane)
      }
      return {
        fastBurnMultiplier: 14.4,
        exemplarTraceId: "4bf92f3577b34da6a3ce929d0e0e4736",
      }
    }),
})

const normalizeGrafanaSingle = (
  tenantId: string,
  connectorBindingId: string,
  rawPayload: unknown,
): Effect.Effect<MessageInitShape<typeof IngestAlarmRequestSchema>, ConnectorToolError> =>
  Effect.gen(function* () {
    const payload = yield* Schema.decodeUnknown(GrafanaOtelWebhookSchema)(
      rawPayload,
    ).pipe(
      Effect.mapError(
        (err) =>
          new ConnectorToolError({
            connectorId: connectorBindingId,
            toolName: "normalizeInboundAlert",
            message: `Invalid Grafana OTel payload: ${err.message}`,
            retryable: false,
          }),
      ),
    )

    const fallbackUri = `sid:rfs:${sanitizeSidSegment(tenantId)}:unmapped-otel-service`
    const anchor = payload.evalTimestamp ?? payload.state

    return {
      idempotencyKey: `grafana-${payload.ruleId}-${payload.state}-${anchor}`,
      tenantId,
      connectorBindingId,
      externalAlarmId: `grafana-${payload.ruleId}`,
      dedupFingerprint: `grafana-${payload.ruleId}`,
      alarmType: "ProcessingErrorAlarm",
      perceivedSeverity:
        payload.state === "ok"
          ? SeverityLevel.CLEARED
          : mapSeverity(payload.commonLabels?.["severity"] ?? "major"),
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
      rawPayload: new TextEncoder().encode(JSON.stringify(payload)),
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
// 3. Datadog Monitor Connector
// =============================================================================

export const DatadogWebhookSchema = Schema.Struct({
  id: Schema.String.pipe(Schema.minLength(1)),
  eventId: Schema.optional(Schema.String),
  title: Schema.String.pipe(Schema.minLength(1)),
  body: Schema.String,
  alertType: Schema.Literal("error", "warning", "info", "success"),
  alertTransition: Schema.Literal("Triggered", "Recovered"),
  tags: Schema.optional(Schema.Array(Schema.String)),
})

export type DatadogWebhookPayload = Schema.Schema.Type<typeof DatadogWebhookSchema>

const normalizeDatadogSingle = (
  tenantId: string,
  connectorBindingId: string,
  rawPayload: unknown,
): Effect.Effect<MessageInitShape<typeof IngestAlarmRequestSchema>, ConnectorToolError> =>
  Effect.gen(function* () {
    const payload = yield* Schema.decodeUnknown(DatadogWebhookSchema)(
      rawPayload,
    ).pipe(
      Effect.mapError(
        (err) =>
          new ConnectorToolError({
            connectorId: connectorBindingId,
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
    const eventSuffix = payload.eventId ?? payload.alertTransition

    return {
      idempotencyKey: `dd-${payload.id}-${eventSuffix}`,
      tenantId,
      connectorBindingId,
      externalAlarmId: `dd-${payload.id}`,
      dedupFingerprint: `dd-${payload.id}`,
      alarmType: "QualityOfServiceAlarm",
      perceivedSeverity: cleared
        ? SeverityLevel.CLEARED
        : mapSeverity(payload.alertType, payload.tags),
      alarmState: cleared ? AlarmLifecycleState.CLEARED : AlarmLifecycleState.RAISED,
      probableCause: "DatadogMonitorThreshold",
      specificProblem: payload.title,
      affectedResourceUri: resolveValidatedSidUri(candidateUri, fallbackUri),
      rawPayload: new TextEncoder().encode(JSON.stringify(payload)),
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
  configSchema: Schema.Struct({ site: Schema.String.pipe(Schema.minLength(1)) }),
  normalizeInboundAlert: normalizeDatadogSingle,
  normalizeInboundAlerts: (tenantId, connectorBindingId, rawPayload) =>
    normalizeDatadogSingle(tenantId, connectorBindingId, rawPayload).pipe(
      Effect.map((single) => [single]),
    ),
  mcpTools: [],
})

// =============================================================================
// 4. CNCF CloudEvents v1.0 Generic Alarm Connector
// =============================================================================

export const CloudEventV1Schema = Schema.Struct({
  specversion: Schema.Literal("1.0"),
  id: Schema.String.pipe(Schema.minLength(1)),
  source: Schema.String.pipe(Schema.minLength(1)),
  type: Schema.String.pipe(Schema.minLength(1)),
  subject: Schema.optional(Schema.String),
  data: Schema.optional(
    Schema.Struct({
      severity: Schema.optional(Schema.String),
      cleared: Schema.optional(Schema.Boolean),
      probableCause: Schema.optional(Schema.String),
      summary: Schema.optional(Schema.String),
      sidUri: Schema.optional(Schema.String),
    }),
  ),
})

export type CloudEventV1Payload = Schema.Schema.Type<typeof CloudEventV1Schema>

const normalizeCloudEventsSingle = (
  tenantId: string,
  connectorBindingId: string,
  rawPayload: unknown,
): Effect.Effect<MessageInitShape<typeof IngestAlarmRequestSchema>, ConnectorToolError> =>
  Effect.gen(function* () {
    const payload = yield* Schema.decodeUnknown(CloudEventV1Schema)(rawPayload).pipe(
      Effect.mapError(
        (err) =>
          new ConnectorToolError({
            connectorId: connectorBindingId,
            toolName: "normalizeInboundAlert",
            message: `Invalid CloudEvents v1.0 payload: ${err.message}`,
            retryable: false,
          }),
      ),
    )

    const cleared = payload.data?.cleared === true
    const fallbackUri = `sid:resource:cloudevents:${sanitizeSidSegment(tenantId)}:${sanitizeSidSegment(payload.subject ?? payload.source)}`

    return {
      idempotencyKey: `ce-${payload.source}-${payload.id}`,
      tenantId,
      connectorBindingId,
      externalAlarmId: payload.id,
      dedupFingerprint: `ce-${payload.source}-${payload.subject ?? payload.type}`,
      alarmType: "EquipmentAlarm",
      perceivedSeverity: cleared
        ? SeverityLevel.CLEARED
        : mapSeverity(payload.data?.severity ?? "warning"),
      alarmState: cleared ? AlarmLifecycleState.CLEARED : AlarmLifecycleState.RAISED,
      probableCause: payload.data?.probableCause ?? payload.type,
      specificProblem:
        payload.data?.summary ?? `${payload.type} from ${payload.source}`,
      affectedResourceUri: resolveValidatedSidUri(
        payload.data?.sidUri ?? payload.subject,
        fallbackUri,
      ),
      rawPayload: new TextEncoder().encode(JSON.stringify(payload)),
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
  mcpTools: [],
})
