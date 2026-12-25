import {
  AlarmLifecycleState,
  DEMO_IDS,
  SeverityLevel,
} from "@openmsp/rpc-contracts"
import { Effect } from "effect"
import { describe, expect, it } from "vitest"
import {
  type CloudEventV1Payload,
  cloudEventsConnector,
  datadogConnector,
  grafanaOtelConnector,
  prometheusAlertmanagerConnector,
} from "../src/index.js"

const tenant = DEMO_IDS.tenantFjordBank
const source = DEMO_IDS.connectorFjordBankProm

describe("alarm delivery and active condition identity", () => {
  it("separates retries, batch membership and recurring outages", async () => {
    const item = {
      fingerprint: "same",
      startsAt: "2026-11-01T07:10:00Z",
      labels: { alertname: "Database lag", severity: "ok" },
    }
    const batch = {
      status: "firing",
      alerts: [item, { ...item, fingerprint: "other", status: "resolved" }],
    } as const
    const normalize = prometheusAlertmanagerConnector.normalizeInboundAlert!
    const alerts = await Effect.runPromise(
      prometheusAlertmanagerConnector.normalizeInboundAlerts!(
        tenant,
        source,
        batch,
      ),
    )
    expect(alerts).toHaveLength(2)
    expect(alerts[0]).toMatchObject({
      perceivedSeverity: SeverityLevel.WARNING,
      alarmState: AlarmLifecycleState.RAISED,
    })
    expect(alerts[1]).toMatchObject({
      perceivedSeverity: SeverityLevel.CLEARED,
      alarmState: AlarmLifecycleState.CLEARED,
    })
    await expect(
      Effect.runPromise(normalize(tenant, source, batch)),
    ).rejects.toThrow("normalizeInboundAlerts")
    const send = (startsAt: string, status: "firing" | "resolved") =>
      Effect.runPromise(
        normalize(tenant, source, { status, alerts: [{ ...item, startsAt }] }),
      )
    const repeat = await send(item.startsAt, "firing")
    expect(repeat).toEqual(alerts[0])
    const end = await send(item.startsAt, "resolved")
    const next = await send("2026-11-01T09:10:00Z", "firing")
    expect(new Set([repeat, end, next].map((a) => a.idempotencyKey)).size).toBe(
      3,
    )
    expect(
      new Set([repeat, end, next].map((a) => a.dedupFingerprint)).size,
    ).toBe(1)
    await expect(send(" ", "firing")).rejects.toThrow("startsAt")
  })

  it("uses a per-evaluation ID even if a vendor sends the same state twice", async () => {
    const grafana = (evalTimestamp: string) =>
      Effect.runPromise(
        grafanaOtelConnector.normalizeInboundAlert!(tenant, source, {
          evalTimestamp,
          ruleId: "r1",
          title: "Latency",
          state: "alerting",
          commonLabels: { severity: "resolved" },
        }),
      )
    const one = await grafana("2026-11-01T07:10:00Z")
    const two = await grafana("2026-11-01T07:15:00Z")
    expect(one.idempotencyKey).not.toEqual(two.idempotencyKey)
    expect(one.dedupFingerprint).toEqual(two.dedupFingerprint)
    expect(one.perceivedSeverity).not.toBe(SeverityLevel.CLEARED)
    await expect(grafana("")).rejects.toThrow("evalTimestamp")
    const datadog = (id: string, eventId: string) =>
      Effect.runPromise(
        datadogConnector.normalizeInboundAlert!(tenant, source, {
          id,
          eventId,
          title: "Pool full",
          body: "",
          alertTransition: "Triggered",
          alertType: "error",
        }),
      )
    expect((await datadog("ab-c", "d")).idempotencyKey).not.toEqual(
      (await datadog("ab", "c-d")).idempotencyKey,
    )
    await expect(datadog("ab", "  ")).rejects.toThrow("eventId")
  })

  it("matches the HTTP CloudEvents grouping for Unicode, independent subjects and recovery", async () => {
    const event = {
      specversion: "1.0",
      source: "ø-b",
      id: "c",
      type: "alert",
      subject: "high-lag",
      tenantid: tenant,
      data: {
        tenantId: tenant,
        severity: "error",
        sidUri: "sid:resource:db:oslo:primary",
      },
    } as const
    const send = (value: CloudEventV1Payload) =>
      Effect.runPromise(
        cloudEventsConnector.normalizeInboundAlert!(tenant, source, value),
      )
    const a = await send(event)
    expect(a.idempotencyKey).toBe("ce-4:ø-b1:c")
    expect(a.dedupFingerprint).toBe(
      "ce-4:ø-b8:high-lag28:sid:resource:db:oslo:primary",
    )
    expect(a.perceivedSeverity).toBe(SeverityLevel.MAJOR)
    expect(
      (await send({ ...event, source: "ø", id: "b-c" })).idempotencyKey,
    ).not.toEqual(a.idempotencyKey)
    expect(
      (await send({ ...event, id: "d", subject: "temp" })).dedupFingerprint,
    ).not.toEqual(a.dedupFingerprint)
    expect(
      (
        await send({
          ...event,
          id: "e",
          data: { ...event.data, sidUri: "sid:resource:db:oslo:backup" },
        })
      ).dedupFingerprint,
    ).not.toEqual(a.dedupFingerprint)
    for (const clear of [
      { severity: " OK " },
      { severity: "resolved" },
      { cleared: true },
    ]) {
      const recovered = await send({
        ...event,
        id: "recovered",
        data: { ...event.data, ...clear },
      })
      expect(recovered.dedupFingerprint).toEqual(a.dedupFingerprint)
      expect(recovered.idempotencyKey).not.toEqual(a.idempotencyKey)
      expect(recovered.alarmState).toBe(AlarmLifecycleState.CLEARED)
      expect(recovered.perceivedSeverity).toBe(SeverityLevel.CLEARED)
    }
    await expect(send({ ...event, tenantid: "other" })).rejects.toThrow(
      "tenant",
    )
    await expect(
      send({ ...event, data: { tenantId: "different" } }),
    ).rejects.toThrow("tenant")
    await expect(send({ ...event, type: " " })).rejects.toThrow("type")
  })
})
