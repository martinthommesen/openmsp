import { timestampFromMs, timestampMs } from "@bufbuild/protobuf/wkt"
import type {
  OnCallRotationLayer,
  OnCallSchedule,
  OnCallOverride,
  ResolvedOnCallResponder,
} from "@openmsp/rpc-contracts"
import type { ZonedClock } from "./zoned_time"

const hourMs = 3600000
type Timing = Pick<
  OnCallRotationLayer,
  "handoffHourLocal" | "rotationIntervalHours" | "effectiveFrom"
>

// Use the same calendar grid for unsaved previews and offline demo data.
// Live coverage is always read from ResolveCurrentOnCall.
export function shiftAt(
  clock: ZonedClock,
  layer: Timing,
  zone: string,
  at: number,
) {
  const start = layer.effectiveFrom ? timestampMs(layer.effectiveFrom) : at
  if (at < start) return { slot: null, next: start }
  const local = (ms: number) =>
    clock.Instant.fromEpochMilliseconds(ms)
      .toZonedDateTimeISO(zone)
      .toPlainDate()
  const day = local(start)
  const hour = clock.PlainTime.from(
    { hour: layer.handoffHourLocal },
    { overflow: "reject" },
  )
  const edge = (days: number) =>
    day
      .add({ days })
      .toPlainDateTime(hour)
      .toZonedDateTime(zone, { disambiguation: "compatible" }).epochMilliseconds
  const hours = layer.rotationIntervalHours
  if (!Number.isInteger(hours) || hours < 1 || hours > 8760)
    throw new RangeError("Invalid rotation interval")
  if (hours % 24 === 0) {
    const period = hours / 24
    let slot = Math.max(
      0,
      Math.floor(day.until(local(at), { largestUnit: "day" }).days / period),
    )
    if (slot > 0 && at < edge(period * slot)) slot--
    return { slot, next: edge((slot + 1) * period) }
  }
  const interval = hours * hourMs
  const first = start - ((((start - edge(0)) % interval) + interval) % interval)
  const slot = Math.floor((at - first) / interval)
  return { slot, next: first + (slot + 1) * interval }
}

export function previewRotation(
  clock: ZonedClock,
  schedule: OnCallSchedule,
  at: number,
  overrides: readonly OnCallOverride[],
  unavailable: (id: string) => boolean,
): ResolvedOnCallResponder {
  const eligible = overrides
    .filter(
      (o) =>
        o.tenantId === schedule.tenantId &&
        o.scheduleId === schedule.id &&
        o.startsAt &&
        o.endsAt &&
        timestampMs(o.endsAt) > at &&
        !unavailable(o.responderPseudonymId),
    )
    .sort(
      (a, b) =>
        Number((b.createdAt?.seconds ?? 0n) - (a.createdAt?.seconds ?? 0n)) ||
        (b.createdAt?.nanos ?? 0) - (a.createdAt?.nanos ?? 0) ||
        b.id.localeCompare(a.id),
    )
  let next = Infinity
  const responders = new Set<string>()
  const add = (id: string) => {
    if (id && !unavailable(id) && responders.size < 2) responders.add(id)
  }
  let active: OnCallOverride | undefined
  for (const ov of eligible) {
    const start = timestampMs(ov.startsAt!)
    if (start > at) {
      next = Math.min(next, start)
      continue
    }
    active = ov
    add(ov.responderPseudonymId)
    next = Math.min(next, timestampMs(ov.endsAt!))
    break
  }
  const successors: string[] = []
  for (const layer of schedule.layers) {
    const shift = shiftAt(clock, layer, schedule.ianaTimezone, at)
    next = Math.min(next, shift.next)
    const ids = layer.participantPseudonymIds
    if (shift.slot === null || !ids.length) continue
    const position = shift.slot % ids.length
    add(ids[position]!)
    successors.push(...ids.slice(position + 1), ...ids.slice(0, position))
  }
  successors.forEach(add)
  const [primary = "", secondary = ""] = responders
  return {
    $typeName: "openmsp.v1.ResolvedOnCallResponder",
    scheduleId: schedule.id,
    scheduleName: schedule.name,
    teamId: schedule.teamId,
    primaryResponderPseudonymId: primary,
    secondaryResponderPseudonymId: secondary,
    activeOverride: !!active,
    activeOverrideId: active?.id ?? "",
    ...(Number.isFinite(next) && next < 253402300800000
      ? { shiftEndsAt: timestampFromMs(next) }
      : {}),
  }
}

export function formatShift(ms: number, zone: string) {
  try {
    return (
      new Intl.DateTimeFormat(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
        timeZone: zone,
      }).format(ms) +
      " " +
      zone
    )
  } catch {
    return "Time unavailable"
  }
}
