import {
  type Timestamp,
  timestampFromMs,
  timestampMs,
} from "@bufbuild/protobuf/wkt"
import {
  type MaintenanceWindow,
  MaintenanceWindowKind,
} from "@openmsp/rpc-contracts"
import type { Temporal } from "temporal-polyfill"

export type ZonedClock = typeof Temporal

export async function loadZonedClock(): Promise<ZonedClock> {
  const native = (globalThis as { Temporal?: ZonedClock }).Temporal
  return native ?? (await import("temporal-polyfill")).Temporal
}

export const zones = () => [
  ...new Set([
    Intl.DateTimeFormat().resolvedOptions().timeZone,
    "UTC",
    ...Intl.supportedValuesOf("timeZone"),
  ]),
]

export function upcomingRange(clock: ZonedClock, zone: string) {
  const start = clock.Now.zonedDateTimeISO(zone).add({ hours: 1 }).with({
    minute: 0,
    second: 0,
    millisecond: 0,
    microsecond: 0,
    nanosecond: 0,
  })
  const local = (at: Temporal.ZonedDateTime) =>
    at.toPlainDateTime().toString({ smallestUnit: "minute" })
  return { start: local(start), end: local(start.add({ hours: 2 })) }
}

const utc = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
  timeZone: "UTC",
})

export function describeWindow(
  window: Pick<MaintenanceWindow, "startsAt" | "endsAt">,
) {
  if (!window.startsAt || !window.endsAt) return "Time unavailable"
  return (
    utc.formatRange(timestampMs(window.startsAt), timestampMs(window.endsAt)) +
    " UTC"
  )
}

export function windowEffect(kind: MaintenanceWindowKind) {
  switch (kind) {
    case MaintenanceWindowKind.SUPPRESS_ALARMS:
      return "Alarm suppression"
    case MaintenanceWindowKind.CHANGE_FREEZE:
      return "Change freeze"
    default:
      return "Unknown effect"
  }
}

export function windowStatus(w: MaintenanceWindow, now: number) {
  if (w.cancelledAt) return "Cancelled"
  if (!w.startsAt || !w.endsAt) return "Unavailable"
  if (timestampMs(w.endsAt) <= now) return "Ended"
  return timestampMs(w.startsAt) > now ? "Scheduled" : "Active"
}

type Problem = { field: "start" | "end"; message: string }

function resolveLocal(
  clock: ZonedClock,
  value: string,
  zone: string,
  field: Problem["field"],
): Temporal.ZonedDateTime | Problem {
  const label = field === "start" ? "start" : "end"
  if (!value) return { field, message: "Enter a " + label + " date and time." }
  try {
    // A browser's datetime-local control can represent both sides of a
    // repeated hour with the same value. Never guess which instant to use.
    const time = clock.ZonedDateTime.from(value + "[" + zone + "]", {
      disambiguation: "reject",
      overflow: "reject",
    })
    const year = time.withTimeZone("UTC").year
    if (year < 1 || year > 9999)
      return {
        field,
        message: "Choose a " + label + " year between 1 and 9999.",
      }
    return time
  } catch {
    return {
      field,
      message:
        "The " +
        label +
        " time is invalid or occurs twice in " +
        zone +
        ". Choose another time or enter the interval in UTC.",
    }
  }
}

export function resolveWindow(
  clock: ZonedClock,
  range: { start: string; end: string },
  zone: string,
): Problem | { startsAt: Timestamp; endsAt: Timestamp } {
  const start = resolveLocal(clock, range.start, zone, "start")
  if ("field" in start) return start
  const end = resolveLocal(clock, range.end, zone, "end")
  if ("field" in end) return end
  if (end.epochMilliseconds <= start.epochMilliseconds)
    return {
      field: "end",
      message: "Choose an end time after the start.",
    } as const
  return {
    startsAt: timestampFromMs(start.epochMilliseconds),
    endsAt: timestampFromMs(end.epochMilliseconds),
  }
}
