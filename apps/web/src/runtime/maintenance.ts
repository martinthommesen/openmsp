import { timestampMs } from "@bufbuild/protobuf/wkt"
import {
  type MaintenanceWindow,
  MaintenanceWindowKind,
} from "@openmsp/rpc-contracts"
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
