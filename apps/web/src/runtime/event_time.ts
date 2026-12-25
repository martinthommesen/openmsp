import type { Timestamp } from "@bufbuild/protobuf/wkt"
import { loadZonedClock } from "./zoned_time"

// A page boundary can fall between events in the same millisecond.
export async function orderedEvents<T extends { id: string }>(
  rows: readonly T[],
  time: (entry: T) => Timestamp | undefined,
) {
  const clock = await loadZonedClock()
  const events = rows.map((entry) => {
    const t = time(entry)
    const at =
      t &&
      clock.Instant.fromEpochNanoseconds(
        t.seconds * 1_000_000_000n + BigInt(t.nanos),
      )
    return { entry, at }
  })
  events.sort((a, b) => {
    if (a.at && b.at) {
      const byTime = clock.Instant.compare(b.at, a.at)
      if (byTime) return byTime
    } else if (a.at || b.at) return a.at ? -1 : 1
    return a.entry.id > b.entry.id ? -1 : a.entry.id < b.entry.id ? 1 : 0
  })
  return events
}
