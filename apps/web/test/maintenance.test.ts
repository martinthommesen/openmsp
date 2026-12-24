import { timestampMs } from "@bufbuild/protobuf/wkt"
import { describe, expect, it } from "vitest"
import {
  loadZonedClock,
  resolveWindow,
  upcomingRange,
} from "../src/runtime/maintenance"

describe("one-time maintenance intervals", () => {
  it.each(["2027-03-28T02:30", "2027-10-31T02:30"])(
    "rejects the nonexistent or ambiguous local hour %s",
    async (start) => {
      const clock = await loadZonedClock()
      const range = { start, end: start.slice(0, 10) + "T04:00" }
      expect(resolveWindow(clock, range, "Europe/Oslo")).toMatchObject({
        field: "start",
      })
      expect(resolveWindow(clock, range, "UTC")).toHaveProperty("startsAt")
    },
  )

  it.each([
    ["2027-03-28", 1],
    ["2027-10-31", 3],
  ] as const)("accounts for the offset change on %s", async (day, hours) => {
    const result = resolveWindow(
      await loadZonedClock(),
      { start: day + "T01:30", end: day + "T03:30" },
      "Europe/Oslo",
    )
    if ("field" in result) throw new Error(result.message)
    expect(timestampMs(result.endsAt) - timestampMs(result.startsAt)).toBe(
      hours * 3600000,
    )
  })

  it("keeps the start and end instant when the device and selected zone differ", async () => {
    const clock = await loadZonedClock()
    const range = { start: "2028-01-02T00:00", end: "2028-01-02T01:30" }
    const interval = resolveWindow(clock, range, "Asia/Kathmandu")
    if ("field" in interval) throw new Error(interval.message)
    expect(timestampMs(interval.startsAt)).toBe(
      Date.parse("2028-01-01T18:15:00Z"),
    )
    expect(timestampMs(interval.endsAt)).toBe(
      Date.parse("2028-01-01T19:45:00Z"),
    )
    expect(
      resolveWindow(clock, { ...range, end: range.start }, "Asia/Kathmandu"),
    ).toMatchObject({ field: "end" })
    expect(
      resolveWindow(clock, upcomingRange(clock, "UTC"), "UTC"),
    ).toHaveProperty("startsAt")
  })
})
