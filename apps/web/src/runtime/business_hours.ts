import { loadZonedClock } from "./zoned_time"

export const weekdays = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

type Hours = { days: number[]; start: string; end: string }
export type WindowDraft = Hours & { key: number; allDay: boolean }

export function describeHours({ days, start, end }: Hours) {
  const ranges: string[] = []
  const ordered = [...new Set(days)].sort((a, b) => a - b)
  for (let i = 0; i < ordered.length; i++) {
    const first = ordered[i]!
    while (ordered[i + 1] === ordered[i]! + 1) i++
    const last = ordered[i]!
    ranges.push(
      first === last
        ? weekdays[first - 1]!
        : `${weekdays[first - 1]} to ${weekdays[last - 1]}`,
    )
  }
  const times =
    start === "00:00" && end === "24:00"
      ? "All day"
      : `${start} – ${end === "24:00" ? "00:00" : end}${end < start || end === "24:00" ? " next day" : ""}`
  return `${ranges.join(", ")} · ${times}`
}

const time = /^([01]\d|2[0-3]):[0-5]\d$/

export function readHours(raw: string): Hours[] | null {
  try {
    const entries: unknown = JSON.parse(raw || "[]")
    if (!Array.isArray(entries)) return null
    return entries.every(
      (w) =>
        w &&
        Array.isArray(w.days) &&
        w.days.length &&
        w.days.every(
          (n: unknown) =>
            typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= 7,
        ) &&
        typeof w.start === "string" &&
        time.test(w.start) &&
        typeof w.end === "string" &&
        (w.end === "24:00" || time.test(w.end)) &&
        w.start !== w.end,
    )
      ? entries
      : null
  } catch {
    return null
  }
}

export function draftWindow(
  key: number,
  window: Hours = { days: [1, 2, 3, 4, 5], start: "08:00", end: "17:00" },
): WindowDraft {
  const { days, start, end } = window
  return {
    key,
    days: [...new Set(days)],
    start,
    end: end === "24:00" ? "00:00" : end,
    allDay: start === "00:00" && end === "24:00",
  }
}

export function writeHours(windows: WindowDraft[]) {
  return JSON.stringify(
    windows.map(({ days, start, end, allDay }, i) => {
      if (!days.length)
        throw new Error(`Select at least one weekday in window ${i + 1}.`)
      if (!allDay && (!time.test(start) || !time.test(end) || start === end))
        throw new Error(
          `Enter different opening and closing times or select All day in window ${i + 1}.`,
        )
      return {
        days: [...days].sort((a, b) => a - b),
        start: allDay ? "00:00" : start,
        end: allDay ? "24:00" : end,
      }
    }),
  )
}

export async function readHolidays(input: string) {
  const dates = [
    ...new Set(
      input
        .trim()
        .split(/[\s,]+/)
        .filter(Boolean),
    ),
  ]
  if (!dates.length) return []
  const clock = await loadZonedClock()
  for (const value of dates) {
    try {
      if (
        /^\d{4}-\d\d-\d\d$/.test(value) &&
        clock.PlainDate.from(value).year >= 1
      )
        continue
    } catch {
      /* A correctly shaped date may still be impossible. */
    }
    throw new Error(
      `“${value}” is not a valid holiday. Enter a date as YYYY-MM-DD.`,
    )
  }
  return dates.sort()
}
