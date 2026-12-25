import { type Timestamp, timestampFromMs } from "@bufbuild/protobuf/wkt"
import { WorkItemKind, type SlaTargetRule } from "@openmsp/rpc-contracts"
import { accessDuration } from "./time"

export const kinds = {
  [WorkItemKind.UNSPECIFIED]: "Any type",
  [WorkItemKind.TROUBLE_TICKET]: "Trouble ticket",
  [WorkItemKind.SERVICE_ORDER]: "Service order",
  [WorkItemKind.CHANGE]: "Change",
  [WorkItemKind.PROBLEM]: "Problem",
}

type Target = Pick<
  SlaTargetRule,
  "kind" | "priority" | "responseTargetSecs" | "resolutionTargetSecs"
>

export const priorityName = (priority: number) =>
  priority ? "P" + priority : "Any priority"

export function describeTarget(row: Target) {
  const metrics = [
    row.responseTargetSecs &&
      "Respond in " + accessDuration(row.responseTargetSecs),
    row.resolutionTargetSecs &&
      "Resolve in " + accessDuration(row.resolutionTargetSecs),
  ].filter(Boolean)
  return [kinds[row.kind], priorityName(row.priority), ...metrics].join(" · ")
}

export function targetDraft(
  key: number,
  rule: Target = {
    kind: WorkItemKind.TROUBLE_TICKET,
    priority: 1,
    responseTargetSecs: 600,
    resolutionTargetSecs: 3600,
  },
) {
  const scale =
    rule.responseTargetSecs % 60 || rule.resolutionTargetSecs % 60 ? 1 : 60
  return {
    key,
    kind: rule.kind,
    priority: rule.priority,
    scale,
    response: rule.responseTargetSecs
      ? String(rule.responseTargetSecs / scale)
      : "",
    resolution: rule.resolutionTargetSecs
      ? String(rule.resolutionTargetSecs / scale)
      : "",
  }
}
export type TargetDraft = ReturnType<typeof targetDraft>

export function readTargets(rows: TargetDraft[]): Target[] {
  const seen = new Set<string>()
  return rows.map(({ kind, priority, response, resolution, scale }, i) => {
    const selector = kind + "-" + priority
    if (seen.has(selector))
      throw new Error(
        `Target ${i + 1} repeats a type and priority. Combine those times in one target.`,
      )
    seen.add(selector)
    if (!response && !resolution)
      throw new Error(
        `Enter a response or resolution time for target ${i + 1}.`,
      )
    function duration(input: string) {
      if (!input) return 0
      const value = Number(input)
      if (!Number.isInteger(value) || value < 1 || value * scale > 2147483647)
        throw new Error(
          `Enter a whole number from 1 to ${Math.floor(2147483647 / scale)} for target ${i + 1}.`,
        )
      return value * scale
    }
    return {
      kind,
      priority,
      responseTargetSecs: duration(response),
      resolutionTargetSecs: duration(resolution),
    }
  })
}

export function utcInput(instant?: Timestamp) {
  if (!instant) return ""
  return new Date(Number(instant.seconds) * 1000)
    .toISOString()
    .slice(0, 19)
    .replace(/:00$/, "")
}

export function policyDates(
  start: string,
  end: string,
  original?: {
    validFrom?: Timestamp | undefined
    validUntil?: Timestamp | undefined
  },
) {
  function instant(value: string, saved?: Timestamp) {
    if (!value) return undefined
    // The browser edits whole seconds. Preserve finer precision on an
    // untouched bound so an unrelated edit cannot move the cutoff.
    if (saved && value === utcInput(saved)) return saved
    const ms = Date.parse(value + "Z")
    if (
      !Number.isFinite(ms) ||
      !/^\d{4}-/.test(value) ||
      value.startsWith("0000-") ||
      new Date(ms).toISOString().slice(0, 10) !== value.slice(0, 10)
    )
      throw new Error("Enter a valid UTC date and time.")
    return timestampFromMs(ms)
  }
  const from = instant(start, original?.validFrom)
  const until = instant(end, original?.validUntil)
  const begin = from ?? timestampFromMs(Date.now())
  if (
    until &&
    (until.seconds < begin.seconds ||
      (until.seconds === begin.seconds && until.nanos <= begin.nanos))
  )
    throw new Error(
      "Choose a policy end after the start. A blank start means the time you save.",
    )
  return { validFrom: from, validUntil: until }
}
