import { timestampMs, type Timestamp } from "@bufbuild/protobuf/wkt"
import { Clock, Effect, Option } from "effect"

type Renewal = {
  readonly cancelRequested: boolean
  readonly leasedUntil?: Timestamp
}
type Lease = { kind: "live"; until: number } | { kind: "lost" | "cancelled" }

// Polling does not grant a fresh minute on the worker's clock. A queue stall,
// credentials change or expired lease can invalidate the task before it starts.
export const runUnderLease = <A, E, R>(
  expiry: Timestamp | undefined,
  intervalMs: number,
  renew: Effect.Effect<Renewal, unknown>,
  run: Effect.Effect<A, E, R>,
) =>
  Effect.gen(function* () {
    const expiresAt = expiry ? timestampMs(expiry) : 0
    const heartbeat = (until: number): Effect.Effect<Lease> =>
      Effect.gen(function* () {
        const remaining = until - (yield* Clock.currentTimeMillis)
        if (!(remaining > 0)) return { kind: "lost" } as const
        const reply = yield* renew.pipe(
          Effect.timeout(remaining),
          Effect.option,
        )
        if (Option.isNone(reply)) return { kind: "lost" } as const
        const { cancelRequested, leasedUntil } = reply.value
        if (cancelRequested) return { kind: "cancelled" } as const
        const next = leasedUntil
          ? Math.min(expiresAt, timestampMs(leasedUntil))
          : 0
        const now = yield* Clock.currentTimeMillis
        if (!(next > now) || now >= until) return { kind: "lost" } as const
        return { kind: "live", until: next } as const
      })

    const first = yield* heartbeat(expiresAt)
    if (first.kind !== "live") return first
    const monitor = Effect.gen(function* () {
      let until = first.until
      while (true) {
        const remaining = until - (yield* Clock.currentTimeMillis)
        if (remaining <= 0) return { kind: "lost" } as const
        // Leave room for a renewal unless the absolute deadline comes first.
        const delay =
          until === expiresAt
            ? remaining
            : Math.max(1, Math.floor(remaining / 2))
        yield* Effect.sleep(Math.min(intervalMs, delay))
        const lease = yield* heartbeat(until)
        if (lease.kind !== "live") return lease
        until = lease.until
      }
    })
    return yield* Effect.raceFirst(
      monitor,
      run.pipe(
        Effect.exit,
        Effect.map((exit) => ({ kind: "finished" as const, exit })),
      ),
    )
  })

// Preserve the evidence workflows use even when a provider returns a large
// diagnostic payload. The budget is UTF-8 bytes including JSON escaping.
export const summarizeEdgeResult = (value: unknown): string => {
  const source =
    typeof value === "object" && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : { result: value }
  const raw = JSON.stringify(source)
  if (Buffer.byteLength(raw) <= 16_384) return raw
  const summary: Record<string, unknown> = { truncated: true }
  for (const key of [
    "outcome",
    "converged",
    "awaitingExternalMerge",
    "acceptedAssertions",
    "observedRevision",
    "observedGeneration",
    "replacementPodName",
    "resourceVersion",
    "pullRequestUrl",
    "webUrl",
  ]) {
    const field = source[key]
    if (
      typeof field !== "string" &&
      typeof field !== "number" &&
      typeof field !== "boolean"
    )
      continue
    if (
      Buffer.byteLength(JSON.stringify({ ...summary, [key]: field })) <= 16_384
    ) {
      summary[key] = field
    }
  }
  return JSON.stringify(summary)
}

export const boundedError = (message: string): string => {
  if (Buffer.byteLength(message) <= 2048) return message
  return (
    new TextDecoder()
      .decode(Buffer.from(message).subarray(0, 2042))
      .replace(/\uFFFD$/u, "") + "..."
  )
}

export class ReceiptCache<T> {
  private readonly entries = new Map<string, { value: T; expires: number }>()
  get(key: string) {
    const hit = this.entries.get(key)
    if (!hit) return undefined
    if (hit.expires > Date.now()) return hit.value
    this.entries.delete(key)
    return undefined
  }
  set(key: string, value: T) {
    const now = Date.now()
    this.entries.delete(key)
    for (const [k, entry] of this.entries) {
      if (entry.expires > now && this.entries.size < 1024) break
      this.entries.delete(k)
    }
    this.entries.set(key, { value, expires: now + 15 * 60_000 })
  }
  delete(key: string) {
    this.entries.delete(key)
  }
}
