import { timestampFromMs } from "@bufbuild/protobuf/wkt"
import { Effect, Exit, Fiber, TestClock, TestContext } from "effect"
import { describe, expect, it } from "vitest"

import {
  boundedError,
  runUnderLease,
  summarizeEdgeResult,
} from "../src/task.js"

const timed = <A>(effect: Effect.Effect<A, never>) =>
  Effect.runPromise(effect.pipe(Effect.provide(TestContext.TestContext)))

describe("Edge lease", () => {
  it("does not start a tool without a current authorization", async () => {
    let calls = 0
    const tool = Effect.sync(() => ++calls)
    const until = timestampFromMs(1000)
    for (const [expiry, heartbeat] of [
      [
        undefined,
        Effect.succeed({ cancelRequested: false, leasedUntil: until }),
      ],
      [
        timestampFromMs(0),
        Effect.succeed({ cancelRequested: false, leasedUntil: until }),
      ],
      [until, Effect.succeed({ cancelRequested: true })],
      [until, Effect.succeed({ cancelRequested: false })],
      [
        until,
        Effect.succeed({
          cancelRequested: false,
          leasedUntil: timestampFromMs(0),
        }),
      ],
      [until, Effect.fail(new Error("unavailable"))],
    ] as const) {
      const outcome = await timed(runUnderLease(expiry, 100, heartbeat, tool))
      expect(outcome.kind).not.toBe("finished")
    }
    expect(calls).toBe(0)
  })
  it("interrupts an in-flight operation at the lease deadline when renewal hangs", async () => {
    let beats = 0
    let stopped = false
    const heartbeat = Effect.suspend(() =>
      ++beats === 1
        ? Effect.succeed({
            cancelRequested: false,
            leasedUntil: timestampFromMs(1000),
          })
        : Effect.never,
    )
    const tool = Effect.never.pipe(
      Effect.onInterrupt(() =>
        Effect.sync(() => {
          stopped = true
        }),
      ),
    )
    await timed(
      Effect.gen(function* () {
        const fiber = yield* Effect.fork(
          runUnderLease(timestampFromMs(10000), 100, heartbeat, tool),
        )
        yield* TestClock.adjust(999)
        expect(beats).toBe(2)
        expect(stopped).toBe(false)
        yield* TestClock.adjust(1)
        expect((yield* Fiber.join(fiber)).kind).toBe("lost")
        expect(stopped).toBe(true)
      }),
    )
  })
  it("keeps the absolute deadline even if the gateway grants more time", async () => {
    const heartbeat = Effect.succeed({
      cancelRequested: false,
      leasedUntil: timestampFromMs(10000),
    })
    await timed(
      Effect.gen(function* () {
        const fiber = yield* Effect.fork(
          runUnderLease(
            timestampFromMs(100),
            5000,
            heartbeat,
            Effect.sleep(101),
          ),
        )
        yield* TestClock.adjust(100)
        expect((yield* Fiber.join(fiber)).kind).toBe("lost")
      }),
    )
  })
  it("uses the renewed deadline and interrupts the monitor after completion", async () => {
    let beats = 0
    const heartbeat = Effect.sync(() => ({
      cancelRequested: false,
      leasedUntil: timestampFromMs(++beats * 1000),
    }))
    await timed(
      Effect.gen(function* () {
        const fiber = yield* Effect.fork(
          runUnderLease(
            timestampFromMs(4000),
            500,
            heartbeat,
            Effect.sleep(1125),
          ),
        )
        yield* TestClock.adjust(1125)
        const result = yield* Fiber.join(fiber)
        expect(result.kind === "finished" && Exit.isSuccess(result.exit)).toBe(
          true,
        )
        expect(beats).toBe(3)
        yield* TestClock.adjust(3000)
        expect(beats).toBe(3)
      }),
    )
  })
})

describe("Edge results", () => {
  it("retains complete convergence evidence within a UTF-8 byte limit", () => {
    const fields = {
      converged: true,
      observedRevision: "ab12345",
      outcome: "CONVERGED",
      acceptedAssertions: 32,
    }
    expect(JSON.parse(summarizeEdgeResult(fields))).toEqual(fields)
    const summary = summarizeEdgeResult({
      ...fields,
      detail: "🚀".repeat(5000),
      webUrl: "a".repeat(16500),
    })
    expect(Buffer.byteLength(summary)).toBeLessThanOrEqual(16384)
    expect(JSON.parse(summary)).toEqual({ ...fields, truncated: true })
  })
  it("does not split a multibyte character at the edge of a long error", () => {
    const msg = boundedError("a".repeat(2041) + "ø".repeat(100))
    expect(Buffer.byteLength(msg)).toBeLessThanOrEqual(2048)
    expect(msg).not.toContain("\uFFFD")
  })
})
