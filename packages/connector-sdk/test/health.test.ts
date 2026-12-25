import { Effect } from "effect"
import { afterEach, describe, expect, it, vi } from "vitest"
import { acquireProbeServer, configuredHealthPort } from "../src/health.js"

describe("worker health listeners", () => {
  const name = "OPENMSP_EDGE_HEALTH_PORT"
  const read = () => Effect.runPromise(configuredHealthPort(name, 8082))
  afterEach(() => vi.unstubAllEnvs())

  it("defaults only when absent and preserves a request for an ephemeral port", async () => {
    vi.stubEnv(name, undefined)
    expect(await read()).toBe(8082)
    for (const port of [0, 1, 8443, 65535]) {
      vi.stubEnv(name, String(port))
      expect(await read()).toBe(port)
    }
    for (const port of ["", "-1", "8082oops", "1.5", "65536", "0x1f92"]) {
      vi.stubEnv(name, port)
      await expect(read()).rejects.toThrow(name)
    }
  })

  it("allocates independent TCP ports and releases them on scope exit", async () => {
    const serve = (port: number) =>
      acquireProbeServer(port, (probe) => ({
        healthy: probe === "live",
        body: { probe },
      }))
    const port = await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const a = yield* serve(0)
          const b = yield* serve(0)
          expect(a).toBeGreaterThan(0)
          expect(b).not.toBe(a)
          const call = async (path: string, method = "GET") => {
            const res = await fetch(`http://127.0.0.1:${a}${path}`, { method })
            expect(res.headers.get("Cache-Control")).toBe("no-store")
            return [res.status, await res.json()]
          }
          expect(yield* Effect.promise(() => call("/livez"))).toEqual([
            200,
            { probe: "live" },
          ])
          expect(yield* Effect.promise(() => call("/readyz?detail"))).toEqual([
            503,
            { probe: "ready" },
          ])
          expect(yield* Effect.promise(() => call("/livez", "POST"))).toEqual([
            404,
            { error: "not_found" },
          ])
          expect(yield* Effect.promise(() => call("/other"))).toEqual([
            404,
            { error: "not_found" },
          ])
          expect(yield* Effect.isFailure(serve(a))).toBe(true)
          return a
        }),
      ),
    )
    expect(await Effect.runPromise(Effect.scoped(serve(port)))).toBe(port)
  })
})
