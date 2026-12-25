import { createServer, type Server } from "node:http"

import { Effect } from "effect"

export function configuredHealthPort(name: string, fallback: number) {
  const raw = process.env[name]?.trim()
  if (raw === undefined) return Effect.succeed(fallback)
  if (!/^\d{1,5}$/.test(raw) || Number(raw) > 65535) {
    return Effect.fail(
      new Error(`${name} must be a decimal port from 0 to 65535`),
    )
  }
  return Effect.succeed(Number(raw))
}

type Probe = "live" | "ready"
type ProbeResponse = {
  healthy: boolean
  body: Record<string, unknown>
}

/** Return the port the OS assigned, including when port zero was requested. */
export function acquireProbeServer(
  port: number,
  read: (probe: Probe) => ProbeResponse,
) {
  return Effect.acquireRelease(
    Effect.async<{ server: Server; port: number }, Error>((resume) => {
      const server = createServer((req, res) => {
        const path = req.url?.split("?", 1)[0]
        res.setHeader("Cache-Control", "no-store")
        res.setHeader("Content-Type", "application/json; charset=utf-8")
        if (
          req.method !== "GET" ||
          (path !== "/livez" && path !== "/healthz" && path !== "/readyz")
        ) {
          res.writeHead(404).end(JSON.stringify({ error: "not_found" }))
          return
        }
        const { healthy, body } = read(path === "/readyz" ? "ready" : "live")
        res.writeHead(healthy ? 200 : 503).end(JSON.stringify(body))
      })
      server.once("error", (err) => resume(Effect.fail(err)))
      server.listen(port, "0.0.0.0", () => {
        const addr = server.address()
        if (!addr || typeof addr === "string") {
          server.close()
          resume(Effect.fail(new Error("Health server has no TCP address")))
          return
        }
        resume(Effect.succeed({ server, port: addr.port }))
      })
    }),
    ({ server }) =>
      Effect.async<void>((resume) => {
        server.close(() => resume(Effect.void))
        // An incomplete HTTP request must not hold up worker shutdown.
        server.closeAllConnections()
      }),
  ).pipe(Effect.map((bound) => bound.port))
}
