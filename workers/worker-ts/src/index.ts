import { existsSync, realpathSync } from "node:fs"
import { createServer, type Server } from "node:http"
import { pathToFileURL } from "node:url"

import { type ConnectorDefinition } from "@openmsp/connector-sdk"
import { Console, Effect, Fiber, Schedule } from "effect"

import {
  argoCdConnector,
  githubGitopsConnector,
  gitlabGitopsConnector,
  openTofuConnector,
} from "./connectors/gitops.js"
import {
  cloudEventsConnector,
  datadogConnector,
  grafanaOtelConnector,
  prometheusAlertmanagerConnector,
} from "./connectors/observability.js"

export * from "./connectors/observability.js"
export * from "./connectors/gitops.js"
export * from "./workflows/triage_and_fulfill.js"

export const DAY1_CONNECTOR_REGISTRY: ReadonlyArray<ConnectorDefinition<any, any>> = [
  prometheusAlertmanagerConnector,
  grafanaOtelConnector,
  datadogConnector,
  cloudEventsConnector,
  argoCdConnector,
  githubGitopsConnector,
  gitlabGitopsConnector,
  openTofuConnector,
]

export const acquireWorkerHealthServer = (port: number) =>
  Effect.acquireRelease(
    Effect.async<Server, Error>((resume) => {
      const server = createServer((req, res) => {
        if (
          req.method === "GET" &&
          (req.url === "/livez" || req.url === "/readyz" || req.url === "/healthz")
        ) {
          const body = JSON.stringify({
            status: "ok",
            service: "openmsp-worker-ts",
            connectorsReady: DAY1_CONNECTOR_REGISTRY.length,
          })
          res.writeHead(200, {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
          })
          res.end(body)
          return
        }
        res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" })
        res.end(JSON.stringify({ error: "not_found" }))
      })

      server.once("error", (err) => {
        resume(Effect.fail(err))
      })
      server.listen(port, "0.0.0.0", () => {
        resume(Effect.succeed(server))
      })
    }),
    (server) =>
      Effect.async<void>((resume) => {
        server.close(() => {
          resume(Effect.void)
        })
      }),
  )

export const startWorkerDaemon = Effect.scoped(
  Effect.gen(function* () {
    const profile = process.env["OPENMSP_PROFILE"] ?? "k3d-dev"
    const internalTlsCaFile =
      process.env["OPENMSP_INTERNAL_TLS_CA_FILE"] ??
      process.env["NODE_EXTRA_CA_CERTS"] ??
      ""
    if (internalTlsCaFile !== "" && !existsSync(internalTlsCaFile)) {
      return yield* Effect.fail(
        new Error(
          `OPENMSP_INTERNAL_TLS_CA_FILE / NODE_EXTRA_CA_CERTS path does not exist: ${internalTlsCaFile}`,
        ),
      )
    }

    const controlPlaneUrl =
      process.env["OPENMSP_CONTROL_PLANE_URL"] ?? "http://localhost:8080"
    const temporalAddr =
      process.env["OPENMSP_TEMPORAL_ADDR"] ?? "openmsp-temporal:7233"
    const rawPort = Number.parseInt(
      process.env["OPENMSP_WORKER_HEALTH_PORT"] ?? "8081",
      10,
    )
    const healthPort = Number.isFinite(rawPort) && rawPort >= 0 ? rawPort : 8081

    yield* acquireWorkerHealthServer(healthPort)

    yield* Console.log(
      JSON.stringify({
        level: "INFO",
        msg: "openmsp-worker-ts_started",
        profile,
        controlPlaneUrl,
        temporalAddr,
        healthPort,
        internalTlsCaConfigured: internalTlsCaFile !== "",
        registeredConnectors: DAY1_CONNECTOR_REGISTRY.map((c) => c.id),
        taskQueues: [
          "openmsp.core.triage",
          "openmsp.core.catalog",
          "openmsp.connectors.cloud",
        ],
      }),
    )

    yield* Effect.repeat(
      Console.log(
        JSON.stringify({
          level: "DEBUG",
          msg: "openmsp-worker-ts_heartbeat",
          connectorsReady: DAY1_CONNECTOR_REGISTRY.length,
        }),
      ),
      Schedule.spaced("30 seconds"),
    )
  }),
)

const isMainEntry = (): boolean => {
  const entry = process.argv[1]
  if (!entry) {
    return false
  }
  try {
    return import.meta.url === pathToFileURL(realpathSync(entry)).href
  } catch {
    return false
  }
}

if (isMainEntry()) {
  const fiber = Effect.runFork(startWorkerDaemon)
  const shutdown = () => {
    Effect.runPromise(Fiber.interrupt(fiber)).finally(() => {
      process.exit(0)
    })
  }
  process.once("SIGINT", shutdown)
  process.once("SIGTERM", shutdown)
  Effect.runPromise(Fiber.join(fiber)).catch((err) => {
    console.error(err)
    process.exit(1)
  })
}
