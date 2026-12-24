// One activity invocation per process for TestPostgresWorkerLostAfterSync.
// Read the isolated test tokens from stdin so they never enter argv.
import { readFileSync } from "node:fs"
import { Layer } from "effect"
import { createOpenMspTemporalActivities } from "../dist/temporal/activities.js"
import { makeWebRpcLayer } from "@openmsp/rpc-contracts"
import { makeScopedMemorySecretVaultLayer } from "@openmsp/connector-sdk"
const { url, jwt, request } = JSON.parse(readFileSync(0, "utf8"))
const activity = createOpenMspTemporalActivities({
  controlPlaneUrl: url,
  getBearerToken: () => jwt,
  allowLoopbackForLocalTest: true,
  runtimeLayer: Layer.mergeAll(
    makeWebRpcLayer({
      baseUrl: url,
      getHeaders: () => ({ Authorization: "Bearer " + jwt }),
    }),
    makeScopedMemorySecretVaultLayer({
      [request.secretRefUri]: { token: "fixture" },
    }),
  ),
})
try {
  const out = await activity.submitProviderRemediationActivity(request)
  console.log(
    JSON.stringify({
      outcome: out.outcome,
      operationId: out.operationId,
      targetRevision: out.targetRevision,
    }),
  )
} catch (e) {
  console.error(e?.message?.slice(0, 350))
  process.exitCode = 1
}
