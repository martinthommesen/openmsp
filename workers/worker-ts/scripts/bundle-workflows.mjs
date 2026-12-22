import { mkdir, writeFile } from "node:fs/promises"
import * as path from "node:path"
import { fileURLToPath } from "node:url"

import { bundleWorkflowCode } from "@temporalio/worker"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const pkgRoot = path.resolve(__dirname, "..")
const distTemporalDir = path.join(pkgRoot, "dist", "temporal")
const workflowsPath = path.join(distTemporalDir, "workflows.js")
const failureConverterPath = path.join(distTemporalDir, "failure_converter.js")
const bundleOutPath = path.join(distTemporalDir, "workflow-bundle.js")

const main = async () => {
  const { code } = await bundleWorkflowCode({
    workflowsPath,
    failureConverterPath,
  })
  await mkdir(distTemporalDir, { recursive: true })
  await writeFile(bundleOutPath, code, "utf8")
  console.log(
    JSON.stringify({
      level: "INFO",
      msg: "temporal_workflow_bundle_built",
      bundleOutPath,
      bytes: Buffer.byteLength(code, "utf8"),
    }),
  )
}

main().catch((err) => {
  console.error("Failed to pre-bundle Temporal V8 workflow isolate code:", err)
  process.exit(1)
})
