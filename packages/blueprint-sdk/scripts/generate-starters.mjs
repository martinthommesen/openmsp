import { writeFileSync } from "node:fs"
import { starterBlueprints } from "../dist/index.js"

writeFileSync(
  new URL("../../../internal/blueprint/starters.json", import.meta.url),
  JSON.stringify({ blueprints: starterBlueprints() }, null, 2) + "\n",
)
