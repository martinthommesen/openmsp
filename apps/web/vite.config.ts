import path from "node:path"
import { fileURLToPath } from "node:url"

import stylex from "@stylexjs/unplugin/vite"
import react from "@vitejs/plugin-react"
import { defineConfig, type Plugin } from "vite"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const uiSrcDir = path.resolve(__dirname, "../../packages/ui/src")

/**
 * Emits a virtual empty CSS module so Rollup creates and links a hashed CSS
 * asset in `dist/index.html` that `@stylexjs/unplugin/vite` populates at
 * bundle time without storing any hand-written `.css` files in the repo.
 */
const virtualStylexBundleAnchor = (): Plugin => ({
  name: "openmsp-virtual-stylex-anchor",
  resolveId(id) {
    if (id === "virtual:openmsp-stylex.css") {
      return "\0openmsp-stylex.css"
    }
    return null
  },
  load(id) {
    if (id === "\0openmsp-stylex.css") {
      return "/* extracted by @stylexjs/unplugin */"
    }
    return null
  },
})

export default defineConfig({
  optimizeDeps: {
    exclude: ["@openmsp/ui"],
  },
  resolve: {
    alias: [
      {
        find: "@openmsp/ui/tokens.stylex",
        replacement: path.join(uiSrcDir, "tokens.stylex.ts"),
      },
      {
        find: "@openmsp/ui/themes.stylex",
        replacement: path.join(uiSrcDir, "themes.stylex.ts"),
      },
      {
        find: "@openmsp/ui",
        replacement: path.join(uiSrcDir, "index.ts"),
      },
    ],
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (
            id.includes("/node_modules/react/") ||
            id.includes("/node_modules/react-dom/") ||
            id.includes("/node_modules/scheduler/")
          ) {
            return "vendor-react"
          }
          if (id.includes("/node_modules/effect/")) {
            return "vendor-effect"
          }
          if (
            id.includes("/node_modules/@bufbuild/") ||
            id.includes("/node_modules/@connectrpc/") ||
            id.includes("/packages/rpc-contracts/")
          ) {
            return "vendor-rpc"
          }
          if (
            id.includes("/node_modules/@tanstack/react-router") ||
            id.includes("/node_modules/@tanstack/router-core") ||
            id.includes("/node_modules/@tanstack/history") ||
            id.includes("/node_modules/@tanstack/react-query") ||
            id.includes("/node_modules/@tanstack/query-core") ||
            id.includes("/node_modules/@tanstack/react-db") ||
            id.includes("/node_modules/@tanstack/db") ||
            id.includes("/node_modules/@tanstack/store")
          ) {
            return "vendor-tanstack"
          }
          return undefined
        },
      },
    },
  },
  plugins: [
    virtualStylexBundleAnchor(),
    stylex({
      useCSSLayers: true,
      externalPackages: ["@openmsp/ui"],
      aliases: {
        "@openmsp/ui/tokens.stylex": [path.join(uiSrcDir, "tokens.stylex.ts")],
        "@openmsp/ui/themes.stylex": [path.join(uiSrcDir, "themes.stylex.ts")],
        "@openmsp/ui/*": [path.join(uiSrcDir, "*")],
        "@openmsp/ui": [path.join(uiSrcDir, "index.ts")],
      },
    }),
    react(),
  ],
})
