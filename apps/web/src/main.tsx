import "virtual:openmsp-stylex.css"

import { DbProvider } from "@tanstack/react-db"
import { QueryClientProvider } from "@tanstack/react-query"
import { RouterProvider } from "@tanstack/react-router"
import React from "react"
import { createRoot } from "react-dom/client"

import { appRouter } from "./router"
import { createWorkspaceClients } from "./runtime/workspaceClients"

const rootEl = document.getElementById("root")
if (rootEl) {
  const { queryClient, dbClient } = createWorkspaceClients()
  createRoot(rootEl).render(
    <React.StrictMode>
      <QueryClientProvider client={queryClient}>
        <DbProvider client={dbClient}>
          <RouterProvider router={appRouter} />
        </DbProvider>
      </QueryClientProvider>
    </React.StrictMode>,
  )
}
