import "virtual:openmsp-stylex.css"

import { DbProvider } from "@tanstack/react-db"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { RouterProvider } from "@tanstack/react-router"
import React from "react"
import { createRoot } from "react-dom/client"

import { appRouter } from "./router"
import { openMspDbClient } from "./runtime/openmsp_data"

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      retry: false,
    },
  },
})

const rootEl = document.getElementById("root")
if (rootEl) {
  createRoot(rootEl).render(
    <React.StrictMode>
      <QueryClientProvider client={queryClient}>
        <DbProvider client={openMspDbClient}>
          <RouterProvider router={appRouter} />
        </DbProvider>
      </QueryClientProvider>
    </React.StrictMode>,
  )
}
