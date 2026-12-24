import * as http from "node:http"

export const startMockK8sApiServer = async (
  handler: http.RequestListener,
): Promise<{
  readonly baseUrl: string
  readonly close: () => Promise<void>
}> => {
  const srv = http.createServer(handler)
  await new Promise<void>((resolve, reject) => {
    srv.once("error", reject)
    srv.listen(0, "127.0.0.1", () => resolve())
  })
  const addr = srv.address()
  const port = typeof addr === "object" && addr !== null ? addr.port : 0
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve) => {
        srv.close(() => resolve())
      }),
  }
}
