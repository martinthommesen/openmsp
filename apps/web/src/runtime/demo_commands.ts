import { Code, ConnectError } from "@connectrpc/connect"
import { commandPayload } from "./json_compare"
import type { ActivePersona } from "./openmsp_data"

interface Request {
  readonly $typeName: string
  readonly idempotencyKey: string
  readonly tenantId?: string
  readonly ownerTenantId?: string
  readonly sourceTenantId?: string
}

// Call only after checking the current persona and tenant, including replays.
export function createDemoCommand(persona: () => ActivePersona) {
  const receipts = new Map<string, { payload: string; response: unknown }>()
  return function command<T>(req: Request, apply: () => T): T {
    if (!req.idempotencyKey.trim())
      throw new ConnectError(
        "An idempotency key is required",
        Code.InvalidArgument,
      )
    const key = JSON.stringify([
      req.$typeName,
      req.tenantId ?? req.ownerTenantId ?? req.sourceTenantId,
      persona().actorId,
      req.idempotencyKey.trim(),
    ])
    const payload = commandPayload(req)
    const saved = receipts.get(key)
    if (saved) {
      if (saved.payload !== payload)
        throw new ConnectError(
          "Request key reused with different data",
          Code.AlreadyExists,
        )
      return saved.response as T
    }
    const response = apply()
    if (receipts.size >= 512) receipts.delete(receipts.keys().next().value!)
    receipts.set(key, { payload, response })
    return response
  }
}

export type DemoCommand = ReturnType<typeof createDemoCommand>
