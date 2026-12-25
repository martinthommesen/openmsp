import { commandPayload } from "./json_compare"
import { Code } from "@connectrpc/connect"
import { RpcCallError, newUuidV7 } from "@openmsp/rpc-contracts"
import { useLayoutEffect, useReducer, useRef } from "react"

type Attempt = {
  readonly payload: string
  readonly key: string
  controller?: AbortController | undefined
}

// Keep an unresolved operation with its draft, outside the shared Query cache.
// A lost reply can be retried with the same key until the draft changes.
export function useCommandAttempts(owner: string) {
  const attempts = useRef(new Map<string, Attempt>())
  const [, update] = useReducer((n: number) => n + 1, 0)
  useLayoutEffect(() => {
    const slots = attempts.current
    return () => {
      for (const attempt of slots.values()) attempt.controller?.abort()
      slots.clear()
    }
  }, [owner])

  function pending(slot: string) {
    return !!attempts.current.get(slot)?.controller
  }

  async function run<Request extends object, Result>(
    slot: string,
    request: Request,
    send: (
      command: Request & { idempotencyKey: string },
      signal: AbortSignal,
    ) => Promise<Result>,
  ): Promise<Result | undefined> {
    const previous = attempts.current.get(slot)
    if (previous?.controller) return
    const payload = commandPayload(request)
    const controller = new AbortController()
    const attempt: Attempt = {
      payload,
      key: previous?.payload === payload ? previous.key : newUuidV7(),
      controller,
    }
    attempts.current.set(slot, attempt)
    update()
    try {
      const result = await send(
        { ...request, idempotencyKey: attempt.key },
        controller.signal,
      )
      if (controller.signal.aborted) return
      attempts.current.delete(slot)
      return result
    } catch (err) {
      if (controller.signal.aborted) return
      // A rejected command cannot have committed. Only an uncertain result
      // should let a retry bypass freshness checks on the original draft.
      if (
        err instanceof RpcCallError &&
        [
          Code.Aborted,
          Code.NotFound,
          Code.InvalidArgument,
          Code.OutOfRange,
          Code.FailedPrecondition,
          Code.AlreadyExists,
          Code.PermissionDenied,
          Code.Unauthenticated,
          Code.Unimplemented,
        ].includes(err.code)
      )
        attempts.current.delete(slot)
      throw err
    } finally {
      if (!controller.signal.aborted) {
        attempt.controller = undefined
        update()
      }
    }
  }

  function cancel(slot: string) {
    const attempt = attempts.current.get(slot)
    if (!attempt?.controller) return
    attempt.controller.abort()
    attempt.controller = undefined
    update()
  }

  function isRetry(slot: string, request: object) {
    const attempt = attempts.current.get(slot)
    return (
      !!attempt &&
      !attempt.controller &&
      attempt.payload === commandPayload(request)
    )
  }

  return { pending, run, cancel, isRetry }
}
