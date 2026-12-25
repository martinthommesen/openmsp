import { commandPayload } from "./json_compare"
import { Code } from "@connectrpc/connect"
import { RpcCallError, newUuidV7 } from "@openmsp/rpc-contracts"
import {
  useCallback,
  useLayoutEffect,
  useMemo,
  useReducer,
  useRef,
} from "react"

type Attempt = {
  readonly payload: string
  readonly key: string
  controller?: AbortController | undefined
}

// Keep an unresolved operation with its draft, outside the shared Query cache.
// A lost reply can be retried with the same key until the draft changes.
export function useCommandAttempts(owner: string) {
  // A draft can finish async validation after its owner changed. Give each
  // committed scope its own identity, including after switching A to B to A.
  const attempts = useMemo(() => new Map<string, Attempt>(), [owner])
  const active = useRef<typeof attempts | null>(null)
  const [, update] = useReducer((n: number) => n + 1, 0)
  useLayoutEffect(() => {
    active.current = attempts
    return () => {
      active.current = null
      for (const attempt of attempts.values()) attempt.controller?.abort()
      attempts.clear()
    }
  }, [attempts])

  function pending(slot: string) {
    return !!attempts.get(slot)?.controller
  }

  async function run<Request extends object, Result>(
    slot: string,
    request: Request,
    send: (
      command: Request & { idempotencyKey: string },
      signal: AbortSignal,
    ) => Promise<Result>,
  ): Promise<Result | undefined> {
    if (active.current !== attempts) return
    const previous = attempts.get(slot)
    if (previous?.controller) return
    const payload = commandPayload(request)
    const controller = new AbortController()
    const attempt: Attempt = {
      payload,
      key: previous?.payload === payload ? previous.key : newUuidV7(),
      controller,
    }
    attempts.set(slot, attempt)
    update()
    try {
      const result = await send(
        { ...request, idempotencyKey: attempt.key },
        controller.signal,
      )
      if (controller.signal.aborted) return
      attempts.delete(slot)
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
        attempts.delete(slot)
      throw err
    } finally {
      if (!controller.signal.aborted) {
        attempt.controller = undefined
        update()
      }
    }
  }

  const cancel = useCallback(
    (slot: string) => {
      const attempt = attempts.get(slot)
      if (!attempt?.controller) return
      attempt.controller.abort()
      attempt.controller = undefined
      update()
    },
    [attempts],
  )

  function isRetry(slot: string, request: object) {
    const attempt = attempts.get(slot)
    return (
      !!attempt &&
      !attempt.controller &&
      attempt.payload === commandPayload(request)
    )
  }

  return { pending, run, cancel, isRetry }
}
