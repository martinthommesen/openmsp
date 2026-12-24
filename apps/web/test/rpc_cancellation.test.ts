import { Code, ConnectError } from "@connectrpc/connect"
import { RpcCallError, callRpc } from "@openmsp/rpc-contracts"
import { Effect } from "effect"
import { describe, expect, it, vi } from "vitest"
import { runWithResilientRpc } from "../src/runtime/openmsp_data"

describe("unary calls", () => {
  it("preserves the Connect status across the application boundary", async () => {
    const cause = new ConnectError("already issued", Code.AlreadyExists)
    const error = await runWithResilientRpc("Issue", async () => {
      throw cause
    }).catch((e: unknown) => e)
    expect(error).toBeInstanceOf(RpcCallError)
    expect(error).toMatchObject({
      code: Code.AlreadyExists,
      message: "already issued",
      cause,
    })
  })

  it("does not start a canceled call or apply a response that arrives after cancellation", async () => {
    const controller = new AbortController()
    const invoke = vi.fn(async () => {
      controller.abort()
      return "late"
    })
    const call = callRpc("Search", invoke, controller.signal)
    for (let i = 0; i < 2; i++) {
      expect(await Effect.runPromise(Effect.either(call))).toMatchObject({
        _tag: "Left",
        left: { code: Code.Canceled },
      })
    }
    expect(invoke).toHaveBeenCalledTimes(1)
  })

  it("classifies a deadline even when the transport reports cancellation", async () => {
    const call = callRpc(
      "Search",
      (signal) =>
        new Promise<never>((_, reject) =>
          signal.addEventListener(
            "abort",
            () => reject(new ConnectError("canceled", Code.Canceled)),
            { once: true },
          ),
        ),
      { timeoutMs: 25 },
    )
    await Promise.all(
      [call, call].map(async (sameEffect) => {
        expect(
          await Effect.runPromise(Effect.either(sameEffect)),
        ).toMatchObject({
          _tag: "Left",
          left: { code: Code.DeadlineExceeded },
        })
      }),
    )
  })
})
