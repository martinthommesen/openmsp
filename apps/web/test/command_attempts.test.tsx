// @vitest-environment jsdom
import { act, StrictMode, useLayoutEffect } from "react"
import { createRoot } from "react-dom/client"
import { it, expect, vi } from "vitest"
import { useCommandAttempts } from "../src/runtime/useCommandAttempts"

;(
  globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }
).IS_REACT_ACT_ENVIRONMENT = true

it("retires prepared commands on scope changes, even after returning to the same tenant", async () => {
  let commands!: ReturnType<typeof useCommandAttempts>
  function Form({ owner }: { owner: string }) {
    const current = useCommandAttempts(owner)
    useLayoutEffect(() => {
      commands = current
    })
    return null
  }
  const root = createRoot(document.createElement("div"))
  const render = (owner: string) =>
    act(async () => {
      root.render(
        <StrictMode>
          <Form owner={owner} />
        </StrictMode>,
      )
    })
  const send = vi.fn(async () => true)
  await render("A")
  const initial = commands
  const request = { id: "ticket" }
  let pending!: Promise<unknown>
  let signal!: AbortSignal
  await act(async () => {
    pending = commands.run("save", request, (_, s) => {
      signal = s
      return new Promise((resolve) =>
        s.addEventListener("abort", () => resolve("cancelled")),
      )
    })
  })
  expect(signal.aborted).toBe(false)
  await render("B")
  expect(signal.aborted).toBe(true)
  await expect(pending).resolves.toBeUndefined()
  await render("A")
  const returned = commands
  await act(async () => {
    await initial.run("save", request, send)
    await returned.run("save", request, send)
  })
  await act(async () => {
    root.unmount()
  })
  await returned.run("save", request, send)
  expect(send).toHaveBeenCalledTimes(1)
})

it("cancels just the departing draft and keeps its request key if the reply was lost", async () => {
  let commands!: ReturnType<typeof useCommandAttempts>
  function Form({ slot }: { slot: string }) {
    const current = useCommandAttempts("owner")
    const { cancel } = current
    useLayoutEffect(() => {
      commands = current
    })
    useLayoutEffect(() => () => cancel(slot), [cancel, slot])
    return null
  }
  const root = createRoot(document.createElement("div"))
  const render = (slot: string) =>
    act(async () => {
      root.render(<Form slot={slot} />)
    })
  await render("A")
  let first!: Promise<unknown>,
    original!: string,
    signal!: AbortSignal,
    finish!: (v: string) => void
  const request = { tenantId: "A", title: "Print queue" }
  await act(async () => {
    first = commands.run("A", request, (body, s) => {
      original = body.idempotencyKey
      signal = s
      return new Promise<string>((resolve) => {
        finish = resolve
      })
    })
  })
  await render("A")
  expect(signal.aborted).toBe(false)
  await render("B")
  expect(signal.aborted).toBe(true)
  await render("A")
  expect(commands.isRetry("A", request)).toBe(true)
  let key: string | undefined
  await act(async () => {
    key = await commands.run("A", request, async (body) => body.idempotencyKey)
  })
  expect(key).toBe(original)
  finish("late")
  await expect(first).resolves.toBeUndefined()
  await act(async () => root.unmount())
})
