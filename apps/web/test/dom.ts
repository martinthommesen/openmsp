import { act } from "react"
import { expect } from "vitest"

;(
  globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }
).IS_REACT_ACT_ENVIRONMENT = true

export async function waitFor<T>(
  check: () => T | Promise<T>,
  timeoutMs = 4000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs
  let lastError: unknown = null
  while (Date.now() < deadline) {
    try {
      return await check()
    } catch (err) {
      lastError = err
      await act(async () => {
        await new Promise((r) => setTimeout(r, 10))
      })
    }
  }
  throw lastError ?? new Error("waitFor timed out")
}

export function setControlValue(
  el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement,
  value: string,
) {
  const proto =
    el instanceof HTMLSelectElement
      ? HTMLSelectElement.prototype
      : el instanceof HTMLTextAreaElement
        ? HTMLTextAreaElement.prototype
        : HTMLInputElement.prototype
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set
  if (setter) {
    setter.call(el, value)
  } else {
    el.value = value
  }
  el.dispatchEvent(new Event("input", { bubbles: true }))
  el.dispatchEvent(new Event("change", { bubbles: true }))
}

export function waitForText(
  host: HTMLElement,
  expected: string,
  timeout?: number,
) {
  return waitFor(() => expect(host.textContent).toContain(expected), timeout)
}

export function linkedDescriptions(control: HTMLElement) {
  const ids = control.getAttribute("aria-describedby")?.trim()
  if (!ids) return []
  return ids.split(/\s+/).map((id) => {
    const description = control.ownerDocument.getElementById(id)
    if (!description) throw new Error(`Missing description "${id}"`)
    return description.textContent
  })
}

export function findLabeledControl<T extends HTMLElement>(
  host: HTMLElement,
  labelText: string,
  selector: string,
): T {
  const labels = Array.from(host.querySelectorAll("label"))
  const match = labels.find((l) => l.textContent?.includes(labelText))
  if (!match) {
    throw new Error(`Label containing "${labelText}" not found`)
  }
  if (match.htmlFor) {
    const byId = document.getElementById(match.htmlFor)
    if (byId) return byId as T
  }
  const nested = match.querySelector(selector)
  if (!nested) {
    throw new Error(
      `Control "${selector}" inside label "${labelText}" not found`,
    )
  }
  return nested as T
}

export function actions(host: HTMLElement) {
  function button(name: string) {
    const b = Array.from(
      (host.querySelector("dialog[open]") ?? host).querySelectorAll("button"),
    ).find(
      (el) =>
        !el.closest("[hidden]") &&
        (el.getAttribute("aria-label") === name ||
          el.textContent?.trim() === name),
    )
    expect(b, name).toBeDefined()
    return b!
  }
  const press = async (name: string) => {
    const b = await waitFor(() => {
      const b = button(name)
      expect(b.disabled).toBe(false)
      return b
    })
    await act(async () => b.click())
  }
  return { button, press }
}
