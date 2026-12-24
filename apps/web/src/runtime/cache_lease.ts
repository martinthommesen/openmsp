import type { IssueBrowserCacheSessionKeyResponse } from "@openmsp/rpc-contracts"
import { computeBytesSha256Hex } from "./digest"
import { protoTimestampToMs } from "./time"

export type CacheLease = Awaited<ReturnType<typeof importCacheLease>>

// Read and erase the bytes inside the RPC callback, even if the request
// finished after a caller cancelled it.
export async function importCacheLease(
  response: IssueBrowserCacheSessionKeyResponse,
  boundTenantId: string | undefined,
  signal: AbortSignal,
) {
  const raw = new Uint8Array(response.aes256GcmKeyMaterial)
  response.aes256GcmKeyMaterial.fill(0)
  try {
    signal.throwIfAborted()
    const expires = protoTimestampToMs(response.leaseExpiresAt)
    const epoch = response.storeEpochId
    if (
      !expires ||
      !Number.isSafeInteger(expires) ||
      expires <= Date.now() ||
      !epoch ||
      raw.length !== 32
    )
      throw new Error("The server did not issue a valid browser cache lease.")
    // A wall-clock jump or a suspended tab must not extend a lease.
    const lifetime = Math.min(expires - Date.now(), 15 * 60_000)
    const end = performance.now() + lifetime
    const remaining = () =>
      Math.min(expires - Date.now(), end - performance.now())
    const scopes = new Map<string, boolean>()
    for (const scope of response.tenantScopes) {
      if (boundTenantId && scope.tenantId !== boundTenantId) continue
      if (!scope.tenantId || scopes.has(scope.tenantId))
        throw new Error("The browser cache lease has invalid tenant grants.")
      scopes.set(scope.tenantId, scope.ephemeralRamOnly)
    }
    const [key, keyId] = await Promise.all([
      crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [
        "encrypt",
        "decrypt",
      ]),
      computeBytesSha256Hex(raw),
    ])
    signal.throwIfAborted()
    if (remaining() <= 0)
      throw new Error("The browser cache lease expired during setup.")
    return { key, epoch, scopes, remaining, keyId }
  } finally {
    raw.fill(0)
  }
}

// Renewal never extends the deadline by itself. The caller replaces this
// watcher only after a fresh lease has been checked against the active session.
export function watchCacheLease(
  lease: CacheLease,
  renew: (signal: AbortSignal) => Promise<void>,
  expire: () => void,
) {
  const ctrl = new AbortController()
  const { signal } = ctrl
  const lead = Math.min(60_000, lease.remaining() / 5)
  let timer: ReturnType<typeof setTimeout>
  let pending = false
  let retryAt = 0
  function check() {
    clearTimeout(timer)
    if (signal.aborted) return
    const left = lease.remaining()
    if (left <= 0) {
      stop()
      expire()
      return
    }
    const untilRenewal = Math.max(left - lead, retryAt - Date.now())
    if (pending || untilRenewal > 0) {
      timer = setTimeout(
        check,
        Math.ceil(pending ? left : Math.min(left, untilRenewal)),
      )
      return
    }
    pending = true
    timer = setTimeout(check, Math.ceil(left))
    void renew(signal).catch(() => {
      if (signal.aborted) return
      pending = false
      retryAt = Date.now() + 5000
      check()
    })
  }
  function stop() {
    ctrl.abort()
    clearTimeout(timer)
    if (typeof window !== "undefined") {
      window.removeEventListener("pageshow", check)
      window.removeEventListener("online", check)
      document.removeEventListener("visibilitychange", check)
    }
  }
  if (typeof window !== "undefined") {
    window.addEventListener("pageshow", check)
    window.addEventListener("online", check)
    document.addEventListener("visibilitychange", check)
  }
  check()
  return stop
}
