// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest"

import {
  applyOidcCallbackSession,
  beginOidcPkceAuthorizeFlow,
  bootstrapSyncEngine,
  completeOidcPkceCallback,
  getActivePersona,
  getOidcRamSession,
  getSessionState,
  logoutAndShredBrowserSession,
  PERSONA_PRESETS,
  purgeAllSessionStateOnUnauthorizedOrLogout,
  refreshOidcRamSessionSilently,
  setControlPlaneAuthConfig,
  switchActivePersonaAndPurgeCaches,
} from "../src/runtime/openmsp_data"
import { roleFromClaims } from "../src/runtime/persona"

const issuer = "https://login.example.test"
const endpoint = issuer + "/token"
const config = {
  profile: "production-ha",
  oidc_issuer: issuer,
  oidc_client_id: "browser",
  oidc_audience: "api",
  dev_token_endpoint_enabled: false,
  client_portal_enabled: true,
  operator_console_enabled: true,
}

async function authorize() {
  setControlPlaneAuthConfig(config)
  const flow = await beginOidcPkceAuthorizeFlow({
    redirectUri: "https://app.example.test/auth/callback",
    fetchImpl: async () =>
      Response.json({
        issuer,
        token_endpoint: endpoint,
        authorization_endpoint: issuer + "/authorize",
      }),
  })
  return { code: "one-use", state: flow.state }
}

const claims = {
  sub: "provider-subject",
  role: "msp_lead",
  tenant_id: "tenant-a",
}
function token(payload: object) {
  return (
    "test." + btoa(JSON.stringify(payload)).replaceAll("=", "") + ".fixture"
  )
}
function grant(change: Partial<typeof claims> = {}) {
  return Response.json({
    access_token: token({ ...claims, ...change }),
    expires_in: 600,
    refresh_token: "fixture-token",
    id_token: token({
      sub: claims.sub,
      name: "Test Operator",
      role: "client_requester",
      tenant_id: "other",
    }),
  })
}
async function signIn() {
  return completeOidcPkceCallback({
    ...(await authorize()),
    fetchImpl: async () => grant(),
  })
}

afterEach(async () => {
  vi.unstubAllGlobals()
  await purgeAllSessionStateOnUnauthorizedOrLogout()
})

it("resolves roles in control-plane priority order", () => {
  expect(
    roleFromClaims({ role: "client_requester", roles: ["msp_lead"] }),
  ).toBe("client_requester")
  expect(roleFromClaims({ role: "unknown", roles: ["msp_lead"] })).toBe(
    "client_requester",
  )
  expect(roleFromClaims({ roles: ["msp_operator", "msp_lead"] })).toBe(
    "msp_lead",
  )
  expect(roleFromClaims({ roles: ["client_approver", "provider_admin"] })).toBe(
    "client_approver",
  )
  expect(
    roleFromClaims({
      "urn:zitadel:iam:org:project:roles": { platform_admin: {} },
    }),
  ).toBe("msp_lead")
})

it("keeps the server's unbound actor through refresh and clears local access when shared sign-out fails", async () => {
  const { session } = await signIn()
  expect(session).toMatchObject({
    role: "msp_lead",
    boundTenantId: "tenant-a",
    displayName: "Test Operator",
  })
  vi.stubGlobal("fetch", async () =>
    Response.json({
      ...config,
      authenticated_subject_id: "internal-id",
      authenticated_role: "compliance_auditor",
    }),
  )
  const actor = await applyOidcCallbackSession(session)
  expect(actor).toMatchObject({
    role: "compliance_auditor",
    actorId: "internal-id",
    boundTenantId: undefined,
  })
  expect(
    await refreshOidcRamSessionSilently({
      tokenEndpoint: endpoint,
      fetchImpl: async () => grant(),
    }),
  ).toBeTruthy()
  expect(getActivePersona()).toEqual(actor)
  const logout = vi.fn(async () => new Response(null, { status: 503 }))
  await logoutAndShredBrowserSession(logout)
  expect(logout).toHaveBeenCalledOnce()
  expect(getOidcRamSession()).toBeNull()
  expect(getSessionState()).toMatchObject({
    status: "SIGNED_OUT",
    vault: null,
    errorMessage: expect.stringContaining("Close any other OpenMSP tabs"),
  })
})

it.each([
  { sub: "new-subject" },
  { role: "msp_operator" },
  { tenant_id: "tenant-b" },
])("expires the projection when refresh changes %o", async (change) => {
  await signIn()
  expect(
    await refreshOidcRamSessionSilently({
      tokenEndpoint: endpoint,
      fetchImpl: async () => grant(change),
    }),
  ).toBeNull()
  expect(getOidcRamSession()).toBeNull()
  expect(getSessionState().status).toBe("EXPIRED")
})

it("discards a callback completed after another tab signed out", async () => {
  const request = await authorize()
  const late = completeOidcPkceCallback({
    ...request,
    fetchImpl: async () => {
      await expect(
        completeOidcPkceCallback({ ...request, code: "different" }),
      ).rejects.toThrow(/already using/)
      await purgeAllSessionStateOnUnauthorizedOrLogout()
      return grant()
    },
  })
  await expect(late).rejects.toThrow(/no longer active/)
  expect(getOidcRamSession()).toBeNull()
  expect(getSessionState().status).toBe("SIGNED_OUT")
})

it("does not let an earlier bootstrap overwrite a later developer session", async () => {
  const next = PERSONA_PRESETS[1]!
  const configRequest = vi
    .fn()
    .mockImplementationOnce(async () => {
      await expect(switchActivePersonaAndPurgeCaches(next)).rejects.toThrow(
        /503/,
      )
      return Response.json({
        ...config,
        authenticated_subject_id: "older-actor",
        authenticated_role: "msp_lead",
      })
    })
    .mockResolvedValueOnce(
      Response.json({ ...config, dev_token_endpoint_enabled: true }),
    )
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
  vi.stubGlobal("fetch", configRequest)
  await expect(bootstrapSyncEngine({ force: true })).rejects.toMatchObject({
    name: "AbortError",
  })
  expect(getSessionState()).toMatchObject({
    persona: next,
    status: "ERROR",
    devAuthEnabled: true,
  })
  expect(configRequest).toHaveBeenCalledTimes(3)
})

it("closes a read-only tab when a short session has no refresh token", async () => {
  const request = await authorize()
  vi.useFakeTimers()
  try {
    const { session } = await completeOidcPkceCallback({
      ...request,
      fetchImpl: async () =>
        Response.json({
          access_token: token({
            ...claims,
            exp: Math.floor(Date.now() / 1000) + 600,
          }),
          expires_in: 2,
        }),
    })
    expect(session.expiresAtMs - Date.now()).toEqual(2000)
    await vi.advanceTimersByTimeAsync(2000)
    expect(getOidcRamSession()).toBeNull()
    expect(getSessionState().status).toBe("EXPIRED")
  } finally {
    vi.useRealTimers()
  }
})

it("detects disabled session storage before leaving the workspace", async () => {
  vi.stubGlobal("sessionStorage", undefined)
  await expect(authorize()).rejects.toThrow(/Allow site data/)
  await purgeAllSessionStateOnUnauthorizedOrLogout()
  expect(getSessionState().status).toBe("SIGNED_OUT")
})

it("clears local access before the server acknowledges logout, even with blocked storage", async () => {
  const { session } = await signIn()
  const previous = Object.getOwnPropertyDescriptor(globalThis, "localStorage")!
  let resolve!: (r: Response) => void
  const pending = new Promise<Response>((ok) => {
    resolve = ok
  })
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    get() {
      throw new DOMException("Disabled", "SecurityError")
    },
  })
  try {
    const signOut = logoutAndShredBrowserSession(async (_, request) => {
      expect((request?.headers as Record<string, string>).Authorization).toBe(
        "Bearer " + session.accessToken,
      )
      return pending
    })
    expect(getOidcRamSession()).toBeNull()
    expect(getSessionState().status).toBe("SIGNING_OUT")
    resolve(Response.json({ revoked: true }))
    await signOut
    expect(getSessionState()).toMatchObject({
      status: "SIGNED_OUT",
      errorMessage: null,
      vault: null,
    })
  } finally {
    Object.defineProperty(globalThis, "localStorage", previous)
  }
})

it("does not close a new session when an earlier sign-out response arrives", async () => {
  await signIn()
  const logout = logoutAndShredBrowserSession(async () => {
    await purgeAllSessionStateOnUnauthorizedOrLogout()
    await signIn()
    return new Response(null, { status: 503 })
  })
  await logout
  expect(getOidcRamSession()).not.toBeNull()
  expect(getSessionState().errorMessage).toBeNull()
})
