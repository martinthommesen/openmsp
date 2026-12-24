import { Data, Effect } from "effect"

export type OidcPersonaRole =
  | "msp_operator"
  | "compliance_auditor"
  | "client_admin"
  | "client_it_staff"
  | "client_approver"
  | "client_requester"

export interface ControlPlaneAuthConfig {
  readonly profile: string
  readonly oidc_issuer: string
  readonly oidc_audience: string
  readonly oidc_client_id: string
  readonly dev_token_endpoint_enabled: boolean
  readonly operator_console_enabled: boolean
  readonly client_portal_enabled: boolean
  readonly authenticated_subject_id?: string
  readonly authenticated_role?: string
  readonly authenticated_tenant_id?: string
}

export const decodeControlPlaneAuthConfig = (
  raw: unknown,
): ControlPlaneAuthConfig => {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("Invalid /auth/config payload: expected JSON object")
  }
  const obj = raw as Record<string, unknown>
  const optStr = (key: string): string | undefined => {
    const val = obj[key]
    if (val === undefined) return undefined
    if (typeof val !== "string") {
      throw new Error(`Invalid /auth/config field "${key}": expected string`)
    }
    return val
  }
  const strWithDefault = (key: string, fallback: string): string => {
    const val = obj[key]
    if (val === undefined) return fallback
    if (typeof val !== "string") {
      throw new Error(`Invalid /auth/config field "${key}": expected string`)
    }
    return val
  }
  const boolWithDefault = (key: string, fallback: boolean): boolean => {
    const val = obj[key]
    if (val === undefined) return fallback
    if (typeof val !== "boolean") {
      throw new Error(`Invalid /auth/config field "${key}": expected boolean`)
    }
    return val
  }
  return {
    profile: strWithDefault("profile", "k3d-dev"),
    oidc_issuer: strWithDefault("oidc_issuer", ""),
    oidc_audience: strWithDefault("oidc_audience", ""),
    oidc_client_id: strWithDefault("oidc_client_id", ""),
    dev_token_endpoint_enabled: boolWithDefault(
      "dev_token_endpoint_enabled",
      false,
    ),
    operator_console_enabled: boolWithDefault("operator_console_enabled", true),
    client_portal_enabled: boolWithDefault("client_portal_enabled", true),
    ...(optStr("authenticated_subject_id") !== undefined
      ? { authenticated_subject_id: optStr("authenticated_subject_id") }
      : {}),
    ...(optStr("authenticated_role") !== undefined
      ? { authenticated_role: optStr("authenticated_role") }
      : {}),
    ...(optStr("authenticated_tenant_id") !== undefined
      ? { authenticated_tenant_id: optStr("authenticated_tenant_id") }
      : {}),
  }
}

export interface OidcDiscoveryMetadata {
  readonly issuer: string
  readonly authorization_endpoint: string
  readonly token_endpoint: string
  readonly end_session_endpoint?: string
  readonly jwks_uri?: string
}

export const decodeOidcDiscoveryMetadata = (
  raw: unknown,
): OidcDiscoveryMetadata => {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("Invalid OIDC discovery metadata: expected JSON object")
  }
  const obj = raw as Record<string, unknown>
  const reqStr = (key: string): string => {
    const val = obj[key]
    if (typeof val !== "string" || val.trim() === "") {
      throw new Error(`Missing required OIDC discovery field "${key}"`)
    }
    return val
  }
  const optStr = (key: string): string | undefined => {
    const val = obj[key]
    if (val === undefined) return undefined
    if (typeof val !== "string") {
      throw new Error(`Invalid OIDC discovery field "${key}": expected string`)
    }
    return val
  }
  return {
    issuer: reqStr("issuer"),
    authorization_endpoint: reqStr("authorization_endpoint"),
    token_endpoint: reqStr("token_endpoint"),
    ...(optStr("end_session_endpoint") !== undefined
      ? { end_session_endpoint: optStr("end_session_endpoint") }
      : {}),
    ...(optStr("jwks_uri") !== undefined
      ? { jwks_uri: optStr("jwks_uri") }
      : {}),
  }
}

export interface OidcRamTokenSet {
  readonly accessToken: string
  readonly refreshToken?: string
  readonly idToken?: string
  readonly expiresAtMs: number
  readonly subjectId: string
  readonly displayName: string
  readonly role: OidcPersonaRole
  readonly boundTenantId?: string
}

export interface PkceHandshakeRecord {
  readonly state: string
  readonly codeVerifier: string
  readonly redirectUri: string
  readonly returnToPath: string
  readonly issuer: string
  readonly clientId: string
  readonly tokenEndpoint: string
  readonly createdAtMs: number
}

export class OidcPkceError extends Data.TaggedError("OidcPkceError")<{
  readonly reason:
    | "DISCOVERY_FAILED"
    | "INVALID_STATE"
    | "EXPIRED_STATE"
    | "TOKEN_EXCHANGE_FAILED"
    | "REFRESH_FAILED"
  readonly message: string
}> {}

const PKCE_SESSION_PREFIX = "openmsp:pkce:"
const PKCE_MAX_AGE_MS = 5 * 60 * 1000
const TRANSIENT_REFRESH_RETRY_MS = 10_000

// Strictly JS heap RAM only: NEVER written to localStorage, sessionStorage, or IndexedDB.
let activeRamOidcSession: OidcRamTokenSet | null = null
let activeAuthConfig: ControlPlaneAuthConfig = {
  profile: "k3d-dev",
  oidc_issuer: "",
  oidc_audience: "",
  oidc_client_id: "",
  dev_token_endpoint_enabled: true,
  operator_console_enabled: true,
  client_portal_enabled: true,
}
export type OidcSessionPurgeReason = "expired" | "signed_out" | "unauthorized"

let silentRenewalTimer: ReturnType<typeof setTimeout> | null = null
let onSessionPurgeHook:
  | ((reason?: OidcSessionPurgeReason) => Promise<void> | void)
  | null = null
let onSessionUpdatedHook: ((session: OidcRamTokenSet) => void) | null = null

// Single-flight refresh & callback concurrency fences
let sessionGeneration = 0
let inFlightRefreshPromise: Promise<OidcRamTokenSet | null> | null = null
let inFlightRefreshAbort: AbortController | null = null
const inFlightCallbacksByState = new Map<
  string,
  {
    readonly code: string
    readonly promise: Promise<{
      readonly session: OidcRamTokenSet
      readonly returnToPath: string
    }>
  }
>()

export const registerOidcSessionPurgeHook = (
  hook: ((reason?: OidcSessionPurgeReason) => Promise<void> | void) | null,
) => {
  onSessionPurgeHook = hook
}

export const registerOidcSessionUpdatedHook = (
  hook: ((session: OidcRamTokenSet) => void) | null,
) => {
  onSessionUpdatedHook = hook
}

export const getControlPlaneAuthConfig = (): ControlPlaneAuthConfig =>
  activeAuthConfig

export const setControlPlaneAuthConfig = (cfg: ControlPlaneAuthConfig) => {
  activeAuthConfig = cfg
}

export const getOidcRamSession = (): OidcRamTokenSet | null =>
  activeRamOidcSession

/**
 * Validates and normalizes a post-login internal return path so open-redirect vectors
 * (`//evil.example`, `/\evil.example`, scheme URLs, control chars, or `/auth/callback` loops)
 * always fall back to a safe relative application route.
 */
export const sanitizeInternalReturnPath = (
  raw: string | undefined | null,
  fallback = "/triage",
): string => {
  if (typeof raw !== "string") {
    return fallback
  }
  const trimmed = raw.trim()
  if (
    trimmed === "" ||
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("/\\") ||
    /[\u0000-\u001F\u007F]/.test(trimmed)
  ) {
    return fallback
  }
  try {
    const parsed = new URL(trimmed, "https://openmsp.internal")
    if (
      parsed.origin !== "https://openmsp.internal" ||
      parsed.pathname.startsWith("//") ||
      parsed.pathname === "/auth/callback" ||
      parsed.pathname.startsWith("/auth/callback/")
    ) {
      return fallback
    }
    return `${parsed.pathname}${parsed.search}${parsed.hash}`
  } catch {
    return fallback
  }
}

const isLocalDevHostname = (hostname: string): boolean => {
  const lower = hostname.toLowerCase()
  return (
    lower === "localhost" ||
    lower === "127.0.0.1" ||
    lower === "[::1]" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".svc.cluster.local")
  )
}

export const validateOidcEndpointUrl = (
  rawUrl: string,
  label: string,
): string => {
  const trimmed = rawUrl.trim()
  if (trimmed === "") {
    throw new Error(`Missing OIDC ${label} URL`)
  }
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    throw new Error(`Malformed OIDC ${label} URL`)
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error(`OIDC ${label} URL must not embed credentials`)
  }
  if (parsed.protocol === "https:") {
    return trimmed
  }
  if (parsed.protocol === "http:" && isLocalDevHostname(parsed.hostname)) {
    return trimmed
  }
  throw new Error(
    `OIDC ${label} URL must use https: (got ${parsed.protocol})`,
  )
}

const toBase64Url = (bytes: Uint8Array): string => {
  let bin = ""
  for (let i = 0; i < bytes.byteLength; i++) {
    bin += String.fromCharCode(bytes[i]!)
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

const decodeBase64UrlUtf8 = (b64Url: string): string => {
  const padded = b64Url
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(b64Url.length / 4) * 4, "=")
  const bin = atob(padded)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i)
  }
  return new TextDecoder().decode(bytes)
}

/**
 * Generates an RFC 7636 cryptographically random `code_verifier` (43..128 base64url chars).
 */
export const generatePkceCodeVerifier = (byteLength = 32): string => {
  const clamped = Math.max(32, Math.min(96, byteLength))
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(clamped))
  return toBase64Url(bytes)
}

/**
 * Computes RFC 7636 `S256` `code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`.
 */
export const computePkceS256Challenge = async (
  codeVerifier: string,
): Promise<string> => {
  const ascii = new TextEncoder().encode(codeVerifier)
  const digest = await globalThis.crypto.subtle.digest("SHA-256", ascii)
  return toBase64Url(new Uint8Array(digest))
}

export const normalizePersonaRoleString = (raw: string): OidcPersonaRole => {
  const r = raw.trim().toLowerCase()
  if (
    r === "msp_lead" ||
    r === "msp_operator" ||
    r === "msp_sre" ||
    r === "provider_admin"
  ) {
    return "msp_operator"
  }
  if (r === "compliance_auditor") {
    return "compliance_auditor"
  }
  if (r === "client_admin") {
    return "client_admin"
  }
  if (r === "client_it_staff" || r === "client_operator") {
    return "client_it_staff"
  }
  if (r === "client_approver" || r === "client_lockbox_approver") {
    return "client_approver"
  }
  return "client_requester"
}

const normalizeRoleFromClaims = (
  claims: Record<string, unknown>,
): OidcPersonaRole => {
  const directRole =
    typeof claims["role"] === "string" ? claims["role"].toLowerCase() : ""
  const rolesArr = Array.isArray(claims["roles"])
    ? claims["roles"].map(String)
    : []
  const zitadelRolesObj =
    typeof claims["urn:zitadel:iam:org:project:roles"] === "object" &&
    claims["urn:zitadel:iam:org:project:roles"] !== null
      ? Object.keys(
          claims["urn:zitadel:iam:org:project:roles"] as Record<string, unknown>,
        )
      : []
  const candidates = [
    directRole,
    ...rolesArr.map((r) => r.toLowerCase()),
    ...zitadelRolesObj.map((r) => r.toLowerCase()),
  ].filter(Boolean)

  for (const priority of [
    "msp_operator",
    "compliance_auditor",
    "client_admin",
    "client_it_staff",
    "client_approver",
  ] as const) {
    if (candidates.some((c) => normalizePersonaRoleString(c) === priority)) {
      return priority
    }
  }
  return "client_requester"
}

export const extractPersonaClaimsFromJwt = (
  jwt: string,
): {
  readonly subjectId: string
  readonly displayName: string
  readonly role: OidcPersonaRole
  readonly boundTenantId?: string
  readonly expSeconds?: number
  readonly parsedOk: boolean
} => {
  const parts = jwt.split(".")
  if (parts.length < 2 || !parts[1]) {
    // Fail closed to least-privileged client_requester when token is opaque or unparseable
    return {
      subjectId: "oidc-subject",
      displayName: "Authenticated Requester",
      role: "client_requester",
      parsedOk: false,
    }
  }
  try {
    const claims = JSON.parse(decodeBase64UrlUtf8(parts[1])) as Record<
      string,
      unknown
    >
    const subjectId =
      typeof claims["sub"] === "string" && claims["sub"].trim() !== ""
        ? claims["sub"].trim()
        : "oidc-subject"
    const displayName =
      (typeof claims["name"] === "string" && claims["name"].trim()) ||
      (typeof claims["preferred_username"] === "string" &&
        claims["preferred_username"].trim()) ||
      (typeof claims["email"] === "string" && claims["email"].trim()) ||
      subjectId
    const boundTenantId =
      typeof claims["tenant_id"] === "string" &&
      claims["tenant_id"].trim() !== ""
        ? claims["tenant_id"].trim()
        : undefined
    const expSeconds =
      typeof claims["exp"] === "number" ? claims["exp"] : undefined
    return {
      subjectId,
      displayName,
      role: normalizeRoleFromClaims(claims),
      boundTenantId,
      expSeconds,
      parsedOk: true,
    }
  } catch {
    return {
      subjectId: "oidc-subject",
      displayName: "Authenticated Requester",
      role: "client_requester",
      parsedOk: false,
    }
  }
}

export const discoverOidcProviderEffect = (
  issuerUrl: string,
  fetchImpl: typeof fetch = globalThis.fetch,
): Effect.Effect<OidcDiscoveryMetadata, OidcPkceError> =>
  Effect.tryPromise({
    try: async () => {
      const validatedIssuer = validateOidcEndpointUrl(issuerUrl, "issuer")
      const base = validatedIssuer.replace(/\/+$/, "")
      const res = await fetchImpl(`${base}/.well-known/openid-configuration`, {
        method: "GET",
        headers: { Accept: "application/json" },
      })
      if (!res.ok) {
        throw new Error(`OIDC discovery HTTP ${res.status}`)
      }
      const raw: unknown = await res.json()
      const decoded = decodeOidcDiscoveryMetadata(raw)
      if (decoded.issuer.trim().replace(/\/+$/, "") !== base) {
        throw new Error(
          `OIDC discovery issuer mismatch: expected ${base}, got ${decoded.issuer}`,
        )
      }
      validateOidcEndpointUrl(
        decoded.authorization_endpoint,
        "authorization_endpoint",
      )
      validateOidcEndpointUrl(decoded.token_endpoint, "token_endpoint")
      if (decoded.end_session_endpoint) {
        validateOidcEndpointUrl(
          decoded.end_session_endpoint,
          "end_session_endpoint",
        )
      }
      return decoded
    },
    catch: (err) =>
      new OidcPkceError({
        reason: "DISCOVERY_FAILED",
        message:
          err instanceof Error ? err.message : "OIDC provider discovery failed",
      }),
  })

const writeEphemeralPkceHandshake = (record: PkceHandshakeRecord) => {
  if (typeof globalThis.sessionStorage === "undefined") return
  try {
    globalThis.sessionStorage.setItem(
      `${PKCE_SESSION_PREFIX}${record.state}`,
      JSON.stringify(record),
    )
  } catch {
    // Storage restricted
  }
}

const consumeSingleUsePkceHandshake = (
  state: string,
): Effect.Effect<PkceHandshakeRecord, OidcPkceError> =>
  Effect.sync(() => {
    if (!state || state.trim() === "") {
      throw new OidcPkceError({
        reason: "INVALID_STATE",
        message: "Missing OIDC state parameter in callback",
      })
    }
    if (typeof globalThis.sessionStorage === "undefined") {
      throw new OidcPkceError({
        reason: "INVALID_STATE",
        message: "Session storage unavailable for PKCE state verification",
      })
    }
    const key = `${PKCE_SESSION_PREFIX}${state}`
    const raw = globalThis.sessionStorage.getItem(key)
    // Strictly single-use: delete immediately before inspecting or exchanging!
    globalThis.sessionStorage.removeItem(key)
    if (!raw) {
      throw new OidcPkceError({
        reason: "INVALID_STATE",
        message: "Unknown or already-consumed OIDC PKCE state parameter",
      })
    }
    const parsed = JSON.parse(raw) as PkceHandshakeRecord
    if (
      !parsed ||
      parsed.state !== state ||
      !parsed.codeVerifier ||
      !parsed.tokenEndpoint
    ) {
      throw new OidcPkceError({
        reason: "INVALID_STATE",
        message: "Corrupted OIDC PKCE handshake state",
      })
    }
    validateOidcEndpointUrl(parsed.tokenEndpoint, "token_endpoint")
    if (Date.now() - parsed.createdAtMs > PKCE_MAX_AGE_MS) {
      throw new OidcPkceError({
        reason: "EXPIRED_STATE",
        message: "OIDC PKCE login handshake expired after 5 minutes",
      })
    }
    return parsed
  }).pipe(
    Effect.catchAllDefect((defect) =>
      defect instanceof OidcPkceError
        ? Effect.fail(defect)
        : Effect.fail(
            new OidcPkceError({
              reason: "INVALID_STATE",
              message:
                defect instanceof Error
                  ? defect.message
                  : "Invalid OIDC PKCE callback state",
            }),
          ),
    ),
  )

const clearSilentRenewalTimer = () => {
  if (silentRenewalTimer !== null) {
    clearTimeout(silentRenewalTimer)
    silentRenewalTimer = null
  }
}

const scheduleSilentRenewal = (
  tokenEndpoint: string,
  clientId: string,
  fetchImpl: typeof fetch,
  overrideDelayMs?: number,
) => {
  clearSilentRenewalTimer()
  if (!activeRamOidcSession?.refreshToken) {
    return
  }
  const delayMs =
    overrideDelayMs ??
    Math.max(5_000, activeRamOidcSession.expiresAtMs - Date.now() - 45_000)
  silentRenewalTimer = setTimeout(() => {
    void refreshOidcRamSessionSilently({
      tokenEndpoint,
      clientId,
      fetchImpl,
    })
  }, delayMs)
}

/**
 * Initiates an OIDC Authorization Code + PKCE (`S256`) login flow.
 * Stores ONLY `{ state, codeVerifier, redirectUri, returnToPath }` transiently in
 * `sessionStorage` (`openmsp:pkce:<state>`) and returns the full authorization URL.
 */
export const beginOidcPkceAuthorizeFlow = async (params: {
  readonly issuerUrl?: string
  readonly clientId?: string
  readonly audience?: string
  readonly redirectUri: string
  readonly returnToPath?: string
  readonly promptNone?: boolean
  readonly fetchImpl?: typeof fetch
}): Promise<{
  readonly authorizationUrl: string
  readonly state: string
  readonly codeChallenge: string
}> => {
  const fetchImpl = params.fetchImpl ?? globalThis.fetch
  const issuer = (params.issuerUrl ?? activeAuthConfig.oidc_issuer).trim()
  const clientId = (params.clientId ?? activeAuthConfig.oidc_client_id).trim()
  const audience = (params.audience ?? activeAuthConfig.oidc_audience).trim()

  const discovery = await Effect.runPromise(
    discoverOidcProviderEffect(issuer, fetchImpl),
  )

  const state = generatePkceCodeVerifier(24)
  const codeVerifier = generatePkceCodeVerifier(32)
  const codeChallenge = await computePkceS256Challenge(codeVerifier)
  const safeReturnToPath = sanitizeInternalReturnPath(
    params.returnToPath,
    "/triage",
  )

  writeEphemeralPkceHandshake({
    state,
    codeVerifier,
    redirectUri: params.redirectUri,
    returnToPath: safeReturnToPath,
    issuer,
    clientId,
    tokenEndpoint: discovery.token_endpoint,
    createdAtMs: Date.now(),
  })

  const url = new URL(discovery.authorization_endpoint)
  url.searchParams.set("response_type", "code")
  url.searchParams.set("client_id", clientId)
  url.searchParams.set("redirect_uri", params.redirectUri)
  url.searchParams.set("scope", "openid profile email offline_access")
  url.searchParams.set("state", state)
  url.searchParams.set("code_challenge", codeChallenge)
  url.searchParams.set("code_challenge_method", "S256")
  if (audience !== "") {
    url.searchParams.set("audience", audience)
  }
  if (params.promptNone) {
    url.searchParams.set("prompt", "none")
  }

  return {
    authorizationUrl: url.toString(),
    state,
    codeChallenge,
  }
}

/**
 * Completes `/auth/callback`, consuming and deleting `openmsp:pkce:<state>` immediately,
 * exchanging `code` + `code_verifier` at the OIDC `token_endpoint`, and storing the resulting
 * access/refresh tokens exclusively in JS heap RAM (`activeRamOidcSession`).
 * Concurrent duplicate calls with the identical `(code, state)` (e.g. React 19 StrictMode)
 * share the single in-flight exchange; any subsequent replay fails closed.
 */
export const completeOidcPkceCallback = async (params: {
  readonly code: string
  readonly state: string
  readonly fetchImpl?: typeof fetch
}): Promise<{
  readonly session: OidcRamTokenSet
  readonly returnToPath: string
}> => {
  const existingInFlight = inFlightCallbacksByState.get(params.state)
  if (existingInFlight && existingInFlight.code === params.code) {
    return existingInFlight.promise
  }

  const runExchange = async (): Promise<{
    readonly session: OidcRamTokenSet
    readonly returnToPath: string
  }> => {
    const fetchImpl = params.fetchImpl ?? globalThis.fetch
    const handshake = await Effect.runPromise(
      consumeSingleUsePkceHandshake(params.state),
    )

    const form = new URLSearchParams()
    form.set("grant_type", "authorization_code")
    form.set("client_id", handshake.clientId)
    form.set("code", params.code)
    form.set("redirect_uri", handshake.redirectUri)
    form.set("code_verifier", handshake.codeVerifier)

    const res = await fetchImpl(handshake.tokenEndpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: form.toString(),
    })
    if (!res.ok) {
      throw new OidcPkceError({
        reason: "TOKEN_EXCHANGE_FAILED",
        message: `OIDC token exchange failed with HTTP ${res.status}`,
      })
    }

    const body = (await res.json()) as {
      access_token?: string
      refresh_token?: string
      id_token?: string
      expires_in?: number
    }
    if (!body.access_token || body.access_token.trim() === "") {
      throw new OidcPkceError({
        reason: "TOKEN_EXCHANGE_FAILED",
        message: "OIDC token response did not include an access_token",
      })
    }

    const parsedClaims = extractPersonaClaimsFromJwt(
      body.id_token ?? body.access_token,
    )
    const accessClaims = extractPersonaClaimsFromJwt(body.access_token)
    const effectiveClaims = parsedClaims.parsedOk ? parsedClaims : accessClaims
    const mergedRole =
      effectiveClaims.role !== "client_requester" || !accessClaims.parsedOk
        ? effectiveClaims.role
        : accessClaims.role
    const mergedTenantId =
      effectiveClaims.boundTenantId ??
      (accessClaims.parsedOk ? accessClaims.boundTenantId : undefined)
    const expiresAtMs =
      accessClaims.expSeconds !== undefined
        ? accessClaims.expSeconds * 1000
        : Date.now() + Math.max(60, body.expires_in ?? 900) * 1000

    sessionGeneration++
    inFlightRefreshAbort?.abort()
    inFlightRefreshAbort = null
    inFlightRefreshPromise = null

    const session: OidcRamTokenSet = {
      accessToken: body.access_token,
      refreshToken: body.refresh_token,
      idToken: body.id_token,
      expiresAtMs,
      subjectId: effectiveClaims.subjectId,
      displayName: effectiveClaims.displayName,
      role: mergedRole,
      boundTenantId: mergedTenantId,
    }
    activeRamOidcSession = session
    onSessionUpdatedHook?.(session)
    scheduleSilentRenewal(
      handshake.tokenEndpoint,
      handshake.clientId,
      fetchImpl,
    )

    return {
      session,
      returnToPath: sanitizeInternalReturnPath(
        handshake.returnToPath,
        "/triage",
      ),
    }
  }

  const promise = runExchange()
  if (params.state) {
    inFlightCallbacksByState.set(params.state, {
      code: params.code,
      promise,
    })
  }
  try {
    return await promise
  } finally {
    if (params.state) {
      inFlightCallbacksByState.delete(params.state)
    }
  }
}

/**
 * Rotates the in-RAM OIDC session via a single-flight `grant_type=refresh_token` request
 * without writing any token material to Web Storage.
 * - Concurrent callers share one in-flight refresh promise to prevent Zitadel refresh-token reuse revocation.
 * - Terminal OAuth rejections (`400`, `401`, `403`) or subject mismatches cryptographically purge the session.
 * - Transient `5xx`/`429`/network blips preserve the refresh token in RAM and schedule a short retry.
 */
export const refreshOidcRamSessionSilently = async (params?: {
  readonly tokenEndpoint?: string
  readonly clientId?: string
  readonly fetchImpl?: typeof fetch
}): Promise<OidcRamTokenSet | null> => {
  if (inFlightRefreshPromise !== null) {
    return inFlightRefreshPromise
  }
  const current = activeRamOidcSession
  if (!current?.refreshToken) {
    return null
  }

  const genAtStart = sessionGeneration
  const ctrl = new AbortController()
  inFlightRefreshAbort = ctrl

  const executeRefresh = async (): Promise<OidcRamTokenSet | null> => {
    const fetchImpl = params?.fetchImpl ?? globalThis.fetch
    const clientId = (
      params?.clientId ?? activeAuthConfig.oidc_client_id
    ).trim()
    let resolvedEndpoint = params?.tokenEndpoint

    try {
      if (!resolvedEndpoint) {
        if (!activeAuthConfig.oidc_issuer) {
          return null
        }
        const disc = await Effect.runPromise(
          discoverOidcProviderEffect(activeAuthConfig.oidc_issuer, fetchImpl),
        )
        resolvedEndpoint = disc.token_endpoint
      } else {
        validateOidcEndpointUrl(resolvedEndpoint, "token_endpoint")
      }
      if (genAtStart !== sessionGeneration || ctrl.signal.aborted) {
        return null
      }

      const form = new URLSearchParams()
      form.set("grant_type", "refresh_token")
      form.set("client_id", clientId)
      form.set("refresh_token", current.refreshToken!)

      const res = await fetchImpl(resolvedEndpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
        },
        body: form.toString(),
        signal: ctrl.signal,
      })
      if (genAtStart !== sessionGeneration || ctrl.signal.aborted) {
        return null
      }

      if (!res.ok) {
        if (res.status === 400 || res.status === 401 || res.status === 403) {
          await clearOidcRamSessionAndNotifyPurge("expired")
          return null
        }
        // Transient upstream failure (e.g. 502/503/429): keep refresh token in RAM and retry shortly
        scheduleSilentRenewal(
          resolvedEndpoint,
          clientId,
          fetchImpl,
          TRANSIENT_REFRESH_RETRY_MS,
        )
        return current.expiresAtMs > Date.now() ? current : null
      }

      const body = (await res.json()) as {
        access_token?: string
        refresh_token?: string
        id_token?: string
        expires_in?: number
      }
      if (genAtStart !== sessionGeneration || ctrl.signal.aborted) {
        return null
      }
      if (!body.access_token || body.access_token.trim() === "") {
        await clearOidcRamSessionAndNotifyPurge("expired")
        return null
      }

      const parsedClaims = extractPersonaClaimsFromJwt(
        body.id_token ?? body.access_token,
      )
      const accessClaims = extractPersonaClaimsFromJwt(body.access_token)
      const effectiveClaims = parsedClaims.parsedOk
        ? parsedClaims
        : accessClaims

      if (
        effectiveClaims.parsedOk &&
        effectiveClaims.subjectId !== current.subjectId
      ) {
        await clearOidcRamSessionAndNotifyPurge("expired")
        return null
      }

      const expiresAtMs =
        accessClaims.expSeconds !== undefined
          ? accessClaims.expSeconds * 1000
          : Date.now() + Math.max(60, body.expires_in ?? 900) * 1000

      const nextSession: OidcRamTokenSet = {
        accessToken: body.access_token,
        refreshToken: body.refresh_token ?? current.refreshToken,
        idToken: body.id_token ?? current.idToken,
        expiresAtMs,
        subjectId: effectiveClaims.parsedOk
          ? effectiveClaims.subjectId
          : current.subjectId,
        displayName: effectiveClaims.parsedOk
          ? effectiveClaims.displayName
          : current.displayName,
        role: effectiveClaims.parsedOk ? effectiveClaims.role : current.role,
        boundTenantId: effectiveClaims.parsedOk
          ? effectiveClaims.boundTenantId
          : current.boundTenantId,
      }
      activeRamOidcSession = nextSession
      onSessionUpdatedHook?.(nextSession)
      scheduleSilentRenewal(resolvedEndpoint, clientId, fetchImpl)
      return nextSession
    } catch (err) {
      if (genAtStart !== sessionGeneration || ctrl.signal.aborted) {
        return null
      }
      if (err instanceof OidcPkceError) {
        await clearOidcRamSessionAndNotifyPurge("expired")
        return null
      }
      // Transient network error: preserve refresh token in RAM for retry
      if (resolvedEndpoint) {
        scheduleSilentRenewal(
          resolvedEndpoint,
          clientId,
          fetchImpl,
          TRANSIENT_REFRESH_RETRY_MS,
        )
      }
      return current.expiresAtMs > Date.now() ? current : null
    }
  }

  const p = executeRefresh().finally(() => {
    if (inFlightRefreshPromise === p) {
      inFlightRefreshPromise = null
    }
    if (inFlightRefreshAbort === ctrl) {
      inFlightRefreshAbort = null
    }
  })
  inFlightRefreshPromise = p
  return p
}

export const getValidOidcRamAccessToken = async (
  fetchImpl?: typeof fetch,
): Promise<string | null> => {
  if (!activeRamOidcSession) {
    return null
  }
  if (activeRamOidcSession.expiresAtMs - Date.now() <= 30_000) {
    if (activeRamOidcSession.refreshToken) {
      const refreshed = await refreshOidcRamSessionSilently({ fetchImpl })
      return refreshed?.accessToken ?? null
    }
    if (activeRamOidcSession.expiresAtMs <= Date.now()) {
      await clearOidcRamSessionAndNotifyPurge("expired")
      return null
    }
  }
  return activeRamOidcSession.accessToken
}

export const clearOidcRamSession = () => {
  sessionGeneration++
  inFlightRefreshAbort?.abort()
  inFlightRefreshAbort = null
  inFlightRefreshPromise = null
  clearSilentRenewalTimer()
  activeRamOidcSession = null
  if (typeof globalThis.sessionStorage !== "undefined") {
    try {
      const keysToDelete: Array<string> = []
      for (let i = 0; i < globalThis.sessionStorage.length; i++) {
        const key = globalThis.sessionStorage.key(i)
        if (key && key.startsWith(PKCE_SESSION_PREFIX)) {
          keysToDelete.push(key)
        }
      }
      for (const k of keysToDelete) {
        globalThis.sessionStorage.removeItem(k)
      }
    } catch {
      // Storage restricted
    }
  }
}

export const clearOidcRamSessionAndNotifyPurge = async (
  reason: OidcSessionPurgeReason = "expired",
) => {
  clearOidcRamSession()
  if (onSessionPurgeHook) {
    await onSessionPurgeHook(reason)
  }
}

/**
 * Security audit assertion verifying that zero JWT or OAuth token material exists
 * anywhere in `window.localStorage` or `window.sessionStorage`.
 */
export const inspectPersistedTokenLeakage = (): ReadonlyArray<string> => {
  const leaks: Array<string> = []
  const jwtPattern = /^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\./
  const scanStorage = (label: string, storage: Storage | undefined) => {
    if (!storage) return
    try {
      for (let i = 0; i < storage.length; i++) {
        const key = storage.key(i)
        if (!key) continue
        const val = storage.getItem(key) ?? ""
        if (
          jwtPattern.test(val) ||
          val.includes('"access_token"') ||
          val.includes('"refresh_token"') ||
          val.includes('"id_token"')
        ) {
          leaks.push(`${label}:${key}`)
        }
      }
    } catch {
      // Storage restricted
    }
  }
  scanStorage("localStorage", globalThis.localStorage)
  scanStorage("sessionStorage", globalThis.sessionStorage)
  return leaks
}
