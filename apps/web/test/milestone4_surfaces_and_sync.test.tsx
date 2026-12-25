import { timestampFromMs } from "@bufbuild/protobuf/wkt"
// @vitest-environment jsdom
import { create } from "@bufbuild/protobuf"
import { starterBlueprints } from "@openmsp/blueprint-sdk"
import { Code, ConnectError } from "@connectrpc/connect"
import {
  DeltaKind,
  AttachmentUploadStatus,
  DEMO_IDS,
  type EntityDelta,
  EntityDeltaSchema,
  newUuidV7,
  type ScopeCollectionCursor,
  ScopeCollectionCursorSchema,
  SeverityLevel,
  SidEntityLayer,
  SidGraphEdgeSchema,
  SidGraphNodeSchema,
  SyncCollection,
  VisibilityTier,
  WorkItemKind,
  WorkItemSchema,
} from "@openmsp/rpc-contracts"
import { TabBar, TabPanel } from "@openmsp/ui"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import {
  createMemoryHistory,
  createRouter,
  RouterProvider,
} from "@tanstack/react-router"
import React, { act } from "react"
import { createRoot } from "react-dom/client"
import { afterEach, describe, expect, it, vi } from "vitest"

import { AgentActivity } from "../src/components/AgentActivity"
import { BlastRadiusGraph } from "../src/components/BlastRadiusGraph"
import { DynamicBlueprintForm } from "../src/components/DynamicBlueprintForm"
import { WorkItemAttachmentsPanel } from "../src/components/WorkItemAttachmentsPanel"
import { createOpenMspRouteTree } from "../src/router"
import {
  applyEntityDelta,
  beginOidcPkceAuthorizeFlow,
  bootstrapSyncEngine,
  type BroadcastChannelLike,
  completeOidcPkceCallback,
  computePkceS256Challenge,
  deserializeRowWithBigInt,
  enableTestDemoMode,
  extractPersonaClaimsFromJwt,
  generatePkceCodeVerifier,
  getActiveRamCryptoKey,
  getOidcRamSession,
  getSessionState,
  inspectEncryptedEnvelopeMirror,
  inspectPersistedTokenLeakage,
  MultiTabSyncCoordinator,
  PERSONA_PRESETS,
  type PortableCursorSnapshot,
  type PortableRowSnapshot,
  purgeAllSessionStateOnUnauthorizedOrLogout,
  reconcileRequesterWorkItems,
  refreshOidcRamSessionSilently,
  registerUiQueryCachePurgeListener,
  sanitizeInternalReturnPath,
  setActiveRpcPersona,
  serializeRowWithBigInt,
  setControlPlaneAuthConfig,
  setCustomRpcClientsForTests,
  switchActivePersonaAndPurgeCaches,
  type SyncBroadcastMessage,
  uploadVerifiedWorkItemAttachment,
  upsertCollectionRow,
  validateAttachmentFileBeforeRead,
  type WebLockAcquireFn,
  type WorkItemRow,
  workItemsCollection,
} from "../src/runtime/openmsp_data"
import { setControlValue, waitForText } from "./dom"

const encodeJwtSegment = (obj: Record<string, unknown>): string =>
  btoa(JSON.stringify(obj))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "")

const makeFakeUnsignedJwt = (claims: Record<string, unknown>): string =>
  `${encodeJwtSegment({ alg: "EdDSA", typ: "JWT" })}.${encodeJwtSegment(claims)}.sig`

afterEach(async () => {
  setCustomRpcClientsForTests(null)
  await enableTestDemoMode(false)
})

describe("Milestone 4 & v1.0.1 GA Web Runtime: OIDC PKCE, Multi-Tab Epoch Sync, Blueprint Parity & Operator/Portal Hardening", () => {
  it("loads only the selected ticket’s trace on demand and preserves exact provider identifiers", async () => {
    const detail = '{"runId":9007199254740993}'
    const stream = vi.fn(async function* () {
      yield {
        frame: {
          stepIndex: 1n,
          summary: "Checked the deployment",
          tokenizedDetailJson: detail,
        },
      }
    })
    setCustomRpcClientsForTests({
      intelligence: {
        listAgentExecutions: async ({
          workItemId,
        }: {
          workItemId: string
        }) => ({
          executions: [
            {
              id: "run-1",
              workItemId: "ticket-1",
              tenantId: workItemId === "ticket-1" ? "tenant" : "unrelated",
              status: "RECONCILIATION_REQUIRED",
            },
          ],
        }),
        getAgentExecution: async () => ({
          execution: {
            id: "run-1",
            workItemId: "ticket-1",
            tenantId: "tenant",
            status: "RECONCILIATION_REQUIRED",
          },
        }),
        streamAgentTrace: stream,
      },
    } as never)
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    const host = document.createElement("div")
    document.body.appendChild(host)
    const root = createRoot(host)
    function Ticket({ id }: { id: string }) {
      return (
        <AgentActivity
          key={id}
          persona={{ actorId: "operator", role: "msp_operator" }}
          tenantId="tenant"
          workItemId={id}
          displayKey={id}
          ticketClosed={false}
          onOpenChange={() => {}}
        />
      )
    }
    const select = (id: string) =>
      act(async () => {
        root.render(
          <QueryClientProvider client={client}>
            <Ticket id={id} />
          </QueryClientProvider>,
        )
      })
    try {
      await select("ticket-1")
      await waitForText(host, "Outcome unknown")
      expect(stream).not.toHaveBeenCalled()
      await act(async () =>
        host.querySelector<HTMLButtonElement>("button")!.click(),
      )
      await waitForText(host, "Checked the deployment")
      expect(host.querySelector("dialog pre")?.textContent).toBe(detail)
      expect(host.textContent).not.toContain("Cancel execution")
      await select("ticket-2")
      await waitForText(
        host,
        "The returned execution belongs to another ticket.",
      )
      expect(host.textContent).not.toContain("View trace")
      expect(host.textContent).not.toContain(detail)
      expect(stream).toHaveBeenCalledTimes(1)
    } finally {
      await act(async () => root.unmount())
      client.clear()
      host.remove()
    }
  })

  it("executes OIDC + PKCE (S256) strictly in JS heap RAM with Discovery issuer validation, single-flight refresh dedup, and 401/logout wipe", async () => {
    window.localStorage.clear()
    window.sessionStorage.clear()

    // Verify open-redirect & malformed JWT fail-closed hardening
    expect(sanitizeInternalReturnPath("//evil.example/steal")).toBe("/triage")
    expect(sanitizeInternalReturnPath("/\\evil.example")).toBe("/triage")
    expect(sanitizeInternalReturnPath("/auth/callback?code=loop")).toBe(
      "/triage",
    )
    expect(
      sanitizeInternalReturnPath("/triage?item=1042&q=checkout"),
    ).toBe("/triage?item=1042&q=checkout")
    expect(extractPersonaClaimsFromJwt("not-a-jwt").role).toBe(
      "client_requester",
    )
    expect(
      extractPersonaClaimsFromJwt(
        makeFakeUnsignedJwt({
          sub: "auditor-1",
          role: "compliance_auditor",
        }),
      ).role,
    ).toBe("compliance_auditor")

    const verifier = generatePkceCodeVerifier(32)
    expect(verifier.length).toBeGreaterThanOrEqual(43)
    const challenge = await computePkceS256Challenge(verifier)
    expect(challenge).not.toBe(verifier)
    expect(challenge).not.toContain("=")

    setControlPlaneAuthConfig({
      profile: "production-ha",
      oidc_issuer: "https://auth.openmsp.example",
      oidc_audience: "openmsp-api",
      oidc_client_id: "openmsp-web",
      dev_token_endpoint_enabled: false,
      operator_console_enabled: true,
      client_portal_enabled: true,
    })

    // Discovery issuer mismatch & javascript: endpoint MUST fail closed!
    await expect(
      beginOidcPkceAuthorizeFlow({
        redirectUri: "https://ops.openmsp.example/auth/callback",
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              issuer: "https://spoofed-issuer.example",
              authorization_endpoint:
                "https://auth.openmsp.example/oauth/v2/authorize",
              token_endpoint: "https://auth.openmsp.example/oauth/v2/token",
            }),
            { status: 200 },
          ),
      }),
    ).rejects.toThrow(/issuer mismatch/)

    await expect(
      beginOidcPkceAuthorizeFlow({
        redirectUri: "https://ops.openmsp.example/auth/callback",
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              issuer: "https://auth.openmsp.example",
              authorization_endpoint: "javascript:alert(1)",
              token_endpoint: "https://auth.openmsp.example/oauth/v2/token",
            }),
            { status: 200 },
          ),
      }),
    ).rejects.toThrow(/https:/)

    let capturedVerifier = ""
    let refreshPostCount = 0
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString()
      if (url.endsWith("/.well-known/openid-configuration")) {
        return new Response(
          JSON.stringify({
            issuer: "https://auth.openmsp.example",
            authorization_endpoint:
              "https://auth.openmsp.example/oauth/v2/authorize",
            token_endpoint: "https://auth.openmsp.example/oauth/v2/token",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )
      }
      if (url === "https://auth.openmsp.example/oauth/v2/token") {
        const params = new URLSearchParams(String(init?.body ?? ""))
        const grantType = params.get("grant_type")
        if (grantType === "authorization_code") {
          capturedVerifier = params.get("code_verifier") ?? ""
          return new Response(
            JSON.stringify({
              access_token: makeFakeUnsignedJwt({
                sub: DEMO_IDS.actorAstrid,
                name: "Astrid Lindqvist",
                role: "msp_lead",
                exp: Math.floor(Date.now() / 1000) + 600,
              }),
              refresh_token: "ram-only-refresh-token-v1",
              expires_in: 600,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          )
        }
        if (grantType === "refresh_token") {
          refreshPostCount++
          await new Promise((r) => setTimeout(r, 15))
          expect(params.get("refresh_token")).toBe("ram-only-refresh-token-v1")
          return new Response(
            JSON.stringify({
              access_token: makeFakeUnsignedJwt({
                sub: DEMO_IDS.actorAstrid,
                name: "Astrid Lindqvist",
                role: "msp_lead",
                exp: Math.floor(Date.now() / 1000) + 900,
              }),
              refresh_token: "ram-only-refresh-token-v2",
              expires_in: 900,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          )
        }
      }
      return new Response("not found", { status: 404 })
    }

    const authFlow = await beginOidcPkceAuthorizeFlow({
      redirectUri: "https://ops.openmsp.example/auth/callback",
      returnToPath: "/governance-audit",
      fetchImpl: mockFetch,
    })
    expect(authFlow.authorizationUrl).toContain("code_challenge_method=S256")
    expect(authFlow.authorizationUrl).toContain(
      `code_challenge=${encodeURIComponent(authFlow.codeChallenge)}`,
    )
    expect(inspectPersistedTokenLeakage()).toEqual([])

    const completed = await completeOidcPkceCallback({
      code: "authz-code-123",
      state: authFlow.state,
      fetchImpl: mockFetch,
    })
    expect(completed.returnToPath).toBe("/governance-audit")
    expect(completed.session.role).toBe("msp_lead")
    expect(await computePkceS256Challenge(capturedVerifier)).toBe(
      authFlow.codeChallenge,
    )

    // Single-use PKCE state MUST be deleted from sessionStorage immediately (replay fails!)
    expect(window.sessionStorage.length).toBe(0)
    expect(inspectPersistedTokenLeakage()).toEqual([])
    await expect(
      completeOidcPkceCallback({
        code: "authz-code-replay",
        state: authFlow.state,
        fetchImpl: mockFetch,
      }),
    ).rejects.toThrow(/already been used/)

    // Single-flight refresh stampede protection: 5 concurrent calls issue only 1 POST!
    const stampedeResults = await Promise.all([
      refreshOidcRamSessionSilently({ fetchImpl: mockFetch }),
      refreshOidcRamSessionSilently({ fetchImpl: mockFetch }),
      refreshOidcRamSessionSilently({ fetchImpl: mockFetch }),
      refreshOidcRamSessionSilently({ fetchImpl: mockFetch }),
      refreshOidcRamSessionSilently({ fetchImpl: mockFetch }),
    ])
    expect(refreshPostCount).toBe(1)
    for (const r of stampedeResults) {
      expect(r?.refreshToken).toBe("ram-only-refresh-token-v2")
    }
    expect(inspectPersistedTokenLeakage()).toEqual([])

    // W16: Terminal 401 refresh rejection transitions single reactive session state to EXPIRED!
    const failedRefresh = await refreshOidcRamSessionSilently({
      tokenEndpoint: "https://auth.openmsp.example/oauth/v2/token",
      fetchImpl: async () => new Response("invalid_grant", { status: 401 }),
    })
    expect(failedRefresh).toBeNull()
    expect(getOidcRamSession()).toBeNull()
    expect(getSessionState().status).toBe("EXPIRED")

    // Explicit demo mode bootstrap + 401/logout wipe
    await enableTestDemoMode(true)
    await bootstrapSyncEngine({ force: true })
    expect(getActiveRamCryptoKey()).not.toBeNull()
    await purgeAllSessionStateOnUnauthorizedOrLogout({
      broadcast: true,
      reason: "signed_out",
    })
    expect(getOidcRamSession()).toBeNull()
    expect(getActiveRamCryptoKey()).toBeNull()
    expect(getSessionState().status).toBe("SIGNED_OUT")
    expect(workItemsCollection.size).toBe(0)
    expect(inspectEncryptedEnvelopeMirror().length).toBe(0)

    // Restore default k3d-dev test auth config
    setControlPlaneAuthConfig({
      profile: "k3d-dev",
      oidc_issuer: "",
      oidc_audience: "",
      oidc_client_id: "",
      dev_token_endpoint_enabled: true,
      operator_console_enabled: true,
      client_portal_enabled: true,
    })
  })

  it("coordinates multi-tab leader failover via Web Locks + BroadcastChannel and handles epoch resets across leader & follower without resetting backoff (W04)", async () => {
    await enableTestDemoMode(true)
    const vault = await bootstrapSyncEngine({ force: true })
    expect(vault.cryptoKeyPresent).toBe(true)

    const purgedScopes: Array<string> = []
    const unsubPurge = registerUiQueryCachePurgeListener((scope) => {
      purgedScopes.push(scope.type === "all" ? "all" : `tenant:${scope.tenantId}`)
    })

    // In-memory BroadcastChannel bus
    const peers = new Set<{
      onmsg: ((ev: { readonly data: SyncBroadcastMessage }) => void) | null
    }>()
    const makeChannel = (): BroadcastChannelLike => {
      const peer = {
        onmsg: null as
          | ((ev: { readonly data: SyncBroadcastMessage }) => void)
          | null,
      }
      peers.add(peer)
      return {
        postMessage(msg) {
          for (const other of peers) {
            if (other !== peer && other.onmsg) {
              other.onmsg({ data: msg })
            }
          }
        },
        set onmessage(fn) {
          peer.onmsg = fn
        },
        get onmessage() {
          return peer.onmsg
        },
        close() {
          peers.delete(peer)
        },
      }
    }

    // Exclusive FIFO Web Lock simulator supporting AbortSignal cancellation
    let lockBusy = false
    const waiters: Array<() => void> = []
    const acquireSimulatedWebLock: WebLockAcquireFn = async (
      _lockName,
      signal,
      heldCallback,
      onQueued,
    ) => {
      if (signal.aborted) return
      if (lockBusy) {
        onQueued()
        await new Promise<void>((resolve, reject) => {
          const wake = () => resolve()
          waiters.push(wake)
          signal.addEventListener(
            "abort",
            () => {
              const idx = waiters.indexOf(wake)
              if (idx >= 0) waiters.splice(idx, 1)
              reject(new Error("aborted"))
            },
            { once: true },
          )
        }).catch(() => {})
      }
      if (signal.aborted) return
      lockBusy = true
      try {
        await heldCallback(signal)
      } finally {
        lockBusy = false
        const next = waiters.shift()
        next?.()
      }
    }

    const tabARows = new Map<string, WorkItemRow>()
    const tabBRows = new Map<string, WorkItemRow>()
    let tabAEpoch = vault.storeEpochId
    let tabBEpoch = vault.storeEpochId
    const ephemeralTenants = new Set<string>([DEMO_IDS.tenantNordicDefense])
    const openedStreamCursorsByTab: Array<{
      readonly tab: string
      readonly epoch: string
      readonly cursors: ReadonlyArray<ScopeCollectionCursor>
    }> = []
    let tabBPurged = false
    let epochResetCount = 0

    const durableWorkItemId = newUuidV7()
    const ephemeralWorkItemId = newUuidV7()
    const postResetWorkItemId = newUuidV7()
    const staleGenWorkItemId = newUuidV7()

    const makeTabAdapter = (
      tabLabel: string,
      rowsMap: Map<string, WorkItemRow>,
      getEpoch: () => string,
      setEpoch: (next: string) => void,
      streamFactory: (
        callIndex: number,
        signal: AbortSignal,
      ) => AsyncIterable<{
        readonly deltas: ReadonlyArray<EntityDelta>
        readonly updatedCursors: ReadonlyArray<ScopeCollectionCursor>
        readonly consistency?: { readonly storeEpochId?: string }
      }>,
    ) => {
      let streamCalls = 0
      const applyDelta = async (
        d: EntityDelta,
      ): Promise<PortableRowSnapshot | null> => {
        if (d.kind === DeltaKind.TOMBSTONE_SCOPE) {
          for (const [k, r] of rowsMap.entries()) {
            if (r.tenantId === d.tenantId) rowsMap.delete(k)
          }
          await applyEntityDelta(d)
          return {
            collection: "work-items",
            kind: "tombstone_scope",
            tenantId: d.tenantId,
            entityId: "",
            ephemeralRamOnly: true,
          }
        }
        if (d.payload.case === "workItem" && d.payload.value) {
          const wi = d.payload.value
          const row: WorkItemRow = {
            id: wi.id,
            displayKey: wi.displayKey,
            tenantId: wi.tenantId,
            kind: wi.kind,
            title: wi.title,
            descriptionMd: wi.descriptionTokenizedMd,
            lifecycleState: wi.lifecycleState,
            severity: wi.severity,
            priority: wi.priority,
            visibility: wi.visibility,
            assignedTeamId: wi.assignedTeamId,
            primaryResourceUri: wi.primaryResourceUri,
            impactedCfsUris: wi.impactedCfsUris,
            slaTimers: [],
            orderItems: [],
            version: wi.version,
            ephemeralRamOnly: d.ephemeralRamOnly,
          }
          rowsMap.set(row.id, row)
          return {
            collection: "work-items",
            kind: "upsert",
            tenantId: row.tenantId,
            entityId: row.id,
            ephemeralRamOnly: d.ephemeralRamOnly,
            serializedRowJson: serializeRowWithBigInt(row),
          }
        }
        return null
      }
      const applyRow = async (snap: PortableRowSnapshot) => {
        if (snap.kind === "tombstone_scope") {
          for (const [k, r] of rowsMap.entries()) {
            if (r.tenantId === snap.tenantId) rowsMap.delete(k)
          }
          return
        }
        if (snap.kind === "upsert" && snap.serializedRowJson) {
          const row = deserializeRowWithBigInt<WorkItemRow>(
            snap.serializedRowJson,
          )
          rowsMap.set(row.id, row)
        }
      }
      return {
        getActorId: () => DEMO_IDS.actorAstrid,
        getStoreEpochId: getEpoch,
        commitStreamBatch: async (chunk: {
          deltas: ReadonlyArray<EntityDelta>
          updatedCursors: ReadonlyArray<ScopeCollectionCursor>
        }) => {
          const projectedRows: PortableRowSnapshot[] = []
          const tombstonedTenants = new Set<string>()
          for (const d of chunk.deltas) {
            const row = await applyDelta(d)
            if (row) projectedRows.push(row)
            if (d.kind === DeltaKind.TOMBSTONE_SCOPE)
              tombstonedTenants.add(d.tenantId)
          }
          const committedCursors = chunk.updatedCursors
            .filter((c) => !tombstonedTenants.has(c.tenantId))
            .map((c) => ({
              tenantId: c.tenantId,
              collection: c.collection,
              lastJetstreamSeq: String(c.lastJetstreamSeq),
              ephemeralRamOnly: ephemeralTenants.has(c.tenantId),
            }))
          return {
            projectedRows,
            committedCursors,
            tombstonedTenants,
            resetRequired: false,
          }
        },
        applyFollowerBatch: async (
          rows: ReadonlyArray<PortableRowSnapshot>,
        ) => {
          for (const row of rows) await applyRow(row)
        },
        restoreOnTakeover: async () => null,
        onEpochOrResetRequired: async (observedEpoch?: string) => {
          epochResetCount++
          const nextEpoch = observedEpoch ?? "epoch-2"
          setEpoch(nextEpoch)
          rowsMap.clear()
          const freshRow: WorkItemRow = {
            id: postResetWorkItemId,
            displayKey: "FB-RESET-2",
            tenantId: DEMO_IDS.tenantFjordBank,
            kind: WorkItemKind.TROUBLE_TICKET,
            title: "Fresh Post-Reset Snapshot Row",
            descriptionMd: "",
            lifecycleState: "OPEN",
            severity: SeverityLevel.MAJOR,
            priority: 2,
            visibility: VisibilityTier.TENANT_INTERNAL,
            assignedTeamId: "",
            primaryResourceUri: "",
            impactedCfsUris: [],
            slaTimers: [],
            orderItems: [],
            version: 1n,
          }
          rowsMap.set(freshRow.id, freshRow)
          const freshCursor: PortableCursorSnapshot = {
            tenantId: DEMO_IDS.tenantFjordBank,
            collection: SyncCollection.WORK_ITEMS,
            lastJetstreamSeq: "42",
          }
          return {
            storeEpochId: nextEpoch,
            rows: [
              {
                collection: "work-items" as const,
                kind: "upsert" as const,
                tenantId: freshRow.tenantId,
                entityId: freshRow.id,
                ephemeralRamOnly: false,
                serializedRowJson: serializeRowWithBigInt(freshRow),
              },
            ],
            cursors: [freshCursor],
          }
        },
        onRemoteEpochReset: async (msg: {
          readonly storeEpochId: string
          readonly rows: ReadonlyArray<PortableRowSnapshot>
        }) => {
          setEpoch(msg.storeEpochId)
          rowsMap.clear()
          for (const snap of msg.rows) {
            if (snap.kind === "upsert" && snap.serializedRowJson) {
              const row = deserializeRowWithBigInt<WorkItemRow>(
                snap.serializedRowJson,
              )
              rowsMap.set(row.id, row)
            }
          }
        },
        openDeltaStream: (
          cursors: ReadonlyArray<ScopeCollectionCursor>,
          signal: AbortSignal,
        ) => {
          const idx = streamCalls++
          openedStreamCursorsByTab.push({
            tab: tabLabel,
            epoch: getEpoch(),
            cursors,
          })
          return streamFactory(idx, signal)
        },
        onRemoteSessionPurged: async () => {
          rowsMap.clear()
          if (tabLabel === "tab-B") tabBPurged = true
        },
      }
    }

    const tabA = new MultiTabSyncCoordinator({
      tabId: "tab-A",
      baseBackoffMs: 15,
      maxBackoffMs: 60,
      channelFactory: makeChannel,
      acquireLock: acquireSimulatedWebLock,
      adapter: makeTabAdapter(
        "tab-A",
        tabARows,
        () => tabAEpoch,
        (next) => {
          tabAEpoch = next
        },
        async function* (callIdx, signal) {
          if (callIdx === 0) {
            yield {
              deltas: [
                create(EntityDeltaSchema, {
                  jetstreamSeq: 41n,
                  tenantId: DEMO_IDS.tenantFjordBank,
                  collection: SyncCollection.WORK_ITEMS,
                  entityId: durableWorkItemId,
                  entityVersion: 1n,
                  kind: DeltaKind.UPSERT,
                  ephemeralRamOnly: false,
                  payload: {
                    case: "workItem",
                    value: create(WorkItemSchema, {
                      id: durableWorkItemId,
                      tenantId: DEMO_IDS.tenantFjordBank,
                      displayKey: "FB-INC-2042",
                      kind: WorkItemKind.TROUBLE_TICKET,
                      title: "Leader Streamed Durable Incident",
                      lifecycleState: "OPEN",
                      severity: SeverityLevel.MAJOR,
                      priority: 2,
                      visibility: VisibilityTier.TENANT_INTERNAL,
                      version: 1n,
                    }),
                  },
                }),
                create(EntityDeltaSchema, {
                  jetstreamSeq: 7n,
                  tenantId: DEMO_IDS.tenantNordicDefense,
                  collection: SyncCollection.WORK_ITEMS,
                  entityId: ephemeralWorkItemId,
                  entityVersion: 1n,
                  kind: DeltaKind.UPSERT,
                  ephemeralRamOnly: true,
                  payload: {
                    case: "workItem",
                    value: create(WorkItemSchema, {
                      id: ephemeralWorkItemId,
                      tenantId: DEMO_IDS.tenantNordicDefense,
                      displayKey: "ND-JIT-777",
                      kind: WorkItemKind.TROUBLE_TICKET,
                      title: "Ephemeral Lockbox Incident",
                      lifecycleState: "OPEN",
                      severity: SeverityLevel.CRITICAL,
                      priority: 1,
                      visibility: VisibilityTier.TENANT_INTERNAL,
                      version: 1n,
                    }),
                  },
                }),
              ],
              updatedCursors: [
                create(ScopeCollectionCursorSchema, {
                  tenantId: DEMO_IDS.tenantFjordBank,
                  collection: SyncCollection.WORK_ITEMS,
                  lastJetstreamSeq: 41n,
                }),
                create(ScopeCollectionCursorSchema, {
                  tenantId: DEMO_IDS.tenantNordicDefense,
                  collection: SyncCollection.WORK_ITEMS,
                  lastJetstreamSeq: 7n,
                }),
              ],
            }
            yield {
              deltas: [
                create(EntityDeltaSchema, {
                  jetstreamSeq: 8n,
                  tenantId: DEMO_IDS.tenantNordicDefense,
                  collection: SyncCollection.WORK_ITEMS,
                  kind: DeltaKind.TOMBSTONE_SCOPE,
                }),
              ],
              updatedCursors: [
                create(ScopeCollectionCursorSchema, {
                  tenantId: DEMO_IDS.tenantNordicDefense,
                  collection: SyncCollection.WORK_ITEMS,
                  lastJetstreamSeq: 8n,
                }),
              ],
            }
            // W04: Emit RESET_REQUIRED + new epoch-2 followed by a late stale gen-1 chunk (must be discarded!)
            yield {
              deltas: [
                create(EntityDeltaSchema, {
                  kind: DeltaKind.RESET_REQUIRED,
                }),
              ],
              updatedCursors: [],
              consistency: { storeEpochId: "epoch-2" },
            }
            yield {
              deltas: [
                create(EntityDeltaSchema, {
                  jetstreamSeq: 99n,
                  tenantId: DEMO_IDS.tenantFjordBank,
                  collection: SyncCollection.WORK_ITEMS,
                  entityId: staleGenWorkItemId,
                  entityVersion: 1n,
                  kind: DeltaKind.UPSERT,
                  payload: {
                    case: "workItem",
                    value: create(WorkItemSchema, {
                      id: staleGenWorkItemId,
                      tenantId: DEMO_IDS.tenantFjordBank,
                      displayKey: "STALE-GEN",
                      title: "Should Be Discarded",
                      version: 1n,
                    }),
                  },
                }),
              ],
              updatedCursors: [],
            }
            return
          }
          // Reconnected on epoch-2!
          await new Promise<void>((resolve) => {
            signal.addEventListener("abort", () => resolve(), { once: true })
          })
        },
      ),
    })

    const tabB = new MultiTabSyncCoordinator({
      tabId: "tab-B",
      baseBackoffMs: 15,
      maxBackoffMs: 60,
      channelFactory: makeChannel,
      acquireLock: acquireSimulatedWebLock,
      adapter: makeTabAdapter(
        "tab-B",
        tabBRows,
        () => tabBEpoch,
        (next) => {
          tabBEpoch = next
        },
        async function* (_callIdx, signal) {
          await new Promise<void>((resolve) => {
            signal.addEventListener("abort", () => resolve(), { once: true })
          })
        },
      ),
    })

    await tabA.start()
    await tabB.start()
    await vi.waitFor(() => expect(tabBEpoch).toBe("epoch-2"))

    // W04: Both leader Tab A AND follower Tab B converged to epoch-2, stale gen-1 row discarded, ephemeral purged!
    expect(tabA.isLeader).toBe(true)
    expect(tabB.isLeader).toBe(false)
    expect(epochResetCount).toBe(1)
    expect(tabAEpoch).toBe("epoch-2")
    expect(tabBEpoch).toBe("epoch-2")
    expect(tabARows.has(postResetWorkItemId)).toBe(true)
    expect(tabBRows.has(postResetWorkItemId)).toBe(true)
    expect(tabARows.has(staleGenWorkItemId)).toBe(false)
    expect(tabBRows.has(staleGenWorkItemId)).toBe(false)
    expect(tabARows.has(ephemeralWorkItemId)).toBe(false)
    expect(tabBRows.has(ephemeralWorkItemId)).toBe(false)
    expect(purgedScopes).toContain(`tenant:${DEMO_IDS.tenantNordicDefense}`)

    // Post-TOMBSTONE_SCOPE cursor MUST NOT survive in Tab A, Tab B, or IndexedDB!
    expect(
      tabA
        .getCursors()
        .some((c) => c.tenantId === DEMO_IDS.tenantNordicDefense),
    ).toBe(false)
    expect(
      tabB
        .getCursors()
        .some((c) => c.tenantId === DEMO_IDS.tenantNordicDefense),
    ).toBe(false)
    expect(
      inspectEncryptedEnvelopeMirror().some(
        (e) => e.tenantId === DEMO_IDS.tenantNordicDefense,
      ),
    ).toBe(false)

    // Close Tab A -> Tab B promotes to leader on epoch-2 and resumes StreamDeltas from seq 42!
    tabA.stop()
    await vi.waitFor(() =>
      expect(openedStreamCursorsByTab.some((x) => x.tab === "tab-B")).toBe(
        true,
      ),
    )
    expect(tabB.isLeader).toBe(true)
    const tabBOpened = openedStreamCursorsByTab.find((x) => x.tab === "tab-B")!
    expect(tabBOpened.epoch).toBe("epoch-2")
    const fbCursor = tabBOpened.cursors.find(
      (c) => c.tenantId === DEMO_IDS.tenantFjordBank,
    )
    expect(fbCursor?.lastJetstreamSeq).toBe(42n)

    // Broadcast SESSION_PURGED from Tab B to follower Tab A2
    let tabAPurged = false
    const tabA2 = new MultiTabSyncCoordinator({
      tabId: "tab-A2",
      channelFactory: makeChannel,
      acquireLock: acquireSimulatedWebLock,
      adapter: {
        ...makeTabAdapter(
          "tab-A2",
          tabARows,
          () => tabAEpoch,
          (next) => {
            tabAEpoch = next
          },
          async function* (_callIdx, signal) {
            await new Promise<void>((resolve) => {
              signal.addEventListener("abort", () => resolve(), { once: true })
            })
          },
        ),
        onRemoteSessionPurged: async () => {
          tabARows.clear()
          tabAPurged = true
        },
      },
    })
    await tabA2.start()
    tabB.broadcastSessionPurged("signed_out")
    await vi.waitFor(() => expect(tabAPurged).toBe(true))
    expect(tabBPurged).toBe(false)

    unsubPurge()
    tabA2.stop()
    tabB.stop()
  })

  it("enforces pre-read attachment size/extension validation and sends SigV4-pinned Content-Type + X-Amz-Content-Sha256 headers on PUT", async () => {
    expect(() =>
      validateAttachmentFileBeforeRead({
        name: "huge-dump.zip",
        size: 30 * 1024 * 1024,
        type: "application/zip",
      }),
    ).toThrow(/25 MiB/)
    expect(() =>
      validateAttachmentFileBeforeRead({
        name: "xss.svg",
        size: 128,
        type: "image/svg+xml",
      }),
    ).toThrow(/Unsupported attachment extension/)
    expect(() =>
      validateAttachmentFileBeforeRead({
        name: "exploit.jar",
        size: 128,
        type: "application/zip",
      }),
    ).toThrow(/Unsupported attachment extension/)

    let capturedPutHeaders: Record<string, string> = {}
    const payload = new TextEncoder().encode("2026-12-22 INFO clean log\n")
    await uploadVerifiedWorkItemAttachment({
      signal: new AbortController().signal,
      demo: false,
      idempotencyKey: "first",
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: DEMO_IDS.workItemFjordBank1042,
      filename: "clean.log",
      contentType: "text/plain",
      bytes: payload,
      visibility: VisibilityTier.TENANT_INTERNAL,
      fetchImpl: async (_url, init) => {
        capturedPutHeaders = (init?.headers ?? {}) as Record<string, string>
        return new Response("", { status: 200 })
      },
      runRpc: async (_proc, fn) =>
        fn(
          {
            operations: {
              createAttachmentUploadUrl: async (req: {
                sha256Digest: string
              }) => ({
                attachmentId: "att-test-1",
                presignedPutUrl: `https://s3.openmsp.example/openmsp-attachments/tenants/${DEMO_IDS.tenantFjordBank}/attachments/att-test-1`,
                expectedSha256: req.sha256Digest,
              }),
              confirmAttachmentUpload: async () => ({
                attachment: {
                  id: "att-test-1",
                  filename: "clean.log",
                  uploadStatus: AttachmentUploadStatus.VERIFIED,
                  tenantId: DEMO_IDS.tenantFjordBank,
                  workItemId: DEMO_IDS.workItemFjordBank1042,
                  byteSize: BigInt(payload.byteLength),
                  visibility: VisibilityTier.TENANT_INTERNAL,
                  sha256Digest:
                    capturedPutHeaders["X-Amz-Content-Sha256"] ?? "",
                },
              }),
            },
          } as never,
          new AbortController().signal,
        ),
    })
    expect(capturedPutHeaders["Content-Type"]).toBe("text/plain")
    expect(capturedPutHeaders["X-Amz-Content-Sha256"]).toMatch(/^[0-9a-f]{64}$/)
  })

  it("keeps literal property names through editing and renders each field once", async () => {
    const host = document.createElement("div")
    document.body.appendChild(host)
    const root = createRoot(host)
    let submitted: Record<string, unknown> | undefined
    const field = "service.name[0]"
    try {
      await act(async () => {
        root.render(
          <DynamicBlueprintForm
            blueprintKey="inventory"
            jsonSchema={JSON.stringify({
              type: "object",
              properties: { [field]: { type: "string", title: "Name" }, enabled: { type: "boolean" } },
              required: [field],
            })}
            uiFormLayoutJson={JSON.stringify({
              sections: [
                { title: "Options", fields: [field, field] },
                { title: "Options", fields: [field, "enabled"] },
              ],
            })}
            prefilledValues={{ [field]: "Original", enabled: false }}
            submitLabel="Save order"
            onSubmitValidated={(data) => { submitted = data }}
          />,
        )
      })
      const inputs = host.querySelectorAll<HTMLInputElement>('input[type="text"]')
      expect(inputs).toHaveLength(1)
      expect(inputs[0]?.value).toBe("Original")
      await act(async () => { setControlValue(inputs[0]!, "Updated") })
      await act(async () => {
        host.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
      })
      expect(submitted).toEqual({ [field]: "Updated", enabled: false })
    } finally {
      await act(async () => root.unmount())
      host.remove()
    }
  })

  it("validates DynamicBlueprintForm with W18 Go/SDK parity: boolean arrays, Unicode code points, opaque sid: URIs, oneOf variants, and fail-closed unsupported keywords", async () => {
    const host = document.createElement("div")
    document.body.appendChild(host)
    const root = createRoot(host)
    let submittedPayload: Record<string, unknown> | null = null

    const namespace = starterBlueprints().find(bp => bp.id === DEMO_IDS.blueprintK8sNamespace)!
    await act(async () => {
      root.render(
        <div>
          <TabBar
            ariaLabel="Preview Tabs"
            idPrefix="m4-test"
            activeTab="form"
            onSelectTab={() => {}}
            tabs={[
              { id: "form", label: "Form" },
              { id: "meta", label: "Metadata" },
            ]}
          />
          <TabPanel idPrefix="m4-test" tabId="form" activeTab="form">
            <DynamicBlueprintForm
              blueprintKey="k8s.namespace.provision"
              jsonSchema={namespace.jsonSchema}
              uiFormLayoutJson={namespace.uiFormLayoutJson}
              prefilledValues={{
                namespace_slug: "BAD_UPPER",
                environment: "staging",
                cpu_quota_cores: 8,
                cost_center: "CC-100",
              }}
              submitLabel="Submit Service Order"
              onSubmitValidated={(payload) => {
                submittedPayload = payload
              }}
            />
          </TabPanel>
          <TabPanel idPrefix="m4-test" tabId="meta" activeTab="form">
            <span>Inactive Metadata Content</span>
          </TabPanel>
        </div>,
      )
    })

    // Inactive TabPanel stays mounted in DOM with `hidden` so aria-controls always resolves
    const inactivePanel = host.querySelector("#m4-test-panel-meta")
    expect(inactivePanel).not.toBeNull()
    expect(inactivePanel?.hasAttribute("hidden")).toBe(true)

    const slugInput = host.querySelector<HTMLInputElement>('input[type="text"]')!
    expect(slugInput).not.toBeNull()
    // Before blur/submit, untouched fields must NOT show premature errors
    expect(slugInput.getAttribute("aria-invalid")).toBe("false")
    const hintId = slugInput.getAttribute("aria-describedby")!
    expect(host.querySelector(`#${CSS.escape(hintId)}`)?.textContent).toContain("lowercase")

    // Submit with invalid uppercase slug -> sets aria-invalid="true" & aria-describedby
    const formEl = host.querySelector("form")!
    await act(async () => {
      formEl.dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true }),
      )
    })
    expect(slugInput.getAttribute("aria-invalid")).toBe("true")
    const ids = slugInput.getAttribute("aria-describedby")!.split(" ")
    expect(ids).toContain(hintId)
    const errId = ids.find((id) => id !== hintId)
    expect(errId).toBeTruthy()
    expect(host.querySelector(`#${CSS.escape(errId!)}`)?.textContent).toContain(
      "Check the format shown for Namespace name.",
    )
    expect(document.activeElement).toBe(slugInput)
    expect(submittedPayload).toBeNull()

    // Fix slug value and re-submit -> clears error and invokes onSubmitValidated
    await act(async () => {
      setControlValue(slugInput, "payments-staging")
    })
    await act(async () => {
      formEl.dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true }),
      )
    })
    expect(submittedPayload).toEqual({
      namespace_slug: "payments-staging",
      environment: "staging",
      cpu_quota_cores: 8,
      cost_center: "CC-100",
    })

    // W18a: Unsupported schema keyword fails closed BEFORE submission
    await act(async () => {
      root.render(
        <DynamicBlueprintForm
          blueprintKey="unsupported.schema"
          jsonSchema={JSON.stringify({
            type: "object",
            properties: {
              foo: { type: "string", dependentRequired: ["bar"] },
            },
          })}
          submitLabel="Submit"
          onSubmitValidated={() => {}}
        />,
      )
    })
    expect(host.textContent).toContain("dependentRequired")
    expect(host.querySelector('button[type="submit"]')).toBeNull()

    // W18b: Boolean arrays (minItems/maxItems/uniqueItems), Unicode code points (3 emojis = 3 code points),
    // opaque sid: URI, and oneOf mixed scalar variant!
    let w18Payload: Record<string, unknown> | null = null
    const w18Schema = JSON.stringify({
      type: "object",
      additionalProperties: false,
      required: ["feature_flags", "short_tag", "target_uri", "quota_or_tier"],
      properties: {
        feature_flags: {
          type: "array",
          title: "Feature Flags",
          minItems: 1,
          maxItems: 2,
          uniqueItems: true,
          items: { type: "boolean" },
        },
        short_tag: {
          type: "string",
          title: "Short Tag",
          minLength: 3,
          maxLength: 3,
        },
        target_uri: {
          type: "string",
          title: "Target SID URI",
          format: "uri",
        },
        quota_or_tier: {
          title: "Quota or Tier",
          oneOf: [
            { type: "string", enum: ["standard", "enterprise"] },
            { type: "integer", minimum: 1, maximum: 10 },
          ],
        },
      },
    })

    await act(async () => {
      root.render(
        <DynamicBlueprintForm
          blueprintKey="w18.parity"
          jsonSchema={w18Schema}
          prefilledValues={{
            feature_flags: "true, true",
            short_tag: "🚀🔥✨",
            target_uri: "sid:cfs:fjordbank:payments",
            quota_or_tier: 5,
          }}
          submitLabel="Validate W18"
          onSubmitValidated={(p) => {
            w18Payload = p
          }}
        />,
      )
    })

    // Duplicate booleans violate uniqueItems
    await act(async () => {
      host
        .querySelector("form")!
        .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    expect(w18Payload).toBeNull()
    expect(host.textContent).toContain("duplicate")

    // Fix boolean array to "true, false" -> emits real boolean[] AND accepts 3-emoji Unicode code points + sid: URI + integer oneOf!
    const flagInput = host.querySelector<HTMLInputElement>(
      'input[placeholder*="true/false"]',
    )!
    await act(async () => {
      setControlValue(flagInput, "true, false")
    })
    await act(async () => {
      host
        .querySelector("form")!
        .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    expect(w18Payload).toEqual({
      feature_flags: [true, false],
      short_tag: "🚀🔥✨",
      target_uri: "sid:cfs:fjordbank:payments",
      quota_or_tier: 5,
    })

    await act(async () => {
      root.unmount()
    })
    host.remove()
  })

  it("enforces W01 amend-only modal, W05 canonical transitions, W07 per-item drafts & scoped attachments, W14 query errors, W19 filter clearing, and W20 scoped shortcuts + BlastRadiusGraph textual list", async () => {
    await enableTestDemoMode(true)
    await switchActivePersonaAndPurgeCaches(PERSONA_PRESETS[0]!)
    await bootstrapSyncEngine({ force: true })

    const capturedNotes: Array<Record<string, unknown>> = []
    let releaseNote!: () => void
    const capturedDecisions: Array<Record<string, unknown>> = []
    const capturedTransitions: Array<Record<string, unknown>> = []
    let resolveDelayedDownload!: (url: string) => void
    let canceledDownload = false
    const sampleFile = (id: string) => ({
      id: `att-${id}`,
      tenantId: DEMO_IDS.tenantFjordBank,
      workItemId: id,
      filename: `diag-${id.slice(0, 6)}.log`,
      byteSize: 128n,
      uploadStatus: AttachmentUploadStatus.VERIFIED,
      sha256Digest: "ab".repeat(32),
      visibility: VisibilityTier.TENANT_INTERNAL,
      uploadedByPseudonymId: DEMO_IDS.actorAstrid,
    })

    setCustomRpcClientsForTests({
      party: {
        listAuthorizedTenants: async () => ({
          tenants: [
            {
              id: DEMO_IDS.tenantFjordBank,
              displayName: "FjordBank ASA",
              defaultAutonomyTier: 1,
            },
            {
              id: DEMO_IDS.tenantOsloLogistics,
              displayName: "Oslo Logistics AS",
              defaultAutonomyTier: 2,
            },
          ],
        }),
      },
      operations: {
        listTimelineEntries: async () => ({ entries: [] }),
        listAttachments: async (req: { workItemId: string }) => ({
          attachments: [sampleFile(req.workItemId)],
        }),
        createAttachmentDownloadUrl: async (
          _: unknown,
          opts: { signal: AbortSignal },
        ) =>
          new Promise((resolve) => {
            opts.signal.addEventListener("abort", () => {
              canceledDownload = true
            })
            resolveDelayedDownload = (url: string) =>
              resolve({
                attachment: sampleFile(DEMO_IDS.workItemFjordBank1042),
                expiresAt: timestampFromMs(Date.now() + 300000),
                presignedGetUrl: url,
              })
          }),
        transitionWorkItem: async (req: Record<string, unknown>) => {
          capturedTransitions.push(req)
          return {
            workItem: create(WorkItemSchema, {
              id: String(req["workItemId"]),
              tenantId: String(req["tenantId"]),
              displayKey: "FB-INC-1042",
              title:
                "Checkout API HTTP 5xx Surge (38.4%) - PG Connection Pool Exhausted",
              kind: WorkItemKind.TROUBLE_TICKET,
              lifecycleState: capturedTransitions.length === 1 ? "COMPLETED" : "RESOLVED",
              severity: SeverityLevel.CRITICAL,
              priority: 1,
              visibility: VisibilityTier.PUBLIC_REQUESTER,
              version: BigInt(req["expectedVersion"] as bigint) + 1n,
            }),
          }
        },
        appendTimelineEntry: async (req: Record<string, unknown>) => {
          capturedNotes.push(req)
          if (capturedNotes.length === 1)
            throw new ConnectError("note reply lost", Code.Unavailable)
          await new Promise<void>((resolve) => {
            releaseNote = resolve
          })
          return {
            entry: {
              id: newUuidV7(),
              tenantId: req["tenantId"],
              workItemId: req["workItemId"],
              visibility: req["visibility"],
              entryType: "COMMENT",
            },
          }
        },
      },
      topology: {
        getBlastRadius: async () => {
          throw new ConnectError("Graph unavailable", Code.Unavailable)
        },
        correlateRecentChanges: async () => ({ changes: [] }),
      },
      intelligence: {
        listAgentExecutions: async () => {
          throw new ConnectError(
            "Execution store unavailable",
            Code.Unavailable,
          )
        },
        decideApprovalRequest: async (req: Record<string, unknown>) => {
          capturedDecisions.push(req)
          return {
            quorumFullySatisfied: false,
            approval: {
              id: String(req["approvalRequestId"]),
              tenantId: String(req["tenantId"]),
              workItemId: DEMO_IDS.workItemFjordBank1042,
              agentExecutionId: DEMO_IDS.agentExec701,
              mcpToolName: "argocd.rollbackToRevision",
              currentPayloadJson: String(req["modifiedPayloadJson"] ?? "{}"),
              version: 2n,
              subjectKind: "AGENT_MCP_ACTION",
              modifierPseudonymIds: [DEMO_IDS.actorAstrid],
              currentPayloadJcsSha256: "new-jcs-sha256-hash",
              status: "PENDING",
              lastModifierPseudonymId: DEMO_IDS.actorAstrid,
              quorum: { requireClientProdCosign: true },
              decisions: [],
            },
          }
        },
      },
      sync: {
        issueBrowserCacheSessionKey: async () => ({
          leaseExpiresAt: timestampFromMs(Date.now() + 900_000),
          aes256GcmKeyMaterial: new Uint8Array(32).fill(7),
          storeEpochId: "epoch-ui-1",
          tenantScopes: [
            { tenantId: DEMO_IDS.tenantFjordBank, ephemeralRamOnly: false },
          ],
        }),
        streamDeltas: async function* () {
          yield { deltas: [], updatedCursors: [] }
        },
      },
    } as never)

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    const history = createMemoryHistory({
      initialEntries: [
        `/triage?item=${DEMO_IDS.workItemFjordBank1042}&q=FB-INC-1042`,
      ],
    })
    const router = createRouter({
      routeTree: createOpenMspRouteTree(),
      history,
    })

    const host = document.createElement("div")
    document.body.appendChild(host)
    const root = createRoot(host)

    await act(async () => {
      await router.load()
      root.render(
        <QueryClientProvider client={queryClient}>
          <RouterProvider router={router} />
        </QueryClientProvider>,
      )
    })
    await waitForText(host, "FB-INC-1042 Timeline")

    // W14: Blast Radius & Agent Execution query errors show explicit failure badges, NOT "0 Services Impacted" / "IDLE"!
    await waitForText(host, "Impact Query Failed")
    await waitForText(host, "Execution Query Failed")
    expect(host.textContent).not.toContain("0 Services Impacted")
    expect(host.textContent).not.toContain("IDLE")

    // W20: Pressing bare "a" on document.body outside queue MUST NOT acknowledge!
    await act(async () => {
      document.body.dispatchEvent(
        new KeyboardEvent("keydown", { key: "a", bubbles: true }),
      )
    })
    expect(capturedTransitions.length).toBe(0)

    // W01: Open Edit proposal modal -> unchanged/empty/whitespace/invalid JSON disables button & blocks submit
    const modifyBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Edit proposal",
    )!
    expect(modifyBtn).toBeDefined()
    await act(async () => {
      modifyBtn.click()
    })
    const amendSubmitBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.includes("Save and reset votes"),
    ) as HTMLButtonElement
    expect(amendSubmitBtn).toBeDefined()
    expect(amendSubmitBtn.disabled).toBe(true)

    const modalTextarea =
      host.querySelector<HTMLTextAreaElement>("dialog textarea")!
    const original = JSON.parse(modalTextarea.value) as Record<string, string>
    expect(modalTextarea.getAttribute("aria-invalid")).toBe("false")
    await act(async () => {
      setControlValue(
        modalTextarea,
        JSON.stringify({
          ...original,
          expected_current_revision: "something-else",
        }),
      )
    })
    expect(amendSubmitBtn.disabled).toBe(true)
    expect(modalTextarea.getAttribute("aria-invalid")).toBe("true")
    expect(host.textContent).toContain("requires a new evaluation")
    // Whitespace-only must stay disabled & programmatic submit MUST NOT call decideApprovalRequest
    await act(async () => {
      setControlValue(modalTextarea, "   ")
    })
    expect(amendSubmitBtn.disabled).toBe(true)
    await act(async () => {
      modalTextarea
        .closest("form")!
        .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    expect(capturedDecisions.length).toBe(0)

    // Valid modified JSON -> enables button & sends amendOnly: true, approved: false!
    await act(async () => {
      setControlValue(
        modalTextarea,
        JSON.stringify({ ...original, target_revision: "9c1e222" }),
      )
    })
    expect(amendSubmitBtn.disabled).toBe(false)
    await act(async () => {
      modalTextarea
        .closest("form")!
        .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    expect(capturedDecisions.length).toBe(1)
    expect(capturedDecisions[0]?.["amendOnly"]).toBe(true)
    expect(capturedDecisions[0]?.["approved"]).toBe(false)
    expect(capturedDecisions[0]?.["approvalRequestId"]).toBe(
      DEMO_IDS.approvalApr501,
    )

    // A mismatched receipt cannot dismiss the review or replace a live ticket.
    const resolveButton = (label: string) =>
      Array.from(host.querySelectorAll("button")).find(
        (b) => b.textContent?.trim() === label,
      )!
    const ticket = () => workItemsCollection.get(DEMO_IDS.workItemFjordBank1042)!
    await act(async () => resolveButton("Resolve ticket…").click())
    expect(capturedTransitions).toHaveLength(0)
    const summary = host.querySelector<HTMLTextAreaElement>("dialog textarea")!
    await act(async () => setControlValue(summary, "  Checkout recovered  "))
    await act(async () => resolveButton("Resolve ticket").click())
    await waitForText(host, "Could not confirm the change")
    expect(ticket().version).toBe(2n)
    expect(capturedTransitions.length).toBe(1)
    expect(capturedTransitions[0]).toMatchObject({
      expectedVersion: 2n,
      statusChangeReason: "Checkout recovered",
      targetLifecycleState: "RESOLVED",
    })
    expect(capturedTransitions[0]?.idempotencyKey).toBeTruthy()
    expect(summary.value.trim()).toBe("Checkout recovered")
    await act(async () => resolveButton("Retry change").click())
    expect(capturedTransitions).toHaveLength(2)
    expect(capturedTransitions[1]).toEqual(capturedTransitions[0])
    await act(async () => {
      await vi.waitFor(() => expect(ticket()).toMatchObject({
        lifecycleState: "RESOLVED",
        version: 3n,
        visibility: VisibilityTier.PUBLIC_REQUESTER,
      }))
    })

    // W07: Note draft on FB-INC-1042 does NOT leak onto OL-ORD-2018 when switching via W19 route navigation!
    const noteArea = host.querySelector<HTMLTextAreaElement>(
      'textarea[placeholder="Diagnostic finding or client update"]',
    )!
    await act(async () => {
      setControlValue(noteArea, "Private draft for FB-INC-1042")
    })
    expect(noteArea.value).toBe("Private draft for FB-INC-1042")

    const submitNote = () =>
      noteArea
        .closest("form")!
        .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    await act(async () => {
      submitNote()
    })
    await waitForText(host, "note reply lost")
    await act(async () => {
      submitNote()
      submitNote()
    })
    expect(capturedNotes).toHaveLength(2)
    expect(capturedNotes[0]!["idempotencyKey"]).toBeTruthy()
    expect(capturedNotes[1]).toEqual(capturedNotes[0])
    await act(async () => {
      setControlValue(noteArea, "Newer diagnosis")
    })
    await act(async () => {
      releaseNote()
    })
    await waitForText(host, "Posted timeline note")
    expect(noteArea.value).toBe("Newer diagnosis")
    expect(
      Array.from(host.querySelectorAll("button")).some(
        (b) => b.textContent === "Resolve ticket…",
      ),
    ).toBe(false)

    // W19: Navigating to OL-ORD-2018 with q="" clears stale FB-INC-1042 filter & shows OL-ORD-2018!
    await act(async () => {
      await router.navigate({
        to: "/triage",
        search: { item: DEMO_IDS.workItemOsloOrder2018, q: "" },
      })
    })
    await waitForText(host, "OL-ORD-2018 Timeline")
    const progress = host.querySelector<HTMLDetailsElement>("details[open]")
    expect(progress?.textContent).toContain("Service order · 2 items")
    expect(progress?.textContent).toContain("ns-route-opt-stg")
    expect(progress?.textContent).toContain("iam-route-opt-logs")
    const orderRow = host.querySelector("tr[data-selected=true]")!
    await act(async () => {
      orderRow.dispatchEvent(
        new KeyboardEvent("keydown", { key: "a", bubbles: true }),
      )
    })
    expect(capturedTransitions).toHaveLength(2)
    expect(host.textContent).toContain("Fulfillment manages order status")
    const noteAreaAfterSwitch = host.querySelector<HTMLTextAreaElement>(
      'textarea[placeholder="Diagnostic finding or client update"]',
    )!
    expect(noteAreaAfterSwitch.value).toBe("")

    // W20: Focusing queue row and pressing "j" updates aria-selected AND real DOM focus!
    const tbodyRows = Array.from(
      host.querySelectorAll("tbody tr"),
    ) as Array<HTMLTableRowElement>
    expect(tbodyRows.length).toBeGreaterThanOrEqual(2)
    await act(async () => {
      tbodyRows[0]!.click()
      tbodyRows[0]!.focus()
    })
    await act(async () => {
      tbodyRows[0]!.dispatchEvent(
        new KeyboardEvent("keydown", { key: "j", bubbles: true }),
      )
    })
    expect(tbodyRows[1]!.getAttribute("aria-selected")).toBe("true")
    expect(document.activeElement).toBe(tbodyRows[1]!)

    // A user filter supersedes an excluded selection. A later history
    // entry that omits both keys must reset both, even with no new data.
    const filter = host.querySelector<HTMLInputElement>(
      "main input[type=search]",
    )!
    await act(async () => {
      setControlValue(filter, "no matching work item")
    })
    await waitForText(host, "No matching work items")
    expect(router.state.location.search).toEqual({ q: "no matching work item" })
    expect(host.textContent).not.toContain(
      "is unavailable in the current tenant",
    )
    const setPriority = (item: WorkItemRow, priority: number) =>
      workItemsCollection.update(item.id, (draft) => {
        draft.priority = priority
      })
    const incident = workItemsCollection.get(DEMO_IDS.workItemFjordBank1042)!
    const order = workItemsCollection.get(DEMO_IDS.workItemOsloOrder2018)!
    await act(async () => {
      setPriority(order, 0)
      setPriority(incident, 1)
      await router.navigate({ to: "/triage", search: {} })
    })
    expect(filter.value).toBe("")
    expect(host.querySelectorAll("tbody tr").length).toBeGreaterThanOrEqual(2)

    // The initial ticket follows the priority sort. A missing proto3
    // priority sorts last in either direction. A live update must not
    // move the agent to another ticket mid-draft.
    const queue = () => Array.from(host.querySelectorAll("tr[aria-selected]"))
    const prioritySort = Array.from(
      host.querySelectorAll<HTMLButtonElement>("thead th button"),
    ).find((button) => button.textContent?.includes("Priority"))!
    expect(queue()[0]?.textContent).toContain(incident.displayKey)
    expect(queue()[0]?.getAttribute("aria-selected")).toBe("true")
    expect(queue().at(-1)?.textContent).toContain(order.displayKey)
    expect(host.textContent).not.toContain("P0")
    await act(async () => {
      prioritySort.click()
    })
    expect(queue().at(-1)?.textContent).toContain(order.displayKey)
    await act(async () => {
      setPriority(order, 1)
      setPriority(incident, 4)
    })
    expect(host.textContent).toContain("FB-INC-1042 Timeline")

    // W19: Unavailable target item shows explicit warning banner
    await act(async () => {
      await router.navigate({
        to: "/triage",
        search: { item: "non-existent-item-999", q: "" },
      })
    })
    await waitForText(host, "non-existent-item-999 is unavailable")

    // W07: In-flight WorkItemAttachmentsPanel download link for Ticket A resolving after switching to Ticket B MUST NOT render on Ticket B!
    await act(async () => {
      root.render(
        <QueryClientProvider client={queryClient}>
          <WorkItemAttachmentsPanel
            displayKey="Ticket"
            tenantId={DEMO_IDS.tenantFjordBank}
            workItemId={DEMO_IDS.workItemFjordBank1042}
            persona={PERSONA_PRESETS[0]!}
          />
        </QueryClientProvider>,
      )
    })
    await waitForText(host, "Download")
    const dlBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Download",
    )!
    await act(async () => {
      dlBtn.click()
    })
    // Switch panel to Ticket B before Ticket A's download RPC resolves
    await act(async () => {
      root.render(
        <QueryClientProvider client={queryClient}>
          <WorkItemAttachmentsPanel
            displayKey="Ticket"
            tenantId={DEMO_IDS.tenantFjordBank}
            workItemId={DEMO_IDS.workItemOsloOrder2018}
            persona={PERSONA_PRESETS[0]!}
          />
        </QueryClientProvider>,
      )
    })
    await act(async () => {
      resolveDelayedDownload("https://s3.openmsp.example/ticket-a-secret.log")
    })
    expect(canceledDownload).toBe(true)
    expect(host.querySelector('a[href*="ticket-a-secret"]')).toBeNull()
    expect(host.textContent).not.toContain("Download ready for")

    // W20: BlastRadiusGraph renders accessible textual Dependency Relationships list with zero arrows/em dashes
    await act(async () => {
      root.render(
        <BlastRadiusGraph
          nodes={[
            create(SidGraphNodeSchema, {
              tenantId: DEMO_IDS.tenantFjordBank,
              sidUri: "sid:cfs:fjordbank:payments",
              sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
              subtype: "PaymentCFS",
              displayName: "Instant Checkout",
              requireClientProdCosign: true,
            }),
            create(SidGraphNodeSchema, {
              tenantId: DEMO_IDS.tenantFjordBank,
              sidUri:
                "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
              sidLayer: SidEntityLayer.RESOURCE,
              subtype: "Deployment",
              displayName: "deploy/checkout-api",
            }),
          ]}
          edges={[
            create(SidGraphEdgeSchema, {
              subjectTenantId: DEMO_IDS.tenantFjordBank,
              sourceUri: "sid:cfs:fjordbank:payments",
              predicate: "DEPENDS_ON",
              objectTenantId: DEMO_IDS.tenantFjordBank,
              targetUri:
                "sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api",
            }),
          ]}
          impactedServices={[]}
          primaryTenantId={DEMO_IDS.tenantFjordBank}
          primaryResourceUri="sid:resource:k8s:fjord-prod:prod-payments/deploy/checkout-api"
        />,
      )
    })
    const relList = host.querySelector("ul")
    expect(relList).not.toBeNull()
    expect(relList?.textContent).toContain("Instant Checkout")
    expect(relList?.textContent).toContain("DEPENDS_ON")
    expect(relList?.textContent).toContain("deploy/checkout-api")
    expect(relList?.textContent).not.toMatch(/→|—/)

    await act(async () => {
      root.unmount()
    })
    host.remove()
  })

  it("enforces ClientPortal W02 503 draft preservation, W07 org-scoped drafts, W15 requester CFS + optional service + terminal states + vanished reconciliation, and W06/W16 router guards", async () => {
    const maja = PERSONA_PRESETS.find((p) => p.role === "client_requester")!
    await purgeAllSessionStateOnUnauthorizedOrLogout({ broadcast: false })
    setActiveRpcPersona(maja)

    let cfsQueriedByRequester = false
    const capturedCreateWorkItems: Array<Record<string, unknown>> = []
    let failCreateWith503 = true

    setCustomRpcClientsForTests({
      sync: {
        issueBrowserCacheSessionKey: async () => ({
          leaseExpiresAt: timestampFromMs(Date.now() + 900_000),
          aes256GcmKeyMaterial: new Uint8Array(32).fill(5),
          storeEpochId: "epoch-portal-req-1",
          tenantScopes: [
            { tenantId: DEMO_IDS.tenantOsloLogistics, ephemeralRamOnly: false },
          ],
        }),
        streamDeltas: async function* () {
          yield { deltas: [], updatedCursors: [] }
        },
      },
      party: {
        listAuthorizedTenants: async () => ({
          tenants: [
            {
              id: DEMO_IDS.tenantOsloLogistics,
              displayName: "Oslo Logistics AS",
              isProviderRootInfra: false,
              whiteLabelConfig: {
                brandName: "Oslo Logistics IT Portal",
                primaryColorHex: "#0369A1",
              },
            },
          ],
        }),
      },
      topology: {
        listPortalServices: async () => {
          cfsQueriedByRequester = true
          return {
            services: [
              {
                tenantId: DEMO_IDS.tenantOsloLogistics,
                sidUri: "sid:cfs:oslologistics:fleet-routing",
                sidLayer: SidEntityLayer.CUSTOMER_FACING_SERVICE,
                displayName: "Nordic Fleet Dispatch API",
              },
            ],
          }
        },
      },
      catalog: {
        resolveEffectiveCatalog: async () => ({ effectiveCatalogSpecs: [] }),
        listTenantUsageStatements: async () => ({ statements: [] }),
      },
      operations: {
        listWorkItems: async () => ({
          page: { totalCount: 1n },
          items: [
            create(WorkItemSchema, {
              id: "closed-ticket-1",
              tenantId: DEMO_IDS.tenantOsloLogistics,
              displayKey: "OL-INC-500",
              kind: WorkItemKind.TROUBLE_TICKET,
              title: "Previously Closed Dispatch Blip",
              lifecycleState: "CLOSED",
              severity: SeverityLevel.MAJOR,
              priority: 2,
              visibility: VisibilityTier.PUBLIC_REQUESTER,
              impactedCfsUris: ["sid:cfs:oslologistics:fleet-routing"],
              version: 2n,
            }),
          ],
        }),
        listAttachments: async () => ({ attachments: [] }),
        createWorkItem: async (req: Record<string, unknown>) => {
          capturedCreateWorkItems.push(req)
          if (failCreateWith503) {
            throw new ConnectError("Control plane 503", Code.Unavailable)
          }
          return {
            workItem: create(WorkItemSchema, {
              id: "created-real-ticket-1",
              tenantId: String(req["tenantId"]),
              displayKey: "OL-INC-999",
              kind: WorkItemKind.TROUBLE_TICKET,
              title: String(req["title"]),
              lifecycleState: "OPEN",
              severity: SeverityLevel.MINOR,
              priority: 3,
              visibility: VisibilityTier.PUBLIC_REQUESTER,
              impactedCfsUris: (req["impactedCfsUris"] as Array<string>) ?? [],
              version: 1n,
            }),
          }
        },
      },
    } as never)

    await bootstrapSyncEngine({ force: true })

    // Pre-insert a stale vanished ticket to verify W15 reconciliation deletes it
    const vanishedRow: WorkItemRow = {
      id: "vanished-ticket-old",
      displayKey: "OL-OLD-1",
      tenantId: DEMO_IDS.tenantOsloLogistics,
      kind: WorkItemKind.TROUBLE_TICKET,
      title: "Vanished Deleted Ticket",
      descriptionMd: "",
      lifecycleState: "OPEN",
      severity: SeverityLevel.MINOR,
      priority: 3,
      visibility: VisibilityTier.PUBLIC_REQUESTER,
      assignedTeamId: "",
      primaryResourceUri: "",
      impactedCfsUris: [],
      slaTimers: [],
      orderItems: [],
      version: 1n,
    }
    upsertCollectionRow(workItemsCollection, vanishedRow)

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    const portalHistory = createMemoryHistory({ initialEntries: ["/portal"] })
    const portalRouter = createRouter({
      routeTree: createOpenMspRouteTree(),
      history: portalHistory,
    })

    const host = document.createElement("div")
    document.body.appendChild(host)
    const root = createRoot(host)

    await act(async () => {
      await portalRouter.load()
      root.render(
        <QueryClientProvider client={queryClient}>
          <RouterProvider router={portalRouter} />
        </QueryClientProvider>,
      )
    })
    await waitForText(host, "Nordic Fleet Dispatch API")
    await waitForText(host, "OL-INC-500")

    // A closed ticket is not evidence of a current incident or service health.
    expect(cfsQueriedByRequester).toBe(true)
    expect(host.textContent).not.toContain("Open incident")
    // Bootstrap already supplied OL-INC-500. Only the next list can remove
    // the stale ticket inserted after bootstrap.
    await act(async () => {
      await vi.waitFor(() =>
        expect(workItemsCollection.has("vanished-ticket-old")).toBe(false),
      )
    })

    // Open support ticket composer
    const openTicketBtn = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Open a ticket",
    )!
    await act(async () => {
      openTicketBtn.click()
    })

    const summaryInput = host.querySelector<HTMLInputElement>(
      'input[placeholder="API gateway timeout in staging"]',
    )!
    await act(async () => {
      setControlValue(summaryInput, "Gateway 503 during peak checkout")
    })

    // W02: Submitting on 503 preserves draft, keeps composer open, shows error alert, and mints ZERO fake tickets!
    await act(async () => {
      summaryInput
        .closest("form")!
        .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    await waitForText(host, "Could not confirm the ticket. Your draft is here.")
    expect(summaryInput.value).toBe("Gateway 503 during peak checkout")
    expect(host.textContent).not.toContain("ORD-")

    // W15: Retry when service recovers with "No specific service" -> impactedCfsUris is [] (NEVER sid:cfs:<tenant>:default!)
    failCreateWith503 = false
    await act(async () => {
      summaryInput
        .closest("form")!
        .dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }))
    })
    await waitForText(host, "Opened Support Ticket OL-INC-999")
    const lastCreateReq =
      capturedCreateWorkItems[capturedCreateWorkItems.length - 1]!
    expect(lastCreateReq["impactedCfsUris"]).toEqual([])
    expect(capturedCreateWorkItems).toHaveLength(2)
    expect(capturedCreateWorkItems[0]?.idempotencyKey).toBeTruthy()
    expect(lastCreateReq).toEqual(capturedCreateWorkItems[0])

    // W15 direct reconciliation check
    await reconcileRequesterWorkItems(DEMO_IDS.tenantOsloLogistics)
    expect(workItemsCollection.has("created-real-ticket-1")).toBe(false)

    // W07: Switching organization in ClientPortal isolates support drafts by (actorId, tenantId)!
    setCustomRpcClientsForTests(null)
    await enableTestDemoMode(true)
    await act(async () => {
      await switchActivePersonaAndPurgeCaches(PERSONA_PRESETS[0]!)
      await bootstrapSyncEngine({ force: true })
    })
    const orgPortalHistory = createMemoryHistory({
      initialEntries: ["/portal"],
    })
    const orgPortalRouter = createRouter({
      routeTree: createOpenMspRouteTree(),
      history: orgPortalHistory,
    })
    await act(async () => {
      await orgPortalRouter.load()
      root.render(
        <QueryClientProvider client={queryClient}>
          <RouterProvider router={orgPortalRouter} />
        </QueryClientProvider>,
      )
    })
    await waitForText(host, "Organization")
    const openSupportBtn2 = Array.from(host.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Open a ticket",
    )!
    await act(async () => {
      openSupportBtn2.click()
    })
    const orgDraftInput = host.querySelector<HTMLInputElement>(
      'input[placeholder="API gateway timeout in staging"]',
    )!
    await act(async () => {
      setControlValue(orgDraftInput, "FjordBank-only private draft")
    })
    expect(orgDraftInput.value).toBe("FjordBank-only private draft")

    const orgLabel = Array.from(host.querySelectorAll("label")).find(
      (l) => l.textContent?.trim() === "Organization",
    )
    const orgSelect = orgLabel?.htmlFor
      ? (document.getElementById(orgLabel.htmlFor) as HTMLSelectElement | null)
      : null
    expect(orgSelect).not.toBeNull()
    await act(async () => {
      orgSelect!.value = DEMO_IDS.tenantOsloLogistics
      orgSelect!.dispatchEvent(new Event("change", { bubbles: true }))
    })
    const orgDraftAfterSwitch = host.querySelector<HTMLInputElement>(
      'input[placeholder="API gateway timeout in staging"]',
    )!
    expect(orgDraftAfterSwitch.value).toBe("")

    // W06 & W16: Verify aggregate selection, cross-tab storage logout, and bootstrap 503 retry screen!
    const baseTree = createOpenMspRouteTree()
    const history = createMemoryHistory({ initialEntries: ["/triage"] })
    const router = createRouter({ routeTree: baseTree, history })
    await act(async () => {
      await router.load()
      root.render(
        <QueryClientProvider client={queryClient}>
          <RouterProvider router={router} />
        </QueryClientProvider>,
      )
    })
    await waitForText(host, "All authorized tenants")
    expect(host.querySelector<HTMLSelectElement>("header select")!.value).toBe("ALL")

    // W16: Cross-tab storage event ("openmsp:session-event") immediately signs out this tab!
    await act(async () => {
      window.dispatchEvent(
        new StorageEvent("storage", {
          key: "openmsp:session-event",
          newValue: JSON.stringify({
            type: "SESSION_PURGED",
            sourceTabId: "other-remote-tab",
            reason: "expired",
            ts: Date.now(),
          }),
        }),
      )
      await new Promise((r) => setTimeout(r, 40))
    })
    await waitForText(host, "Your OpenMSP session expired")
    expect(getSessionState().status).toBe("EXPIRED")

    // W16: Bootstrap 503 exception renders explicit Could not connect to OpenMSP retry screen!
    await enableTestDemoMode(false)
    const origFetch = globalThis.fetch
    globalThis.fetch = (async () =>
      new Response("Service Unavailable", { status: 503 })) as typeof fetch
    try {
      await act(async () => {
        await bootstrapSyncEngine({ force: true }).catch(() => {})
      })
      await waitForText(host, "Could not connect to OpenMSP")
      expect(host.textContent).toContain("Retry connection")
    } finally {
      globalThis.fetch = origFetch
    }

    await act(async () => {
      root.unmount()
    })
    host.remove()
  })

  it("renders all 9 lazy-loaded TanStack Router StyleX routes for MSP operators and enforces role route guards for client_requester", async () => {
    await enableTestDemoMode(true)
    await switchActivePersonaAndPurgeCaches(PERSONA_PRESETS[0]!)
    await bootstrapSyncEngine({ force: true })
    const history = createMemoryHistory({ initialEntries: ["/triage"] })
    const router = createRouter({
      routeTree: createOpenMspRouteTree(),
      history,
    })
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })

    const host = document.createElement("div")
    document.body.appendChild(host)
    const root = createRoot(host)

    await act(async () => {
      await router.load()
      root.render(
        <QueryClientProvider client={queryClient}>
          <RouterProvider router={router} />
        </QueryClientProvider>,
      )
    })
    await waitForText(host, "Triage Queue")

    // 1. /triage
    const primaryNav = host.querySelector('nav[aria-label="Primary"]')
    expect(primaryNav).not.toBeNull()
    expect(
      primaryNav?.querySelector('a[aria-current="page"]')?.textContent,
    ).toBe("Triage")
    expect(host.textContent).toContain("Triage Queue")

    const routeChecks: ReadonlyArray<{
      readonly path: string
      readonly expectedText: string
    }> = [
      {
        path: "/on-call",
        expectedText: "Incident pages",
      },
      { path: "/topology", expectedText: "Blast Radius & Changes" },
      { path: "/knowledge", expectedText: "Choose a tenant to browse" },
      {
        path: "/blueprints-sla",
        expectedText: "Published blueprint",
      },
      { path: "/integrations", expectedText: "Connector Bindings" },
      {
        path: "/governance-audit",
        expectedText: "S3 Object Lock WORM Merkle Anchors",
      },
      { path: "/portal", expectedText: "Service catalog" },
      { path: "/auth/callback", expectedText: "Sign-in failed" },
    ]

    for (const check of routeChecks) {
      await act(async () => {
        await router.navigate({ to: check.path })
      })
      await waitForText(host, check.expectedText)
      if (check.path === "/blueprints-sla") await waitForText(host, "Publish blueprint")
    }

    // Switch to client_requester and attempt to navigate to /triage -> role guard redirects/renders Client Portal!
    const maja = PERSONA_PRESETS.find((p) => p.role === "client_requester")!
    await act(async () => {
      await switchActivePersonaAndPurgeCaches(maja)
    })
    const reqHistory = createMemoryHistory({ initialEntries: ["/triage"] })
    const reqRouter = createRouter({
      routeTree: createOpenMspRouteTree(),
      history: reqHistory,
    })
    await act(async () => {
      await reqRouter.load()
      root.render(
        <QueryClientProvider client={queryClient}>
          <RouterProvider router={reqRouter} />
        </QueryClientProvider>,
      )
    })
    await waitForText(host, "Service catalog")
    expect(host.textContent).not.toContain("OpenMSP Command Console")

    await switchActivePersonaAndPurgeCaches(PERSONA_PRESETS[0]!)
    await act(async () => {
      root.unmount()
    })
    host.remove()
  })
})
