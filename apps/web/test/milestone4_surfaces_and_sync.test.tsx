// @vitest-environment jsdom
import { create } from "@bufbuild/protobuf"
import {
  DeltaKind,
  DEMO_IDS,
  type EntityDelta,
  EntityDeltaSchema,
  newUuidV7,
  type ScopeCollectionCursor,
  ScopeCollectionCursorSchema,
  SeverityLevel,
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
import { describe, expect, it } from "vitest"

import { DynamicBlueprintForm } from "../src/components/DynamicBlueprintForm"
import { createOpenMspRouteTree } from "../src/router"
import {
  applyEntityDelta,
  beginOidcPkceAuthorizeFlow,
  bootstrapSyncEngine,
  type BroadcastChannelLike,
  completeOidcPkceCallback,
  computePkceS256Challenge,
  deserializeRowWithBigInt,
  extractPersonaClaimsFromJwt,
  generatePkceCodeVerifier,
  getActiveRamCryptoKey,
  getOidcRamSession,
  inspectEncryptedEnvelopeMirror,
  inspectPersistedTokenLeakage,
  K8S_NAMESPACE_FORM_LAYOUT,
  K8S_NAMESPACE_JSON_SCHEMA,
  loadSealedDurableCursors,
  MultiTabSyncCoordinator,
  PERSONA_PRESETS,
  type PortableRowSnapshot,
  purgeAllSessionStateOnUnauthorizedOrLogout,
  refreshOidcRamSessionSilently,
  registerUiQueryCachePurgeListener,
  sanitizeInternalReturnPath,
  sealDurableCursorIfEligible,
  serializeRowWithBigInt,
  setControlPlaneAuthConfig,
  switchActivePersonaAndPurgeCaches,
  type SyncBroadcastMessage,
  uploadVerifiedWorkItemAttachment,
  validateAttachmentFileBeforeRead,
  type WebLockAcquireFn,
  type WorkItemRow,
  workItemsCollection,
} from "../src/runtime/openmsp_data"

;(
  globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }
).IS_REACT_ACT_ENVIRONMENT = true

const encodeJwtSegment = (obj: Record<string, unknown>): string =>
  btoa(JSON.stringify(obj))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "")

const makeFakeUnsignedJwt = (claims: Record<string, unknown>): string =>
  `${encodeJwtSegment({ alg: "EdDSA", typ: "JWT" })}.${encodeJwtSegment(claims)}.sig`

describe("Milestone 4 Web Runtime: Zero-localStorage OIDC PKCE, Multi-Tab Web-Lock Sync & 8 StyleX Routes", () => {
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
    expect(completed.session.role).toBe("msp_operator")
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
    ).rejects.toThrow(/Unknown or already-consumed/)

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

    // 401 / Logout cryptographic wipe zeroes RAM session, crypto key, collections, and IndexedDB envelopes
    await bootstrapSyncEngine({ force: true })
    expect(getActiveRamCryptoKey()).not.toBeNull()
    await purgeAllSessionStateOnUnauthorizedOrLogout({ broadcast: true })
    expect(getOidcRamSession()).toBeNull()
    expect(getActiveRamCryptoKey()).toBeNull()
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

  it("coordinates multi-tab leader failover via Web Locks + BroadcastChannel and guarantees zero post-TOMBSTONE_SCOPE cursor/query leaks", async () => {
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
    ) => {
      if (signal.aborted) return
      if (lockBusy) {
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
    const ephemeralTenants = new Set<string>([DEMO_IDS.tenantNordicDefense])
    const openedStreamCursorsByTab: Array<{
      readonly tab: string
      readonly cursors: ReadonlyArray<ScopeCollectionCursor>
    }> = []
    let tabBPurged = false

    const durableWorkItemId = newUuidV7()
    const ephemeralWorkItemId = newUuidV7()

    const makeTabAdapter = (
      tabLabel: string,
      rowsMap: Map<string, WorkItemRow>,
      batches: ReadonlyArray<{
        readonly deltas: ReadonlyArray<EntityDelta>
        readonly updatedCursors: ReadonlyArray<ScopeCollectionCursor>
      }>,
    ) => ({
      getActorId: () => DEMO_IDS.actorAstrid,
      getStoreEpochId: () => vault.storeEpochId,
      isEphemeralTenant: (tid: string) => ephemeralTenants.has(tid),
      applyDeltaAndProjectRow: async (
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
            slaRemainingSecs: 1800,
            slaClockRunning: true,
            orderItemCount: 0,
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
      },
      applyProjectedFollowerRow: async (snap: PortableRowSnapshot) => {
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
      },
      sealDurableCursor: (cur: {
        readonly tenantId: string
        readonly collection: SyncCollection
        readonly lastJetstreamSeq: string
      }) => {
        if (ephemeralTenants.has(cur.tenantId)) return Promise.resolve()
        return sealDurableCursorIfEligible(cur)
      },
      loadSealedDurableCursors,
      openDeltaStream: async function* (
        cursors: ReadonlyArray<ScopeCollectionCursor>,
        signal: AbortSignal,
      ) {
        openedStreamCursorsByTab.push({ tab: tabLabel, cursors })
        for (const b of batches) {
          if (signal.aborted) return
          yield b
        }
        await new Promise<void>((resolve) => {
          signal.addEventListener("abort", () => resolve(), { once: true })
        })
      },
      onRemoteSessionPurged: async () => {
        rowsMap.clear()
        if (tabLabel === "tab-B") tabBPurged = true
      },
    })

    const tabABatches = [
      {
        deltas: [
          create(EntityDeltaSchema, {
            jetstreamSeq: 42n,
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
            lastJetstreamSeq: 42n,
          }),
          create(ScopeCollectionCursorSchema, {
            tenantId: DEMO_IDS.tenantNordicDefense,
            collection: SyncCollection.WORK_ITEMS,
            lastJetstreamSeq: 7n,
          }),
        ],
      },
      // Second chunk: TOMBSTONE_SCOPE WITH a simultaneous updatedCursor for the tombstoned tenant!
      {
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
      },
    ]

    const tabA = new MultiTabSyncCoordinator({
      tabId: "tab-A",
      channelFactory: makeChannel,
      acquireLock: acquireSimulatedWebLock,
      adapter: makeTabAdapter("tab-A", tabARows, tabABatches),
    })
    const tabB = new MultiTabSyncCoordinator({
      tabId: "tab-B",
      channelFactory: makeChannel,
      acquireLock: acquireSimulatedWebLock,
      adapter: makeTabAdapter("tab-B", tabBRows, []),
    })

    tabA.start()
    tabB.start()
    await new Promise((r) => setTimeout(r, 50))

    // Only Tab A holds the Web Lock & opened a stream; Tab B received durable row and purged ephemeral row on TOMBSTONE_SCOPE!
    expect(tabA.isLeader).toBe(true)
    expect(tabB.isLeader).toBe(false)
    expect(openedStreamCursorsByTab.length).toBe(1)
    expect(tabBRows.get(durableWorkItemId)?.displayKey).toBe("FB-INC-2042")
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
    const sealedCursors = await loadSealedDurableCursors()
    expect(
      sealedCursors.some(
        (c) =>
          c.tenantId === DEMO_IDS.tenantFjordBank &&
          c.lastJetstreamSeq === "42",
      ),
    ).toBe(true)
    expect(
      inspectEncryptedEnvelopeMirror().some(
        (e) => e.tenantId === DEMO_IDS.tenantNordicDefense,
      ),
    ).toBe(false)

    // Close Tab A -> Tab B promotes to leader and resumes StreamDeltas from seq 42!
    tabA.stop()
    await new Promise((r) => setTimeout(r, 40))
    expect(tabB.isLeader).toBe(true)
    expect(openedStreamCursorsByTab.length).toBe(2)
    const tabBOpened = openedStreamCursorsByTab[1]!
    expect(tabBOpened.tab).toBe("tab-B")
    const fbCursor = tabBOpened.cursors.find(
      (c) => c.tenantId === DEMO_IDS.tenantFjordBank,
    )
    expect(fbCursor?.lastJetstreamSeq).toBe(42n)

    // Re-open Tab A as follower and broadcast SESSION_PURGED from Tab B
    let tabAPurged = false
    const tabA2 = new MultiTabSyncCoordinator({
      tabId: "tab-A2",
      channelFactory: makeChannel,
      acquireLock: acquireSimulatedWebLock,
      adapter: {
        ...makeTabAdapter("tab-A2", tabARows, []),
        onRemoteSessionPurged: async () => {
          tabARows.clear()
          tabAPurged = true
        },
      },
    })
    tabA2.start()
    tabB.broadcastSessionPurged()
    await new Promise((r) => setTimeout(r, 20))
    expect(tabAPurged).toBe(true)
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
                presignedPutUrl:
                  "https://s3.openmsp.example/openmsp-attachments/tenants/t1/attachments/att-test-1/clean.log",
                expectedSha256: req.sha256Digest,
              }),
              confirmAttachmentUpload: async () => ({
                attachment: {
                  id: "att-test-1",
                  filename: "clean.log",
                  sha256Digest: capturedPutHeaders["X-Amz-Content-Sha256"] ?? "",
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

  it("validates DynamicBlueprintForm post-interaction with aria-invalid, conditional aria-describedby, and mounted hidden TabPanels", async () => {
    const host = document.createElement("div")
    document.body.appendChild(host)
    const root = createRoot(host)
    let submittedPayload: Record<string, unknown> | null = null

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
              jsonSchema={K8S_NAMESPACE_JSON_SCHEMA}
              uiFormLayoutJson={K8S_NAMESPACE_FORM_LAYOUT}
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

    const slugInput = host.querySelector<HTMLInputElement>(
      'input[type="text"]',
    )!
    expect(slugInput).not.toBeNull()
    // Before blur/submit, untouched fields must NOT show premature errors
    expect(slugInput.getAttribute("aria-invalid")).toBe("false")
    expect(slugInput.getAttribute("aria-describedby")).toBeNull()

    // Submit with invalid uppercase slug -> sets aria-invalid="true" & aria-describedby
    const formEl = host.querySelector("form")!
    await act(async () => {
      formEl.dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true }),
      )
    })
    expect(slugInput.getAttribute("aria-invalid")).toBe("true")
    const errId = slugInput.getAttribute("aria-describedby")
    expect(errId).toBeTruthy()
    expect(host.querySelector(`#${CSS.escape(errId!)}`)?.textContent).toContain(
      "pattern",
    )
    expect(submittedPayload).toBeNull()

    // Fix slug value and re-submit -> clears error and invokes onSubmitValidated
    await act(async () => {
      const setter = Object.getOwnPropertyDescriptor(
        HTMLInputElement.prototype,
        "value",
      )?.set
      setter?.call(slugInput, "payments-staging")
      slugInput.dispatchEvent(new Event("input", { bubbles: true }))
      slugInput.dispatchEvent(new Event("change", { bubbles: true }))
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

    await act(async () => {
      root.unmount()
    })
    host.remove()
  })

  it("renders all 8 TanStack Router StyleX routes for MSP operators and enforces role route guards for client_requester", async () => {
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
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50))
    })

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
        expectedText: "Incident Pages & Durable Escalations",
      },
      { path: "/topology", expectedText: "Blast Radius & Changes" },
      { path: "/knowledge", expectedText: "Hybrid RRF Knowledge Search" },
      {
        path: "/blueprints-sla",
        expectedText: "Effective Tenant Catalog & Form Preview",
      },
      { path: "/integrations", expectedText: "Connector Bindings" },
      {
        path: "/governance-audit",
        expectedText: "S3 Object Lock WORM Merkle Anchors",
      },
      { path: "/portal", expectedText: "Conversational Intake & Catalog" },
      { path: "/auth/callback", expectedText: "OIDC Session Handshake" },
    ]

    for (const check of routeChecks) {
      await act(async () => {
        await router.navigate({ to: check.path })
      })
      await act(async () => {
        await new Promise((r) => setTimeout(r, 40))
      })
      expect(host.textContent).toContain(check.expectedText)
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
    await act(async () => {
      await new Promise((r) => setTimeout(r, 60))
    })
    expect(host.textContent).toContain("Conversational Intake & Catalog")
    expect(host.textContent).not.toContain("OpenMSP Command Console")

    await switchActivePersonaAndPurgeCaches(PERSONA_PRESETS[0]!)
    await act(async () => {
      root.unmount()
    })
    host.remove()
  })
})
