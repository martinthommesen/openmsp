import { Effect, Either, Layer, Redacted, Schema } from "effect"
import { describe, expect, it } from "vitest"

import {
  canonicalizeJcs,
  chunkGraphAssertions,
  defineMcpTool,
  executeGatedMcpTool,
  makeLocalHmacCapabilityVerifierLayer,
  makeScopedMemorySecretVaultLayer,
  mintLocalHmacCapabilityToken,
  resolveAndValidateOutboundUrl,
  SecretVault,
  validateOutboundEndpointUrl,
} from "../src/index.js"

describe("@openmsp/connector-sdk", () => {
  it("blocks cloud IMDS, IPv4-mapped/NAT64 IPv6, trailing-dot FQDN, userinfo, and DNS-rebinding SSRF bypasses", async () => {
    const blockedOnAllPlanes = [
      "http://169.254.169.254/latest/meta-data/",
      "http://168.63.129.16/machine",
      "http://[::ffff:169.254.169.254]/latest/meta-data/",
      "http://[64:ff9b::169.254.169.254]/latest",
      "http://metadata.google.internal./computeMetadata/v1/",
      "https://user:pass@api.datadoghq.eu/api/v2/events",
    ]
    for (const url of blockedOnAllPlanes) {
      const res = Effect.runSync(Effect.either(validateOutboundEndpointUrl(url, "EDGE_MTLS")))
      expect(Either.isLeft(res), `expected ${url} to be blocked on EDGE_MTLS`).toBe(true)
    }

    const blockedOnControlPlane = [
      "http://openmsp-openbao.openmsp.svc.cluster.local.:8200",
      "http://openmsp-openbao:8200",
      "http://localhost.:8080",
      "http://[::ffff:127.0.0.1]:8080",
      "http://0x7f000001:8080",
      "http://0.0.0.0:8080",
      "http://100.64.0.10:9090",
      "http://[fd12:3456::1]:9090",
      "http://[fe80::1]:9090",
    ]
    for (const url of blockedOnControlPlane) {
      const res = Effect.runSync(
        Effect.either(validateOutboundEndpointUrl(url, "CONTROL_PLANE")),
      )
      expect(Either.isLeft(res), `expected ${url} to be blocked on CONTROL_PLANE`).toBe(
        true,
      )
    }

    const privateOnEdge = Effect.runSync(
      Effect.either(
        validateOutboundEndpointUrl("https://10.42.10.15:9090/api/v1/query", "EDGE_MTLS"),
      ),
    )
    expect(Either.isRight(privateOnEdge)).toBe(true)

    // DNS rebinding guard: public hostname resolving to IMDS / loopback is blocked
    const rebindAttempt = await Effect.runPromise(
      Effect.either(
        resolveAndValidateOutboundUrl(
          "https://webhook.evil-rebind.example/hook",
          "CONTROL_PLANE",
          async () => [{ address: "169.254.169.254", family: 4 }],
        ),
      ),
    )
    expect(Either.isLeft(rebindAttempt)).toBe(true)

    const validPublicDns = await Effect.runPromise(
      Effect.either(
        resolveAndValidateOutboundUrl(
          "https://api.datadoghq.eu/api/v2/logs",
          "CONTROL_PLANE",
          async () => [{ address: "3.233.158.10", family: 4 }],
        ),
      ),
    )
    expect(Either.isRight(validPublicDns)).toBe(true)
  })

  it("cryptographically verifies single-use JTI capability tokens, rejects replay/hash tampering, and isolates tenant secrets", async () => {
    const signingSecret = "unit-test-hmac-capability-secret-key-32b"
    const rollbackTool = defineMcpTool({
      name: "argocd.rollbackToRevision",
      description: "Reverts an ArgoCD app",
      mutationClass: "state_mutation",
      inputSchema: Schema.Struct({
        target_sid_uri: Schema.String,
        revision: Schema.String,
      }),
      outputSchema: Schema.Struct({
        syncedRevision: Schema.String,
        usedTokenPrefix: Schema.String,
      }),
      resolveTargetUris: (i) => [i.target_sid_uri],
      execute: (ctx, input) =>
        Effect.gen(function* () {
          const vault = yield* SecretVault
          const lease = yield* vault.leaseSecret(
            ctx.tenantId,
            ctx.secretRefUri,
            ctx.executionPlane,
          )
          const tok = Redacted.value(lease.value)["token"] ?? ""
          return {
            syncedRevision: input.revision,
            usedTokenPrefix: tok.slice(0, 6),
          }
        }),
    })

    const testLayer = Layer.mergeAll(
      makeScopedMemorySecretVaultLayer({
        "openbao://kv/fjordbank/argocd": { token: "argocd-prod-secret" },
        "openbao://kv/oslologistics/argocd": { token: "oslo-other-secret" },
      }),
      makeLocalHmacCapabilityVerifierLayer(signingSecret),
    )

    const validInput = {
      target_sid_uri: "sid:resource:k8s:deploy/checkout-api",
      revision: "7f3d901",
    }

    // 1. Missing capability token -> rejected
    const unauth = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          rollbackTool,
          {
            tenantId: "tenant-fjordbank",
            connectorBindingId: "conn-fb-argocd",
            executionPlane: "EDGE_MTLS",
            secretRefUri: "openbao://kv/fjordbank/argocd",
          },
          validInput,
        ).pipe(Effect.provide(testLayer)),
      ),
    )
    expect(Either.isLeft(unauth)).toBe(true)

    // 2. Forged unsigned capability token string -> rejected by HMAC verification
    const forged = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          rollbackTool,
          {
            tenantId: "tenant-fjordbank",
            connectorBindingId: "conn-fb-argocd",
            executionPlane: "EDGE_MTLS",
            secretRefUri: "openbao://kv/fjordbank/argocd",
            actionCapabilityToken: Redacted.make("forged.token"),
          },
          validInput,
        ).pipe(Effect.provide(testLayer)),
      ),
    )
    expect(Either.isLeft(forged)).toBe(true)

    // 3. Signed single-use JTI token bound to JCS input hash -> succeeds once
    const minted = mintLocalHmacCapabilityToken(signingSecret, {
      tenantId: "tenant-fjordbank",
      mcpToolName: "argocd.rollbackToRevision",
      canonicalInputJson: canonicalizeJcs({
        revision: "7f3d901",
        target_sid_uri: "sid:resource:k8s:deploy/checkout-api",
      }),
    })

    const ok = await Effect.runPromise(
      executeGatedMcpTool(
        rollbackTool,
        {
          tenantId: "tenant-fjordbank",
          connectorBindingId: "conn-fb-argocd",
          executionPlane: "EDGE_MTLS",
          secretRefUri: "openbao://kv/fjordbank/argocd",
          actionCapabilityToken: minted.token,
        },
        validInput,
      ).pipe(Effect.provide(testLayer)),
    )
    expect(ok.syncedRevision).toBe("7f3d901")
    expect(ok.usedTokenPrefix).toBe("argocd")

    // 4. Replaying the exact same single-use JTI token -> rejected
    const replay = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          rollbackTool,
          {
            tenantId: "tenant-fjordbank",
            connectorBindingId: "conn-fb-argocd",
            executionPlane: "EDGE_MTLS",
            secretRefUri: "openbao://kv/fjordbank/argocd",
            actionCapabilityToken: minted.token,
          },
          validInput,
        ).pipe(Effect.provide(testLayer)),
      ),
    )
    expect(Either.isLeft(replay)).toBe(true)

    // 5. Cross-tenant secret lease attempt -> rejected by SecretVault
    const crossTenantMint = mintLocalHmacCapabilityToken(signingSecret, {
      tenantId: "tenant-fjordbank",
      mcpToolName: "argocd.rollbackToRevision",
      canonicalInputJson: canonicalizeJcs(validInput),
    })
    const crossTenantSecret = await Effect.runPromise(
      Effect.either(
        executeGatedMcpTool(
          rollbackTool,
          {
            tenantId: "tenant-fjordbank",
            connectorBindingId: "conn-fb-argocd",
            executionPlane: "EDGE_MTLS",
            secretRefUri: "openbao://kv/oslologistics/argocd",
            actionCapabilityToken: crossTenantMint.token,
          },
          validInput,
        ).pipe(Effect.provide(testLayer)),
      ),
    )
    expect(Either.isLeft(crossTenantSecret)).toBe(true)

    expect(chunkGraphAssertions([1, 2, 3, 4, 5], 2.9)).toEqual([[1, 2], [3, 4], [5]])
    expect(chunkGraphAssertions([1, 2, 3], Number.NaN)).toEqual([[1, 2, 3]])
  })
})
