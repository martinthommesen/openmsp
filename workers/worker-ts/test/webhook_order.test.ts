import { create } from "@bufbuild/protobuf"
import {
  makeScopedMemorySecretVaultLayer,
  safeConnectorFetch,
} from "@openmsp/connector-sdk"
import {
  AdvanceServiceOrderOperationResponseSchema,
  makeWebRpcLayer,
  newUuidV7,
} from "@openmsp/rpc-contracts"
import { Effect } from "effect"
import { beforeEach, expect, it, vi } from "vitest"
import { prepareProvider } from "../src/temporal/provisioners.js"
import type { OrderRun } from "../src/temporal/contracts.js"

vi.mock("@openmsp/connector-sdk", async (original) => ({
  ...(await original<typeof import("@openmsp/connector-sdk")>()),
  safeConnectorFetch: vi.fn(),
}))
vi.mock("../src/temporal/bindings.js", () => ({
  requireControlPlaneBinding: ({ tenantId }: { tenantId: string }) =>
    Effect.succeed({
      secretRefUri: "openbao://tenants/" + tenantId + "/orders",
      configPayloadJson:
        '{"endpoint_url":"https://orders.example.test/fulfill"}',
    }),
}))

const tenant = newUuidV7()
const operation = newUuidV7()

function submit(raw: string, compensate: boolean) {
  const run: OrderRun = {
    tenantId: tenant,
    workItemId: newUuidV7(),
    agentExecutionId: newUuidV7(),
    compensate,
    item: {
      itemCode: "subscription",
      orderAction: "modify",
      blueprintId: newUuidV7(),
      targetCfsUri: "sid:cfs:tenant:plan",
      reliesOnItemCodes: [],
      plan: { provisioner: "webhook" },
    },
  }
  const state = create(AdvanceServiceOrderOperationResponseSchema, {
    operationId: operation,
    connectorBindingId: newUuidV7(),
    provisioner: "webhook",
    item: { serviceCharacteristicsJson: raw },
    receipt: { reference: "new" },
    prior: {
      receipt: { reference: "old" },
      characteristicsJson: '{"quota":9223372036854775807}',
    },
  })
  return Effect.runPromise(
    Effect.gen(function* () {
      const send = yield* prepareProvider(run, state, false)
      return yield* send(state, () => Effect.void)
    }).pipe(
      Effect.scoped,
      Effect.provide(
        makeScopedMemorySecretVaultLayer({
          ["openbao://tenants/" + tenant + "/orders"]: { token: "local" },
        }),
      ),
      Effect.provide(makeWebRpcLayer({ baseUrl: "https://unused.invalid" })),
    ),
  )
}

beforeEach(() => {
  vi.mocked(safeConnectorFetch)
    .mockReset()
    .mockImplementation((request) =>
      Effect.succeed({
        status: 200,
        finalUrl: "https://orders.example.test/fulfill",
        headers: {},
        bodyText: JSON.stringify({
          operation_id: request.headers?.["X-OpenMSP-Idempotency-Key"],
          outcome: "applied",
          reference: "receipt",
        }),
      }),
    )
})

it("delivers the original integer values for both modify and restore", async () => {
  const raw = '{"quota":9007199254740993,"nested":[-9223372036854775808]}'
  await submit(raw, false)
  await submit(raw, true)
  const sends = vi.mocked(safeConnectorFetch).mock.calls
  expect(sends[0]?.[0].body).toContain('"characteristics":' + raw)
  expect(sends[1]?.[0].body).toContain(
    '"characteristics":{"quota":9223372036854775807}',
  )
})
it.each(["[1]", "null", "{"])(
  "never sends invalid characteristics as an empty object (%s)",
  async (raw) => {
    await expect(submit(raw, false)).rejects.toThrow(/characteristics/i)
    expect(safeConnectorFetch).not.toHaveBeenCalled()
  },
)
