import { DefaultFailureConverter } from "@temporalio/common"

/**
 * Encrypts Temporal `Failure` `message` and `stack_trace` fields inside
 * `ProtoFailure.encodedAttributes` via `OpenMspTenantPayloadCodec` (`M3H-Q2` / `H-03`),
 * interoperating 1:1 with Go `temporal.NewTenantFailureConverter`.
 */
export const failureConverter = new DefaultFailureConverter({
  encodeCommonAttributes: true,
})
