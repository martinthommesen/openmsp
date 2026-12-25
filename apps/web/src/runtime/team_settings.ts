import { isUuid } from "@openmsp/rpc-contracts"
import { callbackError, secretError } from "./integration_config"

export function teamSlugError(raw: string) {
  const slug = raw.trim().toLowerCase()
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(slug) || isUuid(slug))
    return "Use 1–63 letters a–z or digits, with hyphens between them. Choose a slug different from a UUID."
}
export function pagingErrors(
  tenant: string,
  webhook: string,
  reference: string,
) {
  return {
    webhook: callbackError(webhook),
    reference:
      reference.trim() && !webhook.trim()
        ? "Enter a webhook address or clear the signing reference."
        : secretError(tenant, reference),
  }
}
