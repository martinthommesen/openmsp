import { canonicalizeJsonForCompare } from "./json_compare"

function objectInput(text: string): Record<string, unknown> | undefined {
  const value: unknown = JSON.parse(text)
  if (typeof value === "object" && value !== null && !Array.isArray(value))
    return value as Record<string, unknown>
}

const targetFields = [
  "target_sid_uri",
  "target_tenant_id",
  "target_resource_uri",
  "affected_resource_uri",
  "sid_uri",
  "target_uris",
  "expected_current_revision",
  "expected_resource_version",
] as const

type Amendment =
  | { valid: false; errorMessage: string | null }
  | { valid: true; canonical: string; errorMessage: null }

// The server also checks current policy, connector routing and required voters.
// Report the changes that always require a new evaluation before submitting.
export function validateAmendmentDraft(
  draft: string,
  original: string,
): Amendment {
  if (draft === original) return { valid: false, errorMessage: null }
  if (!draft.trim())
    return { valid: false, errorMessage: "Enter the revised tool input." }
  let next: Record<string, unknown> | undefined
  let current: Record<string, unknown> | undefined
  try {
    next = objectInput(draft)
  } catch {
    return {
      valid: false,
      errorMessage: "Check the JSON syntax before submitting.",
    }
  }
  if (!next)
    return { valid: false, errorMessage: "Tool input must be a JSON object." }
  try {
    current = objectInput(original)
  } catch {
    current = undefined
  }
  if (!current)
    return {
      valid: false,
      errorMessage:
        "The original proposal could not be read. Refresh the request.",
    }
  for (const field of targetFields) {
    if (
      canonicalizeJsonForCompare(current[field]) !==
      canonicalizeJsonForCompare(next[field])
    )
      return {
        valid: false,
        errorMessage: `Changing ${field} requires a new evaluation. Restore the original value to continue.`,
      }
  }
  const canonical = canonicalizeJsonForCompare(next)
  if (canonical === canonicalizeJsonForCompare(current))
    return {
      valid: false,
      errorMessage:
        "Change a value in the tool input. Formatting changes alone have no effect.",
    }
  return { valid: true, canonical, errorMessage: null }
}
