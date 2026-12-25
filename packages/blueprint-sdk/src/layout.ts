import {
  BlueprintSchemaUnsupportedError,
  isRecord,
  MAX_SCHEMA_BYTES,
  type NormalizedBlueprintSchema,
  utf8Encoder,
} from "./validation.js"

export interface BlueprintFormSection {
  readonly title: string
  readonly description?: string
  readonly fields: ReadonlyArray<string>
}

export class BlueprintLayoutError extends Error {
  override readonly name = "BlueprintLayoutError"
}

function parseLayout(raw: string): unknown[] {
  if (!raw) return []
  if (utf8Encoder.encode(raw).byteLength > MAX_SCHEMA_BYTES)
    throw new BlueprintLayoutError(`Form layout exceeds ${MAX_SCHEMA_BYTES} bytes.`)
  let layout: unknown
  try {
    layout = JSON.parse(raw)
  } catch {
    throw new BlueprintLayoutError("Enter a JSON object for the form layout or leave it blank.")
  }
  if (!isRecord(layout)) throw new BlueprintLayoutError("Form layout must be a JSON object.")
  for (const key of Object.keys(layout)) {
    if (key !== "sections")
      throw new BlueprintLayoutError(`Unknown layout key "${key}". Use "sections".`)
  }
  if (!Object.hasOwn(layout, "sections")) return []
  if (!Array.isArray(layout.sections))
    throw new BlueprintLayoutError('Use an array for "sections".')
  return layout.sections
}

/** Resolve field names against the full schema before rendering or publishing a form.
 * Fields may be omitted from the layout, including additions from tenant overrides. */
export function parseBlueprintLayout(
  raw: string,
  schema: NormalizedBlueprintSchema,
): readonly BlueprintFormSection[] {
  for (const name of schema.required) {
    if (!schema.properties.has(name))
      throw new BlueprintSchemaUnsupportedError(
        `Define the required field "${name}" in properties.`,
      )
  }
  const seen = new Set<string>()
  return parseLayout(raw.trim()).map((section, index) => {
    const label = `Section ${index + 1}`
    if (!isRecord(section)) throw new BlueprintLayoutError(`${label} must be an object.`)
    for (const key of Object.keys(section)) {
      if (key !== "title" && key !== "description" && key !== "fields")
        throw new BlueprintLayoutError(`${label} has an unknown key "${key}".`)
    }
    const { title, fields, description } = section
    if (typeof title !== "string" || !title.trim())
      throw new BlueprintLayoutError(`Give section ${index + 1} a title.`)
    if (description !== undefined && typeof description !== "string")
      throw new BlueprintLayoutError(`Use text for the description of "${title}".`)
    if (!Array.isArray(fields) || !fields.length)
      throw new BlueprintLayoutError(`List at least one field in "${title}".`)
    for (const field of fields) {
      if (typeof field !== "string" || !field.trim())
        throw new BlueprintLayoutError(`Use nonempty field names in "${title}".`)
      if (!schema.properties.has(field))
        throw new BlueprintLayoutError(
          `"${title}" refers to unknown field "${field}". Use a name from properties.`,
        )
      if (seen.has(field))
        throw new BlueprintLayoutError(
          `Field "${field}" appears more than once. List it in one section only.`,
        )
      seen.add(field)
    }
    return { title, fields, ...(description !== undefined && { description }) }
  })
}
