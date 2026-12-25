import {
  BlueprintSchemaUnsupportedError,
  type NormalizedBlueprintPropertySpec as Property,
  type JsonSchemaPropertySpec,
  type NormalizedBlueprintSchema,
  conjoinFormats,
  mergeFields,
  parseAndNormalizeBlueprintSchema,
  validateBlueprintPropertyValue,
} from "./validation.js"

const lower = (first?: number, second?: number) =>
  first !== undefined && second !== undefined && first < second

function widensBounds(base: Property, patch: Property) {
  return (
    lower(patch.minimum, base.minimum) ||
    lower(patch.exclusiveMinimum, base.minimum) ||
    lower(patch.exclusiveMinimum, base.exclusiveMinimum) ||
    (patch.minimum !== undefined &&
      base.exclusiveMinimum !== undefined &&
      patch.minimum <= base.exclusiveMinimum) ||
    lower(base.maximum, patch.maximum) ||
    lower(base.maximum, patch.exclusiveMaximum) ||
    lower(base.exclusiveMaximum, patch.exclusiveMaximum) ||
    (patch.maximum !== undefined &&
      base.exclusiveMaximum !== undefined &&
      patch.maximum >= base.exclusiveMaximum) ||
    lower(patch.minLength, base.minLength) ||
    lower(base.maxLength, patch.maxLength) ||
    lower(patch.minItems, base.minItems) ||
    lower(base.maxItems, patch.maxItems)
  )
}

function checkNarrowing(name: string, base: Property, patch: Property) {
  if (base.type === "integer" && patch.type === "number")
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" must remain an integer`)
  if (patch.format && conjoinFormats(name, base.format, patch.format) !== patch.format)
    throw new BlueprintSchemaUnsupportedError(
      `Field "${name}" cannot change format from "${base.format}" to "${patch.format}"`,
    )
  if (widensBounds(base, patch))
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" cannot widen the published bounds`)
  for (const value of patch.enum ?? []) {
    const error = validateBlueprintPropertyValue(name, base, false, value)
    if (error)
      throw new BlueprintSchemaUnsupportedError(
        `Override choice ${JSON.stringify(value)}: ${error}`,
      )
  }
  if (base.items && patch.items) checkNarrowing(`${name}.items`, base.items, patch.items)
}

// Keep normalized defaults out of the wire document. Empty pattern lists
// and false uniqueness flags on every scalar can exhaust the schema limit.
function fieldSchema(prop: Property): JsonSchemaPropertySpec {
  const { items, anyOf, oneOf, allOf, patterns, uniqueItems, ...field } = prop
  return {
    ...field,
    items: items && fieldSchema(items),
    anyOf: anyOf?.map(fieldSchema),
    oneOf: oneOf?.map(fieldSchema),
    allOf: allOf?.map((group) => ({
      anyOf: group.anyOf?.map(fieldSchema),
      oneOf: group.oneOf?.map(fieldSchema),
    })),
    patterns: patterns.length > 1 ? patterns : undefined,
    uniqueItems: uniqueItems || undefined,
  }
}

export function applyOverride(
  base: NormalizedBlueprintSchema,
  raw: string | Record<string, unknown>,
) {
  const patch = parseAndNormalizeBlueprintSchema(raw)
  if (base.additionalProperties === false && patch.additionalProperties === true)
    throw new BlueprintSchemaUnsupportedError(
      "A tenant override cannot enable additionalProperties",
    )
  for (const [name, prop] of patch.properties) {
    const prior = base.properties.get(name)
    if (prior) checkNarrowing(name, prior, prop)
  }
  const merged = mergeFields(base, patch)
  for (const key of patch.required) {
    if (!merged.properties.has(key))
      throw new BlueprintSchemaUnsupportedError(`Tenant override requires unknown field "${key}"`)
  }
  const json = JSON.stringify({
    ...base.annotations,
    type: "object",
    properties: merged.properties.size
      ? Object.fromEntries(
          Array.from(merged.properties, ([key, value]) => [key, fieldSchema(value)]),
        )
      : undefined,
    required: merged.required.size ? [...merged.required] : undefined,
    additionalProperties: merged.additionalProperties,
  })
  // The expanded document must still fit in a catalog entry and be
  // readable without the base or tenant's local definitions.
  parseAndNormalizeBlueprintSchema(json)
  return json
}

/** Returns the standalone schema displayed to the ordering tenant. */
export function mergeBlueprintOverride(baseJson: string, patchJson: string): string {
  const base = parseAndNormalizeBlueprintSchema(baseJson)
  const patch = patchJson.trim()
  if (!patch || patch === "{}") return baseJson
  return applyOverride(base, patch)
}
