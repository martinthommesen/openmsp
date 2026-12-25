import {
  coerceBlueprintFieldValue,
  validateBlueprintPropertyValue,
  type NormalizedBlueprintPropertySpec as BlueprintPropertySpec,
  type NormalizedBlueprintSchema as ParsedBlueprintJsonSchema,
} from "@openmsp/blueprint-sdk"

interface ParsedBlueprintFormSection {
  readonly title: string
  readonly fields: ReadonlyArray<string>
}

const decodeRawLayoutSections = (
  raw: unknown,
): ReadonlyArray<ParsedBlueprintFormSection> | null => {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return null
  }
  const sectionsRaw = (raw as Record<string, unknown>)["sections"]
  if (!Array.isArray(sectionsRaw) || sectionsRaw.length === 0) {
    return null
  }
  const out: Array<ParsedBlueprintFormSection> = []
  for (const item of sectionsRaw) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      return null
    }
    const sec = item as Record<string, unknown>
    if (typeof sec["title"] !== "string" || !Array.isArray(sec["fields"])) {
      return null
    }
    if (!sec["fields"].every((f) => typeof f === "string")) {
      return null
    }
    out.push({
      title: sec["title"],
      fields: sec["fields"] as Array<string>,
    })
  }
  return out
}

export const parseBlueprintLayoutSections = (
  rawLayoutJson: string,
  schema: ParsedBlueprintJsonSchema,
): ReadonlyArray<ParsedBlueprintFormSection> => {
  const allKeys = Array.from(schema.properties.keys())
  if (rawLayoutJson && rawLayoutJson.trim() !== "") {
    try {
      const parsed: unknown = JSON.parse(rawLayoutJson)
      const decodedSections = decodeRawLayoutSections(parsed)
      if (decodedSections && decodedSections.length > 0) {
        const covered = new Set<string>()
        const sections: Array<ParsedBlueprintFormSection> = []
        for (const sec of decodedSections) {
          const validFields = sec.fields.filter((f) => {
            if (covered.has(f) || !schema.properties.has(f)) return false
            covered.add(f)
            return true
          })
          if (validFields.length > 0) {
            sections.push({ title: sec.title, fields: validFields })
          }
        }
        const leftover = allKeys.filter((k) => !covered.has(k))
        if (leftover.length > 0) {
          sections.push({ title: "Additional Parameters", fields: leftover })
        }
        if (sections.length > 0) return sections
      }
    } catch {
      // Fall back to default flat section
    }
  }
  return allKeys.length > 0 ? [{ title: "Parameters", fields: allKeys }] : []
}

export const humanizeFieldKey = (key: string): string =>
  key.replace(/_/g, " ").replace(/\b\w/g, (ch) => ch.toUpperCase())

export const getUnionBranches = (
  spec: BlueprintPropertySpec,
): ReadonlyArray<BlueprintPropertySpec> =>
  spec.oneOf && spec.oneOf.length > 0
    ? spec.oneOf
    : spec.anyOf && spec.anyOf.length > 0
      ? spec.anyOf
      : []

const resolveBranchScalarType = (
  br: BlueprintPropertySpec,
): "string" | "integer" | "number" | "boolean" | "array" => {
  if (br.type) return br.type
  if (typeof br.const === "boolean") return "boolean"
  if (typeof br.const === "number") {
    return Number.isInteger(br.const) ? "integer" : "number"
  }
  if (
    br.minimum !== undefined ||
    br.maximum !== undefined ||
    br.exclusiveMinimum !== undefined ||
    br.exclusiveMaximum !== undefined
  ) {
    return "number"
  }
  if (br.items || br.minItems !== undefined || br.maxItems !== undefined) {
    return "array"
  }
  return "string"
}

export function scalarChoices(
  spec: BlueprintPropertySpec,
): readonly unknown[] | undefined {
  if (spec.enum) return spec.enum
  if (spec.const !== undefined) return [spec.const]
  const branches = getUnionBranches(spec)
  if (branches.length && branches.every((br) => br.const !== undefined))
    return branches.map((br) => br.const)
  if (spec.type === "boolean") return [true, false]
}

export const hasMixedUnionBranchTypes = (
  spec: BlueprintPropertySpec,
): boolean => {
  const branches = getUnionBranches(spec)
  if (branches.length < 2 || scalarChoices(spec)) return false
  const types = new Set(branches.map(resolveBranchScalarType))
  return types.size > 1
}

export const inferEffectiveControlSpec = (
  spec: BlueprintPropertySpec,
  selectedBranchIdx?: number,
): BlueprintPropertySpec => {
  const branches = getUnionBranches(spec)
  if (branches.length > 0 && hasMixedUnionBranchTypes(spec)) {
    const idx = Math.max(
      0,
      Math.min(branches.length - 1, selectedBranchIdx ?? 0),
    )
    return branches[idx]!
  }
  if (!spec.type && branches.length > 0 && !scalarChoices(spec)) {
    return {
      ...spec,
      type: resolveBranchScalarType(branches[0]!),
    }
  }
  return spec
}

const isOptionalEmptyRawValue = (
  spec: BlueprintPropertySpec,
  rawValue: unknown,
): boolean => {
  if (rawValue === undefined || rawValue === null) return true
  if (spec.type === "boolean") return false
  if (spec.type === "array") {
    if (Array.isArray(rawValue)) return rawValue.length === 0
    if (typeof rawValue === "string") return rawValue.trim() === ""
    return false
  }
  if (typeof rawValue === "string") return rawValue.trim() === ""
  return false
}

// Use the same coercion and error labels for blur, edits and submission.
export function readField(
  key: string,
  spec: BlueprintPropertySpec,
  required: boolean,
  raw: unknown,
  branch?: number,
): { error: string | null; value?: unknown } {
  const label = spec.title || humanizeFieldKey(key)
  const control = inferEffectiveControlSpec(spec, branch)
  const choices = scalarChoices(control)
  if (choices && raw === undefined)
    return { error: required ? "Choose an option." : null }
  if (!choices && !required && isOptionalEmptyRawValue(control, raw))
    return { error: null }
  const parsed =
    choices || (control.items?.enum && Array.isArray(raw))
      ? { ok: true as const, value: raw }
      : coerceBlueprintFieldValue(control, raw)
  if (!parsed.ok) return { error: parsed.error }
  if (control.items?.enum && Array.isArray(raw)) {
    const min = control.minItems,
      max = control.maxItems
    if (min !== undefined && raw.length < min)
      return {
        error:
          min === 1
            ? "Select at least one option."
            : `Select at least ${min} options.`,
      }
    if (max !== undefined && raw.length > max)
      return {
        error:
          max === 1
            ? "Select only one option."
            : `Select at most ${max} options.`,
      }
  }
  const error = validateBlueprintPropertyValue(
    label,
    spec,
    required,
    parsed.value,
  )
  if (error && required && (raw === undefined || raw === null || raw === ""))
    return {
      error: control.enum ? "Choose an option." : label + " is required.",
    }
  return { error, value: parsed.value }
}

const formatInitialBranchIndex = (
  spec: BlueprintPropertySpec,
  val: unknown,
): number => {
  const branches = getUnionBranches(spec)
  if (branches.length < 2 || val === undefined) return 0
  const idx = branches.findIndex(
    (br) => validateBlueprintPropertyValue("", br, false, val) === null,
  )
  return idx >= 0 ? idx : 0
}

// TanStack Form interprets dots and brackets as paths. Address controls by
// their schema position and restore each literal name at the API boundary.
export function buildInitialValues(
  schema: ParsedBlueprintJsonSchema,
  prefilled?: Record<string, unknown>,
) {
  const values: Record<string, unknown> = {}
  const names = new Map<string, string>()
  const branchIndices: Record<string, number> = Object.create(null)
  for (const [key, spec] of schema.properties) {
    const name = "value" + names.size
    names.set(key, name)
    const supplied =
      prefilled && Object.hasOwn(prefilled, key) ? prefilled[key] : undefined
    const initial = spec.const ?? supplied ?? spec.default
    const branch = hasMixedUnionBranchTypes(spec)
      ? formatInitialBranchIndex(spec, initial)
      : 0
    branchIndices[key] = branch
    const control = inferEffectiveControlSpec(spec, branch)
    if (initial !== undefined) {
      values[name] =
        control.type === "array" &&
        !control.items?.enum &&
        Array.isArray(initial)
          ? initial.map(String).join(", ")
          : initial
    } else if (scalarChoices(control)) values[name] = undefined
    else if (control.type === "array" && control.items?.enum) values[name] = []
    else values[name] = ""
  }
  return { values, branchIndices, names }
}

export const describeBranchOption = (
  br: BlueprintPropertySpec,
  idx: number,
): string => {
  if (br.title) return br.title
  const t = resolveBranchScalarType(br)
  if (br.format) return `${t} (${br.format})`
  if (br.pattern) return `${t} (${br.pattern})`
  if (br.minimum !== undefined || br.maximum !== undefined) {
    return `${t} (${br.minimum ?? ""}..${br.maximum ?? ""})`
  }
  return `Option ${idx + 1} (${t})`
}
