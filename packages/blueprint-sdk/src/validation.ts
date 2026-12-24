const UUID_PATTERN =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/
const URI_SCHEME_PATTERN = /^[a-zA-Z][a-zA-Z0-9+.-]*$/
const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/
const EMAIL_PATTERN = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/
const MAX_SCHEMA_REF_DEPTH = 16
const MAX_REGEX_PATTERN_BYTES = 512
const MAX_SCHEMA_BYTES = 64 * 1024

const utf8Encoder = new TextEncoder()

export const SUPPORTED_ROOT_SCHEMA_KEYWORDS = new Set<string>([
  "$schema",
  "$id",
  "$ref",
  "$comment",
  "title",
  "description",
  "type",
  "properties",
  "required",
  "additionalProperties",
  "$defs",
  "definitions",
  "default",
  "examples",
])

export const SUPPORTED_PROPERTY_SCHEMA_KEYWORDS = new Set<string>([
  "$ref",
  "$comment",
  "type",
  "title",
  "description",
  "default",
  "examples",
  "const",
  "enum",
  "anyOf",
  "oneOf",
  "minLength",
  "maxLength",
  "pattern",
  "patterns",
  "format",
  "minimum",
  "maximum",
  "exclusiveMinimum",
  "exclusiveMaximum",
  "minItems",
  "maxItems",
  "uniqueItems",
  "items",
])

export type BlueprintScalarType = "string" | "integer" | "number" | "boolean" | "array"

export interface JsonSchemaPropertySpec {
  readonly $ref?: string
  readonly $comment?: string
  readonly type?: BlueprintScalarType | string
  readonly title?: string
  readonly description?: string
  readonly default?: unknown
  readonly examples?: ReadonlyArray<unknown>
  readonly const?: unknown
  readonly enum?: ReadonlyArray<unknown>
  readonly anyOf?: ReadonlyArray<JsonSchemaPropertySpec>
  readonly oneOf?: ReadonlyArray<JsonSchemaPropertySpec>
  readonly minLength?: number
  readonly maxLength?: number
  readonly pattern?: string
  readonly patterns?: ReadonlyArray<string>
  readonly format?: string
  readonly minimum?: number
  readonly maximum?: number
  readonly exclusiveMinimum?: number
  readonly exclusiveMaximum?: number
  readonly minItems?: number
  readonly maxItems?: number
  readonly uniqueItems?: boolean
  readonly items?: JsonSchemaPropertySpec
}

export interface NormalizedBlueprintPropertySpec {
  readonly type?: BlueprintScalarType
  readonly title?: string
  readonly description?: string
  readonly default?: unknown
  readonly examples?: ReadonlyArray<unknown>
  readonly const?: unknown
  readonly enum?: ReadonlyArray<unknown>
  readonly anyOf?: ReadonlyArray<NormalizedBlueprintPropertySpec>
  readonly oneOf?: ReadonlyArray<NormalizedBlueprintPropertySpec>
  readonly extraAnyOf?: ReadonlyArray<ReadonlyArray<NormalizedBlueprintPropertySpec>>
  readonly extraOneOf?: ReadonlyArray<ReadonlyArray<NormalizedBlueprintPropertySpec>>
  readonly minLength?: number
  readonly maxLength?: number
  readonly pattern?: string
  readonly patterns: ReadonlyArray<string>
  readonly format?: string
  readonly minimum?: number
  readonly maximum?: number
  readonly exclusiveMinimum?: number
  readonly exclusiveMaximum?: number
  readonly minItems?: number
  readonly maxItems?: number
  readonly uniqueItems: boolean
  readonly items?: NormalizedBlueprintPropertySpec
}

export interface NormalizedBlueprintSchema {
  readonly required: ReadonlySet<string>
  readonly additionalProperties: boolean
  readonly properties: ReadonlyMap<string, NormalizedBlueprintPropertySpec>
}

export interface BlueprintSchemaValidationSuccess {
  readonly ok: true
  readonly normalized: Record<string, unknown>
}

export interface BlueprintSchemaValidationFailure {
  readonly ok: false
  readonly errors: Readonly<Record<string, string>>
  readonly firstError: string
}

export type BlueprintSchemaValidationResult =
  | BlueprintSchemaValidationSuccess
  | BlueprintSchemaValidationFailure

export class BlueprintSchemaUnsupportedError extends Error {
  readonly unsupportedKeywords: ReadonlyArray<string>
  constructor(message: string, unsupportedKeywords: ReadonlyArray<string> = []) {
    super(message)
    this.name = "BlueprintSchemaUnsupportedError"
    this.unsupportedKeywords = unsupportedKeywords
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

/**
 * Counts Unicode code points (scalar values), matching Go's `utf8.RuneCountInString`
 * rather than JavaScript UTF-16 `.length` code units (`W18`).
 */
export const countUnicodeCodePoints = (value: string): number =>
  Array.from(value).length

const isHexCode = (code: number): boolean =>
  (code >= 0x30 && code <= 0x39) ||
  (code >= 0x41 && code <= 0x46) ||
  (code >= 0x61 && code <= 0x66)

const isAllowedRfc3986Code = (code: number): boolean => {
  if (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x30 && code <= 0x39)
  ) {
    return true
  }
  switch (code) {
    case 0x2d: // -
    case 0x2e: // .
    case 0x5f: // _
    case 0x7e: // ~
    case 0x3a: // :
    case 0x2f: // /
    case 0x3f: // ?
    case 0x23: // #
    case 0x5b: // [
    case 0x5d: // ]
    case 0x40: // @
    case 0x21: // !
    case 0x24: // $
    case 0x26: // &
    case 0x27: // '
    case 0x28: // (
    case 0x29: // )
    case 0x2a: // *
    case 0x2b: // +
    case 0x2c: // ,
    case 0x3b: // ;
    case 0x3d: // =
      return true
    default:
      return false
  }
}

/**
 * Validates an RFC 3986 URI with a valid scheme (including opaque URIs such as
 * `sid:cfs:fjordbank:payments` and `urn:example:123` without `//host`) while
 * rejecting spaces, control chars, illegal characters, missing schemes, empty
 * bodies, and malformed percent-encodings (`W18`, 1:1 parity with Go `isValidRFC3986URI`).
 */
export const isValidRfc3986Uri = (value: string): boolean => {
  if (value.length === 0) {
    return false
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i)
    if (code === 0x25) {
      if (
        i + 2 >= value.length ||
        !isHexCode(value.charCodeAt(i + 1)) ||
        !isHexCode(value.charCodeAt(i + 2))
      ) {
        return false
      }
      i += 2
      continue
    }
    if (!isAllowedRfc3986Code(code)) {
      return false
    }
  }
  const colonIdx = value.indexOf(":")
  if (colonIdx <= 0 || colonIdx >= value.length - 1) {
    return false
  }
  const scheme = value.slice(0, colonIdx)
  if (!URI_SCHEME_PATTERN.test(scheme)) {
    return false
  }
  const rest = value.slice(colonIdx + 1)
  const lowerScheme = scheme.toLowerCase()
  if (lowerScheme === "http" || lowerScheme === "https") {
    if (!rest.startsWith("//")) {
      return false
    }
    try {
      const parsed = new URL(value)
      return parsed.hostname.length > 0
    } catch {
      return false
    }
  }
  if (rest.startsWith("//")) {
    const afterSlashes = rest.slice(2)
    const slashIdx = afterSlashes.search(/[/?#]/)
    const authority = slashIdx === -1 ? afterSlashes : afterSlashes.slice(0, slashIdx)
    const pathPart = slashIdx === -1 ? "" : afterSlashes.slice(slashIdx)
    if (authority.length > 0) {
      return true
    }
    return lowerScheme === "file" && pathPart.length > 0
  }
  return rest.length > 0
}

export const isValidHostUrl = (value: string): boolean => {
  if (!isValidRfc3986Uri(value)) {
    return false
  }
  const colonIdx = value.indexOf(":")
  if (colonIdx <= 0 || !value.slice(colonIdx + 1).startsWith("//")) {
    return false
  }
  try {
    const parsed = new URL(value)
    return parsed.hostname.length > 0
  } catch {
    return false
  }
}

export const isValidHttpsUrl = (value: string): boolean => {
  if (!isValidRfc3986Uri(value)) {
    return false
  }
  try {
    const parsed = new URL(value)
    return parsed.protocol === "https:" && parsed.hostname.length > 0
  } catch {
    return false
  }
}

export const isValidUuid = (value: string): boolean => UUID_PATTERN.test(value)

export const isValidEmailAddress = (value: string): boolean => EMAIL_PATTERN.test(value)

export const isValidIsoDate = (value: string): boolean => {
  const match = ISO_DATE_PATTERN.exec(value)
  if (!match) {
    return false
  }
  const year = Number(match[1])
  const month = Number(match[2])
  const day = Number(match[3])
  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return false
  }
  const date = new Date(Date.UTC(year, month - 1, day))
  return (
    date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day
  )
}

export const typedUniqueItemKey = (value: unknown): string => {
  if (typeof value === "string") {
    return `s:${value}`
  }
  if (typeof value === "boolean") {
    return value ? "b:1" : "b:0"
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    if (Number.isInteger(value)) {
      return `i:${String(Math.trunc(value))}`
    }
    return `f:${String(value)}`
  }
  return `j:${JSON.stringify(value)}`
}

const schemaValuesEqual = (a: unknown, b: unknown): boolean => {
  if (typeof a === "string" && typeof b === "string") {
    return a === b
  }
  if (typeof a === "boolean" && typeof b === "boolean") {
    return a === b
  }
  if (typeof a === "number" && typeof b === "number") {
    return Number.isFinite(a) && Number.isFinite(b) && a === b
  }
  return false
}

const matchesAllowedList = (allowed: ReadonlyArray<unknown>, candidate: unknown): boolean =>
  allowed.some((item) => schemaValuesEqual(item, candidate))

const collectUniquePatterns = (inputs: ReadonlyArray<string | undefined>): ReadonlyArray<string> => {
  const out: Array<string> = []
  const seen = new Set<string>()
  for (const pat of inputs) {
    if (pat && !seen.has(pat)) {
      seen.add(pat)
      out.push(pat)
    }
  }
  return out
}

const parseLocalDefName = (ref: string): string => {
  const trimmed = ref.trim()
  let rawName = ""
  if (trimmed.startsWith("#/$defs/")) {
    rawName = trimmed.slice("#/$defs/".length)
  } else if (trimmed.startsWith("#/definitions/")) {
    rawName = trimmed.slice("#/definitions/".length)
  } else {
    throw new BlueprintSchemaUnsupportedError(
      `Unsupported or external $ref "${ref}" (only local #/$defs/<Name> is permitted)`,
      ["$ref"],
    )
  }
  if (!rawName || rawName.includes("/")) {
    throw new BlueprintSchemaUnsupportedError(`Unsupported nested $ref pointer "${ref}"`, ["$ref"])
  }
  return rawName.replace(/~1/g, "/").replace(/~0/g, "~")
}

const isRawObjectDef = (node: Record<string, unknown>): boolean =>
  node["type"] === "object" ||
  Object.hasOwn(node, "properties") ||
  Object.hasOwn(node, "required") ||
  Object.hasOwn(node, "additionalProperties")

const assertSupportedKeywords = (
  path: string,
  node: Record<string, unknown>,
  allowed: ReadonlySet<string>,
): void => {
  const unknown = Object.keys(node).filter((k) => !allowed.has(k))
  if (unknown.length > 0) {
    throw new BlueprintSchemaUnsupportedError(
      `${path} uses unsupported JSON Schema keyword(s): ${unknown.join(", ")}`,
      unknown,
    )
  }
}

const conjoinTypes = (
  field: string,
  a: BlueprintScalarType | undefined,
  b: BlueprintScalarType | undefined,
): BlueprintScalarType | undefined => {
  if (!a) return b
  if (!b || a === b) return a
  if ((a === "number" && b === "integer") || (a === "integer" && b === "number")) {
    return "integer"
  }
  throw new BlueprintSchemaUnsupportedError(
    `Field "${field}" has conflicting types "${a}" and "${b}"`,
  )
}

const conjoinFormats = (
  field: string,
  a: string | undefined,
  b: string | undefined,
): string | undefined => {
  if (!a) return b
  if (!b || a === b) return a
  if ((a === "uri" && (b === "url" || b === "https-url")) || (a === "url" && b === "https-url")) {
    return b
  }
  if ((b === "uri" && (a === "url" || a === "https-url")) || (b === "url" && a === "https-url")) {
    return a
  }
  throw new BlueprintSchemaUnsupportedError(
    `Field "${field}" has conflicting formats "${a}" and "${b}"`,
  )
}

const valueMatchesScalarType = (value: unknown, type: BlueprintScalarType | undefined): boolean => {
  if (!type) return true
  switch (type) {
    case "string":
      return typeof value === "string"
    case "boolean":
      return typeof value === "boolean"
    case "integer":
      return typeof value === "number" && Number.isFinite(value) && Number.isInteger(value)
    case "number":
      return typeof value === "number" && Number.isFinite(value)
    case "array":
      return Array.isArray(value)
  }
}

const hasNonLiteralConstraints = (spec: NormalizedBlueprintPropertySpec): boolean =>
  spec.minLength !== undefined ||
  spec.maxLength !== undefined ||
  spec.patterns.length > 0 ||
  spec.format !== undefined ||
  spec.minimum !== undefined ||
  spec.maximum !== undefined ||
  spec.exclusiveMinimum !== undefined ||
  spec.exclusiveMaximum !== undefined ||
  spec.minItems !== undefined ||
  spec.maxItems !== undefined ||
  spec.uniqueItems ||
  spec.items !== undefined

const extractPureLiteralUnion = (
  branches: ReadonlyArray<NormalizedBlueprintPropertySpec>,
  isOneOf: boolean,
): ReadonlyArray<unknown> | null => {
  if (branches.length === 0) return null
  const collected: Array<unknown> = []
  for (const br of branches) {
    if (
      hasNonLiteralConstraints(br) ||
      (br.extraAnyOf && br.extraAnyOf.length > 0) ||
      (br.extraOneOf && br.extraOneOf.length > 0)
    ) {
      return null
    }
    let branchLits: ReadonlyArray<unknown> | null = null
    if (br.const !== undefined && !br.enum && !br.anyOf && !br.oneOf) {
      branchLits = [br.const]
    } else if (br.enum && br.const === undefined && !br.anyOf && !br.oneOf) {
      branchLits = br.enum
    } else if (br.anyOf && br.const === undefined && !br.enum && !br.oneOf) {
      branchLits = extractPureLiteralUnion(br.anyOf, false)
    }
    if (!branchLits) {
      return null
    }
    for (const lv of branchLits) {
      if (br.type && !valueMatchesScalarType(lv, br.type)) {
        continue
      }
      if (matchesAllowedList(collected, lv)) {
        if (isOneOf) return null
        continue
      }
      collected.push(lv)
    }
  }
  return collected.length > 0 ? collected : null
}

const intersectLiteralArrays = (
  a: ReadonlyArray<unknown>,
  b: ReadonlyArray<unknown>,
): ReadonlyArray<unknown> => {
  const inter: Array<unknown> = []
  for (const av of a) {
    if (matchesAllowedList(b, av) && !matchesAllowedList(inter, av)) {
      inter.push(av)
    }
  }
  return inter
}

const maxOptNum = (a: number | undefined, b: number | undefined): number | undefined => {
  if (a === undefined) return b
  if (b === undefined) return a
  return Math.max(a, b)
}

const minOptNum = (a: number | undefined, b: number | undefined): number | undefined => {
  if (a === undefined) return b
  if (b === undefined) return a
  return Math.min(a, b)
}

const branchCompatibleWithType = (
  br: NormalizedBlueprintPropertySpec,
  targetType: BlueprintScalarType,
): boolean => {
  if (br.type) {
    try {
      conjoinTypes("", br.type, targetType)
      return true
    } catch {
      return false
    }
  }
  if (br.const !== undefined) {
    return valueMatchesScalarType(br.const, targetType)
  }
  if (br.enum && br.enum.length > 0) {
    return br.enum.some((ev) => valueMatchesScalarType(ev, targetType))
  }
  if (br.anyOf && br.anyOf.length > 0) {
    return br.anyOf.some((sub) => branchCompatibleWithType(sub, targetType))
  }
  if (br.oneOf && br.oneOf.length > 0) {
    return br.oneOf.some((sub) => branchCompatibleWithType(sub, targetType))
  }
  if (br.minLength !== undefined || br.maxLength !== undefined || br.patterns.length > 0 || br.format) {
    return targetType === "string"
  }
  if (
    br.minimum !== undefined ||
    br.maximum !== undefined ||
    br.exclusiveMinimum !== undefined ||
    br.exclusiveMaximum !== undefined
  ) {
    return targetType === "number" || targetType === "integer"
  }
  if (br.items || br.minItems !== undefined || br.maxItems !== undefined || br.uniqueItems) {
    return targetType === "array"
  }
  return true
}

const validateNormalizedPropertyDef = (
  name: string,
  spec: NormalizedBlueprintPropertySpec,
): void => {
  if (spec.anyOf) {
    spec.anyOf.forEach((br, idx) => validateNormalizedPropertyDef(`${name}.anyOf[${idx}]`, br))
  }
  if (spec.extraAnyOf) {
    spec.extraAnyOf.forEach((grp, gIdx) =>
      grp.forEach((br, idx) =>
        validateNormalizedPropertyDef(`${name}.anyOf[${gIdx + 1}][${idx}]`, br),
      ),
    )
  }
  if (spec.oneOf) {
    spec.oneOf.forEach((br, idx) => validateNormalizedPropertyDef(`${name}.oneOf[${idx}]`, br))
  }
  if (spec.extraOneOf) {
    spec.extraOneOf.forEach((grp, gIdx) =>
      grp.forEach((br, idx) =>
        validateNormalizedPropertyDef(`${name}.oneOf[${gIdx + 1}][${idx}]`, br),
      ),
    )
  }
  if (spec.const !== undefined) {
    const t = typeof spec.const
    if (t !== "string" && t !== "boolean" && t !== "number") {
      throw new BlueprintSchemaUnsupportedError(`Field "${name}" const value must be a primitive scalar`)
    }
  }
  for (const pat of spec.patterns) {
    if (utf8Encoder.encode(pat).byteLength > MAX_REGEX_PATTERN_BYTES) {
      throw new BlueprintSchemaUnsupportedError(
        `Field "${name}" regex pattern exceeds ${MAX_REGEX_PATTERN_BYTES} bytes`,
      )
    }
    try {
      new RegExp(pat)
    } catch (err) {
      throw new BlueprintSchemaUnsupportedError(
        `Field "${name}" has invalid regex pattern "${pat}": ${err instanceof Error ? err.message : String(err)}`,
      )
    }
  }
  if (spec.minLength !== undefined && spec.minLength < 0) {
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" minLength cannot be negative`)
  }
  if (spec.maxLength !== undefined && spec.maxLength < 0) {
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" maxLength cannot be negative`)
  }
  if (spec.minLength !== undefined && spec.maxLength !== undefined && spec.minLength > spec.maxLength) {
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" minLength > maxLength`)
  }
  if (spec.minItems !== undefined && spec.minItems < 0) {
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" minItems cannot be negative`)
  }
  if (spec.maxItems !== undefined && spec.maxItems < 0) {
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" maxItems cannot be negative`)
  }
  if (spec.minItems !== undefined && spec.maxItems !== undefined && spec.minItems > spec.maxItems) {
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" minItems > maxItems`)
  }
  if (spec.minimum !== undefined && spec.maximum !== undefined && spec.minimum > spec.maximum) {
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" minimum > maximum`)
  }
  if (
    spec.exclusiveMinimum !== undefined &&
    spec.exclusiveMaximum !== undefined &&
    spec.exclusiveMinimum >= spec.exclusiveMaximum
  ) {
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" exclusiveMinimum >= exclusiveMaximum`)
  }
  if (
    spec.minimum !== undefined &&
    spec.exclusiveMaximum !== undefined &&
    spec.minimum >= spec.exclusiveMaximum
  ) {
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" minimum >= exclusiveMaximum`)
  }
  if (
    spec.exclusiveMinimum !== undefined &&
    spec.maximum !== undefined &&
    spec.exclusiveMinimum >= spec.maximum
  ) {
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" exclusiveMinimum >= maximum`)
  }
  if (spec.items) {
    if (spec.items.type === "array") {
      throw new BlueprintSchemaUnsupportedError(`Field "${name}" array items cannot be nested arrays`)
    }
    validateNormalizedPropertyDef(`${name}.items`, spec.items)
  }
}

export const conjoinNormalizedProperties = (
  name: string,
  target: NormalizedBlueprintPropertySpec,
  sibling: NormalizedBlueprintPropertySpec,
): NormalizedBlueprintPropertySpec => {
  const mergedType = conjoinTypes(name, target.type, sibling.type)
  const mergedFormat = conjoinFormats(name, target.format, sibling.format)
  const mergedPatterns = collectUniquePatterns([...target.patterns, ...sibling.patterns])
  const mergedItems =
    target.items && sibling.items
      ? conjoinNormalizedProperties(`${name}.items`, target.items, sibling.items)
      : (target.items ?? sibling.items)

  const literalSets: Array<ReadonlyArray<unknown>> = []
  const hasConst = target.const !== undefined || sibling.const !== undefined
  const anyOfGroups: Array<ReadonlyArray<NormalizedBlueprintPropertySpec>> = []
  const oneOfGroups: Array<ReadonlyArray<NormalizedBlueprintPropertySpec>> = []

  const collectSide = (side: NormalizedBlueprintPropertySpec): void => {
    if (side.const !== undefined) {
      literalSets.push([side.const])
    }
    if (side.enum && side.enum.length > 0) {
      literalSets.push(side.enum)
    }
    if (side.anyOf && side.anyOf.length > 0) {
      const pure = extractPureLiteralUnion(side.anyOf, false)
      if (pure) literalSets.push(pure)
      else anyOfGroups.push(side.anyOf)
    }
    for (const grp of side.extraAnyOf ?? []) {
      const pure = extractPureLiteralUnion(grp, false)
      if (pure) literalSets.push(pure)
      else if (grp.length > 0) anyOfGroups.push(grp)
    }
    if (side.oneOf && side.oneOf.length > 0) {
      const pure = extractPureLiteralUnion(side.oneOf, true)
      if (pure) literalSets.push(pure)
      else oneOfGroups.push(side.oneOf)
    }
    for (const grp of side.extraOneOf ?? []) {
      const pure = extractPureLiteralUnion(grp, true)
      if (pure) literalSets.push(pure)
      else if (grp.length > 0) oneOfGroups.push(grp)
    }
  }

  collectSide(target)
  collectSide(sibling)

  let mergedConst: unknown = undefined
  let mergedEnum: ReadonlyArray<unknown> | undefined = undefined
  if (literalSets.length > 0) {
    let inter = literalSets[0]!
    for (let i = 1; i < literalSets.length; i += 1) {
      inter = intersectLiteralArrays(inter, literalSets[i]!)
    }
    if (mergedType) {
      inter = inter.filter((lv) => valueMatchesScalarType(lv, mergedType))
    }
    if (inter.length === 0) {
      throw new BlueprintSchemaUnsupportedError(
        `Field "${name}" has empty enum/const intersection between $ref and sibling constraints`,
      )
    }
    if (inter.length === 1 && hasConst) {
      mergedConst = inter[0]
    } else {
      mergedEnum = inter
    }
  }

  const out: NormalizedBlueprintPropertySpec = {
    type: mergedType,
    title: sibling.title ?? target.title,
    description: sibling.description ?? target.description,
    default: sibling.default !== undefined ? sibling.default : target.default,
    examples: sibling.examples ?? target.examples,
    const: mergedConst,
    enum: mergedEnum,
    anyOf: anyOfGroups[0],
    extraAnyOf: anyOfGroups.length > 1 ? anyOfGroups.slice(1) : undefined,
    oneOf: oneOfGroups[0],
    extraOneOf: oneOfGroups.length > 1 ? oneOfGroups.slice(1) : undefined,
    minLength: maxOptNum(target.minLength, sibling.minLength),
    maxLength: minOptNum(target.maxLength, sibling.maxLength),
    pattern: mergedPatterns[0],
    patterns: mergedPatterns,
    format: mergedFormat,
    minimum: maxOptNum(target.minimum, sibling.minimum),
    maximum: minOptNum(target.maximum, sibling.maximum),
    exclusiveMinimum: maxOptNum(target.exclusiveMinimum, sibling.exclusiveMinimum),
    exclusiveMaximum: minOptNum(target.exclusiveMaximum, sibling.exclusiveMaximum),
    minItems: maxOptNum(target.minItems, sibling.minItems),
    maxItems: minOptNum(target.maxItems, sibling.maxItems),
    uniqueItems: target.uniqueItems || sibling.uniqueItems,
    items: mergedItems,
  }

  if (out.type) {
    const verifyCompat = (
      kind: string,
      grp: ReadonlyArray<NormalizedBlueprintPropertySpec>,
    ): void => {
      if (!grp.some((br) => branchCompatibleWithType(br, out.type!))) {
        throw new BlueprintSchemaUnsupportedError(
          `Field "${name}" ${kind} branches conflict with type "${out.type}"`,
        )
      }
    }
    if (out.anyOf) verifyCompat("anyOf", out.anyOf)
    for (const grp of out.extraAnyOf ?? []) verifyCompat("anyOf", grp)
    if (out.oneOf) verifyCompat("oneOf", out.oneOf)
    for (const grp of out.extraOneOf ?? []) verifyCompat("oneOf", grp)
  }

  validateNormalizedPropertyDef(name, out)
  if (out.const !== undefined) {
    const constErr = validateNormalizedScalarValue(name, out, out.const)
    if (constErr) {
      throw new BlueprintSchemaUnsupportedError(
        `Field "${name}" const violates conjoined constraints: ${constErr}`,
      )
    }
  }
  return out
}

const parseScalarType = (field: string, rawType: unknown): BlueprintScalarType | undefined => {
  if (rawType === undefined) return undefined
  if (
    rawType === "string" ||
    rawType === "integer" ||
    rawType === "number" ||
    rawType === "boolean" ||
    rawType === "array"
  ) {
    return rawType
  }
  throw new BlueprintSchemaUnsupportedError(
    `Field "${field}" uses unsupported JSON Schema type "${String(rawType)}"`,
  )
}

const normalizeRawPropertyNode = (
  name: string,
  node: Record<string, unknown>,
  propDefs: ReadonlyMap<string, Record<string, unknown>>,
  objDefNames: ReadonlySet<string>,
  visited: ReadonlySet<string>,
  depth: number,
): NormalizedBlueprintPropertySpec => {
  if (depth > MAX_SCHEMA_REF_DEPTH) {
    throw new BlueprintSchemaUnsupportedError(
      `Field "${name}" exceeds maximum $ref/union nesting depth (${MAX_SCHEMA_REF_DEPTH})`,
    )
  }
  assertSupportedKeywords(`Field "${name}"`, node, SUPPORTED_PROPERTY_SCHEMA_KEYWORDS)

  const refRaw = typeof node["$ref"] === "string" ? node["$ref"].trim() : ""
  if (refRaw !== "") {
    if (visited.has(refRaw)) {
      throw new BlueprintSchemaUnsupportedError(`Field "${name}" contains cyclic $ref "${refRaw}"`)
    }
    const defKey = parseLocalDefName(refRaw)
    if (objDefNames.has(defKey)) {
      throw new BlueprintSchemaUnsupportedError(
        `Field "${name}" cannot reference object definition "${refRaw}"`,
      )
    }
    const targetRaw = propDefs.get(defKey)
    if (!targetRaw) {
      throw new BlueprintSchemaUnsupportedError(`Field "${name}" has unresolved local $ref "${refRaw}"`)
    }
    const nextVisited = new Set(visited)
    nextVisited.add(refRaw)
    const resolvedTarget = normalizeRawPropertyNode(
      name,
      targetRaw,
      propDefs,
      objDefNames,
      nextVisited,
      depth + 1,
    )
    const { $ref: _ignored, ...siblingNode } = node
    const resolvedSibling = normalizeRawPropertyNode(
      name,
      siblingNode,
      propDefs,
      objDefNames,
      visited,
      depth + 1,
    )
    return conjoinNormalizedProperties(name, resolvedTarget, resolvedSibling)
  }

  const rawPatterns: Array<string | undefined> = []
  if (typeof node["pattern"] === "string") {
    rawPatterns.push(node["pattern"])
  }
  if (Array.isArray(node["patterns"])) {
    for (const p of node["patterns"]) {
      if (typeof p === "string") rawPatterns.push(p)
    }
  }
  const patterns = collectUniquePatterns(rawPatterns)

  const anyOf = Array.isArray(node["anyOf"])
    ? node["anyOf"].map((br, idx) => {
        if (!isRecord(br)) {
          throw new BlueprintSchemaUnsupportedError(`${name}.anyOf[${idx}] must be an object`)
        }
        return normalizeRawPropertyNode(
          `${name}.anyOf[${idx}]`,
          br,
          propDefs,
          objDefNames,
          visited,
          depth + 1,
        )
      })
    : undefined

  const oneOf = Array.isArray(node["oneOf"])
    ? node["oneOf"].map((br, idx) => {
        if (!isRecord(br)) {
          throw new BlueprintSchemaUnsupportedError(`${name}.oneOf[${idx}] must be an object`)
        }
        return normalizeRawPropertyNode(
          `${name}.oneOf[${idx}]`,
          br,
          propDefs,
          objDefNames,
          visited,
          depth + 1,
        )
      })
    : undefined

  let items: NormalizedBlueprintPropertySpec | undefined = undefined
  if (node["items"] !== undefined) {
    if (!isRecord(node["items"])) {
      throw new BlueprintSchemaUnsupportedError(`${name}.items must be a JSON Schema object`)
    }
    items = normalizeRawPropertyNode(
      `${name}.items`,
      node["items"],
      propDefs,
      objDefNames,
      visited,
      depth + 1,
    )
  }

  const spec: NormalizedBlueprintPropertySpec = {
    type: parseScalarType(name, node["type"]),
    title: typeof node["title"] === "string" ? node["title"] : undefined,
    description: typeof node["description"] === "string" ? node["description"] : undefined,
    default: node["default"],
    examples: Array.isArray(node["examples"]) ? node["examples"] : undefined,
    const: node["const"],
    enum: Array.isArray(node["enum"]) ? node["enum"] : undefined,
    anyOf,
    oneOf,
    minLength: typeof node["minLength"] === "number" ? node["minLength"] : undefined,
    maxLength: typeof node["maxLength"] === "number" ? node["maxLength"] : undefined,
    pattern: patterns[0],
    patterns,
    format: typeof node["format"] === "string" ? node["format"] : undefined,
    minimum: typeof node["minimum"] === "number" ? node["minimum"] : undefined,
    maximum: typeof node["maximum"] === "number" ? node["maximum"] : undefined,
    exclusiveMinimum:
      typeof node["exclusiveMinimum"] === "number" ? node["exclusiveMinimum"] : undefined,
    exclusiveMaximum:
      typeof node["exclusiveMaximum"] === "number" ? node["exclusiveMaximum"] : undefined,
    minItems: typeof node["minItems"] === "number" ? node["minItems"] : undefined,
    maxItems: typeof node["maxItems"] === "number" ? node["maxItems"] : undefined,
    uniqueItems: node["uniqueItems"] === true,
    items,
  }

  validateNormalizedPropertyDef(name, spec)
  return spec
}

const resolveRootObjectSchema = (
  rawObj: Record<string, unknown>,
  objDefs: ReadonlyMap<string, Record<string, unknown>>,
  propDefs: ReadonlyMap<string, Record<string, unknown>>,
  objDefNames: ReadonlySet<string>,
  visited: ReadonlySet<string>,
  depth: number,
): NormalizedBlueprintSchema => {
  if (depth > MAX_SCHEMA_REF_DEPTH) {
    throw new BlueprintSchemaUnsupportedError(
      `Blueprint root schema exceeds maximum $ref nesting depth (${MAX_SCHEMA_REF_DEPTH})`,
    )
  }
  assertSupportedKeywords("Root schema", rawObj, SUPPORTED_ROOT_SCHEMA_KEYWORDS)
  if (rawObj["type"] !== undefined && rawObj["type"] !== "object") {
    throw new BlueprintSchemaUnsupportedError(
      `Blueprint root schema type must be "object", got "${String(rawObj["type"])}"`,
    )
  }

  const ownProps = new Map<string, NormalizedBlueprintPropertySpec>()
  if (rawObj["properties"] !== undefined) {
    if (!isRecord(rawObj["properties"])) {
      throw new BlueprintSchemaUnsupportedError("Root schema properties must be an object")
    }
    for (const [key, rawProp] of Object.entries(rawObj["properties"])) {
      if (!isRecord(rawProp)) {
        throw new BlueprintSchemaUnsupportedError(`Property "${key}" must be a JSON Schema object`)
      }
      ownProps.set(
        key,
        normalizeRawPropertyNode(key, rawProp, propDefs, objDefNames, new Set(), 0),
      )
    }
  }
  const ownRequired = new Set<string>(
    Array.isArray(rawObj["required"])
      ? rawObj["required"].filter((r): r is string => typeof r === "string" && r.trim() !== "")
      : [],
  )
  const ownAdditionalProperties =
    typeof rawObj["additionalProperties"] === "boolean"
      ? rawObj["additionalProperties"]
      : undefined

  const refRaw = typeof rawObj["$ref"] === "string" ? rawObj["$ref"].trim() : ""
  if (refRaw === "") {
    return {
      required: ownRequired,
      additionalProperties: ownAdditionalProperties !== false,
      properties: ownProps,
    }
  }

  if (visited.has(refRaw)) {
    throw new BlueprintSchemaUnsupportedError(`Root schema contains cyclic $ref "${refRaw}"`)
  }
  const defKey = parseLocalDefName(refRaw)
  const targetRaw = objDefs.get(defKey)
  if (!targetRaw) {
    const propTarget = propDefs.get(defKey)
    if (propTarget) {
      throw new BlueprintSchemaUnsupportedError(
        `Blueprint root schema $ref "${refRaw}" must resolve to type "object", got "${String(propTarget["type"] ?? "")}"`,
      )
    }
    throw new BlueprintSchemaUnsupportedError(`Blueprint root schema has unresolved local $ref "${refRaw}"`)
  }
  const nextVisited = new Set(visited)
  nextVisited.add(refRaw)
  const resolvedTarget = resolveRootObjectSchema(
    targetRaw,
    objDefs,
    propDefs,
    objDefNames,
    nextVisited,
    depth + 1,
  )

  const mergedProps = new Map<string, NormalizedBlueprintPropertySpec>(resolvedTarget.properties)
  for (const [key, ownProp] of ownProps.entries()) {
    const existing = mergedProps.get(key)
    mergedProps.set(
      key,
      existing ? conjoinNormalizedProperties(key, existing, ownProp) : ownProp,
    )
  }
  const mergedRequired = new Set<string>(resolvedTarget.required)
  for (const req of ownRequired) {
    mergedRequired.add(req)
  }
  return {
    required: mergedRequired,
    additionalProperties: resolvedTarget.additionalProperties && ownAdditionalProperties !== false,
    properties: mergedProps,
  }
}

/**
 * Parses and normalizes a Blueprint JSON Schema string or object with strict
 * fail-closed keyword checking, root `$ref` flattening, and Draft 2020-12
 * logical-AND `$ref` + sibling evaluation (1:1 parity with Go `ParseAndValidateSchemaSpec`).
 */
export const parseAndNormalizeBlueprintSchema = (
  rawInput: string | Record<string, unknown>,
): NormalizedBlueprintSchema => {
  let rawObj: unknown
  if (typeof rawInput === "string") {
    const trimmed = rawInput.trim()
    if (trimmed === "" || trimmed === "{}") {
      return {
        required: new Set(),
        additionalProperties: true,
        properties: new Map(),
      }
    }
    if (utf8Encoder.encode(trimmed).byteLength > MAX_SCHEMA_BYTES) {
      throw new BlueprintSchemaUnsupportedError(`Blueprint schema exceeds ${MAX_SCHEMA_BYTES} bytes`)
    }
    rawObj = JSON.parse(trimmed)
  } else {
    rawObj = rawInput
  }

  if (!isRecord(rawObj)) {
    throw new BlueprintSchemaUnsupportedError("Blueprint JSON Schema must be a JSON object")
  }
  assertSupportedKeywords("Root schema", rawObj, SUPPORTED_ROOT_SCHEMA_KEYWORDS)

  const combinedRawDefs = new Map<string, Record<string, unknown>>()
  for (const defsKey of ["definitions", "$defs"] as const) {
    const rawDefs = rawObj[defsKey]
    if (rawDefs === undefined) continue
    if (!isRecord(rawDefs)) {
      throw new BlueprintSchemaUnsupportedError(`Root schema ${defsKey} must be an object`)
    }
    for (const [k, v] of Object.entries(rawDefs)) {
      if (!isRecord(v)) {
        throw new BlueprintSchemaUnsupportedError(`${defsKey}.${k} must be a JSON Schema object`)
      }
      combinedRawDefs.set(k, v)
    }
  }

  const objDefNames = new Set<string>()
  const aliasRefs = new Map<string, string>()
  for (const [k, v] of combinedRawDefs.entries()) {
    if (isRawObjectDef(v)) {
      objDefNames.add(k)
    } else if (typeof v["$ref"] === "string") {
      aliasRefs.set(k, v["$ref"].trim())
    }
  }
  let changed = true
  while (changed) {
    changed = false
    for (const [k, ref] of aliasRefs.entries()) {
      if (objDefNames.has(k)) continue
      try {
        const target = parseLocalDefName(ref)
        if (objDefNames.has(target)) {
          objDefNames.add(k)
          changed = true
        }
      } catch {
        // Caught during normal resolution
      }
    }
  }

  const objDefs = new Map<string, Record<string, unknown>>()
  const propDefs = new Map<string, Record<string, unknown>>()
  for (const [k, v] of combinedRawDefs.entries()) {
    if (objDefNames.has(k)) {
      objDefs.set(k, v)
    } else {
      propDefs.set(k, v)
    }
  }

  for (const [k, v] of propDefs.entries()) {
    normalizeRawPropertyNode(`$defs.${k}`, v, propDefs, objDefNames, new Set(), 0)
  }
  for (const [k, v] of objDefs.entries()) {
    resolveRootObjectSchema(
      v,
      objDefs,
      propDefs,
      objDefNames,
      new Set([`#/$defs/${k}`, `#/definitions/${k}`]),
      0,
    )
  }

  return resolveRootObjectSchema(rawObj, objDefs, propDefs, objDefNames, new Set(), 0)
}

const checkNumericConstraints = (
  name: string,
  spec: NormalizedBlueprintPropertySpec,
  num: number,
): string | null => {
  if (spec.minimum !== undefined && num < spec.minimum) {
    return `${name} must be at least ${spec.minimum}`
  }
  if (spec.maximum !== undefined && num > spec.maximum) {
    return `${name} must be at most ${spec.maximum}`
  }
  if (spec.exclusiveMinimum !== undefined && num <= spec.exclusiveMinimum) {
    return `${name} must be greater than ${spec.exclusiveMinimum}`
  }
  if (spec.exclusiveMaximum !== undefined && num >= spec.exclusiveMaximum) {
    return `${name} must be less than ${spec.exclusiveMaximum}`
  }
  return null
}

const validateAnyOfGroup = (
  name: string,
  branches: ReadonlyArray<NormalizedBlueprintPropertySpec>,
  val: unknown,
): string | null => {
  let firstErr: string | null = null
  for (let i = 0; i < branches.length; i += 1) {
    const err = validateNormalizedScalarValue(`${name}.anyOf[${i}]`, branches[i]!, val)
    if (err === null) {
      return null
    }
    if (firstErr === null) {
      firstErr = err
    }
  }
  return `Field "${name}" does not match any allowed anyOf branch (${firstErr ?? "no match"})`
}

const validateOneOfGroup = (
  name: string,
  branches: ReadonlyArray<NormalizedBlueprintPropertySpec>,
  val: unknown,
): string | null => {
  let matches = 0
  let firstErr: string | null = null
  for (let i = 0; i < branches.length; i += 1) {
    const err = validateNormalizedScalarValue(`${name}.oneOf[${i}]`, branches[i]!, val)
    if (err === null) {
      matches += 1
    } else if (firstErr === null) {
      firstErr = err
    }
  }
  if (matches !== 1) {
    if (matches === 0) {
      return `Field "${name}" does not match any oneOf branch (${firstErr ?? "no match"})`
    }
    return `Field "${name}" matched ${matches} oneOf branches (expected 1)`
  }
  return null
}

const validateNormalizedScalarValue = (
  name: string,
  spec: NormalizedBlueprintPropertySpec,
  val: unknown,
): string | null => {
  if (spec.const !== undefined && !schemaValuesEqual(spec.const, val)) {
    return `Field "${name}" must equal const ${String(spec.const)}`
  }
  if (spec.enum && spec.enum.length > 0 && !matchesAllowedList(spec.enum, val)) {
    return `Field "${name}" must be one of: ${spec.enum.map(String).join(", ")}`
  }
  if (spec.anyOf && spec.anyOf.length > 0) {
    const err = validateAnyOfGroup(name, spec.anyOf, val)
    if (err) return err
  }
  for (const grp of spec.extraAnyOf ?? []) {
    if (grp.length > 0) {
      const err = validateAnyOfGroup(name, grp, val)
      if (err) return err
    }
  }
  if (spec.oneOf && spec.oneOf.length > 0) {
    const err = validateOneOfGroup(name, spec.oneOf, val)
    if (err) return err
  }
  for (const grp of spec.extraOneOf ?? []) {
    if (grp.length > 0) {
      const err = validateOneOfGroup(name, grp, val)
      if (err) return err
    }
  }

  let fieldType = spec.type
  if (!fieldType) {
    const hasUnionOrLiteral =
      spec.const !== undefined ||
      (spec.enum && spec.enum.length > 0) ||
      (spec.anyOf && spec.anyOf.length > 0) ||
      (spec.oneOf && spec.oneOf.length > 0) ||
      (spec.extraAnyOf && spec.extraAnyOf.length > 0) ||
      (spec.extraOneOf && spec.extraOneOf.length > 0)
    if (hasUnionOrLiteral) {
      if (
        spec.minLength !== undefined ||
        spec.maxLength !== undefined ||
        spec.patterns.length > 0 ||
        spec.format !== undefined
      ) {
        fieldType = "string"
      } else if (
        spec.minimum !== undefined ||
        spec.maximum !== undefined ||
        spec.exclusiveMinimum !== undefined ||
        spec.exclusiveMaximum !== undefined
      ) {
        fieldType = "number"
      } else if (
        spec.items !== undefined ||
        spec.minItems !== undefined ||
        spec.maxItems !== undefined ||
        spec.uniqueItems
      ) {
        fieldType = "array"
      } else {
        return null
      }
    } else {
      fieldType = "string"
    }
  }

  switch (fieldType) {
    case "string": {
      if (typeof val !== "string") {
        return `Field "${name}" must be a string`
      }
      const codePoints = countUnicodeCodePoints(val)
      if (spec.minLength !== undefined && codePoints < spec.minLength) {
        return `${name} must be at least ${spec.minLength} characters`
      }
      if (spec.maxLength !== undefined && codePoints > spec.maxLength) {
        return `${name} must be at most ${spec.maxLength} characters`
      }
      for (const pat of spec.patterns) {
        if (!new RegExp(pat).test(val)) {
          return spec.description
            ? `Check the format shown for ${name}.`
            : `${name} must match the pattern "${pat}"`
        }
      }
      switch (spec.format) {
        case "email":
          if (!isValidEmailAddress(val)) {
            return `Field "${name}" must be a valid email address`
          }
          break
        case "uri":
          if (!isValidRfc3986Uri(val)) {
            return `Field "${name}" must be a valid URI`
          }
          break
        case "url":
          if (!isValidHostUrl(val)) {
            return `Field "${name}" must be a valid URL`
          }
          break
        case "https-url":
          if (!isValidHttpsUrl(val)) {
            return `Field "${name}" must be a valid HTTPS URL`
          }
          break
        case "uuid":
          if (!isValidUuid(val)) {
            return `Field "${name}" must be a valid UUID`
          }
          break
        case "date":
          if (!isValidIsoDate(val)) {
            return `Field "${name}" must be an ISO YYYY-MM-DD date`
          }
          break
      }
      return null
    }
    case "integer": {
      if (typeof val !== "number" || !Number.isFinite(val) || !Number.isInteger(val)) {
        return `${name} must be a whole number`
      }
      return checkNumericConstraints(name, spec, val)
    }
    case "number": {
      if (typeof val !== "number" || !Number.isFinite(val)) {
        return `Field "${name}" must be a number`
      }
      return checkNumericConstraints(name, spec, val)
    }
    case "boolean": {
      if (typeof val !== "boolean") {
        return `Field "${name}" must be a boolean`
      }
      return null
    }
    case "array": {
      if (!Array.isArray(val)) {
        return `Field "${name}" must be an array`
      }
      if (spec.minItems !== undefined && val.length < spec.minItems) {
        return `Field "${name}" requires at least ${spec.minItems} item(s)`
      }
      if (spec.maxItems !== undefined && val.length > spec.maxItems) {
        return `Field "${name}" allows at most ${spec.maxItems} item(s)`
      }
      const seen = new Set<string>()
      for (let i = 0; i < val.length; i += 1) {
        const item = val[i]
        if (spec.items) {
          const itemErr = validateNormalizedScalarValue(`${name}[${i}]`, spec.items, item)
          if (itemErr) return itemErr
        }
        if (spec.uniqueItems) {
          const key = typedUniqueItemKey(item)
          if (seen.has(key)) {
            return `Field "${name}" contains duplicate item ${String(item)}`
          }
          seen.add(key)
        }
      }
      return null
    }
  }
}

const allowsEmptyRequiredString = (spec: NormalizedBlueprintPropertySpec): boolean => {
  if (spec.minLength === 0) return true
  if (spec.const === "") return true
  if (spec.enum && matchesAllowedList(spec.enum, "")) return true
  const groupAllows = (branches: ReadonlyArray<NormalizedBlueprintPropertySpec>): boolean =>
    branches.some(allowsEmptyRequiredString)
  if (spec.anyOf && groupAllows(spec.anyOf)) {
    if ((spec.extraAnyOf ?? []).every(groupAllows)) return true
  }
  if (spec.oneOf && groupAllows(spec.oneOf)) {
    if ((spec.extraOneOf ?? []).every(groupAllows)) return true
  }
  return false
}

const parseFreeformTokens = (rawValue: unknown): ReadonlyArray<unknown> => {
  if (Array.isArray(rawValue)) {
    return rawValue
  }
  if (typeof rawValue === "string") {
    const trimmed = rawValue.trim()
    if (trimmed === "") return []
    return trimmed
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter((s) => s !== "")
  }
  return []
}

/**
 * Coerces browser form input (such as comma/newline-delimited text inputs for
 * boolean or numeric arrays, or numeric strings) into the exact JSON types
 * enforced by Go's `ValidatePayloadAgainstBlueprint` (`W18`).
 */
export const coerceBlueprintFieldValue = (
  spec: NormalizedBlueprintPropertySpec,
  rawValue: unknown,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly error: string } => {
  if (spec.type === "array") {
    const tokens = parseFreeformTokens(rawValue)
    const itemType = spec.items?.type
    if (itemType === "boolean") {
      const coerced: Array<boolean> = []
      for (const tok of tokens) {
        if (typeof tok === "boolean") {
          coerced.push(tok)
        } else if (typeof tok === "string") {
          const lower = tok.trim().toLowerCase()
          if (lower === "true") coerced.push(true)
          else if (lower === "false") coerced.push(false)
          else return { ok: false, error: `Boolean array items must be true or false (got "${tok}")` }
        } else {
          return { ok: false, error: `Boolean array items must be true or false` }
        }
      }
      return { ok: true, value: coerced }
    }
    if (itemType === "integer" || itemType === "number") {
      const coerced: Array<number> = []
      for (const tok of tokens) {
        const n = typeof tok === "number" ? tok : Number(String(tok).trim())
        if (!Number.isFinite(n)) {
          return { ok: false, error: `Array items must be valid numbers (got "${String(tok)}")` }
        }
        if (itemType === "integer" && !Number.isInteger(n)) {
          return { ok: false, error: `Array items must be whole integers (got "${String(tok)}")` }
        }
        coerced.push(n)
      }
      return { ok: true, value: coerced }
    }
    return {
      ok: true,
      value: tokens.map((tok) => (typeof tok === "string" ? tok : String(tok))),
    }
  }

  if (spec.type === "integer" || spec.type === "number") {
    if (typeof rawValue === "number") {
      return { ok: true, value: rawValue }
    }
    if (typeof rawValue === "string") {
      const trimmed = rawValue.trim()
      if (trimmed === "") return { ok: true, value: undefined }
      const n = Number(trimmed)
      if (!Number.isFinite(n)) {
        return { ok: false, error: `Must be a valid ${spec.type}` }
      }
      return { ok: true, value: n }
    }
    return { ok: true, value: rawValue }
  }

  if (spec.type === "boolean") {
    if (typeof rawValue === "boolean") {
      return { ok: true, value: rawValue }
    }
    if (rawValue === "true") return { ok: true, value: true }
    if (rawValue === "false") return { ok: true, value: false }
    return { ok: true, value: rawValue }
  }

  return { ok: true, value: rawValue }
}

/**
 * Validates a single field value against its normalized property spec.
 * Pass `coerceFormInput: true` when validating raw browser form string controls.
 */
export const validateBlueprintPropertyValue = (
  fieldKey: string,
  spec: NormalizedBlueprintPropertySpec,
  isRequired: boolean,
  rawValue: unknown,
  options?: { readonly coerceFormInput?: boolean },
): string | null => {
  const value = options?.coerceFormInput
    ? (() => {
        const coerced = coerceBlueprintFieldValue(spec, rawValue)
        return coerced.ok ? coerced.value : coerced
      })()
    : rawValue

  if (isRecord(value) && value["ok"] === false && typeof value["error"] === "string") {
    return `Field "${fieldKey}": ${value["error"]}`
  }

  if (value === undefined || value === null) {
    return isRequired ? `Missing required blueprint field "${fieldKey}"` : null
  }
  if (typeof value === "string" && value.trim() === "") {
    if (!isRequired) return null
    if (!allowsEmptyRequiredString(spec)) {
      if (spec.minLength !== undefined && spec.minLength > 0) {
        return `Field "${fieldKey}" must be at least ${spec.minLength} characters`
      }
      return `Required blueprint field "${fieldKey}" cannot be empty`
    }
  }
  return validateNormalizedScalarValue(fieldKey, spec, value)
}

/**
 * Validates an entire Blueprint payload object against a JSON Schema string,
 * object, or pre-normalized schema with 1:1 parity to Go's
 * `ValidatePayloadAgainstBlueprint`.
 */
export const validateBlueprintPayload = (
  schemaOrJson: string | Record<string, unknown> | NormalizedBlueprintSchema,
  payload: Record<string, unknown>,
  options?: { readonly coerceFormInput?: boolean },
): BlueprintSchemaValidationResult => {
  const schema =
    schemaOrJson instanceof Object &&
    "properties" in schemaOrJson &&
    schemaOrJson.properties instanceof Map
      ? (schemaOrJson as NormalizedBlueprintSchema)
      : parseAndNormalizeBlueprintSchema(schemaOrJson as string | Record<string, unknown>)

  const errors: Record<string, string> = Object.create(null)
  const normalized: Record<string, unknown> = Object.create(null)

  if (!schema.additionalProperties) {
    for (const key of Object.keys(payload)) {
      if (!schema.properties.has(key)) {
        errors[key] = `Unknown field "${key}" is not permitted by blueprint schema`
      }
    }
  }

  for (const reqField of schema.required) {
    if (!Object.hasOwn(payload, reqField) || payload[reqField] === undefined || payload[reqField] === null) {
      errors[reqField] = `Missing required blueprint field "${reqField}"`
    }
  }

  for (const [key, spec] of schema.properties.entries()) {
    const isReq = schema.required.has(key)
    const hasKey = Object.hasOwn(payload, key) && payload[key] !== undefined && payload[key] !== null
    if (!hasKey) {
      continue
    }
    const rawVal = payload[key]
    if (options?.coerceFormInput) {
      const coerced = coerceBlueprintFieldValue(spec, rawVal)
      if (!coerced.ok) {
        errors[key] = `Field "${key}": ${coerced.error}`
        continue
      }
      const err = validateBlueprintPropertyValue(key, spec, isReq, coerced.value)
      if (err) {
        errors[key] = err
      } else if (coerced.value !== undefined) {
        normalized[key] = coerced.value
      }
    } else {
      const err = validateBlueprintPropertyValue(key, spec, isReq, rawVal)
      if (err) {
        errors[key] = err
      } else {
        normalized[key] = rawVal
      }
    }
  }

  const firstError = Object.values(errors)[0]
  if (firstError) {
    return { ok: false, errors, firstError }
  }
  return { ok: true, normalized }
}

export interface BlueprintSchemaParityFixture {
  readonly id: string
  readonly description: string
  readonly schema: Record<string, unknown>
  readonly expectSchemaError?: boolean
  readonly validPayloads: ReadonlyArray<Record<string, unknown>>
  readonly invalidPayloads: ReadonlyArray<Record<string, unknown>>
}

/**
 * Shared Go / SDK / Browser (`DynamicBlueprintForm.tsx`) parity fixtures for
 * `W18`, `K12`, and `K29`.
 */
export const BLUEPRINT_SCHEMA_PARITY_FIXTURES: ReadonlyArray<BlueprintSchemaParityFixture> = [
  {
    id: "w18-boolean-array-bounds-unique",
    description: "Typed boolean array with minItems, maxItems, and uniqueItems",
    schema: {
      type: "object",
      additionalProperties: false,
      required: ["feature_flags"],
      properties: {
        feature_flags: {
          type: "array",
          minItems: 1,
          maxItems: 2,
          uniqueItems: true,
          items: { type: "boolean" },
        },
      },
    },
    validPayloads: [{ feature_flags: [true] }, { feature_flags: [true, false] }],
    invalidPayloads: [
      { feature_flags: ["true", "false"] },
      { feature_flags: [true, true] },
      { feature_flags: [] },
      { feature_flags: [true, false, true] },
    ],
  },
  {
    id: "w18-opaque-uri-and-https-url",
    description: "RFC 3986 opaque URIs (sid:, urn:) for format=uri and strict host HTTPS for format=https-url",
    schema: {
      type: "object",
      additionalProperties: false,
      properties: {
        resource_uri: { type: "string", format: "uri" },
        endpoint_https: { type: "string", format: "https-url" },
      },
    },
    validPayloads: [
      { resource_uri: "sid:cfs:fjordbank:payments" },
      { resource_uri: "urn:example:123" },
      { resource_uri: "https://console.fjordbank.no/app" },
      { endpoint_https: "https://console.fjordbank.no/app" },
    ],
    invalidPayloads: [
      { resource_uri: "not-a-uri" },
      { resource_uri: "sid:cfs:fjordbank payments" },
      { resource_uri: "https://" },
      { endpoint_https: "http://console.fjordbank.no/app" },
      { endpoint_https: "sid:cfs:fjordbank:payments" },
    ],
  },
  {
    id: "w18-unicode-codepoint-length",
    description: "Unicode code-point minLength/maxLength matching Go utf8.RuneCountInString",
    schema: {
      type: "object",
      additionalProperties: false,
      required: ["emoji_tag"],
      properties: {
        emoji_tag: { type: "string", minLength: 2, maxLength: 3 },
      },
    },
    validPayloads: [{ emoji_tag: "🚀🔥" }, { emoji_tag: "🚀🔥⚡" }],
    invalidPayloads: [{ emoji_tag: "🚀" }, { emoji_tag: "🚀🔥⚡✨" }],
  },
  {
    id: "w18-multi-pattern-and-oneof",
    description: "Multi-pattern conjunction and exclusive oneOf composition",
    schema: {
      type: "object",
      additionalProperties: false,
      properties: {
        slug: { type: "string", pattern: "^[a-z0-9-]+$", patterns: ["^[a-z0-9-]+$", "^fb-"] },
        target_ref: {
          oneOf: [
            { type: "string", pattern: "^http-" },
            { type: "string", pattern: "-internal$" },
          ],
        },
      },
    },
    validPayloads: [
      { slug: "fb-payments", target_ref: "http-public" },
      { slug: "fb-ledger", target_ref: "grpc-internal" },
    ],
    invalidPayloads: [
      { slug: "fb-UPPER" },
      { slug: "oslo-app" },
      { target_ref: "http-internal" },
      { target_ref: "grpc-public" },
    ],
  },
  {
    id: "k29-ref-sibling-logical-and",
    description: "Draft 2020-12 $ref + sibling keywords evaluated jointly (logical AND)",
    schema: {
      type: "object",
      $defs: {
        Plan: { type: "integer", maximum: 4 },
        Env: { type: "string", enum: ["dev", "staging", "prod"] },
      },
      properties: {
        cpu: { $ref: "#/$defs/Plan", maximum: 8 },
        env: { $ref: "#/$defs/Env", enum: ["staging", "prod", "qa"] },
      },
    },
    validPayloads: [{ cpu: 4, env: "staging" }],
    invalidPayloads: [{ cpu: 6 }, { env: "dev" }, { env: "qa" }],
  },
  {
    id: "k12-named-root-ref",
    description: "Root $ref pointing to $defs object specification with required fields",
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      $defs: {
        NamedSchema: {
          type: "object",
          required: ["namespace_slug"],
          properties: {
            namespace_slug: { type: "string", pattern: "^[a-z0-9-]{3,32}$" },
          },
          additionalProperties: false,
        },
      },
      $ref: "#/$defs/NamedSchema",
    },
    validPayloads: [{ namespace_slug: "payments-prod" }],
    invalidPayloads: [{}, { namespace_slug: "payments-prod", rogue: true }],
  },
  {
    id: "w18-unsupported-keyword-fail-closed",
    description: "Unsupported JSON Schema keywords fail closed before ordering",
    schema: {
      type: "object",
      patternProperties: { "^x-": { type: "string" } },
    },
    expectSchemaError: true,
    validPayloads: [],
    invalidPayloads: [],
  },
]
