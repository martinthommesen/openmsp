import {
  isInt64,
  isPortableNumber,
  parseFieldNumber,
  parseBlueprintPayload,
  stringifyBlueprintPayload,
} from "./payload.js"

const UUID_PATTERN = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/
const URI_SCHEME_PATTERN = /^[a-zA-Z][a-zA-Z0-9+.-]*$/
const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/
const MAILBOX_LOCAL = /^[A-Za-z0-9!#$%&'*+\/=?^_{|}~.\x60-]+$/
const DOMAIN_LABEL = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/
const MAX_SCHEMA_REF_DEPTH = 16
const MAX_REGEX_PATTERN_BYTES = 512
export const MAX_SCHEMA_BYTES = 64 * 1024
const MAX_PAYLOAD_BYTES = 64 * 1024

export const utf8Encoder = new TextEncoder()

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
  readonly allOf?: ReadonlyArray<JsonSchemaPropertySpec>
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

type UnionGroup = Pick<NormalizedBlueprintPropertySpec, "anyOf" | "oneOf">

export interface NormalizedBlueprintPropertySpec extends JsonSchemaPropertySpec {
  readonly type?: BlueprintScalarType
  readonly anyOf?: ReadonlyArray<NormalizedBlueprintPropertySpec>
  readonly oneOf?: ReadonlyArray<NormalizedBlueprintPropertySpec>
  readonly allOf?: ReadonlyArray<UnionGroup>
  readonly patterns: ReadonlyArray<string>
  readonly uniqueItems: boolean
  readonly items?: NormalizedBlueprintPropertySpec
}

type Annotations = Pick<
  JsonSchemaPropertySpec,
  "$comment" | "title" | "description" | "default" | "examples"
>

export interface NormalizedBlueprintSchema {
  readonly annotations?: Annotations & { readonly $schema?: string; readonly $id?: string }
  readonly required: ReadonlySet<string>
  readonly additionalProperties: boolean | undefined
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

export const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

/**
 * Counts Unicode code points (scalar values), matching Go's `utf8.RuneCountInString`
 * rather than JavaScript UTF-16 `.length` code units.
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
    if (!rest.startsWith("//") || rest.startsWith("///")) {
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

export const isValidEmailAddress = (value: string): boolean => {
  const [local, domain] = value.split("@")
  return Boolean(
    local &&
    domain &&
    local.length <= 64 &&
    value.length <= 254 &&
    value.lastIndexOf("@") === local.length &&
    MAILBOX_LOCAL.test(local) &&
    !local.startsWith(".") &&
    !local.endsWith(".") &&
    !local.includes("..") &&
    domain.includes(".") &&
    domain.split(".").every((label) => DOMAIN_LABEL.test(label)),
  )
}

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
  // Date.UTC treats years below 100 as offsets from 1900.
  const date = new Date(0)
  date.setUTCFullYear(year, month - 1, day)
  return (
    date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day
  )
}

// Objects compare by member value, regardless of key order. Type tags
// distinguish literal strings from numeric values at every nesting level.
function itemIdentity(value: unknown): unknown {
  if (Array.isArray(value)) return ["array", value.map(itemIdentity)]
  if (isRecord(value))
    return [
      "object",
      Object.keys(value)
        .sort()
        .map((k) => [k, itemIdentity(value[k])]),
    ]
  if (typeof value === "number" || typeof value === "bigint") return ["number", String(value)]
  return value
}
export const typedUniqueItemKey = (value: unknown): string => JSON.stringify(itemIdentity(value))

const schemaValuesEqual = (a: unknown, b: unknown): boolean => {
  if (typeof a === "string" && typeof b === "string") {
    return a === b
  }
  if (typeof a === "boolean" && typeof b === "boolean") {
    return a === b
  }
  if (typeof b === "bigint" && typeof a === "number" && Number.isSafeInteger(a))
    return BigInt(a) === b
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

type KeywordRule = (value: unknown) => boolean
const isText = (v: unknown): v is string => typeof v === "string"
const nonemptyText: KeywordRule = (v) => isText(v) && v.trim() !== ""
const isFlag: KeywordRule = (v) => typeof v === "boolean"
const isCount: KeywordRule = (v) => Number.isSafeInteger(v)
const isLiteral: KeywordRule = (v) => isText(v) || isFlag(v) || isPortableNumber(v)
const isUnion: KeywordRule = (v) => Array.isArray(v) && v.length > 0 && v.every(isRecord)
const metadata = {
  $ref: nonemptyText,
  $comment: isText,
  type: nonemptyText,
  title: isText,
  description: isText,
  default: () => true,
  examples: Array.isArray,
}

const rootKeywords: Record<string, KeywordRule> = {
  ...metadata,
  $schema: isText,
  $id: isText,
  $defs: isRecord,
  definitions: isRecord,
  properties: isRecord,
  required: (v) => Array.isArray(v) && v.every(nonemptyText) && new Set(v).size === v.length,
  additionalProperties: isFlag,
}
const propertyKeywords: Record<keyof JsonSchemaPropertySpec, KeywordRule> = {
  ...metadata,
  const: isLiteral,
  enum: (v) => Array.isArray(v) && v.length > 0 && v.every(isLiteral),
  allOf: isUnion,
  anyOf: isUnion,
  oneOf: isUnion,
  minLength: isCount,
  maxLength: isCount,
  pattern: isText,
  patterns: (v) => Array.isArray(v) && v.every(isText),
  format: isText,
  minimum: isPortableNumber,
  maximum: isPortableNumber,
  exclusiveMinimum: isPortableNumber,
  exclusiveMaximum: isPortableNumber,
  minItems: isCount,
  maxItems: isCount,
  uniqueItems: isFlag,
  items: isRecord,
}

export const SUPPORTED_ROOT_SCHEMA_KEYWORDS: ReadonlySet<string> = new Set(
  Object.keys(rootKeywords),
)
export const SUPPORTED_PROPERTY_SCHEMA_KEYWORDS: ReadonlySet<string> = new Set(
  Object.keys(propertyKeywords),
)

const assertSupportedKeywords = (
  path: string,
  node: Record<string, unknown>,
  rules: Readonly<Record<string, KeywordRule>>,
): void => {
  const unknown = Object.keys(node).filter((k) => !Object.hasOwn(rules, k))
  if (unknown.length > 0) {
    throw new BlueprintSchemaUnsupportedError(
      `${path} uses unsupported JSON Schema keyword(s): ${unknown.join(", ")}`,
      unknown,
    )
  }
  for (const [key, value] of Object.entries(node)) {
    if (!rules[key]!(value))
      throw new BlueprintSchemaUnsupportedError(`${path} has an invalid "${key}" value`)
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

export const conjoinFormats = (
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

function* unions(spec: NormalizedBlueprintPropertySpec) {
  for (const part of [spec, ...(spec.allOf ?? [])]) {
    if (part.anyOf) yield ["anyOf", part.anyOf] as const
    if (part.oneOf) yield ["oneOf", part.oneOf] as const
  }
}

const stringConstraints = (p: NormalizedBlueprintPropertySpec) =>
  p.minLength !== undefined ||
  p.maxLength !== undefined ||
  p.patterns.length > 0 ||
  Boolean(p.format)
const numberConstraints = (p: NormalizedBlueprintPropertySpec) =>
  p.minimum !== undefined ||
  p.maximum !== undefined ||
  p.exclusiveMinimum !== undefined ||
  p.exclusiveMaximum !== undefined
const arrayConstraints = (p: NormalizedBlueprintPropertySpec) =>
  p.items !== undefined || p.minItems !== undefined || p.maxItems !== undefined || p.uniqueItems

function impliedType(spec: NormalizedBlueprintPropertySpec): BlueprintScalarType | undefined {
  if (stringConstraints(spec)) return "string"
  if (numberConstraints(spec)) return "number"
  if (arrayConstraints(spec)) return "array"
}

export function blueprintValueType(
  spec: NormalizedBlueprintPropertySpec,
): BlueprintScalarType | undefined {
  return (
    spec.type ??
    impliedType(spec) ??
    (spec.const !== undefined || spec.enum || spec.anyOf || spec.oneOf ? undefined : "string")
  )
}

export function hasLiteralChoices(spec: NormalizedBlueprintPropertySpec) {
  if (spec.enum || spec.const !== undefined) return true
  for (const [kind, branches] of unions(spec)) {
    if (extractPureLiteralUnion(branches, kind === "oneOf")) return true
  }
  return false
}

const extractPureLiteralUnion = (
  branches: ReadonlyArray<NormalizedBlueprintPropertySpec>,
  isOneOf: boolean,
): ReadonlyArray<unknown> | null => {
  if (branches.length === 0) return null
  const collected: Array<unknown> = []
  for (const br of branches) {
    if (impliedType(br) || br.allOf) {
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
  for (const [, branches] of unions(br)) {
    if (!branches.some((sub) => branchCompatibleWithType(sub, targetType))) return false
  }
  const category = impliedType(br)
  return !category || category === targetType || (category === "number" && targetType === "integer")
}

const validateNormalizedPropertyDef = (
  name: string,
  spec: NormalizedBlueprintPropertySpec,
): void => {
  const t = blueprintValueType(spec)
  if (
    (stringConstraints(spec) && t !== "string") ||
    (numberConstraints(spec) && t !== "number" && t !== "integer") ||
    (arrayConstraints(spec) && t !== "array")
  ) {
    throw new BlueprintSchemaUnsupportedError(
      `Field "${name}" uses constraints incompatible with its type "${t}"`,
    )
  }
  if (spec.format && !["uri", "url", "https-url", "uuid", "date", "email"].includes(spec.format)) {
    throw new BlueprintSchemaUnsupportedError(
      `Field "${name}" uses unsupported format "${spec.format}"`,
    )
  }
  for (const [kind, branches] of unions(spec)) {
    if (t && !branches.some((br) => branchCompatibleWithType(br, t)))
      throw new BlueprintSchemaUnsupportedError(
        `Field "${name}" ${kind} branches conflict with type "${t}"`,
      )
  }
  if (t === "integer") {
    for (const n of [spec.minimum, spec.maximum, spec.exclusiveMinimum, spec.exclusiveMaximum]) {
      if (n !== undefined && !Number.isSafeInteger(n))
        throw new BlueprintSchemaUnsupportedError(`Field "${name}" requires integer bounds`)
    }
    if (
      spec.exclusiveMinimum !== undefined &&
      spec.exclusiveMaximum !== undefined &&
      spec.exclusiveMaximum - spec.exclusiveMinimum <= 1
    )
      throw new BlueprintSchemaUnsupportedError(
        `Field "${name}" has no integers inside its exclusive bounds`,
      )
  }
  for (const pat of spec.patterns) {
    if (utf8Encoder.encode(pat).byteLength > MAX_REGEX_PATTERN_BYTES) {
      throw new BlueprintSchemaUnsupportedError(
        `Field "${name}" regex pattern exceeds ${MAX_REGEX_PATTERN_BYTES} bytes`,
      )
    }
    try {
      new RegExp(pat, "u")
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
  if (spec.items && blueprintValueType(spec.items) === "array")
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" array items cannot be nested arrays`)
  if (spec.const !== undefined) {
    const error = validateNormalizedScalarValue(name, spec, spec.const)
    if (error)
      throw new BlueprintSchemaUnsupportedError(
        `Field "${name}" const violates its constraints: ${error}`,
      )
  }
  if (spec.enum && !spec.enum.some((v) => validateNormalizedScalarValue(name, spec, v) === null)) {
    throw new BlueprintSchemaUnsupportedError(`Field "${name}" has no valid enum choices`)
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
  let anyOf: NormalizedBlueprintPropertySpec["anyOf"]
  let oneOf: NormalizedBlueprintPropertySpec["oneOf"]
  const otherGroups: UnionGroup[] = []
  for (const side of [target, sibling]) {
    if (side.const !== undefined) literalSets.push([side.const])
    if (side.enum) literalSets.push(side.enum)
    for (const [kind, branches] of unions(side)) {
      const pure = extractPureLiteralUnion(branches, kind === "oneOf")
      if (pure) literalSets.push(pure)
      else if (kind === "anyOf" && !anyOf) anyOf = branches
      else if (kind === "oneOf" && !oneOf) oneOf = branches
      else otherGroups.push({ [kind]: branches })
    }
  }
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
        `Field "${name}" has no values in common between literal constraints`,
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
    $comment: sibling.$comment ?? target.$comment,
    title: sibling.title ?? target.title,
    description: sibling.description ?? target.description,
    default: sibling.default !== undefined ? sibling.default : target.default,
    examples: sibling.examples ?? target.examples,
    const: mergedConst,
    enum: mergedEnum,
    anyOf,
    oneOf,
    allOf: otherGroups.length ? otherGroups : undefined,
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

  validateNormalizedPropertyDef(name, out)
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

// Empty annotations leave the referenced or published value in place.
// Keep false, zero and the empty string when they are actual defaults.
function annotationsOf(node: Record<string, unknown>): Annotations {
  const { $comment, title, description, examples } = node
  return {
    ...(typeof $comment === "string" && $comment && { $comment }),
    ...(typeof title === "string" && title && { title }),
    ...(typeof description === "string" && description && { description }),
    ...(node.default != null && { default: node.default }),
    ...(Array.isArray(examples) && examples.length > 0 && { examples }),
  }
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
  assertSupportedKeywords(`Field "${name}"`, node, propertyKeywords)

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

  function branches(kind: "anyOf" | "oneOf" | "allOf") {
    const group = node[kind]
    if (!Array.isArray(group)) return undefined
    return group.map((br: Record<string, unknown>, idx: number) =>
      normalizeRawPropertyNode(
        `${name}.${kind}[${idx}]`,
        br,
        propDefs,
        objDefNames,
        visited,
        depth + 1,
      ),
    )
  }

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
    ...annotationsOf(node),
    const: node["const"],
    enum: Array.isArray(node["enum"]) ? node["enum"] : undefined,
    anyOf: branches("anyOf"),
    oneOf: branches("oneOf"),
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
  return (branches("allOf") ?? []).reduce(
    (current, part) => conjoinNormalizedProperties(name, current, part),
    spec,
  )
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
  assertSupportedKeywords("Root schema", rawObj, rootKeywords)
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
      if (!key.trim())
        throw new BlueprintSchemaUnsupportedError("Properties cannot have blank names")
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
    typeof rawObj["additionalProperties"] === "boolean" ? rawObj["additionalProperties"] : undefined

  const own = {
    properties: ownProps,
    required: ownRequired,
    additionalProperties: ownAdditionalProperties,
  }
  const annotations = {
    ...annotationsOf(rawObj),
    ...(typeof rawObj.$schema === "string" && rawObj.$schema && { $schema: rawObj.$schema }),
    ...(typeof rawObj.$id === "string" && rawObj.$id && { $id: rawObj.$id }),
  }
  const refRaw = typeof rawObj["$ref"] === "string" ? rawObj["$ref"].trim() : ""
  if (refRaw === "") {
    return { ...own, annotations }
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

  return {
    ...mergeFields(resolvedTarget, own),
    annotations: { ...resolvedTarget.annotations, ...annotations },
  }
}

export function mergeFields(
  base: NormalizedBlueprintSchema,
  patch: NormalizedBlueprintSchema,
): NormalizedBlueprintSchema {
  const properties = new Map(base.properties)
  for (const [key, field] of patch.properties) {
    const prior = properties.get(key)
    properties.set(key, prior ? conjoinNormalizedProperties(key, prior, field) : field)
  }
  return {
    properties,
    required: new Set([...base.required, ...patch.required]),
    additionalProperties:
      base.additionalProperties === false
        ? false
        : (patch.additionalProperties ?? base.additionalProperties),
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
  const text = typeof rawInput === "string" ? rawInput.trim() : undefined
  if (text === "")
    return { required: new Set(), additionalProperties: undefined, properties: new Map() }
  const checkSize = (raw: string) => {
    if (utf8Encoder.encode(raw).byteLength > MAX_SCHEMA_BYTES) {
      throw new BlueprintSchemaUnsupportedError(
        `Blueprint schema exceeds ${MAX_SCHEMA_BYTES} bytes`,
      )
    }
  }
  if (text !== undefined) checkSize(text)
  let rawObj: unknown
  try {
    rawObj = text === undefined ? rawInput : parseBlueprintPayload(text)
  } catch (cause) {
    throw new BlueprintSchemaUnsupportedError(
      cause instanceof RangeError ? cause.message : "Blueprint JSON Schema must be a JSON object",
    )
  }
  if (!isRecord(rawObj)) {
    throw new BlueprintSchemaUnsupportedError("Blueprint JSON Schema must be a JSON object")
  }
  const serialized = JSON.stringify(rawObj, (_key, v: unknown) => {
    if (typeof v === "bigint" || (typeof v === "number" && !isPortableNumber(v)))
      throw new BlueprintSchemaUnsupportedError(
        "Schema numbers must be finite and integers must be in the safe integer range.",
      )
    return v
  })
  if (text === undefined) checkSize(serialized)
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
  num: number | bigint,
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

function validateAlternatives(
  name: string,
  kind: "anyOf" | "oneOf",
  branches: ReadonlyArray<NormalizedBlueprintPropertySpec>,
  value: unknown,
): string | null {
  let matched = false
  const problems = new Set<string>()
  for (const branch of branches) {
    const error = validateNormalizedScalarValue(name, branch, value)
    if (error === null) {
      if (kind === "anyOf") return null
      if (matched) return `${name} must match exactly one option. This value matches several.`
      matched = true
    } else {
      problems.add(error)
    }
  }
  if (matched) return null
  const reasons = [...problems]
  if (reasons.length === 1) return reasons[0]!
  const prefix = `${name} must be `
  if (reasons.length <= 4 && reasons.every((r) => r.startsWith(prefix))) {
    const alternatives = new Intl.ListFormat("en", { type: "disjunction" })
    return prefix + alternatives.format(reasons.map((r) => r.slice(prefix.length)))
  }
  return `${name} does not match any option. ${reasons[0]}`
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
  for (const [kind, branches] of unions(spec)) {
    const error = validateAlternatives(name, kind, branches, val)
    if (error) return error
  }
  const fieldType = blueprintValueType(spec)
  if (!fieldType) return null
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
        if (!new RegExp(pat, "u").test(val)) {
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
      if (!isInt64(val) && (!isPortableNumber(val) || !Number.isInteger(val))) {
        return `${name} must be a whole number`
      }
      return checkNumericConstraints(name, spec, val)
    }
    case "number": {
      if (!isInt64(val) && !isPortableNumber(val)) {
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
  let found = false
  for (const [, branches] of unions(spec)) {
    if (!branches.some(allowsEmptyRequiredString)) return false
    found = true
  }
  return found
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

function coerceNumber(
  raw: unknown,
  type: "number" | "integer",
): { ok: true; value: number | bigint } | { ok: false; error: string } {
  const value = typeof raw === "string" ? parseFieldNumber(raw, type === "integer") : raw
  if (isInt64(value) || (isPortableNumber(value) && (type === "number" || Number.isInteger(value))))
    return { ok: true, value }
  return {
    ok: false,
    error:
      type === "integer"
        ? "Enter a whole number within the signed 64-bit range."
        : "Enter a valid number.",
  }
}

/**
 * Coerces browser form input (such as comma/newline-delimited text inputs for
 * boolean or numeric arrays, or numeric strings) into the exact JSON types
 * enforced by Go's `ValidatePayloadAgainstBlueprint`.
 */
export const coerceBlueprintFieldValue = (
  spec: NormalizedBlueprintPropertySpec,
  rawValue: unknown,
):
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly error: string } => {
  const type = blueprintValueType(spec)
  if (type === "array") {
    if (!Array.isArray(rawValue) && typeof rawValue !== "string")
      return { ok: false, error: "Expected a list of values." }
    const tokens = parseFreeformTokens(rawValue)
    const itemType = spec.items ? blueprintValueType(spec.items) : undefined
    if (itemType === "boolean") {
      const coerced: Array<boolean> = []
      for (const tok of tokens) {
        if (typeof tok === "boolean") {
          coerced.push(tok)
        } else if (typeof tok === "string") {
          const lower = tok.trim().toLowerCase()
          if (lower === "true") coerced.push(true)
          else if (lower === "false") coerced.push(false)
          else
            return { ok: false, error: `Boolean array items must be true or false (got "${tok}")` }
        } else {
          return { ok: false, error: `Boolean array items must be true or false` }
        }
      }
      return { ok: true, value: coerced }
    }
    if (itemType === "integer" || itemType === "number") {
      const coerced: Array<number | bigint> = []
      for (const tok of tokens) {
        const item = coerceNumber(tok, itemType)
        if (!item.ok) return item
        coerced.push(item.value)
      }
      return { ok: true, value: coerced }
    }
    return {
      ok: true,
      value: tokens,
    }
  }

  if (type === "integer" || type === "number") {
    if (typeof rawValue === "string" && rawValue.trim() === "")
      return { ok: true, value: undefined }
    return coerceNumber(rawValue, type)
  }

  if (type === "boolean") {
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
  let value = rawValue
  if (options?.coerceFormInput && value != null) {
    const parsed = coerceBlueprintFieldValue(spec, value)
    if (!parsed.ok) return `Field "${fieldKey}": ${parsed.error}`
    value = parsed.value
  }
  if (value === undefined) {
    return isRequired ? `Missing required blueprint field "${fieldKey}"` : null
  }
  if (value === null) return `Field "${fieldKey}" cannot be null`
  if (isRequired && typeof value === "string" && value.trim() === "") {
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

  if (!isRecord(payload)) {
    const firstError = "Blueprint payload must be a JSON object"
    return { ok: false, errors: { "": firstError }, firstError }
  }
  for (const [key, value] of Object.entries(payload)) {
    if (schema.properties.has(key) || value === undefined) continue
    if (schema.additionalProperties === false) {
      errors[key] = `Unknown field "${key}" is not permitted by blueprint schema`
    } else {
      normalized[key] = value
    }
  }

  for (const reqField of schema.required) {
    const value = payload[reqField]
    if (!Object.hasOwn(payload, reqField) || value == null) {
      errors[reqField] = `Missing required blueprint field "${reqField}"`
    } else if (!schema.properties.has(reqField) && isText(value) && !value.trim()) {
      errors[reqField] = `Required blueprint field "${reqField}" cannot be empty`
    }
  }

  for (const [key, spec] of schema.properties.entries()) {
    const isReq = schema.required.has(key)
    const hasKey = Object.hasOwn(payload, key) && payload[key] !== undefined
    if (!hasKey) {
      continue
    }
    let value = payload[key]
    if (options?.coerceFormInput && value !== null) {
      const coerced = coerceBlueprintFieldValue(spec, value)
      if (!coerced.ok) {
        errors[key] = `Field "${key}": ${coerced.error}`
        continue
      }
      value = coerced.value
    }
    const err = validateBlueprintPropertyValue(key, spec, isReq, value)
    if (err) errors[key] = err
    else if (value !== undefined) normalized[key] = value
  }

  const firstError = Object.values(errors)[0]
  if (firstError) {
    return { ok: false, errors, firstError }
  }
  try {
    if (utf8Encoder.encode(stringifyBlueprintPayload(normalized)).byteLength > MAX_PAYLOAD_BYTES) {
      throw new RangeError(`Blueprint payload exceeds ${MAX_PAYLOAD_BYTES} bytes`)
    }
  } catch (cause) {
    const message = cause instanceof Error ? cause.message : "Invalid JSON payload"
    return { ok: false, errors: { "": message }, firstError: message }
  }
  return { ok: true, normalized }
}
