import {
  BlueprintSchemaUnsupportedError,
  coerceBlueprintFieldValue,
  countUnicodeCodePoints,
  type NormalizedBlueprintPropertySpec,
  type NormalizedBlueprintSchema,
  parseAndNormalizeBlueprintSchema,
  validateBlueprintPayload,
  validateBlueprintPropertyValue,
} from "@openmsp/blueprint-sdk"
import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useForm } from "@tanstack/react-form"
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

export type BlueprintPropertySpec = NormalizedBlueprintPropertySpec
export type ParsedBlueprintJsonSchema = NormalizedBlueprintSchema

export interface ParsedBlueprintFormSection {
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

/**
 * Parses and normalizes Blueprint JSON Schema using `@openmsp/blueprint-sdk`
 * (fail-closed on unsupported keywords, logical-AND `$ref` + siblings, W18 parity).
 */
export const parseBlueprintJsonSchema = (
  rawJson: string,
): ParsedBlueprintJsonSchema => parseAndNormalizeBlueprintSchema(rawJson)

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
          const validFields = sec.fields.filter((f) => schema.properties.has(f))
          for (const vf of validFields) covered.add(vf)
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
  return allKeys.length > 0
    ? [{ title: "Parameters", fields: allKeys }]
    : []
}

const humanizeFieldKey = (key: string): string =>
  key
    .replace(/_/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase())

const getUnionBranches = (
  spec: NormalizedBlueprintPropertySpec,
): ReadonlyArray<NormalizedBlueprintPropertySpec> =>
  spec.oneOf && spec.oneOf.length > 0
    ? spec.oneOf
    : spec.anyOf && spec.anyOf.length > 0
      ? spec.anyOf
      : []

const resolveBranchScalarType = (
  br: NormalizedBlueprintPropertySpec,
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

const hasMixedUnionBranchTypes = (
  spec: NormalizedBlueprintPropertySpec,
): boolean => {
  const branches = getUnionBranches(spec)
  if (branches.length < 2) return false
  const types = new Set(branches.map(resolveBranchScalarType))
  return types.size > 1
}

const inferEffectiveControlSpec = (
  spec: NormalizedBlueprintPropertySpec,
  selectedBranchIdx?: number,
): NormalizedBlueprintPropertySpec => {
  const branches = getUnionBranches(spec)
  if (branches.length > 0 && hasMixedUnionBranchTypes(spec)) {
    const idx = Math.max(
      0,
      Math.min(branches.length - 1, selectedBranchIdx ?? 0),
    )
    return branches[idx]!
  }
  if (!spec.type && branches.length > 0) {
    return {
      ...spec,
      type: resolveBranchScalarType(branches[0]!),
    }
  }
  return spec
}

const isOptionalEmptyRawValue = (
  spec: NormalizedBlueprintPropertySpec,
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

const coerceValueForSpec = (
  spec: NormalizedBlueprintPropertySpec,
  rawValue: unknown,
  branchIdx?: number,
):
  | { readonly ok: true; readonly value: unknown }
  | { readonly ok: false; readonly error: string } => {
  const controlSpec = inferEffectiveControlSpec(spec, branchIdx)
  return coerceBlueprintFieldValue(controlSpec, rawValue)
}

/**
 * Validates a single blueprint form field against its normalized spec with 1:1
 * Go/SDK parity (boolean arrays, Unicode code-point lengths, `minItems`/`maxItems`/`uniqueItems`,
 * opaque `sid:` RFC 3986 URIs, `oneOf`/`anyOf`, and conjoined `$ref` constraints; `W18`).
 */
export const validateBlueprintFieldValue = (
  fieldKey: string,
  spec: BlueprintPropertySpec,
  isRequired: boolean,
  rawValue: unknown,
  selectedBranchIdx?: number,
): string | null => {
  if (!isRequired && isOptionalEmptyRawValue(spec, rawValue)) {
    return null
  }

  const coerced = coerceValueForSpec(spec, rawValue, selectedBranchIdx)
  if (!coerced.ok) {
    return `Field "${fieldKey}": ${coerced.error}`
  }

  if (!isRequired && coerced.value === undefined) {
    return null
  }

  return validateBlueprintPropertyValue(fieldKey, spec, isRequired, coerced.value)
}

const formatInitialBranchIndex = (
  spec: NormalizedBlueprintPropertySpec,
  val: unknown,
): number => {
  const branches = getUnionBranches(spec)
  if (branches.length < 2 || val === undefined) return 0
  const idx = branches.findIndex(
    (br) => validateBlueprintPropertyValue("", br, false, val) === null,
  )
  return idx >= 0 ? idx : 0
}

const buildInitialValues = (
  schema: ParsedBlueprintJsonSchema,
  prefilled?: Record<string, unknown>,
): {
  readonly values: Record<string, unknown>
  readonly branchIndices: Record<string, number>
} => {
  const values: Record<string, unknown> = {}
  const branchIndices: Record<string, number> = {}
  for (const [key, spec] of schema.properties.entries()) {
    const isReq = schema.required.has(key)
    if (prefilled && key in prefilled && prefilled[key] !== undefined) {
      const preVal = prefilled[key]
      if (hasMixedUnionBranchTypes(spec)) {
        branchIndices[key] = formatInitialBranchIndex(spec, preVal)
      }
      if (
        spec.type === "array" &&
        !spec.items?.enum &&
        Array.isArray(preVal)
      ) {
        values[key] = (preVal as Array<unknown>).map(String).join(", ")
      } else {
        values[key] = preVal
      }
      continue
    }
    if (spec.default !== undefined) {
      if (hasMixedUnionBranchTypes(spec)) {
        branchIndices[key] = formatInitialBranchIndex(spec, spec.default)
      }
      if (
        spec.type === "array" &&
        !spec.items?.enum &&
        Array.isArray(spec.default)
      ) {
        values[key] = (spec.default as Array<unknown>).map(String).join(", ")
      } else {
        values[key] = spec.default
      }
      continue
    }
    if (spec.const !== undefined) {
      values[key] = spec.const
      continue
    }
    const controlSpec = inferEffectiveControlSpec(spec, 0)
    if (controlSpec.type === "boolean") {
      values[key] = false
    } else if (controlSpec.type === "array") {
      values[key] = controlSpec.items?.enum ? [] : ""
    } else if (
      controlSpec.type === "integer" ||
      controlSpec.type === "number"
    ) {
      values[key] = isReq ? String(controlSpec.minimum ?? 1) : ""
    } else if (spec.enum && spec.enum.length > 0) {
      values[key] = isReq ? String(spec.enum[0]!) : ""
    } else {
      values[key] = ""
    }
  }
  return { values, branchIndices }
}

const describeBranchOption = (
  br: NormalizedBlueprintPropertySpec,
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

const styles = stylex.create({
  form: {
    display: "flex",
    flexDirection: "column",
    gap: "0.875rem",
  },
  fieldset: {
    margin: 0,
    padding: "0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    display: "flex",
    flexDirection: "column",
    gap: "0.625rem",
  },
  legend: {
    paddingInline: "0.375rem",
    fontSize: "0.78125rem",
    fontWeight: 650,
    color: tokens.textPrimary,
  },
  fieldGrid: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(12rem, 1fr))",
    gap: "0.625rem",
    alignItems: "start",
  },
  fieldStack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
  },
  fieldStackWide: {
    gridColumn: "1 / -1",
  },
  label: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.375rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
  },
  hintText: {
    margin: 0,
    fontSize: "0.725rem",
    color: tokens.textSecondary,
  },
  branchSelect: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "1.875rem",
    paddingBlock: "0.25rem",
    paddingInline: "0.5rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgSubtle,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.75rem",
  },
  input: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "2.125rem",
    paddingBlock: "0.375rem",
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgSurface,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.8125rem",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  inputInvalid: {
    borderColor: tokens.criticalText,
  },
  textarea: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "4.25rem",
    padding: "0.5rem 0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgSurface,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.8125rem",
    resize: "vertical",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  checkboxRow: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.5rem",
    minHeight: "2rem",
    fontSize: "0.8125rem",
    color: tokens.textPrimary,
    cursor: "pointer",
  },
  checkboxGroup: {
    display: "flex",
    flexWrap: "wrap",
    gap: "0.625rem",
  },
  innerGroupFieldset: {
    margin: 0,
    padding: "0.375rem 0.5rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgSurface,
  },
  errorMsg: {
    margin: 0,
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.criticalText,
  },
  footerRow: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
})

const isIdentifierField = (
  key: string,
  spec: BlueprintPropertySpec,
): boolean =>
  Boolean(spec.pattern || spec.patterns.length > 0) ||
  spec.format === "uri" ||
  spec.format === "url" ||
  spec.format === "https-url" ||
  spec.format === "uuid" ||
  key.includes("slug") ||
  key.includes("uri") ||
  key.includes("id") ||
  key.includes("code") ||
  key.includes("center")

export function DynamicBlueprintForm(props: {
  readonly blueprintKey: string
  readonly jsonSchema: string
  readonly uiFormLayoutJson?: string
  readonly prefilledValues?: Record<string, unknown>
  readonly submitLabel: string
  readonly onSubmitValidated: (
    normalizedPayload: Record<string, unknown>,
  ) => Promise<void> | void
}) {
  const baseId = useId()
  const controlRefs = useRef<Map<string, HTMLElement>>(new Map())
  const [touchedFields, setTouchedFields] = useState<Record<string, boolean>>({})
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({})
  const [branchSelectionByField, setBranchSelectionByField] = useState<
    Record<string, number>
  >({})
  const [submitError, setSubmitError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  const parsedSchemaResult = useMemo(() => {
    try {
      const schema = parseBlueprintJsonSchema(props.jsonSchema)
      const sections = parseBlueprintLayoutSections(
        props.uiFormLayoutJson ?? "",
        schema,
      )
      return { ok: true as const, schema, sections }
    } catch (err) {
      const unsupportedKeywords =
        err instanceof BlueprintSchemaUnsupportedError
          ? err.unsupportedKeywords
          : []
      return {
        ok: false as const,
        unsupportedKeywords,
        errorMessage:
          err instanceof Error
            ? err.message
            : "Blueprint JSON Schema could not be parsed.",
      }
    }
  }, [props.jsonSchema, props.uiFormLayoutJson])

  const initialBundle = useMemo(
    () =>
      parsedSchemaResult.ok
        ? buildInitialValues(parsedSchemaResult.schema, props.prefilledValues)
        : { values: {}, branchIndices: {} },
    [parsedSchemaResult, props.prefilledValues],
  )

  const form = useForm({
    defaultValues: initialBundle.values,
    onSubmit: async ({ value }) => {
      if (!parsedSchemaResult.ok) return
      setSubmitError(null)

      const nextErrors: Record<string, string> = {}
      const nextTouched: Record<string, boolean> = {}
      const coercedPayload: Record<string, unknown> = {}
      let firstInvalidKey: string | null = null

      for (const [key, spec] of parsedSchemaResult.schema.properties.entries()) {
        const isReq = parsedSchemaResult.schema.required.has(key)
        nextTouched[key] = true
        const rawVal = value[key]

        if (!isReq && isOptionalEmptyRawValue(spec, rawVal)) {
          continue
        }

        const branchIdx = branchSelectionByField[key] ?? 0
        const coerced = coerceValueForSpec(spec, rawVal, branchIdx)
        if (!coerced.ok) {
          nextErrors[key] = `Field "${key}": ${coerced.error}`
          if (!firstInvalidKey) firstInvalidKey = key
          continue
        }

        const err = validateBlueprintPropertyValue(
          key,
          spec,
          isReq,
          coerced.value,
        )
        if (err) {
          nextErrors[key] = err
          if (!firstInvalidKey) firstInvalidKey = key
        } else if (coerced.value !== undefined) {
          coercedPayload[key] = coerced.value
        }
      }

      if (!firstInvalidKey) {
        const fullCheck = validateBlueprintPayload(
          parsedSchemaResult.schema,
          coercedPayload,
        )
        if (!fullCheck.ok) {
          for (const [k, msg] of Object.entries(fullCheck.errors)) {
            nextErrors[k] = msg
            if (!firstInvalidKey) firstInvalidKey = k
          }
        }
      }

      setTouchedFields(nextTouched)
      setFieldErrors(nextErrors)

      if (firstInvalidKey) {
        controlRefs.current.get(firstInvalidKey)?.focus()
        return
      }

      setSubmitting(true)
      try {
        await props.onSubmitValidated(coercedPayload)
      } catch (err) {
        setSubmitError(
          err instanceof Error ? err.message : "Form submission failed.",
        )
      } finally {
        setSubmitting(false)
      }
    },
  })

  useEffect(() => {
    if (!parsedSchemaResult.ok) return
    const nextBundle = buildInitialValues(
      parsedSchemaResult.schema,
      props.prefilledValues,
    )
    for (const [k, v] of Object.entries(nextBundle.values)) {
      form.setFieldValue(k, v)
    }
    setBranchSelectionByField(nextBundle.branchIndices)
    setTouchedFields({})
    setFieldErrors({})
    setSubmitError(null)
  }, [props.blueprintKey, props.jsonSchema, props.prefilledValues])

  if (!parsedSchemaResult.ok) {
    const keywordSuffix =
      parsedSchemaResult.unsupportedKeywords.length > 0
        ? ` (unsupported keywords: ${parsedSchemaResult.unsupportedKeywords.join(", ")})`
        : ""
    return (
      <InlineAlert
        tone="error"
        message={`Unsupported or Invalid Blueprint JSON Schema: ${parsedSchemaResult.errorMessage}${keywordSuffix}`}
      />
    )
  }

  const { schema, sections } = parsedSchemaResult

  const handleFieldBlur = (
    key: string,
    spec: BlueprintPropertySpec,
    val: unknown,
  ) => {
    setTouchedFields((prev) => ({ ...prev, [key]: true }))
    const err = validateBlueprintFieldValue(
      key,
      spec,
      schema.required.has(key),
      val,
      branchSelectionByField[key],
    )
    setFieldErrors((prev) => {
      const copy = { ...prev }
      if (err) copy[key] = err
      else delete copy[key]
      return copy
    })
  }

  const clearErrorIfValidOnInput = (
    key: string,
    spec: BlueprintPropertySpec,
    val: unknown,
    overrideBranchIdx?: number,
  ) => {
    if (!fieldErrors[key]) return
    const err = validateBlueprintFieldValue(
      key,
      spec,
      schema.required.has(key),
      val,
      overrideBranchIdx ?? branchSelectionByField[key],
    )
    if (!err) {
      setFieldErrors((prev) => {
        const copy = { ...prev }
        delete copy[key]
        return copy
      })
    }
  }

  return (
    <form
      noValidate
      onSubmit={(e) => {
        e.preventDefault()
        e.stopPropagation()
        void form.handleSubmit()
      }}
      {...stylex.props(styles.form)}
    >
      {submitError ? (
        <InlineAlert
          tone="error"
          message={submitError}
          onDismiss={() => setSubmitError(null)}
        />
      ) : null}

      {sections.map((section) => (
        <fieldset key={section.title} {...stylex.props(styles.fieldset)}>
          <legend {...stylex.props(styles.legend)}>{section.title}</legend>
          <div {...stylex.props(styles.fieldGrid)}>
            {section.fields.map((fieldKey) => {
              const spec = schema.properties.get(fieldKey)
              if (!spec) return null
              const isReq = schema.required.has(fieldKey)
              const controlId = `${baseId}-${fieldKey}`
              const branchSelectId = `${controlId}-branch`
              const descId = `${controlId}-hint`
              const errorId = `${controlId}-error`
              const labelText = spec.title ?? humanizeFieldKey(fieldKey)
              const activeError = touchedFields[fieldKey]
                ? fieldErrors[fieldKey]
                : undefined
              const unionBranches = getUnionBranches(spec)
              const mixedUnion = hasMixedUnionBranchTypes(spec)
              const activeBranchIdx = branchSelectionByField[fieldKey] ?? 0
              const controlSpec = inferEffectiveControlSpec(
                spec,
                activeBranchIdx,
              )

              const hasDesc = Boolean(
                spec.description && spec.description.trim() !== "",
              )
              const describedByIds =
                [hasDesc ? descId : null, activeError ? errorId : null]
                  .filter(Boolean)
                  .join(" ") || undefined
              const isWide =
                controlSpec.type === "string" &&
                (controlSpec.maxLength ?? spec.maxLength ?? 0) >= 120 &&
                !spec.enum
              const technicalField = isIdentifierField(fieldKey, controlSpec)
              const stringEnumOptions = (spec.enum ?? controlSpec.enum)?.map(
                String,
              )
              const arrayItemEnumOptions = controlSpec.items?.enum?.map(String)
              const isBooleanArray =
                controlSpec.type === "array" &&
                controlSpec.items?.type === "boolean"

              return (
                <form.Field key={fieldKey} name={fieldKey}>
                  {(field) => (
                    <div
                      {...stylex.props(
                        styles.fieldStack,
                        isWide && styles.fieldStackWide,
                      )}
                    >
                      {mixedUnion ? (
                        <label
                          htmlFor={branchSelectId}
                          {...stylex.props(styles.label)}
                        >
                          <span>{labelText} Variant</span>
                          <select
                            id={branchSelectId}
                            value={String(activeBranchIdx)}
                            onChange={(e) => {
                              const nextIdx = Number(e.target.value)
                              setBranchSelectionByField((prev) => ({
                                ...prev,
                                [fieldKey]: nextIdx,
                              }))
                              const nextBranch = unionBranches[nextIdx]
                              const nextType = nextBranch
                                ? resolveBranchScalarType(nextBranch)
                                : "string"
                              const nextVal =
                                nextType === "boolean" ? false : ""
                              field.handleChange(nextVal)
                              clearErrorIfValidOnInput(
                                fieldKey,
                                spec,
                                nextVal,
                                nextIdx,
                              )
                            }}
                            {...stylex.props(styles.branchSelect)}
                          >
                            {unionBranches.map((br, idx) => (
                              <option key={idx} value={String(idx)}>
                                {describeBranchOption(br, idx)}
                              </option>
                            ))}
                          </select>
                        </label>
                      ) : null}

                      {controlSpec.type === "boolean" ? (
                        <>
                          <label
                            htmlFor={controlId}
                            {...stylex.props(styles.checkboxRow)}
                          >
                            <input
                              ref={(el) => {
                                if (el) controlRefs.current.set(fieldKey, el)
                              }}
                              id={controlId}
                              type="checkbox"
                              checked={Boolean(field.state.value)}
                              aria-invalid={activeError ? "true" : "false"}
                              aria-describedby={describedByIds}
                              onChange={(e) => {
                                field.handleChange(e.target.checked)
                                clearErrorIfValidOnInput(
                                  fieldKey,
                                  spec,
                                  e.target.checked,
                                )
                              }}
                              onBlur={() =>
                                handleFieldBlur(
                                  fieldKey,
                                  spec,
                                  field.state.value,
                                )
                              }
                            />
                            <span>{labelText}</span>
                          </label>
                          {hasDesc ? (
                            <p id={descId} {...stylex.props(styles.hintText)}>
                              {spec.description}
                            </p>
                          ) : null}
                        </>
                      ) : controlSpec.type === "array" &&
                        arrayItemEnumOptions ? (
                        <fieldset
                          {...stylex.props(styles.innerGroupFieldset)}
                          aria-describedby={describedByIds}
                        >
                          <legend {...stylex.props(styles.legend)}>
                            {labelText}
                            {!isReq ? " (Optional)" : ""}
                          </legend>
                          {hasDesc ? (
                            <p id={descId} {...stylex.props(styles.hintText)}>
                              {spec.description}
                            </p>
                          ) : null}
                          <div {...stylex.props(styles.checkboxGroup)}>
                            {arrayItemEnumOptions.map((opt, optIdx) => {
                              const currentArr = Array.isArray(
                                field.state.value,
                              )
                                ? (field.state.value as Array<string>).map(
                                    String,
                                  )
                                : []
                              const checked = currentArr.includes(opt)
                              return (
                                <label
                                  key={opt}
                                  {...stylex.props(styles.checkboxRow)}
                                >
                                  <input
                                    ref={(el) => {
                                      if (optIdx === 0 && el) {
                                        controlRefs.current.set(fieldKey, el)
                                      }
                                    }}
                                    type="checkbox"
                                    checked={checked}
                                    onChange={(e) => {
                                      const next = e.target.checked
                                        ? [...currentArr, opt]
                                        : currentArr.filter((x) => x !== opt)
                                      field.handleChange(next)
                                      clearErrorIfValidOnInput(
                                        fieldKey,
                                        spec,
                                        next,
                                      )
                                    }}
                                    onBlur={() =>
                                      handleFieldBlur(
                                        fieldKey,
                                        spec,
                                        field.state.value,
                                      )
                                    }
                                  />
                                  <span>{opt}</span>
                                </label>
                              )
                            })}
                          </div>
                        </fieldset>
                      ) : (
                        <>
                          <label
                            htmlFor={controlId}
                            {...stylex.props(styles.label)}
                          >
                            <span>{labelText}</span>
                            {!isReq ? (
                              <StatusBadge tone="neutral">Optional</StatusBadge>
                            ) : controlSpec.maxLength !== undefined &&
                              typeof field.state.value === "string" &&
                              field.state.value.length > 0 ? (
                              <span>
                                {countUnicodeCodePoints(field.state.value)}/
                                {controlSpec.maxLength}
                              </span>
                            ) : null}
                          </label>

                          {hasDesc ? (
                            <p id={descId} {...stylex.props(styles.hintText)}>
                              {spec.description}
                            </p>
                          ) : null}

                          {controlSpec.type === "array" ? (
                            <input
                              ref={(el) => {
                                if (el) controlRefs.current.set(fieldKey, el)
                              }}
                              id={controlId}
                              type="text"
                              placeholder={
                                isBooleanArray
                                  ? "Comma-separated true/false values (for example true, false)"
                                  : "Comma-separated values"
                              }
                              value={
                                Array.isArray(field.state.value)
                                  ? field.state.value.map(String).join(", ")
                                  : String(field.state.value ?? "")
                              }
                              aria-invalid={activeError ? "true" : "false"}
                              aria-describedby={describedByIds}
                              onChange={(e) => {
                                field.handleChange(e.target.value)
                                clearErrorIfValidOnInput(
                                  fieldKey,
                                  spec,
                                  e.target.value,
                                )
                              }}
                              onBlur={() =>
                                handleFieldBlur(
                                  fieldKey,
                                  spec,
                                  field.state.value,
                                )
                              }
                              {...stylex.props(
                                styles.input,
                                Boolean(activeError) && styles.inputInvalid,
                              )}
                            />
                          ) : stringEnumOptions &&
                            stringEnumOptions.length > 0 ? (
                            <select
                              ref={(el) => {
                                if (el) controlRefs.current.set(fieldKey, el)
                              }}
                              id={controlId}
                              value={String(field.state.value ?? "")}
                              aria-invalid={activeError ? "true" : "false"}
                              aria-describedby={describedByIds}
                              onChange={(e) => {
                                field.handleChange(e.target.value)
                                clearErrorIfValidOnInput(
                                  fieldKey,
                                  spec,
                                  e.target.value,
                                )
                              }}
                              onBlur={() =>
                                handleFieldBlur(
                                  fieldKey,
                                  spec,
                                  field.state.value,
                                )
                              }
                              {...stylex.props(
                                styles.input,
                                Boolean(activeError) && styles.inputInvalid,
                              )}
                            >
                              {!isReq ? (
                                <option value="">Not specified</option>
                              ) : null}
                              {stringEnumOptions.map((opt) => (
                                <option key={opt} value={opt}>
                                  {opt}
                                </option>
                              ))}
                            </select>
                          ) : controlSpec.type === "integer" ||
                            controlSpec.type === "number" ? (
                            <input
                              ref={(el) => {
                                if (el) controlRefs.current.set(fieldKey, el)
                              }}
                              id={controlId}
                              type="number"
                              inputMode={
                                controlSpec.type === "integer"
                                  ? "numeric"
                                  : "decimal"
                              }
                              min={controlSpec.minimum}
                              max={controlSpec.maximum}
                              step={
                                controlSpec.type === "integer" ? 1 : "any"
                              }
                              value={String(field.state.value ?? "")}
                              aria-invalid={activeError ? "true" : "false"}
                              aria-describedby={describedByIds}
                              onChange={(e) => {
                                const raw = e.target.value
                                field.handleChange(raw)
                                clearErrorIfValidOnInput(fieldKey, spec, raw)
                              }}
                              onBlur={() =>
                                handleFieldBlur(
                                  fieldKey,
                                  spec,
                                  field.state.value,
                                )
                              }
                              {...stylex.props(
                                styles.input,
                                Boolean(activeError) && styles.inputInvalid,
                              )}
                            />
                          ) : isWide ? (
                            <textarea
                              ref={(el) => {
                                if (el) controlRefs.current.set(fieldKey, el)
                              }}
                              id={controlId}
                              value={String(field.state.value ?? "")}
                              aria-invalid={activeError ? "true" : "false"}
                              aria-describedby={describedByIds}
                              onChange={(e) => {
                                field.handleChange(e.target.value)
                                clearErrorIfValidOnInput(
                                  fieldKey,
                                  spec,
                                  e.target.value,
                                )
                              }}
                              onBlur={() =>
                                handleFieldBlur(
                                  fieldKey,
                                  spec,
                                  field.state.value,
                                )
                              }
                              {...stylex.props(
                                styles.textarea,
                                Boolean(activeError) && styles.inputInvalid,
                              )}
                            />
                          ) : (
                            <input
                              ref={(el) => {
                                if (el) controlRefs.current.set(fieldKey, el)
                              }}
                              id={controlId}
                              type="text"
                              value={String(field.state.value ?? "")}
                              autoCorrect={technicalField ? "off" : undefined}
                              autoCapitalize={
                                technicalField ? "none" : undefined
                              }
                              spellCheck={technicalField ? false : undefined}
                              aria-invalid={activeError ? "true" : "false"}
                              aria-describedby={describedByIds}
                              onChange={(e) => {
                                field.handleChange(e.target.value)
                                clearErrorIfValidOnInput(
                                  fieldKey,
                                  spec,
                                  e.target.value,
                                )
                              }}
                              onBlur={() =>
                                handleFieldBlur(
                                  fieldKey,
                                  spec,
                                  field.state.value,
                                )
                              }
                              {...stylex.props(
                                styles.input,
                                Boolean(activeError) && styles.inputInvalid,
                              )}
                            />
                          )}
                        </>
                      )}

                      {activeError ? (
                        <p id={errorId} {...stylex.props(styles.errorMsg)}>
                          {activeError}
                        </p>
                      ) : null}
                    </div>
                  )}
                </form.Field>
              )
            })}
          </div>
        </fieldset>
      ))}

      <div {...stylex.props(styles.footerRow)}>
        <StatusBadge tone="neutral">{props.blueprintKey}</StatusBadge>
        <Button type="submit" variant="primary" disabled={submitting}>
          {submitting ? "Submitting..." : props.submitLabel}
        </Button>
      </div>
    </form>
  )
}
