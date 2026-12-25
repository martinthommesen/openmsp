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
import React, {
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react"

import { ui } from "./workspace.styles"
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

const humanizeFieldKey = (key: string): string =>
  key.replace(/_/g, " ").replace(/\b\w/g, (ch) => ch.toUpperCase())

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

// Use the same coercion and error labels for blur, edits and submission.
function readField(
  key: string,
  spec: BlueprintPropertySpec,
  required: boolean,
  raw: unknown,
  branch?: number,
): { error: string | null; value?: unknown } {
  if (!required && isOptionalEmptyRawValue(spec, raw)) return { error: null }
  const label = spec.title || humanizeFieldKey(key)
  const control = inferEffectiveControlSpec(spec, branch)
  const parsed = coerceBlueprintFieldValue(control, raw)
  if (!parsed.ok) return { error: parsed.error }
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

// TanStack Form interprets dots and brackets as paths. Address controls by
// their schema position and restore each literal name at the API boundary.
function buildInitialValues(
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
    } else if (control.type === "boolean") values[name] = false
    else if (control.type === "array" && control.items?.enum) values[name] = []
    else values[name] = ""
  }
  return { values, branchIndices, names }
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
    gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 12rem), 1fr))",
    gap: "0.625rem",
    alignItems: "start",
  },
  fieldStack: {
    minInlineSize: 0,
    overflowWrap: "anywhere",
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
  inputInvalid: {
    borderColor: tokens.criticalText,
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
})

const isIdentifierField = (key: string, spec: BlueprintPropertySpec): boolean =>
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
  readonly disabled?: boolean
  readonly submitDisabled?: boolean
  readonly onSubmitValidated: (
    normalizedPayload: Record<string, unknown>,
  ) => Promise<void> | void
}) {
  const baseId = useId()
  const controlRefs = useRef<Map<string, HTMLElement>>(new Map())
  const focusAfterValidation = useRef<string | null>(null)
  const [fieldErrors, setFieldErrors] = useState(new Map<string, string>())
  useLayoutEffect(() => {
    const key = focusAfterValidation.current
    if (key !== null) controlRefs.current.get(key)?.focus()
    focusAfterValidation.current = null
  }, [fieldErrors])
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
        : {
            values: {} as Record<string, unknown>,
            branchIndices: {},
            names: new Map<string, string>(),
          },
    [parsedSchemaResult, props.prefilledValues],
  )

  const form = useForm({
    defaultValues: initialBundle.values,
    onSubmit: async ({ value }) => {
      if (
        !parsedSchemaResult.ok ||
        submitting ||
        props.disabled ||
        props.submitDisabled
      )
        return
      setSubmitError(null)

      const nextErrors = new Map<string, string>()
      const coercedPayload: Record<string, unknown> = Object.create(null)
      const { schema } = parsedSchemaResult
      for (const [key, spec] of schema.properties) {
        const result = readField(
          key,
          spec,
          schema.required.has(key),
          value[initialBundle.names.get(key)!],
          branchSelectionByField[key],
        )
        if (result.error) nextErrors.set(key, result.error)
        else if (result.value !== undefined) coercedPayload[key] = result.value
      }
      if (!nextErrors.size) {
        const check = validateBlueprintPayload(schema, coercedPayload)
        if (!check.ok) {
          for (const [key, message] of Object.entries(check.errors))
            nextErrors.set(key, message)
        }
      }
      setFieldErrors(nextErrors)
      if (nextErrors.size) {
        const key = nextErrors.keys().next().value!
        if (controlRefs.current.has(key)) focusAfterValidation.current = key
        else setSubmitError(nextErrors.get(key)!)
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
    form.reset(initialBundle.values)
    setBranchSelectionByField(initialBundle.branchIndices)
    setFieldErrors(new Map())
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

  function validateField(
    key: string,
    spec: BlueprintPropertySpec,
    value: unknown,
    branch = branchSelectionByField[key],
  ) {
    const { error } = readField(
      key,
      spec,
      schema.required.has(key),
      value,
      branch,
    )
    setFieldErrors((previous) => {
      if ((previous.get(key) ?? null) === error) return previous
      const next = new Map(previous)
      if (error) next.set(key, error)
      else next.delete(key)
      return next
    })
  }

  function checkCorrection(
    key: string,
    spec: BlueprintPropertySpec,
    value: unknown,
    branch?: number,
  ) {
    if (fieldErrors.has(key)) validateField(key, spec, value, branch)
  }

  return (
    <form
      method="post"
      aria-busy={submitting}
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

      {sections.map((section, sectionIndex) => (
        <fieldset
          key={sectionIndex}
          disabled={submitting || props.disabled}
          {...stylex.props(styles.fieldset)}
        >
          <legend {...stylex.props(styles.legend)}>{section.title}</legend>
          <div {...stylex.props(styles.fieldGrid)}>
            {section.fields.map((fieldKey) => {
              const spec = schema.properties.get(fieldKey)
              if (!spec) return null
              const isReq = schema.required.has(fieldKey)
              const name = initialBundle.names.get(fieldKey)!
              const controlId = `${baseId}-${name}`
              const branchSelectId = `${controlId}-branch`
              const descId = `${controlId}-hint`
              const errorId = `${controlId}-error`
              const labelText = spec.title ?? humanizeFieldKey(fieldKey)
              const activeError = fieldErrors.get(fieldKey)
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
                <form.Field key={fieldKey} name={name}>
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
                              checkCorrection(fieldKey, spec, nextVal, nextIdx)
                            }}
                            {...stylex.props(ui.field, ui.full)}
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
                              checked={
                                field.state.value === true ||
                                field.state.value === "true"
                              }
                              aria-invalid={activeError ? "true" : "false"}
                              aria-describedby={describedByIds}
                              onChange={(e) => {
                                field.handleChange(e.target.checked)
                                checkCorrection(
                                  fieldKey,
                                  spec,
                                  e.target.checked,
                                )
                              }}
                              onBlur={() =>
                                validateField(fieldKey, spec, field.state.value)
                              }
                            />
                            <span>
                              {labelText}
                              {!isReq ? " (optional)" : ""}
                            </span>
                          </label>
                          {hasDesc ? (
                            <p id={descId} {...stylex.props(ui.meta)}>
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
                            <p id={descId} {...stylex.props(ui.meta)}>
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
                                    aria-invalid={Boolean(activeError)}
                                    aria-describedby={describedByIds}
                                    onChange={(e) => {
                                      const next = e.target.checked
                                        ? [...currentArr, opt]
                                        : currentArr.filter((x) => x !== opt)
                                      field.handleChange(next)
                                      checkCorrection(fieldKey, spec, next)
                                    }}
                                    onBlur={() =>
                                      validateField(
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
                            <p id={descId} {...stylex.props(ui.meta)}>
                              {spec.description}
                            </p>
                          ) : null}

                          {controlSpec.type === "array" ? (
                            <input
                              ref={(el) => {
                                if (el) controlRefs.current.set(fieldKey, el)
                              }}
                              id={controlId}
                              required={isReq}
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
                                checkCorrection(fieldKey, spec, e.target.value)
                              }}
                              onBlur={() =>
                                validateField(fieldKey, spec, field.state.value)
                              }
                              {...stylex.props(
                                ui.field,
                                ui.full,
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
                              required={isReq}
                              value={String(field.state.value ?? "")}
                              aria-invalid={activeError ? "true" : "false"}
                              aria-describedby={describedByIds}
                              onChange={(e) => {
                                field.handleChange(e.target.value)
                                checkCorrection(fieldKey, spec, e.target.value)
                              }}
                              onBlur={() =>
                                validateField(fieldKey, spec, field.state.value)
                              }
                              {...stylex.props(
                                ui.field,
                                ui.full,
                                Boolean(activeError) && styles.inputInvalid,
                              )}
                            >
                              <option value="" disabled={isReq}>
                                {isReq ? "Choose an option" : "Not specified"}
                              </option>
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
                              required={isReq}
                              type="number"
                              inputMode={
                                controlSpec.type === "integer"
                                  ? "numeric"
                                  : "decimal"
                              }
                              min={controlSpec.minimum}
                              max={controlSpec.maximum}
                              step={controlSpec.type === "integer" ? 1 : "any"}
                              value={String(field.state.value ?? "")}
                              aria-invalid={activeError ? "true" : "false"}
                              aria-describedby={describedByIds}
                              onChange={(e) => {
                                const raw = e.target.value
                                field.handleChange(raw)
                                checkCorrection(fieldKey, spec, raw)
                              }}
                              onBlur={() =>
                                validateField(fieldKey, spec, field.state.value)
                              }
                              {...stylex.props(
                                ui.field,
                                ui.full,
                                Boolean(activeError) && styles.inputInvalid,
                              )}
                            />
                          ) : isWide ? (
                            <textarea
                              ref={(el) => {
                                if (el) controlRefs.current.set(fieldKey, el)
                              }}
                              id={controlId}
                              required={isReq}
                              value={String(field.state.value ?? "")}
                              aria-invalid={activeError ? "true" : "false"}
                              aria-describedby={describedByIds}
                              onChange={(e) => {
                                field.handleChange(e.target.value)
                                checkCorrection(fieldKey, spec, e.target.value)
                              }}
                              onBlur={() =>
                                validateField(fieldKey, spec, field.state.value)
                              }
                              {...stylex.props(
                                ui.field,
                                ui.textarea,
                                Boolean(activeError) && styles.inputInvalid,
                              )}
                            />
                          ) : (
                            <input
                              ref={(el) => {
                                if (el) controlRefs.current.set(fieldKey, el)
                              }}
                              id={controlId}
                              required={isReq}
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
                                checkCorrection(fieldKey, spec, e.target.value)
                              }}
                              onBlur={() =>
                                validateField(fieldKey, spec, field.state.value)
                              }
                              {...stylex.props(
                                ui.field,
                                ui.full,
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

      <div {...stylex.props(ui.rowBetween)}>
        <span {...stylex.props(ui.meta)}>
          All fields are required unless marked optional.
        </span>
        <Button
          type="submit"
          variant="primary"
          disabled={submitting || props.disabled || props.submitDisabled}
        >
          {submitting ? "Submitting…" : props.submitLabel}
        </Button>
      </div>
    </form>
  )
}
