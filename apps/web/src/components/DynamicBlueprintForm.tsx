import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useForm } from "@tanstack/react-form"
import { Either, Schema } from "effect"
import React, { useEffect, useId, useMemo, useRef, useState } from "react"

export interface BlueprintPropertySpec {
  readonly type: "string" | "integer" | "number" | "boolean" | "array"
  readonly title?: string
  readonly description?: string
  readonly enum?: ReadonlyArray<string>
  readonly minLength?: number
  readonly maxLength?: number
  readonly pattern?: string
  readonly format?: string
  readonly minimum?: number
  readonly maximum?: number
  readonly default?: unknown
  readonly items?: {
    readonly type?: string
    readonly enum?: ReadonlyArray<string>
  }
}

export interface ParsedBlueprintJsonSchema {
  readonly required: ReadonlySet<string>
  readonly additionalProperties: boolean
  readonly properties: ReadonlyMap<string, BlueprintPropertySpec>
}

export interface ParsedBlueprintFormSection {
  readonly title: string
  readonly fields: ReadonlyArray<string>
}

const RawLayoutSectionSchema = Schema.Struct({
  title: Schema.String,
  fields: Schema.Array(Schema.String),
})

const RawLayoutSchema = Schema.Struct({
  sections: Schema.Array(RawLayoutSectionSchema),
})

export const parseBlueprintJsonSchema = (
  rawJson: string,
): ParsedBlueprintJsonSchema => {
  if (!rawJson || rawJson.trim() === "") {
    return {
      required: new Set(),
      additionalProperties: true,
      properties: new Map(),
    }
  }
  const parsed = JSON.parse(rawJson) as {
    required?: unknown
    additionalProperties?: unknown
    properties?: Record<string, Record<string, unknown>>
  }
  const reqSet = new Set<string>(
    Array.isArray(parsed.required) ? parsed.required.map(String) : [],
  )
  const propsMap = new Map<string, BlueprintPropertySpec>()
  for (const [key, spec] of Object.entries(parsed.properties ?? {})) {
    if (!spec || typeof spec !== "object") continue
    const rawType = typeof spec["type"] === "string" ? spec["type"] : "string"
    const normalizedType: BlueprintPropertySpec["type"] =
      rawType === "integer" ||
      rawType === "number" ||
      rawType === "boolean" ||
      rawType === "array"
        ? rawType
        : "string"
    propsMap.set(key, {
      type: normalizedType,
      title: typeof spec["title"] === "string" ? spec["title"] : undefined,
      description:
        typeof spec["description"] === "string"
          ? spec["description"]
          : undefined,
      enum: Array.isArray(spec["enum"]) ? spec["enum"].map(String) : undefined,
      minLength:
        typeof spec["minLength"] === "number" ? spec["minLength"] : undefined,
      maxLength:
        typeof spec["maxLength"] === "number" ? spec["maxLength"] : undefined,
      pattern:
        typeof spec["pattern"] === "string" ? spec["pattern"] : undefined,
      format: typeof spec["format"] === "string" ? spec["format"] : undefined,
      minimum:
        typeof spec["minimum"] === "number" ? spec["minimum"] : undefined,
      maximum:
        typeof spec["maximum"] === "number" ? spec["maximum"] : undefined,
      default: spec["default"],
      items:
        typeof spec["items"] === "object" && spec["items"] !== null
          ? {
              type:
                typeof (spec["items"] as Record<string, unknown>)["type"] ===
                "string"
                  ? String((spec["items"] as Record<string, unknown>)["type"])
                  : undefined,
              enum: Array.isArray(
                (spec["items"] as Record<string, unknown>)["enum"],
              )
                ? (
                    (spec["items"] as Record<string, unknown>)[
                      "enum"
                    ] as Array<unknown>
                  ).map(String)
                : undefined,
            }
          : undefined,
    })
  }
  return {
    required: reqSet,
    additionalProperties: parsed.additionalProperties !== false,
    properties: propsMap,
  }
}

export const parseBlueprintLayoutSections = (
  rawLayoutJson: string,
  schema: ParsedBlueprintJsonSchema,
): ReadonlyArray<ParsedBlueprintFormSection> => {
  const allKeys = Array.from(schema.properties.keys())
  if (rawLayoutJson && rawLayoutJson.trim() !== "") {
    try {
      const parsed: unknown = JSON.parse(rawLayoutJson)
      const decoded = Schema.decodeUnknownEither(RawLayoutSchema)(parsed)
      if (Either.isRight(decoded) && decoded.right.sections.length > 0) {
        const covered = new Set<string>()
        const sections: Array<ParsedBlueprintFormSection> = []
        for (const sec of decoded.right.sections) {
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

const parseFreeformArrayTokens = (rawValue: unknown): Array<string> => {
  if (Array.isArray(rawValue)) {
    return rawValue
      .map((item) => String(item).trim())
      .filter((item) => item !== "")
  }
  if (typeof rawValue === "string") {
    return rawValue
      .split(/[,\n]/)
      .map((item) => item.trim())
      .filter((item) => item !== "")
  }
  return []
}

export const validateBlueprintFieldValue = (
  fieldKey: string,
  spec: BlueprintPropertySpec,
  isRequired: boolean,
  rawValue: unknown,
): string | null => {
  const label = spec.title ?? humanizeFieldKey(fieldKey)

  if (spec.type === "boolean") {
    if (isRequired && typeof rawValue !== "boolean") {
      return `${label} is required.`
    }
    return null
  }

  if (spec.type === "array") {
    const arr = parseFreeformArrayTokens(rawValue)
    if (isRequired && arr.length === 0) {
      return `Provide at least one ${label.toLowerCase()} value.`
    }
    if (spec.items?.type === "integer" || spec.items?.type === "number") {
      for (const item of arr) {
        const n = Number(item)
        if (!Number.isFinite(n)) {
          return `${label} items must be valid numbers (${item}).`
        }
        if (spec.items.type === "integer" && !Number.isInteger(n)) {
          return `${label} items must be whole integers (${item}).`
        }
      }
    }
    if (spec.items?.enum) {
      for (const item of arr) {
        if (!spec.items.enum.includes(item)) {
          return `${label} contains an unsupported option (${item}).`
        }
      }
    }
    return null
  }

  if (spec.type === "integer" || spec.type === "number") {
    const trimmed =
      typeof rawValue === "string" ? rawValue.trim() : rawValue
    if (trimmed === "" || trimmed === undefined || trimmed === null) {
      return isRequired ? `Enter ${label.toLowerCase()}.` : null
    }
    const num = typeof trimmed === "number" ? trimmed : Number(trimmed)
    if (!Number.isFinite(num)) {
      return `${label} must be a valid number.`
    }
    if (spec.type === "integer" && !Number.isInteger(num)) {
      return `${label} must be a whole integer.`
    }
    if (spec.minimum !== undefined && num < spec.minimum) {
      return `${label} must be at least ${spec.minimum}.`
    }
    if (spec.maximum !== undefined && num > spec.maximum) {
      return `${label} must be at most ${spec.maximum}.`
    }
    return null
  }

  // String validation
  const str = typeof rawValue === "string" ? rawValue : String(rawValue ?? "")
  if (str.trim() === "") {
    return isRequired ? `Enter ${label.toLowerCase()}.` : null
  }
  if (spec.enum && !spec.enum.includes(str)) {
    return `Choose one of: ${spec.enum.join(", ")}.`
  }
  if (spec.minLength !== undefined && str.length < spec.minLength) {
    return `${label} must be at least ${spec.minLength} characters.`
  }
  if (spec.maxLength !== undefined && str.length > spec.maxLength) {
    return `${label} must be at most ${spec.maxLength} characters.`
  }
  if (spec.pattern) {
    try {
      const re = new RegExp(spec.pattern)
      if (!re.test(str)) {
        return `${label} must match pattern ${spec.pattern}.`
      }
    } catch {
      // Invalid regex ignored on client; enforced server-side via RE2
    }
  }
  if (spec.format === "uri") {
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:.+/.test(str)) {
      return `${label} must be a valid URI (for example sid:cfs:tenant:service).`
    }
  } else if (spec.format === "uuid") {
    if (
      !/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(
        str,
      )
    ) {
      return `${label} must be a valid UUID.`
    }
  }
  return null
}

const buildInitialValues = (
  schema: ParsedBlueprintJsonSchema,
  prefilled?: Record<string, unknown>,
): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  for (const [key, spec] of schema.properties.entries()) {
    const isReq = schema.required.has(key)
    if (prefilled && key in prefilled && prefilled[key] !== undefined) {
      if (
        spec.type === "array" &&
        !spec.items?.enum &&
        Array.isArray(prefilled[key])
      ) {
        out[key] = (prefilled[key] as Array<unknown>).map(String).join(", ")
      } else {
        out[key] = prefilled[key]
      }
      continue
    }
    if (spec.default !== undefined) {
      if (
        spec.type === "array" &&
        !spec.items?.enum &&
        Array.isArray(spec.default)
      ) {
        out[key] = (spec.default as Array<unknown>).map(String).join(", ")
      } else {
        out[key] = spec.default
      }
      continue
    }
    if (spec.type === "boolean") {
      out[key] = false
    } else if (spec.type === "array") {
      out[key] = spec.items?.enum ? [] : ""
    } else if (spec.type === "integer" || spec.type === "number") {
      out[key] = isReq ? String(spec.minimum ?? 1) : ""
    } else if (spec.enum && spec.enum.length > 0) {
      out[key] = isReq ? spec.enum[0]! : ""
    } else {
      out[key] = ""
    }
  }
  return out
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

const isIdentifierField = (key: string, spec: BlueprintPropertySpec): boolean =>
  Boolean(spec.pattern) ||
  spec.format === "uri" ||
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
      return {
        ok: false as const,
        errorMessage:
          err instanceof Error
            ? err.message
            : "Blueprint JSON Schema could not be parsed.",
      }
    }
  }, [props.jsonSchema, props.uiFormLayoutJson])

  const initialValues = useMemo(
    () =>
      parsedSchemaResult.ok
        ? buildInitialValues(parsedSchemaResult.schema, props.prefilledValues)
        : {},
    [parsedSchemaResult, props.prefilledValues],
  )

  const form = useForm({
    defaultValues: initialValues,
    onSubmit: async ({ value }) => {
      if (!parsedSchemaResult.ok) return
      setSubmitError(null)

      const nextErrors: Record<string, string> = {}
      const nextTouched: Record<string, boolean> = {}
      const normalized: Record<string, unknown> = {}
      let firstInvalidKey: string | null = null

      for (const [key, spec] of parsedSchemaResult.schema.properties.entries()) {
        const isReq = parsedSchemaResult.schema.required.has(key)
        nextTouched[key] = true
        const rawVal = value[key]
        const err = validateBlueprintFieldValue(key, spec, isReq, rawVal)
        if (err) {
          nextErrors[key] = err
          if (!firstInvalidKey) firstInvalidKey = key
        } else if (spec.type === "integer" || spec.type === "number") {
          const trimmed =
            typeof rawVal === "string" ? rawVal.trim() : rawVal
          if (trimmed !== "" && trimmed !== undefined && trimmed !== null) {
            normalized[key] = Number(trimmed)
          }
        } else if (spec.type === "array") {
          const tokens = parseFreeformArrayTokens(rawVal)
          if (isReq || tokens.length > 0) {
            normalized[key] =
              spec.items?.type === "integer" || spec.items?.type === "number"
                ? tokens.map(Number)
                : tokens
          }
        } else if (spec.type === "string") {
          const s = typeof rawVal === "string" ? rawVal : String(rawVal ?? "")
          if (isReq || s !== "") {
            normalized[key] = s
          }
        } else {
          normalized[key] = rawVal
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
        await props.onSubmitValidated(normalized)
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
    const nextInit = buildInitialValues(
      parsedSchemaResult.schema,
      props.prefilledValues,
    )
    for (const [k, v] of Object.entries(nextInit)) {
      form.setFieldValue(k, v)
    }
    setTouchedFields({})
    setFieldErrors({})
    setSubmitError(null)
  }, [props.blueprintKey, props.jsonSchema, props.prefilledValues])

  if (!parsedSchemaResult.ok) {
    return (
      <InlineAlert
        tone="error"
        message={`Invalid Blueprint JSON Schema: ${parsedSchemaResult.errorMessage}`}
      />
    )
  }

  const { schema, sections } = parsedSchemaResult

  const handleFieldBlur = (key: string, spec: BlueprintPropertySpec, val: unknown) => {
    setTouchedFields((prev) => ({ ...prev, [key]: true }))
    const err = validateBlueprintFieldValue(
      key,
      spec,
      schema.required.has(key),
      val,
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
  ) => {
    if (!fieldErrors[key]) return
    const err = validateBlueprintFieldValue(
      key,
      spec,
      schema.required.has(key),
      val,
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
              const descId = `${controlId}-hint`
              const errorId = `${controlId}-error`
              const labelText = spec.title ?? humanizeFieldKey(fieldKey)
              const activeError = touchedFields[fieldKey]
                ? fieldErrors[fieldKey]
                : undefined
              const hasDesc = Boolean(spec.description && spec.description.trim() !== "")
              const describedByIds =
                [hasDesc ? descId : null, activeError ? errorId : null]
                  .filter(Boolean)
                  .join(" ") || undefined
              const isWide =
                spec.type === "string" &&
                (spec.maxLength ?? 0) >= 120 &&
                !spec.enum
              const technicalField = isIdentifierField(fieldKey, spec)

              return (
                <form.Field key={fieldKey} name={fieldKey}>
                  {(field) => (
                    <div
                      {...stylex.props(
                        styles.fieldStack,
                        isWide && styles.fieldStackWide,
                      )}
                    >
                      {spec.type === "boolean" ? (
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
                      ) : spec.type === "array" && spec.items?.enum ? (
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
                            {spec.items.enum.map((opt, optIdx) => {
                              const currentArr = Array.isArray(field.state.value)
                                ? (field.state.value as Array<string>)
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
                            ) : null}
                          </label>

                          {hasDesc ? (
                            <p id={descId} {...stylex.props(styles.hintText)}>
                              {spec.description}
                            </p>
                          ) : null}

                          {spec.type === "array" ? (
                            <input
                              ref={(el) => {
                                if (el) controlRefs.current.set(fieldKey, el)
                              }}
                              id={controlId}
                              type="text"
                              placeholder="Comma-separated values"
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
                          ) : spec.enum && spec.enum.length > 0 ? (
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
                              {spec.enum.map((opt) => (
                                <option key={opt} value={opt}>
                                  {opt}
                                </option>
                              ))}
                            </select>
                          ) : spec.type === "integer" ||
                            spec.type === "number" ? (
                            <input
                              ref={(el) => {
                                if (el) controlRefs.current.set(fieldKey, el)
                              }}
                              id={controlId}
                              type="number"
                              inputMode={
                                spec.type === "integer" ? "numeric" : "decimal"
                              }
                              min={spec.minimum}
                              max={spec.maximum}
                              step={spec.type === "integer" ? 1 : "any"}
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
                              maxLength={spec.maxLength}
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
                              maxLength={spec.maxLength}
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
          {submitting ? "Submitting…" : props.submitLabel}
        </Button>
      </div>
    </form>
  )
}
