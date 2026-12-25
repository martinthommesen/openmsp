import {
  BlueprintSchemaUnsupportedError,
  countUnicodeCodePoints,
  type NormalizedBlueprintPropertySpec as BlueprintPropertySpec,
  parseAndNormalizeBlueprintSchema,
  validateBlueprintPayload,
} from "@openmsp/blueprint-sdk"
import { Button, InlineAlert, LiveStatusRegion } from "@openmsp/ui"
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
import { useFieldFeedback } from "./ValidatedField"
import {
  humanizeFieldKey,
  getUnionBranches,
  scalarChoices,
  hasMixedUnionBranchTypes,
  inferEffectiveControlSpec,
  readField,
  buildInitialValues,
  describeBranchOption,
  formSections,
} from "./blueprint_controls"

const styles = stylex.create({
  form: {
    display: "flex",
    flexDirection: "column",
    gap: "0.875rem",
  },
  fieldset: {
    minInlineSize: 0,
    margin: 0,
    padding: 0,
    borderWidth: 0,
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
  },
  legend: {
    maxInlineSize: "100%",
    overflowWrap: "anywhere",
    padding: 0,
    fontSize: "0.875rem",
    fontWeight: 650,
    color: tokens.textPrimary,
  },
  fieldGrid: {
    marginTop: "0.625rem",
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 12.5rem), 1fr))",
    columnGap: "1rem",
    rowGap: "0.625rem",
  },
  fieldStack: {
    minInlineSize: 0,
    overflowWrap: "anywhere",
    display: "grid",
    gridTemplateRows: "subgrid",
    gridRow: "span 2",
    rowGap: "0.25rem",
  },
  fieldBody: {
    minInlineSize: 0,
    display: "flex",
    flexDirection: "column",
    justifyContent: "flex-end",
    gap: "0.25rem",
  },
  fieldStackWide: { gridColumn: "1 / -1" },
  label: {
    display: "flex",
    flexWrap: "wrap",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.375rem",
    fontSize: "0.8125rem",
    fontWeight: 550,
    color: tokens.textPrimary,
  },
  optional: {
    color: tokens.textSecondary,
    fontSize: "0.75rem",
    fontWeight: 400,
  },
  inputInvalid: {
    borderColor: tokens.criticalText,
  },
  checkboxRow: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.5rem",
    minHeight: "2.25rem",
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
    minInlineSize: 0,
    margin: 0,
    padding: 0,
    borderWidth: 0,
  },
  groupLabel: {
    maxInlineSize: "100%",
    padding: 0,
    overflowWrap: "anywhere",
    fontSize: "0.8125rem",
    fontWeight: 550,
    color: tokens.textPrimary,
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

function numberHint(spec: BlueprintPropertySpec, hasDescription: boolean) {
  const whole = spec.type === "integer"
  const kind = whole ? "whole number" : "number"
  const { minimum, maximum, exclusiveMinimum, exclusiveMaximum } = spec
  const above =
    exclusiveMinimum !== undefined &&
    (minimum === undefined || exclusiveMinimum >= minimum)
  const below =
    exclusiveMaximum !== undefined &&
    (maximum === undefined || exclusiveMaximum <= maximum)
  if (minimum !== undefined && maximum !== undefined && !above && !below)
    return minimum === maximum
      ? `Enter ${minimum}.`
      : `Choose a ${kind} from ${minimum} to ${maximum}.`
  const lower = above
    ? `greater than ${exclusiveMinimum}`
    : minimum !== undefined
      ? `at least ${minimum}`
      : ""
  const upper = below
    ? `less than ${exclusiveMaximum}`
    : maximum !== undefined
      ? `at most ${maximum}`
      : ""
  const bounds = [lower, upper].filter(Boolean).join(" and ")
  if (bounds) return `Enter a ${kind} ${bounds}.`
  return whole && !hasDescription ? "Enter a whole number." : ""
}

function choiceLabel(value: unknown, choices: readonly unknown[]) {
  if (typeof value === "boolean")
    return choices.some((other) => typeof other !== "boolean")
      ? String(value)
      : value
        ? "Yes"
        : "No"
  if (value === "") return "Empty text"
  if (
    typeof value === "string" &&
    choices.some((other) => typeof other !== "string")
  )
    return JSON.stringify(value)
  return String(value)
}

type BlueprintInputProps = {
  control: BlueprintPropertySpec
  id: string
  fieldKey: string
  label: string
  required: boolean
  error?: string
  value: unknown
  wide: boolean
  description?: string
  focusTarget: (element: HTMLElement | null) => void
  change: (value: unknown) => void
  blur: () => void
}

function BlueprintInput({
  control,
  id,
  fieldKey,
  label,
  required,
  error,
  value,
  wide,
  description,
  focusTarget,
  change,
  blur,
}: BlueprintInputProps) {
  const options = scalarChoices(control)
  const items = control.items?.enum
  const numeric = control.type === "integer" || control.type === "number"
  const isArray = control.type === "array"
  // Mobile numeric keyboards can omit the minus key.
  const unsigned =
    (control.minimum ?? -1) >= 0 || (control.exclusiveMinimum ?? -1) >= 0
  const inputHint =
    isArray && !items
      ? control.items?.type === "boolean"
        ? "Separate true and false values with commas."
        : "Separate values with commas."
      : numeric && !options
        ? numberHint(control, Boolean(description?.trim()))
        : ""
  const hint = [description?.trim(), inputHint].filter(Boolean).join(" ")
  const hintId = id + "-hint"
  const errorId = id + "-error"
  const feedback = {
    "aria-invalid": Boolean(error),
    "aria-describedby":
      [hint ? hintId : null, error ? errorId : null]
        .filter(Boolean)
        .join(" ") || undefined,
  }
  const help = hint ? (
    <p id={hintId} {...stylex.props(ui.meta)}>
      {hint}
    </p>
  ) : null
  const invalid = Boolean(error) && styles.inputInvalid
  const fieldProps = {
    ...feedback,
    id,
    required,
    onBlur: blur,
    ref: focusTarget,
    ...stylex.props(ui.field, ui.full, invalid),
  }
  if (isArray && items) {
    const selected: unknown[] = Array.isArray(value) ? value : []
    return (
      <fieldset
        {...stylex.props(styles.innerGroupFieldset)}
        aria-describedby={feedback["aria-describedby"]}
        onBlur={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget)) blur()
        }}
      >
        <legend {...stylex.props(styles.groupLabel)}>
          {label}
          {!required ? " (optional)" : ""}
        </legend>
        {help}
        <div {...stylex.props(styles.checkboxGroup)}>
          {items.map((item, index) => (
            <label key={index} {...stylex.props(styles.checkboxRow)}>
              <input
                ref={index === 0 ? focusTarget : undefined}
                type="checkbox"
                checked={selected.includes(item)}
                {...feedback}
                onChange={(e) =>
                  change(
                    e.target.checked
                      ? [...selected, item]
                      : selected.filter((x) => x !== item),
                  )
                }
              />
              <span>{choiceLabel(item, items)}</span>
            </label>
          ))}
        </div>
      </fieldset>
    )
  }

  const technical = numeric || isIdentifierField(fieldKey, control)
  const textProps = {
    ...fieldProps,
    value: Array.isArray(value)
      ? value.map(String).join(", ")
      : String(value ?? ""),
    onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
      change(e.target.value),
    autoCorrect: technical ? "off" : undefined,
    autoCapitalize: technical ? "none" : undefined,
    spellCheck: technical ? false : undefined,
  }

  return (
    <>
      <label htmlFor={id} {...stylex.props(styles.label)}>
        <span>{label}</span>
        {!required ? (
          <span {...stylex.props(styles.optional)}>Optional</span>
        ) : null}
        {control.maxLength !== undefined &&
        typeof value === "string" &&
        value.length > 0 ? (
          <span>
            {countUnicodeCodePoints(value)}/{control.maxLength}
          </span>
        ) : null}
      </label>
      {help}
      {options ? (
        <select
          {...fieldProps}
          value={options.includes(value) ? JSON.stringify(value) : ""}
          onChange={(e) => change(options[e.currentTarget.selectedIndex - 1])}
        >
          <option value="" disabled={required}>
            {required ? "Choose an option" : "Not specified"}
          </option>
          {options.map((item, index) => (
            <option key={index} value={JSON.stringify(item)}>
              {choiceLabel(item, options)}
            </option>
          ))}
        </select>
      ) : wide ? (
        <textarea
          {...textProps}
          rows={3}
          {...stylex.props(ui.field, ui.textarea, invalid)}
        />
      ) : (
        <input
          {...textProps}
          type="text"
          inputMode={
            unsigned && control.type === "integer"
              ? "numeric"
              : unsigned && numeric
                ? "decimal"
                : control.format === "email"
                  ? "email"
                  : undefined
          }
        />
      )}
    </>
  )
}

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
  const [notice, announce] = useState("")
  const { schedule, cancel, afterPress } = useFieldFeedback(announce)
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
      const schema = parseAndNormalizeBlueprintSchema(props.jsonSchema)
      const sections = formSections(props.uiFormLayoutJson ?? "", schema)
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
      cancel()
      announce("")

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
        // Property order can change during storage. Focus in layout order.
        const key = parsedSchemaResult.sections
          .flatMap((s) => s.fields)
          .find((k) => nextErrors.has(k))
        if (key === undefined) setSubmitError(nextErrors.values().next().value!)
        else if (controlRefs.current.get(key) === document.activeElement) {
          schedule(
            schema.properties.get(key)?.title || humanizeFieldKey(key),
            nextErrors.get(key)!,
          )
        } else focusAfterValidation.current = key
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
    cancel()
    announce("")
  }, [props.blueprintKey, props.jsonSchema, props.prefilledValues, cancel])

  if (!parsedSchemaResult.ok) {
    const keywordSuffix =
      parsedSchemaResult.unsupportedKeywords.length > 0
        ? ` (unsupported keywords: ${parsedSchemaResult.unsupportedKeywords.join(", ")})`
        : ""
    return (
      <InlineAlert
        tone="error"
        message={`Cannot display this form. ${parsedSchemaResult.errorMessage}${keywordSuffix}`}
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
    return error
  }

  function checkCorrection(
    key: string,
    spec: BlueprintPropertySpec,
    value: unknown,
    branch?: number,
  ) {
    if (!fieldErrors.has(key)) return
    cancel()
    announce("")
    validateField(key, spec, value, branch)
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
      <LiveStatusRegion message={notice} />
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
          aria-describedby={
            section.description?.trim()
              ? `${baseId}-section${sectionIndex}`
              : undefined
          }
          disabled={submitting || props.disabled}
          {...stylex.props(styles.fieldset)}
        >
          <legend {...stylex.props(styles.legend)}>{section.title}</legend>
          {section.description?.trim() && (
            <p
              id={`${baseId}-section${sectionIndex}`}
              {...stylex.props(ui.description)}
            >
              {section.description}
            </p>
          )}
          <div {...stylex.props(styles.fieldGrid)}>
            {section.fields.map((fieldKey) => {
              const spec = schema.properties.get(fieldKey)!
              const isReq = schema.required.has(fieldKey)
              const name = initialBundle.names.get(fieldKey)!
              const controlId = `${baseId}-${name}`
              const branchSelectId = `${controlId}-branch`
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

              const isWide =
                controlSpec.type === "string" &&
                (controlSpec.maxLength ?? spec.maxLength ?? 0) >= 120 &&
                !spec.enum
              return (
                <form.Field key={fieldKey} name={name}>
                  {(field) => (
                    <div
                      {...stylex.props(
                        styles.fieldStack,
                        (isWide ||
                          (controlSpec.type === "array" &&
                            !controlSpec.items?.enum)) &&
                          styles.fieldStackWide,
                      )}
                    >
                      <div {...stylex.props(styles.fieldBody)}>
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
                                const nextVal =
                                  nextBranch?.const ??
                                  nextBranch?.default ??
                                  (nextBranch && scalarChoices(nextBranch)
                                    ? undefined
                                    : "")
                                field.handleChange(nextVal)
                                checkCorrection(
                                  fieldKey,
                                  spec,
                                  nextVal,
                                  nextIdx,
                                )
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

                        <BlueprintInput
                          control={controlSpec}
                          id={controlId}
                          fieldKey={fieldKey}
                          label={labelText}
                          required={isReq}
                          error={activeError}
                          value={field.state.value}
                          wide={isWide}
                          description={
                            controlSpec.description || spec.description
                          }
                          focusTarget={(el) => {
                            if (el) controlRefs.current.set(fieldKey, el)
                            else controlRefs.current.delete(fieldKey)
                          }}
                          change={(value) => {
                            field.handleChange(value)
                            checkCorrection(fieldKey, spec, value)
                          }}
                          blur={() => {
                            field.handleBlur()
                            afterPress(() => {
                              const error = validateField(
                                fieldKey,
                                spec,
                                field.state.value,
                              )
                              if (error && !activeError)
                                schedule(labelText, error)
                            })
                          }}
                        />
                      </div>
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
