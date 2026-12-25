import { mergeBlueprintOverride } from "@openmsp/blueprint-sdk"
import type { Blueprint, TenantBlueprintOverride } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useQueryClient } from "@tanstack/react-query"
import { useMemo, useState } from "react"
import { refreshStudio, ruleValues, version } from "../runtime/catalog"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import {
  AutonomyLimit,
  BlueprintRules,
  ConfirmChange,
  type DraftTracker,
} from "./BlueprintFields"
import { ValidatedField } from "./ValidatedField"
import { CommandForm } from "./CommandForm"
import { ui } from "./workspace.styles"

function fields(base: Blueprint, override?: TenantBlueprintOverride) {
  return {
    base,
    expectedOverrideId: override?.id,
    expectedOverrideVersion: override?.overrideVersion,
    enabled: override?.enabled ?? true,
    schemaSubtypePatchJson: override?.schemaSubtypePatchJson || "{}",
    celGuardExtensions: ruleValues(override?.celGuardExtensions),
    autonomyCap: override?.autonomyCap ?? 0,
  }
}
type Edit = ReturnType<typeof fields>

export function BlueprintOverride({
  tenantId,
  tenantName,
  draft,
  base,
  overrides,
  ready,
  announce,
}: {
  announce: (message: string) => void
  tenantId: string
  tenantName: string
  draft: DraftTracker
  base?: Blueprint
  overrides: readonly TenantBlueprintOverride[]
  ready: boolean
}) {
  const client = useQueryClient()
  const attempts = useCommandAttempts(tenantId)
  const pending = attempts.pending("save") || attempts.pending("delete")
  const [edit, setEdit] = useState<Edit>()
  const [confirm, setConfirm] = useState<"discard" | Edit>()
  const [error, setError] = useState("")
  const [success, setSuccess] = useState("")
  const active =
    base &&
    overrides.find(
      (ov) =>
        ov.tenantId === tenantId &&
        ov.blueprintKey === base.key &&
        ov.compatibleMajorVersion === base.majorVersion,
    )
  // Freeze the original write precondition on first edit, even across refetches.
  const form = edit ?? (base && fields(base, active))
  const schema = form?.base.jsonSchema
  const patch = form?.schemaSubtypePatchJson
  const problem = useMemo(() => {
    if (schema === undefined || !patch) return
    try {
      mergeBlueprintOverride(schema, patch)
    } catch (error) {
      return error instanceof Error
        ? error.message
        : "Enter a valid schema patch."
    }
  }, [schema, patch])
  if (!form || (!edit && !ready)) return null
  const other = form.base.id !== base?.id
  const stale =
    !other &&
    (form.expectedOverrideId !== active?.id ||
      form.expectedOverrideVersion !== active?.overrideVersion)
  const canWrite = ready && !pending && !other && !stale
  const label = `${form.base.key} v${form.base.majorVersion}`

  function change(patch: Partial<Edit>) {
    if (!form) return
    setEdit({ ...form, ...patch })
    draft.edit()
    setError("")
    setSuccess("")
  }
  function discard() {
    draft.saved()
    setEdit(undefined)
    setError("")
    setConfirm(undefined)
  }
  async function submit(snapshot: Edit, remove = false) {
    setConfirm(undefined)
    if (
      !canWrite ||
      (!remove && (problem || !snapshot.schemaSubtypePatchJson.trim()))
    )
      return
    setError("")
    setSuccess("")
    const {
      base,
      expectedOverrideId,
      expectedOverrideVersion,
      autonomyCap,
      ...values
    } = snapshot
    const target = {
      tenantId,
      blueprintKey: base.key,
      compatibleMajorVersion: base.majorVersion,
      expectedOverrideId,
      expectedOverrideVersion,
    }
    try {
      const done = remove
        ? await attempts.run("delete", target, async (body, signal) => {
            await runWithResilientRpc(
              "CatalogService.DeleteTenantBlueprintOverride",
              (c, rpcSignal) =>
                c.catalog.deleteTenantBlueprintOverride(body, {
                  signal: rpcSignal,
                }),
              signal,
            )
            await refreshStudio(client)
            return true
          })
        : await attempts.run(
            "save",
            { ...target, ...values, autonomyCap: autonomyCap || undefined },
            async (body, signal) => {
              await runWithResilientRpc(
                "CatalogService.ApplyTenantBlueprintOverride",
                (c, rpcSignal) =>
                  c.catalog.applyTenantBlueprintOverride(body, {
                    signal: rpcSignal,
                  }),
                signal,
              )
              await refreshStudio(client)
              return true
            },
          )
      if (!done) return
      discard()
      setSuccess(
        `${remove ? "Removed" : "Saved"} the ${label} override for ${tenantName}.`,
      )
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not update the override. Review the draft and retry.",
      )
      await refreshStudio(client)
    }
  }
  return (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 {...stylex.props(ui.heading)}>Tenant override</h2>
        {edit ? (
          <StatusBadge tone="accent">Unsaved</StatusBadge>
        ) : form.expectedOverrideId ? (
          <StatusBadge tone="neutral">
            {form.enabled ? "Enabled" : "Disabled"} · revision{" "}
            {form.expectedOverrideVersion}
          </StatusBadge>
        ) : null}
      </div>
      <div>
        <strong>{tenantName}</strong>
        <div {...stylex.props(ui.mono)}>{label}</div>
      </div>
      <p {...stylex.props(ui.meta)}>
        Applies to all minor versions in this major. Only narrower schema limits
        are allowed.
      </p>
      {success ? (
        <InlineAlert
          tone="healthy"
          message={success}
          onDismiss={() => setSuccess("")}
        />
      ) : null}
      {other || stale ? (
        <InlineAlert
          tone="warning"
          message={
            other
              ? `Return to ${form.base.key} ${version(form.base)} to save, or discard this draft to edit the selected blueprint.`
              : "This override changed while you were editing. Copy your changes, then discard the draft to load the current version."
          }
        />
      ) : null}
      <CommandForm
        pending={pending}
        onSubmit={(event) => {
          event.preventDefault()
          if (edit) void submit(edit)
        }}
      >
        <div {...stylex.props(ui.fieldRow)}>
          <label {...stylex.props(ui.label, ui.grow)}>
            Override status
            <select
              disabled={!ready}
              value={form.enabled ? "on" : "off"}
              onChange={(e) => change({ enabled: e.target.value === "on" })}
              {...stylex.props(ui.field)}
            >
              <option value="on">Enabled</option>
              <option value="off">Disabled</option>
            </select>
          </label>
          <AutonomyLimit
            maximum={form.base.maxAutonomyTier}
            value={form.autonomyCap}
            onChange={(autonomyCap) => change({ autonomyCap })}
          />
        </div>
        <ValidatedField
          label="Schema patch (JSON)"
          kind="json"
          announce={announce}
          problem={problem}
          hint="Use properties to add fields or narrow the published limits. Use {} to keep the base schema."
          value={form.schemaSubtypePatchJson}
          onChange={(schemaSubtypePatchJson) =>
            change({ schemaSubtypePatchJson })
          }
        />
        <BlueprintRules
          value={form.celGuardExtensions}
          onChange={(celGuardExtensions) => change({ celGuardExtensions })}
        />
        {error ? <InlineAlert tone="error" message={error} /> : null}
        <div {...stylex.props(ui.actions)}>
          <Button
            type="submit"
            variant="primary"
            disabled={
              !edit || !canWrite || form.autonomyCap > form.base.maxAutonomyTier
            }
          >
            {pending ? "Saving…" : "Save override"}
          </Button>
          {edit ? (
            <Button onClick={() => setConfirm("discard")}>
              Discard changes
            </Button>
          ) : form.expectedOverrideId ? (
            <Button disabled={!canWrite} onClick={() => setConfirm(form)}>
              Remove override
            </Button>
          ) : null}
        </div>
      </CommandForm>
      {confirm === "discard" ? (
        <ConfirmChange
          title="Discard override draft?"
          action="Discard draft"
          onCancel={() => setConfirm(undefined)}
          onConfirm={discard}
        >
          Your unsaved changes to {label} for {tenantName} will be lost.
        </ConfirmChange>
      ) : confirm ? (
        <ConfirmChange
          title="Remove tenant override?"
          action="Remove override"
          onCancel={() => setConfirm(undefined)}
          onConfirm={() => void submit(confirm, true)}
        >
          Removing {confirm.base.key} v{confirm.base.majorVersion} override
          revision {confirm.expectedOverrideVersion} restores the blueprint’s
          limits and rules for new requests from {tenantName}.
        </ConfirmChange>
      ) : null}
    </section>
  )
}
