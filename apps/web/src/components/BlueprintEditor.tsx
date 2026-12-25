import {
  BlueprintLayoutError,
  parseAndNormalizeBlueprintSchema,
  parseBlueprintLayout,
} from "@openmsp/blueprint-sdk"
import {
  type Blueprint,
  BlueprintKind,
  BlueprintStatus,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useQueryClient } from "@tanstack/react-query"
import { useMemo, useState } from "react"

import {
  definition,
  fulfillmentOptions,
  publicationDraft,
  refreshStudio,
  version,
} from "../runtime/catalog"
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

const kinds = [
  [BlueprintKind.CATALOG_SPEC, "Catalog offering"],
  [BlueprintKind.RESOURCE_SPEC, "Resource"],
  [BlueprintKind.WORK_ITEM_EXTENSION, "Work item extension"],
  [BlueprintKind.GRAPH_NODE_CLASS, "Graph node class"],
  [BlueprintKind.RUNBOOK_WORKFLOW, "Runbook workflow"],
] as const

const maxVersion = 2147483647
const versionInput = {
  type: "number",
  step: 1,
  max: maxVersion,
  required: true,
} as const
const validVersion = (n: string, min: number) =>
  n.trim() !== "" &&
  Number.isInteger(Number(n)) &&
  Number(n) >= min &&
  Number(n) <= maxVersion

type Confirmation =
  | { type: "discard"; source?: Blueprint }
  | { type: "unlock"; source: Blueprint; locked: Blueprint[] }

export function BlueprintEditor({
  tenantId,
  tenantName,
  lead,
  draft,
  revisions,
  base,
  ready,
  announce,
}: {
  announce: (message: string) => void
  tenantId: string
  tenantName: string
  lead: boolean
  draft: DraftTracker
  revisions: readonly Blueprint[]
  base?: Blueprint
  ready: boolean
}) {
  const client = useQueryClient()
  const attempts = useCommandAttempts(tenantId)
  const pending = attempts.pending("publish") || attempts.pending("unlock")
  const [form, setForm] = useState(() => publicationDraft(tenantId, revisions))
  const [confirm, setConfirm] = useState<Confirmation>()
  const [error, setError] = useState("")
  const [success, setSuccess] = useState("")
  const { sourceId, ownerTenantId, majorVersion, minorVersion, ...content } =
    form
  const major = Number(majorVersion),
    minor = Number(minorVersion)
  const source = revisions.find((bp) => bp.id === sourceId)
  const owner = ownerTenantId ? tenantName : "Provider-wide"
  const family = revisions.filter(
    (bp) => bp.key === form.key && bp.ownerTenantId === ownerTenantId,
  )
  const managed = family.filter((bp) => bp.gitopsManaged)
  const locked = managed.filter(
    (bp) => bp.majorVersion === source?.majorVersion,
  )
  const catalog = form.kind === BlueprintKind.CATALOG_SPEC
  const workflow = fulfillmentOptions.find(
    (option) => option.name === form.fulfillmentWorkflowName,
  )
  const taken = family.find(
    (bp) => bp.majorVersion === major && bp.minorVersion === minor,
  )
  const occupied =
    taken && (taken.status !== BlueprintStatus.DRAFT || taken.id !== sourceId)
  const problems = useMemo(() => {
    try {
      parseBlueprintLayout(
        form.uiFormLayoutJson,
        parseAndNormalizeBlueprintSchema(form.jsonSchema),
      )
      return {}
    } catch (error) {
      if (error instanceof BlueprintLayoutError)
        return { layout: error.message }
      return {
        schema:
          error instanceof Error ? error.message : "Enter a valid schema.",
      }
    }
  }, [form.jsonSchema, form.uiFormLayoutJson])

  const canPublish =
    ready &&
    !pending &&
    !managed.length &&
    !occupied &&
    (!sourceId || source) &&
    (ownerTenantId ? ownerTenantId === tenantId : lead) &&
    form.title.trim() &&
    /^[a-z][a-z0-9_.-]{2,63}$/.test(form.key) &&
    validVersion(majorVersion, 1) &&
    validVersion(minorVersion, 0) &&
    (!catalog || workflow)

  function change(patch: Partial<typeof form>) {
    setForm((prev) => ({ ...prev, ...patch }))
    draft.edit()
    setError("")
    setSuccess("")
  }
  function load(revision?: Blueprint) {
    if (pending || !ready) return
    setForm(publicationDraft(tenantId, revisions, revision))
    if (revision) draft.edit()
    else draft.saved()
    setError("")
    setSuccess("")
    setConfirm(undefined)
  }
  function select(revision?: Blueprint) {
    if (draft.dirty) setConfirm({ type: "discard", source: revision })
    else load(revision)
  }

  async function apply(release?: Extract<Confirmation, { type: "unlock" }>) {
    setConfirm(undefined)
    if (!ready || pending) return
    const unlocking = release?.source
    if (release) {
      if (
        !lead ||
        !unlocking?.gitopsManaged ||
        source !== unlocking ||
        locked.length !== release.locked.length ||
        locked.some((bp) => !release.locked.includes(bp))
      ) {
        setError(
          "The GitOps locks changed. Review the current revisions before unlocking.",
        )
        return
      }
    } else if (
      !canPublish ||
      problems.schema ||
      problems.layout ||
      !form.jsonSchema.trim()
    )
      return
    const request = unlocking
      ? {
          ...definition(unlocking),
          ownerTenantId: unlocking.ownerTenantId,
          majorVersion: unlocking.majorVersion,
          minorVersion: unlocking.minorVersion,
          status: unlocking.status,
          gitopsSourceRef: unlocking.gitopsSourceRef,
          releaseGitopsLocks: Object.fromEntries(
            locked.map((bp) => [bp.id, bp.gitopsManifestSha256]),
          ),
        }
      : {
          ...content,
          ownerTenantId,
          majorVersion: major,
          minorVersion: minor,
          status: BlueprintStatus.PUBLISHED,
        }
    setError("")
    setSuccess("")
    try {
      const saved = await attempts.run(
        unlocking ? "unlock" : "publish",
        request,
        async (body, signal) => {
          const response = await runWithResilientRpc(
            "CatalogService.ApplyBlueprint",
            (c, rpcSignal) =>
              c.catalog.applyBlueprint(body, { signal: rpcSignal }),
            signal,
          )
          await refreshStudio(client)
          if (!response.blueprint)
            throw new Error(
              "The server did not confirm the revision. Check the catalog before retrying.",
            )
          return response.blueprint
        },
      )
      if (!saved) return
      if (unlocking) {
        setSuccess(
          `Released the GitOps lock for ${saved.key} v${saved.majorVersion}. Your draft is unchanged.`,
        )
      } else {
        setForm(publicationDraft(tenantId, revisions, saved))
        draft.saved()
        setSuccess(`Published ${saved.key} ${version(saved)} for ${owner}.`)
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not apply the blueprint. Review it and retry.",
      )
      await refreshStudio(client)
    }
  }

  return (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 {...stylex.props(ui.heading)}>Publish blueprint</h2>
        {draft.dirty ? <StatusBadge tone="accent">Unsaved</StatusBadge> : null}
      </div>
      <CommandForm
        pending={pending}
        onSubmit={(e) => {
          e.preventDefault()
          void apply()
        }}
      >
        <label {...stylex.props(ui.label)}>
          Load stored revision
          <select
            {...stylex.props(ui.field, ui.full)}
            disabled={!ready}
            value={sourceId}
            onChange={(event) =>
              select(revisions.find((bp) => bp.id === event.target.value))
            }
          >
            <option value="">Start a new blueprint</option>
            {revisions
              .filter((bp) => lead || !!bp.ownerTenantId)
              .map((bp) => (
                <option key={bp.id} value={bp.id}>
                  {bp.key} {version(bp)} ·{" "}
                  {bp.ownerTenantId ? "Tenant" : "Provider"}
                  {bp.gitopsManaged ? " · GitOps managed" : ""}
                  {bp.status === BlueprintStatus.DRAFT
                    ? " · Draft"
                    : bp.status === BlueprintStatus.DEPRECATED
                      ? " · Retired"
                      : ""}
                </option>
              ))}
          </select>
        </label>
        <div {...stylex.props(ui.rowBetween)}>
          {base && (lead || base.ownerTenantId) && base.id !== sourceId ? (
            <Button
              compact
              aria-label={`Use stored ${base.key} ${version(base)}`}
              disabled={!ready}
              onClick={() => select(base)}
            >
              Use stored {base.key} {version(base)}
            </Button>
          ) : null}
          {source ? (
            <p {...stylex.props(ui.meta)}>
              Based on {version(source)} · {owner}
            </p>
          ) : null}
          {source || draft.dirty ? (
            <Button compact disabled={!ready} onClick={() => select()}>
              Start over
            </Button>
          ) : null}
        </div>
        {managed.length ? (
          <div {...stylex.props(ui.formStack)}>
            <InlineAlert
              tone="warning"
              message={`GitOps protects ${form.key} (${managed.map(version).join(", ")}). ${lead ? "Load a protected revision to release its major version." : "Apply changes through GitOps or ask an MSP lead to release the locks."}`}
            />
            {lead && source?.gitopsManaged ? (
              <div>
                <Button
                  disabled={!ready}
                  onClick={() => setConfirm({ type: "unlock", source, locked })}
                >
                  Release GitOps lock on v{source.majorVersion}
                </Button>
              </div>
            ) : null}
          </div>
        ) : null}
        {success ? (
          <InlineAlert
            tone="healthy"
            message={success}
            onDismiss={() => setSuccess("")}
          />
        ) : null}
        <div {...stylex.props(ui.fieldRow)}>
          <label {...stylex.props(ui.label, ui.grow)}>
            Owner scope
            <select
              disabled={!!sourceId || !lead || !tenantId}
              value={ownerTenantId ? "tenant" : "provider"}
              onChange={(e) =>
                change({
                  ownerTenantId: e.target.value === "tenant" ? tenantId : "",
                })
              }
              {...stylex.props(ui.field)}
            >
              {tenantId ? <option value="tenant">{tenantName}</option> : null}
              {lead ? <option value="provider">Provider-wide</option> : null}
            </select>
          </label>
          <label {...stylex.props(ui.label, ui.grow)}>
            Kind
            <select
              value={form.kind}
              onChange={(e) =>
                change({
                  kind: Number(e.target.value),
                  fulfillmentWorkflowName: "",
                })
              }
              {...stylex.props(ui.field)}
            >
              {kinds.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </label>
        </div>
        <label {...stylex.props(ui.label)}>
          Blueprint key
          <input
            required
            readOnly={!!sourceId}
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            maxLength={64}
            pattern="[a-z][a-z0-9_.\-]{2,63}"
            value={form.key}
            onChange={(e) => change({ key: e.target.value })}
            {...stylex.props(ui.field, ui.codeInput)}
          />
        </label>
        {!sourceId ? (
          <p {...stylex.props(ui.meta)}>
            Use 3 to 64 lowercase letters, digits, periods, underscores or
            hyphens. Start with a letter.
          </p>
        ) : null}
        <div {...stylex.props(ui.fieldRow)}>
          <label {...stylex.props(ui.label, ui.grow)}>
            Major version
            <input
              {...versionInput}
              min={1}
              value={majorVersion}
              onChange={(e) => change({ majorVersion: e.target.value })}
              {...stylex.props(ui.field)}
            />
          </label>
          <label {...stylex.props(ui.label, ui.grow)}>
            Minor version
            <input
              {...versionInput}
              min={0}
              value={minorVersion}
              onChange={(e) => change({ minorVersion: e.target.value })}
              {...stylex.props(ui.field)}
            />
          </label>
        </div>
        {occupied ? (
          <p role="status" {...stylex.props(ui.error)}>
            This version already exists. Choose a free version or load its
            draft.
          </p>
        ) : null}
        <label {...stylex.props(ui.label)}>
          Blueprint title
          <input
            required
            value={form.title}
            onChange={(e) => change({ title: e.target.value })}
            {...stylex.props(ui.field)}
          />
        </label>
        <label {...stylex.props(ui.label)}>
          Description (optional)
          <textarea
            rows={2}
            value={form.description}
            onChange={(e) => change({ description: e.target.value })}
            {...stylex.props(ui.field)}
          />
        </label>
        <div {...stylex.props(ui.fieldRow)}>
          <AutonomyLimit
            value={form.maxAutonomyTier}
            onChange={(maxAutonomyTier) => change({ maxAutonomyTier })}
          />
          {catalog ? (
            <label {...stylex.props(ui.label, ui.grow)}>
              Order fulfillment
              <select
                required
                value={form.fulfillmentWorkflowName}
                onChange={(e) =>
                  change({ fulfillmentWorkflowName: e.target.value })
                }
                {...stylex.props(ui.field)}
              >
                <option value="">Choose a workflow</option>
                {fulfillmentOptions.map((option) => (
                  <option key={option.name} value={option.name}>
                    {option.label}
                  </option>
                ))}
              </select>
            </label>
          ) : null}
        </div>
        {catalog && workflow ? (
          <p {...stylex.props(ui.meta)}>{workflow.hint}</p>
        ) : null}
        <ValidatedField
          label="JSON schema"
          kind="json"
          announce={announce}
          hint="Define the fields under properties. List mandatory field names in required."
          problem={problems.schema}
          value={form.jsonSchema}
          onChange={(jsonSchema) => change({ jsonSchema })}
        />
        <BlueprintRules
          value={form.celRules}
          onChange={(celRules) => change({ celRules })}
        >
          <ValidatedField
            label="Form layout JSON"
            optional
            kind="json"
            announce={announce}
            problem={problems.layout}
            hint="Group fields into sections. Give each section a title and a list of fields. Unlisted fields appear last."
            placeholder='{"sections":[{"title":"Resources","fields":["size"]}]}'
            value={form.uiFormLayoutJson}
            onChange={(uiFormLayoutJson) => change({ uiFormLayoutJson })}
          />
        </BlueprintRules>
        {error ? <InlineAlert tone="error" message={error} /> : null}
        <div {...stylex.props(ui.rowBetween)}>
          <span {...stylex.props(ui.meta)}>
            Published versions are permanent.
          </span>
          <Button type="submit" variant="primary" disabled={!canPublish}>
            {pending ? "Saving…" : "Publish blueprint"}
          </Button>
        </div>
      </CommandForm>
      {confirm?.type === "discard" ? (
        <ConfirmChange
          title="Discard blueprint draft?"
          action="Discard draft"
          onCancel={() => setConfirm(undefined)}
          onConfirm={() => load(confirm.source)}
        >
          Your unsaved changes will be lost.{" "}
          {confirm.source
            ? `Load the stored definition for ${confirm.source.key} ${version(confirm.source)}?`
            : "Start with an empty blueprint?"}
        </ConfirmChange>
      ) : null}
      {confirm?.type === "unlock" ? (
        <ConfirmChange
          title="Release GitOps lock?"
          action={`Release v${confirm.source.majorVersion} lock`}
          onCancel={() => setConfirm(undefined)}
          onConfirm={() => void apply(confirm)}
        >
          <strong>
            {owner} · {confirm.source.key}
          </strong>
          <p>
            Release protection on {confirm.locked.map(version).join(", ")}. This
            uses the stored definition and leaves your draft unpublished.
          </p>
          {managed.length > confirm.locked.length ? (
            <p>
              Other major versions stay locked. Release those locks before
              publishing manually.
            </p>
          ) : null}
        </ConfirmChange>
      ) : null}
    </section>
  )
}
