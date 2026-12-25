import type { Blueprint } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, LiveStatusRegion, StatusBadge } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useQuery } from "@tanstack/react-query"
import { useState } from "react"
import { useShellContext } from "../router"
import { publishedEditions, sameEdition, version } from "../runtime/catalog"
import { isMspRole } from "../runtime/persona"
import { runWithResilientRpc } from "../runtime/openmsp_data"
import { BlueprintEditor } from "./BlueprintEditor"
import type { DraftTracker } from "./BlueprintFields"
import { BlueprintOverride } from "./BlueprintOverride"
import { DynamicBlueprintForm } from "./DynamicBlueprintForm"
import { ui } from "./workspace.styles"

export function useStudioCatalog(activeTenantId: string, canManage: boolean) {
  const { persona } = useShellContext()
  const allBlueprintsQuery = useQuery({
    queryKey: [
      "studio-all-blueprints",
      persona.actorId,
      persona.role,
      activeTenantId,
    ],
    enabled: persona.role !== "compliance_auditor",
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ListBlueprints",
        (c, rpcSignal) =>
          c.catalog.listBlueprints(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const effectiveCatalogQuery = useQuery({
    queryKey: ["studio-catalog", persona.actorId, persona.role, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ResolveEffectiveCatalog",
        (c, rpcSignal) =>
          c.catalog.resolveEffectiveCatalog(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const overridesQuery = useQuery({
    queryKey: [
      "studio-overrides",
      persona.actorId,
      persona.role,
      activeTenantId,
    ],
    enabled: Boolean(activeTenantId) && canManage,
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ListTenantBlueprintOverrides",
        (c, rpcSignal) =>
          c.catalog.listTenantBlueprintOverrides(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const inScope = (bp: Blueprint) =>
    !bp.ownerTenantId || bp.ownerTenantId === activeTenantId
  const revisions = (allBlueprintsQuery.data?.blueprints ?? []).filter(inScope)
  const specs = activeTenantId
    ? (effectiveCatalogQuery.data?.effectiveCatalogSpecs ?? []).filter(inScope)
    : publishedEditions(revisions, "")
  const problems = [
    allBlueprintsQuery.isError ? "stored revisions" : "",
    activeTenantId && effectiveCatalogQuery.isError ? "tenant preview" : "",
    activeTenantId && canManage && overridesQuery.isError ? "overrides" : "",
  ].filter(Boolean)
  return {
    specs,
    revisions,
    overrides:
      overridesQuery.data?.overrides.filter(
        (o) => o.tenantId === activeTenantId,
      ) ?? [],
    canManage,
    problems,
    ready: allBlueprintsQuery.isSuccess,
    loading: activeTenantId
      ? effectiveCatalogQuery.isLoading
      : allBlueprintsQuery.isLoading,
    previewReady: activeTenantId
      ? effectiveCatalogQuery.isSuccess
      : allBlueprintsQuery.isSuccess,
    overrideReady: overridesQuery.isSuccess,
    retry() {
      if (allBlueprintsQuery.isError) void allBlueprintsQuery.refetch()
      if (effectiveCatalogQuery.isError) void effectiveCatalogQuery.refetch()
      if (overridesQuery.isError) void overridesQuery.refetch()
    },
  }
}

export function BlueprintStudio({
  catalog,
  tenantId,
  tenantName,
  draft,
  overrideDraft,
}: {
  catalog: ReturnType<typeof useStudioCatalog>
  tenantId: string
  tenantName: string
  draft: DraftTracker
  overrideDraft: DraftTracker
}) {
  const { persona } = useShellContext()
  const [notice, announce] = useState("")
  const { specs, revisions, overrides, problems } = catalog
  const [selection, setSelection] =
    useState<Pick<Blueprint, "key" | "majorVersion">>()
  const preview =
    specs.find((bp) => selection && sameEdition(bp, selection)) ?? specs[0]
  const raw = preview && revisions.find((bp) => bp.id === preview.id)
  const lead = persona.role === "msp_lead"
  const publish = lead || (isMspRole(persona.role) && !!tenantId)
  const customize = !!tenantId && catalog.canManage
  const previewPanel = (
    <section {...stylex.props(ui.panel)}>
      <div {...stylex.props(ui.panelHeader)}>
        <h2 {...stylex.props(ui.heading)}>
          {tenantId ? "Tenant preview" : "Provider catalog"}
        </h2>
        {preview ? (
          <StatusBadge tone="neutral">
            {preview.ownerTenantId ? "Tenant" : "Provider"} · {version(preview)}
          </StatusBadge>
        ) : null}
      </div>
      {preview ? (
        <>
          <label {...stylex.props(ui.label)}>
            Published blueprint
            <select
              value={preview.id}
              onChange={(e) => {
                const next = specs.find((bp) => bp.id === e.target.value)
                if (next)
                  setSelection({
                    key: next.key,
                    majorVersion: next.majorVersion,
                  })
              }}
              {...stylex.props(ui.field, ui.full)}
            >
              {specs.map((bp) => (
                <option key={bp.id} value={bp.id}>
                  {bp.key} · {version(bp)}
                </option>
              ))}
            </select>
          </label>
          <div>
            <h3 {...stylex.props(ui.heading)}>
              {preview.title || preview.key}
            </h3>
            <div {...stylex.props(ui.mono)}>{preview.key}</div>
            {preview.gitopsManaged ? (
              <StatusBadge tone="accent">GitOps managed</StatusBadge>
            ) : null}
          </div>
          {preview.description ? (
            <p {...stylex.props(ui.description)}>{preview.description}</p>
          ) : null}
          {preview.orderUnavailableReason ? (
            <InlineAlert
              tone="warning"
              message={`Unavailable. ${preview.orderUnavailableReason}`}
            />
          ) : null}
          {preview.jsonSchema ? (
            <Preview
              key={JSON.stringify([
                preview.id,
                preview.jsonSchema,
                preview.uiFormLayoutJson,
              ])}
              bp={preview}
            />
          ) : null}
        </>
      ) : (
        <p role="status" {...stylex.props(ui.meta)}>
          {catalog.loading
            ? "Loading catalog…"
            : catalog.previewReady
              ? "No published blueprints in this scope."
              : "Preview unavailable."}
        </p>
      )}
    </section>
  )
  const override = customize ? (
    <BlueprintOverride
      announce={announce}
      tenantId={tenantId}
      tenantName={tenantName}
      draft={overrideDraft}
      base={raw}
      overrides={overrides}
      ready={catalog.ready && catalog.previewReady && catalog.overrideReady}
    />
  ) : null
  return (
    <div {...stylex.props(ui.formStack)}>
      <LiveStatusRegion message={notice} />
      {problems.length ? (
        <div {...stylex.props(ui.rowBetween)}>
          <InlineAlert
            tone="error"
            message={`Could not refresh ${problems.join(", ")}. Showing any previously loaded data.`}
          />
          <Button onClick={catalog.retry}>Retry catalog</Button>
        </div>
      ) : null}
      <div {...stylex.props(ui.columns)}>
        <div {...stylex.props(ui.formStack)}>
          {previewPanel}
          {publish ? override : null}
        </div>
        {publish ? (
          <BlueprintEditor
            announce={announce}
            tenantId={tenantId}
            tenantName={tenantName}
            draft={draft}
            lead={lead}
            revisions={revisions}
            base={raw}
            ready={catalog.ready}
          />
        ) : (
          override
        )}
      </div>
    </div>
  )
}

function Preview({ bp }: { bp: Blueprint }) {
  const [valid, setValid] = useState(false)
  return (
    <div onChange={() => setValid(false)} {...stylex.props(ui.formStack)}>
      <DynamicBlueprintForm
        blueprintKey={bp.key}
        jsonSchema={bp.jsonSchema}
        uiFormLayoutJson={bp.uiFormLayoutJson}
        submitLabel="Check sample"
        onSubmitValidated={() => setValid(true)}
      />
      {valid ? (
        <p role="status" {...stylex.props(ui.meta)}>
          Sample passed. No order was placed.
        </p>
      ) : null}
    </div>
  )
}
