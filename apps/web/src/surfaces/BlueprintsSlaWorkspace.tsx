import {
  AutonomyTier,
  BlueprintKind,
  BlueprintStatus,
  WorkItemKind,
} from "@openmsp/rpc-contracts"
import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  StatusBadge,
  TabBar,
  TabPanel,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useId, useState } from "react"

import { DynamicBlueprintForm } from "../components/DynamicBlueprintForm"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import {
  K8S_NAMESPACE_FORM_LAYOUT,
  K8S_NAMESPACE_JSON_SCHEMA,
  runWithResilientRpc,
} from "../runtime/openmsp_data"

type StudioTab = "blueprints" | "calendars" | "sla" | "maintenance"

const styles = stylex.create({
  page: {
    display: "flex",
    flexDirection: "column",
    minHeight: "100dvh",
  },
  main: {
    display: "flex",
    flexDirection: "column",
    gap: "0.875rem",
    padding: "0.875rem 1rem",
    flex: 1,
  },
  twoCol: {
    display: "grid",
    gridTemplateColumns: "repeat(auto-fit, minmax(22rem, 1fr))",
    gap: "0.875rem",
    alignItems: "start",
  },
  card: {
    display: "flex",
    flexDirection: "column",
    gap: "0.75rem",
    padding: "0.875rem",
    backgroundColor: tokens.bgSurface,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    borderRadius: tokens.radiusMd,
  },
  cardHeader: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    paddingBottom: "0.5rem",
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  heading: {
    margin: 0,
    fontSize: "0.875rem",
    fontWeight: 650,
  },
  listItem: {
    display: "flex",
    flexDirection: "column",
    gap: "0.375rem",
    padding: "0.625rem 0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
  },
  rowBetween: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
    flexWrap: "wrap",
  },
  fieldLabel: {
    display: "flex",
    flexDirection: "column",
    gap: "0.25rem",
    fontSize: "0.75rem",
    fontWeight: 550,
    color: tokens.textSecondary,
  },
  input: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "2.0625rem",
    paddingBlock: "0.3125rem",
    paddingInline: "0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    color: tokens.textPrimary,
    fontFamily: tokens.fontSans,
    fontSize: "0.8125rem",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  codeArea: {
    boxSizing: "border-box",
    width: "100%",
    minHeight: "6rem",
    padding: "0.5rem 0.625rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    backgroundColor: tokens.bgCanvas,
    color: tokens.textPrimary,
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
    resize: "vertical",
    ":focus-visible": {
      outlineWidth: "2px",
      outlineStyle: "solid",
      outlineColor: tokens.focusRing,
    },
  },
  formStack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.625rem",
  },
  mono: {
    fontFamily: tokens.fontMono,
    fontSize: "0.75rem",
    color: tokens.textSecondary,
  },
})

export function BlueprintsSlaWorkspace() {
  const queryClient = useQueryClient()
  const { persona, effectiveTenantId } = useShellContext()
  const isMsp = persona.role === "msp_operator"
  const canManageTenantCatalog = isMsp || persona.role === "client_admin"

  const tabPrefix = useId()
  const bpKeyId = useId()
  const bpTitleId = useId()
  const bpSchemaId = useId()
  const bpCelId = useId()
  const bpUnlockGitopsId = useId()
  const ovPatchId = useId()
  const calNameId = useId()
  const calTzId = useId()
  const slaNameId = useId()
  const slaTierId = useId()
  const maintTitleId = useId()
  const maintUriId = useId()

  const [activeTab, setActiveTab] = useState<StudioTab>("blueprints")
  const [selectedPreviewKey, setSelectedPreviewKey] = useState(
    "k8s.namespace.provision",
  )
  const [bpKey, setBpKey] = useState("redis.cache.provision")
  const [bpTitle, setBpTitle] = useState("Provision Managed Valkey Cluster")
  const [bpSchema, setBpSchema] = useState(K8S_NAMESPACE_JSON_SCHEMA)
  const [bpPriorityCel, setBpPriorityCel] = useState(
    'custom_fields.environment == "production" ? 2 : 3',
  )
  const [breakGitopsLock, setBreakGitopsLock] = useState(false)
  const [overridePatch, setOverridePatch] = useState(
    '{"properties":{"cpu_quota_cores":{"type":"integer","minimum":2,"maximum":24}}}',
  )
  const [calName, setCalName] = useState("Nordic Weekday Operations")
  const [calTz, setCalTz] = useState("Europe/Oslo")
  const [slaName, setSlaName] = useState("Gold Managed Platform SLA")
  const [slaTier, setSlaTier] = useState("GOLD_BUSINESS_HOURS")
  const [maintTitle, setMaintTitle] = useState(
    "Quarterly Istio Mesh mTLS Root Rotation",
  )
  const [maintUri, setMaintUri] = useState(
    "sid:rfs:fjordbank:payment-gateway",
  )
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "error"
    readonly message: string
  } | null>(null)

  const effectiveCatalogQuery = useQuery({
    queryKey: ["studio-catalog", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "CatalogService.ResolveEffectiveCatalog",
        (c, signal) =>
          c.catalog.resolveEffectiveCatalog(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const overridesQuery = useQuery({
    queryKey: ["studio-overrides", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "CatalogService.ListTenantBlueprintOverrides",
        (c, signal) =>
          c.catalog.listTenantBlueprintOverrides(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const calendarsQuery = useQuery({
    queryKey: ["studio-calendars", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "CatalogService.ListBusinessCalendars",
        (c, signal) =>
          c.catalog.listBusinessCalendars(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const slaQuery = useQuery({
    queryKey: ["studio-sla", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc("CatalogService.ListSlaPolicies", (c, signal) =>
        c.catalog.listSlaPolicies({ tenantId: effectiveTenantId }, { signal }),
      ),
  })

  const maintQuery = useQuery({
    queryKey: ["studio-maint", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "CatalogService.ListMaintenanceWindows",
        (c, signal) =>
          c.catalog.listMaintenanceWindows(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const specs = effectiveCatalogQuery.data?.effectiveCatalogSpecs ?? []
  const previewBp =
    specs.find((s) => s.key === selectedPreviewKey) ?? specs[0]
  const matchingExistingBp = specs.find((s) => s.key === bpKey.trim())
  const isTargetGitopsLocked = Boolean(matchingExistingBp?.gitopsManaged)

  const handleApplyBlueprint = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const res = await runWithResilientRpc(
        "CatalogService.ApplyBlueprint",
        (c, signal) =>
          c.catalog.applyBlueprint(
            {
              key: bpKey.trim(),
              majorVersion: 1,
              minorVersion: 0,
              kind: BlueprintKind.CATALOG_SPEC,
              status: BlueprintStatus.PUBLISHED,
              title: bpTitle.trim(),
              description: `Declarative catalog blueprint ${bpKey.trim()}`,
              jsonSchema: bpSchema,
              uiFormLayoutJson: K8S_NAMESPACE_FORM_LAYOUT,
              celRules: {
                uiVisibilityExpr: "true",
                priorityCalcExpr: bpPriorityCel,
                teamRoutingExpr: '"platform-k8s"',
                transitionGuardExpr: "true",
              },
              maxAutonomyTier:
                AutonomyTier.AUTONOMY_TIER_2_CATALOG_AUTOPILOT,
              breakGitopsLock: isTargetGitopsLocked && breakGitopsLock,
            },
            { signal },
          ),
      )
      setBreakGitopsLock(false)
      setSelectedPreviewKey(res.blueprint?.key ?? bpKey.trim())
      setStatusMsg(`Published blueprint ${bpKey.trim()}`)
      setBanner({
        tone: "info",
        message: `Validated JSON-Schema & CEL expressions and published ${bpKey.trim()}@v1.0.`,
      })
      await queryClient.invalidateQueries({ queryKey: ["studio-catalog"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Blueprint validation rejected",
      })
    }
  }

  const handleApplyOverride = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!previewBp) return
    try {
      await runWithResilientRpc(
        "CatalogService.ApplyTenantBlueprintOverride",
        (c, signal) =>
          c.catalog.applyTenantBlueprintOverride(
            {
              tenantId: effectiveTenantId,
              blueprintKey: previewBp.key,
              compatibleMajorVersion: previewBp.majorVersion,
              schemaSubtypePatchJson: overridePatch,
              autonomyCap: AutonomyTier.AUTONOMY_TIER_1_SUPERVISED,
              enabled: true,
            },
            { signal },
          ),
      )
      setStatusMsg(`Applied Layer-2 tenant override for ${previewBp.key}`)
      setBanner({
        tone: "info",
        message: `Applied Layer-2 subtype narrowing override on ${previewBp.key} for ${effectiveTenantId}.`,
      })
      await queryClient.invalidateQueries({ queryKey: ["studio-catalog"] })
      await queryClient.invalidateQueries({ queryKey: ["studio-overrides"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Layer-2 override rejected",
      })
    }
  }

  const handleCreateCalendar = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await runWithResilientRpc(
        "CatalogService.UpsertBusinessCalendar",
        (c, signal) =>
          c.catalog.upsertBusinessCalendar(
            {
              tenantId: effectiveTenantId,
              name: calName.trim(),
              ianaTimezone: calTz.trim(),
              weeklyWindowsJson: '{"mon_fri":"08:00-17:00"}',
              holidayIsoDates: ["2026-05-17"],
            },
            { signal },
          ),
      )
      setStatusMsg(`Saved business calendar ${calName}`)
      await queryClient.invalidateQueries({ queryKey: ["studio-calendars"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "Calendar save failed",
      })
    }
  }

  const handleCreateSla = async (e: React.FormEvent) => {
    e.preventDefault()
    const calId = calendarsQuery.data?.calendars[0]?.id ?? ""
    try {
      await runWithResilientRpc(
        "CatalogService.UpsertSlaPolicy",
        (c, signal) =>
          c.catalog.upsertSlaPolicy(
            {
              tenantId: effectiveTenantId,
              calendarId: calId,
              name: slaName.trim(),
              tierCode: slaTier.trim(),
              targetRules: [
                {
                  kind: WorkItemKind.TROUBLE_TICKET,
                  priority: 1,
                  responseTargetSecs: 600,
                  resolutionTargetSecs: 3600,
                },
              ],
              pauseOnStates: ["AWAITING_CLIENT_SIGN_OFF"],
              breachRoutingSpecJson: '{"escalate":"sre-oncall"}',
            },
            { signal },
          ),
      )
      setStatusMsg(`Saved SLA policy ${slaName}`)
      await queryClient.invalidateQueries({ queryKey: ["studio-sla"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "SLA policy save failed",
      })
    }
  }

  const handleCreateMaint = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await runWithResilientRpc(
        "CatalogService.UpsertMaintenanceWindow",
        (c, signal) =>
          c.catalog.upsertMaintenanceWindow(
            {
              tenantId: effectiveTenantId,
              title: maintTitle.trim(),
              windowKind: "PLANNED_UPGRADE",
              affectedSidUris: [maintUri.trim()],
              icalRrule: "FREQ=MONTHLY;BYDAY=1SU",
            },
            { signal },
          ),
      )
      setStatusMsg(`Scheduled maintenance window ${maintTitle}`)
      await queryClient.invalidateQueries({ queryKey: ["studio-maint"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error
            ? err.message
            : "Maintenance window save failed",
      })
    }
  }

  return (
    <div {...stylex.props(styles.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader onBannerMessage={setBanner} />

      <main {...stylex.props(styles.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone === "error" ? "error" : "healthy"}
            message={banner.message}
            onDismiss={() => setBanner(null)}
          />
        ) : null}

        <TabBar<StudioTab>
          ariaLabel="Blueprint and SLA management sections"
          idPrefix={tabPrefix}
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          tabs={[
            {
              id: "blueprints",
              label: "Blueprints & Overrides",
              count: specs.length,
            },
            {
              id: "calendars",
              label: "Business Calendars",
              count: (calendarsQuery.data?.calendars ?? []).length,
            },
            {
              id: "sla",
              label: "SLA Policies",
              count: (slaQuery.data?.slaPolicies ?? []).length,
            },
            {
              id: "maintenance",
              label: "Maintenance Windows",
              count: (maintQuery.data?.windows ?? []).length,
            },
          ]}
        />

        <TabPanel
          idPrefix={tabPrefix}
          tabId="blueprints"
          activeTab={activeTab}
        >
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  Effective Tenant Catalog &amp; Form Preview
                </h2>
              </div>

              {specs.map((bp) => (
                <div key={bp.id} {...stylex.props(styles.listItem)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{bp.title}</strong>
                    <div {...stylex.props(styles.rowBetween)}>
                      {bp.gitopsManaged ? (
                        <StatusBadge tone="accent">GitOps Managed</StatusBadge>
                      ) : null}
                      <Button
                        compact
                        variant={
                          previewBp?.key === bp.key ? "primary" : "secondary"
                        }
                        aria-label={`Preview Form for ${bp.title}`}
                        onClick={() => setSelectedPreviewKey(bp.key)}
                      >
                        Preview Form
                      </Button>
                    </div>
                  </div>
                  <span {...stylex.props(styles.mono)}>
                    {bp.key}@v{bp.majorVersion}.{bp.minorVersion}
                    {bp.gitopsManaged && bp.gitopsManifestSha256
                      ? ` | sha256:${bp.gitopsManifestSha256.slice(0, 12)}`
                      : ""}
                  </span>
                </div>
              ))}

              {previewBp ? (
                <>
                  <div {...stylex.props(styles.cardHeader)}>
                    <h3 {...stylex.props(styles.heading)}>
                      Live Dynamic Form: {previewBp.title}
                    </h3>
                  </div>
                  <DynamicBlueprintForm
                    blueprintKey={previewBp.key}
                    jsonSchema={
                      previewBp.jsonSchema || K8S_NAMESPACE_JSON_SCHEMA
                    }
                    uiFormLayoutJson={previewBp.uiFormLayoutJson}
                    submitLabel="Validate Sample Payload"
                    onSubmitValidated={(payload) => {
                      setBanner({
                        tone: "info",
                        message: `Validated ${previewBp.key} payload: ${JSON.stringify(payload)}`,
                      })
                    }}
                  />
                </>
              ) : null}
            </section>

            {canManageTenantCatalog ? (
              <section {...stylex.props(styles.card)}>
                <div {...stylex.props(styles.cardHeader)}>
                  <h2 {...stylex.props(styles.heading)}>
                    {isMsp
                      ? "Publish Layer-1 Blueprint & Layer-2 Override"
                      : "Layer-2 Tenant Blueprint Override"}
                  </h2>
                </div>

                {isMsp ? (
                  <form
                    onSubmit={handleApplyBlueprint}
                    {...stylex.props(styles.formStack)}
                  >
                    <label
                      htmlFor={bpKeyId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>Blueprint Key</span>
                      <input
                        id={bpKeyId}
                        type="text"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={bpKey}
                        onChange={(e) => {
                          setBpKey(e.target.value)
                          setBreakGitopsLock(false)
                        }}
                        {...stylex.props(styles.input)}
                      />
                    </label>
                    <label
                      htmlFor={bpTitleId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>Blueprint Title</span>
                      <input
                        id={bpTitleId}
                        type="text"
                        value={bpTitle}
                        onChange={(e) => setBpTitle(e.target.value)}
                        {...stylex.props(styles.input)}
                      />
                    </label>
                    <label
                      htmlFor={bpSchemaId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>Deterministic JSON Schema</span>
                      <textarea
                        id={bpSchemaId}
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={bpSchema}
                        onChange={(e) => setBpSchema(e.target.value)}
                        {...stylex.props(styles.codeArea)}
                      />
                    </label>
                    <label
                      htmlFor={bpCelId}
                      {...stylex.props(styles.fieldLabel)}
                    >
                      <span>CEL Priority Calculation Expression</span>
                      <input
                        id={bpCelId}
                        type="text"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={bpPriorityCel}
                        onChange={(e) => setBpPriorityCel(e.target.value)}
                        {...stylex.props(styles.input)}
                      />
                    </label>
                    {isTargetGitopsLocked ? (
                      <label
                        htmlFor={bpUnlockGitopsId}
                        {...stylex.props(styles.rowBetween)}
                      >
                        <span>
                          Unlock GitOps Layer-1 drift lock (records audit seal)
                        </span>
                        <input
                          id={bpUnlockGitopsId}
                          type="checkbox"
                          checked={breakGitopsLock}
                          onChange={(e) => setBreakGitopsLock(e.target.checked)}
                        />
                      </label>
                    ) : null}
                    <div>
                      <Button
                        type="submit"
                        variant="primary"
                        disabled={isTargetGitopsLocked && !breakGitopsLock}
                      >
                        Publish Layer-1 Blueprint
                      </Button>
                    </div>
                  </form>
                ) : null}

                <form
                  onSubmit={handleApplyOverride}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={ovPatchId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>
                      Layer-2 Subtype Narrowing Patch (
                      {previewBp?.key ?? "none"}, active overrides:{" "}
                      {(overridesQuery.data?.overrides ?? []).length})
                    </span>
                    <textarea
                      id={ovPatchId}
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={overridePatch}
                      onChange={(e) => setOverridePatch(e.target.value)}
                      {...stylex.props(styles.codeArea)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      disabled={!effectiveTenantId || !previewBp}
                    >
                      Apply Tenant Override
                    </Button>
                  </div>
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel
          idPrefix={tabPrefix}
          tabId="calendars"
          activeTab={activeTab}
        >
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <h2 {...stylex.props(styles.heading)}>Business Calendars</h2>
              {(calendarsQuery.data?.calendars ?? []).map((cal) => (
                <div key={cal.id} {...stylex.props(styles.listItem)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{cal.name}</strong>
                    <StatusBadge tone="neutral">{cal.ianaTimezone}</StatusBadge>
                  </div>
                  <span {...stylex.props(styles.mono)}>
                    {cal.weeklyWindowsJson}
                  </span>
                </div>
              ))}
            </section>
            {canManageTenantCatalog ? (
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>
                  Create Business Calendar
                </h2>
                <form
                  onSubmit={handleCreateCalendar}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={calNameId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Calendar Name</span>
                    <input
                      id={calNameId}
                      type="text"
                      required
                      value={calName}
                      onChange={(e) => setCalName(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={calTzId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>IANA Timezone</span>
                    <input
                      id={calTzId}
                      type="text"
                      required
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={calTz}
                      onChange={(e) => setCalTz(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!effectiveTenantId}
                    >
                      Save Business Calendar
                    </Button>
                  </div>
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="sla" activeTab={activeTab}>
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <h2 {...stylex.props(styles.heading)}>TMF651 SLA Policies</h2>
              {(slaQuery.data?.slaPolicies ?? []).map((pol) => (
                <div key={pol.id} {...stylex.props(styles.listItem)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{pol.name}</strong>
                    <StatusBadge tone="accent">{pol.tierCode}</StatusBadge>
                  </div>
                  <span {...stylex.props(styles.mono)}>
                    Pause states: {pol.pauseOnStates.join(", ") || "none"}
                  </span>
                </div>
              ))}
            </section>
            {canManageTenantCatalog ? (
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>Create SLA Policy</h2>
                <form
                  onSubmit={handleCreateSla}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={slaNameId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Policy Name</span>
                    <input
                      id={slaNameId}
                      type="text"
                      required
                      value={slaName}
                      onChange={(e) => setSlaName(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={slaTierId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Tier Code</span>
                    <input
                      id={slaTierId}
                      type="text"
                      required
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={slaTier}
                      onChange={(e) => setSlaTier(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!effectiveTenantId}
                    >
                      Save SLA Policy
                    </Button>
                  </div>
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel
          idPrefix={tabPrefix}
          tabId="maintenance"
          activeTab={activeTab}
        >
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <h2 {...stylex.props(styles.heading)}>
                Scheduled Maintenance Windows
              </h2>
              {(maintQuery.data?.windows ?? []).map((win) => (
                <div key={win.id} {...stylex.props(styles.listItem)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{win.title}</strong>
                    <StatusBadge tone="warning">{win.windowKind}</StatusBadge>
                  </div>
                  <span {...stylex.props(styles.mono)}>
                    {win.affectedSidUris.join(", ")} | {win.icalRrule}
                  </span>
                </div>
              ))}
            </section>
            {canManageTenantCatalog ? (
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>
                  Schedule Maintenance Window
                </h2>
                <form
                  onSubmit={handleCreateMaint}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={maintTitleId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Window Title</span>
                    <input
                      id={maintTitleId}
                      type="text"
                      required
                      value={maintTitle}
                      onChange={(e) => setMaintTitle(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={maintUriId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Affected SID URI</span>
                    <input
                      id={maintUriId}
                      type="text"
                      required
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={maintUri}
                      onChange={(e) => setMaintUri(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!effectiveTenantId}
                    >
                      Schedule Maintenance
                    </Button>
                  </div>
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>
      </main>
    </div>
  )
}
