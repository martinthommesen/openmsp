import { isMspRole } from "../runtime/persona"
import { WorkItemKind } from "@openmsp/rpc-contracts"
import {
  BlueprintStudio,
  useStudioCatalog,
} from "../components/BlueprintStudio"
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
import React, { useId, useMemo, useState } from "react"

import { ui } from "../components/workspace.styles"
import { MaintenanceSchedule } from "../components/MaintenanceSchedule"
import { CommandForm } from "../components/CommandForm"
import {
  TenantWorkspace,
  WorkspaceHeading,
  type TenantScope,
  useTenantSwitch,
  useDraft,
} from "../components/TenantWorkspace"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { runWithResilientRpc } from "../runtime/openmsp_data"

type StudioTab = "blueprints" | "calendars" | "sla" | "maintenance"
type SlaTierCode = "platinum" | "gold" | "silver" | "bronze"

interface WeeklyWindowDraft {
  readonly id: string
  readonly days: ReadonlyArray<number>
  readonly start: string
  readonly end: string
}

const ISO_WEEKDAYS: ReadonlyArray<{
  readonly iso: number
  readonly label: string
}> = [
  { iso: 1, label: "Mon" },
  { iso: 2, label: "Tue" },
  { iso: 3, label: "Wed" },
  { iso: 4, label: "Thu" },
  { iso: 5, label: "Fri" },
  { iso: 6, label: "Sat" },
  { iso: 7, label: "Sun" },
]

const DEFAULT_WEEKLY_WINDOWS: ReadonlyArray<WeeklyWindowDraft> = [
  {
    id: "win-weekday",
    days: [1, 2, 3, 4, 5],
    start: "08:00",
    end: "17:00",
  },
]

const isValidHHMM = (raw: string): boolean => {
  const m = /^([0-2]\d):([0-5]\d)$/.exec(raw.trim())
  if (!m) return false
  const hh = Number(m[1])
  const mm = Number(m[2])
  if (hh > 24 || (hh === 24 && mm > 0)) return false
  return true
}

const styles = stylex.create({
  checkboxLabel: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.3125rem",
    fontSize: "0.75rem",
    color: tokens.textPrimary,
  },
})

export function BlueprintsSlaWorkspace() {
  return (
    <TenantWorkspace>
      {(scope) => <BlueprintsSlaEditor scope={scope} />}
    </TenantWorkspace>
  )
}

function BlueprintsSlaEditor(props: { readonly scope: TenantScope }) {
  const { activeTenantId } = props.scope
  const queryClient = useQueryClient()
  const { persona, authorizedTenants } = useShellContext()
  const isMsp = isMspRole(persona.role)
  const canManageTenantCatalog = isMsp || persona.role === "client_admin"

  const tabPrefix = useId()
  const calNameId = useId()
  const calTzId = useId()
  const calHolidaysId = useId()
  const slaNameId = useId()
  const slaCalendarId = useId()
  const slaTierId = useId()
  const [activeTab, setActiveTab] = useState<StudioTab>("blueprints")
  const commands = useCommandAttempts(activeTenantId)
  // W09: Business Calendar typed weekly windows state
  const [calName, setCalName] = useState("Nordic Weekday Operations")
  const [calTz, setCalTz] = useState("Europe/Oslo")
  const [calWindows, setCalWindows] = useState<
    ReadonlyArray<WeeklyWindowDraft>
  >(DEFAULT_WEEKLY_WINDOWS)
  const [calHolidaysText, setCalHolidaysText] = useState("2026-05-17")

  // W09: SLA Policy explicit calendar selector & 4 SQL-valid tiers
  const [slaName, setSlaName] = useState("Gold Managed Platform SLA")
  const [slaSelectedCalendarId, setSlaSelectedCalendarId] = useState("")
  const [slaTier, setSlaTier] = useState<SlaTierCode>("gold")

  const blueprintDraft = useDraft()
  const overrideDraft = useDraft()
  const calendarDraft = useDraft()
  const slaDraft = useDraft()
  const maintenanceDraft = useDraft()
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "warning" | "error" | "healthy"
    readonly message: string
  } | null>(null)

  const { requestTargetTenantChange, requestHeaderTenantChange, switchDialog } =
    useTenantSwitch(
      props.scope,
      blueprintDraft.dirty ||
        overrideDraft.dirty ||
        calendarDraft.dirty ||
        slaDraft.dirty ||
        maintenanceDraft.dirty,
      "Studio",
    )

  const catalog = useStudioCatalog(activeTenantId, canManageTenantCatalog)
  const calendarsQuery = useQuery({
    queryKey: [
      "studio-calendars",
      persona.actorId,
      persona.role,
      activeTenantId,
    ],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ListBusinessCalendars",
        (c, rpcSignal) =>
          c.catalog.listBusinessCalendars(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const slaQuery = useQuery({
    queryKey: ["studio-sla", persona.actorId, persona.role, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ListSlaPolicies",
        (c, rpcSignal) =>
          c.catalog.listSlaPolicies(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const maintQuery = useQuery({
    queryKey: ["studio-maint", persona.actorId, persona.role, activeTenantId],
    enabled: Boolean(activeTenantId),
    queryFn: ({ signal: querySignal }) =>
      runWithResilientRpc(
        "CatalogService.ListMaintenanceWindows",
        (c, rpcSignal) =>
          c.catalog.listMaintenanceWindows(
            { tenantId: activeTenantId },
            { signal: rpcSignal },
          ),
        querySignal,
      ),
  })

  const calendarWindowsValidationError = useMemo(() => {
    if (calWindows.length === 0) {
      return "Add at least one weekly operating window."
    }
    for (let i = 0; i < calWindows.length; i += 1) {
      const w = calWindows[i]!
      if (w.days.length === 0) {
        return `Window ${i + 1} must select at least one weekday.`
      }
      if (!isValidHHMM(w.start) || !isValidHHMM(w.end)) {
        return `Window ${i + 1} must use valid HH:MM times.`
      }
      if (w.start.trim() === w.end.trim()) {
        return `Window ${i + 1} start and end times cannot be identical.`
      }
    }
    const holidays = calHolidaysText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    for (const h of holidays) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(h)) {
        return `Holiday "${h}" must use ISO YYYY-MM-DD format.`
      }
    }
    return null
  }, [calWindows, calHolidaysText])

  const handleToggleWindowDay = (winId: string, isoDay: number) => {
    setCalWindows((prev) =>
      prev.map((w) => {
        if (w.id !== winId) return w
        const has = w.days.includes(isoDay)
        const nextDays = has
          ? w.days.filter((d) => d !== isoDay)
          : [...w.days, isoDay].sort((a, b) => a - b)
        return { ...w, days: nextDays }
      }),
    )
    calendarDraft.edit()
  }

  const handleUpdateWindowTime = (
    winId: string,
    field: "start" | "end",
    value: string,
  ) => {
    setCalWindows((prev) =>
      prev.map((w) => (w.id === winId ? { ...w, [field]: value } : w)),
    )
    calendarDraft.edit()
  }

  const handleAddCalendarWindow = () => {
    setCalWindows((prev) => [
      ...prev,
      {
        id: `win-${Date.now()}-${prev.length + 1}`,
        days: [6, 7],
        start: "09:00",
        end: "13:00",
      },
    ])
    calendarDraft.edit()
  }

  const handleRemoveCalendarWindow = (winId: string) => {
    setCalWindows((prev) => prev.filter((w) => w.id !== winId))
    calendarDraft.edit()
  }

  const handleCreateCalendar = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeTenantId || calendarWindowsValidationError) {
      if (calendarWindowsValidationError) {
        setBanner({ tone: "error", message: calendarWindowsValidationError })
      }
      return
    }
    const serializedWindows = JSON.stringify(
      calWindows.map((w) => ({
        days: [...w.days].sort((a, b) => a - b),
        start: w.start.trim(),
        end: w.end.trim(),
      })),
    )
    const holidays = calHolidaysText
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    try {
      const res = await commands.run(
        "calendar",
        {
          tenantId: activeTenantId,
          name: calName.trim(),
          ianaTimezone: calTz.trim(),
          weeklyWindowsJson: serializedWindows,
          holidayIsoDates: holidays,
        },
        (body, signal) =>
          runWithResilientRpc(
            "CatalogService.UpsertBusinessCalendar",
            (client, rpcSignal) =>
              client.catalog.upsertBusinessCalendar(body, {
                signal: rpcSignal,
              }),
            signal,
          ),
      )
      if (!res) return
      calendarDraft.saved()
      setStatusMsg(`Saved business calendar ${calName}`)
      setBanner({
        tone: "healthy",
        message: `Saved business calendar "${calName.trim()}" (${calTz.trim()}) with ${calWindows.length} weekly window(s).`,
      })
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
    if (!activeTenantId) return
    try {
      const res = await commands.run(
        "sla",
        {
          tenantId: activeTenantId,
          calendarId: slaSelectedCalendarId,
          name: slaName.trim(),
          tierCode: slaTier,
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
        (body, signal) =>
          runWithResilientRpc(
            "CatalogService.UpsertSlaPolicy",
            (client, rpcSignal) =>
              client.catalog.upsertSlaPolicy(body, { signal: rpcSignal }),
            signal,
          ),
      )
      if (!res) return
      slaDraft.saved()
      setStatusMsg(`Saved SLA policy ${slaName}`)
      setBanner({
        tone: "healthy",
        message: `Saved ${slaTier.toUpperCase()} SLA policy "${slaName.trim()}".`,
      })
      await queryClient.invalidateQueries({ queryKey: ["studio-sla"] })
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "SLA policy save failed",
      })
    }
  }

  const calendars = activeTenantId ? (calendarsQuery.data?.calendars ?? []) : []
  const slaPolicies = activeTenantId ? (slaQuery.data?.slaPolicies ?? []) : []
  const maintWindows = activeTenantId ? (maintQuery.data?.windows ?? []) : []

  const tenantNameById = (id: string) =>
    authorizedTenants.find((t) => t.id === id)?.displayName ??
    (id || "Aggregate Read-Only")

  return (
    <div {...stylex.props(ui.page)}>
      <LiveStatusRegion message={statusMsg} />
      <OperatorShellHeader
        onTenantChange={requestHeaderTenantChange}
        onBannerMessage={(msg) => setBanner(msg)}
      />

      <main {...stylex.props(ui.main)}>
        {banner ? (
          <InlineAlert
            tone={banner.tone}
            message={banner.message}
            onDismiss={() => setBanner(null)}
          />
        ) : null}

        <WorkspaceHeading
          title="Blueprints & SLA"
          aggregateLabel={
            activeTab === "blueprints" && persona.role === "msp_lead"
              ? "Provider catalog"
              : undefined
          }
          scope={props.scope}
          onTargetChange={requestTargetTenantChange}
        />

        {!activeTenantId ? (
          <InlineAlert
            tone="info"
            message="Select a target tenant to manage overrides, calendars, SLA policies and maintenance."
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
              count: catalog.specs.length,
            },
            {
              id: "calendars",
              label: "Business Calendars",
              count: calendars.length,
            },
            {
              id: "sla",
              label: "SLA Policies",
              count: slaPolicies.length,
            },
            {
              id: "maintenance",
              label: "Maintenance Windows",
              count: maintWindows.length,
            },
          ]}
        />

        <TabPanel idPrefix={tabPrefix} tabId="blueprints" activeTab={activeTab}>
          <BlueprintStudio
            tenantId={activeTenantId}
            tenantName={tenantNameById(activeTenantId)}
            draft={blueprintDraft}
            overrideDraft={overrideDraft}
            catalog={catalog}
          />
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="calendars" activeTab={activeTab}>
          <div {...stylex.props(ui.columns)}>
            <section {...stylex.props(ui.panel)}>
              <h2 {...stylex.props(ui.heading)}>Business Calendars</h2>
              {calendarsQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    calendarsQuery.error instanceof Error
                      ? calendarsQuery.error.message
                      : "Failed to load business calendars."
                  }
                />
              ) : null}
              {!activeTenantId ? (
                <p {...stylex.props(ui.meta)}>
                  Select a Target Tenant to inspect business calendars.
                </p>
              ) : calendars.length === 0 && !calendarsQuery.isLoading ? (
                <p {...stylex.props(ui.meta)}>
                  No business calendars configured for this tenant.
                </p>
              ) : null}
              {calendars.map((cal) => (
                <div key={cal.id} {...stylex.props(ui.listItem)}>
                  <div {...stylex.props(ui.rowBetween)}>
                    <strong>{cal.name}</strong>
                    <StatusBadge tone="neutral">{cal.ianaTimezone}</StatusBadge>
                  </div>
                  <span {...stylex.props(ui.mono)}>
                    {cal.weeklyWindowsJson}
                  </span>
                </div>
              ))}
            </section>
            {canManageTenantCatalog ? (
              <section {...stylex.props(ui.panel)}>
                <h2 {...stylex.props(ui.heading)}>Create Business Calendar</h2>
                <CommandForm
                  pending={commands.pending("calendar")}
                  onChange={calendarDraft.edit}
                  onSubmit={handleCreateCalendar}
                >
                  <label htmlFor={calNameId} {...stylex.props(ui.label)}>
                    <span>Calendar Name</span>
                    <input
                      id={calNameId}
                      type="text"
                      required
                      value={calName}
                      onChange={(e) => {
                        setCalName(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>
                  <label htmlFor={calTzId} {...stylex.props(ui.label)}>
                    <span>IANA Timezone</span>
                    <input
                      id={calTzId}
                      type="text"
                      required
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={calTz}
                      onChange={(e) => {
                        setCalTz(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>

                  <div {...stylex.props(ui.formStack)}>
                    <div {...stylex.props(ui.rowBetween)}>
                      <span {...stylex.props(ui.label)}>
                        Weekly Operating Windows (ISO Days 1-7, HH:MM)
                      </span>
                      <Button compact onClick={handleAddCalendarWindow}>
                        Add Weekly Window
                      </Button>
                    </div>
                    {calWindows.map((win, idx) => (
                      <div key={win.id} {...stylex.props(ui.listItem)}>
                        <div {...stylex.props(ui.rowBetween)}>
                          <strong>Window {idx + 1}</strong>
                          {calWindows.length > 1 ? (
                            <Button
                              compact
                              variant="danger"
                              aria-label={`Remove weekly window ${idx + 1}`}
                              onClick={() => handleRemoveCalendarWindow(win.id)}
                            >
                              Remove
                            </Button>
                          ) : null}
                        </div>
                        <div {...stylex.props(ui.actions)}>
                          {ISO_WEEKDAYS.map((day) => (
                            <label
                              key={day.iso}
                              {...stylex.props(styles.checkboxLabel)}
                            >
                              <input
                                type="checkbox"
                                checked={win.days.includes(day.iso)}
                                onChange={() =>
                                  handleToggleWindowDay(win.id, day.iso)
                                }
                              />
                              <span>{day.label}</span>
                            </label>
                          ))}
                        </div>
                        <div {...stylex.props(ui.metrics)}>
                          <label {...stylex.props(ui.label)}>
                            <span>Start Time (HH:MM)</span>
                            <input
                              type="time"
                              required
                              value={win.start}
                              onChange={(e) =>
                                handleUpdateWindowTime(
                                  win.id,
                                  "start",
                                  e.target.value,
                                )
                              }
                              {...stylex.props(ui.field, ui.full)}
                            />
                          </label>
                          <label {...stylex.props(ui.label)}>
                            <span>End Time (HH:MM)</span>
                            <input
                              type="time"
                              required
                              value={win.end}
                              onChange={(e) =>
                                handleUpdateWindowTime(
                                  win.id,
                                  "end",
                                  e.target.value,
                                )
                              }
                              {...stylex.props(ui.field, ui.full)}
                            />
                          </label>
                        </div>
                      </div>
                    ))}
                  </div>

                  <label htmlFor={calHolidaysId} {...stylex.props(ui.label)}>
                    <span>Holiday ISO Dates (comma-separated YYYY-MM-DD)</span>
                    <input
                      id={calHolidaysId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={calHolidaysText}
                      onChange={(e) => {
                        setCalHolidaysText(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>

                  {calendarWindowsValidationError ? (
                    <p {...stylex.props(ui.error)}>
                      {calendarWindowsValidationError}
                    </p>
                  ) : null}

                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={
                        !activeTenantId ||
                        Boolean(calendarWindowsValidationError)
                      }
                    >
                      Save Business Calendar
                    </Button>
                  </div>
                </CommandForm>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="sla" activeTab={activeTab}>
          <div {...stylex.props(ui.columns)}>
            <section {...stylex.props(ui.panel)}>
              <h2 {...stylex.props(ui.heading)}>TMF651 SLA Policies</h2>
              {slaQuery.isError ? (
                <InlineAlert
                  tone="error"
                  message={
                    slaQuery.error instanceof Error
                      ? slaQuery.error.message
                      : "Failed to load SLA policies."
                  }
                />
              ) : null}
              {!activeTenantId ? (
                <p {...stylex.props(ui.meta)}>
                  Select a Target Tenant to inspect SLA policies.
                </p>
              ) : slaPolicies.length === 0 && !slaQuery.isLoading ? (
                <p {...stylex.props(ui.meta)}>
                  No SLA policies configured for this tenant.
                </p>
              ) : null}
              {slaPolicies.map((pol) => (
                <div key={pol.id} {...stylex.props(ui.listItem)}>
                  <div {...stylex.props(ui.rowBetween)}>
                    <strong>{pol.name}</strong>
                    <StatusBadge tone="accent">{pol.tierCode}</StatusBadge>
                  </div>
                  <span {...stylex.props(ui.mono)}>
                    Calendar:{" "}
                    {pol.calendarId
                      ? (calendars.find((c) => c.id === pol.calendarId)?.name ??
                        pol.calendarId)
                      : "24x7 (no calendar)"}{" "}
                    | Pause states: {pol.pauseOnStates.join(", ") || "none"}
                  </span>
                </div>
              ))}
            </section>
            {canManageTenantCatalog ? (
              <section {...stylex.props(ui.panel)}>
                <h2 {...stylex.props(ui.heading)}>Create SLA Policy</h2>
                <CommandForm
                  pending={commands.pending("sla")}
                  onChange={slaDraft.edit}
                  onSubmit={handleCreateSla}
                >
                  <label htmlFor={slaNameId} {...stylex.props(ui.label)}>
                    <span>Policy Name</span>
                    <input
                      id={slaNameId}
                      type="text"
                      required
                      value={slaName}
                      onChange={(e) => {
                        setSlaName(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    />
                  </label>
                  <label htmlFor={slaCalendarId} {...stylex.props(ui.label)}>
                    <span>Business Calendar</span>
                    <select
                      id={slaCalendarId}
                      value={slaSelectedCalendarId}
                      onChange={(e) => {
                        setSlaSelectedCalendarId(e.target.value)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    >
                      <option value="">None (24x7 continuous SLA clock)</option>
                      {calendars.map((cal) => (
                        <option key={cal.id} value={cal.id}>
                          {cal.name} ({cal.ianaTimezone})
                        </option>
                      ))}
                    </select>
                  </label>
                  <label htmlFor={slaTierId} {...stylex.props(ui.label)}>
                    <span>SLA Tier</span>
                    <select
                      id={slaTierId}
                      value={slaTier}
                      onChange={(e) => {
                        setSlaTier(e.target.value as SlaTierCode)
                      }}
                      {...stylex.props(ui.field, ui.full)}
                    >
                      <option value="platinum">Platinum (24x7)</option>
                      <option value="gold">Gold</option>
                      <option value="silver">Silver</option>
                      <option value="bronze">Bronze</option>
                    </select>
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!activeTenantId}
                    >
                      Save SLA Policy
                    </Button>
                  </div>
                </CommandForm>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel
          idPrefix={tabPrefix}
          tabId="maintenance"
          activeTab={activeTab}
        >
          <MaintenanceSchedule
            tenantId={activeTenantId}
            tenantName={tenantNameById(activeTenantId)}
            active={activeTab === "maintenance"}
            draft={maintenanceDraft}
            canManage={canManageTenantCatalog}
            windows={maintWindows}
            loading={maintQuery.isLoading}
            error={maintQuery.error}
            refresh={() => maintQuery.refetch()}
          />
        </TabPanel>
      </main>

      {switchDialog}
    </div>
  )
}
