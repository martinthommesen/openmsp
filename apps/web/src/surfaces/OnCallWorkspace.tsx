import { timestampFromDate } from "@bufbuild/protobuf/wkt"
import {
  Button,
  InlineAlert,
  LiveStatusRegion,
  ResponsiveTableRegion,
  SortableTh,
  StatusBadge,
  TabBar,
  TabPanel,
  VisuallyHidden,
} from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import React, { useId, useMemo, useState } from "react"

import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"
import { runWithResilientRpc } from "../runtime/openmsp_data"

type OnCallTab = "pages" | "schedules" | "policies"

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
    flexWrap: "wrap",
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
  table: {
    width: "100%",
    borderCollapse: "collapse",
  },
  tr: {
    borderBottomWidth: "1px",
    borderBottomStyle: "solid",
    borderBottomColor: tokens.borderDefault,
  },
  td: {
    paddingBlock: "0.4375rem",
    paddingInline: "0.75rem",
    fontSize: "0.78125rem",
    fontVariantNumeric: "tabular-nums",
    verticalAlign: "middle",
  },
  itemRow: {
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
  buttonRow: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.375rem",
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
  checkboxLabel: {
    display: "inline-flex",
    alignItems: "center",
    gap: "0.5rem",
    fontSize: "0.78125rem",
    color: tokens.textPrimary,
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
  formStack: {
    display: "flex",
    flexDirection: "column",
    gap: "0.625rem",
  },
  mono: {
    fontFamily: tokens.fontMono,
    fontSize: "0.725rem",
    color: tokens.textSecondary,
    wordBreak: "break-all",
  },
})

export function OnCallWorkspace(props: { readonly initialTab?: OnCallTab }) {
  const queryClient = useQueryClient()
  const { persona, effectiveTenantId } = useShellContext()
  const canManageOnCall =
    persona.role === "msp_operator" ||
    persona.role === "client_admin" ||
    persona.role === "client_it_staff"

  const tabPrefix = useId()
  const pagesTableCaptionId = useId()
  const pageSummaryId = useId()
  const pagePolicySelectId = useId()
  const schedTeamSelectId = useId()
  const schedNameId = useId()
  const schedTzId = useId()
  const schedIntervalId = useId()
  const schedHandoffId = useId()
  const ovScheduleSelectId = useId()
  const ovResponderSelectId = useId()
  const ovHoursId = useId()
  const ovReasonId = useId()
  const polTeamSelectId = useId()
  const polNameId = useId()
  const polDelayId = useId()
  const polMaxPrioId = useId()
  const polSlaWarnId = useId()

  const [activeTab, setActiveTab] = useState<OnCallTab>(
    props.initialTab ?? "pages",
  )
  const [pageSummary, setPageSummary] = useState(
    "Database replica lag exceeded 30s in eu-north-1",
  )
  const [selectedPolicyId, setSelectedPolicyId] = useState("")

  const [schedTeamId, setSchedTeamId] = useState("")
  const [schedName, setSchedName] = useState("Platform Kubernetes 24x7")
  const [schedTz, setSchedTz] = useState("Europe/Oslo")
  const [schedIntervalHours, setSchedIntervalHours] = useState(168)
  const [schedHandoffHour, setSchedHandoffHour] = useState(9)

  const [ovScheduleId, setOvScheduleId] = useState("")
  const [ovResponderId, setOvResponderId] = useState<string>("")
  const [ovDurationHours, setOvDurationHours] = useState(4)
  const [ovReason, setOvReason] = useState("Planned shift swap coverage")

  const [polTeamId, setPolTeamId] = useState("")
  const [polName, setPolName] = useState("Platform K8s P1/P2 Policy")
  const [polStep2DelaySecs, setPolStep2DelaySecs] = useState(300)
  const [polAutoMaxPriority, setPolAutoMaxPriority] = useState(2)
  const [polTriggerOnSlaWarning, setPolTriggerOnSlaWarning] = useState(true)

  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "error"
    readonly message: string
  } | null>(null)

  const teamsQuery = useQuery({
    queryKey: ["oncall-teams", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc("PartyService.ListTeams", (c, signal) =>
        c.party.listTeams({ tenantId: effectiveTenantId }, { signal }),
      ),
  })

  const partyRolesQuery = useQuery({
    queryKey: ["oncall-party-roles", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc("PartyService.ListPartyRoles", (c, signal) =>
        c.party.listPartyRoles({ tenantId: effectiveTenantId }, { signal }),
      ),
  })

  const schedulesQuery = useQuery({
    queryKey: ["oncall-schedules", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "OperationsService.ListOnCallSchedules",
        (c, signal) =>
          c.operations.listOnCallSchedules(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const overridesQuery = useQuery({
    queryKey: ["oncall-overrides", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "OperationsService.ListOnCallOverrides",
        (c, signal) =>
          c.operations.listOnCallOverrides(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const rosterQuery = useQuery({
    queryKey: ["oncall-roster", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "OperationsService.ResolveCurrentOnCall",
        (c, signal) =>
          c.operations.resolveCurrentOnCall(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const policiesQuery = useQuery({
    queryKey: ["oncall-policies", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc(
        "OperationsService.ListEscalationPolicies",
        (c, signal) =>
          c.operations.listEscalationPolicies(
            { tenantId: effectiveTenantId },
            { signal },
          ),
      ),
  })

  const pagesQuery = useQuery({
    queryKey: ["oncall-pages", persona.actorId, effectiveTenantId],
    enabled: Boolean(effectiveTenantId),
    queryFn: () =>
      runWithResilientRpc("OperationsService.ListIncidentPages", (c, signal) =>
        c.operations.listIncidentPages(
          { tenantId: effectiveTenantId },
          { signal },
        ),
      ),
  })

  const teams = teamsQuery.data?.teams ?? []
  const partyRoles = partyRolesQuery.data?.partyRoles ?? []
  const schedules = schedulesQuery.data?.schedules ?? []
  const overrides = overridesQuery.data?.overrides ?? []
  const responders = rosterQuery.data?.responders ?? []
  const policies = policiesQuery.data?.policies ?? []
  const pages = pagesQuery.data?.pages ?? []

  const responderOptions = useMemo(() => {
    const byId = new Map<string, string>()
    for (const pr of partyRoles) {
      const st = pr.status.trim().toLowerCase()
      if (
        st !== "revoked" &&
        pr.spicedbRelation !== "active_agent" &&
        pr.engagedSubjectId.trim() !== ""
      ) {
        if (!byId.has(pr.engagedSubjectId)) {
          byId.set(
            pr.engagedSubjectId,
            pr.roleName.trim() || `${pr.engagedSubjectId.slice(0, 12)}…`,
          )
        }
      }
    }
    for (const sched of schedules) {
      for (const layer of sched.layers) {
        for (const subjId of layer.participantPseudonymIds) {
          if (subjId && !byId.has(subjId)) {
            byId.set(subjId, `${subjId.slice(0, 12)}…`)
          }
        }
      }
    }
    return Array.from(byId.entries()).map(([id, label]) => ({ id, label }))
  }, [partyRoles, schedules])

  const formatResponderLabel = (pseudonymId: string): string => {
    if (!pseudonymId) return "Unassigned"
    const found = responderOptions.find((r) => r.id === pseudonymId)
    return found ? found.label : `${pseudonymId.slice(0, 12)}…`
  }

  const activeSchedTeamId =
    schedTeamId && teams.some((t) => t.id === schedTeamId)
      ? schedTeamId
      : (teams[0]?.id ?? "")
  const activePolTeamId =
    polTeamId && teams.some((t) => t.id === polTeamId)
      ? polTeamId
      : (teams[0]?.id ?? "")
  const activePolicyId =
    selectedPolicyId && policies.some((p) => p.id === selectedPolicyId)
      ? selectedPolicyId
      : (policies[0]?.id ?? "")
  const activeOverrideScheduleId =
    ovScheduleId && schedules.some((s) => s.id === ovScheduleId)
      ? ovScheduleId
      : (schedules[0]?.id ?? "")
  const activeOvResponderId =
    ovResponderId && responderOptions.some((r) => r.id === ovResponderId)
      ? ovResponderId
      : (responderOptions[0]?.id ?? "")

  const invalidateAllOnCall = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["oncall-teams"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-party-roles"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-schedules"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-overrides"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-roster"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-policies"] }),
      queryClient.invalidateQueries({ queryKey: ["oncall-pages"] }),
    ])
  }

  const handleTriggerPage = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activePolicyId) {
      setBanner({
        tone: "error",
        message: "Create an escalation policy before triggering a page.",
      })
      return
    }
    try {
      const res = await runWithResilientRpc(
        "OperationsService.TriggerIncidentPage",
        (c, signal) =>
          c.operations.triggerIncidentPage(
            {
              tenantId: effectiveTenantId,
              escalationPolicyId: activePolicyId,
              summary: pageSummary.trim(),
              triggerReason: "manual_operator_page",
            },
            { signal },
          ),
      )
      setStatusMsg(`Triggered incident page ${res.page?.id ?? ""}`)
      setBanner({
        tone: "info",
        message: `Triggered durable Temporal escalation workflow ${res.page?.temporalWorkflowId ?? ""} for "${pageSummary.trim()}".`,
      })
      await invalidateAllOnCall()
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to trigger incident page",
      })
    }
  }

  const handleAckOrResolvePage = async (pageId: string, resolve: boolean) => {
    try {
      const res = await runWithResilientRpc(
        "OperationsService.AcknowledgeIncidentPage",
        (c, signal) =>
          c.operations.acknowledgeIncidentPage(
            {
              tenantId: effectiveTenantId,
              pageId,
              resolve,
              note: resolve
                ? "Resolved from On-Call Console"
                : "Acknowledged from On-Call Console",
            },
            { signal },
          ),
      )
      const actionLabel = resolve ? "Resolved" : "Acknowledged"
      setStatusMsg(`${actionLabel} incident page ${pageId}`)
      setBanner({
        tone: "info",
        message: `${actionLabel} page ${res.page?.summary ?? pageId} and signaled Temporal escalation timer.`,
      })
      await invalidateAllOnCall()
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Incident page update failed",
      })
    }
  }

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeSchedTeamId || responderOptions.length === 0) {
      setBanner({
        tone: "error",
        message:
          "Provision at least one tenant team and responder PartyRole before creating an on-call schedule.",
      })
      return
    }
    const primaryIds = responderOptions.map((r) => r.id)
    const secondaryIds =
      primaryIds.length > 1
        ? [...primaryIds.slice(1), primaryIds[0]!]
        : primaryIds
    const clampedHours = Math.max(
      1,
      Math.min(8760, Math.trunc(schedIntervalHours || 168)),
    )
    try {
      const res = await runWithResilientRpc(
        "OperationsService.UpsertOnCallSchedule",
        (c, signal) =>
          c.operations.upsertOnCallSchedule(
            {
              tenantId: effectiveTenantId,
              teamId: activeSchedTeamId,
              name: schedName.trim(),
              ianaTimezone: schedTz.trim() || "Europe/Oslo",
              layers: [
                {
                  name: "L1 Primary Rotation",
                  participantPseudonymIds: primaryIds,
                  rotationIntervalHours: clampedHours,
                  handoffHourLocal: schedHandoffHour,
                },
                {
                  name: "L2 Secondary Backup",
                  participantPseudonymIds: secondaryIds,
                  rotationIntervalHours: clampedHours,
                  handoffHourLocal: schedHandoffHour,
                },
              ],
            },
            { signal },
          ),
      )
      setStatusMsg(`Saved on-call schedule ${res.schedule?.name ?? schedName}`)
      setBanner({
        tone: "info",
        message: `Saved rotation schedule "${res.schedule?.name ?? schedName}" (${schedTz}).`,
      })
      await invalidateAllOnCall()
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "Schedule save rejected",
      })
    }
  }

  const handleCreateOverride = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeOverrideScheduleId || !activeOvResponderId) return
    try {
      const now = new Date()
      const ends = new Date(
        now.getTime() + Math.max(1, ovDurationHours) * 3600 * 1000,
      )
      await runWithResilientRpc(
        "OperationsService.CreateOnCallOverride",
        (c, signal) =>
          c.operations.createOnCallOverride(
            {
              tenantId: effectiveTenantId,
              scheduleId: activeOverrideScheduleId,
              responderPseudonymId: activeOvResponderId,
              reason: ovReason.trim(),
              startsAt: timestampFromDate(now),
              endsAt: timestampFromDate(ends),
            },
            { signal },
          ),
      )
      setStatusMsg("Activated time-boxed on-call override")
      setBanner({
        tone: "info",
        message: `Activated ${ovDurationHours}h on-call override for ${formatResponderLabel(activeOvResponderId)}.`,
      })
      await invalidateAllOnCall()
    } catch (err) {
      setBanner({
        tone: "error",
        message: err instanceof Error ? err.message : "Override save rejected",
      })
    }
  }

  const handleDeleteOverride = async (overrideId: string) => {
    try {
      await runWithResilientRpc(
        "OperationsService.DeleteOnCallOverride",
        (c, signal) =>
          c.operations.deleteOnCallOverride(
            {
              tenantId: effectiveTenantId,
              overrideId,
            },
            { signal },
          ),
      )
      setStatusMsg("Removed on-call override")
      await invalidateAllOnCall()
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Failed to remove override",
      })
    }
  }

  const handleCreatePolicy = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activePolTeamId) {
      setBanner({
        tone: "error",
        message: "Provision a tenant team before creating an escalation policy.",
      })
      return
    }
    const targetSchedId =
      schedules.find((s) => s.teamId === activePolTeamId)?.id ??
      schedules[0]?.id ??
      ""
    try {
      const res = await runWithResilientRpc(
        "OperationsService.UpsertEscalationPolicy",
        (c, signal) =>
          c.operations.upsertEscalationPolicy(
            {
              tenantId: effectiveTenantId,
              teamId: activePolTeamId,
              name: polName.trim(),
              steps: [
                {
                  stepNumber: 1,
                  delaySeconds: 0,
                  targetKind: targetSchedId ? "schedule" : "team_lead",
                  targetId: targetSchedId || activePolTeamId,
                },
                {
                  stepNumber: 2,
                  delaySeconds: polStep2DelaySecs,
                  targetKind: "team_lead",
                  targetId: activePolTeamId,
                },
              ],
              repeatCycles: 2,
              autoTriggerMaxPriority: polAutoMaxPriority,
              triggerOnSlaWarning: polTriggerOnSlaWarning,
            },
            { signal },
          ),
      )
      setStatusMsg(`Saved escalation policy ${res.policy?.name ?? polName}`)
      setBanner({
        tone: "info",
        message: `Saved Temporal multi-step escalation policy "${res.policy?.name ?? polName}".`,
      })
      await invalidateAllOnCall()
    } catch (err) {
      setBanner({
        tone: "error",
        message:
          err instanceof Error ? err.message : "Escalation policy save failed",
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

        <TabBar<OnCallTab>
          ariaLabel="On-call rosters, schedules, and escalation policies"
          idPrefix={tabPrefix}
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          tabs={[
            {
              id: "pages",
              label: "Active Pages & Live Roster",
              count: pages.filter((p) => p.status !== "RESOLVED").length,
            },
            {
              id: "schedules",
              label: "Rotations & Overrides",
              count: schedules.length,
            },
            {
              id: "policies",
              label: "Escalation Policies",
              count: policies.length,
            },
          ]}
        />

        <TabPanel idPrefix={tabPrefix} tabId="pages" activeTab={activeTab}>
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  Incident Pages &amp; Durable Escalations ({pages.length})
                </h2>
                <StatusBadge tone="accent">Temporal Signals</StatusBadge>
              </div>

              <ResponsiveTableRegion
                ariaLabelledBy={pagesTableCaptionId}
                maxHeight="18rem"
              >
                <table {...stylex.props(styles.table)}>
                  <VisuallyHidden as="caption" id={pagesTableCaptionId}>
                    Incident pages and active escalation states
                  </VisuallyHidden>
                  <thead>
                    <tr>
                      <SortableTh label="Summary" sortDirection="none" />
                      <SortableTh label="Status" sortDirection="none" />
                      <SortableTh label="Step & Responder" sortDirection="none" />
                      <SortableTh label="Actions" sortDirection="none" />
                    </tr>
                  </thead>
                  <tbody>
                    {pages.map((p) => (
                      <tr key={p.id} {...stylex.props(styles.tr)}>
                        <td {...stylex.props(styles.td)}>
                          <strong>{p.summary}</strong>
                          <div {...stylex.props(styles.mono)}>
                            {p.temporalWorkflowId}
                          </div>
                        </td>
                        <td {...stylex.props(styles.td)}>
                          <StatusBadge
                            tone={
                              p.status === "RESOLVED"
                                ? "healthy"
                                : p.status === "ACKNOWLEDGED"
                                  ? "warning"
                                  : "critical"
                            }
                          >
                            {p.status}
                          </StatusBadge>
                        </td>
                        <td {...stylex.props(styles.td)}>
                          L{p.currentStep}:{" "}
                          {formatResponderLabel(p.currentResponderPseudonymId)}
                        </td>
                        <td {...stylex.props(styles.td)}>
                          {canManageOnCall ? (
                            <div {...stylex.props(styles.buttonRow)}>
                              {p.status === "TRIGGERED" ? (
                                <Button
                                  compact
                                  variant="primary"
                                  aria-label={`Acknowledge ${p.summary}`}
                                  onClick={() =>
                                    void handleAckOrResolvePage(p.id, false)
                                  }
                                >
                                  Acknowledge
                                </Button>
                              ) : null}
                              {p.status !== "RESOLVED" ? (
                                <Button
                                  compact
                                  aria-label={`Resolve ${p.summary}`}
                                  onClick={() =>
                                    void handleAckOrResolvePage(p.id, true)
                                  }
                                >
                                  Resolve
                                </Button>
                              ) : null}
                            </div>
                          ) : null}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </ResponsiveTableRegion>

              {canManageOnCall ? (
                <form
                  onSubmit={handleTriggerPage}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={pagePolicySelectId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Escalation Policy</span>
                    <select
                      id={pagePolicySelectId}
                      value={activePolicyId}
                      onChange={(e) => setSelectedPolicyId(e.target.value)}
                      {...stylex.props(styles.input)}
                    >
                      {policies.map((pol) => (
                        <option key={pol.id} value={pol.id}>
                          {pol.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={pageSummaryId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Incident Page Summary</span>
                    <input
                      id={pageSummaryId}
                      type="text"
                      required
                      value={pageSummary}
                      onChange={(e) => setPageSummary(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!effectiveTenantId || !activePolicyId}
                    >
                      Trigger Incident Page
                    </Button>
                  </div>
                </form>
              ) : null}
            </section>

            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  Who Is On Call ({responders.length})
                </h2>
                <StatusBadge tone="healthy">Live Rotation</StatusBadge>
              </div>

              {responders.map((r) => (
                <div key={r.scheduleId} {...stylex.props(styles.itemRow)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{r.scheduleName}</strong>
                    <StatusBadge
                      tone={r.activeOverride ? "warning" : "healthy"}
                    >
                      {r.activeOverride ? "Override Active" : "Scheduled Shift"}
                    </StatusBadge>
                  </div>
                  <div>
                    Primary:{" "}
                    <strong>
                      {formatResponderLabel(r.primaryResponderPseudonymId)}
                    </strong>
                  </div>
                  <div {...stylex.props(styles.mono)}>
                    Backup:{" "}
                    {formatResponderLabel(r.secondaryResponderPseudonymId)}
                  </div>
                </div>
              ))}
            </section>
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="schedules" activeTab={activeTab}>
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <div {...stylex.props(styles.cardHeader)}>
                <h2 {...stylex.props(styles.heading)}>
                  Rotation Schedules ({schedules.length}) &amp; Overrides (
                  {overrides.length})
                </h2>
              </div>

              {schedules.map((s) => (
                <div key={s.id} {...stylex.props(styles.itemRow)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{s.name}</strong>
                    <StatusBadge tone="neutral">{s.ianaTimezone}</StatusBadge>
                  </div>
                  <div {...stylex.props(styles.mono)}>
                    Layers: {s.layers.map((l) => l.name).join(", ")} (interval{" "}
                    {s.layers[0]?.rotationIntervalHours ?? 168}h, handoff{" "}
                    {String(s.layers[0]?.handoffHourLocal ?? 9).padStart(
                      2,
                      "0",
                    )}
                    :00)
                  </div>
                </div>
              ))}

              {overrides.map((ov) => (
                <div key={ov.id} {...stylex.props(styles.itemRow)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>
                      Override: {formatResponderLabel(ov.responderPseudonymId)}
                    </strong>
                    {canManageOnCall ? (
                      <Button
                        compact
                        variant="danger"
                        aria-label={`Remove Override for ${formatResponderLabel(ov.responderPseudonymId)}`}
                        onClick={() => void handleDeleteOverride(ov.id)}
                      >
                        Remove Override
                      </Button>
                    ) : null}
                  </div>
                  <div {...stylex.props(styles.mono)}>Reason: {ov.reason}</div>
                </div>
              ))}
            </section>

            {canManageOnCall ? (
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>
                  Create Rotation Schedule
                </h2>
                <form
                  onSubmit={handleCreateSchedule}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={schedTeamSelectId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Assigned Team</span>
                    <select
                      id={schedTeamSelectId}
                      value={activeSchedTeamId}
                      onChange={(e) => setSchedTeamId(e.target.value)}
                      {...stylex.props(styles.input)}
                    >
                      {teams.map((tm) => (
                        <option key={tm.id} value={tm.id}>
                          {tm.displayName} ({tm.slug})
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={schedNameId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Schedule Name</span>
                    <input
                      id={schedNameId}
                      type="text"
                      required
                      value={schedName}
                      onChange={(e) => setSchedName(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={schedTzId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>IANA Timezone</span>
                    <input
                      id={schedTzId}
                      type="text"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={schedTz}
                      onChange={(e) => setSchedTz(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={schedIntervalId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Rotation Interval (Hours, 1 to 8760)</span>
                    <input
                      id={schedIntervalId}
                      type="number"
                      min={1}
                      max={8760}
                      value={schedIntervalHours}
                      onChange={(e) =>
                        setSchedIntervalHours(Number(e.target.value) || 168)
                      }
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={schedHandoffId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Local Handoff Hour (0 to 23)</span>
                    <input
                      id={schedHandoffId}
                      type="number"
                      min={0}
                      max={23}
                      value={schedHandoffHour}
                      onChange={(e) =>
                        setSchedHandoffHour(Number(e.target.value) || 0)
                      }
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={
                        !effectiveTenantId ||
                        !activeSchedTeamId ||
                        responderOptions.length === 0
                      }
                    >
                      Save Rotation Schedule
                    </Button>
                  </div>
                </form>

                <div {...stylex.props(styles.cardHeader)}>
                  <h3 {...stylex.props(styles.heading)}>
                    Add Time-Boxed Shift Override
                  </h3>
                </div>

                <form
                  onSubmit={handleCreateOverride}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={ovScheduleSelectId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Target Schedule</span>
                    <select
                      id={ovScheduleSelectId}
                      value={activeOverrideScheduleId}
                      onChange={(e) => setOvScheduleId(e.target.value)}
                      {...stylex.props(styles.input)}
                    >
                      {schedules.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={ovResponderSelectId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Replacement Responder</span>
                    <select
                      id={ovResponderSelectId}
                      value={activeOvResponderId}
                      onChange={(e) => setOvResponderId(e.target.value)}
                      {...stylex.props(styles.input)}
                    >
                      {responderOptions.map((resp) => (
                        <option key={resp.id} value={resp.id}>
                          {resp.label}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={ovHoursId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Duration (Hours)</span>
                    <input
                      id={ovHoursId}
                      type="number"
                      min={1}
                      max={168}
                      value={ovDurationHours}
                      onChange={(e) =>
                        setOvDurationHours(Number(e.target.value) || 4)
                      }
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={ovReasonId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Override Reason</span>
                    <input
                      id={ovReasonId}
                      type="text"
                      required
                      value={ovReason}
                      onChange={(e) => setOvReason(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <div>
                    <Button
                      type="submit"
                      disabled={
                        !effectiveTenantId ||
                        !activeOverrideScheduleId ||
                        !activeOvResponderId
                      }
                    >
                      Activate Shift Override
                    </Button>
                  </div>
                </form>
              </section>
            ) : null}
          </div>
        </TabPanel>

        <TabPanel idPrefix={tabPrefix} tabId="policies" activeTab={activeTab}>
          <div {...stylex.props(styles.twoCol)}>
            <section {...stylex.props(styles.card)}>
              <h2 {...stylex.props(styles.heading)}>
                Escalation Policies ({policies.length})
              </h2>
              {policies.map((pol) => (
                <div key={pol.id} {...stylex.props(styles.itemRow)}>
                  <div {...stylex.props(styles.rowBetween)}>
                    <strong>{pol.name}</strong>
                    <StatusBadge tone="accent">
                      {pol.steps.length} Steps ({pol.repeatCycles} Cycles)
                    </StatusBadge>
                  </div>
                  <div {...stylex.props(styles.mono)}>
                    Auto-page up to P{pol.autoTriggerMaxPriority} | SLA warning
                    trigger: {pol.triggerOnSlaWarning ? "Enabled" : "Disabled"}
                  </div>
                </div>
              ))}
            </section>

            {canManageOnCall ? (
              <section {...stylex.props(styles.card)}>
                <h2 {...stylex.props(styles.heading)}>
                  Create Escalation Policy
                </h2>
                <form
                  onSubmit={handleCreatePolicy}
                  {...stylex.props(styles.formStack)}
                >
                  <label
                    htmlFor={polTeamSelectId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Assigned Team</span>
                    <select
                      id={polTeamSelectId}
                      value={activePolTeamId}
                      onChange={(e) => setPolTeamId(e.target.value)}
                      {...stylex.props(styles.input)}
                    >
                      {teams.map((tm) => (
                        <option key={tm.id} value={tm.id}>
                          {tm.displayName} ({tm.slug})
                        </option>
                      ))}
                    </select>
                  </label>
                  <label
                    htmlFor={polNameId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Policy Name</span>
                    <input
                      id={polNameId}
                      type="text"
                      required
                      value={polName}
                      onChange={(e) => setPolName(e.target.value)}
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={polDelayId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>Step 2 Team-Lead Escalation Delay (Seconds)</span>
                    <input
                      id={polDelayId}
                      type="number"
                      min={5}
                      max={86400}
                      value={polStep2DelaySecs}
                      onChange={(e) =>
                        setPolStep2DelaySecs(Number(e.target.value) || 300)
                      }
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={polMaxPrioId}
                    {...stylex.props(styles.fieldLabel)}
                  >
                    <span>
                      Auto-Trigger Max Priority (1 = P1 only, 2 = P1/P2)
                    </span>
                    <input
                      id={polMaxPrioId}
                      type="number"
                      min={0}
                      max={4}
                      value={polAutoMaxPriority}
                      onChange={(e) =>
                        setPolAutoMaxPriority(Number(e.target.value) || 0)
                      }
                      {...stylex.props(styles.input)}
                    />
                  </label>
                  <label
                    htmlFor={polSlaWarnId}
                    {...stylex.props(styles.checkboxLabel)}
                  >
                    <input
                      id={polSlaWarnId}
                      type="checkbox"
                      checked={polTriggerOnSlaWarning}
                      onChange={(e) =>
                        setPolTriggerOnSlaWarning(e.target.checked)
                      }
                    />
                    <span>Auto-trigger page on SLA breach warning</span>
                  </label>
                  <div>
                    <Button
                      type="submit"
                      variant="primary"
                      disabled={!effectiveTenantId || !activePolTeamId}
                    >
                      Save Escalation Policy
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
