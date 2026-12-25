import { isMspRole } from "../runtime/persona"

import {
  BlueprintStudio,
  useStudioCatalog,
} from "../components/BlueprintStudio"
import { Button, InlineAlert, TabBar, TabPanel } from "@openmsp/ui"

import * as stylex from "@stylexjs/stylex"

import { useId, useState } from "react"

import { BusinessCalendars } from "../components/sla/BusinessCalendars"
import { SlaPolicies } from "../components/sla/SlaPolicies"
import { useSchedules } from "../components/sla/useSchedules"
import { ui } from "../components/workspace.styles"
import { MaintenanceSchedule } from "../components/MaintenanceSchedule"

import {
  TenantWorkspace,
  WorkspaceHeading,
  type TenantScope,
  useTenantSwitch,
  useDraft,
} from "../components/TenantWorkspace"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { useShellContext } from "../router"

type StudioTab = "blueprints" | "calendars" | "sla" | "maintenance"
export function BlueprintsSlaWorkspace() {
  return (
    <TenantWorkspace>
      {(scope) => <BlueprintsSlaEditor scope={scope} />}
    </TenantWorkspace>
  )
}

function BlueprintsSlaEditor(props: { readonly scope: TenantScope }) {
  const { activeTenantId } = props.scope

  const { persona, authorizedTenants } = useShellContext()
  const isMsp = isMspRole(persona.role)
  const canManageTenantCatalog = isMsp || persona.role === "client_admin"

  const tabPrefix = useId()
  const [activeTab, setActiveTab] = useState<StudioTab>("blueprints")
  const blueprintDraft = useDraft()
  const overrideDraft = useDraft()
  const calendarDraft = useDraft()
  const slaDraft = useDraft()
  const maintenanceDraft = useDraft()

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
  const {
    calendars,
    policies,
    maintenance: maintQuery,
  } = useSchedules(activeTenantId)
  const maintWindows = maintQuery.data ?? []

  const tenantNameById = (id: string) =>
    authorizedTenants.find((t) => t.id === id)?.displayName ??
    (id || "Aggregate Read-Only")

  return (
    <div {...stylex.props(ui.page)}>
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
              count: calendars.data?.length ?? 0,
            },
            {
              id: "sla",
              label: "SLA Policies",
              count: policies.data?.length ?? 0,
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
          <BusinessCalendars
            tenantId={activeTenantId}
            tenantName={tenantNameById(activeTenantId)}
            canManage={canManageTenantCatalog}
            draft={calendarDraft}
            query={calendars}
          />
        </TabPanel>
        <TabPanel idPrefix={tabPrefix} tabId="sla" activeTab={activeTab}>
          <SlaPolicies
            tenantId={activeTenantId}
            tenantName={tenantNameById(activeTenantId)}
            canManage={canManageTenantCatalog}
            draft={slaDraft}
            query={policies}
            calendars={calendars}
          />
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
