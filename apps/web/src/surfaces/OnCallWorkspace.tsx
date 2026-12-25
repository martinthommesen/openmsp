import { Button, InlineAlert, TabBar, TabPanel } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useId, useState } from "react"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import {
  TabbedTenantWorkspace,
  WorkspaceHeading,
  type TenantTabProps,
  useTenantSwitch,
  useDraft,
} from "../components/TenantWorkspace"
import { ui } from "../components/workspace.styles"
import { ReadState } from "../components/oncall/Controls"
import { Coverage } from "../components/oncall/Coverage"
import { IncidentDesk } from "../components/oncall/IncidentDesk"
import { Policies } from "../components/oncall/Policies"
import { Teams } from "../components/oncall/Teams"
import { useOnCall } from "../components/oncall/useOnCall"

type OnCallTab = "pages" | "schedules" | "policies" | "teams"

export function OnCallWorkspace() {
  return (
    <TabbedTenantWorkspace<OnCallTab>
      initialTab="pages"
      editor={OnCallEditor}
    />
  )
}

function OnCallEditor({
  scope,
  activeTab: active,
  setActiveTab: select,
}: TenantTabProps<OnCallTab>) {
  const data = useOnCall(scope.activeTenantId)
  const prefix = useId()
  const team = useDraft()
  const page = useDraft()
  const schedule = useDraft()
  const policy = useDraft()
  const [banner, setBanner] = useState<{
    tone: "info" | "warning" | "error" | "healthy"
    message: string
  } | null>(null)
  const { requestTargetTenantChange, requestHeaderTenantChange, switchDialog } =
    useTenantSwitch(
      scope,
      page.dirty || schedule.dirty || policy.dirty || team.dirty,
      "On-Call",
    )
  return (
    <div {...stylex.props(ui.page)}>
      <OperatorShellHeader
        onTenantChange={requestHeaderTenantChange}
        onBannerMessage={setBanner}
      />
      <main {...stylex.props(ui.main)}>
        {banner && (
          <InlineAlert {...banner} onDismiss={() => setBanner(null)} />
        )}
        <WorkspaceHeading
          title="On-Call"
          scope={scope}
          onTargetChange={requestTargetTenantChange}
        />
        {data.tenant ? (
          <>
            <ReadState name="Teams" read={data.teamList} />
            {active !== "teams" && (
              <ReadState name="Responders" read={data.roleList} />
            )}
          </>
        ) : (
          <InlineAlert
            tone="info"
            message="Choose a target tenant to see who is on call, send a page or manage rotations."
          />
        )}
        <TabBar<OnCallTab>
          ariaLabel="On-call management"
          idPrefix={prefix}
          activeTab={active}
          onSelectTab={select}
          tabs={[
            {
              id: "pages",
              label: "Incident pages",
              count: data.pageList.isSuccess
                ? data.pages.filter((p) => p.status !== "RESOLVED").length
                : undefined,
            },
            {
              id: "schedules",
              label: "Rotations & Overrides",
              count: data.scheduleList.data?.length,
            },
            {
              id: "policies",
              label: "Escalation Policies",
              count: data.policyList.data?.length,
            },
            { id: "teams", label: "Teams", count: data.teamList.data?.length },
          ]}
        />
        {active !== "teams" &&
          data.teamList.isSuccess &&
          !data.teams.length && (
            <div {...stylex.props(ui.rowBetween)}>
              <p {...stylex.props(ui.description)}>
                {data.canManageTeams
                  ? "Add a team for " +
                    data.tenantName +
                    " before setting up rotations or paging."
                  : "Ask a tenant administrator to add a team for " +
                    data.tenantName +
                    "."}
              </p>
              {data.canManageTeams && (
                <Button
                  onClick={() => {
                    select("teams")
                    document.getElementById(prefix + "-tab-teams")?.focus()
                  }}
                >
                  Set up a team
                </Button>
              )}
            </div>
          )}
        <TabPanel idPrefix={prefix} tabId="pages" activeTab={active}>
          {data.tenant && <IncidentDesk data={data} draft={page} />}
        </TabPanel>
        <TabPanel idPrefix={prefix} tabId="schedules" activeTab={active}>
          {data.tenant && <Coverage data={data} draft={schedule} />}
        </TabPanel>
        <TabPanel idPrefix={prefix} tabId="policies" activeTab={active}>
          {data.tenant && <Policies data={data} draft={policy} />}
        </TabPanel>
        {switchDialog}
        <TabPanel idPrefix={prefix} tabId="teams" activeTab={active}>
          {data.tenant && <Teams data={data} draft={team} />}
        </TabPanel>
      </main>
    </div>
  )
}
