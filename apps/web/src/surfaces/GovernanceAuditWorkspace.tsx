import { isMspRole, canAdministerTenant } from "../runtime/persona"
import { InlineAlert, LiveStatusRegion, TabBar, TabPanel } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import React, { useId, useState } from "react"

import { AuditHistory } from "../components/AuditHistory"
import { useAuditSeal } from "../components/AuditBatches"
import { ui } from "../components/workspace.styles"
import {
  TabbedTenantWorkspace,
  WorkspaceHeading,
  type TenantTabProps,
  useTenantSwitch,
  useDraft,
} from "../components/TenantWorkspace"
import { UsageStatements } from "../components/UsageStatements"
import { PeerAccessRequests } from "../components/PeerAccessRequests"
import { JitAccessForm } from "../components/JitAccessForm"
import { OperatorShellHeader } from "../components/OperatorShellHeader"
import { DirectRoles } from "../components/DirectRoles"
import { ScimRoles } from "../components/ScimRoles"
import { ScimTokens } from "../components/ScimTokens"
import { SubjectPrivacy } from "../components/SubjectPrivacy"
import { useShellContext } from "../router"

export type GovernanceTab =
  "audit" | "metering" | "access" | "scim" | "jit" | "gdpr"

export function GovernanceAuditWorkspace(props: {
  readonly initialTab?: GovernanceTab
}) {
  return (
    <TabbedTenantWorkspace<GovernanceTab>
      initialTab={props.initialTab ?? "audit"}
      editor={GovernanceAuditEditor}
    />
  )
}

function GovernanceAuditEditor(props: TenantTabProps<GovernanceTab>) {
  const { activeTab, setActiveTab } = props
  const { activeTenantId } = props.scope
  const seal = useAuditSeal(activeTenantId)
  const { persona, authorizedTenants } = useShellContext()

  const tabPrefix = useId()
  const statementDraft = useDraft()
  const [tokenDirty, setTokenDirty] = useState(false)
  const [directDirty, setDirectDirty] = useState(false)
  const [roleDirty, setRoleDirty] = useState(false)
  const [jitDirty, setJitDirty] = useState(false)
  const [privacyDirty, setPrivacyDirty] = useState(false)
  const [statusMsg, setStatusMsg] = useState("")
  const [banner, setBanner] = useState<{
    readonly tone: "info" | "warning" | "error" | "healthy"
    readonly message: string
  } | null>(null)

  const isMsp = isMspRole(persona.role)
  const manageDirectory = canAdministerTenant(persona.role)

  const { requestTargetTenantChange, requestHeaderTenantChange, switchDialog } =
    useTenantSwitch(
      props.scope,
      seal.pending ||
        seal.retry ||
        statementDraft.dirty ||
        tokenDirty ||
        directDirty ||
        roleDirty ||
        jitDirty ||
        privacyDirty,
      "Governance",
    )

  const availableTabs: ReadonlyArray<{
    readonly id: GovernanceTab
    readonly label: string
  }> = [
    {
      id: "audit",
      label: "Audit history",
    },
    {
      id: "metering",
      label: "Usage & SLA Metering (TMF635)",
    },
    ...(manageDirectory
      ? [
          {
            id: "access" as const,
            label: "Direct access",
          },
          {
            id: "scim" as const,
            label: "SCIM 2.0 Provisioning",
          },
        ]
      : []),
    ...(isMsp
      ? [
          {
            id: "jit" as const,
            label: "JIT Lockbox & Elevation",
          },
          {
            id: "gdpr" as const,
            label: "GDPR Subject Privacy",
          },
        ]
      : []),
  ]

  const safeActiveTab = availableTabs.some((t) => t.id === activeTab)
    ? activeTab
    : "audit"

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

        {safeActiveTab === "jit" ? (
          <h1 {...stylex.props(ui.title)}>Governance &amp; Audit</h1>
        ) : (
          <WorkspaceHeading
            title="Governance & Audit"
            scope={props.scope}
            onTargetChange={requestTargetTenantChange}
          />
        )}

        {!activeTenantId && safeActiveTab !== "jit" ? (
          <InlineAlert
            tone="info"
            message="Choose a target tenant to inspect audit history, billing statements, direct access, SCIM provisioning or GDPR records."
          />
        ) : null}

        <TabBar<GovernanceTab>
          ariaLabel="Governance, audit, metering, access, SCIM, and privacy sections"
          idPrefix={tabPrefix}
          activeTab={safeActiveTab}
          onSelectTab={setActiveTab}
          tabs={availableTabs}
        />

        <TabPanel idPrefix={tabPrefix} tabId="audit" activeTab={safeActiveTab}>
          {safeActiveTab === "audit" && activeTenantId && (
            <AuditHistory
              tenantId={activeTenantId}
              tenantName={tenantNameById(activeTenantId)}
              seal={seal}
            />
          )}
        </TabPanel>

        <TabPanel
          idPrefix={tabPrefix}
          tabId="metering"
          activeTab={safeActiveTab}
        >
          <UsageStatements
            active={safeActiveTab === "metering"}
            tenantId={activeTenantId}
            tenantName={tenantNameById(activeTenantId)}
            draft={statementDraft}
          />
        </TabPanel>

        {manageDirectory && (
          <TabPanel
            idPrefix={tabPrefix}
            tabId="access"
            activeTab={safeActiveTab}
          >
            {activeTenantId && (safeActiveTab === "access" || directDirty) && (
              <DirectRoles
                key={activeTenantId}
                tenantId={activeTenantId}
                tenantName={tenantNameById(activeTenantId)}
                onDirty={setDirectDirty}
              />
            )}
          </TabPanel>
        )}

        {manageDirectory ? (
          <TabPanel idPrefix={tabPrefix} tabId="scim" activeTab={safeActiveTab}>
            <div {...stylex.props(ui.columns)}>
              {safeActiveTab === "scim" && activeTenantId && (
                <>
                  <ScimTokens
                    tenantId={activeTenantId}
                    tenantName={tenantNameById(activeTenantId)}
                    onDirty={setTokenDirty}
                  />
                  <ScimRoles
                    tenantId={activeTenantId}
                    tenantName={tenantNameById(activeTenantId)}
                    onDirty={setRoleDirty}
                  />
                </>
              )}
            </div>
          </TabPanel>
        ) : null}

        {isMsp ? (
          <TabPanel idPrefix={tabPrefix} tabId="jit" activeTab={safeActiveTab}>
            <div {...stylex.props(ui.columns)}>
              <section {...stylex.props(ui.panel)}>
                <h2 {...stylex.props(ui.heading)}>Temporary access</h2>
                <JitAccessForm
                  onDirty={setJitDirty}
                  onResult={({ message, active }) => {
                    setStatusMsg(message)
                    setBanner({ tone: active ? "healthy" : "info", message })
                  }}
                />
              </section>
              {safeActiveTab === "jit" && (
                <PeerAccessRequests
                  tenantId={props.scope.isAggregateScope ? "" : activeTenantId}
                  onResult={(message) => {
                    setStatusMsg(message)
                    setBanner({ tone: "healthy", message })
                  }}
                />
              )}
            </div>
          </TabPanel>
        ) : null}

        {isMsp ? (
          <TabPanel idPrefix={tabPrefix} tabId="gdpr" activeTab={safeActiveTab}>
            {safeActiveTab === "gdpr" && activeTenantId && (
              <SubjectPrivacy
                key={`${persona.actorId}:${persona.role}:${activeTenantId}`}
                tenantId={activeTenantId}
                tenantName={tenantNameById(activeTenantId)}
                onDirty={setPrivacyDirty}
              />
            )}
          </TabPanel>
        ) : null}
      </main>

      {switchDialog}
    </div>
  )
}
