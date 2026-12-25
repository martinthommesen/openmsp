import { Code } from "@connectrpc/connect"
import { RpcCallError, type Team } from "@openmsp/rpc-contracts"
import { Button, InlineAlert, LiveStatusRegion } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useState } from "react"
import { runWithResilientRpc, isStaleReview } from "../../runtime/openmsp_data"
import { pagingErrors, teamSlugError } from "../../runtime/team_settings"
import { CommandForm } from "../CommandForm"
import { CommandReview } from "../CommandReview"
import { ValidatedField } from "../ValidatedField"
import { ui } from "../workspace.styles"
import type { Draft } from "./Controls"
import { layout } from "./layout.stylex"
import type { OnCall } from "./useOnCall"

const slugTaken = "This routing slug is in use. Choose another slug."

function failure(error: unknown) {
  if (isStaleReview(error))
    return "The team changed. Close this draft and review the latest settings."
  if (error instanceof RpcCallError) {
    if (error.code === Code.AlreadyExists) return slugTaken
    if (error.code === Code.FailedPrecondition)
      return "A directory group, rotation, policy or incident history still depends on this team."
    if (error.code === Code.InvalidArgument)
      return "Review the routing slug, webhook address and signing reference."
    if (error.code === Code.PermissionDenied)
      return "You need tenant administrator access to change team settings."
  }
  return "The change could not be confirmed. Retry the same request to check the result."
}

export function TeamSettings({
  data,
  original,
  draft,
  close,
}: {
  data: OnCall
  original: Team | undefined
  draft: Draft
  close: (message?: string) => void
}) {
  const { teamList, teams, tenant, commands } = data
  const [name, setName] = useState(original?.displayName ?? "")
  const [rawSlug, setSlug] = useState(original?.slug ?? "")
  const [webhook, setWebhook] = useState(original?.pagingWebhook ?? "")
  const [reference, setReference] = useState(
    original?.pagingWebhookSecretRefUri ?? "",
  )
  const [status, announce] = useState("")
  const [decision, review] = useState<"save" | "remove" | null>(null)
  const [error, report] = useState("")
  const removing = decision === "remove"
  const slug = rawSlug.trim().toLowerCase()
  const current = teams.find((t) => t.id === original?.id)
  const changed =
    original &&
    (!current ||
      current.version !== original.version ||
      current.scimManaged !== false)
  const duplicate = !original && teams.some((t) => t.slug === slug)
  const errors = pagingErrors(tenant, webhook, reference)
  const slugIssue =
    teamSlugError(rawSlug) ?? (duplicate ? slugTaken : undefined)
  const base = { tenantId: tenant, expectedVersion: original?.version ?? 0n }
  const save = {
    ...base,
    ...(original && { teamId: original.id }),
    slug,
    displayName: name.trim(),
    pagingWebhook: webhook.trim(),
    pagingWebhookSecretRefUri: reference.trim(),
  }
  const remove = original && { ...base, teamId: original.id }
  const slot = "team-settings"
  const busy = commands.pending(slot)
  const retry = commands.isRetry(slot, removing && remove ? remove : save)
  const checking = teamList.fetchStatus !== "idle"
  const stale = !teamList.isSuccess || !!changed || duplicate
  const blocked = checking || (!retry && stale)
  const canReview = !checking && (retry || (teamList.isSuccess && !changed))
  const title = removing
    ? "Remove team"
    : original
      ? "Save changes"
      : "Create team"
  function preview(next: "save" | "remove") {
    report("")
    review(next)
    void teamList.refetch()
  }
  async function confirm() {
    if (!decision || blocked || busy) return
    try {
      if (removing && remove && original) {
        const result = await commands.run(slot, remove, (body, signal) =>
          runWithResilientRpc(
            "PartyService.DeleteTeam",
            (c, s) => c.party.deleteTeam(body, { signal: s }),
            signal,
          ),
        )
        if (result) close("Removed “" + original.displayName + "”.")
      } else {
        const result = await commands.run(slot, save, async (body, signal) => {
          const { team } = await runWithResilientRpc(
            "PartyService.UpsertTeam",
            (c, s) => c.party.upsertTeam(body, { signal: s }),
            signal,
          )
          if (
            !team?.id ||
            team.tenantId !== tenant ||
            team.slug !== slug ||
            team.version !== base.expectedVersion + 1n ||
            (original && original.id !== team.id)
          )
            throw new Error("Unconfirmed team settings")
          return team
        })
        if (result)
          close(
            (original ? "Updated" : "Created") +
              " “" +
              result.displayName +
              "”.",
          )
      }
    } catch (e) {
      report(failure(e))
      void teamList.refetch()
    }
  }
  const warning = !teamList.isSuccess
    ? "Refresh teams to check the latest settings."
    : changed
      ? "This team changed while you were editing. Cancel this draft and reopen the current team."
      : duplicate
        ? slugTaken
        : ""
  const receiver = () => {
    if (!save.pagingWebhook)
      return "New pages are recorded without sending an external notification."
    const host = new URL(save.pagingWebhook).host
    return (
      "Future notifications, including updates to open incidents, will go to " +
      host +
      "."
    )
  }
  return (
    <>
      <LiveStatusRegion message={status} />
      <CommandForm
        pending={busy}
        onChange={() => {
          draft.edit()
          announce("")
        }}
        onSubmit={(event) => {
          event.preventDefault()
          if (
            canReview &&
            !busy &&
            !errors.webhook &&
            !errors.reference &&
            !teamSlugError(rawSlug) &&
            save.displayName
          )
            preview("save")
        }}
      >
        <ValidatedField
          label="Team name"
          value={name}
          onChange={setName}
          announce={announce}
        />
        {original ? (
          <p {...stylex.props(layout.muted)}>
            Routing slug · <strong>{slug}</strong> · v
            {original.version.toString()}
          </p>
        ) : (
          <ValidatedField
            label="Routing slug"
            hint="Use this permanent key in ticket routes. Uppercase letters become lowercase."
            placeholder="payments-ops"
            value={rawSlug}
            onChange={setSlug}
            problem={retry ? undefined : slugIssue}
            announce={announce}
          />
        )}
        <fieldset
          {...stylex.props(layout.section, ui.formStack, layout.divided)}
        >
          <legend {...stylex.props(layout.legend)}>Paging destination</legend>
          <ValidatedField
            label="Webhook URL"
            optional
            kind="url"
            value={webhook}
            onChange={setWebhook}
            announce={announce}
            problem={errors.webhook}
            hint="Use a public HTTPS address. Leave blank to record pages without sending them."
            placeholder="https://pager.example.com/receive"
          />
          <ValidatedField
            label="Signing reference"
            optional
            value={reference}
            onChange={setReference}
            announce={announce}
            problem={errors.reference}
            hint="Enter an OpenBao reference only. Leave blank to use the team’s derived signing key."
            placeholder={`openbao://tenants/${tenant}/pager`}
          />
        </fieldset>
        {warning && !duplicate && !retry && (
          <InlineAlert tone="warning" message={warning} />
        )}
        <div {...stylex.props(ui.actions)}>
          <Button
            type="submit"
            variant="primary"
            disabled={!canReview || (!!original && !draft.dirty)}
          >
            {retry
              ? "Review retry"
              : original
                ? "Review changes"
                : "Review team"}
          </Button>
          <Button onClick={() => close()}>Cancel</Button>
          {original && !draft.dirty && (
            <Button onClick={() => preview("remove")} disabled={blocked}>
              Remove team
            </Button>
          )}
        </div>
      </CommandForm>
      {decision && (
        <CommandReview
          title={title + "?"}
          action={retry ? "Retry" : title}
          danger={removing}
          busy={busy}
          blocked={blocked}
          onClose={() => review(null)}
          onConfirm={() => void confirm()}
        >
          <strong>{data.tenantName}</strong>
          <p {...stylex.props(layout.value)}>
            <bdi>{save.displayName}</bdi> · {slug}
          </p>
          {original && (
            <p {...stylex.props(layout.muted)}>
              Team ID · {original.id} · v{original.version.toString()}
            </p>
          )}
          {removing ? (
            <p {...stylex.props(layout.value)}>
              Members lose this team. Its tickets become unassigned. Check any
              routes that use this slug. A rotation, policy or incident history
              can prevent removal.
            </p>
          ) : (
            <>
              <p {...stylex.props(layout.value)}>{receiver()}</p>
              {!!webhook.trim() && (
                <p {...stylex.props(layout.muted)}>
                  {reference.trim()
                    ? "Uses the specified OpenBao signing reference."
                    : "Uses the team’s derived signing key."}
                </p>
              )}
              {original?.pagingWebhook &&
                original.pagingWebhook !== save.pagingWebhook && (
                  <p {...stylex.props(layout.warning)}>
                    This replaces the destination at{" "}
                    {original.pagingWebhookHost}. Notifications queued for the
                    old URL may fail.
                  </p>
                )}
            </>
          )}
          {!busy && checking ? (
            <p role="status" {...stylex.props(ui.meta)}>
              {teamList.fetchStatus === "paused"
                ? "Waiting for a connection to check team settings."
                : "Checking current team settings…"}
            </p>
          ) : !busy && warning && !retry ? (
            <InlineAlert tone="warning" message={warning} />
          ) : (
            error && <InlineAlert tone="error" message={error} />
          )}
        </CommandReview>
      )}
    </>
  )
}
