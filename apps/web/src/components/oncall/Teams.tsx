import type { Team } from "@openmsp/rpc-contracts"
import { Button } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import { useState } from "react"
import { ui } from "../workspace.styles"
import { Outcome, useEditor, type Draft } from "./Controls"
import { layout } from "./layout.stylex"
import { TeamSettings } from "./TeamSettings"
import type { OnCall } from "./useOnCall"

type Editor = { team?: Team }
const wide = "@container (inline-size >= 50rem)"
const styles = stylex.create({
  search: { maxInlineSize: "30rem" },
  row: {
    display: "grid",
    gridTemplateColumns: {
      default: "minmax(0,1fr) auto",
      [wide]:
        "minmax(0, 1.4fr) minmax(0, 1fr) minmax(16rem,1.1fr) 7.5rem",
    },
    alignItems: "center",
    columnGap: "1rem",
    rowGap: "0.375rem",
  },
  field: { gridColumn: { default: "1 / -1", [wide]: "auto" } },
  name: {
    gridColumn: {
      default: "1 / -1",
      "@container (inline-size >= 22rem)": "auto",
    },
  },
  action: {
    gridColumn: { default: "2", [wide]: "4" },
    gridRow: { default: "2", "@container (inline-size >= 22rem)": "1" },
    justifySelf: "end",
  },
  destination: { gridColumn: { default: "1", [wide]: "auto" } },
  caption: { display: { default: "inline", [wide]: "block" } },
})

export function Teams({ data, draft }: { data: OnCall; draft: Draft }) {
  const { teams, teamList, canManageTeams } = data
  const { editing, feedback, title, list, open, close } = useEditor<Editor>(
    data,
    draft,
  )
  const [filter, search] = useState("")
  const query = filter.trim().toLowerCase()
  const results = teams.filter((t) =>
    [t.displayName, t.slug, t.id, t.pagingWebhookHost].some((field) =>
      field.toLowerCase().includes(query),
    ),
  )
  const ready =
    !editing && teamList.isSuccess && teamList.fetchStatus === "idle"
  return (
    <div {...stylex.props(editing ? layout.editor : ui.formStack)}>
      <section {...stylex.props(ui.panel, ui.wrap)}>
        <div {...stylex.props(ui.panelHeader)}>
          <h2 ref={list} tabIndex={-1} {...stylex.props(ui.heading)}>
            Teams
          </h2>
          <div {...stylex.props(ui.actions)}>
            <Button
              onClick={() => void teamList.refetch()}
              disabled={teamList.fetchStatus !== "idle"}
            >
              {teamList.isFetching ? "Refreshing…" : "Refresh teams"}
            </Button>
            {canManageTeams && (
              <Button
                variant="primary"
                disabled={!ready}
                onClick={(event) => open({}, event.currentTarget)}
              >
                New team
              </Button>
            )}
          </div>
        </div>
        <Outcome value={feedback} />
        {teamList.isSuccess && !teams.length && (
          <p {...stylex.props(ui.description)}>
            {canManageTeams
              ? "Create a team to route tickets and start a rotation. You can add a pager later."
              : "No teams yet. Ask your tenant administrator to create one."}
          </p>
        )}
        {teams.length > 0 && (
          <>
            <label {...stylex.props(ui.label, styles.search)}>
              Find a team
              <input
                type="search"
                value={filter}
                placeholder="Name, slug, ID or host"
                onChange={(e) => search(e.currentTarget.value)}
                {...stylex.props(ui.field)}
              />
            </label>
            <div
              role="status"
              {...stylex.props(query ? layout.muted : layout.silent)}
            >
              {query &&
                (results.length
                  ? `${results.length} of ${teams.length} teams`
                  : "No teams match this search.")}
            </div>
            <ul aria-label="Tenant teams" {...stylex.props(layout.list)}>
              {results.map((t) => (
                <li key={t.id} {...stylex.props(layout.item, styles.row)}>
                  <div {...stylex.props(ui.wrap, styles.name)}>
                    <h3 {...stylex.props(layout.name)}>
                      <bdi>{t.displayName}</bdi>
                    </h3>
                    <p {...stylex.props(layout.muted)}>{t.slug}</p>
                  </div>
                  <div {...stylex.props(layout.muted, styles.destination)}>
                    {t.pagingWebhookHost ? (
                      <>
                        <span {...stylex.props(styles.caption)}>Webhook </span>
                        <span {...stylex.props(layout.strong)}>
                          {t.pagingWebhookHost}
                        </span>
                      </>
                    ) : (
                      "No webhook"
                    )}
                  </div>
                  <div {...stylex.props(layout.muted, styles.field)}>
                    <span {...stylex.props(styles.caption)}>Team ID </span>{" "}
                    <span {...stylex.props(ui.mono)}>{t.id}</span>
                  </div>
                  <div {...stylex.props(styles.action)}>
                    {canManageTeams &&
                      (t.scimManaged === false ? (
                        <Button
                          aria-label={`Edit ${t.displayName} (${t.slug})`}
                          onClick={(e) => open({ team: t }, e.currentTarget)}
                          disabled={!ready || t.version < 1n}
                        >
                          Edit
                        </Button>
                      ) : (
                        <span {...stylex.props(layout.muted)}>
                          {t.scimManaged
                            ? "Managed by SCIM"
                            : "Settings unavailable"}
                        </span>
                      ))}
                  </div>
                </li>
              ))}
            </ul>
          </>
        )}
      </section>
      {editing && canManageTeams && (
        <section {...stylex.props(ui.panel, ui.wrap)}>
          <h2
            tabIndex={-1}
            ref={title}
            {...stylex.props(ui.heading, layout.focus)}
          >
            {editing.team ? "Edit team" : "New team"}
          </h2>
          <TeamSettings
            data={data}
            draft={draft}
            original={editing.team}
            close={(message) => {
              if (message) search("")
              close(message)
            }}
          />
        </section>
      )}
    </div>
  )
}
