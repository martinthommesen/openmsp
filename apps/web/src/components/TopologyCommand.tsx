import { Code } from "@connectrpc/connect"
import {
  RpcCallError,
  AssertionKind,
  FreshnessPolicy,
  SidEntityLayer,
  type EntityAlias,
} from "@openmsp/rpc-contracts"
import { Button, InlineAlert, ModalDialog } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import React, { useState } from "react"

import { runWithResilientRpc } from "../runtime/openmsp_data"
import { isTargetUri } from "../runtime/topology"
import { useCommandAttempts } from "../runtime/useCommandAttempts"
import { ui } from "./workspace.styles"

export type TopologyEdit =
  | { kind: "attest" }
  | { kind: "create"; canonical: string }
  | { kind: "edit" | "delete"; alias: EntityAlias }
const titles = {
  attest: "Attest resource",
  create: "Add alias",
  edit: "Edit alias",
  delete: "Delete alias",
}

export function TopologyCommand({
  edit,
  tenantId,
  tenantName,
  onClose,
  saved,
  conflict,
}: {
  readonly edit: TopologyEdit
  readonly tenantId: string
  readonly tenantName: string
  readonly onClose: () => void
  readonly conflict: () => void
  readonly saved: (message: string) => void
}) {
  const original = "alias" in edit ? edit.alias : undefined
  const [alias, setAlias] = useState(original?.aliasUri ?? "")
  const [uri, setUri] = useState(
    original?.canonicalSidUri ?? (edit.kind === "create" ? edit.canonical : ""),
  )
  const [source, setSource] = useState(original?.sourceConnector ?? "")
  const [displayName, setDisplayName] = useState("")
  const [subtype, setSubtype] = useState("")
  const [error, setError] = useState("")
  const [stale, setStale] = useState(false)
  const command = useCommandAttempts(tenantId)
  const pending = command.pending(edit.kind)
  const isAttest = edit.kind === "attest"
  const isDelete = edit.kind === "delete"
  const title = titles[edit.kind]
  const sid = uri.trim()
  const aliasUri = alias.trim()

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (pending || stale) return
    setError("")
    if (!isDelete) {
      if (!isAttest && !isTargetUri(aliasUri))
        return setError("Enter the full external URI, including its scheme.")
      if (
        !isTargetUri(sid) ||
        !sid.startsWith(isAttest ? "sid:resource:" : "sid:")
      )
        return setError(
          isAttest
            ? "Enter a resource URI starting with sid:resource: and its identifier."
            : "Enter a complete canonical URI starting with sid: and its layer.",
        )
      if (isAttest && (!displayName.trim() || !subtype.trim()))
        return setError("Enter a display name and subtype.")
      if (aliasUri === sid) return setError("An alias cannot point to itself.")
    }
    try {
      if (edit.kind === "delete") {
        const result = await command.run(
          edit.kind,
          { tenantId, aliasUri, expectedRevision: edit.alias.revision },
          (body, signal) =>
            runWithResilientRpc(
              "TopologyService.DeleteEntityAlias",
              (c, s) => c.topology.deleteEntityAlias(body, { signal: s }),
              signal,
            ),
        )
        if (result) saved(`Deleted alias ${aliasUri}.`)
      } else if (edit.kind === "attest") {
        const result = await command.run(
          edit.kind,
          {
            tenantId,
            assertions: [
              {
                assertionKind: AssertionKind.NODE_UPSERT,
                subjectLayer: SidEntityLayer.RESOURCE,
                subjectUri: sid,
                subjectSubtype: subtype.trim(),
                attributesJson: JSON.stringify({
                  display_name: displayName.trim(),
                }),
                freshnessPolicy: FreshnessPolicy.HUMAN_ATTESTED,
                ttlSeconds: 90 * 24 * 60 * 60,
                confidence: 1,
              },
            ],
          },
          (body, signal) =>
            runWithResilientRpc(
              "TopologyService.IngestAssertions",
              (c, s) => c.topology.ingestAssertions(body, { signal: s }),
              signal,
            ),
        )
        if (!result) return
        if (result.acceptedCount !== 1)
          return setError(
            "The server did not confirm the attestation. Check the inventory and retry.",
          )
        saved(
          `Attested ${displayName.trim()}. Graph updates may take a moment.`,
        )
      } else {
        const result = await command.run(
          edit.kind,
          {
            tenantId,
            aliases: [
              {
                aliasUri,
                canonicalSidUri: sid,
                sourceConnector: source.trim() || "manual",
                revision: original?.revision ?? "",
              },
            ],
          },
          (body, signal) =>
            runWithResilientRpc(
              "TopologyService.UpsertEntityAliases",
              (c, s) => c.topology.upsertEntityAliases(body, { signal: s }),
              signal,
            ),
        )
        if (!result) return
        if (result.upsertedCount !== 1)
          return setError(
            "The server did not confirm the mapping. Check the aliases and retry.",
          )
        saved(`Mapped ${aliasUri} to ${sid}.`)
      }
    } catch (err) {
      if (
        err instanceof RpcCallError &&
        err.code === Code.Aborted &&
        !isAttest
      ) {
        conflict()
        setStale(!!original)
        return setError(
          "This mapping changed. Copy any edits you want to keep, then close the dialog and check the refreshed alias list.",
        )
      }
      setError(
        err instanceof Error
          ? err.message
          : "The change could not be confirmed. Retry the unchanged form.",
      )
    }
  }

  return (
    <ModalDialog
      open
      title={title}
      onClose={() => {
        if (!pending) onClose()
      }}
      allowBackdropDismiss={false}
    >
      <form onSubmit={submit} {...stylex.props(ui.formStack)}>
        <div {...stylex.props(ui.meta)}>
          Tenant <strong>{tenantName}</strong>
        </div>
        {isDelete ? (
          <>
            <p {...stylex.props(ui.meta)}>
              New lookups for <code {...stylex.props(ui.mono)}>{aliasUri}</code>{" "}
              will stop resolving to{" "}
              <code {...stylex.props(ui.mono)}>{sid}</code>. The inventory node
              will remain.
            </p>
          </>
        ) : (
          <>
            {isAttest ? (
              <p {...stylex.props(ui.meta)}>
                Confirm this resource for 90 days. Your attestation can override
                discovered attributes for the same URI.
              </p>
            ) : (
              <label {...stylex.props(ui.label)}>
                External URI
                <input
                  required
                  readOnly={!!original}
                  disabled={pending}
                  value={alias}
                  onChange={(e) => setAlias(e.target.value)}
                  spellCheck={false}
                  {...stylex.props(ui.field)}
                />
              </label>
            )}
            <label {...stylex.props(ui.label)}>
              {isAttest ? "Resource SID URI" : "Canonical SID URI"}
              <input
                required
                disabled={pending}
                value={uri}
                onChange={(e) => setUri(e.target.value)}
                spellCheck={false}
                {...stylex.props(ui.field)}
              />
            </label>
            {isAttest ? (
              <>
                <label {...stylex.props(ui.label)}>
                  Display name
                  <input
                    required
                    disabled={pending}
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    {...stylex.props(ui.field)}
                  />
                </label>
                <label {...stylex.props(ui.label)}>
                  Subtype
                  <input
                    required
                    disabled={pending}
                    value={subtype}
                    onChange={(e) => setSubtype(e.target.value)}
                    {...stylex.props(ui.field)}
                  />
                </label>
              </>
            ) : (
              <label {...stylex.props(ui.label)}>
                Source connector (optional)
                <input
                  disabled={pending}
                  value={source}
                  onChange={(e) => setSource(e.target.value)}
                  placeholder="manual"
                  {...stylex.props(ui.field)}
                />
              </label>
            )}
            {original && original.canonicalSidUri !== sid && (
              <p {...stylex.props(ui.meta)}>
                Current destination{" "}
                <code {...stylex.props(ui.mono)}>
                  {original.canonicalSidUri}
                </code>
              </p>
            )}
          </>
        )}
        {error && <InlineAlert tone="error" message={error} />}
        <div {...stylex.props(ui.actions)}>
          <Button disabled={pending} onClick={onClose}>
            Cancel
          </Button>
          <Button
            disabled={pending || stale}
            variant={isDelete ? "danger" : "primary"}
            type="submit"
          >
            {pending ? "Saving…" : edit.kind === "edit" ? "Save alias" : title}
          </Button>
        </div>
      </form>
    </ModalDialog>
  )
}
