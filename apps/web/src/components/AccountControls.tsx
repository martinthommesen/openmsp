import { Button, StatusBadge, type ColorSchemePreference } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import React, { useId, useState } from "react"

import { useShellContext } from "../router"
import { PERSONA_PRESETS } from "../runtime/openmsp_data"
import { ui } from "./workspace.styles"

export function AccountControls() {
  const { persona, devAuthEnabled, switchPersona, signOut, scheme, setScheme } =
    useShellContext()
  const personaId = useId()
  const themeId = useId()
  const [signingOut, setSigningOut] = useState(false)

  async function handleSignOut() {
    setSigningOut(true)
    try {
      await signOut()
    } finally {
      setSigningOut(false)
    }
  }

  return (
    <>
      {devAuthEnabled ? (
        <div {...stylex.props(ui.control)}>
          <label htmlFor={personaId} {...stylex.props(ui.controlLabel)}>
            Persona
          </label>
          <select
            id={personaId}
            value={persona.actorId}
            onChange={(e) => {
              const next = PERSONA_PRESETS.find(
                (p) => p.actorId === e.target.value,
              )
              if (next) void switchPersona(next)
            }}
            {...stylex.props(ui.field)}
          >
            {PERSONA_PRESETS.map((p) => (
              <option key={p.actorId} value={p.actorId}>
                {p.displayName}
              </option>
            ))}
          </select>
        </div>
      ) : (
        <div {...stylex.props(ui.actions)}>
          <StatusBadge tone="neutral">{persona.displayName}</StatusBadge>
          <Button
            compact
            disabled={signingOut}
            onClick={() => void handleSignOut()}
          >
            {signingOut ? "Signing out…" : "Sign out"}
          </Button>
        </div>
      )}
      <div {...stylex.props(ui.control)}>
        <label htmlFor={themeId} {...stylex.props(ui.controlLabel)}>
          Theme
        </label>
        <select
          id={themeId}
          value={scheme}
          onChange={(e) => setScheme(e.target.value as ColorSchemePreference)}
          {...stylex.props(ui.field)}
        >
          <option value="system">System</option>
          <option value="light">Light</option>
          <option value="dark">Dark</option>
        </select>
      </div>
    </>
  )
}
