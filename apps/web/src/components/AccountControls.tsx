import { Button, StatusBadge, type ColorSchemePreference } from "@openmsp/ui"
import * as stylex from "@stylexjs/stylex"
import React, { useId, useState } from "react"

import { useShellContext } from "../router"
import {
  beginOidcPkceAuthorizeFlow,
  PERSONA_PRESETS,
} from "../runtime/openmsp_data"
import { ui } from "./workspace.styles"

export function AccountControls(props: {
  readonly onError: (message: string) => void
}) {
  const {
    persona,
    devAuthEnabled,
    sessionVault,
    switchPersona,
    signOut,
    scheme,
    setScheme,
  } = useShellContext()
  const personaId = useId()
  const themeId = useId()
  const [signingIn, setSigningIn] = useState(false)

  async function signIn() {
    setSigningIn(true)
    try {
      const { origin, pathname, search } = window.location
      const flow = await beginOidcPkceAuthorizeFlow({
        redirectUri: origin + "/auth/callback",
        returnToPath: pathname + search,
      })
      window.location.assign(flow.authorizationUrl)
    } catch (err) {
      setSigningIn(false)
      props.onError(
        err instanceof Error
          ? err.message
          : "Could not start sign-in. Try again.",
      )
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
      ) : sessionVault?.oidcAuthenticated ? (
        <div {...stylex.props(ui.actions)}>
          <StatusBadge tone="neutral">{persona.displayName}</StatusBadge>
          <Button compact onClick={() => void signOut()}>
            Sign Out
          </Button>
        </div>
      ) : (
        <Button
          compact
          variant="primary"
          onClick={() => void signIn()}
          disabled={signingIn}
        >
          {signingIn ? "Signing in…" : "Sign in with OIDC"}
        </Button>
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
