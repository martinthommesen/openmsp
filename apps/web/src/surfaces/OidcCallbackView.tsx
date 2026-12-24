import { Button, InlineAlert, ProgressBar, StatusBadge } from "@openmsp/ui"
import { tokens } from "@openmsp/ui/tokens.stylex"
import * as stylex from "@stylexjs/stylex"
import { Link, useNavigate } from "@tanstack/react-router"
import React, { useEffect, useRef, useState } from "react"

import { ui } from "../components/workspace.styles"
import { defaultHomeRouteForRole, useShellContext } from "../router"
import {
  applyOidcCallbackSession,
  completeOidcPkceCallback,
  isComplianceAuditorRole,
  isPortalOnlyRole,
  sanitizeInternalReturnPath,
} from "../runtime/openmsp_data"

const styles = stylex.create({
  page: {
    minHeight: "100dvh",
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    padding: "1.5rem",
    backgroundColor: tokens.bgCanvas,
  },
  header: {
    display: "flex",
    alignItems: "center",
    justifyContent: "space-between",
    gap: "0.5rem",
  },
  title: {
    margin: 0,
    fontSize: "1rem",
    fontWeight: 700,
  },
  navLink: {
    display: "inline-flex",
    alignItems: "center",
    minHeight: "2rem",
    paddingInline: "0.75rem",
    borderRadius: tokens.radiusSm,
    borderWidth: "1px",
    borderStyle: "solid",
    borderColor: tokens.borderDefault,
    color: tokens.textPrimary,
    textDecoration: "none",
    fontSize: "0.78125rem",
    fontWeight: 550,
  },
})

export function OidcCallbackView(props: {
  readonly code?: string
  readonly state?: string
  readonly error?: string
  readonly errorDescription?: string
}) {
  const navigate = useNavigate()
  const { notifyOidcSessionReady } = useShellContext()
  const startedRef = useRef(false)
  const [errorMessage, setErrorMessage] = useState<string | null>(
    props.error
      ? `${props.error}${props.errorDescription ? `: ${props.errorDescription}` : ""}`
      : null,
  )

  useEffect(() => {
    if (startedRef.current || props.error) {
      return
    }
    if (!props.code || !props.state) {
      setErrorMessage(
        "Missing authorization code or PKCE state parameter in OIDC callback URL.",
      )
      return
    }
    startedRef.current = true
    void (async () => {
      try {
        const { session, returnToPath } = await completeOidcPkceCallback({
          code: props.code!,
          state: props.state!,
        })
        const persona = await applyOidcCallbackSession(session)
        notifyOidcSessionReady(persona)
        const fallbackRoute = defaultHomeRouteForRole(persona.role)
        let targetHref = sanitizeInternalReturnPath(returnToPath, fallbackRoute)
        if (
          isPortalOnlyRole(persona.role) &&
          !targetHref.startsWith("/portal")
        ) {
          targetHref = "/portal"
        } else if (
          isComplianceAuditorRole(persona.role) &&
          !targetHref.startsWith("/governance-audit")
        ) {
          targetHref = "/governance-audit"
        }
        await navigate({ to: targetHref, replace: true })
      } catch (err) {
        setErrorMessage(
          err instanceof Error
            ? err.message
            : "OIDC PKCE code exchange failed.",
        )
      }
    })()
  }, [props.code, props.state, props.error, navigate, notifyOidcSessionReady])

  return (
    <main {...stylex.props(styles.page)}>
      <section {...stylex.props(ui.panel)}>
        <div {...stylex.props(styles.header)}>
          <h1 {...stylex.props(styles.title)}>OIDC Session Handshake</h1>
          <StatusBadge tone={errorMessage ? "critical" : "accent"}>
            {errorMessage ? "Handshake Failed" : "PKCE S256 RAM Vault"}
          </StatusBadge>
        </div>

        {errorMessage ? (
          <>
            <InlineAlert tone="error" message={errorMessage} />
            <div {...stylex.props(ui.actions)}>
              <Link to="/triage" {...stylex.props(styles.navLink)}>
                Return to Sign In
              </Link>
              <Button
                variant="primary"
                onClick={() => window.location.assign("/triage")}
              >
                Reload Session
              </Button>
            </div>
          </>
        ) : (
          <ProgressBar
            label="Exchanging single-use PKCE code into volatile JS RAM"
            indeterminate
          />
        )}
      </section>
    </main>
  )
}
