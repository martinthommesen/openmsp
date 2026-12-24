import { Button, InlineAlert, ProgressBar } from "@openmsp/ui"
import { useNavigate } from "@tanstack/react-router"
import React, { useEffect, useRef, useState } from "react"

import { SessionPage } from "../components/SessionPage"
import { defaultHomeRouteForRole } from "../router"
import {
  applyOidcCallbackSession,
  completeOidcPkceCallback,
  getSessionState,
  isComplianceAuditorRole,
  isPortalOnlyRole,
  sanitizeInternalReturnPath,
} from "../runtime/openmsp_data"

export function OidcCallbackView(props: {
  readonly code?: string
  readonly state?: string
  readonly error?: string
}) {
  const navigate = useNavigate()
  const startedRef = useRef(false)
  const [errorMessage, setErrorMessage] = useState<string | null>(
    props.error
      ? "Your organization did not approve this sign-in. Try again or contact your administrator."
      : null,
  )

  useEffect(() => {
    if (startedRef.current || props.error) {
      return
    }
    if (!props.code || !props.state) {
      setErrorMessage(
        "This sign-in link is incomplete. Start again from OpenMSP.",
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
        const fallbackRoute = defaultHomeRouteForRole(persona.role)
        let targetHref = sanitizeInternalReturnPath(returnToPath, fallbackRoute)
        const pathname = new URL(targetHref, window.location.origin).pathname
        if (isPortalOnlyRole(persona.role) && pathname !== "/portal") {
          targetHref = "/portal"
        } else if (
          isComplianceAuditorRole(persona.role) &&
          pathname !== "/governance-audit"
        ) {
          targetHref = "/governance-audit"
        }
        await navigate({ href: targetHref, replace: true })
      } catch (err) {
        const { status } = getSessionState()
        if (
          status === "ERROR" ||
          status === "SIGNED_OUT" ||
          status === "EXPIRED"
        ) {
          await navigate({ to: "/triage", replace: true })
          return
        }
        setErrorMessage(
          err instanceof Error
            ? err.message
            : "Could not verify your account. Try signing in again.",
        )
      }
    })()
  }, [props.code, props.state, props.error, navigate])

  if (errorMessage) {
    return (
      <SessionPage title="Sign-in failed">
        <InlineAlert tone="error" message={errorMessage} />
        <Button
          variant="primary"
          onClick={() => void navigate({ to: "/triage", replace: true })}
        >
          Return to OpenMSP
        </Button>
      </SessionPage>
    )
  }
  return (
    <SessionPage title="Signing in to OpenMSP">
      <ProgressBar
        label="Verifying your account and opening your workspace"
        indeterminate
      />
    </SessionPage>
  )
}
