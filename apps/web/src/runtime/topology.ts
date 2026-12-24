import type { ActivePersona } from "./openmsp_data"

export function topologyScope(persona: ActivePersona, tenantId: string) {
  return ["topology", persona.actorId, persona.role, tenantId] as const
}

export function isTargetUri(raw: string) {
  return (
    /^sid:[^:|\s]+:[^:|\s][^|\s]*$/.test(raw) ||
    (!raw.startsWith("sid:") && /^[a-zA-Z][a-zA-Z0-9+.-]*:[^|\s]+$/.test(raw))
  )
}
