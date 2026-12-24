export function targetUri(raw: string) {
  return (
    /^sid:[^:|\s]+:[^:|\s][^|\s]*$/.test(raw) ||
    (!raw.startsWith("sid:") && /^[a-zA-Z][a-zA-Z0-9+.-]*:[^|\s]+$/.test(raw))
  )
}
