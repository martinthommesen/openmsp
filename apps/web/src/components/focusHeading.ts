// Bring the destination into view and move keyboard navigation with it.
export function focusHeading(id: string) {
  const target = document.getElementById(id)
  target?.focus({ preventScroll: true })
  target?.scrollIntoView({ block: "center" })
}
