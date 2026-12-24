import { useEffect, useReducer } from "react"

// One timer per view. Recheck long waits after the browser's maximum timer
// delay, and check again on focus after the device has slept.
export function useDeadlineClock(deadlines: readonly number[]) {
  const [, tick] = useReducer((n) => n + 1, 0)
  const now = Date.now()
  const next = deadlines.reduce(
    (earliest, time) => (time > now ? Math.min(earliest, time) : earliest),
    Infinity,
  )
  useEffect(() => {
    if (!Number.isFinite(next)) return
    let timer: number
    function check() {
      window.clearTimeout(timer)
      const remaining = next - Date.now()
      if (remaining <= 0) tick()
      else timer = window.setTimeout(check, Math.min(remaining, 2_147_483_647))
    }
    check()
    window.addEventListener("focus", check)
    return () => {
      window.clearTimeout(timer)
      window.removeEventListener("focus", check)
    }
  }, [next])
  return now
}
