import { timestampMs, type Timestamp } from "@bufbuild/protobuf/wkt"

export const protoTimestampToMs = (value?: Timestamp) =>
  value ? timestampMs(value) : null

const durationUnit = (unit: string) =>
  new Intl.NumberFormat(undefined, {
    style: "unit",
    unit,
    unitDisplay: "narrow",
  })
const hours = durationUnit("hour")
const minutes = durationUnit("minute")
const seconds = durationUnit("second")

export function formatDuration(total: number) {
  return [
    total >= 3600 && hours.format(Math.floor(total / 3600)),
    total >= 60 && minutes.format(Math.floor(total / 60) % 60),
    seconds.format(total % 60),
  ]
    .filter(Boolean)
    .join("\u00a0")
}

const longMinutes = new Intl.NumberFormat(undefined, {
  style: "unit",
  unit: "minute",
  unitDisplay: "long",
})
const longSeconds = new Intl.NumberFormat(undefined, {
  style: "unit",
  unit: "second",
  unitDisplay: "long",
})
export const accessDuration = (seconds: number) =>
  seconds % 60 ? longSeconds.format(seconds) : longMinutes.format(seconds / 60)

export const eventTime = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "numeric",
  hour: "numeric",
  minute: "2-digit",
  second: "2-digit",
  timeZoneName: "short",
})
