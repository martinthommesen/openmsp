import { timestampDate, type Timestamp } from "@bufbuild/protobuf/wkt"
import { eventTime } from "../runtime/time"

export function EventTime({ at }: { at: Timestamp }) {
  const date = timestampDate(at)
  return <time dateTime={date.toISOString()}>{eventTime.format(date)}</time>
}
