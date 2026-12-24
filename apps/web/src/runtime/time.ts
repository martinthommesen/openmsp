import { timestampMs, type Timestamp } from "@bufbuild/protobuf/wkt"

export const protoTimestampToMs = (value?: Timestamp) =>
  value ? timestampMs(value) : null
