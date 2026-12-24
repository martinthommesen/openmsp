export const computeBytesSha256Hex = async (
  bytes: Uint8Array,
): Promise<string> => {
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    bytes as BufferSource,
  )
  const arr = new Uint8Array(digest)
  let hex = ""
  for (let i = 0; i < arr.byteLength; i++) {
    hex += arr[i]!.toString(16).padStart(2, "0")
  }
  return hex
}
