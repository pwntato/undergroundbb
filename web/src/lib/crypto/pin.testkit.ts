// Fixtures for tests that build a PinRecord by hand: the base64 keySetDigest
// of a list of base64 signing keys (#404). Test-only; nothing in the app
// imports this.

import { base64ToBytes, bytesToBase64 } from './base64.js'
import { keySetDigest } from './pin.js'

export function pinDigestB64(keysB64: readonly string[]): string {
  return bytesToBase64(keySetDigest(keysB64.map((k) => base64ToBytes(k))))
}
