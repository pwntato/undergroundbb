// The plaintext wrapped under WrappedPrivateKeys / RecoveryWrappedPrivateKeys,
// matching internal/crypto/keybundle.go byte-for-byte (see
// testdata/vectors.json's "key_bundle" section).

import { COMPOSITE_SEED_SIZE } from './composite.js'
import { XWING_SEED_SIZE } from './xwing.js'

/**
 * The only encoding of a KeyBundle this build reads or writes. Version 1 (an
 * Ed25519 seed and an X25519 scalar) was removed with the post-quantum key
 * change (#402, #406): prod is wiped before this ships (#408), so no version
 * 1 blob is left to read. The version byte stays so a later change can add a
 * format without reinterpreting this one.
 */
export const KEY_BUNDLE_VERSION_2 = 2

/**
 * Thrown by decodeKeyBundle when the version byte is not one this build
 * knows how to parse, version 1 included. Kept apart from
 * MalformedKeyBundleError so a caller can tell "a blob from another format"
 * from "a corrupt blob".
 */
export class UnsupportedKeyBundleVersionError extends Error {
  constructor() {
    super('crypto: unsupported key bundle version')
    this.name = 'UnsupportedKeyBundleVersionError'
  }
}

/**
 * Thrown by decodeKeyBundle when a blob's length fields do not describe the
 * bytes actually present -- truncated, padded, or otherwise not a value
 * encodeKeyBundle could have produced.
 */
export class MalformedKeyBundleError extends Error {
  constructor() {
    super('crypto: malformed key bundle')
    this.name = 'MalformedKeyBundleError'
  }
}

/**
 * The plaintext a client wraps under the password- or recovery-code-derived
 * key at registration and unwraps at login, change-password or recovery. The
 * password copy and the recovery copy hold the same bundle, so a password
 * reset keeps every key. Two 32-byte seeds and nothing else:
 *
 * - signingSeed: the composite Ed25519 + ML-DSA-65 seed (composite.ts).
 * - wrappingSeed: the X-Wing seed (xwing.ts). Always fresh randomness at
 *   signup, never derived from another key.
 *
 * The public keys are left out: they are stored and served in plaintext
 * anyway, and each seed determines its public key.
 */
export interface KeyBundle {
  readonly signingSeed: Uint8Array
  readonly wrappingSeed: Uint8Array
}

/**
 * Serializes b as version 2: a 1-byte version tag followed by each field as a
 * 4-byte big-endian length prefix and its bytes, signingSeed first -- the
 * same length-prefixed convention signedPayload uses (see payload.ts).
 *
 * Once a real user's blob is encrypted under this encoding, what version 2
 * means must never change: the server never sees this plaintext, so nothing
 * could detect or repair a blob that silently decodes to the wrong keys. A
 * new layout gets a new version byte.
 *
 * Throws MalformedKeyBundleError if either seed is not exactly 32 bytes,
 * caught here rather than at the caller's next login, when nothing could
 * repair it.
 */
export function encodeKeyBundle(b: KeyBundle): Uint8Array {
  if (b.signingSeed.length !== COMPOSITE_SEED_SIZE || b.wrappingSeed.length !== XWING_SEED_SIZE) {
    throw new MalformedKeyBundleError()
  }

  const fields = [b.signingSeed, b.wrappingSeed]

  let size = 1
  for (const f of fields) size += 4 + f.length

  const out = new Uint8Array(size)
  out[0] = KEY_BUNDLE_VERSION_2
  let offset = 1
  for (const f of fields) {
    offset = appendLengthPrefixed(out, offset, f)
  }
  return out
}

/**
 * Reverses encodeKeyBundle, checking both seeds are exactly 32 bytes rather
 * than trusting the blob's own length prefixes. Any version byte other than
 * KEY_BUNDLE_VERSION_2 throws UnsupportedKeyBundleVersionError. The returned
 * fields are copies (Uint8Array.slice), as in Go.
 */
export function decodeKeyBundle(data: Uint8Array): KeyBundle {
  if (data.length < 1) {
    throw new MalformedKeyBundleError()
  }
  if (data[0] !== KEY_BUNDLE_VERSION_2) {
    throw new UnsupportedKeyBundleVersionError()
  }

  let offset = 1
  const [signingSeed, afterSigning] = readLengthPrefixed(data, offset)
  if (signingSeed.length !== COMPOSITE_SEED_SIZE) {
    throw new MalformedKeyBundleError()
  }
  offset = afterSigning

  const [wrappingSeed, afterWrapping] = readLengthPrefixed(data, offset)
  if (wrappingSeed.length !== XWING_SEED_SIZE) {
    throw new MalformedKeyBundleError()
  }
  offset = afterWrapping

  if (offset !== data.length) {
    throw new MalformedKeyBundleError()
  }

  return { signingSeed, wrappingSeed }
}

function appendLengthPrefixed(out: Uint8Array, offset: number, field: Uint8Array): number {
  const view = new DataView(out.buffer, out.byteOffset + offset, 4)
  view.setUint32(0, field.length, false)
  out.set(field, offset + 4)
  return offset + 4 + field.length
}

/** Reads one encodeKeyBundle-style length-prefixed field starting at offset. */
function readLengthPrefixed(data: Uint8Array, offset: number): [Uint8Array, number] {
  if (data.length < offset + 4) {
    throw new MalformedKeyBundleError()
  }
  const view = new DataView(data.buffer, data.byteOffset + offset, 4)
  const n = view.getUint32(0, false)
  const fieldStart = offset + 4
  const fieldEnd = fieldStart + n
  if (fieldEnd > data.length) {
    throw new MalformedKeyBundleError()
  }
  return [data.slice(fieldStart, fieldEnd), fieldEnd]
}
