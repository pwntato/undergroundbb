// Signed key pins -- issue #63, docs/DESIGN.md "Key pinning and verification".
//
// A pin is the pinning user's own signed record of the key set they saw for
// another user: that user's current X-Wing wrapping key and every composite
// signing key they have held (current and superseded), as a SET, signed as its
// keySetDigest so a pin is one size however often that user rotates (#404).
// PIN# rows live on the server, so the signature is the only thing that makes them
// trustworthy: a pin that does not verify is not a pin.
//
// evaluatePin is pure and never throws on malformed input. It answers one
// question: does the key set the server serves for a user match what I signed
// earlier?
//
//   - first-sight: no pin. The caller may pin what it sees (trust on first
//     use), with the usual limit that a lie on the very first sighting is
//     undetectable here; fingerprint verification is the control for that.
//   - match: a valid pin exists and the served set equals it exactly.
//   - mismatch: a valid pin exists and the served set differs. HARD BLOCK.
//     This deliberately includes a set that only ADDS a key: a server that
//     invents a "superseded" key for someone would look exactly like that, so
//     an extension is not accepted on the pin alone. Accepting a legitimate
//     rotation needs a signed continuity link from the old key (#62).
//   - bad-signature: the pin does not verify under the caller's own key, or is
//     not a well-formed pin for this user pair. Treated as tampering; NEVER as
//     first-sight, or the server could reset any pin by corrupting it. The
//     recorded signer (pinnerSigningPublicKey) is a server-served field, so it
//     counts only if it is the caller's current key, or a superseded key that
//     the caller's verified key history lists this very row under, signed on a
//     day inside that key's interval (lib/crypto/own-history, #62).
//
// Absence is indistinguishable from first contact: the server can delete a pin
// and this returns first-sight. DESIGN.md states that limit; it is not closed
// here.

import { sha256 } from '@noble/hashes/sha2.js'
import { base64ToBytes } from './base64.js'
import { COMPOSITE_PUBLIC_KEY_SIZE } from './composite.js'
import { SigningContext } from './signing-context.js'
import { compositeVerify } from './composite.js'
import { lengthPrefixedConcat } from './payload.js'
import { ownSignerAccepted, type OwnKeyHistory } from './own-history.js'

const encoder = new TextEncoder()

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length)
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i]! - b[i]!
  }
  return a.length - b.length
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}

export const KEY_SET_DIGEST_SIZE = 32

/**
 * The digest a pin signs in place of a user's signing keys: SHA-256 over the
 * key count (decimal) and the keys sorted bytewise, length-prefixed. Must match
 * internal/crypto/pin.go's KeySetDigest byte-for-byte (pinned by the shared
 * vectors). The keys are a set: order does not matter, and a repeated key is
 * dropped before counting, so callers need not dedupe.
 */
export function keySetDigest(signingKeys: readonly Uint8Array[]): Uint8Array {
  const set = [...signingKeys]
    .sort(compareBytes)
    .filter((k, i, all) => i === 0 || compareBytes(all[i - 1]!, k) !== 0)
  return sha256(lengthPrefixedConcat([encoder.encode(String(set.length)), ...set]))
}

/**
 * Builds the canonical byte string a PIN# signature covers. Must match
 * internal/crypto/pin.go's PinPayload byte-for-byte (pinned by the shared
 * vectors). keySetDigest is keySetDigest() of the pinned user's signing keys.
 * utcDay is the UTC day signed (YYYY-MM-DD) and pinnedKeyEpoch the pinned
 * user's KeyEpoch the pinner saw (#62). Sign under SigningContext.Pin (v3).
 * Never change this once a real pin exists.
 */
export function pinPayload(
  pinnerUUID: string,
  pinnedUUID: string,
  pinnerSigningPublicKey: Uint8Array,
  wrappingPublicKey: Uint8Array,
  keySetDigest: Uint8Array,
  pinnedKeyEpoch: number,
  utcDay: string,
): Uint8Array {
  return lengthPrefixedConcat([
    encoder.encode(pinnerUUID),
    encoder.encode(pinnedUUID),
    pinnerSigningPublicKey,
    wrappingPublicKey,
    encoder.encode(utcDay),
    encoder.encode(String(pinnedKeyEpoch)),
    keySetDigest,
  ])
}

/** A pin as served by GET /api/pins (all bytes base64). */
export interface PinRecord {
  readonly pinnedUserId: string
  /** keySetDigest of the pinned user's signing keys as the pinner saw them. */
  readonly signingKeySetDigest: string
  readonly wrappingPublicKey: string
  readonly pinnerSigningPublicKey: string
  readonly signature: string
  /** The pinned user's KeyEpoch the pinner saw, and the UTC day signed (YYYY-MM-DD). Both signed. */
  readonly keyEpoch: number
  readonly signedDay: string
}

/** A user's keys as served by GET /api/users/{id}. */
export interface ServedUserKeys {
  readonly signingPublicKey: string
  readonly supersededSigningKeys: readonly { readonly publicKey: string }[]
  readonly wrappingPublicKey: string
  /** The user's KeyEpoch (#62): 0 if they never rotated. */
  readonly keyEpoch: number
}

export type PinVerdict = 'first-sight' | 'match' | 'mismatch' | 'rollback' | 'bad-signature'

/** A well-formed UTC day, YYYY-MM-DD, that is a real calendar date. */
export function isUtcDay(s: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false
  const ms = Date.parse(`${s}T00:00:00Z`)
  return !Number.isNaN(ms) && new Date(ms).toISOString().slice(0, 10) === s
}

function decode(b64: string): Uint8Array | null {
  try {
    return base64ToBytes(b64)
  } catch {
    return null
  }
}

/**
 * Decodes and dedupes a key list; null if any entry is undecodable or not a
 * composite signing key (the size PUT /api/pins accepts).
 */
function keySet(keys: readonly string[]): Uint8Array[] | null {
  const out: Uint8Array[] = []
  for (const k of keys) {
    const b = decode(k)
    if (!b || b.length !== COMPOSITE_PUBLIC_KEY_SIZE) return null
    if (!out.some((o) => bytesEqual(o, b))) out.push(b)
  }
  return out
}

/**
 * The signing keys a served projection claims, current plus superseded, as a
 * deduped set of decoded keys: exactly what a pin of this user signs and what
 * PUT /api/pins accepts. Null if any key is malformed.
 */
export function servedSigningKeySet(served: ServedUserKeys): Uint8Array[] | null {
  return keySet([served.signingPublicKey, ...served.supersededSigningKeys.map((k) => k.publicKey)])
}

export interface EvaluatePinInput {
  /** The caller's own user id and CURRENT signing public key. */
  readonly pinnerUserId: string
  readonly pinnerSigningPublicKey: Uint8Array
  /**
   * The caller's verified key history (lib/crypto/own-history). Without it only
   * a pin signed under the current key counts; with it, a pin signed under a
   * superseded key counts when its day, interval and roster entry check out.
   */
  readonly pinnerHistory?: OwnKeyHistory | undefined
  readonly pinnedUserId: string
  /** The caller's stored pin for pinnedUserId, if the server returned one. */
  readonly pin: PinRecord | undefined
  readonly served: ServedUserKeys
}

export function evaluatePin(input: EvaluatePinInput): PinVerdict {
  const { pinnerUserId, pinnerSigningPublicKey, pinnedUserId, pin, served } = input
  if (!pin) return 'first-sight'
  if (pin.pinnedUserId !== pinnedUserId) return 'bad-signature'

  const signer = decode(pin.pinnerSigningPublicKey)
  const wrapping = decode(pin.wrappingPublicKey)
  const signature = decode(pin.signature)
  const pinnedDigest = decode(pin.signingKeySetDigest)
  if (!signer || !wrapping || !signature || pinnedDigest?.length !== KEY_SET_DIGEST_SIZE) {
    return 'bad-signature'
  }
  if (!Number.isSafeInteger(pin.keyEpoch) || pin.keyEpoch < 0 || !isUtcDay(pin.signedDay)) {
    return 'bad-signature'
  }
  // The recorded signer is untrusted input: only the caller's own current key,
  // or a superseded one their verified history lists this very row under, may
  // verify a pin, whatever the row claims.
  if (!bytesEqual(signer, pinnerSigningPublicKey)) {
    const listed =
      input.pinnerHistory !== undefined &&
      bytesEqual(input.pinnerHistory.current, pinnerSigningPublicKey) &&
      ownSignerAccepted(
        input.pinnerHistory,
        signer,
        pin.signedDay,
        `PIN#${pinnedUserId}`,
        signature,
      )
    if (!listed) return 'bad-signature'
  }

  const payload = pinPayload(
    pinnerUserId,
    pinnedUserId,
    signer,
    wrapping,
    pinnedDigest,
    pin.keyEpoch,
    pin.signedDay,
  )
  if (!compositeVerify(signer, SigningContext.Pin, payload, signature)) return 'bad-signature'

  // The server is serving keys older than ones this account already saw. No
  // legitimate flow produces that, and accepting it would re-pin the older
  // keys, so it is its own hard-block rather than a plain change.
  if (served.keyEpoch < pin.keyEpoch) return 'rollback'

  const servedKeys = servedSigningKeySet(served)
  const servedWrapping = decode(served.wrappingPublicKey)
  if (!servedKeys || !servedWrapping) return 'mismatch'
  if (
    served.keyEpoch !== pin.keyEpoch ||
    !bytesEqual(pinnedDigest, keySetDigest(servedKeys)) ||
    !bytesEqual(wrapping, servedWrapping)
  ) {
    return 'mismatch'
  }
  return 'match'
}
