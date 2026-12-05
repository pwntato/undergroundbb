// User fingerprints via native SHA-256 + BigInt, matching
// internal/crypto/fingerprint.go byte-for-byte (see testdata/vectors.json's
// "fingerprint" section).

import { sha256 } from '@noble/hashes/sha2.js'
import { COMPOSITE_PUBLIC_KEY_SIZE } from './composite.js'
import { XWING_PUBLIC_KEY_SIZE } from './xwing.js'

/**
 * Domain-separation prefix folded into every fingerprint, so a fingerprint
 * can never collide with a hash computed for any other purpose over the
 * same two public keys. Must match Go's fingerprintDomain exactly. v2 covers
 * the composite signing key and the X-Wing wrapping key (#406, #402); v1
 * covered the bare Ed25519 and X25519 keys.
 */
const FINGERPRINT_DOMAIN = 'underground-bb:fingerprint:v2'

/** Displayed length of a fingerprint: 60 decimal digits, per docs/DESIGN.md. */
const FINGERPRINT_DIGITS = 60

/**
 * Computes a user's fingerprint per docs/DESIGN.md: SHA-256 over a
 * domain-separation prefix followed by both of the user's current public
 * keys in a fixed order (composite Ed25519 + ML-DSA-65 signing key, then
 * X-Wing wrapping key), each in full, displayed as 60 decimal digits in
 * twelve groups of five. Covering only the classical halves would let an
 * operator swap a post-quantum half while a comparison still passed.
 *
 * Only current keys are covered — a superseded signing key from a prior
 * rotation is never included, so rotating does not change a fingerprint a
 * counterparty already verified.
 */
export function fingerprint(signingPub: Uint8Array, wrappingPub: Uint8Array): string {
  if (signingPub.length !== COMPOSITE_PUBLIC_KEY_SIZE) {
    throw new Error('crypto: invalid public key')
  }
  if (wrappingPub.length !== XWING_PUBLIC_KEY_SIZE) {
    throw new Error('crypto: invalid public key')
  }

  const domainBytes = new TextEncoder().encode(FINGERPRINT_DOMAIN)
  const input = new Uint8Array(domainBytes.length + signingPub.length + wrappingPub.length)
  input.set(domainBytes, 0)
  input.set(signingPub, domainBytes.length)
  input.set(wrappingPub, domainBytes.length + signingPub.length)

  const digest = sha256(input)
  return formatFingerprint(digest)
}

/**
 * Renders a 32-byte digest as its decimal expansion zero-padded to 78
 * digits (2^256-1 needs at most 78 decimal digits), takes the low-order 60
 * of those digits, and groups them in fives separated by hyphens.
 */
function formatFingerprint(digest: Uint8Array): string {
  let n = 0n
  for (const byte of digest) {
    n = (n << 8n) | BigInt(byte)
  }
  const full = n.toString().padStart(78, '0')
  const digits = full.slice(full.length - FINGERPRINT_DIGITS)

  const groups: string[] = []
  for (let i = 0; i < digits.length; i += 5) {
    groups.push(digits.slice(i, i + 5))
  }
  return groups.join('-')
}
