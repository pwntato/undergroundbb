// Interim helpers, #402/#406 until #403/#407. The Go side is
// internal/crypto/halves.go.
//
// Every identity now holds a composite signing key (Ed25519 + ML-DSA-65) and
// an X-Wing wrapping key (ML-KEM-768 + X25519). Login and rotate-keys already
// use the full composite signature. Every other signed record still carries
// an Ed25519 signature made with the composite key's Ed25519 half (#407 moves
// them to composite signatures), and every group-key wrap still wraps to the
// X-Wing key's X25519 half (#403 moves them to hybridWrap). Prod is wiped
// before release (#408), so this interim state never holds real data.
//
// Both halves are well defined: a composite public key starts with its
// Ed25519 public key and its seed expands (SHAKE256) to the Ed25519 seed
// first; an X-Wing public key ends with its X25519 public key and its seed
// expands to the X25519 private key last.

import { shake256 } from '@noble/hashes/sha3.js'
import { isValidCompositePublicKey, type CompositeSigningKey } from './composite.js'
import * as ed25519 from './ed25519.js'
import { InvalidPublicKeyError, wrap, type Wrapped, type WrappingKey } from './x25519.js'
import { isValidXWingPublicKey, XWING_PUBLIC_KEY_SIZE, type XWingKey } from './xwing.js'

/**
 * The key a client signs not-yet-composite records with: the composite key's
 * Ed25519 half as `seed` (all ed25519.sign reads), and the full composite
 * public key as `publicKey`, because that is the user's identity key every
 * payload names and every verifier looks up.
 */
export function recordSigningKey(k: CompositeSigningKey): ed25519.SigningKey {
  const edSeed = shake256(k.seed, { dkLen: 64 }).slice(0, ed25519.SEED_SIZE)
  return { seed: edSeed, publicKey: k.publicKey }
}

/**
 * The key a client unwraps not-yet-hybrid wraps with: the X-Wing key's
 * X25519 half as `privateKey` (all x25519.unwrap reads), and the full X-Wing
 * public key as `publicKey`, the identity key every payload names.
 */
export function memberUnwrapKey(k: XWingKey): WrappingKey {
  const privateKey = shake256(k.seed, { dkLen: 96 }).slice(64, 96)
  return { privateKey, publicKey: k.publicKey }
}

/**
 * Checks a not-yet-composite record signature against the Ed25519 half of
 * the signer's composite public key. A served key that fails
 * isValidCompositePublicKey is refused outright, a bare 32-byte Ed25519 key
 * included. #407 replaces this with compositeVerify.
 */
export function verifyRecord(
  compositePub: Uint8Array,
  ctx: ed25519.SigningContext,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  if (!isValidCompositePublicKey(compositePub)) return false
  return ed25519.verify(compositePub.subarray(0, ed25519.PUBLIC_KEY_SIZE), ctx, message, signature)
}

/**
 * Wraps to the X25519 half of a user's X-Wing public key. Throws
 * InvalidPublicKeyError for any served key that is not a valid X-Wing key
 * (#402): a bare 32-byte X25519 key, a low-order X25519 half or a bad ML-KEM
 * half. Refusing rather than falling back is what stops an untrusted server
 * from downgrading a member to a classical-only key. #403 replaces the body
 * with hybridWrap.
 */
export async function wrapToIdentity(
  xwingPub: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<Wrapped> {
  if (!isValidXWingPublicKey(xwingPub)) throw new InvalidPublicKeyError()
  return wrap(xwingPub.slice(XWING_PUBLIC_KEY_SIZE - 32), plaintext, aad)
}
