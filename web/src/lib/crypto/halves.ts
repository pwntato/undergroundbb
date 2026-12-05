// Interim helpers, #402/#406 until #407. The Go side is
// internal/crypto/halves.go.
//
// Every identity holds a composite signing key (Ed25519 + ML-DSA-65) and an
// X-Wing wrapping key (ML-KEM-768 + X25519). Login and rotate-keys already
// use the full composite signature, and every group-key wrap is a hybrid
// X-Wing wrap (#403). Every other signed record still carries an Ed25519
// signature made with the composite key's Ed25519 half (#407 moves them to
// composite signatures). Prod is wiped before release (#408), so this
// interim state never holds real data.
//
// The half is well defined: a composite public key starts with its Ed25519
// public key and its seed expands (SHAKE256) to the Ed25519 seed first.

import { shake256 } from '@noble/hashes/sha3.js'
import { isValidCompositePublicKey, type CompositeSigningKey } from './composite.js'
import * as ed25519 from './ed25519.js'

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
