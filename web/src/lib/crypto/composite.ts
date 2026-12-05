// Composite Ed25519 + ML-DSA-65 signatures (#405), matching
// internal/crypto/composite.go byte for byte (testdata/vectors.json's
// "composite_signature" section). Both halves sign the same message and both
// must verify, so a forger has to break both.
//
// Sizes: private key 32-byte seed; public key 1984 bytes (Ed25519 32 ||
// ML-DSA-65 1952); signature 3373 bytes (Ed25519 64 || ML-DSA-65 3309).
//
// Nothing calls this yet: #406 gives identities a composite key and #407
// moves every signed record onto it.

import { ed25519 } from '@noble/curves/ed25519.js'
import { shake256 } from '@noble/hashes/sha3.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import type { SigningContext } from './ed25519.js'

export const COMPOSITE_SEED_SIZE = 32
export const COMPOSITE_PUBLIC_KEY_SIZE = 32 + 1952
export const COMPOSITE_SIGNATURE_SIZE = 64 + 3309

/** Must match Go's compositeDomain exactly. */
const COMPOSITE_DOMAIN = 'underground-bb:composite-sig:v1'

export interface CompositeSigningKey {
  /** The whole private key: both halves expand from it. */
  readonly seed: Uint8Array
  readonly publicKey: Uint8Array
}

interface ExpandedKey {
  readonly edSeed: Uint8Array
  readonly mlSecretKey: Uint8Array
  readonly publicKey: Uint8Array
}

/** Generates a composite keypair from a fresh random seed. */
export function generateCompositeSigningKey(): CompositeSigningKey {
  return compositeSigningKeyFromSeed(crypto.getRandomValues(new Uint8Array(COMPOSITE_SEED_SIZE)))
}

/** Expands a 32-byte seed into the composite keypair. */
export function compositeSigningKeyFromSeed(seed: Uint8Array): CompositeSigningKey {
  const { publicKey } = expand(seed)
  return { seed: Uint8Array.from(seed), publicKey }
}

/**
 * SHAKE256(seed) to 64 bytes: the first 32 are the Ed25519 seed, the last 32
 * the ML-DSA-65 seed. Matches Go's CompositeSigningKeyFromSeed.
 */
function expand(seed: Uint8Array): ExpandedKey {
  if (seed.length !== COMPOSITE_SEED_SIZE) {
    throw new Error('crypto: composite signing seed must be 32 bytes')
  }
  const expanded = shake256(seed, { dkLen: 64 })
  const edSeed = expanded.slice(0, 32)
  const ml = ml_dsa65.keygen(expanded.slice(32))
  const publicKey = new Uint8Array(COMPOSITE_PUBLIC_KEY_SIZE)
  publicKey.set(ed25519.getPublicKey(edSeed), 0)
  publicKey.set(ml.publicKey, 32)
  return { edSeed, mlSecretKey: ml.secretKey, publicKey }
}

/** Signs message under ctx with both halves. The ML-DSA half is hedged. */
export function compositeSign(
  key: CompositeSigningKey,
  ctx: SigningContext,
  message: Uint8Array,
): Uint8Array {
  return sign(key, ctx, message, false)
}

/**
 * compositeSign with ML-DSA's deterministic variant. Exists ONLY so the test
 * vectors can pin a signature byte for byte.
 */
export function compositeSignDeterministic(
  key: CompositeSigningKey,
  ctx: SigningContext,
  message: Uint8Array,
): Uint8Array {
  return sign(key, ctx, message, true)
}

function sign(
  key: CompositeSigningKey,
  ctx: SigningContext,
  message: Uint8Array,
  deterministic: boolean,
): Uint8Array {
  const { edSeed, mlSecretKey } = expand(key.seed)
  const m = compositeMessage(ctx, message)
  const out = new Uint8Array(COMPOSITE_SIGNATURE_SIZE)
  out.set(ed25519.sign(m, edSeed), 0)
  out.set(ml_dsa65.sign(m, mlSecretKey, deterministic ? { extraEntropy: false } : {}), 64)
  return out
}

/**
 * True when publicKey is a well-formed composite key, by the same rule as
 * Go's ParseCompositePublicKey: the right length, and an Ed25519 half that
 * is the canonical encoding of a point that is not of small order. A
 * small-order key lets a junk Ed25519 half "verify" for any message, and Go
 * and noble disagree about some of those, so the server and the browser
 * would disagree about whether a record is genuine (review of #410). The
 * ML-DSA-65 half is a length check only: every 1952-byte string decodes.
 */
export function isValidCompositePublicKey(publicKey: Uint8Array): boolean {
  if (publicKey.length !== COMPOSITE_PUBLIC_KEY_SIZE) {
    return false
  }
  const edPub = publicKey.subarray(0, 32)
  try {
    // Strict decoding (zip215 false) already throws on y >= p and on x = 0
    // with the sign bit set, so the re-encode comparison below never fires
    // today; it stays as a backstop matching Go's check.
    const point = ed25519.Point.fromBytes(edPub, false)
    return equalBytes(point.toBytes(), edPub) && !point.isSmallOrder()
  } catch {
    return false
  }
}

/**
 * True only when the key passes isValidCompositePublicKey and both halves
 * verify. Returns false for any failure (wrong context, message or key,
 * malformed input, either half alone); callers must not try to tell these
 * apart.
 *
 * Go and noble do not agree on every Ed25519 signature, even with the key
 * rule above. noble always checks the cofactored equation, so it accepts a
 * signature whose R or public key carries a small-order component, which
 * Go's crypto/ed25519 may refuse (only the key's owner can make one). Strict (RFC 8032) mode makes noble refuse
 * non-canonical R and key encodings, as Go does. Honest signatures verify
 * the same on both sides, and the server is the stricter one. Where the
 * server verifies a record before storing it (posts and comments do), a
 * record that reaches a browser has already passed Go's check; #407 keeps
 * that true for every signed record.
 */
export function compositeVerify(
  publicKey: Uint8Array,
  ctx: SigningContext,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  if (!isValidCompositePublicKey(publicKey) || signature.length !== COMPOSITE_SIGNATURE_SIZE) {
    return false
  }
  const m = compositeMessage(ctx, message)
  let edOK = false
  let mlOK = false
  try {
    edOK = ed25519.verify(signature.subarray(0, 64), m, publicKey.subarray(0, 32), {
      zip215: false,
    })
  } catch {
    edOK = false
  }
  try {
    mlOK = ml_dsa65.verify(signature.subarray(64), m, publicKey.subarray(32))
  } catch {
    mlOK = false
  }
  return edOK && mlOK
}

/**
 * What both halves sign: COMPOSITE_DOMAIN || 0x00 || ctx || 0x00 || message.
 * Exported for the test vectors.
 */
export function compositeMessage(ctx: SigningContext, message: Uint8Array): Uint8Array {
  const enc = new TextEncoder()
  const domain = enc.encode(COMPOSITE_DOMAIN)
  const ctxBytes = enc.encode(ctx)
  const out = new Uint8Array(domain.length + 1 + ctxBytes.length + 1 + message.length)
  out.set(domain, 0)
  out.set(ctxBytes, domain.length + 1)
  out.set(message, domain.length + 1 + ctxBytes.length + 1)
  return out
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false
  }
  let diff = 0
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0)
  }
  return diff === 0
}
