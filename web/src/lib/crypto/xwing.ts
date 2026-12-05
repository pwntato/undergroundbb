// X-Wing hybrid key wrapping (#401): ML-KEM-768 + X25519, so a wrap stays
// confidential as long as either half holds. The KEM is
// @noble/post-quantum's ml_kem768_x25519, which is X-Wing
// (draft-connolly-cfrg-xwing-kem); this file adds only the wrap around it,
// matching internal/crypto/xwing.go byte for byte (testdata/vectors.json's
// "xwing_wrap" section).
//
// Sizes: private key 32-byte seed; public key 1216 bytes (ML-KEM-768 1184 ||
// X25519 32); KEM ciphertext 1120 bytes (ML-KEM-768 1088 || X25519 32).

import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { decrypt, encryptWithNonce, KEY_SIZE, NONCE_SIZE } from './aesgcm.js'

export const XWING_SEED_SIZE = 32
export const XWING_PUBLIC_KEY_SIZE = 1216
export const XWING_CIPHERTEXT_SIZE = 1120
const ENCAPS_RANDOM_SIZE = 64

/**
 * Labels the HKDF step from the X-Wing shared secret to the AES-256-GCM key.
 * Must match Go's hybridWrapInfo exactly, and is deliberately not the
 * removed X25519-only wrap's label.
 */
const HYBRID_WRAP_INFO = 'underground-bb:xwing-wrap:v1'

/**
 * Thrown when a public key cannot be used: the wrong length, an ML-KEM half
 * that fails FIPS 203's modulus check, or a low-order X25519 half. Matches
 * Go's ErrInvalidPublicKey, kept distinct from DecryptionFailedError so a
 * caller can tell a bad key apart from a wrap that failed authentication.
 */
export class InvalidPublicKeyError extends Error {
  constructor() {
    super('crypto: invalid public key')
    this.name = 'InvalidPublicKeyError'
  }
}

/**
 * Thrown when a hybrid wrap's KEM ciphertext is the wrong length. Matches
 * Go's ErrInvalidCiphertext.
 */
export class InvalidCiphertextError extends Error {
  constructor() {
    super('crypto: invalid KEM ciphertext')
    this.name = 'InvalidCiphertextError'
  }
}

export interface XWingKey {
  /** The whole private key: X-Wing expands both halves from it. */
  readonly seed: Uint8Array
  readonly publicKey: Uint8Array
}

export interface HybridWrapped {
  readonly kemCiphertext: Uint8Array
  readonly nonce: Uint8Array
  readonly ciphertext: Uint8Array
}

/** Generates a new X-Wing keypair from a fresh random seed. */
export function generateXWingKey(): XWingKey {
  return xwingKeyFromSeed(crypto.getRandomValues(new Uint8Array(XWING_SEED_SIZE)))
}

/** Expands a 32-byte seed into the X-Wing keypair. */
export function xwingKeyFromSeed(seed: Uint8Array): XWingKey {
  if (seed.length !== XWING_SEED_SIZE) {
    throw new Error('crypto: X-Wing seed must be 32 bytes')
  }
  const { publicKey } = ml_kem768_x25519.keygen(seed)
  return { seed: Uint8Array.from(seed), publicKey }
}

/**
 * True when publicKey is a usable X-Wing public key, by the same rule as Go's
 * ParseXWingPublicKey: the right length, an ML-KEM-768 half that passes FIPS
 * 203's modulus check, and an X25519 half that is not a low-order point
 * (review of #409: a low-order half makes every wrap to its owner fail). A
 * trial encapsulation checks both halves exactly as hybridWrap would, since
 * noble refuses either kind of bad key there.
 */
export function isValidXWingPublicKey(publicKey: Uint8Array): boolean {
  if (publicKey.length !== XWING_PUBLIC_KEY_SIZE) {
    return false
  }
  try {
    ml_kem768_x25519.encapsulate(publicKey)
    return true
  } catch {
    return false
  }
}

/**
 * Wraps plaintext to an X-Wing public key: encapsulate, HKDF-SHA256 the
 * shared secret into an AES-256-GCM key, encrypt under a fresh nonce.
 *
 * The only way a secret is wrapped to a user's key: the X25519-only wrap
 * was removed in #403. This gives confidentiality only: anyone can wrap to a
 * public key, so callers MUST authenticate a wrap independently before
 * trusting it (see Go's HybridWrap).
 */
export async function hybridWrap(
  recipientPub: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<HybridWrapped> {
  const random = crypto.getRandomValues(new Uint8Array(ENCAPS_RANDOM_SIZE))
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_SIZE))
  return hybridWrapDeterministic(recipientPub, random, nonce, plaintext, aad)
}

/**
 * hybridWrap with the encapsulation randomness (32 bytes of ML-KEM coins,
 * then the 32-byte X25519 ephemeral key) and the GCM nonce fixed. Exists
 * ONLY for the test vectors: any other use repeats a KEM ciphertext and a
 * GCM nonce.
 */
export async function hybridWrapDeterministic(
  recipientPub: Uint8Array,
  random: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<HybridWrapped> {
  if (recipientPub.length !== XWING_PUBLIC_KEY_SIZE) {
    throw new InvalidPublicKeyError()
  }
  if (random.length !== ENCAPS_RANDOM_SIZE) {
    throw new Error('crypto: X-Wing encapsulation randomness must be 64 bytes')
  }
  let encapsulated
  try {
    encapsulated = ml_kem768_x25519.encapsulate(recipientPub, random)
  } catch {
    // noble refuses an ML-KEM key that fails FIPS 203's modulus check.
    throw new InvalidPublicKeyError()
  }
  const key = deriveHybridWrapKey(encapsulated.sharedSecret)
  const ciphertext = await encryptWithNonce(key, nonce, plaintext, aad)
  return { kemCiphertext: encapsulated.cipherText, nonce, ciphertext }
}

/** Reverses hybridWrap. aad must match exactly what hybridWrap authenticated. */
export async function hybridUnwrap(
  recipient: XWingKey,
  w: HybridWrapped,
  aad: Uint8Array,
): Promise<Uint8Array> {
  if (w.kemCiphertext.length !== XWING_CIPHERTEXT_SIZE) {
    throw new InvalidCiphertextError()
  }
  let sharedSecret: Uint8Array
  try {
    sharedSecret = ml_kem768_x25519.decapsulate(w.kemCiphertext, recipient.seed)
  } catch {
    throw new InvalidCiphertextError()
  }
  return decrypt(deriveHybridWrapKey(sharedSecret), w.nonce, w.ciphertext, aad)
}

/** Matches Go's deriveHybridWrapKey: no salt, fixed info, 32 bytes. */
function deriveHybridWrapKey(sharedSecret: Uint8Array): Uint8Array {
  return hkdf(sha256, sharedSecret, undefined, new TextEncoder().encode(HYBRID_WRAP_INFO), KEY_SIZE)
}
