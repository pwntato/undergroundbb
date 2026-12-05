// Identity keys for tests, since #402/#406: every user's signing key is a
// composite Ed25519 + ML-DSA-65 key and every wrapping key an X-Wing key, and
// the verifiers refuse anything else. Test-only; nothing in the app imports
// this.

import {
  compositeSigningKeyFromSeed,
  generateCompositeSigningKey,
  type CompositeSigningKey,
} from './composite.js'
import { base64ToBytes, bytesToBase64 } from './base64.js'
import { liveKeysFromBundle, type LiveKeys } from './credential-material.js'
import { generateXWingKey, xwingKeyFromSeed, type XWingKey } from './xwing.js'

/**
 * A user's signing key as the app holds it: a composite key. compositeSign
 * with it makes any record signature (#407), and its publicKey is the
 * identity key.
 */
export type TestSigningKey = CompositeSigningKey

export function testSigningKey(): TestSigningKey {
  return generateCompositeSigningKey()
}

/** A user's wrapping key as the app holds it: an X-Wing key (#403). */
export function testWrappingKey(): XWingKey {
  return generateXWingKey()
}

const fixedWrapping = new Map<number, Uint8Array>()

/**
 * A deterministic X-Wing public key (seed: 32 bytes of `fill`), for fixtures
 * that need a fixed one. Each call returns a fresh copy.
 */
export function fixedWrappingPublicKey(fill: number): Uint8Array {
  let pub = fixedWrapping.get(fill)
  if (pub === undefined) {
    pub = xwingKeyFromSeed(new Uint8Array(32).fill(fill)).publicKey
    fixedWrapping.set(fill, pub)
  }
  return Uint8Array.from(pub)
}

/** A deterministic signing key (composite seed: 32 bytes of `fill`). */
export function fixedSigningKey(fill: number): TestSigningKey {
  return compositeSigningKeyFromSeed(new Uint8Array(32).fill(fill))
}

/** Fresh live keys for userId, without the Argon2 path. */
export function testLiveKeys(userId: string): LiveKeys {
  return liveKeysFromBundle(userId, {
    signingSeed: crypto.getRandomValues(new Uint8Array(32)),
    wrappingSeed: crypto.getRandomValues(new Uint8Array(32)),
  })
}

/**
 * signature (base64) with one byte of its ML-DSA half flipped and its Ed25519
 * half intact: what a classical-only forger could produce (#407). Every
 * reader must call it invalid.
 */
export function breakMLDSAHalf(signature: string): string {
  const bytes = base64ToBytes(signature)
  bytes[100] = bytes[100]! ^ 1
  return bytesToBase64(bytes)
}
