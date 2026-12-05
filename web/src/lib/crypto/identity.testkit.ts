// Identity keys for tests, since #402/#406: every user's signing key is a
// composite Ed25519 + ML-DSA-65 key and every wrapping key an X-Wing key, and
// the verifiers refuse anything else. Test-only; nothing in the app imports
// this.

import {
  compositeSigningKeyFromSeed,
  generateCompositeSigningKey,
  type CompositeSigningKey,
} from './composite.js'
import { liveKeysFromBundle, type LiveKeys } from './credential-material.js'
import type { SigningKey } from './ed25519.js'
import { memberUnwrapKey, recordSigningKey } from './halves.js'
import type { WrappingKey } from './x25519.js'
import { generateXWingKey, xwingKeyFromSeed } from './xwing.js'

/**
 * A user's signing key as the app holds it (halves.ts, recordSigningKey):
 * ed25519.sign with it makes a record signature, its publicKey is the
 * composite identity key, and `composite` is there for what is
 * composite-signed (login, key rotation).
 */
export interface TestSigningKey extends SigningKey {
  readonly composite: CompositeSigningKey
}

export function testSigningKey(): TestSigningKey {
  const composite = generateCompositeSigningKey()
  return { ...recordSigningKey(composite), composite }
}

/** A user's wrapping key as the app holds it (halves.ts, memberUnwrapKey). */
export function testWrappingKey(): WrappingKey {
  return memberUnwrapKey(generateXWingKey())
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
  const composite = compositeSigningKeyFromSeed(new Uint8Array(32).fill(fill))
  return { ...recordSigningKey(composite), composite }
}

/** Fresh live keys for userId, without the Argon2 path. */
export function testLiveKeys(userId: string): LiveKeys {
  return liveKeysFromBundle(userId, {
    signingSeed: crypto.getRandomValues(new Uint8Array(32)),
    wrappingSeed: crypto.getRandomValues(new Uint8Array(32)),
  })
}
