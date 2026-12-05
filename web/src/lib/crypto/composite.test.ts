import { ed25519 as nobleEd25519 } from '@noble/curves/ed25519.js'
import { shake256 } from '@noble/hashes/sha3.js'
import { combineSigners, ecSigner, expandSeedXof } from '@noble/post-quantum/hybrid.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { describe, expect, it } from 'vitest'

import {
  COMPOSITE_PUBLIC_KEY_SIZE,
  COMPOSITE_SIGNATURE_SIZE,
  compositeMessage,
  compositeSign,
  compositeSigningKeyFromSeed,
  compositeVerify,
  generateCompositeSigningKey,
} from './composite.js'
import { SigningContext, verify as legacyVerify } from './ed25519.js'

const enc = (s: string) => new TextEncoder().encode(s)
const flip = (b: Uint8Array, i: number) => {
  const c = Uint8Array.from(b)
  c[i] = (c[i] ?? 0) ^ 1
  return c
}
const splice = (edFrom: Uint8Array, mlFrom: Uint8Array) => {
  const out = Uint8Array.from(mlFrom)
  out.set(edFrom.subarray(0, 64), 0)
  return out
}

// noble's generic composite (SHAKE256 seed split, then each signer over the
// same message, signatures concatenated) is a second implementation of the
// same layout, written by someone else.
const nobleComposite = combineSigners(32, expandSeedXof(shake256), ecSigner(nobleEd25519), ml_dsa65)

describe('composite signatures', () => {
  it('signs and verifies, with a hedged ML-DSA half', () => {
    const k = generateCompositeSigningKey()
    expect(k.publicKey.length).toBe(COMPOSITE_PUBLIC_KEY_SIZE)
    const msg = enc('payload')
    const sig = compositeSign(k, SigningContext.Post, msg)
    expect(sig.length).toBe(COMPOSITE_SIGNATURE_SIZE)
    expect(compositeVerify(k.publicKey, SigningContext.Post, msg, sig)).toBe(true)

    const sig2 = compositeSign(k, SigningContext.Post, msg)
    expect(sig2.subarray(0, 64)).toEqual(sig.subarray(0, 64))
    expect(sig2.subarray(64)).not.toEqual(sig.subarray(64))
    expect(compositeVerify(k.publicKey, SigningContext.Post, msg, sig2)).toBe(true)
  })

  it('matches noble combineSigners for keys and in both directions', () => {
    const k = generateCompositeSigningKey()
    expect(nobleComposite.keygen(k.seed).publicKey).toEqual(k.publicKey)
    const msg = enc('payload')
    const m = compositeMessage(SigningContext.Comment, msg)
    expect(
      nobleComposite.verify(compositeSign(k, SigningContext.Comment, msg), m, k.publicKey),
    ).toBe(true)
    expect(
      compositeVerify(k.publicKey, SigningContext.Comment, msg, nobleComposite.sign(m, k.seed)),
    ).toBe(true)
  })

  it('refuses everything that is not a valid signature by this key', () => {
    const k = generateCompositeSigningKey()
    const other = generateCompositeSigningKey()
    const msg = enc('payload')
    const sig = compositeSign(k, SigningContext.Post, msg)
    const otherSig = compositeSign(other, SigningContext.Post, msg)
    const cases: [string, Uint8Array, SigningContext, Uint8Array, Uint8Array][] = [
      ['wrong context', k.publicKey, SigningContext.Comment, msg, sig],
      ['wrong message', k.publicKey, SigningContext.Post, enc('other'), sig],
      ['wrong key', other.publicKey, SigningContext.Post, msg, sig],
      ['flipped Ed25519 half', k.publicKey, SigningContext.Post, msg, flip(sig, 0)],
      ['flipped ML-DSA half', k.publicKey, SigningContext.Post, msg, flip(sig, 74)],
      [
        'ML-DSA half from another key',
        k.publicKey,
        SigningContext.Post,
        msg,
        splice(sig, otherSig),
      ],
      [
        'Ed25519 half from another key',
        k.publicKey,
        SigningContext.Post,
        msg,
        splice(otherSig, sig),
      ],
      ['short signature', k.publicKey, SigningContext.Post, msg, sig.slice(1)],
      ['Ed25519 signature only', k.publicKey, SigningContext.Post, msg, sig.slice(0, 64)],
      ['short public key', k.publicKey.slice(1), SigningContext.Post, msg, sig],
      ['Ed25519 public key only', k.publicKey.slice(0, 32), SigningContext.Post, msg, sig],
    ]
    for (const [name, pub, ctx, m, s] of cases) {
      expect(compositeVerify(pub, ctx, m, s), name).toBe(false)
    }
  })

  it('needs both halves: one real half and one junk half fails', () => {
    const k = generateCompositeSigningKey()
    const msg = enc('payload')
    const real = compositeSign(k, SigningContext.Post, msg)
    const edOnly = new Uint8Array(COMPOSITE_SIGNATURE_SIZE)
    edOnly.set(real.subarray(0, 64), 0)
    const mlOnly = Uint8Array.from(real)
    mlOnly.fill(0, 0, 64)
    expect(compositeVerify(k.publicKey, SigningContext.Post, msg, edOnly)).toBe(false)
    expect(compositeVerify(k.publicKey, SigningContext.Post, msg, mlOnly)).toBe(false)
  })

  it('has an Ed25519 half that is not a plain signature', () => {
    const k = generateCompositeSigningKey()
    const msg = enc('payload')
    const sig = compositeSign(k, SigningContext.Post, msg)
    expect(legacyVerify(k.publicKey.slice(0, 32), SigningContext.Post, msg, sig.slice(0, 64))).toBe(
      false,
    )
  })

  it('refuses a seed of the wrong length', () => {
    for (const n of [0, 31, 33, 64]) {
      expect(() => compositeSigningKeyFromSeed(new Uint8Array(n))).toThrow()
    }
  })
})
