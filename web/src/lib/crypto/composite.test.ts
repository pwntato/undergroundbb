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
  isValidCompositePublicKey,
} from './composite.js'
import { SigningContext } from './signing-context.js'
import { hexToBytes } from './hex.js'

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
    // ctx || 0x00 || message: the form records were signed in before #407.
    const legacy = new Uint8Array([...enc(SigningContext.Post), 0, ...msg])
    expect(nobleEd25519.verify(sig.slice(0, 64), legacy, k.publicKey.slice(0, 32))).toBe(false)
  })

  it('refuses a seed of the wrong length', () => {
    for (const n of [0, 31, 33, 64]) {
      expect(() => compositeSigningKeyFromSeed(new Uint8Array(n))).toThrow()
    }
  })
})

describe('composite public key rule', () => {
  const victim = generateCompositeSigningKey()
  const withEd = (edHex: string) => {
    const pub = Uint8Array.from(victim.publicKey)
    pub.set(hexToBytes(edHex), 0)
    return pub
  }
  // Same keys as Go's smallOrderEd25519Keys, plus y = p + 3, a non-canonical
  // encoding of a large-order point.
  const refused: [string, string][] = [
    ['identity (order 1)', '0100000000000000000000000000000000000000000000000000000000000000'],
    ['order 2', 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'],
    ['order 4', '0000000000000000000000000000000000000000000000000000000000000000'],
    ['order 8', '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05'],
    [
      'identity, non-canonical y = p + 1',
      'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    ],
    [
      'non-canonical, large order (y = p + 3)',
      'f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    ],
  ]

  it('accepts a real key', () => {
    expect(isValidCompositePublicKey(victim.publicKey)).toBe(true)
  })

  for (const [name, edHex] of refused) {
    it(`refuses ${name}, and nothing verifies under it`, () => {
      const pub = withEd(edHex)
      expect(isValidCompositePublicKey(pub)).toBe(false)
      // The review's forgery: R = the key's own point, S = 0, the victim's
      // real ML-DSA half.
      const msg = enc('anything at all')
      const real = compositeSign(victim, SigningContext.Post, msg)
      const forged = Uint8Array.from(real)
      forged.set(hexToBytes(edHex), 0)
      forged.fill(0, 32, 64)
      expect(compositeVerify(pub, SigningContext.Post, msg, forged)).toBe(false)
    })
  }
})
