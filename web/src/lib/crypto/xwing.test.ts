import { describe, expect, it } from 'vitest'

import { DecryptionFailedError } from './aesgcm.js'
import { InvalidPublicKeyError } from './x25519.js'
import {
  generateXWingKey,
  hybridUnwrap,
  hybridWrap,
  hybridWrapDeterministic,
  InvalidCiphertextError,
  XWING_CIPHERTEXT_SIZE,
  XWING_PUBLIC_KEY_SIZE,
  xwingKeyFromSeed,
  type HybridWrapped,
} from './xwing.js'

const enc = (s: string) => new TextEncoder().encode(s)
const flip = (b: Uint8Array, i: number) => {
  const c = Uint8Array.from(b)
  c[i] = (c[i] ?? 0) ^ 1
  return c
}

describe('xwing hybrid wrap', () => {
  it('round-trips and uses fresh randomness each time', async () => {
    const k = generateXWingKey()
    expect(k.publicKey.length).toBe(XWING_PUBLIC_KEY_SIZE)
    const aad = enc('GROUP#g:MEMBER#u:GEN#1')
    const w = await hybridWrap(k.publicKey, enc('group key'), aad)
    expect(w.kemCiphertext.length).toBe(XWING_CIPHERTEXT_SIZE)
    expect(new TextDecoder().decode(await hybridUnwrap(k, w, aad))).toBe('group key')

    const w2 = await hybridWrap(k.publicKey, enc('group key'), aad)
    expect(w2.kemCiphertext).not.toEqual(w.kemCiphertext)
    expect(w2.nonce).not.toEqual(w.nonce)
  })

  it('refuses a wrong aad, a wrong key and tampering with either KEM half', async () => {
    const k = generateXWingKey()
    const aad = enc('aad')
    const w = await hybridWrap(k.publicKey, enc('secret'), aad)
    const cases: [string, Parameters<typeof hybridUnwrap>[0], HybridWrapped, Uint8Array][] = [
      ['wrong aad', k, w, enc('other')],
      ['wrong key', generateXWingKey(), w, aad],
      ['ML-KEM half', k, { ...w, kemCiphertext: flip(w.kemCiphertext, 0) }, aad],
      ['X25519 half', k, { ...w, kemCiphertext: flip(w.kemCiphertext, 1088) }, aad],
      ['AES ciphertext', k, { ...w, ciphertext: flip(w.ciphertext, 0) }, aad],
    ]
    for (const [name, key, wrapped, a] of cases) {
      await expect(hybridUnwrap(key, wrapped, a), name).rejects.toBeInstanceOf(
        DecryptionFailedError,
      )
    }
  })

  it('refuses a KEM ciphertext of the wrong length', async () => {
    const k = generateXWingKey()
    const w = await hybridWrap(k.publicKey, enc('secret'), enc('aad'))
    await expect(
      hybridUnwrap(k, { ...w, kemCiphertext: w.kemCiphertext.slice(1) }, enc('aad')),
    ).rejects.toBeInstanceOf(InvalidCiphertextError)
  })

  it('refuses malformed public keys', async () => {
    const k = generateXWingKey()
    // An ML-KEM coefficient of 0xFFF is above q = 3329 (FIPS 203 modulus check).
    const badMLKEM = Uint8Array.from(k.publicKey)
    badMLKEM[0] = 0xff
    badMLKEM[1] = 0x0f
    // Low-order X25519 halves (u = 0 and u = 1): every ECDH against them fails.
    const lowOrder = Uint8Array.from(k.publicKey)
    lowOrder.fill(0, 1184)
    const orderFour = Uint8Array.from(lowOrder)
    orderFour[1184] = 1
    for (const pub of [
      new Uint8Array(0),
      k.publicKey.slice(1),
      k.publicKey.slice(1184),
      badMLKEM,
      lowOrder,
      orderFour,
    ]) {
      await expect(hybridWrap(pub, enc('x'), enc(''))).rejects.toBeInstanceOf(InvalidPublicKeyError)
    }
  })

  it('refuses a seed or randomness of the wrong length', async () => {
    for (const n of [0, 31, 33, 64]) {
      expect(() => xwingKeyFromSeed(new Uint8Array(n))).toThrow()
    }
    const k = generateXWingKey()
    await expect(
      hybridWrapDeterministic(
        k.publicKey,
        new Uint8Array(63),
        new Uint8Array(12),
        enc('x'),
        enc(''),
      ),
    ).rejects.toThrow()
  })
})
