// The interim halves (#402/#406 until #403/#407), mirroring
// internal/crypto/halves_test.go.

import { x25519 } from '@noble/curves/ed25519.js'
import { describe, expect, it } from 'vitest'
import { generateCompositeSigningKey } from './composite.js'
import * as ed25519 from './ed25519.js'
import { memberUnwrapKey, recordSigningKey, verifyRecord, wrapToIdentity } from './halves.js'
import { InvalidPublicKeyError, unwrap } from './x25519.js'
import { generateXWingKey, isValidXWingPublicKey, XWING_PUBLIC_KEY_SIZE } from './xwing.js'

const enc = (s: string) => new TextEncoder().encode(s)

describe('recordSigningKey / verifyRecord', () => {
  it("signs with the composite key's Ed25519 half and names the full composite key", () => {
    const k = generateCompositeSigningKey()
    const rk = recordSigningKey(k)
    expect(rk.publicKey).toEqual(k.publicKey)
    // The seed is the Ed25519 half's: its public key is the first 32 bytes.
    expect(ed25519.signingKeyFromSeed(rk.seed).publicKey).toEqual(k.publicKey.slice(0, 32))
  })

  it('verifies a record under the signer composite key, and nothing else', () => {
    const k = generateCompositeSigningKey()
    const other = generateCompositeSigningKey()
    const msg = enc('record')
    const sig = ed25519.sign(recordSigningKey(k), ed25519.SigningContext.Post, msg)
    expect(verifyRecord(k.publicKey, ed25519.SigningContext.Post, msg, sig)).toBe(true)
    expect(verifyRecord(other.publicKey, ed25519.SigningContext.Post, msg, sig)).toBe(false)
    expect(verifyRecord(k.publicKey, ed25519.SigningContext.Comment, msg, sig)).toBe(false)
    // A bare Ed25519 key (the pre-#406 shape) is refused, even the right one.
    expect(verifyRecord(k.publicKey.slice(0, 32), ed25519.SigningContext.Post, msg, sig)).toBe(
      false,
    )
  })

  it('refuses a composite key with a small-order Ed25519 half, which would verify a forgery', () => {
    const k = generateCompositeSigningKey()
    const bad = Uint8Array.from(k.publicKey)
    bad.fill(0, 0, 32)
    bad[0] = 1 // the identity point
    // R = the identity point, S = 0: valid for ANY message under the identity key.
    const forged = new Uint8Array(64)
    forged[0] = 1
    const msg = enc('anything at all')
    expect(ed25519.verify(bad.subarray(0, 32), ed25519.SigningContext.Post, msg, forged)).toBe(true)
    expect(verifyRecord(bad, ed25519.SigningContext.Post, msg, forged)).toBe(false)
  })
})

describe('memberUnwrapKey / wrapToIdentity', () => {
  it("unwraps with the X-Wing key's X25519 half and names the full X-Wing key", () => {
    const k = generateXWingKey()
    const uk = memberUnwrapKey(k)
    expect(uk.publicKey).toEqual(k.publicKey)
    expect(x25519.getPublicKey(uk.privateKey)).toEqual(
      k.publicKey.slice(XWING_PUBLIC_KEY_SIZE - 32),
    )
  })

  it('wraps to a served X-Wing key so its owner can unwrap', async () => {
    const k = generateXWingKey()
    const w = await wrapToIdentity(k.publicKey, enc('group key'), enc('aad'))
    expect(await unwrap(memberUnwrapKey(k).privateKey, w, enc('aad'))).toEqual(enc('group key'))
  })

  it('refuses every served key that is not a valid X-Wing key (#402)', async () => {
    const k = generateXWingKey()
    const bareX25519 = k.publicKey.slice(XWING_PUBLIC_KEY_SIZE - 32)
    const lowOrder = Uint8Array.from(k.publicKey)
    lowOrder.fill(0, XWING_PUBLIC_KEY_SIZE - 32)
    const orderFour = Uint8Array.from(lowOrder)
    orderFour[XWING_PUBLIC_KEY_SIZE - 32] = 1
    const badMLKEM = Uint8Array.from(k.publicKey)
    badMLKEM[0] = 0xff
    badMLKEM[1] = 0x0f // a coefficient above q = 3329
    for (const pub of [new Uint8Array(0), bareX25519, lowOrder, orderFour, badMLKEM]) {
      expect(isValidXWingPublicKey(pub)).toBe(false)
      await expect(wrapToIdentity(pub, enc('x'), enc(''))).rejects.toBeInstanceOf(
        InvalidPublicKeyError,
      )
    }
    expect(isValidXWingPublicKey(k.publicKey)).toBe(true)
  })
})
