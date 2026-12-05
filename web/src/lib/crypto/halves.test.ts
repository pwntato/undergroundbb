// The interim halves (#402/#406 until #403/#407), mirroring
// internal/crypto/halves_test.go.

import { describe, expect, it } from 'vitest'
import { generateCompositeSigningKey } from './composite.js'
import * as ed25519 from './ed25519.js'
import { recordSigningKey, verifyRecord } from './halves.js'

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
