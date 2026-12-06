import { describe, expect, it } from 'vitest'
import { bytesToBase64 } from './base64'
import { keyChangeEvidence } from './key-change-evidence'
import { makeKeyChange } from './own-history.testkit'
import { testSigningKey } from './identity.testkit.js'
import { pinDigestB64 } from './pin.testkit.js'

const USER = 'b0000000-0000-4000-8000-000000000002'
const k0 = testSigningKey()
const k1 = testSigningKey()
const k2 = testSigningKey()
const b64 = bytesToBase64
// A pin at keyEpoch covers every key the user held then, as a set.
const pinOf = (keys: readonly { publicKey: Uint8Array }[], keyEpoch: number) => ({
  signingKeySetDigest: pinDigestB64(keys.map((k) => b64(k.publicKey))),
  keyEpoch,
})
const servedOf = (key: { publicKey: Uint8Array }) => ({ signingPublicKey: b64(key.publicKey) })
const link = (from: typeof k0, to: typeof k0, epoch: number) =>
  makeKeyChange({ userId: USER, from, to, epoch, day: '2026-10-01' }).change

describe('keyChangeEvidence', () => {
  it('is a signed rotation when the chain runs from the pinned key to the served one', () => {
    expect(
      keyChangeEvidence({
        userId: USER,
        pin: pinOf([k0], 0),
        served: servedOf(k1),
        changes: [link(k0, k1, 1)],
      }),
    ).toBe('signed-rotation')
  })

  it('follows a chain of several rotations from the pinned epoch', () => {
    expect(
      keyChangeEvidence({
        userId: USER,
        pin: pinOf([k0, k1], 1),
        served: servedOf(k2),
        changes: [link(k0, k1, 1), link(k1, k2, 2)],
      }),
    ).toBe('signed-rotation')
  })

  // The common case: pinned at epoch 0, and the user has rotated twice since. Only the
  // links up to the one after the pinned epoch make the pinned set.
  it('stops at the rotation after the pinned epoch when there are more', () => {
    expect(
      keyChangeEvidence({
        userId: USER,
        pin: pinOf([k0], 0),
        served: servedOf(k2),
        changes: [link(k0, k1, 1), link(k1, k2, 2)],
      }),
    ).toBe('signed-rotation')
  })

  it('does not depend on the order of the pinned keys', () => {
    expect(
      keyChangeEvidence({
        userId: USER,
        pin: pinOf([k1, k0], 1),
        served: servedOf(k2),
        changes: [link(k0, k1, 1), link(k1, k2, 2)],
      }),
    ).toBe('signed-rotation')
  })

  // #404: the pin signs a digest of the whole set, so the chain must account for
  // exactly that set at the pinned epoch, not just share its current key.
  it('has no link when the pinned set is not the one the chain held at that epoch', () => {
    const changes = [link(k0, k1, 1), link(k1, k2, 2)]
    for (const keys of [[k1], [k0, k1, k2]]) {
      expect(
        keyChangeEvidence({ userId: USER, pin: pinOf(keys, 1), served: servedOf(k2), changes }),
      ).toBe('no-link')
    }
  })

  it('has no link when the keys changed without a signature from the saved ones', () => {
    // The saved key is k0 but the chain only ever left k1.
    expect(
      keyChangeEvidence({
        userId: USER,
        pin: pinOf([k0], 0),
        served: servedOf(k2),
        changes: [link(k1, k2, 1)],
      }),
    ).toBe('no-link')
    expect(
      keyChangeEvidence({ userId: USER, pin: pinOf([k0], 0), served: servedOf(k0), changes: [] }),
    ).toBe('no-link')
  })

  it('is unverified when the chain does not verify or does not end at the served key', () => {
    const tampered = { ...link(k0, k1, 1), newSignature: b64(new Uint8Array(64).fill(1)) }
    expect(
      keyChangeEvidence({
        userId: USER,
        pin: pinOf([k0], 0),
        served: servedOf(k1),
        changes: [tampered],
      }),
    ).toBe('unverified')
    expect(
      keyChangeEvidence({
        userId: USER,
        pin: pinOf([k0], 0),
        served: servedOf(k2),
        changes: [link(k0, k1, 1)],
      }),
    ).toBe('unverified')
    // A link signed for someone else is not theirs.
    expect(
      keyChangeEvidence({
        userId: 'c0000000-0000-4000-8000-000000000003',
        pin: pinOf([k0], 0),
        served: servedOf(k1),
        changes: [link(k0, k1, 1)],
      }),
    ).toBe('unverified')
  })

  it('does not throw on a malformed key', () => {
    expect(
      keyChangeEvidence({
        userId: USER,
        pin: { signingKeySetDigest: '!!', keyEpoch: 0 },
        served: servedOf(k1),
        changes: [link(k0, k1, 1)],
      }),
    ).toBe('unverified')
  })
})
