import { describe, expect, it } from 'vitest'
import type { UserProjection } from '@/lib/api/users'
import { bytesToBase64 } from '@/lib/crypto/base64'
import { fixedSigningKey, fixedWrappingPublicKey } from '@/lib/crypto/identity.testkit'
import { bioBytes, bioFits, bioLength, formatMemberSince, profileView } from './profileView'

const user = (over: Partial<UserProjection> = {}): UserProjection => ({
  userId: 'u1',
  username: 'alice',
  signingPublicKey: bytesToBase64(fixedSigningKey(1).publicKey),
  wrappingPublicKey: bytesToBase64(fixedWrappingPublicKey(2)),
  supersededSigningKeys: [],
  keyEpoch: 0,
  ...over,
})

describe('formatMemberSince', () => {
  it('writes the day out', () => {
    expect(formatMemberSince('2026-11-08')).toBe('8 November 2026')
    expect(formatMemberSince('2026-01-31')).toBe('31 January 2026')
  })
  it('is null for a missing or impossible day', () => {
    expect(formatMemberSince(undefined)).toBeNull()
    expect(formatMemberSince('')).toBeNull()
    expect(formatMemberSince('2026-13-01')).toBeNull()
    expect(formatMemberSince('2026-02-30')).toBeNull()
    expect(formatMemberSince('2026-04-31')).toBeNull()
    expect(formatMemberSince('2026-05-00')).toBeNull()
    expect(formatMemberSince('not a day')).toBeNull()
  })
})

describe('profileView', () => {
  it('carries the username, bio and member-since, and computes a fingerprint locally', () => {
    const v = profileView(user({ bio: 'hi', createdDay: '2026-11-08' }))
    expect(v).toMatchObject({ username: 'alice', bio: 'hi', memberSince: '8 November 2026' })
    expect(v.deleted).toBe(false)
    expect(v.fingerprint).toMatch(/^(\d{5}-){11}\d{5}$/)
  })
  it('computes no fingerprint for right-sized keys that are not valid (#402, #406)', () => {
    const smallOrder = fixedSigningKey(1).publicKey
    smallOrder.fill(0, 0, 32)
    smallOrder[0] = 1 // the identity point as the Ed25519 half
    const lowOrder = fixedWrappingPublicKey(2)
    lowOrder.fill(0, lowOrder.length - 32) // u = 0 as the X25519 half
    expect(
      profileView(user({ signingPublicKey: bytesToBase64(smallOrder) })).fingerprint,
    ).toBeNull()
    expect(profileView(user({ wrappingPublicKey: bytesToBase64(lowOrder) })).fingerprint).toBeNull()
  })
  it('shows nothing of a deleted account', () => {
    const v = profileView(
      user({ username: 'ghost', deleted: true, bio: 'leftover', createdDay: '2026-11-08' }),
    )
    expect(v).toMatchObject({
      deleted: true,
      username: '',
      bio: '',
      memberSince: null,
      fingerprint: null,
    })
  })
  it('has no fingerprint when the served keys are malformed', () => {
    expect(profileView(user({ signingPublicKey: '%%%' })).fingerprint).toBeNull()
  })
})

describe('bio length', () => {
  it('counts characters, not bytes or UTF-16 units, after trimming', () => {
    expect(bioLength('  héllo 😀 ')).toBe(7)
  })
  it('fits at the cap and not above it', () => {
    expect(bioFits('a'.repeat(280))).toBe(true)
    expect(bioFits('a'.repeat(281))).toBe(false)
    expect(bioFits('é'.repeat(280))).toBe(true)
    expect(bioFits('')).toBe(true)
  })
  it('also holds the bio to the 1,024-byte cap the server enforces', () => {
    expect(bioFits('😀'.repeat(256))).toBe(true)
    expect(bioFits('😀'.repeat(257))).toBe(false)
    expect(bioFits('😀'.repeat(280))).toBe(false)
    expect(bioBytes(' é ')).toBe(2)
  })
})
