import { describe, expect, it, vi } from 'vitest'
import { ApiError } from '@/lib/api/auth'
import type { PendingInviteCompletion } from '@/lib/api/invites'
import { SigningContext } from '@/lib/crypto/signing-context'
import { compositeSign } from '@/lib/crypto/composite'
import { inviteAcceptancePayload } from '@/lib/crypto/invite'
import {
  CLOCK_SKEW_REASON,
  runCompleteInvites,
  type CompleteInvitesDeps,
  type OwnMembershipForCompletion,
} from './runCompleteInvites'
import {
  breakMLDSAHalf,
  fixedSigningKey,
  fixedWrappingPublicKey,
} from '@/lib/crypto/identity.testkit'

const USER_ID = 'inviter-uuid-1'
const GROUP_ID = 'group-uuid-1'
const INVITED_USER_ID = 'invitee-uuid-1'
const INVITE_ID = 'invite-uuid-1'

const WRAPPED_KEY = { kemCiphertext: 'ZXBoZW1lcmFs', nonce: 'bm9uY2U=', ciphertext: 'Y2lwaGVy' }

const GRANT_REF = 'GRANT#inviter-uuid-1#2026-09-06#a1b2c3d4e5f6a1b2'
// 23:59 UTC: the admission is dated by the UTC day, not the local one.
const NOW = Date.UTC(2026, 9, 7, 23, 59, 0)
const ADMISSION = { inviterGrantRef: GRANT_REF, day: '2026-10-07', signature: 'c2ln' }

const OWN_MEMBERSHIP: OwnMembershipForCompletion = {
  generation: 0,
  grantSortKey: GRANT_REF,
  wrappedGroupKey: WRAPPED_KEY,
}

/** Builds a genuinely-signed PendingInviteCompletion, so acceptance-signature verification is exercised for real. */
function realPendingInvite(): PendingInviteCompletion {
  const key = fixedSigningKey(4)
  const wrappingPub = fixedWrappingPublicKey(6)
  const payload = inviteAcceptancePayload(INVITE_ID, key.publicKey, wrappingPub)
  const signature = compositeSign(key, SigningContext.Invite, payload)
  return {
    inviteId: INVITE_ID,
    groupId: GROUP_ID,
    invitedUserId: INVITED_USER_ID,
    invitedSigningPublicKey: toBase64(key.publicKey),
    invitedWrappingPublicKey: toBase64(wrappingPub),
    acceptanceSignature: toBase64(signature),
    // completeInviteCrypto (stubbed below) is what actually checks this in
    // production -- this test suite is only exercising
    // runCompleteInvites.ts's OWN orchestration (the composite re-verify,
    // the getOwnMembership/completeInviteCrypto/completeInvite call
    // sequence), so a fixed placeholder is enough everywhere except
    // credential-material.test.ts, which is where inviteMAC's real
    // verification is actually exercised.
    inviteMAC: toBase64(new Uint8Array(32).fill(1)),
  }
}

function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64')
}

function makeDeps(overrides: Partial<CompleteInvitesDeps> = {}): CompleteInvitesDeps {
  return {
    userId: USER_ID,
    now: () => NOW,
    pendingInviteCompletions: vi.fn().mockResolvedValue({ invites: [realPendingInvite()] }),
    getOwnMembership: vi.fn().mockResolvedValue(OWN_MEMBERSHIP),
    completeInviteCrypto: vi
      .fn()
      .mockResolvedValue({ wrappedGroupKey: WRAPPED_KEY, generation: 0, admission: ADMISSION }),
    completeInvite: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  }
}

describe('runCompleteInvites', () => {
  it('completes a single pending invite end to end', async () => {
    const deps = makeDeps()
    const outcomes = await runCompleteInvites(deps)

    expect(outcomes).toEqual([{ inviteId: INVITE_ID, ok: true }])
    expect(deps.getOwnMembership).toHaveBeenCalledWith(GROUP_ID)
    expect(deps.completeInviteCrypto).toHaveBeenCalledWith({
      userId: USER_ID,
      inviteId: INVITE_ID,
      groupId: GROUP_ID,
      ownWrappedGroupKey: WRAPPED_KEY,
      ownGeneration: 0,
      invitedUserId: INVITED_USER_ID,
      invitedSigningPublicKey: expect.any(String),
      invitedWrappingPublicKey: expect.any(String),
      inviteMAC: expect.any(String),
      inviterGrantRef: GRANT_REF,
      day: '2026-10-07',
    })
    // The admission the worker signed goes to the server as signed.
    expect(deps.completeInvite).toHaveBeenCalledWith(INVITE_ID, {
      wrappedGroupKey: WRAPPED_KEY,
      generation: 0,
      admission: ADMISSION,
    })
  })

  it('returns an empty result with no pending invites', async () => {
    const deps = makeDeps({ pendingInviteCompletions: vi.fn().mockResolvedValue({ invites: [] }) })
    const outcomes = await runCompleteInvites(deps)
    expect(outcomes).toEqual([])
    expect(deps.getOwnMembership).not.toHaveBeenCalled()
  })

  it('reports a failure without throwing when the list fetch itself fails', async () => {
    const deps = makeDeps({
      pendingInviteCompletions: vi.fn().mockRejectedValue(new ApiError(500, 'internal error')),
    })
    const outcomes = await runCompleteInvites(deps)
    expect(outcomes).toHaveLength(1)
    expect(outcomes[0]?.ok).toBe(false)
  })

  // Mutation-style check: a TAMPERED acceptance signature must not verify,
  // and the invite must be skipped (not completed) rather than wrapping to
  // a key nobody actually signed for. Without this check, a corrupted or
  // maliciously altered stored row would silently be trusted.
  it('skips an invite whose acceptance signature has a broken ML-DSA half (#407)', async () => {
    const invite = realPendingInvite()
    const broken: PendingInviteCompletion = {
      ...invite,
      acceptanceSignature: breakMLDSAHalf(invite.acceptanceSignature),
    }
    const deps = makeDeps({
      pendingInviteCompletions: vi.fn().mockResolvedValue({ invites: [broken] }),
    })
    expect(await runCompleteInvites(deps)).toEqual([
      { inviteId: INVITE_ID, ok: false, reason: 'acceptance signature does not verify' },
    ])
    expect(deps.completeInvite).not.toHaveBeenCalled()
  })

  it('skips an invite whose acceptance signature does not verify', async () => {
    const invite = realPendingInvite()
    const tampered: PendingInviteCompletion = {
      ...invite,
      invitedWrappingPublicKey: toBase64(fixedWrappingPublicKey(9)), // different key than what was signed
    }
    const deps = makeDeps({
      pendingInviteCompletions: vi.fn().mockResolvedValue({ invites: [tampered] }),
    })
    const outcomes = await runCompleteInvites(deps)

    expect(outcomes).toEqual([
      { inviteId: INVITE_ID, ok: false, reason: 'acceptance signature does not verify' },
    ])
    expect(deps.getOwnMembership).not.toHaveBeenCalled()
    expect(deps.completeInvite).not.toHaveBeenCalled()
  })

  it('skips an invite when the caller is no longer a member of its group', async () => {
    const deps = makeDeps({ getOwnMembership: vi.fn().mockResolvedValue(null) })
    const outcomes = await runCompleteInvites(deps)
    expect(outcomes).toEqual([
      { inviteId: INVITE_ID, ok: false, reason: 'no longer a member of this group' },
    ])
    expect(deps.completeInvite).not.toHaveBeenCalled()
  })

  // Two tabs/devices racing on the same pending invite: the server's own
  // idempotency (db.ErrAlreadyMember) surfaces here as ApiError with code
  // 'already_member' -- this must count as SUCCESS, not a failure, since
  // the membership this call would have produced already exists.
  it('treats an already_member conflict as success, not a failure', async () => {
    const deps = makeDeps({
      completeInvite: vi
        .fn()
        .mockRejectedValue(new ApiError(409, 'already a member', 'already_member')),
    })
    const outcomes = await runCompleteInvites(deps)
    expect(outcomes).toEqual([{ inviteId: INVITE_ID, ok: true }])
  })

  // #60: a full group is neither a success nor an alarm. The invite stays pending
  // on the server, so the outcome is a plain "not completed" with a readable reason.
  it('reports a full group as not completed, without logging an error', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    const deps = makeDeps({
      completeInvite: vi
        .fn()
        .mockRejectedValue(new ApiError(409, 'this group is at its member limit', 'group_full')),
    })
    const outcomes = await runCompleteInvites(deps)
    expect(outcomes).toEqual([
      { inviteId: INVITE_ID, ok: false, reason: 'group is at its member limit' },
    ])
    expect(errorSpy).not.toHaveBeenCalled()
    errorSpy.mockRestore()
  })

  it('reports a refused day (400 clock_skew) as its own reason, not the server text', async () => {
    const run = async (err: ApiError) =>
      runCompleteInvites(makeDeps({ completeInvite: vi.fn().mockRejectedValue(err) }))
    expect(
      await run(new ApiError(400, 'admission.day: not within tolerance', 'clock_skew')),
    ).toEqual([{ inviteId: INVITE_ID, ok: false, reason: CLOCK_SKEW_REASON }])
    // Only a 400 with the code means a clock problem.
    expect(await run(new ApiError(400, 'admission.day: must be a UTC date'))).toEqual([
      {
        inviteId: INVITE_ID,
        ok: false,
        reason: 'ApiError(400): admission.day: must be a UTC date',
      },
    ])
    expect(await run(new ApiError(422, 'other', 'clock_skew'))).toEqual([
      { inviteId: INVITE_ID, ok: false, reason: 'ApiError(422): other' },
    ])
  })

  it('one invite failing does not prevent a second, independent invite from completing', async () => {
    const goodInvite = realPendingInvite()
    const badInvite: PendingInviteCompletion = {
      ...goodInvite,
      inviteId: 'invite-uuid-2',
      groupId: 'group-uuid-2',
    }

    const deps = makeDeps({
      pendingInviteCompletions: vi.fn().mockResolvedValue({ invites: [goodInvite, badInvite] }),
      getOwnMembership: vi.fn().mockImplementation(async (groupId: string) => {
        if (groupId === 'group-uuid-2') {
          throw new Error('boom')
        }
        return OWN_MEMBERSHIP
      }),
    })
    const outcomes = await runCompleteInvites(deps)

    expect(outcomes).toHaveLength(2)
    expect(outcomes[0]).toEqual({ inviteId: goodInvite.inviteId, ok: true })
    expect(outcomes[1]?.ok).toBe(false)
  })
})
