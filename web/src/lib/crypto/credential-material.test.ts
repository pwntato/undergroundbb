// Round-trip test for #128's recovery flow, requested in PR #129 review:
// signup material -> completeRecovery with the real recovery code -> unwrap
// the new PROFILE blob with the new password -> same signing/wrapping keys
// as the original signup. Exercises generateSignupMaterial, completeRecovery,
// and the shared wrapNewCredentials together, against real Argon2id/AES-GCM,
// not mocks -- the same class of gap PR #127 round 1 found (an untested
// path silently using the wrong KDF input) only shows up when the actual
// derivations run end to end.

import { fingerprint } from './fingerprint.js'
import { describe, expect, it } from 'vitest'
import { decrypt, encrypt, KEY_SIZE } from './aesgcm.js'
import { deriveKey, type Argon2idParams } from './argon2.js'
import { base64ToBytes, bytesToBase64 } from './base64.js'
import { credentialWrapAAD } from './credential.js'
import {
  completeChangePassword,
  completeInvite,
  completeLogin,
  completeRecovery,
  decryptGroupNames,
  encryptGroupText,
  generateSignupMaterial,
  InviteMACError,
  rewrapGroupKey,
  signGroupCreation,
  signInviteAcceptance,
  liveKeysWarmFor,
  ownFingerprint,
  signInviteCreation,
  signPin,
  signWrapRecord,
  signReadmission,
  signJoinRequest,
  signRoleGrant,
  signSuccessorClaim,
  signSuccessorDesignation,
  signLeaveRotationStart,
  startGroupRotation,
  startApprovalRekey,
  selfWrapFromHandoff,
  sealPost,
  sealComment,
  sealCommentEdit,
  sealPostEdit,
  openComments,
  sealReaction,
  openReactions,
  openPosts,
  startSelfRekey,
} from './credential-material.js'
import { encodeComment } from './comment.js'
import { joinRequestPayload } from './joinRequest.js'
import { REACTIONS } from './reaction.js'
import { checkCommentSignature } from './comment-check.js'
import { checkPostSignature, postTimeSuspect } from './post-check.js'
import * as ed25519 from './ed25519.js'
import {
  admissionPayload,
  commentAAD,
  reactionAAD,
  genKeyAAD,
  groupNameAAD,
  memberWrapAAD,
  postAAD,
  roleGrantPayload,
  rotationRekeyPayload,
  rotationStartPayload,
  successorClaimPayload,
  successorDesignationPayload,
  trustAnchorPayload,
  wrapRecordPayload,
} from './group.js'
import {
  computeInviteMAC,
  deriveInviteMACKey,
  inviteAcceptancePayload,
  inviteCreationPayload,
} from './invite.js'
import { decodeKeyBundle, type KeyBundle } from './keybundle.js'
import { handoffWrapAAD } from './key-rotation.js'
import { normalizeRecoveryCode } from './recovery-code.js'
import { evaluatePin } from './pin.js'
import { signedPayload } from './payload.js'
import { decodePost, encodePost } from './post.js'
import { verifyRecord } from './halves.js'
import {
  generateXWingKey,
  hybridUnwrap,
  hybridWrap,
  InvalidPublicKeyError,
  XWING_CIPHERTEXT_SIZE,
  XWING_PUBLIC_KEY_SIZE,
  type XWingKey,
} from './xwing.js'
import { testLiveKeys, testSigningKey, testWrappingKey } from './identity.testkit.js'

const USER_ID = '11111111-1111-4111-8111-111111111111'

/** Unwraps a PROFILE-copy wrap with password, as completeLogin does internally. */
async function unwrapProfile(
  password: string,
  wrap: {
    readonly salt: string
    readonly argon2Params: Argon2idParams
    readonly wrappedPrivateKeys: { readonly nonce: string; readonly ciphertext: string }
  },
): Promise<KeyBundle> {
  const key = await deriveKey(password, base64ToBytes(wrap.salt), wrap.argon2Params, KEY_SIZE)
  const plaintext = await decrypt(
    key,
    base64ToBytes(wrap.wrappedPrivateKeys.nonce),
    base64ToBytes(wrap.wrappedPrivateKeys.ciphertext),
    credentialWrapAAD(USER_ID, 'PROFILE'),
  )
  return decodeKeyBundle(plaintext)
}

describe('recovery round trip', () => {
  it('redeems the signup recovery code and the new PROFILE wrap opens with the new password', async () => {
    const signup = await generateSignupMaterial(USER_ID, 'original-password', () => {})

    // Submits the hyphenated display form, exactly as generateRecoveryCode
    // produced it -- pinning that completeRecovery's own unwrap normalizes
    // internally (deriveRecoveryWrapKey does), so a caller handing it the
    // display form still works. RecoveryScreen normalizes earlier still, at
    // collection, but that's a property of the caller, not this function.
    const recovered = await completeRecovery(
      {
        recoveryCode: signup.recoveryCode,
        recoverySalt: signup.recoverySalt,
        recoveryArgon2Params: signup.recoveryArgon2Params,
        recoveryWrappedPrivateKeys: signup.recoveryWrappedPrivateKeys,
        userId: USER_ID,
        newPassword: 'new-password',
      },
      () => {},
    )

    const originalKeys = await unwrapProfile('original-password', signup)
    const newKeys = await unwrapProfile('new-password', recovered)

    // Same keypair as the original signup -- recovery re-wraps, it does not
    // rotate (#62 is the separate feature that would).
    expect(Array.from(newKeys.signingSeed)).toEqual(Array.from(originalKeys.signingSeed))
    expect(Array.from(newKeys.wrappingSeed)).toEqual(Array.from(originalKeys.wrappingSeed))

    // The old password's wrap is untouched by this assertion, but the old
    // RECOVERY wrap is dead: the OLD code must not redeem the NEW recovery
    // wrap (wrapNewCredentials generated a fresh salt/code/verifier).
    await expect(
      completeRecovery(
        {
          recoveryCode: signup.recoveryCode,
          recoverySalt: recovered.recoverySalt,
          recoveryArgon2Params: recovered.recoveryArgon2Params,
          recoveryWrappedPrivateKeys: recovered.recoveryWrappedPrivateKeys,
          userId: USER_ID,
          newPassword: 'yet-another-password',
        },
        () => {},
      ),
    ).rejects.toThrow()

    // The NEW code, normalized as RecoveryScreen would submit it, does
    // redeem the NEW recovery wrap, and issues yet another fresh code.
    const secondRecovery = await completeRecovery(
      {
        recoveryCode: normalizeRecoveryCode(recovered.recoveryCode),
        recoverySalt: recovered.recoverySalt,
        recoveryArgon2Params: recovered.recoveryArgon2Params,
        recoveryWrappedPrivateKeys: recovered.recoveryWrappedPrivateKeys,
        userId: USER_ID,
        newPassword: 'yet-another-password',
      },
      () => {},
    )
    expect(secondRecovery.recoveryCode).not.toBe(recovered.recoveryCode)
  })

  it('fails when the recovery code is wrong', async () => {
    const signup = await generateSignupMaterial(USER_ID, 'original-password', () => {})

    await expect(
      completeRecovery(
        {
          recoveryCode: 'WRONG0-CODE0-00000-00000-000000',
          recoverySalt: signup.recoverySalt,
          recoveryArgon2Params: signup.recoveryArgon2Params,
          recoveryWrappedPrivateKeys: signup.recoveryWrappedPrivateKeys,
          userId: USER_ID,
          newPassword: 'new-password',
        },
        () => {},
      ),
    ).rejects.toThrow()
  })

  it('reports 4 progress steps: the unwrap, then wrapNewCredentials’s own 3', async () => {
    const signup = await generateSignupMaterial(USER_ID, 'original-password', () => {})

    const steps: { step: number; totalSteps: number }[] = []
    await completeRecovery(
      {
        recoveryCode: signup.recoveryCode,
        recoverySalt: signup.recoverySalt,
        recoveryArgon2Params: signup.recoveryArgon2Params,
        recoveryWrappedPrivateKeys: signup.recoveryWrappedPrivateKeys,
        userId: USER_ID,
        newPassword: 'new-password',
      },
      (event) => {
        steps.push({ step: event.step, totalSteps: event.totalSteps })
      },
    )

    expect(steps).toEqual([
      { step: 1, totalSteps: 4 },
      { step: 2, totalSteps: 4 },
      { step: 3, totalSteps: 4 },
      { step: 4, totalSteps: 4 },
    ])
  })
})

// #131's round trip, mirroring the recovery describe block above exactly:
// signup material -> completeChangePassword with the real old password ->
// unwrap the new PROFILE blob with the new password -> same signing/
// wrapping keys as the original signup. The one structural difference from
// completeRecovery: the unwrap here is keyed by the OLD PASSWORD against
// PROFILE's own salt/argon2Params/wrappedPrivateKeys (what GET
// /api/account/credentials returns), not a recovery code against a separate
// RECOVERY copy -- so there is no analogous "does the old wrap still
// redeem" case to pin; the old PROFILE wrap is simply overwritten, not left
// live under a stale key the way the RECOVERY copy's old code is.
describe('change-password round trip', () => {
  it('unwraps with the old password and the new PROFILE wrap opens with the new password', async () => {
    const signup = await generateSignupMaterial(USER_ID, 'original-password', () => {})

    const changed = await completeChangePassword(
      {
        oldPassword: 'original-password',
        salt: signup.salt,
        argon2Params: signup.argon2Params,
        wrappedPrivateKeys: signup.wrappedPrivateKeys,
        userId: USER_ID,
        newPassword: 'new-password',
      },
      () => {},
    )

    const originalKeys = await unwrapProfile('original-password', signup)
    const newKeys = await unwrapProfile('new-password', changed)

    // Same keypair as the original signup -- change-password re-wraps, it
    // does not rotate (#62 is the separate feature that would), same as
    // completeRecovery.
    expect(Array.from(newKeys.signingSeed)).toEqual(Array.from(originalKeys.signingSeed))
    expect(Array.from(newKeys.wrappingSeed)).toEqual(Array.from(originalKeys.wrappingSeed))

    // A fresh recovery code was issued, distinct from signup's -- same
    // docs/DESIGN.md requirement completeRecovery's own round trip pins.
    expect(changed.recoveryCode).not.toBe(signup.recoveryCode)

    // The NEW recovery code redeems the NEW recovery wrap this call issued.
    const recovered = await completeRecovery(
      {
        recoveryCode: changed.recoveryCode,
        recoverySalt: changed.recoverySalt,
        recoveryArgon2Params: changed.recoveryArgon2Params,
        recoveryWrappedPrivateKeys: changed.recoveryWrappedPrivateKeys,
        userId: USER_ID,
        newPassword: 'yet-another-password',
      },
      () => {},
    )
    const recoveredKeys = await unwrapProfile('yet-another-password', recovered)
    expect(Array.from(recoveredKeys.signingSeed)).toEqual(Array.from(originalKeys.signingSeed))
  })

  it('fails when the old password is wrong', async () => {
    const signup = await generateSignupMaterial(USER_ID, 'original-password', () => {})

    await expect(
      completeChangePassword(
        {
          oldPassword: 'wrong-password',
          salt: signup.salt,
          argon2Params: signup.argon2Params,
          wrappedPrivateKeys: signup.wrappedPrivateKeys,
          userId: USER_ID,
          newPassword: 'new-password',
        },
        () => {},
      ),
    ).rejects.toThrow()
  })

  it('reports 4 progress steps: the old-password unwrap, then wrapNewCredentials’s own 3', async () => {
    const signup = await generateSignupMaterial(USER_ID, 'original-password', () => {})

    const steps: { step: number; totalSteps: number }[] = []
    await completeChangePassword(
      {
        oldPassword: 'original-password',
        salt: signup.salt,
        argon2Params: signup.argon2Params,
        wrappedPrivateKeys: signup.wrappedPrivateKeys,
        userId: USER_ID,
        newPassword: 'new-password',
      },
      (event) => {
        steps.push({ step: event.step, totalSteps: event.totalSteps })
      },
    )

    // Same shape as completeRecovery's 4 (its own upfront unwrap plus
    // wrapNewCredentials's 3) -- PR #132 review caught an earlier draft
    // that left this unwrap uncounted at 3, which silently changed
    // SignupProgressStep's total mid-flow (the exact PR #129 regression its
    // own doc comment warns against).
    expect(steps).toEqual([
      { step: 1, totalSteps: 4 },
      { step: 2, totalSteps: 4 },
      { step: 3, totalSteps: 4 },
      { step: 4, totalSteps: 4 },
    ])
  })
})

// Issue #34: proves signGroupCreation's output actually verifies/unwraps
// against the SAME keypair completeLogin unwraps from a real signup -- the
// gap the vector tests alone don't cover, since those exercise
// trustAnchorPayload/roleGrantPayload/memberWrapAAD in isolation against
// fixed inputs, never against a keypair that came out of a real
// signup -> login round trip the way worker.ts's liveKeys cache actually
// does.
describe('group creation signing', () => {
  it('signs a verifiable trust anchor and root grant, and wraps a recoverable group key', async () => {
    const signup = await generateSignupMaterial(USER_ID, 'group-creator-password', () => {})

    const { keys } = await completeLogin({
      password: 'group-creator-password',
      salt: signup.salt,
      argon2Params: signup.argon2Params,
      wrappedPrivateKeys: signup.wrappedPrivateKeys,
      userId: USER_ID,
      nonce: Buffer.from([1, 2, 3, 4]).toString('base64'),
    })
    expect(keys.userId).toBe(USER_ID)

    const groupId = 'group-uuid-test-1'
    const groupKey = new Uint8Array(32).fill(7)

    const result = await signGroupCreation(keys, groupId, groupKey)

    const anchorPayload = trustAnchorPayload(USER_ID, keys.signingKey.publicKey, groupId)
    expect(
      verifyRecord(
        keys.signingKey.publicKey,
        ed25519.SigningContext.TrustAnchor,
        anchorPayload,
        base64ToBytes(result.trustAnchorSignature),
      ),
    ).toBe(true)

    expect(result.rootGrantSortKey).toContain(`GRANT#${USER_ID}#`)
    const grantPayload = roleGrantPayload(groupId, USER_ID, 'admin', result.rootGrantSortKey, '')
    expect(
      verifyRecord(
        keys.signingKey.publicKey,
        ed25519.SigningContext.RoleGrant,
        grantPayload,
        base64ToBytes(result.rootGrantSignature),
      ),
    ).toBe(true)

    // The creator can unwrap their own wrapped group key with their own
    // wrapping private key and the correct AAD -- the actual round trip
    // this whole function exists to make possible, and the bug this test
    // was added to catch: an earlier draft dropped groupKeyWrapped's
    // kemCiphertext entirely, which made this unwrap always fail.
    const wrapAAD = memberWrapAAD(groupId, USER_ID, 0)
    const unwrapped = await hybridUnwrap(
      keys.wrappingKey,
      {
        kemCiphertext: base64ToBytes(result.groupKeyWrapped.kemCiphertext),
        nonce: base64ToBytes(result.groupKeyWrapped.nonce),
        ciphertext: base64ToBytes(result.groupKeyWrapped.ciphertext),
      },
      wrapAAD,
    )
    expect(unwrapped).toEqual(groupKey)

    // Unwrapping under a DIFFERENT group id's AAD must fail -- proves the
    // wrap is actually bound to this group and member, not merely present.
    const wrongAad = memberWrapAAD('a-different-group', USER_ID, 0)
    await expect(
      hybridUnwrap(
        keys.wrappingKey,
        {
          kemCiphertext: base64ToBytes(result.groupKeyWrapped.kemCiphertext),
          nonce: base64ToBytes(result.groupKeyWrapped.nonce),
          ciphertext: base64ToBytes(result.groupKeyWrapped.ciphertext),
        },
        wrongAad,
      ),
    ).rejects.toThrow()
  })
})

// Issue #35: decryptGroupNames is the group-list read path's counterpart to
// signGroupCreation's write path -- this proves it actually recovers a
// name/description that was wrapped/encrypted the same way a real private
// group's META and the member's own MEMBER# item would be, and that one
// corrupt entry in a batch does not take down the rest (DecryptGroupNames
// Response's own doc comment on the protocol side).
describe('decryptGroupNames', () => {
  async function realMemberKeys() {
    const signup = await generateSignupMaterial(USER_ID, 'group-member-password', () => {})
    const { keys } = await completeLogin({
      password: 'group-member-password',
      salt: signup.salt,
      argon2Params: signup.argon2Params,
      wrappedPrivateKeys: signup.wrappedPrivateKeys,
      userId: USER_ID,
      nonce: Buffer.from([9, 9, 9, 9]).toString('base64'),
    })
    return keys
  }

  // signGroupCreation wraps groupKey at Generation 0 -- the only generation
  // this codebase can produce today (rotation is #78, unbuilt) -- so every
  // caller here uses generation 0 throughout, matching the wrap this
  // function produces.
  async function setUpMemberWithGroup(
    groupId: string,
    groupKey: Uint8Array,
    existingKeys?: Awaited<ReturnType<typeof realMemberKeys>>,
  ) {
    const keys = existingKeys ?? (await realMemberKeys())
    // signGroupCreation is reused purely for its wrap of groupKey to this
    // member's own wrapping key under memberWrapAAD -- the exact shape a
    // real MEMBER# item's WrappedGroupKey has, whether this member created
    // the group or merely joined it (the wrap itself doesn't know which).
    const signed = await signGroupCreation(keys, groupId, groupKey)
    return { keys, wrappedGroupKey: signed.groupKeyWrapped }
  }

  it('recovers the name and description a real wrap+encrypt produced', async () => {
    const groupId = 'group-uuid-test-2'
    const generation = 0
    const groupKey = new Uint8Array(32).fill(3)
    const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)

    const nameEnc = await encrypt(
      groupKey,
      new TextEncoder().encode('Roof Group'),
      groupNameAAD(groupId, 'NAME', generation),
    )
    const descEnc = await encrypt(
      groupKey,
      new TextEncoder().encode('Talking about the roof'),
      groupNameAAD(groupId, 'DESC', generation),
    )

    const results = await decryptGroupNames(keys, [
      {
        groupId,
        generation,
        nameGeneration: generation,
        wrappedGroupKey,
        nameCiphertext: {
          nonce: bytesToBase64(nameEnc.nonce),
          ciphertext: bytesToBase64(nameEnc.ciphertext),
        },
        descriptionCiphertext: {
          nonce: bytesToBase64(descEnc.nonce),
          ciphertext: bytesToBase64(descEnc.ciphertext),
        },
      },
    ])

    expect(results).toEqual([
      { groupId, name: 'Roof Group', description: 'Talking about the roof' },
    ])
  })

  // The chain tests mint real links with startGroupRotation (the code that
  // writes them in production), so a walk that disagrees with the writer on the
  // key, the AAD or the direction fails here rather than against a fixture.
  async function rotatedGroup(rotations: number) {
    const groupId = 'group-uuid-test-chain'
    const keyAtGeneration0 = new Uint8Array(32).fill(8)
    const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, keyAtGeneration0)
    const fromWire = (w: { kemCiphertext: string; nonce: string; ciphertext: string }) => ({
      kemCiphertext: base64ToBytes(w.kemCiphertext),
      nonce: base64ToBytes(w.nonce),
      ciphertext: base64ToBytes(w.ciphertext),
    })
    let own = wrappedGroupKey
    const chain: { generation: number; wrapped: { nonce: string; ciphertext: string } }[] = []
    for (let generation = 0; generation < rotations; generation++) {
      const step = await startGroupRotation(keys, groupId, fromWire(own), generation, 'subject-id')
      chain.push({ generation, wrapped: step.link })
      own = step.removerWrappedKey
    }
    const enc = async (field: 'NAME' | 'DESC', text: string, generation: number) => {
      const sealed = await encrypt(
        keyAtGeneration0,
        new TextEncoder().encode(text),
        groupNameAAD(groupId, field, generation),
      )
      return { nonce: bytesToBase64(sealed.nonce), ciphertext: bytesToBase64(sealed.ciphertext) }
    }
    const entry = {
      groupId,
      generation: rotations,
      nameGeneration: 0,
      wrappedGroupKey: own,
      nameCiphertext: await enc('NAME', 'Renamed', 0),
      descriptionCiphertext: await enc('DESC', 'Described', 0),
    }
    return { keys, entry, chain }
  }

  it('walks the chain back to the generation the name was sealed under', async () => {
    const { keys, entry, chain } = await rotatedGroup(2)
    expect(await decryptGroupNames(keys, [{ ...entry, chain }])).toEqual([
      { groupId: entry.groupId, name: 'Renamed', description: 'Described' },
    ])
  })

  it('accepts the links in any order', async () => {
    const { keys, entry, chain } = await rotatedGroup(2)
    expect(await decryptGroupNames(keys, [{ ...entry, chain: [...chain].reverse() }])).toEqual([
      { groupId: entry.groupId, name: 'Renamed', description: 'Described' },
    ])
  })

  it('reports the name unreadable when a link is missing', async () => {
    const { keys, entry, chain } = await rotatedGroup(2)
    const gap = chain.filter((l) => l.generation !== 0)
    expect(await decryptGroupNames(keys, [{ ...entry, chain: gap }])).toEqual([
      { groupId: entry.groupId, name: null, description: null },
    ])
    expect(await decryptGroupNames(keys, [entry])).toEqual([
      { groupId: entry.groupId, name: null, description: null },
    ])
  })

  it('reports the name unreadable when a link was tampered with or relabeled', async () => {
    const { keys, entry, chain } = await rotatedGroup(2)
    const flipped = chain.map((l) =>
      l.generation === 1
        ? { ...l, wrapped: { ...l.wrapped, ciphertext: bytesToBase64(new Uint8Array(48)) } }
        : l,
    )
    expect(await decryptGroupNames(keys, [{ ...entry, chain: flipped }])).toEqual([
      { groupId: entry.groupId, name: null, description: null },
    ])
    // Swapping the two links' generations breaks their AAD binding.
    const relabeled = chain.map((l) => ({ ...l, generation: 1 - l.generation }))
    expect(await decryptGroupNames(keys, [{ ...entry, chain: relabeled }])).toEqual([
      { groupId: entry.groupId, name: null, description: null },
    ])
  })

  it('does not use the member generation as the name generation', async () => {
    const { keys, entry, chain } = await rotatedGroup(2)
    // Claiming the name is at the member's own generation skips the walk and
    // must fail, not succeed with the wrong key.
    expect(await decryptGroupNames(keys, [{ ...entry, nameGeneration: 2, chain }])).toEqual([
      { groupId: entry.groupId, name: null, description: null },
    ])
  })

  it('reports a name from a newer generation than the member holds as unreadable', async () => {
    const { keys, entry, chain } = await rotatedGroup(2)
    expect(
      await decryptGroupNames(keys, [{ ...entry, generation: 0, nameGeneration: 2, chain }]),
    ).toEqual([{ groupId: entry.groupId, name: null, description: null }])
  })

  it('encryptGroupText output round-trips through decryptGroupNames', async () => {
    const groupId = 'group-uuid-test-edit'
    const groupKey = new Uint8Array(32).fill(9)
    const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)

    const sealed = await encryptGroupText(keys, {
      groupId,
      generation: 0,
      nameGeneration: 0,
      wrappedGroupKey,
      name: 'New Name',
      description: 'New description',
    })
    expect(
      await decryptGroupNames(keys, [
        { groupId, generation: 0, nameGeneration: 0, wrappedGroupKey, ...sealed },
      ]),
    ).toEqual([{ groupId, name: 'New Name', description: 'New description' }])

    // Fresh nonce per call: identical plaintext must not reuse one.
    const again = await encryptGroupText(keys, {
      groupId,
      generation: 0,
      nameGeneration: 0,
      wrappedGroupKey,
      name: 'New Name',
      description: 'New description',
    })
    expect(again.nameCiphertext.nonce).not.toEqual(sealed.nameCiphertext.nonce)
  })

  it('encryptGroupText rejects rather than returning half a result on a bad wrap', async () => {
    const groupId = 'group-uuid-test-edit-bad'
    const { keys } = await setUpMemberWithGroup(groupId, new Uint8Array(32).fill(10))
    const other = await setUpMemberWithGroup('some-other-group', new Uint8Array(32).fill(11), keys)

    // A wrap made for a different group id fails the member-wrap AAD.
    await expect(
      encryptGroupText(keys, {
        groupId,
        generation: 0,
        nameGeneration: 0,
        wrappedGroupKey: other.wrappedGroupKey,
        name: 'x',
        description: 'y',
      }),
    ).rejects.toThrow()
  })

  describe('openComments (#44)', () => {
    const groupId = 'group-uuid-test-comments'
    const postId = `${groupId}#2026-10-28#00112233445566ff`
    const at = '2026-10-28T12:34:56.789Z'

    async function sealRawComment(
      groupKey: Uint8Array,
      path: string,
      generation: number,
      text: string,
    ) {
      const sealed = await encrypt(
        groupKey,
        encodeComment({ text, at }),
        commentAAD(postId, path, generation),
      )
      return {
        path,
        generation,
        nonce: bytesToBase64(sealed.nonce),
        ciphertext: bytesToBase64(sealed.ciphertext),
      }
    }

    it('opens what was sealed, in request order, one result per comment', async () => {
      const groupKey = new Uint8Array(32).fill(51)
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)
      const a = await sealRawComment(groupKey, '0001', 0, 'first')
      const b = await sealRawComment(groupKey, '0001.0001', 0, 'a reply')
      expect(
        await openComments(keys, {
          groupId,
          postId,
          generation: 0,
          wrappedGroupKey,
          comments: [b, a],
        }),
      ).toEqual([
        { kind: 'opened', text: 'a reply', at },
        { kind: 'opened', text: 'first', at },
      ])
    })

    it("passes an edited comment's editedAt through, and none for an unedited one (#45)", async () => {
      const groupKey = new Uint8Array(32).fill(56)
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)
      const editedAt = '2026-10-30T08:00:00.000Z'
      const sealed = await encrypt(
        groupKey,
        encodeComment({ text: 'changed', at, editedAt }),
        commentAAD(postId, '0001', 0),
      )
      const plain = await sealRawComment(groupKey, '0002', 0, 'as written')
      const out = await openComments(keys, {
        groupId,
        postId,
        generation: 0,
        wrappedGroupKey,
        comments: [
          {
            path: '0001',
            generation: 0,
            nonce: bytesToBase64(sealed.nonce),
            ciphertext: bytesToBase64(sealed.ciphertext),
          },
          plain,
        ],
      })
      expect(out).toEqual([
        { kind: 'opened', text: 'changed', at, editedAt },
        { kind: 'opened', text: 'as written', at },
      ])
      expect('editedAt' in out[1]!).toBe(false)
    })

    it('shows a comment that does not open as unreadable and still opens the rest', async () => {
      const groupKey = new Uint8Array(32).fill(52)
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)
      const good = await sealRawComment(groupKey, '0001', 0, 'good')
      const other = await sealRawComment(groupKey, '0002', 0, 'other')
      const flipped = base64ToBytes(good.ciphertext)
      flipped[0] = flipped[0]! ^ 1
      const out = await openComments(keys, {
        groupId,
        postId,
        generation: 0,
        wrappedGroupKey,
        comments: [
          { ...good, nonce: other.nonce }, // the nonce is not signed
          { ...good, ciphertext: bytesToBase64(flipped) },
          { ...good, path: '0002' }, // moved to another path
          { ...good, generation: 1 }, // claims another generation (also not derivable)
          { ...good, nonce: '***' },
          good,
        ],
      })
      expect(out.map((o) => o.kind)).toEqual([
        'unreadable',
        'unreadable',
        'unreadable',
        'unreadable',
        'unreadable',
        'opened',
      ])
    })

    it('does not open a comment under another post', async () => {
      const groupKey = new Uint8Array(32).fill(53)
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)
      const c = await sealRawComment(groupKey, '0001', 0, 'hello')
      const out = await openComments(keys, {
        groupId,
        postId: `${groupId}#2026-10-29#00112233445566ff`,
        generation: 0,
        wrappedGroupKey,
        comments: [c],
      })
      expect(out).toEqual([{ kind: 'unreadable' }])
    })

    it('opens an older generation through the chain', async () => {
      const key0 = new Uint8Array(32).fill(54)
      const key1 = new Uint8Array(32).fill(55)
      const { keys } = await setUpMemberWithGroup(groupId, key0)
      const wrapped1 = await hybridWrap(
        keys.wrappingKey.publicKey,
        key1,
        memberWrapAAD(groupId, keys.userId, 1),
      )
      const link0 = await encrypt(key1, key0, genKeyAAD(groupId, 0))
      const own1 = {
        kemCiphertext: bytesToBase64(wrapped1.kemCiphertext),
        nonce: bytesToBase64(wrapped1.nonce),
        ciphertext: bytesToBase64(wrapped1.ciphertext),
      }
      const chain = [
        {
          generation: 0,
          wrapped: {
            nonce: bytesToBase64(link0.nonce),
            ciphertext: bytesToBase64(link0.ciphertext),
          },
        },
      ]
      const old = await sealRawComment(key0, '0001', 0, 'old')
      const req = { groupId, postId, generation: 1, wrappedGroupKey: own1, comments: [old] }
      expect(await openComments(keys, { ...req, chain })).toEqual([
        { kind: 'opened', text: 'old', at },
      ])
      expect(await openComments(keys, req)).toEqual([{ kind: 'unreadable' }])
    })
  })

  describe('openPosts (#43)', () => {
    const groupId = 'group-uuid-test-open'
    const now = new Date('2026-10-28T12:34:56.789Z')

    function asRequest(sealed: Awaited<ReturnType<typeof sealPost>>) {
      return {
        sortKey: sealed.sortKey,
        generation: sealed.generation,
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
      }
    }

    it('opens what sealPost sealed, in request order, one result per post', async () => {
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(
        groupId,
        new Uint8Array(32).fill(41),
      )
      const base = { groupId, generation: 0, postGeneration: 0, wrappedGroupKey }
      const a = await sealPost(keys, { ...base, title: 'first', body: 'one' }, now)
      const b = await sealPost(keys, { ...base, title: 'second', body: 'two' }, now)
      const out = await openPosts(keys, {
        groupId,
        generation: 0,
        wrappedGroupKey,
        posts: [asRequest(b), asRequest(a)],
      })
      expect(out).toEqual([
        { kind: 'opened', title: 'second', body: 'two', at: '2026-10-28T12:34:56.789Z' },
        { kind: 'opened', title: 'first', body: 'one', at: '2026-10-28T12:34:56.789Z' },
      ])
    })

    it("passes an edited post's editedAt through (#45)", async () => {
      const groupKey = new Uint8Array(32).fill(43)
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)
      const sortKey = 'POST#2026-10-28#00112233445566ff'
      const content = {
        title: 't',
        body: 'b',
        at: '2026-10-28T12:34:56.789Z',
        editedAt: '2026-10-30T08:00:00.000Z',
      }
      const sealed = await encrypt(groupKey, encodePost(content), postAAD(groupId, sortKey, 0))
      const out = await openPosts(keys, {
        groupId,
        generation: 0,
        wrappedGroupKey,
        posts: [
          {
            sortKey,
            generation: 0,
            nonce: bytesToBase64(sealed.nonce),
            ciphertext: bytesToBase64(sealed.ciphertext),
          },
        ],
      })
      expect(out).toEqual([{ kind: 'opened', ...content }])
    })

    it('shows a post that does not open as unreadable and still opens the rest', async () => {
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(
        groupId,
        new Uint8Array(32).fill(42),
      )
      const base = { groupId, generation: 0, postGeneration: 0, wrappedGroupKey }
      const good = await sealPost(keys, { ...base, title: 'good', body: 'ok' }, now)
      const other = await sealPost(keys, { ...base, title: 'x', body: 'y' }, now)
      const flipped = base64ToBytes(good.ciphertext)
      flipped[0] = flipped[0]! ^ 1
      const out = await openPosts(keys, {
        groupId,
        generation: 0,
        wrappedGroupKey,
        posts: [
          // The nonce is not signed, so a swapped one is a validly signed post that will not open.
          { ...asRequest(good), nonce: other.nonce },
          // Altered ciphertext.
          { ...asRequest(good), ciphertext: bytesToBase64(flipped) },
          // Relocated: another address, same bytes.
          { ...asRequest(good), sortKey: 'POST#2026-10-28#0000000000000000' },
          // Garbage that is not base64.
          { ...asRequest(good), nonce: '***' },
          asRequest(good),
        ],
      })
      expect(out.map((o) => o.kind)).toEqual([
        'unreadable',
        'unreadable',
        'unreadable',
        'unreadable',
        'opened',
      ])
    })

    it('opens an older generation through the chain, and a newer one is unreadable', async () => {
      const key0 = new Uint8Array(32).fill(43)
      const key1 = new Uint8Array(32).fill(44)
      const { keys, wrappedGroupKey: wrapped0 } = await setUpMemberWithGroup(groupId, key0)
      const wrapped1 = await hybridWrap(
        keys.wrappingKey.publicKey,
        key1,
        memberWrapAAD(groupId, keys.userId, 1),
      )
      const link0 = await encrypt(key1, key0, genKeyAAD(groupId, 0))
      const own1 = {
        kemCiphertext: bytesToBase64(wrapped1.kemCiphertext),
        nonce: bytesToBase64(wrapped1.nonce),
        ciphertext: bytesToBase64(wrapped1.ciphertext),
      }
      const chain = [
        {
          generation: 0,
          wrapped: {
            nonce: bytesToBase64(link0.nonce),
            ciphertext: bytesToBase64(link0.ciphertext),
          },
        },
      ]
      const old = await sealPost(
        keys,
        {
          groupId,
          generation: 0,
          postGeneration: 0,
          wrappedGroupKey: wrapped0,
          title: 'old',
          body: '',
        },
        now,
      )
      // The caller holds generation 1 only; a generation-2 post cannot be opened by walking forward.
      const future = { ...asRequest(old), generation: 2 }
      const out = await openPosts(keys, {
        groupId,
        generation: 1,
        wrappedGroupKey: own1,
        chain,
        posts: [asRequest(old), future],
      })
      expect(out.map((o) => o.kind)).toEqual(['opened', 'unreadable'])
      // Without the link, generation 0 is out of reach.
      const noChain = await openPosts(keys, {
        groupId,
        generation: 1,
        wrappedGroupKey: own1,
        posts: [asRequest(old)],
      })
      expect(noChain).toEqual([{ kind: 'unreadable' }])
    })

    it('rejects, rather than reporting every post unreadable, when the caller own entry does not open', async () => {
      const { keys } = await setUpMemberWithGroup(groupId, new Uint8Array(32).fill(45))
      const other = await setUpMemberWithGroup(
        'some-other-group',
        new Uint8Array(32).fill(46),
        keys,
      )
      await expect(
        openPosts(keys, {
          groupId,
          generation: 0,
          wrappedGroupKey: other.wrappedGroupKey,
          posts: [],
        }),
      ).rejects.toThrow()
    })
  })

  describe('sealPost (#42)', () => {
    const groupId = 'group-uuid-test-post'
    const now = new Date('2026-10-28T12:34:56.789Z')

    async function openPost(
      groupKey: Uint8Array,
      sealed: Awaited<ReturnType<typeof sealPost>>,
      aad = postAAD(groupId, sealed.sortKey, sealed.generation),
    ) {
      return decodePost(
        await decrypt(groupKey, base64ToBytes(sealed.nonce), base64ToBytes(sealed.ciphertext), aad),
      )
    }

    function signatureVerifies(
      keys: Awaited<ReturnType<typeof setUpMemberWithGroup>>['keys'],
      sealed: Awaited<ReturnType<typeof sealPost>>,
      over: { sortKey?: string; generation?: number; day?: string; ciphertext?: Uint8Array } = {},
    ): boolean {
      return verifyRecord(
        keys.signingKey.publicKey,
        ed25519.SigningContext.Post,
        signedPayload(
          keys.userId,
          groupId,
          over.sortKey ?? sealed.sortKey,
          over.generation ?? sealed.generation,
          over.day ?? '2026-10-28',
          over.ciphertext ?? base64ToBytes(sealed.ciphertext),
        ),
        base64ToBytes(sealed.signature),
      )
    }

    it('seals title, body and the exact time under the address, and signs the address', async () => {
      const groupKey = new Uint8Array(32).fill(21)
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)
      const sealed = await sealPost(
        keys,
        { groupId, generation: 0, postGeneration: 0, wrappedGroupKey, title: 'Hi', body: 'There' },
        now,
      )
      expect(sealed.sortKey).toMatch(/^POST#2026-10-28#[0-9a-f]{16}$/)
      expect(sealed.generation).toBe(0)
      expect(await openPost(groupKey, sealed)).toEqual({
        title: 'Hi',
        body: 'There',
        at: '2026-10-28T12:34:56.789Z',
      })
      expect(signatureVerifies(keys, sealed)).toBe(true)

      // Each binding is real: a relocated or altered post does not verify or open.
      const other = 'POST#2026-10-28#0000000000000000'
      expect(signatureVerifies(keys, sealed, { sortKey: other })).toBe(false)
      expect(signatureVerifies(keys, sealed, { generation: 1 })).toBe(false)
      expect(signatureVerifies(keys, sealed, { day: '2026-10-29' })).toBe(false)
      expect(signatureVerifies(keys, sealed, { ciphertext: new Uint8Array(40) })).toBe(false)
      await expect(
        openPost(groupKey, sealed, postAAD(groupId, other, sealed.generation)),
      ).rejects.toThrow()
      await expect(
        openPost(groupKey, sealed, postAAD(groupId, sealed.sortKey, sealed.generation + 1)),
      ).rejects.toThrow()
    })

    it('takes a fresh sort key and IV every time', async () => {
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(
        groupId,
        new Uint8Array(32).fill(22),
      )
      const req = {
        groupId,
        generation: 0,
        postGeneration: 0,
        wrappedGroupKey,
        title: 'a',
        body: 'b',
      }
      const [x, y] = [await sealPost(keys, req, now), await sealPost(keys, req, now)]
      expect(x.nonce).not.toEqual(y.nonce)
      expect(x.sortKey).not.toEqual(y.sortKey)
    })

    it('walks the chain down when the caller is ahead of the generation new posts use', async () => {
      // Mid-rotation: the caller's entry is at generation 1, new posts use generation 0.
      const key0 = new Uint8Array(32).fill(23)
      const key1 = new Uint8Array(32).fill(24)
      const { keys } = await setUpMemberWithGroup(groupId, key0)
      const wrapped1 = await hybridWrap(
        keys.wrappingKey.publicKey,
        key1,
        memberWrapAAD(groupId, keys.userId, 1),
      )
      const link0 = await encrypt(key1, key0, genKeyAAD(groupId, 0))
      const wrappedGroupKey = {
        kemCiphertext: bytesToBase64(wrapped1.kemCiphertext),
        nonce: bytesToBase64(wrapped1.nonce),
        ciphertext: bytesToBase64(wrapped1.ciphertext),
      }
      const chain = [
        {
          generation: 0,
          wrapped: {
            nonce: bytesToBase64(link0.nonce),
            ciphertext: bytesToBase64(link0.ciphertext),
          },
        },
      ]
      const req = {
        groupId,
        generation: 1,
        postGeneration: 0,
        wrappedGroupKey,
        chain,
        title: 't',
        body: 'b',
      }
      const sealed = await sealPost(keys, req, now)
      expect(sealed.generation).toBe(0)
      expect((await openPost(key0, sealed)).title).toBe('t')
      // Without the link the walk cannot reach generation 0.
      await expect(sealPost(keys, { ...req, chain: [] }, now)).rejects.toThrow()
    })

    it('rejects a wrap made for another group', async () => {
      const { keys } = await setUpMemberWithGroup(groupId, new Uint8Array(32).fill(25))
      const other = await setUpMemberWithGroup(
        'some-other-group',
        new Uint8Array(32).fill(26),
        keys,
      )
      await expect(
        sealPost(
          keys,
          {
            groupId,
            generation: 0,
            postGeneration: 0,
            wrappedGroupKey: other.wrappedGroupKey,
            title: 'a',
            body: 'b',
          },
          now,
        ),
      ).rejects.toThrow()
    })
  })

  describe('sealPostEdit (#45)', () => {
    const groupId = 'group-uuid-test-post-edit'
    const sortKey = 'POST#2026-10-28#00112233445566ff'
    const at = '2026-10-28T12:34:56.789Z'

    async function setup(fill: number) {
      const groupKey = new Uint8Array(32).fill(fill)
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)
      const base = { groupId, generation: 0, postGeneration: 0, wrappedGroupKey, sortKey, at }
      const author = { signingPublicKey: bytesToBase64(keys.signingKey.publicKey), keyChanges: [] }
      const open = async (sealed: { nonce: string; ciphertext: string }) =>
        decodePost(
          await decrypt(
            groupKey,
            base64ToBytes(sealed.nonce),
            base64ToBytes(sealed.ciphertext),
            postAAD(groupId, sortKey, 0),
          ),
        )
      const verdict = (sealed: Awaited<ReturnType<typeof sealPostEdit>>) =>
        checkPostSignature({
          groupId,
          authorUserId: keys.userId,
          sortKey,
          generation: 0,
          ciphertext: sealed.ciphertext,
          signature: sealed.signature,
          signedDay: sealed.signedDay,
          author,
        }).kind
      return { keys, base, open, verdict }
    }

    it('keeps the sort key and original time, adds the edit time and signs the edit day', async () => {
      const { keys, base, open, verdict } = await setup(81)
      const now = new Date('2026-10-30T08:00:01.002Z')
      const first = await sealPost(keys, { ...base, title: 'a', body: 'b' }, new Date(at))
      const edited = await sealPostEdit(keys, { ...base, title: 'new', body: 'text' }, now)
      expect(edited.sortKey).toBe(sortKey)
      expect(edited.signedDay).toBe('2026-10-30')
      expect(edited.nonce).not.toBe(first.nonce)
      const content = await open(edited)
      expect(content).toEqual({ title: 'new', body: 'text', at, editedAt: now.toISOString() })
      expect(
        postTimeSuspect({ sortKey, signedDay: edited.signedDay, at, editedAt: content.editedAt }),
      ).toBe(false)
      expect(verdict(edited)).toBe('valid')
    })

    it('signs the filing day when the clock runs behind it, so the server and readers accept the edit', async () => {
      const { keys, base, open, verdict } = await setup(82)
      // Today is the day BEFORE the post was filed (a slow clock).
      const edited = await sealPostEdit(
        keys,
        { ...base, title: 't', body: 'b' },
        new Date('2026-10-27T23:00:00.000Z'),
      )
      expect(edited.signedDay).toBe('2026-10-28')
      const content = await open(edited)
      // Never before the original time, and on the signed day.
      expect(content.editedAt).toBe(at)
      expect(
        postTimeSuspect({ sortKey, signedDay: edited.signedDay, at, editedAt: content.editedAt }),
      ).toBe(false)
      expect(verdict(edited)).toBe('valid')
    })

    it('edits on the filing day itself: signed that day, edit time is now', async () => {
      const { keys, base, open, verdict } = await setup(83)
      const now = new Date('2026-10-28T20:00:00.000Z')
      const edited = await sealPostEdit(keys, { ...base, title: 't', body: 'b' }, now)
      expect(edited.signedDay).toBe('2026-10-28')
      expect((await open(edited)).editedAt).toBe(now.toISOString())
      expect(verdict(edited)).toBe('valid')
    })

    it('keeps the edit time from going before the original time on the same day', async () => {
      const { keys, base, open } = await setup(84)
      // The clock reads earlier in the filing day than the post was written.
      const edited = await sealPostEdit(
        keys,
        { ...base, title: 't', body: 'b' },
        new Date('2026-10-28T01:00:00.000Z'),
      )
      expect((await open(edited)).editedAt).toBe(at)
    })

    it('refuses something that is not a post sort key', async () => {
      const { keys, base } = await setup(85)
      for (const bad of ['', 'CMT#0001', 'POST#2026-10-28#xyz', 'POST#today#00112233445566ff']) {
        await expect(
          sealPostEdit(keys, { ...base, sortKey: bad, title: 't', body: 'b' }, new Date(at)),
        ).rejects.toThrow()
      }
    })
  })

  describe('sealComment (#44)', () => {
    const groupId = 'group-uuid-test-seal-comment'
    const postId = `${groupId}#2026-10-28#00112233445566ff`
    const now = new Date('2026-10-28T12:34:56.789Z')

    it('round trips through openComments and checkCommentSignature', async () => {
      const groupKey = new Uint8Array(32).fill(61)
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)
      const sealed = await sealComment(
        keys,
        {
          groupId,
          postId,
          path: '0001.0002',
          generation: 0,
          commentGeneration: 0,
          wrappedGroupKey,
          text: 'hello\nthere',
        },
        now,
      )
      expect(sealed.path).toBe('0001.0002')
      expect(sealed.signedDay).toBe('2026-10-28')
      const open = await openComments(keys, {
        groupId,
        postId,
        generation: 0,
        wrappedGroupKey,
        comments: [sealed],
      })
      expect(open).toEqual([{ kind: 'opened', text: 'hello\nthere', at: now.toISOString() }])

      const author = {
        signingPublicKey: bytesToBase64(keys.signingKey.publicKey),
        keyChanges: [],
      }
      const check = (over: Partial<Parameters<typeof checkCommentSignature>[0]> = {}) =>
        checkCommentSignature({
          groupId,
          authorUserId: keys.userId,
          path: sealed.path,
          generation: sealed.generation,
          signedDay: sealed.signedDay,
          ciphertext: sealed.ciphertext,
          signature: sealed.signature,
          author,
          ...over,
        }).kind
      expect(check()).toBe('valid')
      // Each binding is real: a moved, re-dated or altered comment does not verify.
      expect(check({ path: '0001.0003' })).toBe('invalid')
      expect(check({ generation: 1 })).toBe('invalid')
      expect(check({ signedDay: '2026-10-29' })).toBe('invalid')
      expect(check({ ciphertext: bytesToBase64(new Uint8Array(40)) })).toBe('invalid')
    })

    it('does not open under another post or another path', async () => {
      const groupKey = new Uint8Array(32).fill(62)
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)
      const sealed = await sealComment(
        keys,
        {
          groupId,
          postId,
          path: '0001',
          generation: 0,
          commentGeneration: 0,
          wrappedGroupKey,
          text: 'x',
        },
        now,
      )
      const req = { groupId, generation: 0, wrappedGroupKey }
      expect(
        await openComments(keys, {
          ...req,
          postId: `${groupId}#2026-10-29#00112233445566ff`,
          comments: [sealed],
        }),
      ).toEqual([{ kind: 'unreadable' }])
      expect(
        await openComments(keys, { ...req, postId, comments: [{ ...sealed, path: '0002' }] }),
      ).toEqual([{ kind: 'unreadable' }])
    })

    it('takes a fresh IV every time and walks the chain down mid-rotation', async () => {
      const key0 = new Uint8Array(32).fill(63)
      const key1 = new Uint8Array(32).fill(64)
      const { keys } = await setUpMemberWithGroup(groupId, key0)
      const wrapped1 = await hybridWrap(
        keys.wrappingKey.publicKey,
        key1,
        memberWrapAAD(groupId, keys.userId, 1),
      )
      const link0 = await encrypt(key1, key0, genKeyAAD(groupId, 0))
      const wrappedGroupKey = {
        kemCiphertext: bytesToBase64(wrapped1.kemCiphertext),
        nonce: bytesToBase64(wrapped1.nonce),
        ciphertext: bytesToBase64(wrapped1.ciphertext),
      }
      const chain = [
        {
          generation: 0,
          wrapped: {
            nonce: bytesToBase64(link0.nonce),
            ciphertext: bytesToBase64(link0.ciphertext),
          },
        },
      ]
      const req = {
        groupId,
        postId,
        path: '0001',
        generation: 1,
        commentGeneration: 0,
        wrappedGroupKey,
        chain,
        text: 't',
      }
      const [x, y] = [await sealComment(keys, req, now), await sealComment(keys, req, now)]
      expect(x.generation).toBe(0)
      expect(x.nonce).not.toEqual(y.nonce)
      expect(
        await openComments(keys, {
          groupId,
          postId,
          generation: 1,
          wrappedGroupKey,
          chain,
          comments: [x],
        }),
      ).toEqual([{ kind: 'opened', text: 't', at: now.toISOString() }])
      // Without the link the walk cannot reach generation 0.
      await expect(sealComment(keys, { ...req, chain: [] }, now)).rejects.toThrow()
    })
  })

  describe('sealCommentEdit (#45)', () => {
    const groupId = 'group-uuid-test-seal-comment-edit'
    const postId = `${groupId}#2026-10-28#00112233445566ff`
    const wrote = new Date('2026-10-28T12:34:56.789Z')
    const edited = new Date('2026-10-30T08:00:01.002Z')

    it('keeps the original time, adds the edit time and signs the edit day over the same address', async () => {
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(
        groupId,
        new Uint8Array(32).fill(71),
      )
      const base = {
        groupId,
        postId,
        path: '0001.0002',
        generation: 0,
        commentGeneration: 0,
        wrappedGroupKey,
      }
      const first = await sealComment(keys, { ...base, text: 'before' }, wrote)
      const second = await sealCommentEdit(
        keys,
        { ...base, text: 'after', at: wrote.toISOString() },
        edited,
      )
      expect(second.path).toBe('0001.0002')
      expect(second.signedDay).toBe('2026-10-30')
      // A fresh nonce: the same key, address and generation sealed two plaintexts.
      expect(second.nonce).not.toBe(first.nonce)
      expect(
        await openComments(keys, {
          groupId,
          postId,
          generation: 0,
          wrappedGroupKey,
          comments: [second],
        }),
      ).toEqual([
        { kind: 'opened', text: 'after', at: wrote.toISOString(), editedAt: edited.toISOString() },
      ])
      const author = { signingPublicKey: bytesToBase64(keys.signingKey.publicKey), keyChanges: [] }
      const check = (over: Partial<Parameters<typeof checkCommentSignature>[0]> = {}) =>
        checkCommentSignature({
          groupId,
          authorUserId: keys.userId,
          path: second.path,
          generation: second.generation,
          signedDay: second.signedDay,
          ciphertext: second.ciphertext,
          signature: second.signature,
          author,
          ...over,
        }).kind
      expect(check()).toBe('valid')
      // Signed over the edit's day, not the original's.
      expect(check({ signedDay: '2026-10-28' })).toBe('invalid')
      expect(check({ path: '0001.0003' })).toBe('invalid')
    })

    it('is sealed under the generation new comments use, walking the chain down', async () => {
      const key0 = new Uint8Array(32).fill(72)
      const key1 = new Uint8Array(32).fill(73)
      const { keys } = await setUpMemberWithGroup(groupId, key0)
      const wrapped1 = await hybridWrap(
        keys.wrappingKey.publicKey,
        key1,
        memberWrapAAD(groupId, keys.userId, 1),
      )
      const link0 = await encrypt(key1, key0, genKeyAAD(groupId, 0))
      const wrappedGroupKey = {
        kemCiphertext: bytesToBase64(wrapped1.kemCiphertext),
        nonce: bytesToBase64(wrapped1.nonce),
        ciphertext: bytesToBase64(wrapped1.ciphertext),
      }
      const chain = [
        {
          generation: 0,
          wrapped: {
            nonce: bytesToBase64(link0.nonce),
            ciphertext: bytesToBase64(link0.ciphertext),
          },
        },
      ]
      const req = {
        groupId,
        postId,
        path: '0001',
        generation: 1,
        commentGeneration: 0,
        wrappedGroupKey,
        chain,
        text: 't',
        at: wrote.toISOString(),
      }
      const sealed = await sealCommentEdit(keys, req, edited)
      expect(sealed.generation).toBe(0)
      expect(
        await openComments(keys, {
          groupId,
          postId,
          generation: 1,
          wrappedGroupKey,
          chain,
          comments: [sealed],
        }),
      ).toEqual([
        { kind: 'opened', text: 't', at: wrote.toISOString(), editedAt: edited.toISOString() },
      ])
      await expect(sealCommentEdit(keys, { ...req, chain: [] }, edited)).rejects.toThrow()
    })

    it('refuses an original time that is not a time rather than sealing something unreadable', async () => {
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(
        groupId,
        new Uint8Array(32).fill(74),
      )
      await expect(
        sealCommentEdit(
          keys,
          {
            groupId,
            postId,
            path: '0001',
            generation: 0,
            commentGeneration: 0,
            wrappedGroupKey,
            text: 'x',
            at: 'yesterday',
          },
          edited,
        ),
      ).rejects.toThrow()
    })
  })

  describe('sealReaction and openReactions (#46)', () => {
    const groupId = 'group-uuid-test-reactions'
    const postId = `${groupId}#2026-10-28#00112233445566ff`

    async function sealed(
      keys: Awaited<ReturnType<typeof setUpMemberWithGroup>>['keys'],
      wrappedGroupKey: Awaited<ReturnType<typeof setUpMemberWithGroup>>['wrappedGroupKey'],
      target: string,
      index: number,
    ) {
      const s = await sealReaction(keys, {
        groupId,
        postId,
        target,
        generation: 0,
        reactionGeneration: 0,
        wrappedGroupKey,
        index,
      })
      return { target, reactorUserId: keys.userId, ...s }
    }

    it('round trips every reaction in the table as a fixed 17-byte ciphertext', async () => {
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(
        groupId,
        new Uint8Array(32).fill(71),
      )
      for (const r of REACTIONS) {
        const x = await sealed(keys, wrappedGroupKey, '0001', r.index)
        expect(base64ToBytes(x.ciphertext).length).toBe(17)
        expect(
          await openReactions(keys, {
            groupId,
            postId,
            generation: 0,
            wrappedGroupKey,
            reactions: [x],
          }),
        ).toEqual([{ kind: 'opened', index: r.index }])
      }
    })

    it('refuses to seal 0 or an index the table does not have', async () => {
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(
        groupId,
        new Uint8Array(32).fill(72),
      )
      for (const index of [0, REACTIONS.length + 1, 255]) {
        await expect(sealed(keys, wrappedGroupKey, '0000', index)).rejects.toThrow()
      }
    })

    it('binds the post, the target, the reactor and the generation', async () => {
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(
        groupId,
        new Uint8Array(32).fill(73),
      )
      const x = await sealed(keys, wrappedGroupKey, '0001', 1)
      const open = (over: Partial<typeof x>, post = postId) =>
        openReactions(keys, {
          groupId,
          postId: post,
          generation: 0,
          wrappedGroupKey,
          reactions: [{ ...x, ...over }],
        })
      expect(await open({})).toEqual([{ kind: 'opened', index: 1 }])
      expect(await open({ target: '0002' })).toEqual([{ kind: 'unreadable' }])
      expect(await open({ target: '0000' })).toEqual([{ kind: 'unreadable' }])
      expect(await open({ reactorUserId: 'someone-else' })).toEqual([{ kind: 'unreadable' }])
      expect(await open({ generation: 1 })).toEqual([{ kind: 'unreadable' }])
      expect(await open({}, `${groupId}#2026-10-29#00112233445566ff`)).toEqual([
        { kind: 'unreadable' },
      ])
    })

    it('shows a byte it has no reaction for as unreadable and still opens the rest, in order', async () => {
      const groupKey = new Uint8Array(32).fill(74)
      const { keys, wrappedGroupKey } = await setUpMemberWithGroup(groupId, groupKey)
      const raw = async (bytes: number[]) => {
        const e = await encrypt(
          groupKey,
          new Uint8Array(bytes),
          reactionAAD(postId, '0001', keys.userId, 0),
        )
        return {
          target: '0001',
          reactorUserId: keys.userId,
          generation: 0,
          nonce: bytesToBase64(e.nonce),
          ciphertext: bytesToBase64(e.ciphertext),
        }
      }
      const good = await sealed(keys, wrappedGroupKey, '0001', 3)
      const out = await openReactions(keys, {
        groupId,
        postId,
        generation: 0,
        wrappedGroupKey,
        reactions: [
          await raw([0]),
          await raw([REACTIONS.length + 1]),
          await raw([1, 1]),
          await raw([]),
          { ...good, nonce: '***' },
          good,
        ],
      })
      expect(out.map((o) => o.kind)).toEqual([
        'unreadable',
        'unreadable',
        'unreadable',
        'unreadable',
        'unreadable',
        'opened',
      ])
    })

    it('takes a fresh IV every time and walks the chain down mid-rotation', async () => {
      const key0 = new Uint8Array(32).fill(75)
      const key1 = new Uint8Array(32).fill(76)
      const { keys } = await setUpMemberWithGroup(groupId, key0)
      const wrapped1 = await hybridWrap(
        keys.wrappingKey.publicKey,
        key1,
        memberWrapAAD(groupId, keys.userId, 1),
      )
      const link0 = await encrypt(key1, key0, genKeyAAD(groupId, 0))
      const wrappedGroupKey = {
        kemCiphertext: bytesToBase64(wrapped1.kemCiphertext),
        nonce: bytesToBase64(wrapped1.nonce),
        ciphertext: bytesToBase64(wrapped1.ciphertext),
      }
      const chain = [
        {
          generation: 0,
          wrapped: {
            nonce: bytesToBase64(link0.nonce),
            ciphertext: bytesToBase64(link0.ciphertext),
          },
        },
      ]
      const req = {
        groupId,
        postId,
        target: '0000',
        generation: 1,
        reactionGeneration: 0,
        wrappedGroupKey,
        chain,
        index: 2,
      }
      const [x, y] = [await sealReaction(keys, req), await sealReaction(keys, req)]
      expect(x.generation).toBe(0)
      expect(x.nonce).not.toEqual(y.nonce)
      const open = (c?: typeof chain) =>
        openReactions(keys, {
          groupId,
          postId,
          generation: 1,
          wrappedGroupKey,
          ...(c !== undefined && { chain: c }),
          reactions: [{ target: '0000', reactorUserId: keys.userId, ...x }],
        })
      expect(await open(chain)).toEqual([{ kind: 'opened', index: 2 }])
      expect(await open()).toEqual([{ kind: 'unreadable' }])
      await expect(sealReaction(keys, { ...req, chain: [] })).rejects.toThrow()
    })
  })

  it('returns null fields for one bad entry without failing the rest of the batch', async () => {
    // Both groups belong to the SAME member (one real caller's batch, one
    // worker call covering their whole group list) -- only the bad entry's
    // ciphertext is wrong, isolating the failure to the decrypt step rather
    // than also failing to unwrap the group key at all.
    const goodGroupId = 'group-uuid-test-good'
    const badGroupId = 'group-uuid-test-bad'
    const generation = 0
    const goodKey = new Uint8Array(32).fill(5)
    const badKey = new Uint8Array(32).fill(6)

    const good = await setUpMemberWithGroup(goodGroupId, goodKey)
    const bad = await setUpMemberWithGroup(badGroupId, badKey, good.keys)

    const goodNameEnc = await encrypt(
      goodKey,
      new TextEncoder().encode('Good Group'),
      groupNameAAD(goodGroupId, 'NAME', generation),
    )
    const goodDescEnc = await encrypt(
      goodKey,
      new TextEncoder().encode('Fine'),
      groupNameAAD(goodGroupId, 'DESC', generation),
    )
    // Encrypted under the WRONG group id's AAD -- simulates corrupt/stale
    // ciphertext (e.g. a generation mismatch after a rotation this client
    // hasn't caught up on), which must fail this one entry only. The
    // wrapped group key itself unwraps fine; only the name/description
    // ciphertext is bad, isolating the failure to decryptGroupText.
    const badNameEnc = await encrypt(
      badKey,
      new TextEncoder().encode('Bad Group'),
      groupNameAAD('a-completely-different-group', 'NAME', generation),
    )
    const badDescEnc = await encrypt(
      badKey,
      new TextEncoder().encode('Corrupt'),
      groupNameAAD('a-completely-different-group', 'DESC', generation),
    )

    const results = await decryptGroupNames(good.keys, [
      {
        groupId: goodGroupId,
        generation,
        nameGeneration: generation,
        wrappedGroupKey: good.wrappedGroupKey,
        nameCiphertext: {
          nonce: bytesToBase64(goodNameEnc.nonce),
          ciphertext: bytesToBase64(goodNameEnc.ciphertext),
        },
        descriptionCiphertext: {
          nonce: bytesToBase64(goodDescEnc.nonce),
          ciphertext: bytesToBase64(goodDescEnc.ciphertext),
        },
      },
      {
        groupId: badGroupId,
        generation,
        nameGeneration: generation,
        wrappedGroupKey: bad.wrappedGroupKey,
        nameCiphertext: {
          nonce: bytesToBase64(badNameEnc.nonce),
          ciphertext: bytesToBase64(badNameEnc.ciphertext),
        },
        descriptionCiphertext: {
          nonce: bytesToBase64(badDescEnc.nonce),
          ciphertext: bytesToBase64(badDescEnc.ciphertext),
        },
      },
    ])

    expect(results).toEqual([
      { groupId: goodGroupId, name: 'Good Group', description: 'Fine' },
      { groupId: badGroupId, name: null, description: null },
    ])
  })
})

// Issues #38/#39/#40: the invite handshake's full round trip against real
// keypairs from real signup->login flows -- the same class of gap
// vectors.test.ts's fixed-input tests cannot cover (those pin the payload
// ENCODING; this proves the whole ceremony actually delivers a working
// group key end to end, mirroring "group creation signing" above but for
// two distinct accounts playing inviter and invitee).
describe('invite handshake round trip', () => {
  const INVITER_ID = '22222222-2222-4222-8222-222222222222'
  const INVITEE_ID = '33333333-3333-4333-8333-333333333333'
  const ADMISSION_GRANT_REF = `GRANT#${INVITER_ID}#2026-09-06#a1b2c3d4e5f6a1b2`
  const ADMISSION_DAY = '2026-10-07'

  async function realUserKeys(userId: string, password: string) {
    const signup = await generateSignupMaterial(userId, password, () => {})
    const { keys } = await completeLogin({
      password,
      salt: signup.salt,
      argon2Params: signup.argon2Params,
      wrappedPrivateKeys: signup.wrappedPrivateKeys,
      userId,
      nonce: Buffer.from([5, 5, 5, 5]).toString('base64'),
    })
    return keys
  }

  it('liveKeysWarmFor is true only for present keys of the same account', async () => {
    const keys = await realUserKeys(INVITER_ID, 'inviter-password')
    expect(liveKeysWarmFor(keys, INVITER_ID)).toBe(true)
    expect(liveKeysWarmFor(keys, 'someone-else')).toBe(false)
    expect(liveKeysWarmFor(null, INVITER_ID)).toBe(false)
  })

  it('ownFingerprint is fingerprint(signing, wrapping), in that order', async () => {
    const keys = await realUserKeys(INVITER_ID, 'inviter-password')
    const expected = fingerprint(keys.signingKey.publicKey, keys.wrappingKey.publicKey)
    expect(ownFingerprint(keys)).toBe(expected)
    // The two keys differ in size now (#402/#406), so the swapped order is
    // refused outright rather than hashing to a different value.
    expect(() => fingerprint(keys.wrappingKey.publicKey, keys.signingKey.publicKey)).toThrow()
    const created = await signInviteCreation(keys, 'invite-fp', 'group-fp', '2026-10-03T00:00:00Z')
    expect(created.inviterFingerprint).toBe(expected)
  })

  it('signs a verifiable step-1 creation payload', async () => {
    const inviter = await realUserKeys(INVITER_ID, 'inviter-password')
    const inviteId = 'invite-uuid-test-1'
    const groupId = 'group-uuid-test-3'
    const expiresAt = '2026-10-03T00:00:00Z'

    const result = await signInviteCreation(inviter, inviteId, groupId, expiresAt)

    const payload = inviteCreationPayload(
      inviteId,
      groupId,
      inviter.signingKey.publicKey,
      expiresAt,
    )
    expect(
      verifyRecord(
        inviter.signingKey.publicKey,
        ed25519.SigningContext.Invite,
        payload,
        base64ToBytes(result.creationSignature),
      ),
    ).toBe(true)
  })

  it("signs a verifiable step-2 acceptance payload binding the invitee's own current keys", async () => {
    const invitee = await realUserKeys(INVITEE_ID, 'invitee-password')
    const inviteId = 'invite-uuid-test-2'
    const macKey = new Uint8Array(32).fill(7)

    const result = await signInviteAcceptance(invitee, inviteId, macKey)

    const payload = inviteAcceptancePayload(
      inviteId,
      invitee.signingKey.publicKey,
      invitee.wrappingKey.publicKey,
    )
    expect(
      verifyRecord(
        invitee.signingKey.publicKey,
        ed25519.SigningContext.Invite,
        payload,
        base64ToBytes(result.acceptanceSignature),
      ),
    ).toBe(true)

    // A signature over a DIFFERENT invite id must not verify against this
    // payload -- proves the signature is actually bound to this invite,
    // not merely present.
    const wrongPayload = inviteAcceptancePayload(
      'a-different-invite-id',
      invitee.signingKey.publicKey,
      invitee.wrappingKey.publicKey,
    )
    expect(
      verifyRecord(
        invitee.signingKey.publicKey,
        ed25519.SigningContext.Invite,
        wrongPayload,
        base64ToBytes(result.acceptanceSignature),
      ),
    ).toBe(false)

    // inviteMAC must be MAC_k(payload) under the SAME macKey the caller
    // (the real invite link's fragment, in production) supplied -- not
    // some other value derived independently.
    expect(base64ToBytes(result.inviteMAC)).toEqual(computeInviteMAC(macKey, payload))
  })

  // The full three-step ceremony: inviter creates a group and wraps its own
  // key (reusing signGroupCreation exactly as setUpMemberWithGroup does
  // above), invitee signs step 2 with their OWN real keys, inviter's
  // completeInvite unwraps its own copy and re-wraps to the invitee's real
  // X-Wing public key -- and the invitee can actually unwrap the result
  // with their own real private key. This is the property the whole
  // handshake exists to deliver; nothing short of an end-to-end run with
  // two real keypairs can prove it.
  it('delivers a group key the invitee can actually unwrap, wrapped to the keys they signed', async () => {
    const inviter = await realUserKeys(INVITER_ID, 'inviter-password-2')
    const invitee = await realUserKeys(INVITEE_ID, 'invitee-password-2')
    const groupId = 'group-uuid-test-4'
    const groupKey = new Uint8Array(32).fill(9)

    const created = await signGroupCreation(inviter, groupId, groupKey)
    const ownWrappedGroupKey = {
      kemCiphertext: base64ToBytes(created.groupKeyWrapped.kemCiphertext),
      nonce: base64ToBytes(created.groupKeyWrapped.nonce),
      ciphertext: base64ToBytes(created.groupKeyWrapped.ciphertext),
    }

    const inviteId = 'invite-uuid-test-3'
    // The real link-holder's macKey, as it would arrive via the invite
    // link's own URL fragment -- derived here from the INVITER's real
    // seed, exactly as signInviteCreation does, so this test exercises the
    // real end-to-end derivation rather than an arbitrary shared secret.
    const macKey = deriveInviteMACKey(inviter.signingKey.seed, inviteId)
    const acceptance = await signInviteAcceptance(invitee, inviteId, macKey)
    // The inviter's client re-verifies the invitee's acceptance signature
    // before ever calling completeInvite -- see worker.ts's own doc
    // comment on why that check happens in the caller, not inside
    // completeInvite itself.
    const acceptancePayload = inviteAcceptancePayload(
      inviteId,
      invitee.signingKey.publicKey,
      invitee.wrappingKey.publicKey,
    )
    expect(
      verifyRecord(
        invitee.signingKey.publicKey,
        ed25519.SigningContext.Invite,
        acceptancePayload,
        base64ToBytes(acceptance.acceptanceSignature),
      ),
    ).toBe(true)

    const completed = await completeInvite(
      inviter,
      inviteId,
      groupId,
      ownWrappedGroupKey,
      0,
      INVITEE_ID,
      invitee.signingKey.publicKey,
      invitee.wrappingKey.publicKey,
      base64ToBytes(acceptance.inviteMAC),
      ADMISSION_GRANT_REF,
      ADMISSION_DAY,
    )
    expect(completed.generation).toBe(0)

    // The inviter signed an admission of exactly the keys the invitee signed,
    // under the grant ref and day it was handed (#178). A verifier rebuilds
    // the payload from the stored record, so it must verify under the
    // inviter's key and under no other context.
    const admission = admissionPayload(
      groupId,
      INVITER_ID,
      INVITEE_ID,
      invitee.signingKey.publicKey,
      invitee.wrappingKey.publicKey,
      inviteId,
      ADMISSION_GRANT_REF,
      ADMISSION_DAY,
      completed.generation,
    )
    expect(completed.admission.inviterGrantRef).toBe(ADMISSION_GRANT_REF)
    expect(completed.admission.day).toBe(ADMISSION_DAY)
    const admissionSig = base64ToBytes(completed.admission.signature)
    expect(
      verifyRecord(
        inviter.signingKey.publicKey,
        ed25519.SigningContext.Admission,
        admission,
        admissionSig,
      ),
    ).toBe(true)
    expect(
      verifyRecord(
        inviter.signingKey.publicKey,
        ed25519.SigningContext.RoleGrant,
        admission,
        admissionSig,
      ),
    ).toBe(false)
    expect(
      verifyRecord(
        invitee.signingKey.publicKey,
        ed25519.SigningContext.Admission,
        admission,
        admissionSig,
      ),
    ).toBe(false)

    // The invitee can now unwrap THEIR OWN copy with their own real
    // wrapping private key and the AAD their future MEMBER# item carries.
    const inviteeUnwrapAAD = memberWrapAAD(groupId, INVITEE_ID, 0)
    const unwrapped = await hybridUnwrap(
      invitee.wrappingKey,
      {
        kemCiphertext: base64ToBytes(completed.wrappedGroupKey.kemCiphertext),
        nonce: base64ToBytes(completed.wrappedGroupKey.nonce),
        ciphertext: base64ToBytes(completed.wrappedGroupKey.ciphertext),
      },
      inviteeUnwrapAAD,
    )
    expect(unwrapped).toEqual(groupKey)

    // The INVITER's own private key must NOT be able to unwrap the
    // invitee's copy -- it was wrapped to a different X-Wing public key
    // entirely, so this proves completeInvite actually re-wrapped to the
    // invitee rather than, say, silently reusing the inviter's own wrap.
    await expect(
      hybridUnwrap(
        inviter.wrappingKey,
        {
          kemCiphertext: base64ToBytes(completed.wrappedGroupKey.kemCiphertext),
          nonce: base64ToBytes(completed.wrappedGroupKey.nonce),
          ciphertext: base64ToBytes(completed.wrappedGroupKey.ciphertext),
        },
        inviteeUnwrapAAD,
      ),
    ).rejects.toThrow()

    // Unwrapping under the INVITER's own AAD (wrong member uuid) must also
    // fail, even with the invitee's own correct private key -- proves the
    // wrap is bound to the invitee's identity, not just their key.
    const wrongAad = memberWrapAAD(groupId, INVITER_ID, 0)
    await expect(
      hybridUnwrap(
        invitee.wrappingKey,
        {
          kemCiphertext: base64ToBytes(completed.wrappedGroupKey.kemCiphertext),
          nonce: base64ToBytes(completed.wrappedGroupKey.nonce),
          ciphertext: base64ToBytes(completed.wrappedGroupKey.ciphertext),
        },
        wrongAad,
      ),
    ).rejects.toThrow()
  })

  // This is the actual defect PR #146's round-1 review found: a malicious
  // server can mint its own signing/wrapping keypair, self-sign a step-2
  // payload under crypto.ContextInvite, and serve that as if it came from
  // the real invitee. Plain signature verification (the block above)
  // cannot catch this -- the keys and the signature are mutually
  // consistent, which is all that check proves. completeInvite's own
  // inviteMAC check is what must catch it instead.
  it('signs a re-admission that verifies as an admission of exactly the keys given', async () => {
    const admin = await realUserKeys(INVITER_ID, 'inviter-password')
    const member = await realUserKeys(INVITEE_ID, 'invitee-password')
    const groupId = 'group-uuid-test-readmit'
    const inviteId = '44444444-4444-4444-8444-444444444444'

    const result = await signReadmission(
      admin,
      groupId,
      INVITEE_ID,
      member.signingKey.publicKey,
      member.wrappingKey.publicKey,
      inviteId,
      ADMISSION_GRANT_REF,
      ADMISSION_DAY,
      3,
    )
    expect(result.inviterGrantRef).toBe(ADMISSION_GRANT_REF)
    expect(result.day).toBe(ADMISSION_DAY)

    const payloadFor = (wrap: Uint8Array, generation: number) =>
      admissionPayload(
        groupId,
        INVITER_ID,
        INVITEE_ID,
        member.signingKey.publicKey,
        wrap,
        inviteId,
        ADMISSION_GRANT_REF,
        ADMISSION_DAY,
        generation,
      )
    const sig = base64ToBytes(result.signature)
    const verifies = (payload: Uint8Array) =>
      verifyRecord(admin.signingKey.publicKey, ed25519.SigningContext.Admission, payload, sig)
    expect(verifies(payloadFor(member.wrappingKey.publicKey, 3))).toBe(true)
    // Bound to the keys, the generation and the Admission context.
    expect(verifies(payloadFor(admin.wrappingKey.publicKey, 3))).toBe(false)
    expect(verifies(payloadFor(member.wrappingKey.publicKey, 2))).toBe(false)
    expect(
      verifyRecord(
        admin.signingKey.publicKey,
        ed25519.SigningContext.RoleGrant,
        payloadFor(member.wrappingKey.publicKey, 3),
        sig,
      ),
    ).toBe(false)
  })

  it('signs a join request that verifies over exactly the caller, the group, the request and the keys', async () => {
    const requester = await realUserKeys(INVITEE_ID, 'requester-password')
    const other = await realUserKeys(INVITER_ID, 'other-password')
    const groupId = 'group-uuid-test-join'
    const requestId = '55555555-5555-4555-8555-555555555555'

    const { signature } = signJoinRequest(requester, requestId, groupId)
    const sig = base64ToBytes(signature)
    const payloadFor = (rid: string, gid: string, uid: string, wrap: Uint8Array) =>
      joinRequestPayload(rid, gid, uid, requester.signingKey.publicKey, wrap)
    const verifies = (
      payload: Uint8Array,
      ctx: ed25519.SigningContext = ed25519.SigningContext.JoinRequest,
    ) => verifyRecord(requester.signingKey.publicKey, ctx, payload, sig)

    const wrap = requester.wrappingKey.publicKey
    expect(verifies(payloadFor(requestId, groupId, INVITEE_ID, wrap))).toBe(true)
    // Bound to the request id, the group, the requester's uuid, the keys and the context.
    expect(
      verifies(payloadFor('66666666-6666-4666-8666-666666666666', groupId, INVITEE_ID, wrap)),
    ).toBe(false)
    expect(verifies(payloadFor(requestId, 'group-uuid-other', INVITEE_ID, wrap))).toBe(false)
    expect(verifies(payloadFor(requestId, groupId, INVITER_ID, wrap))).toBe(false)
    expect(verifies(payloadFor(requestId, groupId, INVITEE_ID, other.wrappingKey.publicKey))).toBe(
      false,
    )
    expect(
      verifies(payloadFor(requestId, groupId, INVITEE_ID, wrap), ed25519.SigningContext.Invite),
    ).toBe(false)
  })

  it('refuses to complete when inviteMAC does not verify (a malicious server substituting its own keypair)', async () => {
    const inviter = await realUserKeys(INVITER_ID, 'inviter-password-3')
    const groupId = 'group-uuid-test-5'
    const groupKey = new Uint8Array(32).fill(3)

    const created = await signGroupCreation(inviter, groupId, groupKey)
    const ownWrappedGroupKey = {
      kemCiphertext: base64ToBytes(created.groupKeyWrapped.kemCiphertext),
      nonce: base64ToBytes(created.groupKeyWrapped.nonce),
      ciphertext: base64ToBytes(created.groupKeyWrapped.ciphertext),
    }

    const inviteId = 'invite-uuid-test-5'

    // A malicious server's own freshly minted keypair -- NOT the real
    // invite link-holder's, and never handed the real macKey (which
    // travelled only in the link's fragment, which this "server" never
    // saw either).
    const forgedSigningKey = testSigningKey()
    const forgedWrappingKey = testWrappingKey()
    const forgedPayload = inviteAcceptancePayload(
      inviteId,
      forgedSigningKey.publicKey,
      forgedWrappingKey.publicKey,
    )
    const forgedSignature = ed25519.sign(
      forgedSigningKey,
      ed25519.SigningContext.Invite,
      forgedPayload,
    )
    // The forged signature DOES verify -- proving this scenario would slip
    // straight past runCompleteInvites.ts's own Ed25519 check with no MAC
    // involved at all.
    expect(
      verifyRecord(
        forgedSigningKey.publicKey,
        ed25519.SigningContext.Invite,
        forgedPayload,
        forgedSignature,
      ),
    ).toBe(true)

    // The server has no way to produce a valid inviteMAC (it never had the
    // real macKey), so it can only ever serve a wrong one -- modeled here
    // as a MAC computed under an unrelated key.
    const wrongMacKey = new Uint8Array(32).fill(0xff)
    const forgedMAC = computeInviteMAC(wrongMacKey, forgedPayload)

    await expect(
      completeInvite(
        inviter,
        inviteId,
        groupId,
        ownWrappedGroupKey,
        0,
        INVITEE_ID,
        forgedSigningKey.publicKey,
        forgedWrappingKey.publicKey,
        forgedMAC,
        ADMISSION_GRANT_REF,
        ADMISSION_DAY,
      ),
    ).rejects.toThrow(InviteMACError)
  })
})

describe('signRoleGrant', () => {
  const GROUP_ID = '44444444-4444-4444-8444-444444444444'
  const SUBJECT_ID = '55555555-5555-4555-8555-555555555555'
  const GRANTOR_REF = 'GRANT#11111111-1111-4111-8111-111111111111#2026-09-29#aaaaaaaaaaaaaaaa'

  async function grantorKeys() {
    const signup = await generateSignupMaterial(USER_ID, 'grantor-password', () => {})
    const { keys } = await completeLogin({
      password: 'grantor-password',
      salt: signup.salt,
      argon2Params: signup.argon2Params,
      wrappedPrivateKeys: signup.wrappedPrivateKeys,
      userId: USER_ID,
      nonce: Buffer.from([5, 5, 5, 5]).toString('base64'),
    })
    return keys
  }

  it('signs a verifiable payload binding the subject, role, its own address and the grantor ref', async () => {
    const keys = await grantorKeys()
    const { grantSortKey, signature } = signRoleGrant(
      keys,
      GROUP_ID,
      SUBJECT_ID,
      'ambassador',
      GRANTOR_REF,
    )

    expect(grantSortKey.startsWith(`GRANT#${SUBJECT_ID}#`)).toBe(true)
    const verifies = (role: string, ref: string, sortKey: string) =>
      verifyRecord(
        keys.signingKey.publicKey,
        ed25519.SigningContext.RoleGrant,
        roleGrantPayload(GROUP_ID, SUBJECT_ID, role, sortKey, ref),
        base64ToBytes(signature),
      )
    expect(verifies('ambassador', GRANTOR_REF, grantSortKey)).toBe(true)
    // Each bound field really is bound: change any one and it must not verify.
    expect(verifies('admin', GRANTOR_REF, grantSortKey)).toBe(false)
    expect(verifies('ambassador', 'GRANT#other', grantSortKey)).toBe(false)
    expect(verifies('ambassador', GRANTOR_REF, `${grantSortKey}x`)).toBe(false)
  })

  it('generates a fresh grant address on every call', async () => {
    const keys = await grantorKeys()
    const a = signRoleGrant(keys, GROUP_ID, SUBJECT_ID, 'member', GRANTOR_REF)
    const b = signRoleGrant(keys, GROUP_ID, SUBJECT_ID, 'member', GRANTOR_REF)
    expect(a.grantSortKey).not.toBe(b.grantSortKey)
  })
})

describe('signWrapRecord (#280)', () => {
  const WRAPPER = '66666666-6666-4666-8666-666666666666'
  const MEMBER = '77777777-7777-4777-8777-777777777777'
  const GROUP = '88888888-8888-4888-8888-888888888888'
  const at = new Date('2026-10-27T23:59:59Z')

  // Live keys built without the Argon2 path, like signPin's test.
  const keysFor = (userId: string) => testLiveKeys(userId)

  it('signs exactly the payload a reader rebuilds from the entry, under its own context', () => {
    const keys = keysFor(WRAPPER)
    const signed = signWrapRecord(keys, GROUP, MEMBER, 5, 3, 'approval', at)
    expect(signed.wrapDay).toBe('2026-10-27')
    const sig = base64ToBytes(signed.wrapSignature)
    const payload = wrapRecordPayload(GROUP, WRAPPER, MEMBER, 5, 3, 'approval', '2026-10-27')
    const verifyUnder = (ctx: ed25519.SigningContext, p = payload) =>
      verifyRecord(keys.signingKey.publicKey, ctx, p, sig)
    expect(verifyUnder(ed25519.SigningContext.WrapRecord)).toBe(true)
    // Another context, generation, epoch, reason, member or day does not verify.
    expect(verifyUnder(ed25519.SigningContext.RotationRekey)).toBe(false)
    expect(verifyUnder(ed25519.SigningContext.Admission)).toBe(false)
    for (const other of [
      wrapRecordPayload(GROUP, WRAPPER, MEMBER, 6, 3, 'approval', '2026-10-27'),
      wrapRecordPayload(GROUP, WRAPPER, MEMBER, 5, 4, 'approval', '2026-10-27'),
      wrapRecordPayload(GROUP, WRAPPER, WRAPPER, 5, 3, 'self', '2026-10-27'),
      wrapRecordPayload(GROUP, WRAPPER, MEMBER, 5, 3, 'approval', '2026-10-26'),
    ]) {
      expect(verifyUnder(ed25519.SigningContext.WrapRecord, other)).toBe(false)
    }
  })

  it("refuses a reason that does not fit the parties: 'self' is the caller's own entry only", () => {
    const keys = keysFor(WRAPPER)
    expect(() => signWrapRecord(keys, GROUP, MEMBER, 5, 3, 'self', at)).toThrow(/reason/)
    expect(() => signWrapRecord(keys, GROUP, WRAPPER, 5, 3, 'approval', at)).toThrow(/reason/)
    expect(() => signWrapRecord(keys, GROUP, WRAPPER, 5, 3, 'self', at)).not.toThrow()
  })
})

describe('signPin', () => {
  const PINNER = '66666666-6666-4666-8666-666666666666'
  const PINNED = '77777777-7777-4777-8777-777777777777'

  // Live keys built without Argon2, which keeps this off the slow path (#163).
  it('signs a pin that evaluatePin accepts under the same key, and only that key', () => {
    const keys = testLiveKeys(PINNER)
    const signingKey = keys.signingKey
    const bob = testSigningKey()
    const wrapping = new Uint8Array(32).fill(8)
    const signed = signPin(
      keys,
      PINNED,
      [bob.publicKey],
      wrapping,
      2,
      new Date('2026-10-21T23:59:59Z'),
    )
    const { pinnerSigningPublicKey, signature } = signed
    expect(pinnerSigningPublicKey).toBe(bytesToBase64(signingKey.publicKey))
    expect(signed.signedDay).toBe('2026-10-21')
    expect(signed.keyEpoch).toBe(2)

    const pin = {
      pinnedUserId: PINNED,
      signingPublicKeys: [bytesToBase64(bob.publicKey)],
      wrappingPublicKey: bytesToBase64(wrapping),
      pinnerSigningPublicKey,
      signature,
      keyEpoch: signed.keyEpoch,
      signedDay: signed.signedDay,
    }
    const served = {
      signingPublicKey: bytesToBase64(bob.publicKey),
      supersededSigningKeys: [],
      wrappingPublicKey: bytesToBase64(wrapping),
      keyEpoch: 2,
    }
    const run = (own: Uint8Array, id = PINNER) =>
      evaluatePin({
        pinnerUserId: id,
        pinnerSigningPublicKey: own,
        pinnedUserId: PINNED,
        pin,
        served,
      })
    expect(run(signingKey.publicKey)).toBe('match')
    expect(run(testSigningKey().publicKey)).toBe('bad-signature')
    expect(run(signingKey.publicKey, PINNED)).toBe('bad-signature')
  })
})

describe('group key rotation (#58)', () => {
  const ADMIN_ID = '44444444-4444-4444-8444-444444444444'
  const CAROL_ID = '55555555-5555-4555-8555-555555555555'
  const GROUP_ID = 'group-uuid-rotation-1'

  async function realUserKeys(userId: string, password: string) {
    const signup = await generateSignupMaterial(userId, password, () => {})
    const { keys } = await completeLogin({
      password,
      salt: signup.salt,
      argon2Params: signup.argon2Params,
      wrappedPrivateKeys: signup.wrappedPrivateKeys,
      userId,
      nonce: Buffer.from([6, 6, 6, 6]).toString('base64'),
    })
    return keys
  }

  const wire = (w: { kemCiphertext: string; nonce: string; ciphertext: string }) => ({
    kemCiphertext: base64ToBytes(w.kemCiphertext),
    nonce: base64ToBytes(w.nonce),
    ciphertext: base64ToBytes(w.ciphertext),
  })

  const SUBJECT_ID = 'removed-member-id'

  async function startedRotation() {
    const admin = await realUserKeys(ADMIN_ID, 'admin-password-rot')
    const oldKey = new Uint8Array(32).fill(7)
    const created = await signGroupCreation(admin, GROUP_ID, oldKey)
    const started = await startGroupRotation(
      admin,
      GROUP_ID,
      wire(created.groupKeyWrapped),
      0,
      SUBJECT_ID,
    )
    return { admin, oldKey, started }
  }

  it('a leave signs only the start naming the leaver, and mints or wraps nothing (#178)', async () => {
    const leaver = await realUserKeys(ADMIN_ID, 'leaver-password-rot')
    const signed = signLeaveRotationStart(leaver, GROUP_ID, 4)
    // Exactly a generation and a signature: there is no key material to leak.
    expect(Object.keys(signed).sort()).toEqual(['generation', 'startSignature'])
    expect(signed.generation).toBe(5)
    // It verifies as the leaver naming THEMSELVES for the next generation...
    expect(
      verifyRecord(
        leaver.signingKey.publicKey,
        ed25519.SigningContext.RotationStart,
        rotationStartPayload(GROUP_ID, ADMIN_ID, ADMIN_ID, 5),
        base64ToBytes(signed.startSignature),
      ),
    ).toBe(true)
    // ...and only that: not for someone else, another generation or another group.
    for (const payload of [
      rotationStartPayload(GROUP_ID, ADMIN_ID, SUBJECT_ID, 5),
      rotationStartPayload(GROUP_ID, ADMIN_ID, ADMIN_ID, 4),
      rotationStartPayload('another-group', ADMIN_ID, ADMIN_ID, 5),
    ]) {
      expect(
        verifyRecord(
          leaver.signingKey.publicKey,
          ed25519.SigningContext.RotationStart,
          payload,
          base64ToBytes(signed.startSignature),
        ),
      ).toBe(false)
    }
  })

  it('mints generation+1 whose chain link walks back to the old key', async () => {
    const { admin, oldKey, started } = await startedRotation()
    expect(started.generation).toBe(1)

    // The remover's own entry is at the new generation and yields the NEW key.
    const newKey = await hybridUnwrap(
      admin.wrappingKey,
      wire(started.removerWrappedKey),
      memberWrapAAD(GROUP_ID, ADMIN_ID, 1),
    )
    expect(newKey).toHaveLength(32)
    expect(newKey).not.toEqual(oldKey)

    // The link holds the OLD key under the NEW one, bound to generation 0.
    const link = {
      nonce: base64ToBytes(started.link.nonce),
      ciphertext: base64ToBytes(started.link.ciphertext),
    }
    const walked = await decrypt(newKey, link.nonce, link.ciphertext, genKeyAAD(GROUP_ID, 0))
    expect(walked).toEqual(oldKey)

    // A holder of only the old key cannot open it (the chain only walks back),
    // and the link is bound to its generation and group.
    await expect(
      decrypt(oldKey, link.nonce, link.ciphertext, genKeyAAD(GROUP_ID, 0)),
    ).rejects.toThrow()
    await expect(
      decrypt(newKey, link.nonce, link.ciphertext, genKeyAAD(GROUP_ID, 1)),
    ).rejects.toThrow()
    await expect(
      decrypt(newKey, link.nonce, link.ciphertext, genKeyAAD('other-group', 0)),
    ).rejects.toThrow()

    // The new key is bound to generation 1, not 0.
    await expect(
      hybridUnwrap(
        admin.wrappingKey,
        wire(started.removerWrappedKey),
        memberWrapAAD(GROUP_ID, ADMIN_ID, 0),
      ),
    ).rejects.toThrow()
  })

  it('self re-key: opens the handoff row, mints generation+1 and signs the rekey record (#62)', async () => {
    const admin = await realUserKeys(ADMIN_ID, 'admin-password-rekey')
    const oldKey = new Uint8Array(32).fill(7)
    // The row is the old group key wrapped to the account's (new) wrapping key.
    const row = await hybridWrap(
      admin.wrappingKey.publicKey,
      oldKey,
      handoffWrapAAD(ADMIN_ID, GROUP_ID, 3, admin.wrappingKey.publicKey),
    )
    const started = await startSelfRekey(admin, GROUP_ID, 3, row)
    expect(started.generation).toBe(4)

    // The caller's entry at the new generation yields the NEW key, and the link
    // holds the handed-off key under it, bound to generation 3.
    const newKey = await hybridUnwrap(
      admin.wrappingKey,
      wire(started.removerWrappedKey),
      memberWrapAAD(GROUP_ID, ADMIN_ID, 4),
    )
    expect(newKey).not.toEqual(oldKey)
    const walked = await decrypt(
      newKey,
      base64ToBytes(started.link.nonce),
      base64ToBytes(started.link.ciphertext),
      genKeyAAD(GROUP_ID, 3),
    )
    expect(walked).toEqual(oldKey)

    // Signed under the rekey context for reason "self", naming the caller, and
    // not as a removal.
    const sig = base64ToBytes(started.startSignature)
    const pub = admin.signingKey.publicKey
    const payload = rotationRekeyPayload(GROUP_ID, ADMIN_ID, ADMIN_ID, 4, 'self')
    expect(verifyRecord(pub, ed25519.SigningContext.RotationRekey, payload, sig)).toBe(true)
    for (const other of [
      rotationRekeyPayload(GROUP_ID, ADMIN_ID, ADMIN_ID, 4, 'approval'),
      rotationRekeyPayload(GROUP_ID, ADMIN_ID, 'someone-else', 4, 'self'),
      rotationRekeyPayload(GROUP_ID, ADMIN_ID, ADMIN_ID, 3, 'self'),
      rotationRekeyPayload('other-group', ADMIN_ID, ADMIN_ID, 4, 'self'),
    ]) {
      expect(verifyRecord(pub, ed25519.SigningContext.RotationRekey, other, sig)).toBe(false)
    }
    expect(
      verifyRecord(
        pub,
        ed25519.SigningContext.RotationStart,
        rotationStartPayload(GROUP_ID, ADMIN_ID, ADMIN_ID, 4),
        sig,
      ),
    ).toBe(false)
  })

  it('approval re-key: mints generation+1 for the admin and the member and signs reason "approval" (#62)', async () => {
    const admin = await realUserKeys(ADMIN_ID, 'admin-password-approve')
    const member = await realUserKeys(CAROL_ID, 'carol-password-approve')
    const oldKey = new Uint8Array(32).fill(7)
    const created = await signGroupCreation(admin, GROUP_ID, oldKey)
    const started = await startApprovalRekey(
      admin,
      GROUP_ID,
      wire(created.groupKeyWrapped),
      0,
      CAROL_ID,
      member.wrappingKey.publicKey,
    )
    expect(started.generation).toBe(1)

    // Both copies hold the same NEW key, each bound to its own owner and generation.
    const adminKey = await hybridUnwrap(
      admin.wrappingKey,
      wire(started.removerWrappedKey),
      memberWrapAAD(GROUP_ID, ADMIN_ID, 1),
    )
    const memberKey = await hybridUnwrap(
      member.wrappingKey,
      wire(started.memberWrappedKey),
      memberWrapAAD(GROUP_ID, CAROL_ID, 1),
    )
    expect(memberKey).toEqual(adminKey)
    expect(memberKey).not.toEqual(oldKey)
    await expect(
      hybridUnwrap(
        member.wrappingKey,
        wire(started.memberWrappedKey),
        memberWrapAAD(GROUP_ID, CAROL_ID, 0),
      ),
    ).rejects.toThrow()
    await expect(
      hybridUnwrap(
        member.wrappingKey,
        wire(started.memberWrappedKey),
        memberWrapAAD(GROUP_ID, ADMIN_ID, 1),
      ),
    ).rejects.toThrow()
    // The link holds the old key under the new one.
    const walked = await decrypt(
      memberKey,
      base64ToBytes(started.link.nonce),
      base64ToBytes(started.link.ciphertext),
      genKeyAAD(GROUP_ID, 0),
    )
    expect(walked).toEqual(oldKey)

    // Signed by the admin under the rekey context, naming the member, reason "approval".
    const sig = base64ToBytes(started.startSignature)
    const pub = admin.signingKey.publicKey
    expect(
      verifyRecord(
        pub,
        ed25519.SigningContext.RotationRekey,
        rotationRekeyPayload(GROUP_ID, ADMIN_ID, CAROL_ID, 1, 'approval'),
        sig,
      ),
    ).toBe(true)
    for (const other of [
      rotationRekeyPayload(GROUP_ID, ADMIN_ID, CAROL_ID, 1, 'self'),
      rotationRekeyPayload(GROUP_ID, ADMIN_ID, ADMIN_ID, 1, 'approval'),
      rotationRekeyPayload(GROUP_ID, ADMIN_ID, CAROL_ID, 2, 'approval'),
      rotationRekeyPayload('other-group', ADMIN_ID, CAROL_ID, 1, 'approval'),
    ]) {
      expect(verifyRecord(pub, ed25519.SigningContext.RotationRekey, other, sig)).toBe(false)
    }
  })

  it('approval re-key: refuses the caller as the member, a short key, and a foreign entry', async () => {
    const admin = await realUserKeys(ADMIN_ID, 'admin-password-approve2')
    const member = await realUserKeys(CAROL_ID, 'carol-password-approve2')
    const created = await signGroupCreation(admin, GROUP_ID, new Uint8Array(32).fill(7))
    const entry = wire(created.groupKeyWrapped)
    await expect(
      startApprovalRekey(admin, GROUP_ID, entry, 0, ADMIN_ID, admin.wrappingKey.publicKey),
    ).rejects.toThrow()
    await expect(
      startApprovalRekey(admin, GROUP_ID, entry, 0, CAROL_ID, new Uint8Array(31)),
    ).rejects.toThrow()
    // An entry at another generation does not open as the caller's own.
    await expect(
      startApprovalRekey(admin, GROUP_ID, entry, 1, CAROL_ID, member.wrappingKey.publicKey),
    ).rejects.toThrow()
  })

  it("self-wrap: moves the handed-off key to the caller's entry at the same generation (#62)", async () => {
    const member = await realUserKeys(CAROL_ID, 'carol-password-selfwrap')
    const groupKey = new Uint8Array(32).fill(9)
    const row = await hybridWrap(
      member.wrappingKey.publicKey,
      groupKey,
      handoffWrapAAD(CAROL_ID, GROUP_ID, 0, member.wrappingKey.publicKey),
    )
    const entry = await selfWrapFromHandoff(member, GROUP_ID, 0, row)
    // It opens as the caller's own entry, and it is the very same key.
    expect(
      await hybridUnwrap(member.wrappingKey, wire(entry), memberWrapAAD(GROUP_ID, CAROL_ID, 0)),
    ).toEqual(groupKey)
    // Bound to the entry's AAD: not as a handoff row, nor at another generation or group.
    for (const aad of [
      handoffWrapAAD(CAROL_ID, GROUP_ID, 0, member.wrappingKey.publicKey),
      memberWrapAAD(GROUP_ID, CAROL_ID, 1),
      memberWrapAAD('other-group', CAROL_ID, 0),
      memberWrapAAD(GROUP_ID, ADMIN_ID, 0),
    ]) {
      await expect(hybridUnwrap(member.wrappingKey, wire(entry), aad)).rejects.toThrow()
    }
  })

  it('self-wrap: a row for another group, generation or key does not open', async () => {
    const member = await realUserKeys(CAROL_ID, 'carol-password-selfwrap2')
    const groupKey = new Uint8Array(32).fill(9)
    const aad = (group: string, gen: number) =>
      handoffWrapAAD(CAROL_ID, group, gen, member.wrappingKey.publicKey)
    const swapped = await hybridWrap(member.wrappingKey.publicKey, groupKey, aad('other-group', 0))
    await expect(selfWrapFromHandoff(member, GROUP_ID, 0, swapped)).rejects.toThrow()
    const wrongGen = await hybridWrap(member.wrappingKey.publicKey, groupKey, aad(GROUP_ID, 1))
    await expect(selfWrapFromHandoff(member, GROUP_ID, 0, wrongGen)).rejects.toThrow()
    const memberEntry = await hybridWrap(
      member.wrappingKey.publicKey,
      groupKey,
      memberWrapAAD(GROUP_ID, CAROL_ID, 0),
    )
    await expect(selfWrapFromHandoff(member, GROUP_ID, 0, memberEntry)).rejects.toThrow()
    const short = await hybridWrap(
      member.wrappingKey.publicKey,
      new Uint8Array(16),
      aad(GROUP_ID, 0),
    )
    await expect(selfWrapFromHandoff(member, GROUP_ID, 0, short)).rejects.toThrow()
  })

  it('self re-key: a row for another group, generation or key does not open', async () => {
    const admin = await realUserKeys(ADMIN_ID, 'admin-password-rekey2')
    const oldKey = new Uint8Array(32).fill(7)
    const aad = (group: string, gen: number) =>
      handoffWrapAAD(ADMIN_ID, group, gen, admin.wrappingKey.publicKey)
    const swapped = await hybridWrap(admin.wrappingKey.publicKey, oldKey, aad('other-group', 3))
    await expect(startSelfRekey(admin, GROUP_ID, 3, swapped)).rejects.toThrow()
    const wrongGen = await hybridWrap(admin.wrappingKey.publicKey, oldKey, aad(GROUP_ID, 2))
    await expect(startSelfRekey(admin, GROUP_ID, 3, wrongGen)).rejects.toThrow()
    const memberEntry = await hybridWrap(
      admin.wrappingKey.publicKey,
      oldKey,
      memberWrapAAD(GROUP_ID, ADMIN_ID, 3),
    )
    await expect(startSelfRekey(admin, GROUP_ID, 3, memberEntry)).rejects.toThrow()
  })

  it('signs the rotation start naming the removed member, under the RotationStart context', async () => {
    const { admin, started } = await startedRotation()
    const sig = base64ToBytes(started.startSignature)
    const payload = rotationStartPayload(GROUP_ID, ADMIN_ID, SUBJECT_ID, 1)
    const pub = admin.signingKey.publicKey
    expect(verifyRecord(pub, ed25519.SigningContext.RotationStart, payload, sig)).toBe(true)
    // Bound to the subject, the generation, the group and the context.
    for (const other of [
      rotationStartPayload(GROUP_ID, ADMIN_ID, 'someone-else', 1),
      rotationStartPayload(GROUP_ID, ADMIN_ID, SUBJECT_ID, 2),
      rotationStartPayload('other-group', ADMIN_ID, SUBJECT_ID, 1),
    ]) {
      expect(verifyRecord(pub, ed25519.SigningContext.RotationStart, other, sig)).toBe(false)
    }
    expect(verifyRecord(pub, ed25519.SigningContext.RoleGrant, payload, sig)).toBe(false)
  })

  it('mints a fresh key every time', async () => {
    const admin = await realUserKeys(ADMIN_ID, 'admin-password-rot-2')
    const created = await signGroupCreation(admin, GROUP_ID, new Uint8Array(32).fill(7))
    const own = wire(created.groupKeyWrapped)
    const a = await startGroupRotation(admin, GROUP_ID, own, 0, SUBJECT_ID)
    const b = await startGroupRotation(admin, GROUP_ID, own, 0, SUBJECT_ID)
    expect(a.removerWrappedKey.ciphertext).not.toBe(b.removerWrappedKey.ciphertext)
  })

  it('re-wraps the SAME new key to a member, readable only by them at that generation', async () => {
    const { admin, started } = await startedRotation()
    const carol = await realUserKeys(CAROL_ID, 'carol-password-rot')
    const newKey = await hybridUnwrap(
      admin.wrappingKey,
      wire(started.removerWrappedKey),
      memberWrapAAD(GROUP_ID, ADMIN_ID, 1),
    )

    // A resumed run re-derives the key from the admin's OWN entry at gen 1.
    const wraps = await rewrapGroupKey(admin, GROUP_ID, wire(started.removerWrappedKey), 1, [
      { userId: CAROL_ID, wrappingPublicKey: carol.wrappingKey.publicKey },
    ])
    expect(wraps).toHaveLength(1)
    const carolsKey = await hybridUnwrap(
      carol.wrappingKey,
      wire(wraps[0]!.wrappedKey),
      memberWrapAAD(GROUP_ID, CAROL_ID, 1),
    )
    expect(carolsKey).toEqual(newKey)

    // Bound to carol's identity and the generation; not readable by the admin.
    await expect(
      hybridUnwrap(
        carol.wrappingKey,
        wire(wraps[0]!.wrappedKey),
        memberWrapAAD(GROUP_ID, ADMIN_ID, 1),
      ),
    ).rejects.toThrow()
    await expect(
      hybridUnwrap(
        carol.wrappingKey,
        wire(wraps[0]!.wrappedKey),
        memberWrapAAD(GROUP_ID, CAROL_ID, 0),
      ),
    ).rejects.toThrow()
    await expect(
      hybridUnwrap(
        admin.wrappingKey,
        wire(wraps[0]!.wrappedKey),
        memberWrapAAD(GROUP_ID, CAROL_ID, 1),
      ),
    ).rejects.toThrow()
  })

  it('refuses to re-wrap to the caller or to a malformed key', async () => {
    const { admin, started } = await startedRotation()
    const own = wire(started.removerWrappedKey)
    await expect(
      rewrapGroupKey(admin, GROUP_ID, own, 1, [
        { userId: ADMIN_ID, wrappingPublicKey: admin.wrappingKey.publicKey },
      ]),
    ).rejects.toThrow(/caller/)
    await expect(
      rewrapGroupKey(admin, GROUP_ID, own, 1, [
        { userId: CAROL_ID, wrappingPublicKey: new Uint8Array(31) },
      ]),
    ).rejects.toThrow(InvalidPublicKeyError)
  })

  // #402: every account has an X-Wing key, so a served wrapping key that is
  // not one is refused, never wrapped to. A bare X25519 key in its place is
  // the downgrade an untrusted server would try; a low-order X25519 half
  // would make every wrap to that member fail (review of #409).
  it('refuses a served wrapping key that is not a valid X-Wing key', async () => {
    const { admin, started } = await startedRotation()
    const own = wire(started.removerWrappedKey)
    const carol = generateXWingKey().publicKey
    const bareX25519 = carol.slice(XWING_PUBLIC_KEY_SIZE - 32)
    const lowOrder = Uint8Array.from(carol)
    lowOrder.fill(0, XWING_PUBLIC_KEY_SIZE - 32)
    for (const key of [bareX25519, lowOrder]) {
      await expect(
        rewrapGroupKey(admin, GROUP_ID, own, 1, [{ userId: CAROL_ID, wrappingPublicKey: key }]),
      ).rejects.toThrow(InvalidPublicKeyError)
    }
    // The same member's real X-Wing key is wrapped to.
    const ok = await rewrapGroupKey(admin, GROUP_ID, own, 1, [
      { userId: CAROL_ID, wrappingPublicKey: carol },
    ])
    expect(ok).toHaveLength(1)
  })

  it('cannot re-wrap from an entry that is not at the stated generation', async () => {
    const { admin, started } = await startedRotation()
    const carol = await realUserKeys(CAROL_ID, 'carol-password-rot-2')
    await expect(
      rewrapGroupKey(admin, GROUP_ID, wire(started.removerWrappedKey), 0, [
        { userId: CAROL_ID, wrappingPublicKey: carol.wrappingKey.publicKey },
      ]),
    ).rejects.toThrow()
  })
})

describe('signSuccessorDesignation and signSuccessorClaim', () => {
  const GROUP_ID = '44444444-4444-4444-8444-444444444444'
  const SUCCESSOR_ID = '55555555-5555-4555-8555-555555555555'
  const ADMIN_REF = 'GRANT#11111111-1111-4111-8111-111111111111#2026-09-01#aaaaaaaaaaaaaaaa'

  async function keysFor() {
    const signup = await generateSignupMaterial(USER_ID, 'successor-password', () => {})
    const { keys } = await completeLogin({
      password: 'successor-password',
      salt: signup.salt,
      argon2Params: signup.argon2Params,
      wrappedPrivateKeys: signup.wrappedPrivateKeys,
      userId: USER_ID,
      nonce: Buffer.from([6, 6, 6, 6]).toString('base64'),
    })
    return keys
  }

  it('signs a designation that binds each field, under the designation context only', async () => {
    const keys = await keysFor()
    const { designationSortKey, signature } = signSuccessorDesignation(
      keys,
      GROUP_ID,
      SUCCESSOR_ID,
      90,
      ADMIN_REF,
    )
    expect(designationSortKey.startsWith(`DESIGNATION#${USER_ID}#`)).toBe(true)
    const verifies = (
      ctx: (typeof ed25519.SigningContext)[keyof typeof ed25519.SigningContext],
      successor: string,
      period: number,
      ref: string,
      sortKey: string,
    ) =>
      verifyRecord(
        keys.signingKey.publicKey,
        ctx,
        successorDesignationPayload(GROUP_ID, USER_ID, successor, period, sortKey, ref),
        base64ToBytes(signature),
      )
    const D = ed25519.SigningContext.SuccessorDesignation
    expect(verifies(D, SUCCESSOR_ID, 90, ADMIN_REF, designationSortKey)).toBe(true)
    expect(verifies(D, '', 90, ADMIN_REF, designationSortKey)).toBe(false)
    expect(verifies(D, SUCCESSOR_ID, 91, ADMIN_REF, designationSortKey)).toBe(false)
    expect(verifies(D, SUCCESSOR_ID, 90, 'GRANT#other', designationSortKey)).toBe(false)
    expect(verifies(D, SUCCESSOR_ID, 90, ADMIN_REF, `${designationSortKey}x`)).toBe(false)
    expect(
      verifies(ed25519.SigningContext.RoleGrant, SUCCESSOR_ID, 90, ADMIN_REF, designationSortKey),
    ).toBe(false)
  })

  it('signs the revocation form with an empty successor', async () => {
    const keys = await keysFor()
    const { designationSortKey, signature } = signSuccessorDesignation(
      keys,
      GROUP_ID,
      '',
      90,
      ADMIN_REF,
    )
    expect(
      verifyRecord(
        keys.signingKey.publicKey,
        ed25519.SigningContext.SuccessorDesignation,
        successorDesignationPayload(GROUP_ID, USER_ID, '', 90, designationSortKey, ADMIN_REF),
        base64ToBytes(signature),
      ),
    ).toBe(true)
  })

  it('refuses a non-integer period rather than signing it', async () => {
    const keys = await keysFor()
    expect(() => signSuccessorDesignation(keys, GROUP_ID, SUCCESSOR_ID, 90.5, ADMIN_REF)).toThrow(
      /integer/,
    )
  })

  it('signs a claim that binds the designation and its own address, under the claim context only', async () => {
    const keys = await keysFor()
    const DESIGNATION = `DESIGNATION#${SUCCESSOR_ID}#2026-06-01#bbbbbbbbbbbbbbbb`
    const { claimSortKey, signature } = signSuccessorClaim(keys, GROUP_ID, DESIGNATION)
    expect(claimSortKey.startsWith(`GRANT#${USER_ID}#`)).toBe(true)
    const verifies = (
      ctx: (typeof ed25519.SigningContext)[keyof typeof ed25519.SigningContext],
      designation: string,
      sortKey: string,
    ) =>
      verifyRecord(
        keys.signingKey.publicKey,
        ctx,
        successorClaimPayload(GROUP_ID, USER_ID, designation, sortKey),
        base64ToBytes(signature),
      )
    const C = ed25519.SigningContext.SuccessorClaim
    expect(verifies(C, DESIGNATION, claimSortKey)).toBe(true)
    expect(verifies(C, `${DESIGNATION}x`, claimSortKey)).toBe(false)
    expect(verifies(C, DESIGNATION, `${claimSortKey}x`)).toBe(false)
    expect(verifies(ed25519.SigningContext.RoleGrant, DESIGNATION, claimSortKey)).toBe(false)
  })
})

// #403: every place the client wraps a group key writes a hybrid X-Wing wrap,
// and every place that wraps to a key the server served refuses one with no
// ML-KEM half (a bare X25519 key, the downgrade an untrusted server would
// try) or a low-order X25519 half. rewrapGroupKey, which the DM, join request,
// readmit and approve flows all wrap through, is covered in the rotation
// tests above; wrapHandoff in rotation-material.test.ts.
describe('every wrap site writes a hybrid wrap (#403)', () => {
  const ADMIN_ID = '66666666-6666-4666-8666-666666666666'
  const MEMBER_ID = '77777777-7777-4777-8777-777777777777'
  const GROUP_ID = 'group-uuid-hybrid-1'
  const GRANT_REF = `GRANT#${ADMIN_ID}#2026-12-04#a1b2c3d4e5f6a1b2`
  const DAY = '2026-12-04'

  async function realUserKeys(userId: string, password: string) {
    const signup = await generateSignupMaterial(userId, password, () => {})
    const { keys } = await completeLogin({
      password,
      salt: signup.salt,
      argon2Params: signup.argon2Params,
      wrappedPrivateKeys: signup.wrappedPrivateKeys,
      userId,
      nonce: Buffer.from([8, 8, 8, 8]).toString('base64'),
    })
    return keys
  }

  const wire = (w: { kemCiphertext: string; nonce: string; ciphertext: string }) => ({
    kemCiphertext: base64ToBytes(w.kemCiphertext),
    nonce: base64ToBytes(w.nonce),
    ciphertext: base64ToBytes(w.ciphertext),
  })

  /** Opens w as recipient's entry, which only a hybrid wrap to them can do. */
  async function expectHybridTo(
    recipient: { readonly wrappingKey: XWingKey },
    w: { kemCiphertext: string; nonce: string; ciphertext: string },
    aad: Uint8Array,
  ) {
    expect(base64ToBytes(w.kemCiphertext)).toHaveLength(XWING_CIPHERTEXT_SIZE)
    expect(await hybridUnwrap(recipient.wrappingKey, wire(w), aad)).toHaveLength(32)
  }

  /** Served keys with no usable ML-KEM half, or a low-order X25519 half. */
  function servedBadKeys(real: Uint8Array): Uint8Array[] {
    const bareX25519 = real.slice(XWING_PUBLIC_KEY_SIZE - 32)
    const lowOrder = Uint8Array.from(real)
    lowOrder.fill(0, XWING_PUBLIC_KEY_SIZE - 32)
    return [bareX25519, lowOrder]
  }

  it("wraps to the caller's own key at group creation, rotation, self re-key and self-wrap", async () => {
    const admin = await realUserKeys(ADMIN_ID, 'admin-password-hybrid')
    const created = await signGroupCreation(admin, GROUP_ID, new Uint8Array(32).fill(1))
    await expectHybridTo(admin, created.groupKeyWrapped, memberWrapAAD(GROUP_ID, ADMIN_ID, 0))

    const rotated = await startGroupRotation(
      admin,
      GROUP_ID,
      wire(created.groupKeyWrapped),
      0,
      MEMBER_ID,
    )
    await expectHybridTo(admin, rotated.removerWrappedKey, memberWrapAAD(GROUP_ID, ADMIN_ID, 1))

    const row = await hybridWrap(
      admin.wrappingKey.publicKey,
      new Uint8Array(32).fill(2),
      handoffWrapAAD(ADMIN_ID, GROUP_ID, 3, admin.wrappingKey.publicKey),
    )
    const rekeyed = await startSelfRekey(admin, GROUP_ID, 3, row)
    await expectHybridTo(admin, rekeyed.removerWrappedKey, memberWrapAAD(GROUP_ID, ADMIN_ID, 4))
    const selfWrapped = await selfWrapFromHandoff(admin, GROUP_ID, 3, row)
    await expectHybridTo(admin, selfWrapped, memberWrapAAD(GROUP_ID, ADMIN_ID, 3))
  })

  it('approval re-key wraps to the member hybrid, and refuses a key with no ML-KEM half', async () => {
    const admin = await realUserKeys(ADMIN_ID, 'admin-password-hybrid-2')
    const member = await realUserKeys(MEMBER_ID, 'member-password-hybrid-2')
    const created = await signGroupCreation(admin, GROUP_ID, new Uint8Array(32).fill(1))
    const entry = wire(created.groupKeyWrapped)

    const started = await startApprovalRekey(
      admin,
      GROUP_ID,
      entry,
      0,
      MEMBER_ID,
      member.wrappingKey.publicKey,
    )
    await expectHybridTo(admin, started.removerWrappedKey, memberWrapAAD(GROUP_ID, ADMIN_ID, 1))
    await expectHybridTo(member, started.memberWrappedKey, memberWrapAAD(GROUP_ID, MEMBER_ID, 1))

    for (const bad of servedBadKeys(member.wrappingKey.publicKey)) {
      await expect(
        startApprovalRekey(admin, GROUP_ID, entry, 0, MEMBER_ID, bad),
      ).rejects.toBeInstanceOf(InvalidPublicKeyError)
    }
  })

  it('completeInvite wraps to the invitee hybrid, and refuses a signed key with no ML-KEM half', async () => {
    const inviter = await realUserKeys(ADMIN_ID, 'inviter-password-hybrid')
    const invitee = await realUserKeys(MEMBER_ID, 'invitee-password-hybrid')
    const created = await signGroupCreation(inviter, GROUP_ID, new Uint8Array(32).fill(1))
    const own = wire(created.groupKeyWrapped)
    const inviteId = 'invite-uuid-hybrid-1'
    const macKey = deriveInviteMACKey(inviter.signingKey.seed, inviteId)

    const acceptance = await signInviteAcceptance(invitee, inviteId, macKey)
    const completed = await completeInvite(
      inviter,
      inviteId,
      GROUP_ID,
      own,
      0,
      MEMBER_ID,
      invitee.signingKey.publicKey,
      invitee.wrappingKey.publicKey,
      base64ToBytes(acceptance.inviteMAC),
      GRANT_REF,
      DAY,
    )
    await expectHybridTo(invitee, completed.wrappedGroupKey, memberWrapAAD(GROUP_ID, MEMBER_ID, 0))

    // Even when the invitee really signed the bad key and the MAC is right,
    // so every earlier check passes, nothing is wrapped to it.
    for (const bad of servedBadKeys(invitee.wrappingKey.publicKey)) {
      const payload = inviteAcceptancePayload(inviteId, invitee.signingKey.publicKey, bad)
      await expect(
        completeInvite(
          inviter,
          inviteId,
          GROUP_ID,
          own,
          0,
          MEMBER_ID,
          invitee.signingKey.publicKey,
          bad,
          computeInviteMAC(macKey, payload),
          GRANT_REF,
          DAY,
        ),
      ).rejects.toBeInstanceOf(InvalidPublicKeyError)
    }
  })
})
