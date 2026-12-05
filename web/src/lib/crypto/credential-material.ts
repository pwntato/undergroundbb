// Pure crypto logic behind every worker.ts request kind -- key generation,
// wraps, unwraps, and signatures -- with no dependency on `self`,
// `postMessage`, or any other Web-Worker-only API. Split out from worker.ts
// (PR #129 review) specifically so this logic can be unit-tested directly:
// worker.ts's top-level `self as unknown as DedicatedWorkerGlobalScope`
// throws in a plain Node test environment, so nothing in worker.ts itself
// could ever be imported by a test. worker.ts is now a thin adapter that
// calls these functions and posts their progress events/results across the
// postMessage boundary; this module knows nothing about that boundary.

import { DEFAULT_PARAMS, deriveKey } from './argon2.js'
import { base64ToBytes, bytesToBase64, bytesToBase64Url } from './base64.js'
import { credentialWrapAAD } from './credential.js'
import {
  generateDesignationSortKey,
  generateGrantSortKey,
  genKeyAAD,
  groupNameAAD,
  memberWrapAAD,
  commentAAD,
  reactionAAD,
  postAAD,
  roleGrantPayload,
  successorClaimPayload,
  admissionPayload,
  rotationRekeyPayload,
  wrapRecordPayload,
  rotationStartPayload,
  successorDesignationPayload,
  trustAnchorPayload,
  type RekeyReason,
} from './group.js'
import { fingerprint } from './fingerprint.js'
import { bytesToHex } from './hex.js'
import { handoffWrapAAD } from './key-rotation.js'
import {
  computeInviteMAC,
  deriveInviteMACKey,
  inviteAcceptancePayload,
  inviteCreationPayload,
  verifyInviteMAC,
} from './invite.js'
import { decodeKeyBundle, encodeKeyBundle } from './keybundle.js'
import { pinPayload } from './pin.js'
import { joinRequestPayload } from './joinRequest.js'
import { decodeComment, encodeComment, type CommentContent } from './comment.js'
import { decodeReaction, encodeReaction } from './reaction.js'
import { decodePost, encodePost, type PostContent } from './post.js'
import { signedPayload } from './payload.js'
import { verificationPayload } from './verification.js'
import {
  deriveRecoveryVerifier,
  deriveRecoveryWrapKey,
  generateRecoveryCode,
} from './recovery-code.js'
import * as ed25519 from './ed25519.js'
import {
  compositeSign,
  compositeSigningKeyFromSeed,
  generateCompositeSigningKey,
  type CompositeSigningKey,
} from './composite.js'
import { memberUnwrapKey, recordSigningKey, wrapToIdentity } from './halves.js'
import { unwrap, type Wrapped, type WrappingKey } from './x25519.js'
import { generateXWingKey, xwingKeyFromSeed, type XWingKey } from './xwing.js'
import { decrypt, encrypt, encryptWithNonce, NONCE_SIZE, KEY_SIZE } from './aesgcm.js'
import type {
  DecryptedGroupName,
  DecryptGroupNamesRequest,
  OpenedComment,
  OpenedPost,
  RecoveryMaterial,
  SignupMaterial,
} from './worker-protocol.js'

/** One step of a call's progress, reported via the onProgress callback as it completes. */
export interface ProgressStep {
  readonly step: number
  readonly totalSteps: number
  readonly label: string
}

function randomSalt(): Uint8Array {
  // 16 bytes: comfortably above Argon2id's own recommended minimum, and
  // matches maxSaltLen's own doc comment in register.go describing a real
  // salt as "on the order of 16 bytes."
  return crypto.getRandomValues(new Uint8Array(16))
}

const SIGNUP_ARGON2_PARAMS = {
  memoryKiB: DEFAULT_PARAMS.memoryKiB,
  iterations: DEFAULT_PARAMS.iterations,
  parallelism: DEFAULT_PARAMS.parallelism,
}

/**
 * Wraps bundle (a plaintext signing/wrapping keypair) under a fresh
 * password-derived key and a fresh, independent recovery code/verifier
 * trio, reporting each of its three Argon2id derivations via onProgress as
 * it completes (#33's "honest progress" requirement). Shared by
 * generateSignupMaterial (a brand-new bundle at signup) and completeRecovery
 * (#128 -- the same existing bundle, unwrapped from the redeemed recovery
 * code, re-wrapped under new secrets so the redeemed code cannot be reused
 * -- docs/DESIGN.md, "It also issues a new recovery code").
 *
 * stepOffset/totalSteps let a caller with steps of its own before this one
 * renumber these three correctly -- completeRecovery's upfront unwrap is a
 * real 4th derivation, so it calls this with stepOffset=1, totalSteps=4 to
 * report steps 2/4, 3/4, 4/4 rather than restarting at 1/3.
 */
export async function wrapNewCredentials(
  userId: string,
  password: string,
  bundle: Uint8Array,
  onProgress: (step: ProgressStep) => void,
  stepOffset = 0,
  totalSteps = 3,
): Promise<RecoveryMaterial> {
  // Step 1 of 3 (offset by the caller, if any): the password-derived key.
  const salt = randomSalt()
  const passwordKey = await deriveKey(password, salt, SIGNUP_ARGON2_PARAMS, KEY_SIZE)
  const profileNonce = crypto.getRandomValues(new Uint8Array(NONCE_SIZE))
  const profileCiphertext = await encryptWithNonce(
    passwordKey,
    profileNonce,
    bundle,
    credentialWrapAAD(userId, 'PROFILE'),
  )
  onProgress({ step: stepOffset + 1, totalSteps, label: 'Password key ready' })

  // Step 2 of 3: the recovery-code-derived wrapping key. Independent salt
  // and derivation from the password's, per docs/DESIGN.md.
  //
  // deriveRecoveryWrapKey normalizes recoveryCode internally -- see its own
  // doc comment (recovery-code.ts) for why the canonical bare-uppercase
  // form is load-bearing, not the hyphenated display form generateRecoveryCode
  // returns: CheckRecoveryVerifier (internal/crypto/recovery.go) hashes
  // whatever bytes a recovery endpoint receives with no normalization of
  // its own, so this and the verifier derivation below must always agree
  // with whatever the recovery screen derives from the same code.
  const recoveryCode = generateRecoveryCode()
  const recoverySalt = randomSalt()
  const recoveryKey = await deriveRecoveryWrapKey(recoveryCode, recoverySalt, SIGNUP_ARGON2_PARAMS)
  const recoveryNonce = crypto.getRandomValues(new Uint8Array(NONCE_SIZE))
  const recoveryCiphertext = await encryptWithNonce(
    recoveryKey,
    recoveryNonce,
    bundle,
    credentialWrapAAD(userId, 'RECOVERY'),
  )
  onProgress({ step: stepOffset + 2, totalSteps, label: 'Recovery key ready' })

  // Step 3 of 3: the recovery verifier -- a third, independent derivation of
  // the same recovery code, per registerRequest's own doc comment
  // (internal/handlers/register.go) and crypto.VerifierLen server-side.
  // deriveRecoveryVerifier normalizes internally, same as
  // deriveRecoveryWrapKey above -- see that call's own comment.
  const verifierSalt = randomSalt()
  const verifier = await deriveRecoveryVerifier(recoveryCode, verifierSalt, SIGNUP_ARGON2_PARAMS)
  onProgress({ step: stepOffset + 3, totalSteps, label: 'Recovery verifier ready' })

  return {
    salt: bytesToBase64(salt),
    argon2Params: SIGNUP_ARGON2_PARAMS,
    wrappedPrivateKeys: {
      nonce: bytesToBase64(profileNonce),
      ciphertext: bytesToBase64(profileCiphertext),
    },

    recoverySalt: bytesToBase64(recoverySalt),
    recoveryArgon2Params: SIGNUP_ARGON2_PARAMS,
    recoveryWrappedPrivateKeys: {
      nonce: bytesToBase64(recoveryNonce),
      ciphertext: bytesToBase64(recoveryCiphertext),
    },

    recoveryVerifierSalt: bytesToBase64(verifierSalt),
    recoveryVerifierParams: SIGNUP_ARGON2_PARAMS,
    recoveryVerifier: bytesToBase64(verifier),

    recoveryCode,
  }
}

/**
 * Generates a fresh signing/wrapping keypair and wraps it under a new
 * password + fresh recovery code/verifier trio -- signup's crypto path.
 * req.userId must be generated by the caller (see uuid.ts) before this
 * runs -- issue #123 made the user uuid client-generated specifically so
 * it exists before signup wraps under it: POST /api/auth/register's
 * UserID field is this same value, sent as-is, not assigned by the
 * server. credentialWrapAAD binds the real uuid from the first wrap, and
 * there is no placeholder and no later re-wrap step.
 */
export async function generateSignupMaterial(
  userId: string,
  password: string,
  onProgress: (step: ProgressStep) => void,
): Promise<SignupMaterial> {
  // Two independent fresh seeds (#402, #406): the wrapping seed is never
  // derived from the signing seed or anything else.
  const signingKey = generateCompositeSigningKey()
  const wrappingKey = generateXWingKey()

  const bundle = encodeKeyBundle({
    signingSeed: signingKey.seed,
    wrappingSeed: wrappingKey.seed,
  })

  const wrapped = await wrapNewCredentials(userId, password, bundle, onProgress)

  return {
    signingPublicKey: bytesToBase64(signingKey.publicKey),
    wrappingPublicKey: bytesToBase64(wrappingKey.publicKey),
    ...wrapped,
  }
}

/**
 * Unwraps wrappedPrivateKeys with key against copy's AAD, validating the
 * decoded bundle's shape. Returns both the raw encoded bytes (what a
 * caller re-wrapping this bundle wholesale, e.g. completeRecovery, needs to
 * re-encrypt unchanged) and the decoded form (what a caller reading the
 * private scalars out of it, e.g. completeLogin, needs) -- decoding once
 * here rather than once per caller.
 */
async function unwrapAndValidate(
  key: Uint8Array,
  wrappedPrivateKeys: { readonly nonce: string; readonly ciphertext: string },
  userId: string,
  copy: 'PROFILE' | 'RECOVERY',
): Promise<{ bundle: Uint8Array; decoded: ReturnType<typeof decodeKeyBundle> }> {
  const bundle = await decrypt(
    key,
    base64ToBytes(wrappedPrivateKeys.nonce),
    base64ToBytes(wrappedPrivateKeys.ciphertext),
    credentialWrapAAD(userId, copy),
  )

  // A corrupt or truncated bundle should fail loudly now, not (for
  // completeRecovery) silently get re-wrapped wholesale, or (for
  // completeLogin) silently sign with garbage key material. decodeKeyBundle
  // checks both seed lengths itself.
  const decoded = decodeKeyBundle(bundle)

  return { bundle, decoded }
}

/**
 * The unwrapped signing and wrapping keypairs for one user, live only for
 * as long as this worker instance keeps them cached (worker.ts's own
 * liveKeys) -- never the raw wrappingPrivateKey/signingSeed on their own,
 * always paired with the userId they belong to so a cache read can confirm
 * it is being used for the account that actually produced it. See
 * worker.ts's own doc comment on liveKeys for why this pair never crosses
 * back out of the worker via postMessage.
 */
export interface LiveKeys {
  readonly userId: string
  /** The composite signing key: login and rotate-keys sign with it. */
  readonly compositeKey: CompositeSigningKey
  /** The X-Wing key; its seed also derives the preferences sealing key. */
  readonly xwingKey: XWingKey
  /**
   * Interim until #407 (halves.ts, recordSigningKey): signs every other
   * record with the composite key's Ed25519 half. Its publicKey is the full
   * composite public key, the identity key payloads name.
   */
  readonly signingKey: ed25519.SigningKey
  /**
   * Interim until #403 (halves.ts, memberUnwrapKey): unwraps group keys with
   * the X-Wing key's X25519 half. Its publicKey is the full X-Wing public
   * key, the identity key payloads name.
   */
  readonly wrappingKey: WrappingKey
}

/** Expands a decoded key bundle into the keys a worker keeps live. */
export function liveKeysFromBundle(
  userId: string,
  decoded: { readonly signingSeed: Uint8Array; readonly wrappingSeed: Uint8Array },
): LiveKeys {
  const compositeKey = compositeSigningKeyFromSeed(decoded.signingSeed)
  const xwingKey = xwingKeyFromSeed(decoded.wrappingSeed)
  return {
    userId,
    compositeKey,
    xwingKey,
    signingKey: recordSigningKey(compositeKey),
    wrappingKey: memberUnwrapKey(xwingKey),
  }
}

/**
 * Completes login step 3: unwraps the PROFILE copy with the password, signs
 * the challenge nonce, and returns the same unwrapped keypair as `keys` --
 * added for issue #34, so worker.ts can cache it (liveKeys) for a later
 * signGroupCreation call in the same worker instance, without a second,
 * redundant Argon2id derivation + decrypt of the same blob. The signature
 * itself is computed here, before this function returns, exactly as before
 * this field was added -- worker.ts's own completeLogin handler still posts
 * only `signature` across postMessage, matching every existing caller's
 * contract unchanged.
 */
export async function completeLogin(req: {
  readonly password: string
  readonly salt: string
  readonly argon2Params: { memoryKiB: number; iterations: number; parallelism: number }
  readonly wrappedPrivateKeys: { readonly nonce: string; readonly ciphertext: string }
  readonly userId: string
  readonly nonce: string
}): Promise<{ signature: string; keys: LiveKeys }> {
  const salt = base64ToBytes(req.salt)
  const key = await deriveKey(req.password, salt, req.argon2Params, KEY_SIZE)
  const { decoded } = await unwrapAndValidate(key, req.wrappedPrivateKeys, req.userId, 'PROFILE')

  const keys = liveKeysFromBundle(req.userId, decoded)
  // Login is composite-signed (#406): the server refuses a signature whose
  // ML-DSA-65 half does not verify.
  const signature = compositeSign(
    keys.compositeKey,
    ed25519.SigningContext.LoginChallenge,
    base64ToBytes(req.nonce),
  )

  return {
    signature: bytesToBase64(signature),
    keys,
  }
}

/**
 * #34: signs a new group's trust anchor and self-signed root role grant
 * with keys' signing key, and wraps groupKey to keys' own wrapping public
 * key -- the creator's own entry point, stored on their own MEMBER# item
 * (Go's models.Membership.WrappedGroupKey) exactly like every other
 * member's wrapped copy will be, not duplicated onto META (PR #142 review
 * dropped that duplicate -- see db.CreateGroupInput.GenerationKeyWrapped's
 * own doc comment on the Go side for why).
 *
 * keys comes from worker.ts's own liveKeys cache, populated by an earlier
 * completeLogin call in this same worker instance -- this function itself
 * takes no password and does no unwrapping, unlike every function above it
 * in this file, since the keypair is already live by the time a group
 * creation request reaches here.
 *
 * The AAD for wrapping groupKey is memberWrapAAD(groupId, keys.userId, 0) --
 * see docs/DESIGN.md's AAD table, "Member's wrapped group key," and
 * internal/crypto/group.go's MemberWrapAAD (the Go counterpart this must
 * match byte-for-byte). This is deliberately NOT the same AAD a GENKEY#
 * chain link would use: a member's own wrapped entry point is
 * member-specific (it binds the member uuid), while a chain link is
 * member-independent.
 */
export async function signGroupCreation(
  keys: LiveKeys,
  groupId: string,
  groupKey: Uint8Array,
): Promise<{
  trustAnchorSignature: string
  rootGrantSortKey: string
  rootGrantSignature: string
  groupKeyWrapped: { ephemeralPub: string; nonce: string; ciphertext: string }
}> {
  const anchorPayload = trustAnchorPayload(keys.userId, keys.signingKey.publicKey, groupId)
  const trustAnchorSignature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.TrustAnchor,
    anchorPayload,
  )

  // The root grant has no predecessor to reference -- grantorGrantRef is ""
  // -- see internal/crypto/group.go's RoleGrantPayload and
  // models.RoleGrant's own doc comment on the Go side for why the root
  // grant's shape is exactly this. rootGrantSortKey is generated here,
  // client-side, and signed as part of the payload (see roleGrantPayload's
  // own doc comment for why the grant's own address must be signed) --
  // it is sent to the server alongside the signature so createGroup can
  // write the grant under the exact address that was signed for, rather
  // than picking one after the fact.
  const rootGrantSortKey = generateGrantSortKey(keys.userId)
  const grantPayload = roleGrantPayload(groupId, keys.userId, 'admin', rootGrantSortKey, '')
  const rootGrantSignature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.RoleGrant,
    grantPayload,
  )

  const wrapAAD = memberWrapAAD(groupId, keys.userId, 0)
  const wrapped = await wrapToIdentity(keys.wrappingKey.publicKey, groupKey, wrapAAD)

  return {
    trustAnchorSignature: bytesToBase64(trustAnchorSignature),
    rootGrantSortKey,
    rootGrantSignature: bytesToBase64(rootGrantSignature),
    groupKeyWrapped: {
      ephemeralPub: bytesToBase64(wrapped.ephemeralPub),
      nonce: bytesToBase64(wrapped.nonce),
      ciphertext: bytesToBase64(wrapped.ciphertext),
    },
  }
}

/**
 * #37: signs a role grant for another member -- the grantor's own Ed25519
 * signature over crypto.RoleGrantPayload (Go)/roleGrantPayload (TS), the
 * same payload and context signGroupCreation uses for the root grant, with
 * the grantor's own CURRENT grant (grantorGrantRef) as its predecessor so
 * the chain of trust can be walked back to the root. grantSortKey is
 * generated here, for the subject, and signed as part of the payload for the
 * reason roleGrantPayload's doc comment gives; the caller sends it back
 * unchanged. A retry after a 'grant_key_taken' conflict must call this again
 * for a fresh key rather than resend.
 */
export function signRoleGrant(
  keys: LiveKeys,
  groupId: string,
  subjectUserId: string,
  role: string,
  grantorGrantRef: string,
): { grantSortKey: string; signature: string } {
  const grantSortKey = generateGrantSortKey(subjectUserId)
  const payload = roleGrantPayload(groupId, subjectUserId, role, grantSortKey, grantorGrantRef)
  const signature = ed25519.sign(keys.signingKey, ed25519.SigningContext.RoleGrant, payload)
  return { grantSortKey, signature: bytesToBase64(signature) }
}

/**
 * #161: signs a successor designation -- the admin's own Ed25519 signature over
 * successorDesignationPayload under SigningContext.SuccessorDesignation. An
 * empty successorUserId is the revocation form. adminGrantRef is the admin's
 * own CURRENT grant (GroupDetail.myGrantSortKey). The row's sort key is
 * generated here, because the payload signs it; a retry after a
 * 'designation_key_taken' conflict must call this again for a fresh one.
 */
export function signSuccessorDesignation(
  keys: LiveKeys,
  groupId: string,
  successorUserId: string,
  periodDays: number,
  adminGrantRef: string,
): { designationSortKey: string; signature: string } {
  const designationSortKey = generateDesignationSortKey(keys.userId)
  const payload = successorDesignationPayload(
    groupId,
    keys.userId,
    successorUserId,
    periodDays,
    designationSortKey,
    adminGrantRef,
  )
  const signature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.SuccessorDesignation,
    payload,
  )
  return { designationSortKey, signature: bytesToBase64(signature) }
}

/**
 * #161: signs a designated successor's claim -- the successor's own signature
 * over successorClaimPayload under SigningContext.SuccessorClaim. The claim
 * row's sort key (a GRANT# key for the successor, dated today UTC) is
 * generated here because the payload signs it, which is also what fixes the
 * claim day; the caller re-checks eligibility against that day before sending.
 */
export function signSuccessorClaim(
  keys: LiveKeys,
  groupId: string,
  designationSortKey: string,
): { claimSortKey: string; signature: string } {
  const claimSortKey = generateGrantSortKey(keys.userId)
  const payload = successorClaimPayload(groupId, keys.userId, designationSortKey, claimSortKey)
  const signature = ed25519.sign(keys.signingKey, ed25519.SigningContext.SuccessorClaim, payload)
  return { claimSortKey, signature: bytesToBase64(signature) }
}

/**
 * #280: signs the wrap record for a member's group-key entry, under the
 * caller's own current signing key. generation and keyEpoch are the entry's
 * own after the write: the generation the entry is wrapped at and the member's
 * KeyEpoch it is wrapped to (what the server stores as WrapEpoch). The reason
 * must agree with the parties: 'self' only for the caller's own entry,
 * 'approval' only for someone else's, as the server's endpoint fixes it. The
 * signed day is today (UTC), judged by the server with a pin's window.
 */
export function signWrapRecord(
  keys: LiveKeys,
  groupId: string,
  memberUserId: string,
  generation: number,
  keyEpoch: number,
  reason: RekeyReason,
  now: Date = new Date(),
): { wrapSignature: string; wrapDay: string } {
  if ((reason === 'self') !== (memberUserId === keys.userId)) {
    throw new Error(
      "crypto: a wrap record's reason must be 'self' exactly for the caller's own entry",
    )
  }
  const wrapDay = now.toISOString().slice(0, 10)
  const signature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.WrapRecord,
    wrapRecordPayload(groupId, keys.userId, memberUserId, generation, keyEpoch, reason, wrapDay),
  )
  return { wrapSignature: bytesToBase64(signature), wrapDay }
}

/**
 * #63: signs a pin of another user's key set under the caller's own current
 * signing key. signingPublicKeys is a set (pinPayload sorts it). The result
 * carries the signing key used, which is what the server checks against the
 * caller's profile and what evaluatePin later requires to be the caller's
 * current key. keyEpoch is the pinned user's KeyEpoch as served, and the signed
 * day is today (UTC), both inside the signed payload (pin v2, #62).
 */
export function signPin(
  keys: LiveKeys,
  pinnedUserId: string,
  signingPublicKeys: readonly Uint8Array[],
  wrappingPublicKey: Uint8Array,
  keyEpoch: number,
  now: Date = new Date(),
): { pinnerSigningPublicKey: string; signature: string; keyEpoch: number; signedDay: string } {
  const signedDay = now.toISOString().slice(0, 10)
  const payload = pinPayload(
    keys.userId,
    pinnedUserId,
    keys.signingKey.publicKey,
    wrappingPublicKey,
    signingPublicKeys,
    keyEpoch,
    signedDay,
  )
  const signature = ed25519.sign(keys.signingKey, ed25519.SigningContext.Pin, payload)
  return {
    pinnerSigningPublicKey: bytesToBase64(keys.signingKey.publicKey),
    signature: bytesToBase64(signature),
    keyEpoch,
    signedDay,
  }
}

/**
 * Signs a verification of another user's fingerprint (#65) under the caller's
 * live signing key. The fingerprint is what the person compared, covering the
 * other user's two current public keys, so the signature goes stale by itself
 * when either changes.
 */
export function signVerification(
  keys: LiveKeys,
  verifiedUserId: string,
  fingerprint: string,
  now: Date = new Date(),
): { verifierSigningPublicKey: string; signature: string; signedDay: string } {
  const signedDay = now.toISOString().slice(0, 10)
  const payload = verificationPayload(
    keys.userId,
    verifiedUserId,
    keys.signingKey.publicKey,
    fingerprint,
    signedDay,
  )
  const signature = ed25519.sign(keys.signingKey, ed25519.SigningContext.Verification, payload)
  return {
    verifierSigningPublicKey: bytesToBase64(keys.signingKey.publicKey),
    signature: bytesToBase64(signature),
    signedDay,
  }
}

/**
 * Whether the worker's cached keys are warm for this account: present, and
 * the same user's. The pre-check a signing screen runs before the user fills
 * anything in, mirroring the two cold cases requireLiveKeys (worker.ts)
 * throws on at signing time (#143).
 */
export function liveKeysWarmFor(keys: LiveKeys | null, userId: string): boolean {
  return keys !== null && keys.userId === userId
}

/**
 * The user's own key fingerprint (fingerprint.ts) over their two current public
 * keys, in the same argument order the invite path and an admin's view of the
 * served keys use, so a member reading this out matches what an admin compares
 * (#178).
 */
export function ownFingerprint(keys: LiveKeys): string {
  return fingerprint(keys.signingKey.publicKey, keys.wrappingKey.publicKey)
}

/**
 * #38: signs step 1 of the invite handshake -- the inviter's own
 * Ed25519 signature over crypto.InviteCreationPayload (Go)/
 * inviteCreationPayload (TS), binding the invite id, group id, the
 * inviter's own current signing public key, and the signed expiry. See
 * docs/DESIGN.md, "Invites -- the signed handshake," step 1.
 *
 * keys comes from worker.ts's own liveKeys cache, exactly like
 * signGroupCreation -- this function itself never sees a password. inviteId
 * is generated by the CALLER (runCreateInvite.ts, via idgen-shaped
 * crypto.getRandomValues, matching generateGrantSortKey's own "client
 * decides, server validates the shape" split for GroupID/RootGrantSortKey
 * before it), since the signed payload binds it and the client must
 * therefore choose it before ever signing.
 *
 * Also returns the inviter's own fingerprint (fingerprint.ts, over keys'
 * two current public keys) -- issue #38: "the generated link carries the
 * inviter's key fingerprint in the URL fragment, which browsers never send
 * to a server," and "show the invitee's fingerprint at this moment, while
 * the user is paying attention" applies symmetrically to the INVITER at
 * the moment they create the link, per docs/DESIGN.md's own "Verification
 * stays available rather than mandatory" section. Computed here rather
 * than as a separate worker call because keys is already live in this
 * exact call.
 *
 * Also derives and returns inviteMACKey (invite.ts's deriveInviteMACKey,
 * over keys.signingKey.seed and inviteId) -- the per-invite secret that
 * closes the gap plain signature verification leaves open: see
 * deriveInviteMACKey's own doc comment for why a malicious server can
 * otherwise mint its own keypair and pass step 3's check without a real
 * invitee. Nothing about this value is ever sent to any server; the
 * caller's job (CreateInviteScreen.tsx) is to embed it in the link's URL
 * fragment, alongside inviterFingerprint, where only the link's actual
 * holder can read it.
 */
export async function signInviteCreation(
  keys: LiveKeys,
  inviteId: string,
  groupId: string,
  expiresAt: string,
): Promise<{ creationSignature: string; inviterFingerprint: string; inviteMACKey: string }> {
  const payload = inviteCreationPayload(inviteId, groupId, keys.signingKey.publicKey, expiresAt)
  const signature = ed25519.sign(keys.signingKey, ed25519.SigningContext.Invite, payload)
  const inviterFingerprint = ownFingerprint(keys)
  const macKey = deriveInviteMACKey(keys.signingKey.seed, inviteId)
  return {
    creationSignature: bytesToBase64(signature),
    inviterFingerprint,
    inviteMACKey: bytesToBase64Url(macKey),
  }
}

/**
 * #39: signs step 2 of the invite handshake -- the invitee's own Ed25519
 * signature over crypto.InviteAcceptancePayload (Go)/inviteAcceptancePayload
 * (TS), binding the invite id and the invitee's own current Ed25519/X25519
 * public keys. See docs/DESIGN.md, "Invites -- the signed handshake," step
 * 2: "Verifies the inviter's signature, then signs {invite_id, ed25519_pub,
 * x25519_pub} with their own key."
 *
 * Verifying the inviter's own creation signature (the first half of step 2)
 * is deliberately NOT this function's job -- it needs only the inviter's
 * signing public key and the step-1 payload, neither of which requires
 * liveKeys or any private material, so it lives as a plain, easily-tested
 * function the caller (runAcceptInvite.ts) invokes directly rather than a
 * worker round trip for no reason. This function is only the half that
 * genuinely needs a live private key.
 *
 * Also computes inviteMAC (invite.ts's computeInviteMAC) over the exact
 * same payload the signature covers, keyed by inviteMACKey -- the invite
 * link's URL fragment, decoded by the caller before this call, never sent
 * to any server. This is what step 3 (the inviter's own client) checks
 * before ever trusting the keys this function signs, closing the gap a
 * malicious server could otherwise exploit -- see deriveInviteMACKey's own
 * doc comment. inviteMACKey is required, not optional: an invite link
 * shared without its fragment (an older format, or a copy that dropped it)
 * cannot be completed with this real proof of possession, and this
 * function has no fallback that silently skips it.
 */
export async function signInviteAcceptance(
  keys: LiveKeys,
  inviteId: string,
  inviteMACKey: Uint8Array,
): Promise<{ acceptanceSignature: string; inviteMAC: string }> {
  const payload = inviteAcceptancePayload(
    inviteId,
    keys.signingKey.publicKey,
    keys.wrappingKey.publicKey,
  )
  const signature = ed25519.sign(keys.signingKey, ed25519.SigningContext.Invite, payload)
  const mac = computeInviteMAC(inviteMACKey, payload)
  return { acceptanceSignature: bytesToBase64(signature), inviteMAC: bytesToBase64(mac) }
}

/**
 * #40: completes step 3 of the invite handshake -- unwraps the inviter's
 * OWN copy of the group key (memberWrapAAD(groupId, keys.userId,
 * ownGeneration), the same AAD signGroupCreation/decryptGroupNames already
 * use for this member's own entry point) and re-wraps it to the invitee's
 * signed X25519 public key under memberWrapAAD(groupId, invitedUserId,
 * ownGeneration) -- the invitee's own future entry point, exactly the shape
 * their MEMBER# item will carry. See docs/DESIGN.md: "wraps the group key
 * to the X25519 key that was signed in step 2 -- never to a key the server
 * offers unilaterally."
 *
 * The AAD's generation is the INVITER's own current generation
 * (ownWrappedGroupKey's), not necessarily 0 -- correct today because no key
 * rotation (#78) exists yet, so every member's generation is always 0 and
 * this parameter is trivially fixed; kept as a real parameter (matching
 * decryptGroupNames' own reasoning) so completing against a rotated group
 * needs no signature change later. This function does NOT itself verify
 * AcceptanceSignature -- see worker.ts's own completeInvite handler for why
 * that verification happens in the caller, using data this function never
 * receives (the invitee's own signed Ed25519 public key, checked against
 * AcceptanceSignature, is a separate value from invitedX25519PublicKey,
 * which THIS function uses only to wrap to, never to verify anything).
 */
/**
 * Thrown by completeInvite when inviteMAC does not verify against the
 * invite's own MAC key -- see completeInvite's own doc comment for what
 * this actually catches: a malicious server presenting keys/a signature
 * it minted itself, rather than a real invitee's. Distinguished from a
 * plain Error so callers (runCompleteInvites.ts) can report it as its own
 * outcome rather than a generic crypto failure.
 */
export class InviteMACError extends Error {
  constructor() {
    super('crypto: invite MAC does not verify -- this response may not be from the real invitee')
    this.name = 'InviteMACError'
  }
}

export async function completeInvite(
  keys: LiveKeys,
  inviteId: string,
  groupId: string,
  ownWrappedGroupKey: Wrapped,
  ownGeneration: number,
  invitedUserId: string,
  invitedEd25519PublicKey: Uint8Array,
  invitedX25519PublicKey: Uint8Array,
  inviteMAC: Uint8Array,
  inviterGrantRef: string,
  day: string,
): Promise<{
  wrappedGroupKey: { ephemeralPub: string; nonce: string; ciphertext: string }
  generation: number
  admission: { inviterGrantRef: string; day: string; signature: string }
}> {
  // The real fix for the gap plain Ed25519 verification leaves open (see
  // deriveInviteMACKey's own doc comment): invitedEd25519PublicKey,
  // invitedX25519PublicKey and the acceptance signature all arrive in the
  // same server response, which a malicious server fully controls -- it
  // can mint its own keypair, self-sign, and pass runCompleteInvites.ts's
  // own signature check with no real invitee involved at all. inviteMAC
  // is the one value that check cannot forge: it is MAC_k(payload) under
  // k, a secret this inviter derives fresh from their OWN long-term seed
  // (never stored, never sent to any server) and the invite link's
  // fragment carried to whoever actually held the real link. Re-deriving
  // k and checking the MAC here -- inside the one place that already
  // holds keys.signingKey.seed -- is what actually binds this completion
  // to the real invitee, rather than to whatever the server chose to
  // serve.
  const macKey = deriveInviteMACKey(keys.signingKey.seed, inviteId)
  const payload = inviteAcceptancePayload(inviteId, invitedEd25519PublicKey, invitedX25519PublicKey)
  if (!verifyInviteMAC(macKey, payload, inviteMAC)) {
    throw new InviteMACError()
  }

  const ownUnwrapAAD = memberWrapAAD(groupId, keys.userId, ownGeneration)
  const groupKey = await unwrap(keys.wrappingKey.privateKey, ownWrappedGroupKey, ownUnwrapAAD)

  const wrapAAD = memberWrapAAD(groupId, invitedUserId, ownGeneration)
  const wrapped = await wrapToIdentity(invitedX25519PublicKey, groupKey, wrapAAD)

  // The durable record that this inviter admitted this invitee (#178). The
  // invite rows are deleted at completion and a plain member has no grant, so
  // this is the only signed statement of who is a member; a rotating admin
  // checks it before wrapping a new group key to anyone. Signed only after the
  // MAC above has bound these keys to the real invitee.
  const admissionSignature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.Admission,
    admissionPayload(
      groupId,
      keys.userId,
      invitedUserId,
      invitedEd25519PublicKey,
      invitedX25519PublicKey,
      inviteId,
      inviterGrantRef,
      day,
      ownGeneration,
    ),
  )

  return {
    wrappedGroupKey: {
      ephemeralPub: bytesToBase64(wrapped.ephemeralPub),
      nonce: bytesToBase64(wrapped.nonce),
      ciphertext: bytesToBase64(wrapped.ciphertext),
    },
    generation: ownGeneration,
    admission: { inviterGrantRef, day, signature: bytesToBase64(admissionSignature) },
  }
}

/**
 * #72: signs a request to join a public group with the caller's own signing key, over the caller's
 * CURRENT keys. The server stores the keys from the caller's profile, not from the request, and
 * checks this signature against them; an approver's client checks it again.
 */
export function signJoinRequest(
  keys: LiveKeys,
  requestId: string,
  groupId: string,
): { signature: string } {
  const payload = joinRequestPayload(
    requestId,
    groupId,
    keys.userId,
    keys.signingKey.publicKey,
    keys.wrappingKey.publicKey,
  )
  const signature = ed25519.sign(keys.signingKey, ed25519.SigningContext.JoinRequest, payload)
  return { signature: bytesToBase64(signature) }
}

/**
 * #178 part 5b: signs a fresh admission of a member who is already in the
 * group (a re-admission). The same AdmissionPayload completeInvite signs, over
 * the member's CURRENT keys, with a caller-chosen UUID in the invite slot:
 * there is no invite, and nothing looks it up. No MAC applies, because there is
 * no invite link; the caller is responsible for having confirmed the keys
 * (pin and fingerprint) before this signs anything.
 */
export function signReadmission(
  keys: LiveKeys,
  groupId: string,
  subjectUserId: string,
  subjectEd25519PublicKey: Uint8Array,
  subjectX25519PublicKey: Uint8Array,
  inviteId: string,
  inviterGrantRef: string,
  day: string,
  generation: number,
): { inviterGrantRef: string; day: string; signature: string } {
  const signature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.Admission,
    admissionPayload(
      groupId,
      keys.userId,
      subjectUserId,
      subjectEd25519PublicKey,
      subjectX25519PublicKey,
      inviteId,
      inviterGrantRef,
      day,
      generation,
    ),
  )
  return { inviterGrantRef, day, signature: bytesToBase64(signature) }
}

/** A Wrapped, base64-encoded for the wire (and for postMessage). */
export interface WireWrapped {
  ephemeralPub: string
  nonce: string
  ciphertext: string
}

export function toWireWrapped(w: Wrapped): WireWrapped {
  return {
    ephemeralPub: bytesToBase64(w.ephemeralPub),
    nonce: bytesToBase64(w.nonce),
    ciphertext: bytesToBase64(w.ciphertext),
  }
}

export async function unwrapOwnGroupKey(
  keys: LiveKeys,
  groupId: string,
  ownWrappedGroupKey: Wrapped,
  ownGeneration: number,
): Promise<Uint8Array> {
  const groupKey = await unwrap(
    keys.wrappingKey.privateKey,
    ownWrappedGroupKey,
    memberWrapAAD(groupId, keys.userId, ownGeneration),
  )
  if (groupKey.length !== KEY_SIZE) {
    throw new Error('crypto: unwrapped group key has the wrong length')
  }
  return groupKey
}

/**
 * #58: mints the next generation's group key for a Rotating-group removal and
 * returns what DELETE /api/groups/{gid}/members/{uid}'s `rotation` body
 * carries: the new generation (ownGeneration + 1, which the server requires),
 * the GENKEY# chain link, and the new key wrapped for the caller.
 *
 * The link is the OLD key encrypted under the NEW one with genKeyAAD(gid,
 * ownGeneration), so a holder of the new key walks backward and a holder of
 * only the old key learns nothing about the new one. The caller wraps the new
 * key to THEMSELVES: that wrap is the only durable copy of the minted key
 * anywhere, and every later step (re-wrapping members, resuming after a closed
 * tab) re-derives it from the caller's own MEMBER# entry rather than keeping it
 * in memory. The new key never leaves this module in the clear. Also signs
 * the rotation start naming `subjectUserId`, the member being removed.
 */
export async function startGroupRotation(
  keys: LiveKeys,
  groupId: string,
  ownWrappedGroupKey: Wrapped,
  ownGeneration: number,
  subjectUserId: string,
): Promise<{
  generation: number
  link: { nonce: string; ciphertext: string }
  removerWrappedKey: WireWrapped
  startSignature: string
}> {
  const oldKey = await unwrapOwnGroupKey(keys, groupId, ownWrappedGroupKey, ownGeneration)
  const newKey = crypto.getRandomValues(new Uint8Array(KEY_SIZE))
  const generation = ownGeneration + 1

  const link = await encrypt(newKey, oldKey, genKeyAAD(groupId, ownGeneration))
  const removerWrapped = await wrapToIdentity(
    keys.wrappingKey.publicKey,
    newKey,
    memberWrapAAD(groupId, keys.userId, generation),
  )
  // The signature names whom this rotation removes (#178), so an admin who
  // resumes it later excludes them without trusting the server's member list.
  const startSignature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.RotationStart,
    rotationStartPayload(groupId, keys.userId, subjectUserId, generation),
  )
  return {
    generation,
    link: { nonce: bytesToBase64(link.nonce), ciphertext: bytesToBase64(link.ciphertext) },
    removerWrappedKey: toWireWrapped(removerWrapped),
    startSignature: bytesToBase64(startSignature),
  }
}

/**
 * #62: mints the next generation's group key for the self re-key of an admin who
 * rotated their account keys. Same minting as startGroupRotation, but the old
 * key comes from the HANDOFF# row (the group key wrapped to the caller's NEW
 * X25519 key under handoffWrapAAD), because the caller's MEMBER# entry is still
 * wrapped to the key they rotated away from and only that old key opens it. The
 * link is the handed-off key under the new one, so the chain stays unbroken.
 * Removes no one: the start is signed under the rekey context, naming the
 * caller as the member re-keyed, with reason "self".
 */
export async function startSelfRekey(
  keys: LiveKeys,
  groupId: string,
  handoffGeneration: number,
  handoffWrappedKey: Wrapped,
): Promise<{
  generation: number
  link: { nonce: string; ciphertext: string }
  removerWrappedKey: WireWrapped
  startSignature: string
}> {
  const oldKey = await unwrap(
    keys.wrappingKey.privateKey,
    handoffWrappedKey,
    handoffWrapAAD(keys.userId, groupId, handoffGeneration, keys.wrappingKey.publicKey),
  )
  if (oldKey.length !== KEY_SIZE) {
    throw new Error('crypto: handed-off group key has the wrong length')
  }
  const newKey = crypto.getRandomValues(new Uint8Array(KEY_SIZE))
  const generation = handoffGeneration + 1

  const link = await encrypt(newKey, oldKey, genKeyAAD(groupId, handoffGeneration))
  const ownWrapped = await wrapToIdentity(
    keys.wrappingKey.publicKey,
    newKey,
    memberWrapAAD(groupId, keys.userId, generation),
  )
  const startSignature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.RotationRekey,
    rotationRekeyPayload(groupId, keys.userId, keys.userId, generation, 'self'),
  )
  return {
    generation,
    link: { nonce: bytesToBase64(link.nonce), ciphertext: bytesToBase64(link.ciphertext) },
    removerWrappedKey: toWireWrapped(ownWrapped),
    startSignature: bytesToBase64(startSignature),
  }
}

/**
 * #62: the self-wrap of a member of an Open group who rotated their account
 * keys. An Open group mints no key, so this only moves the caller's entry point
 * to their new X25519 key: it opens the HANDOFF# row (the group key wrapped to
 * the new key under handoffWrapAAD, because the MEMBER# entry is still wrapped
 * to the key they rotated away from) and wraps the same key to the same key
 * under the entry's own AAD at the same generation.
 */
export async function selfWrapFromHandoff(
  keys: LiveKeys,
  groupId: string,
  handoffGeneration: number,
  handoffWrappedKey: Wrapped,
): Promise<WireWrapped> {
  const groupKey = await unwrap(
    keys.wrappingKey.privateKey,
    handoffWrappedKey,
    handoffWrapAAD(keys.userId, groupId, handoffGeneration, keys.wrappingKey.publicKey),
  )
  if (groupKey.length !== KEY_SIZE) {
    throw new Error('crypto: handed-off group key has the wrong length')
  }
  const ownWrapped = await wrapToIdentity(
    keys.wrappingKey.publicKey,
    groupKey,
    memberWrapAAD(groupId, keys.userId, handoffGeneration),
  )
  return toWireWrapped(ownWrapped)
}

/**
 * #62: mints the next generation's key for an admin's approval of a dormant
 * member's new keys, when the member's entry is still at the admin's
 * generation (so the old keys hold the current key and approving must mint).
 * Same minting as startGroupRotation, plus the new key wrapped to the member's
 * NEW X25519 key under their entry's AAD at the new generation. Removes no one:
 * the start is signed under the rekey context naming the member, with reason
 * "approval".
 *
 * `memberWrappingPublicKey` arrives from the caller, which has ALREADY approved
 * it against the member's pin (this function has no pins; wrapping to a
 * substituted key would hand the server the group key). The caller must send
 * the member's keyEpoch from that same pin-checked projection: the server
 * stamps it as the entry's WrapEpoch and nothing ties it to this key. The
 * caller's own id is refused: that is the self re-key.
 */
export async function startApprovalRekey(
  keys: LiveKeys,
  groupId: string,
  ownWrappedGroupKey: Wrapped,
  ownGeneration: number,
  memberUserId: string,
  memberWrappingPublicKey: Uint8Array,
): Promise<{
  generation: number
  link: { nonce: string; ciphertext: string }
  removerWrappedKey: WireWrapped
  memberWrappedKey: WireWrapped
  startSignature: string
}> {
  if (memberUserId === keys.userId) {
    throw new Error('crypto: refusing to approve the caller with a re-key; use the self re-key')
  }
  const oldKey = await unwrapOwnGroupKey(keys, groupId, ownWrappedGroupKey, ownGeneration)
  const newKey = crypto.getRandomValues(new Uint8Array(KEY_SIZE))
  const generation = ownGeneration + 1

  const link = await encrypt(newKey, oldKey, genKeyAAD(groupId, ownGeneration))
  const ownWrapped = await wrapToIdentity(
    keys.wrappingKey.publicKey,
    newKey,
    memberWrapAAD(groupId, keys.userId, generation),
  )
  const memberWrapped = await wrapToIdentity(
    memberWrappingPublicKey,
    newKey,
    memberWrapAAD(groupId, memberUserId, generation),
  )
  const startSignature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.RotationRekey,
    rotationRekeyPayload(groupId, keys.userId, memberUserId, generation, 'approval'),
  )
  return {
    generation,
    link: { nonce: bytesToBase64(link.nonce), ciphertext: bytesToBase64(link.ciphertext) },
    removerWrappedKey: toWireWrapped(ownWrapped),
    memberWrappedKey: toWireWrapped(memberWrapped),
    startSignature: bytesToBase64(startSignature),
  }
}

/**
 * #178: the one thing a LEAVING member contributes to the rotation their leave
 * starts: a signature over the rotation start naming THEMSELVES as the member
 * removed, for the generation after their own. They mint no key and wrap
 * nothing, so a hostile leaver never holds the next generation's key; an admin
 * at their generation takes the marker over and mints it (startGroupRotation).
 */
export function signLeaveRotationStart(
  keys: LiveKeys,
  groupId: string,
  ownGeneration: number,
): { generation: number; startSignature: string } {
  const generation = ownGeneration + 1
  const startSignature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.RotationStart,
    rotationStartPayload(groupId, keys.userId, keys.userId, generation),
  )
  return { generation, startSignature: bytesToBase64(startSignature) }
}

/**
 * #58: re-wraps the caller's CURRENT group key (their own entry at
 * ownGeneration, which during a rotation is the new generation) to each
 * recipient, for PUT /api/groups/{gid}/rotation/members. The AAD names the
 * recipient and ownGeneration, matching what that recipient's MEMBER# item
 * will be read with.
 *
 * recipients' public keys arrive from the caller, which has ALREADY checked
 * each against the caller's signed pins; this function cannot (it has no pins)
 * and wrapping to a server-substituted key would hand the server the group key.
 * It refuses the caller's own id (their entry is already current and the
 * server rejects it) and a key that is not 32 bytes.
 */
export async function rewrapGroupKey(
  keys: LiveKeys,
  groupId: string,
  ownWrappedGroupKey: Wrapped,
  ownGeneration: number,
  recipients: readonly { userId: string; x25519PublicKey: Uint8Array }[],
): Promise<{ userId: string; wrappedKey: WireWrapped }[]> {
  const groupKey = await unwrapOwnGroupKey(keys, groupId, ownWrappedGroupKey, ownGeneration)
  const out: { userId: string; wrappedKey: WireWrapped }[] = []
  for (const r of recipients) {
    if (r.userId === keys.userId) {
      throw new Error('crypto: refusing to re-wrap the group key to the caller')
    }
    const wrapped = await wrapToIdentity(
      r.x25519PublicKey,
      groupKey,
      memberWrapAAD(groupId, r.userId, ownGeneration),
    )
    out.push({ userId: r.userId, wrappedKey: toWireWrapped(wrapped) })
  }
  return out
}

/**
 * #35: decrypts a batch of private groups' names and descriptions for the
 * group list, using keys' wrapping key -- the read-path counterpart of
 * signGroupCreation's wrap. For each group: unwrap the member's own
 * WrappedGroupKey (memberWrapAAD(groupId, keys.userId, generation), the
 * same AAD signGroupCreation wrapped under) to recover the group key, then
 * decrypt nameCiphertext/descriptionCiphertext under
 * groupNameAAD(groupId, 'NAME'|'DESC', generation).
 *
 * Two generations are involved and must not be conflated: `generation` is
 * the member's own (what their WrappedGroupKey is wrapped for, used to
 * unwrap), `nameGeneration` is the one the name/description ciphertext was
 * encrypted under (used for the AAD). Rotation does not re-encrypt the name,
 * so after one they diverge: the member's key is for the newer generation and
 * the name needs the older one's. The caller supplies the GENKEY# links
 * between the two (`chain`) and walkChainDown follows them back.
 *
 * One group's failure (a stale cache entry, corrupt ciphertext, a
 * generation mismatch) does not throw and does not fail the batch -- see
 * DecryptGroupNamesResponse's own doc comment on the protocol side for why
 * a partial result beats blanking the whole list. Only name/description
 * are best-effort per group; a request-level problem (liveKeys cold or
 * wrong account) is still the caller's job to check before calling this,
 * same as signGroupCreation.
 */
export async function decryptGroupNames(
  keys: LiveKeys,
  groups: DecryptGroupNamesRequest['groups'],
): Promise<DecryptedGroupName[]> {
  const results: DecryptedGroupName[] = []
  for (const group of groups) {
    results.push(await decryptOneGroupName(keys, group))
  }
  return results
}

async function decryptOneGroupName(
  keys: LiveKeys,
  group: DecryptGroupNamesRequest['groups'][number],
): Promise<DecryptedGroupName> {
  try {
    const wrappedGroupKey: Wrapped = {
      ephemeralPub: base64ToBytes(group.wrappedGroupKey.ephemeralPub),
      nonce: base64ToBytes(group.wrappedGroupKey.nonce),
      ciphertext: base64ToBytes(group.wrappedGroupKey.ciphertext),
    }
    const unwrapAAD = memberWrapAAD(group.groupId, keys.userId, group.generation)
    const ownKey = await unwrap(keys.wrappingKey.privateKey, wrappedGroupKey, unwrapAAD)
    // The key for the generation the name was sealed under, which is older
    // than the member's own once the group has rotated since.
    const groupKey = await walkChainDown(
      ownKey,
      group.groupId,
      group.generation,
      group.nameGeneration,
      group.chain ?? [],
    )

    // The name/description AAD binds nameGeneration -- the generation they
    // were encrypted under -- NOT the member's own generation used to
    // unwrap above. Rotation does not re-encrypt the name (DESIGN.md), so
    // once rotation exists the two diverge.
    const name = await decryptGroupText(
      groupKey,
      group.groupId,
      'NAME',
      group.nameGeneration,
      group.nameCiphertext,
    )
    const description = await decryptGroupText(
      groupKey,
      group.groupId,
      'DESC',
      group.nameGeneration,
      group.descriptionCiphertext,
    )
    return { groupId: group.groupId, name, description }
  } catch {
    // Deliberately swallowed -- see this function's own doc comment (on
    // decryptGroupNames) for why one group's decrypt failure surfaces as
    // null fields here rather than rejecting the whole batch.
    return { groupId: group.groupId, name: null, description: null }
  }
}

/**
 * #42: seals and signs a post. Unwraps the caller's own entry (generation
 * `generation`), walks the GENKEY# links down to `postGeneration` -- the key new
 * posts use, one below the caller's own while a rotation runs -- then seals
 * title, body and the exact time under a fresh random IV with
 * postAAD(group, sortKey, postGeneration), and signs the address-bound payload
 * (author, group, sort key, generation, UTC day, ciphertext hash) under the
 * caller's current signing key. The sort key is chosen here, because the
 * signature covers it: `POST#<UTC day>#<16 hex>`.
 */
export async function sealPost(
  keys: LiveKeys,
  req: SealPostMaterial & { readonly title: string; readonly body: string },
  now: Date = new Date(),
): Promise<{
  sortKey: string
  generation: number
  nonce: string
  ciphertext: string
  signature: string
}> {
  const day = now.toISOString().slice(0, 10)
  const sortKey = `POST#${day}#${bytesToHex(crypto.getRandomValues(new Uint8Array(8)))}`
  const sealed = await sealPostContent(
    keys,
    req,
    sortKey,
    { title: req.title, body: req.body, at: now.toISOString() },
    day,
  )
  return {
    sortKey,
    generation: req.postGeneration,
    nonce: sealed.nonce,
    ciphertext: sealed.ciphertext,
    signature: sealed.signature,
  }
}

const POST_SORT_KEY = /^POST#(\d{4}-\d{2}-\d{2})#[0-9a-f]{16}$/

/**
 * #45: seals an EDIT of one's own post. The sort key is the post's own and does
 * not change; `at` stays the original write time and `editedAt` is set (version
 * 2, post.ts). The signature covers the sort key and the edit's day, which is the
 * LATER of today and the day the post was filed: the server refuses an edit
 * signed before the filing day (readers would show it as an invalid signature),
 * so a device whose clock runs behind still gets a valid edit. `editedAt` follows
 * the same rule, so it stays on the signed day and never before `at`.
 */
export async function sealPostEdit(
  keys: LiveKeys,
  req: SealPostMaterial & {
    readonly sortKey: string
    readonly title: string
    readonly body: string
    /** The post's original write time, kept by the edit. */
    readonly at: string
  },
  now: Date = new Date(),
): Promise<{
  sortKey: string
  generation: number
  signedDay: string
  nonce: string
  ciphertext: string
  signature: string
}> {
  const filed = POST_SORT_KEY.exec(req.sortKey)?.[1]
  if (filed === undefined) throw new Error('post: not a post sort key')
  const today = now.toISOString().slice(0, 10)
  const day = today > filed ? today : filed
  const nowIso = now.toISOString()
  const editedAt = nowIso > req.at ? nowIso : req.at
  const sealed = await sealPostContent(
    keys,
    req,
    req.sortKey,
    { title: req.title, body: req.body, at: req.at, editedAt },
    day,
  )
  return { sortKey: req.sortKey, generation: req.postGeneration, signedDay: day, ...sealed }
}

interface SealPostMaterial {
  readonly groupId: string
  readonly generation: number
  readonly postGeneration: number
  readonly wrappedGroupKey: { ephemeralPub: string; nonce: string; ciphertext: string }
  readonly chain?: readonly {
    generation: number
    wrapped: { nonce: string; ciphertext: string }
  }[]
}

async function sealPostContent(
  keys: LiveKeys,
  req: SealPostMaterial,
  sortKey: string,
  content: PostContent,
  day: string,
): Promise<{ nonce: string; ciphertext: string; signature: string }> {
  const ownKey = await unwrap(
    keys.wrappingKey.privateKey,
    {
      ephemeralPub: base64ToBytes(req.wrappedGroupKey.ephemeralPub),
      nonce: base64ToBytes(req.wrappedGroupKey.nonce),
      ciphertext: base64ToBytes(req.wrappedGroupKey.ciphertext),
    },
    memberWrapAAD(req.groupId, keys.userId, req.generation),
  )
  const groupKey = await walkChainDown(
    ownKey,
    req.groupId,
    req.generation,
    req.postGeneration,
    req.chain ?? [],
  )
  const sealed = await encrypt(
    groupKey,
    encodePost(content),
    postAAD(req.groupId, sortKey, req.postGeneration),
  )
  const signature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.Post,
    signedPayload(keys.userId, req.groupId, sortKey, req.postGeneration, day, sealed.ciphertext),
  )
  return {
    nonce: bytesToBase64(sealed.nonce),
    ciphertext: bytesToBase64(sealed.ciphertext),
    signature: bytesToBase64(signature),
  }
}

/**
 * Unwraps the caller's own entry once and returns a lookup of the group key for
 * a generation, derived down the GENKEY# chain and remembered. A generation
 * that cannot be derived (newer than the member holds, a missing or failed
 * link) is remembered as null, so everything under it is unreadable without
 * retrying. Only the unwrap of the caller's own entry rejects.
 */
async function generationKeys(
  keys: LiveKeys,
  req: {
    readonly groupId: string
    readonly generation: number
    readonly wrappedGroupKey: { ephemeralPub: string; nonce: string; ciphertext: string }
    readonly chain?: readonly {
      generation: number
      wrapped: { nonce: string; ciphertext: string }
    }[]
  },
): Promise<(generation: number) => Promise<Uint8Array | null>> {
  const ownKey = await unwrap(
    keys.wrappingKey.privateKey,
    {
      ephemeralPub: base64ToBytes(req.wrappedGroupKey.ephemeralPub),
      nonce: base64ToBytes(req.wrappedGroupKey.nonce),
      ciphertext: base64ToBytes(req.wrappedGroupKey.ciphertext),
    },
    memberWrapAAD(req.groupId, keys.userId, req.generation),
  )
  // One derivation per generation; a generation that cannot be derived is
  // remembered as such so every post under it is unreadable without retrying.
  const byGeneration = new Map<number, Promise<Uint8Array | null>>()
  const keyFor = (generation: number): Promise<Uint8Array | null> => {
    let found = byGeneration.get(generation)
    if (found === undefined) {
      found = walkChainDown(ownKey, req.groupId, req.generation, generation, req.chain ?? []).catch(
        () => null,
      )
      byGeneration.set(generation, found)
    }
    return found
  }
  return keyFor
}

/**
 * #43: opens stored posts. Unwraps the caller's own entry once, then derives the
 * key for each distinct post generation by walking the GENKEY# links down, and
 * decrypts each post under postAAD(group, sortKey, generation). A post that
 * does not open (a newer generation than the member holds, a missing link, a
 * failed tag, a layout that does not decode) is `unreadable`; the caller shows
 * it as such without blaming anyone, because the nonce is not signed and so a
 * failure to open proves nothing about the author (docs/DESIGN.md, "For the
 * reader"). Only the unwrap of the caller's own entry rejects: that is not about
 * any one post.
 */
export async function openPosts(
  keys: LiveKeys,
  req: {
    readonly groupId: string
    readonly generation: number
    readonly wrappedGroupKey: { ephemeralPub: string; nonce: string; ciphertext: string }
    readonly chain?: readonly {
      generation: number
      wrapped: { nonce: string; ciphertext: string }
    }[]
    readonly posts: readonly {
      readonly sortKey: string
      readonly generation: number
      readonly nonce: string
      readonly ciphertext: string
    }[]
  },
): Promise<OpenedPost[]> {
  const keyFor = await generationKeys(keys, req)
  const out: OpenedPost[] = []
  for (const p of req.posts) {
    try {
      const groupKey = await keyFor(p.generation)
      if (groupKey === null) {
        out.push({ kind: 'unreadable' })
        continue
      }
      const plain = await decrypt(
        groupKey,
        base64ToBytes(p.nonce),
        base64ToBytes(p.ciphertext),
        postAAD(req.groupId, p.sortKey, p.generation),
      )
      const content = decodePost(plain)
      out.push({
        kind: 'opened',
        title: content.title,
        body: content.body,
        at: content.at,
        ...(content.editedAt !== undefined && { editedAt: content.editedAt }),
      })
    } catch {
      out.push({ kind: 'unreadable' })
    }
  }
  return out
}

/**
 * #44: seals and signs a comment. Same shape as sealPost: unwraps the caller's
 * own entry, walks the GENKEY# links down to `commentGeneration`, seals the text
 * and exact time under commentAAD(post, path, generation) and signs
 * (author, group, `CMT#<path>`, generation, UTC day, ciphertext) under
 * ContextComment. The CLIENT picks the path (the signature and the AAD cover
 * it); on 409 `comment_path_taken` / `comment_path_skips` the caller seals again
 * with the `nextPath` the server answered.
 */
export async function sealComment(
  keys: LiveKeys,
  req: SealCommentMaterial & { readonly text: string },
  now: Date = new Date(),
): Promise<SealedCommentMaterial> {
  return sealCommentContent(keys, req, { text: req.text, at: now.toISOString() }, now)
}

/**
 * #45: seals an EDIT of one's own comment. Same path, the generation new
 * comments use now, a fresh nonce (encrypt draws one, and the server refuses a
 * nonce this comment has already been sealed under), the ORIGINAL `at` kept and
 * `editedAt` set to now, which makes it a version 2 layout (comment.ts). The
 * signature covers the same `CMT#<path>` and TODAY's UTC day, so a reader picks
 * the signing key for the edit and not for the original.
 */
export async function sealCommentEdit(
  keys: LiveKeys,
  req: SealCommentMaterial & { readonly text: string; readonly at: string },
  now: Date = new Date(),
): Promise<SealedCommentMaterial> {
  return sealCommentContent(
    keys,
    req,
    { text: req.text, at: req.at, editedAt: now.toISOString() },
    now,
  )
}

interface SealCommentMaterial {
  readonly groupId: string
  readonly postId: string
  readonly path: string
  readonly generation: number
  readonly commentGeneration: number
  readonly wrappedGroupKey: { ephemeralPub: string; nonce: string; ciphertext: string }
  readonly chain?: readonly {
    generation: number
    wrapped: { nonce: string; ciphertext: string }
  }[]
}

interface SealedCommentMaterial {
  path: string
  generation: number
  signedDay: string
  nonce: string
  ciphertext: string
  signature: string
}

async function sealCommentContent(
  keys: LiveKeys,
  req: SealCommentMaterial,
  content: CommentContent,
  now: Date,
): Promise<SealedCommentMaterial> {
  const ownKey = await unwrap(
    keys.wrappingKey.privateKey,
    {
      ephemeralPub: base64ToBytes(req.wrappedGroupKey.ephemeralPub),
      nonce: base64ToBytes(req.wrappedGroupKey.nonce),
      ciphertext: base64ToBytes(req.wrappedGroupKey.ciphertext),
    },
    memberWrapAAD(req.groupId, keys.userId, req.generation),
  )
  const groupKey = await walkChainDown(
    ownKey,
    req.groupId,
    req.generation,
    req.commentGeneration,
    req.chain ?? [],
  )
  const day = now.toISOString().slice(0, 10)
  const sealed = await encrypt(
    groupKey,
    encodeComment(content),
    commentAAD(req.postId, req.path, req.commentGeneration),
  )
  const signature = ed25519.sign(
    keys.signingKey,
    ed25519.SigningContext.Comment,
    signedPayload(
      keys.userId,
      req.groupId,
      `CMT#${req.path}`,
      req.commentGeneration,
      day,
      sealed.ciphertext,
    ),
  )
  return {
    path: req.path,
    generation: req.commentGeneration,
    signedDay: day,
    nonce: bytesToBase64(sealed.nonce),
    ciphertext: bytesToBase64(sealed.ciphertext),
    signature: bytesToBase64(signature),
  }
}

/**
 * #44: opens a page of a post's comments. Same rules as openPosts: one unwrap,
 * one derivation per generation, and a comment that does not open (a newer
 * generation than the member holds, a missing link, a failed tag, a layout that
 * does not decode) is `unreadable` without blaming anyone. The AAD binds the
 * post, the path and the generation (commentAAD), so a comment moved under
 * another post or path lands here too.
 */
export async function openComments(
  keys: LiveKeys,
  req: {
    readonly groupId: string
    readonly postId: string
    readonly generation: number
    readonly wrappedGroupKey: { ephemeralPub: string; nonce: string; ciphertext: string }
    readonly chain?: readonly {
      generation: number
      wrapped: { nonce: string; ciphertext: string }
    }[]
    readonly comments: readonly {
      readonly path: string
      readonly generation: number
      readonly nonce: string
      readonly ciphertext: string
    }[]
  },
): Promise<OpenedComment[]> {
  const keyFor = await generationKeys(keys, req)
  const out: OpenedComment[] = []
  for (const c of req.comments) {
    try {
      const groupKey = await keyFor(c.generation)
      if (groupKey === null) {
        out.push({ kind: 'unreadable' })
        continue
      }
      const plain = await decrypt(
        groupKey,
        base64ToBytes(c.nonce),
        base64ToBytes(c.ciphertext),
        commentAAD(req.postId, c.path, c.generation),
      )
      const content = decodeComment(plain)
      out.push({
        kind: 'opened',
        text: content.text,
        at: content.at,
        ...(content.editedAt !== undefined && { editedAt: content.editedAt }),
      })
    } catch {
      out.push({ kind: 'unreadable' })
    }
  }
  return out
}

/**
 * #46: seals a reaction. The plaintext is one table index byte (reaction.ts), so
 * the ciphertext is always 17 bytes, under reactionAAD(post, target, reactor,
 * generation) with the CALLER as the reactor. Nothing is signed: the AAD is
 * public and every member holds the key, so it proves nothing about the sealer
 * (docs/DESIGN.md "Reactions are not signed").
 */
export async function sealReaction(
  keys: LiveKeys,
  req: {
    readonly groupId: string
    readonly postId: string
    readonly target: string
    readonly generation: number
    readonly reactionGeneration: number
    readonly wrappedGroupKey: { ephemeralPub: string; nonce: string; ciphertext: string }
    readonly chain?: readonly {
      generation: number
      wrapped: { nonce: string; ciphertext: string }
    }[]
    readonly index: number
  },
): Promise<{ generation: number; nonce: string; ciphertext: string }> {
  const plaintext = encodeReaction(req.index)
  const ownKey = await unwrap(
    keys.wrappingKey.privateKey,
    {
      ephemeralPub: base64ToBytes(req.wrappedGroupKey.ephemeralPub),
      nonce: base64ToBytes(req.wrappedGroupKey.nonce),
      ciphertext: base64ToBytes(req.wrappedGroupKey.ciphertext),
    },
    memberWrapAAD(req.groupId, keys.userId, req.generation),
  )
  const groupKey = await walkChainDown(
    ownKey,
    req.groupId,
    req.generation,
    req.reactionGeneration,
    req.chain ?? [],
  )
  const sealed = await encrypt(
    groupKey,
    plaintext,
    reactionAAD(req.postId, req.target, keys.userId, req.reactionGeneration),
  )
  return {
    generation: req.reactionGeneration,
    nonce: bytesToBase64(sealed.nonce),
    ciphertext: bytesToBase64(sealed.ciphertext),
  }
}

/**
 * #46: opens a page's reactions, as openComments does: one unwrap, one derivation
 * per generation, and a reaction that does not open (a newer generation, a moved
 * row, a byte this build has no reaction for) is `unreadable` without blaming
 * anyone. The AAD binds the post, the target, the reactor and the generation.
 */
export async function openReactions(
  keys: LiveKeys,
  req: {
    readonly groupId: string
    readonly postId: string
    readonly generation: number
    readonly wrappedGroupKey: { ephemeralPub: string; nonce: string; ciphertext: string }
    readonly chain?: readonly {
      generation: number
      wrapped: { nonce: string; ciphertext: string }
    }[]
    readonly reactions: readonly {
      readonly target: string
      readonly reactorUserId: string
      readonly generation: number
      readonly nonce: string
      readonly ciphertext: string
    }[]
  },
): Promise<({ kind: 'opened'; index: number } | { kind: 'unreadable' })[]> {
  const keyFor = await generationKeys(keys, req)
  const out: ({ kind: 'opened'; index: number } | { kind: 'unreadable' })[] = []
  for (const x of req.reactions) {
    try {
      const groupKey = await keyFor(x.generation)
      if (groupKey === null) {
        out.push({ kind: 'unreadable' })
        continue
      }
      const plain = await decrypt(
        groupKey,
        base64ToBytes(x.nonce),
        base64ToBytes(x.ciphertext),
        reactionAAD(req.postId, x.target, x.reactorUserId, x.generation),
      )
      out.push({ kind: 'opened', index: decodeReaction(plain) })
    } catch {
      out.push({ kind: 'unreadable' })
    }
  }
  return out
}

/**
 * Walks the GENKEY# chain from the key at `fromGeneration` back to the key at
 * `toGeneration`. Link n is generation n's key sealed under generation n+1's
 * with genKeyAAD(groupId, n) (startGroupRotation writes it), so each step
 * opens one link with the key just recovered. Throws if a link is missing or
 * does not open, which decryptOneGroupName reports as an unreadable name; a
 * name from a generation NEWER than the member's own is likewise unreadable,
 * since there is no way forward along the chain.
 */
async function walkChainDown(
  startKey: Uint8Array,
  groupId: string,
  fromGeneration: number,
  toGeneration: number,
  chain: readonly { generation: number; wrapped: { nonce: string; ciphertext: string } }[],
): Promise<Uint8Array> {
  if (toGeneration > fromGeneration) {
    throw new Error('crypto: the name is from a newer generation than the member holds')
  }
  const links = new Map(chain.map((l) => [l.generation, l.wrapped]))
  let key = startKey
  for (let generation = fromGeneration - 1; generation >= toGeneration; generation--) {
    const link = links.get(generation)
    if (link === undefined) {
      throw new Error(`crypto: no chain link for generation ${String(generation)}`)
    }
    key = await decrypt(
      key,
      base64ToBytes(link.nonce),
      base64ToBytes(link.ciphertext),
      genKeyAAD(groupId, generation),
    )
    if (key.length !== KEY_SIZE) {
      throw new Error('crypto: chain link opened to a key of the wrong length')
    }
  }
  return key
}

async function decryptGroupText(
  groupKey: Uint8Array,
  groupId: string,
  field: 'NAME' | 'DESC',
  generation: number,
  ciphertext: { readonly nonce: string; readonly ciphertext: string },
): Promise<string> {
  const aad = groupNameAAD(groupId, field, generation)
  const plaintext = await decrypt(
    groupKey,
    base64ToBytes(ciphertext.nonce),
    base64ToBytes(ciphertext.ciphertext),
    aad,
  )
  return new TextDecoder().decode(plaintext)
}

/**
 * #128: redeems a recovery code. Unwraps RecoveryWrappedPrivateKeys (from
 * POST /api/account/recovery-code/release) with the recovery-code-derived
 * key -- the mirror of completeLogin's unwrap, but keyed by
 * deriveRecoveryWrapKey(recoveryCode, ...) instead of the password, and
 * against the RECOVERY copy's AAD rather than PROFILE's. Recovery re-wraps
 * the same signing/wrapping keypair signup generated under new secrets; it
 * does not rotate the keypair itself (that is #62, key rotation, a separate
 * feature) -- so unlike generateSignupMaterial, no new keypair is generated
 * here, only re-wrapped via the shared wrapNewCredentials.
 *
 * This unwrap is a real 4th Argon2id derivation on top of
 * wrapNewCredentials's own three, so it reports its own progress step (1 of
 * 4) once it completes, rather than leaving the caller's UI showing no
 * progress during real work -- flagged in PR #129 review.
 */
export async function completeRecovery(
  req: {
    readonly recoveryCode: string
    readonly recoverySalt: string
    readonly recoveryArgon2Params: { memoryKiB: number; iterations: number; parallelism: number }
    readonly recoveryWrappedPrivateKeys: { readonly nonce: string; readonly ciphertext: string }
    readonly userId: string
    readonly newPassword: string
  },
  onProgress: (step: ProgressStep) => void,
): Promise<RecoveryMaterial> {
  const TOTAL_STEPS = 4

  const recoverySalt = base64ToBytes(req.recoverySalt)
  const recoveryKey = await deriveRecoveryWrapKey(
    req.recoveryCode,
    recoverySalt,
    req.recoveryArgon2Params,
  )
  const { bundle } = await unwrapAndValidate(
    recoveryKey,
    req.recoveryWrappedPrivateKeys,
    req.userId,
    'RECOVERY',
  )

  onProgress({ step: 1, totalSteps: TOTAL_STEPS, label: 'Recovery code confirmed' })

  return wrapNewCredentials(req.userId, req.newPassword, bundle, onProgress, 1, TOTAL_STEPS)
}

/**
 * #131: changes a logged-in user's password (and, as a side effect, issues
 * a fresh recovery code -- docs/DESIGN.md, "It does, however, issue a new
 * recovery code and re-wrap the recovery copy under it, invalidating the
 * old," same as completeRecovery). Unwraps the PROFILE copy with the OLD
 * password -- GET /api/account/credentials' current
 * Salt/Argon2Params/WrappedPrivateKeys, the mirror of completeLogin's own
 * unwrap but against the caller's already-known userId rather than one
 * handed back by a challenge -- then re-wraps the same bundle under the NEW
 * password via the shared wrapNewCredentials, exactly as completeRecovery's
 * tail does after its own recovery-code unwrap.
 *
 * A wrong old password fails inside this unwrap as a DecryptionFailedError,
 * the same signal completeLogin gives -- there is no separate server-side
 * check of the old password (password.go's changePassword's own doc
 * comment: "there is deliberately no server-side check of the old
 * password"), so this unwrap succeeding is the only proof of it.
 *
 * Like completeRecovery's own upfront unwrap, this old-password unwrap is a
 * real Argon2id derivation in its own right, not free -- so it gets its own
 * progress step (1 of 4) before handing off to wrapNewCredentials's own 3,
 * the same TOTAL_STEPS=4/stepOffset=1 shape completeRecovery uses. PR #132
 * review caught an earlier draft that reported only wrapNewCredentials's 3
 * steps, leaving this unwrap uncounted and silently changing
 * SignupProgressStep's total mid-flow -- exactly the PR #129 regression its
 * own doc comment warns against.
 */
export async function completeChangePassword(
  req: {
    readonly oldPassword: string
    readonly salt: string
    readonly argon2Params: { memoryKiB: number; iterations: number; parallelism: number }
    readonly wrappedPrivateKeys: { readonly nonce: string; readonly ciphertext: string }
    readonly userId: string
    readonly newPassword: string
  },
  onProgress: (step: ProgressStep) => void,
): Promise<RecoveryMaterial> {
  const TOTAL_STEPS = 4

  const salt = base64ToBytes(req.salt)
  const oldKey = await deriveKey(req.oldPassword, salt, req.argon2Params, KEY_SIZE)
  const { bundle } = await unwrapAndValidate(oldKey, req.wrappedPrivateKeys, req.userId, 'PROFILE')

  onProgress({ step: 1, totalSteps: TOTAL_STEPS, label: 'Current password confirmed' })

  return wrapNewCredentials(req.userId, req.newPassword, bundle, onProgress, 1, TOTAL_STEPS)
}

/**
 * #36: encrypts a private group's edited name and description for
 * PUT /api/groups/{id}. Unwraps the caller's own WrappedGroupKey exactly as
 * decryptOneGroupName does, then seals both fields under
 * groupNameAAD(groupId, 'NAME'|'DESC', nameGeneration) with fresh nonces.
 * Unlike decryptGroupNames this THROWS on failure: there is no useful
 * partial result for a write, and the caller must not send half a pair.
 *
 * The server requires nameGeneration to equal the caller's own generation
 * (handlers.updateGroup), so the caller passes the member's current
 * generation for both; they are separate parameters only because they are
 * separate concepts.
 */
export async function encryptGroupText(
  keys: LiveKeys,
  req: {
    readonly groupId: string
    readonly generation: number
    readonly nameGeneration: number
    readonly wrappedGroupKey: { ephemeralPub: string; nonce: string; ciphertext: string }
    readonly name: string
    readonly description: string
  },
): Promise<{
  nameCiphertext: { nonce: string; ciphertext: string }
  descriptionCiphertext: { nonce: string; ciphertext: string }
}> {
  const wrapped: Wrapped = {
    ephemeralPub: base64ToBytes(req.wrappedGroupKey.ephemeralPub),
    nonce: base64ToBytes(req.wrappedGroupKey.nonce),
    ciphertext: base64ToBytes(req.wrappedGroupKey.ciphertext),
  }
  const groupKey = await unwrap(
    keys.wrappingKey.privateKey,
    wrapped,
    memberWrapAAD(req.groupId, keys.userId, req.generation),
  )
  const encoder = new TextEncoder()
  const seal = async (field: 'NAME' | 'DESC', text: string) => {
    const sealed = await encrypt(
      groupKey,
      encoder.encode(text),
      groupNameAAD(req.groupId, field, req.nameGeneration),
    )
    return { nonce: bytesToBase64(sealed.nonce), ciphertext: bytesToBase64(sealed.ciphertext) }
  }
  return {
    nameCiphertext: await seal('NAME', req.name),
    descriptionCiphertext: await seal('DESC', req.description),
  }
}
