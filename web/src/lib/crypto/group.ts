// Group creation's signed payloads and member-wrap AAD, matching
// internal/crypto/group.go byte-for-byte (see testdata/vectors.json's
// "trust_anchor", "role_grant" and "member_wrap_aad" sections).

import { bytesToHex } from './hex.js'
import { lengthPrefixedConcat } from './payload.js'

/**
 * randSuffixBytes is the width of the random component generateGrantSortKey
 * appends -- matches internal/idgen/idgen.go's randSuffixBytes exactly
 * (8 bytes / 16 hex characters), since the two must produce the same shape
 * for a grant sort key the client generates and the server only validates.
 */
const RAND_SUFFIX_BYTES = 8

/**
 * Generates the "GRANT#<uuid>#<YYYY-MM-DD, UTC>#<rand>" sort key a new role
 * grant will be written under -- the client-side counterpart of
 * internal/idgen.go's DaySuffix, needed here because RoleGrantPayload now
 * signs the grant's own address (see that function's own doc comment for
 * why) and the client must therefore choose it before asking the server to
 * verify a signature over it, the same "client decides, server validates
 * the shape" split idgen.DaySuffix's own doc comment describes for every
 * other day-suffixed sort key in this schema.
 *
 * now is UTC, not local time, matching DaySuffix -- otherwise a client in a
 * timezone behind UTC could mint a grant dated "yesterday" from the
 * server's perspective, which the server's own skew check
 * (validateGrantDay) is what actually enforces isn't gamed for real.
 */
export function generateGrantSortKey(subjectUUID: string, now: Date = new Date()): string {
  const day = now.toISOString().slice(0, 10)
  const rand = bytesToHex(crypto.getRandomValues(new Uint8Array(RAND_SUFFIX_BYTES)))
  return `GRANT#${subjectUUID}#${day}#${rand}`
}

/**
 * Generates the "DESIGNATION#<admin uuid>#<YYYY-MM-DD, UTC>#<rand>" sort key a
 * successor designation will be written under (#161), the client-side
 * counterpart of internal/idgen's DesignationSortKey shape. Like a grant's, it
 * is signed as part of the payload, so the client chooses it before the
 * server sees anything. Same UTC-day rule and random width as
 * generateGrantSortKey.
 */
export function generateDesignationSortKey(adminUUID: string, now: Date = new Date()): string {
  const day = now.toISOString().slice(0, 10)
  const rand = bytesToHex(crypto.getRandomValues(new Uint8Array(RAND_SUFFIX_BYTES)))
  return `DESIGNATION#${adminUUID}#${day}#${rand}`
}

/**
 * Builds the canonical byte string a group's trust-anchor signature covers
 * -- see docs/DESIGN.md, "Roles and the chain of trust": "The anchor is
 * signed by the creator at group creation" over the creator's uuid, their
 * Ed25519 public key at that moment, and the group id. Signing the group id
 * as well as the creator's own identity is what stops a creator-signed
 * anchor from one group being replayed as the anchor of a different group
 * the same creator did not create.
 *
 * Sign this payload under ed25519.SigningContext.TrustAnchor; verify it the
 * same way. Same length-prefixed encoding as payload.ts's signedPayload,
 * for the same reason (an unambiguous concatenation without relying on a
 * separator byte the fields themselves might contain). This encoding must
 * never change once a real group's anchor has been signed under it.
 */
export function trustAnchorPayload(
  creatorUUID: string,
  creatorSigningPublicKey: Uint8Array,
  groupId: string,
): Uint8Array {
  const encoder = new TextEncoder()
  return lengthPrefixedConcat([
    encoder.encode(creatorUUID),
    creatorSigningPublicKey,
    encoder.encode(groupId),
  ])
}

/**
 * Builds the canonical byte string a role-grant signature covers -- see
 * docs/DESIGN.md, "Roles and the chain of trust." A grant binds the group
 * id, the subject uuid and the role granted, the grant's own address
 * (grantSortKey, the "GRANT#<uuid>#<YYYY-MM-DD>#<rand>" sort key this exact
 * grant will be written under), and the grantor's own current grant
 * reference (the sort key of the grant that authorized the grantor to act)
 * -- empty for the root grant a group's creation produces, since there is
 * no predecessor grant to point at.
 *
 * grantSortKey is signed, not just chosen by whoever writes the row,
 * because the chain walk relies on the day in a grant's own sort key to
 * pick which of the grantor's superseded signing keys verifies it. Without
 * the address itself in the signed bytes, a copied signature could be
 * replayed onto a new GRANT# row at a different day -- see
 * internal/crypto/group.go's RoleGrantPayload for the full reasoning this
 * must match byte-for-byte.
 *
 * Sign this payload under ed25519.SigningContext.RoleGrant; verify it the
 * same way. Same length-prefixed encoding as trustAnchorPayload, and the
 * same warning: this must never change once a real grant has been signed
 * under it.
 */
export function roleGrantPayload(
  groupId: string,
  subjectUUID: string,
  role: string,
  grantSortKey: string,
  grantorGrantRef: string,
): Uint8Array {
  const encoder = new TextEncoder()
  return lengthPrefixedConcat([
    encoder.encode(groupId),
    encoder.encode(subjectUUID),
    encoder.encode(role),
    encoder.encode(grantSortKey),
    encoder.encode(grantorGrantRef),
  ])
}

/**
 * Builds the bytes an inviter signs (under ed25519.SigningContext.Admission)
 * when they complete an invite (#178): the durable record that this inviter
 * admitted this invitee, with these keys, into this group. `inviterGrantRef`
 * is the sort key of the inviter's own current grant (the creator's is the
 * root grant); `day` is the UTC date (YYYY-MM-DD); `generation` is the
 * group-key generation the inviter held, which orders the admission against a
 * removal (a removal at generation g is older than any admission at g or
 * later). Must match
 * internal/crypto/group.go's AdmissionPayload byte for byte, and never change
 * once a real admission has been signed under it.
 */
export function admissionPayload(
  groupId: string,
  inviterUUID: string,
  inviteeUUID: string,
  inviteeEd25519: Uint8Array,
  inviteeWrapping: Uint8Array,
  inviteId: string,
  inviterGrantRef: string,
  day: string,
  generation: number,
): Uint8Array {
  const encoder = new TextEncoder()
  return lengthPrefixedConcat([
    encoder.encode(groupId),
    encoder.encode(inviterUUID),
    encoder.encode(inviteeUUID),
    inviteeEd25519,
    inviteeWrapping,
    encoder.encode(inviteId),
    encoder.encode(inviterGrantRef),
    encoder.encode(day),
    encoder.encode(String(generation)),
  ])
}

/**
 * Builds the bytes the admin who removes a member from a Rotating group signs
 * (under ed25519.SigningContext.RotationStart) when they start the rotation
 * (#178). Binds the group, the remover, the removed subject and the
 * generation rotated to. Must match internal/crypto/group.go's
 * RotationStartPayload byte for byte, and never change once a real rotation
 * has been signed under it.
 */
export function rotationStartPayload(
  groupId: string,
  removerUUID: string,
  subjectUUID: string,
  generation: number,
): Uint8Array {
  // Go signs strconv.FormatInt, so only an integer may be signed here.
  if (!Number.isSafeInteger(generation)) {
    throw new Error('generation must be an integer')
  }
  const encoder = new TextEncoder()
  return lengthPrefixedConcat([
    encoder.encode(groupId),
    encoder.encode(removerUUID),
    encoder.encode(subjectUUID),
    encoder.encode(String(generation)),
  ])
}

export type RekeyReason = 'self' | 'approval'

/**
 * Builds the bytes an admin signs (under ed25519.SigningContext.RotationRekey)
 * when they start a rotation that removes no one: the group, the admin, the
 * member whose entry it re-keys (the admin for 'self'), the generation rotated
 * to and the reason. Must match internal/crypto/group.go's RotationRekeyPayload
 * byte for byte, and never change once a real rotation has been signed under it.
 */
export function rotationRekeyPayload(
  groupId: string,
  adminUUID: string,
  memberUUID: string,
  generation: number,
  reason: RekeyReason,
): Uint8Array {
  if (!Number.isSafeInteger(generation)) {
    throw new Error('generation must be an integer')
  }
  const encoder = new TextEncoder()
  return lengthPrefixedConcat([
    encoder.encode(groupId),
    encoder.encode(adminUUID),
    encoder.encode(memberUUID),
    encoder.encode(String(generation)),
    encoder.encode(reason),
  ])
}

/**
 * Builds the bytes a wrapper signs (under ed25519.SigningContext.WrapRecord) when
 * they set a member's group-key entry (#280): the group, the wrapper, the member
 * (the wrapper for 'self'), the generation the entry was wrapped at, the member's
 * KeyEpoch it was wrapped to, the reason and the UTC day. Must match
 * internal/crypto/group.go's WrapRecordPayload byte for byte, and never change
 * once a real wrap has been signed under it.
 */
export function wrapRecordPayload(
  groupId: string,
  wrapperUUID: string,
  memberUUID: string,
  generation: number,
  keyEpoch: number,
  reason: RekeyReason,
  day: string,
): Uint8Array {
  if (!Number.isSafeInteger(generation) || !Number.isSafeInteger(keyEpoch)) {
    throw new Error('generation and keyEpoch must be integers')
  }
  const encoder = new TextEncoder()
  return lengthPrefixedConcat([
    encoder.encode(groupId),
    encoder.encode(wrapperUUID),
    encoder.encode(memberUUID),
    encoder.encode(String(generation)),
    encoder.encode(String(keyEpoch)),
    encoder.encode(reason),
    encoder.encode(day),
  ])
}

/**
 * Builds the bytes an admin signs (under ed25519.SigningContext.SuccessorDesignation)
 * to name the member who takes over if they go inactive (#161). An empty
 * successorUUID is the revocation form. designationSortKey is the row's own
 * address (DESIGNATION#<admin uuid>#<YYYY-MM-DD>#<rand>), adminGrantRef the
 * sort key of the admin's own current grant, periodDays the decimal
 * inactivity period. Must match internal/crypto/group.go's
 * SuccessorDesignationPayload byte for byte, and never change once a real
 * designation has been signed under it.
 */
export function successorDesignationPayload(
  groupId: string,
  adminUUID: string,
  successorUUID: string,
  periodDays: number,
  designationSortKey: string,
  adminGrantRef: string,
): Uint8Array {
  // Go's strconv.Itoa can only produce an integer; String() would sign "90.5", "1e+21" or "NaN".
  // The 30 to 365 range belongs with the PUT and the verifier, not here.
  if (!Number.isSafeInteger(periodDays)) {
    throw new Error('periodDays must be an integer')
  }
  const encoder = new TextEncoder()
  return lengthPrefixedConcat([
    encoder.encode(groupId),
    encoder.encode(adminUUID),
    encoder.encode(successorUUID),
    encoder.encode(String(periodDays)),
    encoder.encode(designationSortKey),
    encoder.encode(adminGrantRef),
  ])
}

/**
 * Builds the bytes a designated successor signs (under
 * ed25519.SigningContext.SuccessorClaim) to claim the admin role (#161). The
 * role is not in the payload: a designation can only confer admin, and the
 * verifier requires that of any row that cites one. Must match
 * internal/crypto/group.go's SuccessorClaimPayload byte for byte.
 */
export function successorClaimPayload(
  groupId: string,
  successorUUID: string,
  designationSortKey: string,
  claimSortKey: string,
): Uint8Array {
  const encoder = new TextEncoder()
  return lengthPrefixedConcat([
    encoder.encode(groupId),
    encoder.encode(successorUUID),
    encoder.encode(designationSortKey),
    encoder.encode(claimSortKey),
  ])
}

/**
 * Builds the AAD for wrapping or unwrapping a single member's copy of a
 * group's generation key -- see docs/DESIGN.md's AAD table, "Member's
 * wrapped group key | group id + member uuid + generation number." Unlike a
 * GENKEY# chain link (member-independent), a member's own entry point is
 * wrapped specifically to them, so the AAD binds which member it belongs to
 * as well as which group and generation -- without that, an attacker with
 * write access could swap two members' wrapped entries at the same
 * generation and both AEAD tags would still verify.
 *
 * The encoding is `GROUP#<gid>:MEMBER#<uid>:GEN#<nnnnnn>`, generation
 * zero-padded to six digits matching GENKEY#'s own sort-key convention (see
 * docs/DESIGN.md: "The generation number is zero-padded to six digits").
 * Matches internal/crypto/group.go's MemberWrapAAD byte-for-byte. This must
 * never change once a real member wrap exists under it.
 */
export function memberWrapAAD(groupId: string, memberUUID: string, generation: number): Uint8Array {
  const gen = generation.toString().padStart(6, '0')
  return new TextEncoder().encode(`GROUP#${groupId}:MEMBER#${memberUUID}:GEN#${gen}`)
}

/**
 * Builds the AAD for a GENKEY# chain link -- see docs/DESIGN.md's AAD table,
 * "Generation key | group id + generation number." generation is the link's
 * own index n: GENKEY#<n> holds generation n's key encrypted under generation
 * n+1's, so n is the generation of the key the link CONTAINS and the number its
 * sort key carries. No member in it: a link is group-wide, not per member.
 *
 * The encoding is `GROUP#<gid>:GENKEY#<nnnnnn>`, matching
 * internal/crypto/group.go's GenKeyAAD byte-for-byte (and the "genkey_chain"
 * vector). This must never change once a real chain link exists under it.
 */
export function genKeyAAD(groupId: string, generation: number): Uint8Array {
  const gen = generation.toString().padStart(6, '0')
  return new TextEncoder().encode(`GROUP#${groupId}:GENKEY#${gen}`)
}

/**
 * Builds the AAD for a post's ciphertext -- docs/DESIGN.md's AAD table, "Post |
 * PK + SK (group, day, rand) + generation number." sortKey is the post's full
 * sort key, `POST#<YYYY-MM-DD>#<rand>`.
 *
 * The encoding is `GROUP#<gid>:<sortKey>:GEN#<nnnnnn>`, matching
 * internal/crypto/group.go's PostAAD byte-for-byte. This must never change
 * once a real post exists under it.
 */
export function postAAD(groupId: string, sortKey: string, generation: number): Uint8Array {
  const gen = generation.toString().padStart(6, '0')
  return new TextEncoder().encode(`GROUP#${groupId}:${sortKey}:GEN#${gen}`)
}

/**
 * AAD for a comment's ciphertext -- #44. `postId` is the post's full address,
 * `<gid>#<YYYY-MM-DD>#<16 hex>`, and `path` the comment's materialized path, so
 * a comment moved under another post, to another path or to another generation
 * fails to open. `POST#<pid>:CMT#<path>:GEN#<nnnnnn>`, matching
 * internal/crypto/group.go's CommentAAD byte-for-byte; it must never change
 * once a real comment exists under it.
 */
export function commentAAD(postId: string, path: string, generation: number): Uint8Array {
  const gen = generation.toString().padStart(6, '0')
  return new TextEncoder().encode(`POST#${postId}:CMT#${path}:GEN#${gen}`)
}

/**
 * AAD for a reaction's ciphertext -- #46. `target` is the comment path, or
 * `0000` for the post itself, and `reactorId` the reactor's user id, so a
 * reaction moved to another post, target, reactor or generation fails to open.
 * `POST#<pid>:RXN#<target>#<reactor>:GEN#<nnnnnn>`, matching
 * internal/crypto/group.go's ReactionAAD byte-for-byte; it must never change
 * once a real reaction exists under it. The AAD is public and every member
 * holds the group key, so it does not prove who sealed a reaction; reactions
 * are unsigned (docs/DESIGN.md, "Reactions are not signed").
 */
export function reactionAAD(
  postId: string,
  target: string,
  reactorId: string,
  generation: number,
): Uint8Array {
  const gen = generation.toString().padStart(6, '0')
  return new TextEncoder().encode(`POST#${postId}:RXN#${target}#${reactorId}:GEN#${gen}`)
}

/** Which of a group's two encrypted text fields groupNameAAD is being built for. */
export type GroupTextField = 'NAME' | 'DESC'

/**
 * Builds the AAD for encrypting or decrypting a private group's name or
 * description -- see docs/DESIGN.md's AAD table, "Group name/description |
 * group id + which field + generation number." field distinguishes the two
 * ciphertexts sharing the same group id and generation, since without it an
 * attacker with write access could swap a group's name and description with
 * both tags still verifying.
 *
 * The encoding is `GROUP#<gid>:<field>:GEN#<nnnnnn>`, matching
 * internal/crypto/group.go's GroupNameAAD byte-for-byte. This must never
 * change once a real group's name/description exists under it.
 */
export function groupNameAAD(
  groupId: string,
  field: GroupTextField,
  generation: number,
): Uint8Array {
  const gen = generation.toString().padStart(6, '0')
  return new TextEncoder().encode(`GROUP#${groupId}:${field}:GEN#${gen}`)
}
