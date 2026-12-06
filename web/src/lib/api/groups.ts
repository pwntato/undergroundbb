// Typed client for the group endpoints -- see internal/handlers/group.go
// for the server side of every shape here. Every binary field crosses the
// wire as standard-padded base64, matching decodeBase64Field's own
// expectation, the same convention auth.ts's endpoints already use.

import type { AdmissionRecord } from '@/lib/crypto/admission'
import type { DesignationRecord, GrantAnchor, GrantRecord } from '@/lib/crypto/grant-chain'
import { ApiError } from './auth.js'
import type { CreateDMBody } from './dms.js'
import { noteServerDate } from './serverClock.js'

export interface WireArgon2Params {
  readonly memoryKiB: number
  readonly iterations: number
  readonly parallelism: number
}

export interface WireWrappedBlob {
  readonly nonce: string
  readonly ciphertext: string
}

/**
 * The wire shape of a hybrid X-Wing wrap (#403) -- distinct from
 * WireWrappedBlob (a plain Argon2id-derived AES-GCM wrap, which every auth.ts
 * endpoint uses instead): a hybrid wrap additionally carries the KEM
 * ciphertext made for it, without which it can never be unwrapped again. See
 * internal/models/models.go's WrappedKey and web/src/lib/crypto/group.ts's
 * own doc comments for the full reasoning.
 */
export interface WireWrappedKey {
  readonly kemCiphertext: string
  readonly nonce: string
  readonly ciphertext: string
}

async function putOrPostJSON<T>(method: 'POST' | 'PUT', path: string, body: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify(body),
  })
  return handleJSON<T>(res)
}

async function handleJSON<T>(res: Response): Promise<T> {
  noteServerDate(res)
  let data: unknown
  try {
    data = await res.json()
  } catch {
    throw new ApiError(res.status, res.statusText || 'malformed response')
  }
  if (!res.ok) {
    const message =
      typeof data === 'object' && data !== null && 'error' in data && typeof data.error === 'string'
        ? data.error
        : res.statusText || 'request failed'
    const code =
      typeof data === 'object' && data !== null && 'code' in data && typeof data.code === 'string'
        ? data.code
        : undefined
    throw new ApiError(res.status, message, code)
  }
  return data as T
}

/**
 * The wire shape of POST /api/groups -- see internal/handlers/group.go's
 * createGroupRequest for the server side, including why groupId is
 * client-generated (idgen.ValidUUID's shape) rather than assigned by the
 * server: the signatures below must cover the real group id, which the
 * client has to know before it signs, before this request is ever sent.
 */
export interface CreateGroupRequest {
  readonly groupId: string
  readonly visibility: 'private' | 'public'
  readonly namePlaintext?: string
  readonly descriptionPlaintext?: string
  readonly nameCiphertext?: WireWrappedBlob
  readonly descriptionCiphertext?: WireWrappedBlob
  readonly revocationMode: 'rotating' | 'open'
  /** 0 means "never expire" -- only accepted when this deployment allows it (GET /api/config's allowGroupExpirationOff). */
  readonly expirationDays: number
  readonly groupKeyWrapped: WireWrappedKey
  readonly trustAnchorSignature: string
  /** The sort key rootGrantSignature is signed for -- see SignGroupCreationResult's own doc comment. */
  readonly rootGrantSortKey: string
  readonly rootGrantSignature: string
  /** Makes the group a direct message (#73); see lib/api/dms.ts. A DM has no name or description. */
  readonly dm?: CreateDMBody
}

export interface CreateGroupResponse {
  readonly groupId: string
  readonly rootGrantSortKey: string
}

/**
 * One group in GET /api/groups's response -- see
 * internal/handlers/group.go's groupListEntry for the server side. Exactly
 * one of the two name pairs is populated, matching visibility: a public
 * group's plaintext name/description, or a private group's ciphertext, and a
 * consumer should not assume the other pair is merely absent rather than
 * meaningless for that entry's visibility. The caller's own wrappedGroupKey is
 * served for both: a private group needs it to decrypt the name, and any group
 * needs it for a key rotation's handoff row.
 */
export interface GroupListEntry {
  readonly groupId: string
  readonly visibility: 'private' | 'public'
  readonly role: 'admin' | 'ambassador' | 'member'
  readonly generation: number
  /**
   * The group has no re-key (Open or public): a rotation of the caller's keys
   * owes a handoff row here whatever their role, and finishes with a self-wrap.
   */
  readonly noRotation: boolean
  /**
   * The key generation the private name/description ciphertext is encrypted
   * under -- what its AAD binds. Not the member's own `generation` once
   * rotation exists (rotation does not re-encrypt the name).
   */
  readonly nameGeneration: number
  /** "dm" for a direct message (#73); absent for an ordinary group. */
  readonly groupType?: 'dm'
  /** A DM's other person (it has no name): their user id. */
  readonly dmWith?: string

  readonly namePlaintext?: string
  readonly descriptionPlaintext?: string

  readonly nameCiphertext?: WireWrappedBlob
  readonly descriptionCiphertext?: WireWrappedBlob
  readonly wrappedGroupKey?: WireWrappedKey
}

/**
 * A GroupListEntry as GET /api/groups?unread=1 returns it (#145): `unread` is the caller's unread
 * notifications in the group, at most 99, and `unreadMore` means "at least this many". Both are
 * absent when the list was not asked for counts, and when the count failed (the list still loads).
 */
export type ListedGroup = GroupListEntry & {
  readonly unread?: number
  readonly unreadMore?: boolean
}

export interface ListGroupsResponse {
  readonly groups: readonly ListedGroup[]
}

/**
 * GET /api/groups -- issue #35, "the hottest read in the application"
 * (that issue's own description). Authenticated by the session cookie, like
 * every other endpoint in this file; unlike them, this is the one GET here,
 * so it doesn't fit putOrPostJSON's POST/PUT shape and calls fetch directly
 * instead, reusing the same handleJSON error handling.
 *
 * The server pages the list (#414) and this follows `nextCursor` to the end,
 * so every caller (login, Home, Invites, Rotate keys) still gets the whole
 * list. A page that fails fails the call: a partial list would let key
 * rotation skip groups.
 */
export async function listGroups(
  opts: { readonly unread?: boolean } = {},
): Promise<ListGroupsResponse> {
  const groups: ListedGroup[] = []
  const seen = new Set<string>()
  let cursor = ''
  for (;;) {
    const params = new URLSearchParams()
    if (opts.unread) params.set('unread', '1')
    if (cursor !== '') params.set('cursor', cursor)
    const query = params.toString()
    const res = await fetch(query === '' ? '/api/groups' : `/api/groups?${query}`, {
      credentials: 'same-origin',
    })
    const page = await handleJSON<{ groups?: unknown; nextCursor?: unknown }>(res)
    if (!Array.isArray(page.groups)) throw new ApiError(res.status, 'malformed response')
    groups.push(...(page.groups as ListedGroup[]))
    const next = page.nextCursor
    if (next === undefined || next === '') return { groups }
    // A cursor that repeats would loop forever.
    if (typeof next !== 'string' || seen.has(next)) {
      throw new ApiError(res.status, 'malformed response')
    }
    seen.add(next)
    cursor = next
  }
}

/**
 * POST /api/groups -- issue #34. Authenticated by the session cookie.
 * Throws ApiError(409, code: 'group_id_taken') on a genuine groupId
 * collision -- the server (db.isOwnGroupCreation) already ruled out "this
 * is my own earlier request being resent after a lost response" before
 * returning this, so reaching it means the id itself is unusable: the
 * caller must generate a fresh groupId and resign everything under it, not
 * retry this exact request. See runCreateGroup.ts's own handling of
 * 'group_id_taken' for why this is NOT treated the same as a plain
 * ambiguous network failure.
 */
export async function createGroup(req: CreateGroupRequest): Promise<CreateGroupResponse> {
  return putOrPostJSON<CreateGroupResponse>('POST', '/api/groups', req)
}

/**
 * GET /api/groups/{id}'s response -- internal/handlers/group.go's
 * groupDetailResponse: a GroupListEntry plus the settings a detail screen
 * shows. `role` is '' (absent from any real role) for a non-member viewing a
 * public group, who also gets no wrappedGroupKey. `version` is what a
 * subsequent PUT must echo back.
 */
export interface GroupDetail extends Omit<GroupListEntry, 'role'> {
  readonly role: GroupListEntry['role'] | ''
  readonly revocationMode: 'rotating' | 'open'
  /** The most members this group may have; 0 means no cap (an Open group). Set by the deployment. */
  readonly memberCap: number
  /** 0 means "never expire". */
  readonly expirationDays: number
  readonly version: number
  /**
   * The caller's OWN current grant address -- what a role change must sign as
   * grantorGrantRef. Present for members only.
   */
  readonly myGrantSortKey?: string
  /**
   * The group's in-progress key rotation, members only; absent when none is
   * running. While present, new posts still use generation `generation - 1`.
   */
  readonly rotation?: {
    readonly generation: number
    readonly startedAt: string
    readonly startedBy: string
    /**
     * Whose removal began the rotation, and `startedBy`'s base64 signature
     * over rotationStartPayload naming them (#178). Absent on a marker written
     * before removals were signed, which a resuming admin cannot trust.
     */
    readonly removedUserId?: string
    readonly startSignature?: string
    /**
     * Set instead of removedUserId when the rotation removed no one and
     * re-keyed one member's entry (#62); startSignature is then under
     * SigningContext.RotationRekey over rotationRekeyPayload.
     */
    readonly rekeyedUserId?: string
    readonly rekeyReason?: string
  }
}

/**
 * PUT /api/groups/{id}'s body -- a full replacement of name, description and
 * expiration policy; revocation mode and visibility are not editable. Exactly
 * one pair per visibility, like CreateGroupRequest. For a private group,
 * nameGeneration must be the caller's own current generation.
 */
export interface UpdateGroupRequest {
  readonly version: number
  readonly namePlaintext?: string
  readonly descriptionPlaintext?: string
  readonly nameCiphertext?: WireWrappedBlob
  readonly descriptionCiphertext?: WireWrappedBlob
  readonly nameGeneration?: number
  readonly expirationDays: number
}

/** GET /api/groups/{id} -- issue #36. A 404 covers "no such group" and "private and you are not in it" alike. */
export async function getGroup(groupId: string): Promise<GroupDetail> {
  const res = await fetch(`/api/groups/${encodeURIComponent(groupId)}`, {
    credentials: 'same-origin',
  })
  return handleJSON<GroupDetail>(res)
}

/**
 * PUT /api/groups/{id} -- issue #36. Admin only. Throws ApiError(409, code:
 * 'version_conflict') when another admin saved first: reload and reapply,
 * do not resend unchanged.
 */
export async function updateGroup(
  groupId: string,
  req: UpdateGroupRequest,
): Promise<{ version: number }> {
  return putOrPostJSON<{ version: number }>(
    'PUT',
    `/api/groups/${encodeURIComponent(groupId)}`,
    req,
  )
}

export type MemberRole = 'admin' | 'ambassador' | 'member'

/**
 * One row of GET /api/groups/{id}/members -- ids and roles only. A member's
 * username and keys belong to the users projection (GET /api/users/:id),
 * which does not exist yet, so the roster shows ids until it does.
 */
export interface MemberEntry {
  readonly userId: string
  readonly role: MemberRole
  readonly generation: number
  /**
   * The member's keyEpoch when their entry was wrapped (0 when never
   * rotated). Behind the keyEpoch their projection serves means dormant
   * (#62); see routes/dormancy. Absent only from a server that predates it,
   * and then nobody is reported dormant.
   */
  readonly wrapEpoch?: number
  /**
   * The signed record of who last set this entry (#280). Absent when the entry
   * was written by a path that carries none. Evidence only: see
   * lib/crypto/wrap-record for how it is checked.
   */
  readonly wrapRecord?: {
    readonly wrapperUserId: string
    readonly reason: string
    readonly day: string
    readonly signature: string
  }
}

export interface ListMembersResponse {
  readonly members: readonly MemberEntry[]
  /** Empty on the last page; pass it back as `cursor`. */
  readonly nextCursor?: string
}

/** GET /api/groups/{id}/members -- issue #37. Members only; a non-member gets the same 404 as a missing group. */
export async function listMembers(groupId: string, cursor?: string): Promise<ListMembersResponse> {
  const query = cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''
  const res = await fetch(`/api/groups/${encodeURIComponent(groupId)}/members${query}`, {
    credentials: 'same-origin',
  })
  return handleJSON<ListMembersResponse>(res)
}

/**
 * GET /api/groups/{id}/grants -- issue #55. The signed role-grant history and
 * the stored chain anchor (on every page). Members only, same 404 as the
 * roster. Nothing here is verified by the server; see lib/crypto/grant-chain.
 */
export interface ListGrantsResponse {
  readonly anchor: GrantAnchor
  readonly grants: readonly GrantRecord[]
  /** Empty on the last page; pass it back as `cursor`. */
  readonly nextCursor?: string
}

export async function listGrants(groupId: string, cursor?: string): Promise<ListGrantsResponse> {
  const query = cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''
  const res = await fetch(`/api/groups/${encodeURIComponent(groupId)}/grants${query}`, {
    credentials: 'same-origin',
  })
  return handleJSON<ListGrantsResponse>(res)
}

/**
 * GET /api/groups/{id}/admissions -- #178. Every member's inviter-signed
 * admission record, for a rotating admin to check before wrapping a new group
 * key to anyone (see lib/crypto/admission). Members only; verified by nothing
 * server-side beyond the inviter's signature at write time.
 */
export interface ListAdmissionsResponse {
  readonly admissions: readonly AdmissionRecord[]
  /** Empty on the last page; pass it back as `cursor`. */
  readonly nextCursor?: string
}

export async function listAdmissions(
  groupId: string,
  cursor?: string,
): Promise<ListAdmissionsResponse> {
  const query = cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''
  const res = await fetch(`/api/groups/${encodeURIComponent(groupId)}/admissions${query}`, {
    credentials: 'same-origin',
  })
  return handleJSON<ListAdmissionsResponse>(res)
}

/**
 * GET /api/groups/{id}/designations: the signed successor designations (#161),
 * served the way grants are and verified by nothing server-side. Pass them to
 * lib/crypto/grant-chain so a successor's claim row can be checked.
 */
export interface ListDesignationsResponse {
  readonly designations: readonly DesignationRecord[]
  /** Empty on the last page; pass it back as `cursor`. */
  readonly nextCursor?: string
}

export async function listDesignations(
  groupId: string,
  cursor?: string,
): Promise<ListDesignationsResponse> {
  const query = cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''
  const res = await fetch(`/api/groups/${encodeURIComponent(groupId)}/designations${query}`, {
    credentials: 'same-origin',
  })
  return handleJSON<ListDesignationsResponse>(res)
}

export interface PutDesignationRequest {
  /** The row's own address, signed as part of the payload. */
  readonly designationSortKey: string
  /** Empty revokes the standing designation. */
  readonly successorUserId: string
  /** 30 to 365; signed, and stored but ignored on a revocation. */
  readonly periodDays: number
  /** The caller's own current grant (GroupDetail.myGrantSortKey). */
  readonly adminGrantRef: string
  readonly signature: string
}

/**
 * PUT /api/groups/{id}/designation -- #161. Admin only: appends a signed
 * successor designation, or a revocation when successorUserId is empty.
 * 409 codes: grantor_ref_stale / grantor_changed / conflict_retry mean
 * "reload and decide again"; designation_key_taken means "sign again with a
 * fresh sort key"; grantor_granted_today (the admin's own grant is dated today)
 * and designation_today (already designated today) mean "try tomorrow": show
 * the server's message, reloading does not help. 410 subject_deleted: that
 * account was deleted.
 */
export async function putDesignation(
  groupId: string,
  req: PutDesignationRequest,
): Promise<{ sortKey: string }> {
  return putOrPostJSON('PUT', `/api/groups/${encodeURIComponent(groupId)}/designation`, req)
}

export interface ClaimDesignationRequest {
  /** The DESIGNATION# row being claimed. */
  readonly designationSortKey: string
  /** The claim row's own address (a GRANT# key for the caller), whose day is the claim day. */
  readonly claimSortKey: string
  readonly signature: string
}

/**
 * POST /api/groups/{id}/designation/claim -- #161. The designated successor
 * claims the admin role. 409 codes: not_inactive (the admin or another admin
 * was active within the period; the server's message says when to try again),
 * designation_superseded / designation_lapsed / admin_changed / already_claimed
 * / designation_not_yours / already_admin / subject_role_changed /
 * conflict_retry mean the situation changed (reload); designation_before_join
 * (you joined after it was signed) is like not_inactive: reloading cannot
 * help, show the server's message;
 * grant_key_taken means "sign again with a fresh claim sort key".
 */
export async function claimDesignation(
  groupId: string,
  req: ClaimDesignationRequest,
): Promise<{ role: MemberRole; grantSortKey: string }> {
  return putOrPostJSON('POST', `/api/groups/${encodeURIComponent(groupId)}/designation/claim`, req)
}

/** One GENKEY# chain link: generation `generation`'s key, sealed under generation+1's. */
export interface KeychainLink {
  readonly generation: number
  readonly wrapped: { readonly nonce: string; readonly ciphertext: string }
  /**
   * The signed record of the removal that minted generation + 1 (#178; see
   * lib/crypto/removal). Absent on a link written before it existed.
   */
  readonly removerUserId?: string
  readonly removedUserId?: string
  /** Base64 signature under SigningContext.RotationStart (RotationRekey for a re-key). */
  readonly startSignature?: string
  /** Set instead of removedUserId for a link a re-key minted (#62); removerUserId is the admin. */
  readonly rekeyedUserId?: string
  readonly rekeyReason?: string
}

export interface KeychainResponse {
  readonly links: readonly KeychainLink[]
  /** The generation to pass as `from` for the next page; absent when exhausted. */
  readonly nextFrom?: number
}

/**
 * GET /api/groups/{id}/keychain?from=A&to=B -- the chain links for generations
 * A..B inclusive, ascending, members only. A generation with no link is simply
 * absent: the caller decides whether that is a gap.
 */
export async function getKeychain(
  groupId: string,
  from: number,
  to: number,
): Promise<KeychainResponse> {
  const res = await fetch(
    `/api/groups/${encodeURIComponent(groupId)}/keychain?from=${String(from)}&to=${String(to)}`,
    { credentials: 'same-origin' },
  )
  return handleJSON<KeychainResponse>(res)
}

export interface ChangeMemberRoleRequest {
  readonly role: MemberRole
  /** The new grant's own address, signed as part of the payload. */
  readonly grantSortKey: string
  /** The caller's own current grant (GroupDetail.myGrantSortKey). */
  readonly grantorGrantRef: string
  readonly signature: string
}

/**
 * PUT /api/groups/{id}/members/{uid}/role -- issue #37. Admin only, never
 * for oneself. 409 codes: grantor_ref_stale / grantor_changed /
 * subject_role_changed / conflict_retry mean "reload and decide again";
 * grant_key_taken means "sign again with a fresh grantSortKey";
 * grantor_granted_today means the caller's own grant is dated the same UTC
 * day as (or after) this one, so it could never verify: show the server's
 * message, since reloading does not help (#167).
 */
export async function changeMemberRole(
  groupId: string,
  userId: string,
  req: ChangeMemberRoleRequest,
): Promise<{ role: MemberRole; grantSortKey: string }> {
  return putOrPostJSON(
    'PUT',
    `/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}/role`,
    req,
  )
}

/**
 * The signed self-demotion an admin or ambassador attaches to leaving
 * (issue #55): a role grant to "member" with the caller as grantor and
 * subject. A plain member sends none.
 */
export interface LeaveGroupRequest {
  readonly grantSortKey?: string
  readonly grantorGrantRef?: string
  readonly signature?: string
  /** Required when leaving a private Rotating group that has other members (#178). */
  readonly rotation?: LeaveRotationRequest
}

/**
 * The rotation a leave starts (#178): only the leaver's signed statement that
 * they are the member removed. They mint no key; an admin takes the marker
 * over (takeOverRotation) and mints it.
 */
export interface LeaveRotationRequest {
  readonly generation: number
  readonly startSignature: string
}

/**
 * POST /api/groups/{id}/leave -- issues #66, #55. 409 `last_admin` means the
 * caller is the only Admin of a group that still has other members and must
 * promote a successor first; 409 `conflict_retry` / `grantor_ref_stale` mean
 * the roster or the caller's own grant moved, reload and try again; 409
 * `grant_key_taken` means sign again with a fresh grantSortKey; 400
 * `demotion_required` means an admin or ambassador sent no demotion (their
 * role changed since the roster loaded); 400 `rotation_required` means a
 * private Rotating group needs the rotation, and 409 `rotation_in_progress`
 * means one is already running (#178). `groupDeleted` is true when the
 * caller was the only member, so leaving deleted the group.
 */
export async function leaveGroup(
  groupId: string,
  body?: LeaveGroupRequest,
): Promise<{ groupDeleted: boolean }> {
  return putOrPostJSON('POST', `/api/groups/${encodeURIComponent(groupId)}/leave`, body ?? {})
}

/** Like putOrPostJSON for endpoints that answer 204; throws ApiError (with the server's `code`) otherwise. */
async function sendNoContent(
  method: 'POST' | 'PUT' | 'DELETE',
  path: string,
  body?: unknown,
): Promise<void> {
  const res = await fetch(path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  if (res.ok) {
    return
  }
  await handleJSON<never>(res)
}

/**
 * The rotation half of a Rotating-group removal (issue #58): the new
 * generation (exactly one past the remover's own), the chain link (old key
 * under the new one) and the new key wrapped for the remover. The server
 * never sees the new key unwrapped.
 */
export interface RemoveRotationRequest {
  readonly generation: number
  readonly link: WireWrappedBlob
  readonly removerWrappedKey: WireWrappedKey
  /** The remover's base64 signature over rotationStartPayload naming the removed member (#178). */
  readonly startSignature: string
  /** The wrap record (#280) for the remover's own entry at the new generation. Both or neither. */
  readonly wrapSignature?: string
  readonly wrapDay?: string
}

/**
 * The body of DELETE /api/groups/{id}/members/{uid}: the remover's signed
 * demotion of an admin or ambassador subject (all three fields or none), and
 * the rotation for a Rotating group (absent for an Open one).
 */
export interface RemoveMemberRequest {
  readonly grantSortKey?: string
  readonly grantorGrantRef?: string
  readonly signature?: string
  readonly rotation?: RemoveRotationRequest
}

/**
 * DELETE /api/groups/{id}/members/{uid} -- issue #58. Admin only, never
 * oneself. 409 codes: rotation_in_progress (finish the running rotation
 * first), rotation_stale_generation / grantor_ref_stale / grantor_changed /
 * subject_role_changed / conflict_retry (reload and decide again),
 * grant_key_taken (sign again with a fresh grantSortKey), grantor_grant_missing.
 * 400 `demotion_required` / `rotation_required` / `rotation_not_applicable`
 * mean the request did not match the subject's role or the group's mode.
 */
export function removeMember(
  groupId: string,
  userId: string,
  req?: RemoveMemberRequest,
): Promise<void> {
  return sendNoContent(
    'DELETE',
    `/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}`,
    req,
  )
}

/** The body of POST /api/groups/{id}/members/{uid}/readmit (#178 part 5). */
export interface ReadmitMemberRequest {
  /** A fresh client-chosen UUID, signed into the invite slot. There is no invite. */
  readonly inviteId: string
  /** The caller's own entry-point generation. */
  readonly generation: number
  /** The caller's own current grant address. */
  readonly inviterGrantRef: string
  /** UTC date, YYYY-MM-DD. */
  readonly day: string
  readonly signature: string
}

/**
 * POST /api/groups/{id}/members/{uid}/readmit -- #178 part 5. A current admin
 * or ambassador replaces a member's admission with a fresh one signed over the
 * member's current keys. 409 codes: grantor_ref_stale / grantor_changed /
 * conflict_retry (reload and sign again), grantor_role_changed_same_day (the
 * caller has two grants on one day, so nothing they sign can verify; show the
 * message, reloading does not help), grantor_grant_missing, subject_deleted.
 * 400 `bad_signature` means the signature did not cover the keys the server
 * holds for the member (they changed since the fingerprint was shown).
 */
export function readmitMember(
  groupId: string,
  userId: string,
  req: ReadmitMemberRequest,
): Promise<void> {
  return sendNoContent(
    'POST',
    `/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}/readmit`,
    req,
  )
}

/** One member's entry point wrapped for the rotation's generation. */
export interface RewrapEntry {
  readonly userId: string
  readonly wrappedKey: WireWrappedKey
}

/**
 * The most members PUT /rotation/members takes at once (db.MaxRewrapBatch).
 * runRotation reads each batch's keys with one getUsers call and attributes a
 * failure to the whole batch, which is exact only while this stays at or below
 * USER_BATCH_SIZE (api/users.ts).
 */
export const MAX_REWRAP_BATCH = 25

/**
 * PUT /api/groups/{id}/rotation/members -- issue #58. Moves up to
 * MAX_REWRAP_BATCH members' entry points to `generation` in one all-or-nothing
 * transaction. Admin only, and the caller's own entry point must already be at
 * `generation`. 409 codes: `rotation_not_active` (the rotation finished or was
 * superseded; re-read the group), `rotation_caller_behind` (your own key is not
 * at that generation), `member_changed` (a member left or is not behind; re-list
 * and resend), `conflict_retry`.
 */
export function rewrapMembers(
  groupId: string,
  req: { readonly generation: number; readonly wraps: readonly RewrapEntry[] },
): Promise<void> {
  return sendNoContent('PUT', `/api/groups/${encodeURIComponent(groupId)}/rotation/members`, req)
}

/**
 * POST /api/groups/{id}/rotation/complete -- issue #58. Clears the marker once
 * every member is at `generation`. 409 `members_behind` means re-list and
 * re-wrap; 409 `rotation_not_active` means someone already finished it (treat
 * as done).
 */
export function completeRotation(groupId: string, generation: number): Promise<void> {
  return sendNoContent('POST', `/api/groups/${encodeURIComponent(groupId)}/rotation/complete`, {
    generation,
  })
}

/** An admin's rotation in place of the bare marker a leaver left (#178). */
export interface TakeOverRotationRequest {
  readonly generation: number
  readonly link: WireWrappedBlob
  /** The new key wrapped for the caller. */
  readonly wrappedKey: WireWrappedKey
  /** The caller's base64 signature over rotationStartPayload naming the leaver. */
  readonly startSignature: string
  /** The wrap record (#280): both or neither. Sent by a re-key; a takeover sends none. */
  readonly wrapSignature?: string
  readonly wrapDay?: string
}

/** A dormant member's entry point re-wrapped to their new key at the approver's generation. */
export interface ApproveRewrapRequest {
  /** The approver's own entry generation; the wrap is for that generation. */
  readonly generation: number
  readonly wrappedKey: WireWrappedKey
  /** The member's keyEpoch (as served by GET /api/users) the key was wrapped to. */
  readonly keyEpoch: number
  /** The wrap record (#280): the approver's signed statement of this wrap. Both or neither. */
  readonly wrapSignature?: string
  readonly wrapDay?: string
}

/**
 * POST /api/groups/{id}/rewrap/{uid} -- #62. An admin or ambassador approves a
 * dormant member's new keys with a plain wrap of the current group key. In a
 * Rotating group the member's entry must be behind the approver's generation;
 * otherwise 409 `rekey_required` sends an admin to approveRekey. Other 409 codes:
 * `member_not_dormant` (already approved, or a retry after a lost 204),
 * `wrap_epoch_stale` (their keys changed since they were read), `conflict_retry`.
 * 400 with no code is a generation that no longer matches the caller's own entry.
 * 404: not a member, or the member left.
 */
export function approveRewrap(
  groupId: string,
  memberUserId: string,
  req: ApproveRewrapRequest,
): Promise<void> {
  return sendNoContent(
    'POST',
    `/api/groups/${encodeURIComponent(groupId)}/rewrap/${encodeURIComponent(memberUserId)}`,
    req,
  )
}

/** An admin's approval re-key start (#62): the self re-key's body plus the member's copy. */
export interface ApproveRekeyRequest extends TakeOverRotationRequest {
  /** The new key wrapped to the member's new wrapping key. */
  readonly memberWrappedKey: WireWrappedKey
  /** The member's keyEpoch the key was wrapped to (as served by GET /api/users). */
  readonly memberKeyEpoch: number
}

/**
 * POST /api/groups/{id}/rotation/approve/{uid} -- #62. An admin approves a
 * dormant member's new keys by starting a rotation that removes no one, when the
 * member's entry is still at the admin's generation; the start also writes the
 * member's entry. startSignature is over rotationRekeyPayload with reason
 * "approval". 409 codes: `rekey_not_required` (the member is behind the
 * generation: use the plain rewrap endpoint), `member_not_dormant`, `wrap_epoch_stale` (the
 * member's keys), `key_epoch_stale` (the caller's), `rotation_in_progress`,
 * `rotation_caller_behind`, `conflict_retry`; 400 `bad_signature`,
 * `rotation_not_applicable` (an Open group); 404 (not a member, or the member
 * left). A retry after a lost response is a code-less 400 on the generation
 * (the start moved the caller's own entry), whether the rotation is running or
 * done: treat it as "maybe already landed" and re-read the roster.
 * `memberKeyEpoch` must come from the same pin-checked projection as the key
 * the member copy was wrapped to.
 */
export function approveRekey(
  groupId: string,
  memberUserId: string,
  req: ApproveRekeyRequest,
): Promise<void> {
  return sendNoContent(
    'POST',
    `/api/groups/${encodeURIComponent(groupId)}/rotation/approve/${encodeURIComponent(memberUserId)}`,
    req,
  )
}

/**
 * POST /api/groups/{id}/rotation/rekey -- #62. An admin who rotated their
 * account keys starts the rotation that brings their own entry to the new key,
 * from their handoff row; the same body as a takeover, and the row is consumed in
 * the same transaction. 409 codes: `handoff_stale` (the row is missing, names
 * another key, or the group moved past it: delete it), `rotation_in_progress`,
 * `key_epoch_stale`, `rotation_caller_behind`, `conflict_retry`. 400
 * `bad_signature`, `rotation_not_applicable` (an Open group).
 */
export function selfRekey(groupId: string, req: TakeOverRotationRequest): Promise<void> {
  return sendNoContent('POST', `/api/groups/${encodeURIComponent(groupId)}/rotation/rekey`, req)
}

/** The body of POST /api/groups/{id}/rotation/selfwrap. */
export interface SelfWrapRequest {
  readonly generation: number
  readonly wrappedKey: WireWrappedKey
  /** The wrap record (#280): the member's signed statement of this wrap. Both or neither. */
  readonly wrapSignature?: string
  readonly wrapDay?: string
}

/**
 * POST /api/groups/{id}/rotation/selfwrap -- #62, slice 4d. A member of an Open
 * (or public) group who rotated their account keys wraps the key their handoff
 * row holds to their own new key, for their own entry only, and the same
 * transaction consumes the row. 409 codes: `handoff_stale` (the row is missing,
 * names another key or holds another generation; delete it), `key_epoch_stale`.
 * 400 `rotation_not_applicable` (the group rotates).
 */
export function selfWrap(groupId: string, req: SelfWrapRequest): Promise<void> {
  return sendNoContent('POST', `/api/groups/${encodeURIComponent(groupId)}/rotation/selfwrap`, req)
}

/**
 * POST /api/groups/{id}/convert-open -- #61. An admin converts a Rotating group
 * to Open, once and never back. No body. 409 codes: `rotation_in_progress`
 * (a removal is still running), `members_behind` (someone still waits on a
 * wrap), `already_open`, `conflict_retry`. 403 for a non-admin.
 */
export function convertToOpen(groupId: string): Promise<void> {
  return sendNoContent('POST', `/api/groups/${encodeURIComponent(groupId)}/convert-open`)
}

/**
 * POST /api/groups/{id}/rotation/takeover -- #178. An admin at the leaver's
 * generation turns the marker a leaving member left into a rotation the admin
 * mints. 409 codes: `rotation_not_active` (it finished, another admin got there
 * first, or it was not a leaver's), `rotation_caller_behind`, `conflict_retry`.
 * 400 `bad_signature`.
 */
export function takeOverRotation(groupId: string, req: TakeOverRotationRequest): Promise<void> {
  return sendNoContent('POST', `/api/groups/${encodeURIComponent(groupId)}/rotation/takeover`, req)
}

/**
 * POST /api/groups/{id}/posts -- #42. The body is a sealed post
 * (credential-material.ts's sealPost). Idempotent for the same bytes, so a
 * lost response is resent as-is. Refusals carry a code: generation_stale,
 * member_behind, member_dormant, membership_changed, key_epoch_stale,
 * post_exists, conflict_retry (all 409), bad_signature (400).
 */
export interface CreatePostRequest {
  readonly sortKey: string
  readonly generation: number
  readonly nonce: string
  readonly ciphertext: string
  readonly signature: string
}

/** One stored post as GET /api/groups/{id}/posts serves it; nothing in it is checked server-side. */
export interface WireLivePost {
  readonly sortKey: string
  readonly authorUserId: string
  readonly generation: number
  readonly nonce: string
  readonly ciphertext: string
  readonly signature: string
  /** The UTC day an EDITED post was signed on (#45); absent for a post never edited. */
  readonly signedDay?: string
  readonly deleted?: false
}

/** A deleted post (#45): only its place is served, never who wrote or deleted it. */
export interface WireDeletedPost {
  readonly sortKey: string
  readonly deleted: true
}

export type WirePost = WireLivePost | WireDeletedPost

export interface ListPostsResponse {
  /** Newest sort key first. */
  readonly posts: readonly WirePost[]
  /** Empty on the last page; pass it back as `cursor`. */
  readonly nextCursor?: string
}

/**
 * GET /api/posts/{pid} -- #318. The one stored post, in the list's form (a deleted
 * post as its place alone). Members only; 404 for anyone else, and for a post that
 * does not exist or has expired. The `#`s in a post id travel as `%23`.
 */
export async function getPost(postId: string): Promise<WirePost> {
  const res = await fetch(`/api/posts/${encodeURIComponent(postId)}`, {
    credentials: 'same-origin',
  })
  return handleJSON<WirePost>(res)
}

/** GET /api/groups/{id}/posts -- #43. Members only; 404 for anyone else. */
export async function listPosts(groupId: string, cursor?: string): Promise<ListPostsResponse> {
  const query = cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''
  const res = await fetch(`/api/groups/${encodeURIComponent(groupId)}/posts${query}`, {
    credentials: 'same-origin',
  })
  return handleJSON<ListPostsResponse>(res)
}

/** One stored comment as GET /api/posts/{pid}/thread serves it; nothing in it is checked server-side. */
export interface WireLiveComment {
  readonly path: string
  readonly authorUserId: string
  readonly generation: number
  /** The UTC day the author signed, `YYYY-MM-DD` (an edit's day once edited); a comment's sort key has no day. */
  readonly signedDay: string
  readonly nonce: string
  readonly ciphertext: string
  readonly signature: string
  readonly deleted?: false
}

/**
 * A deleted comment (#45). The server sends the other fields empty; only the
 * path counts, which keeps its replies in place.
 */
export interface WireDeletedComment {
  readonly path: string
  readonly deleted: true
}

export type WireComment = WireLiveComment | WireDeletedComment

/** One stored reaction; read by #46, typed here so the response is whole. */
export interface WireReaction {
  /** The comment path it is on, or `0000` for the post itself. */
  readonly target: string
  readonly reactorUserId: string
  readonly generation: number
  readonly nonce: string
  readonly ciphertext: string
}

export interface ThreadResponse {
  /** In display order: depth first, by path. */
  readonly comments: readonly WireComment[]
  readonly reactions: readonly WireReaction[]
  /** Present while there is more, even on a page with no comments; pass it back as `cursor`. */
  readonly nextCursor?: string
}

/**
 * GET /api/posts/{pid}/thread -- #44. Members only; 404 for anyone else. The
 * `#`s in a post id travel as `%23`.
 */
export async function getThread(postId: string, cursor?: string): Promise<ThreadResponse> {
  const query = cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''
  const res = await fetch(`/api/posts/${encodeURIComponent(postId)}/thread${query}`, {
    credentials: 'same-origin',
  })
  return handleJSON<ThreadResponse>(res)
}

/** The body of POST /api/posts/{pid}/comments; the group comes from the post id. */
export interface CreateCommentRequest {
  readonly path: string
  readonly generation: number
  readonly signedDay: string
  readonly nonce: string
  readonly ciphertext: string
  readonly signature: string
}

/**
 * 409 `comment_path_taken` or `comment_path_skips`: the path the client sealed
 * is not the next free one. The signature and the AAD cover the path, so the
 * client seals again at `nextPath`.
 */
export class CommentPathError extends ApiError {
  readonly nextPath: string
  constructor(message: string, code: string, nextPath: string) {
    super(409, message, code)
    this.name = 'CommentPathError'
    this.nextPath = nextPath
  }
}

/** Stores a sealed comment (#44). The `#`s of the post id travel as %23. */
export async function createComment(
  postId: string,
  req: CreateCommentRequest,
): Promise<{ path: string }> {
  const res = await fetch(`/api/posts/${encodeURIComponent(postId)}/comments`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify(req),
  })
  if (res.status === 409) {
    // handleJSON keeps only the message and code; nextPath needs the body.
    const body: unknown = await res
      .clone()
      .json()
      .catch(() => null)
    if (typeof body === 'object' && body !== null) {
      const { code, nextPath, error } = body as Record<string, unknown>
      if (
        (code === 'comment_path_taken' || code === 'comment_path_skips') &&
        typeof nextPath === 'string'
      ) {
        throw new CommentPathError(
          typeof error === 'string' ? error : 'path conflict',
          code,
          nextPath,
        )
      }
    }
  }
  return handleJSON<{ path: string }>(res)
}

/** The body of PUT /api/posts/{pid}; the sort key is the post id's, never the body's. */
export interface EditPostRequest {
  readonly generation: number
  readonly signedDay: string
  readonly nonce: string
  readonly ciphertext: string
  readonly signature: string
}

/**
 * Replaces the caller's own post with a newly sealed edition (#45). The same
 * bytes sent twice are one edit. 409 codes: `conflict_retry` (send again),
 * `post_gone` (it was deleted), `generation_stale` / `membership_changed` /
 * `key_epoch_stale` (seal again), `member_behind`, `member_dormant`; 400
 * `nonce_reused` (seal again). A 400 for a `signedDay` before the post's filing
 * day cannot come from a client that signs the later of today and that day.
 */
export async function editPost(postId: string, req: EditPostRequest): Promise<{ sortKey: string }> {
  const res = await fetch(`/api/posts/${encodeURIComponent(postId)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify(req),
  })
  return handleJSON<{ sortKey: string }>(res)
}

/**
 * Turns a post into a tombstone (#45): its author or a group admin. Its comments
 * stay readable but it takes nothing new. Repeating it is the same 204.
 */
export async function deletePost(postId: string): Promise<void> {
  const res = await fetch(`/api/posts/${encodeURIComponent(postId)}`, {
    method: 'DELETE',
    credentials: 'same-origin',
  })
  await handleNoContent(res)
}

/** The body of PUT /api/posts/{pid}/comments/{path}; the path is the URL's, never the body's. */
export interface EditCommentRequest {
  readonly generation: number
  readonly signedDay: string
  readonly nonce: string
  readonly ciphertext: string
  readonly signature: string
}

function commentUrl(postId: string, path: string): string {
  return `/api/posts/${encodeURIComponent(postId)}/comments/${encodeURIComponent(path)}`
}

/**
 * Replaces the caller's own comment with a newly sealed edition (#45). The same
 * bytes sent twice are one edit. 409 codes: `conflict_retry` (another write got
 * there first; send again), `comment_gone` (it was deleted),
 * `generation_stale` / `membership_changed` / `key_epoch_stale` (seal again),
 * `member_behind`, `member_dormant`; 400 `nonce_reused` (seal again).
 */
export async function editComment(
  postId: string,
  path: string,
  req: EditCommentRequest,
): Promise<{ path: string }> {
  const res = await fetch(commentUrl(postId, path), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify(req),
  })
  return handleJSON<{ path: string }>(res)
}

/**
 * Turns a comment into a tombstone (#45): its author or a group admin. Replies
 * keep their place. Deleting a tombstone again is the same 204, so a repeat is safe.
 */
export async function deleteComment(postId: string, path: string): Promise<void> {
  const res = await fetch(commentUrl(postId, path), {
    method: 'DELETE',
    credentials: 'same-origin',
  })
  await handleNoContent(res)
}

/** The body of PUT /api/posts/{pid}/reactions/{target}; the reactor is the session's user. */
export interface PutReactionRequest {
  readonly generation: number
  readonly nonce: string
  readonly ciphertext: string
}

/** Answers 204 with no body, which handleJSON would take for a malformed response. */
async function handleNoContent(res: Response): Promise<void> {
  if (res.ok) return
  await handleJSON<unknown>(res)
}

function reactionPath(postId: string, target: string): string {
  return `/api/posts/${encodeURIComponent(postId)}/reactions/${encodeURIComponent(target)}`
}

/**
 * Sets the caller's reaction on a post (`target` 0000) or one of its comments,
 * replacing any they had there (#46). The same bytes sent twice are one
 * reaction. A write that collides with another on the same item answers 409
 * `conflict_retry`; the caller retries.
 */
export async function putReaction(
  postId: string,
  target: string,
  req: PutReactionRequest,
): Promise<void> {
  const res = await fetch(reactionPath(postId, target), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify(req),
  })
  await handleNoContent(res)
}

/** Takes back the caller's own reaction; a reaction that is not there is the same 204. */
export async function deleteReaction(postId: string, target: string): Promise<void> {
  const res = await fetch(reactionPath(postId, target), {
    method: 'DELETE',
    credentials: 'same-origin',
  })
  await handleNoContent(res)
}

export async function createPost(
  groupId: string,
  req: CreatePostRequest,
): Promise<{ sortKey: string }> {
  return putOrPostJSON<{ sortKey: string }>(
    'POST',
    `/api/groups/${encodeURIComponent(groupId)}/posts`,
    req,
  )
}
