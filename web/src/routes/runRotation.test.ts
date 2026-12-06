// Tests for the rotation job. The server is an in-memory fake that applies the
// same rules the real one does (all-or-nothing batch, generation checks), so a
// test of "resume after a lost response" exercises the job's own logic against
// realistic state changes rather than canned replies. Pins are signed with real
// keys, so a pin rejection is evaluatePin's decision, not a malformed fixture.

import { describe, expect, it, vi } from 'vitest'
import { ApiError } from '@/lib/api/auth'
import type {
  ApproveRekeyRequest,
  ApproveRewrapRequest,
  GroupDetail,
  KeychainLink,
  MemberEntry,
  MemberRole,
  RewrapEntry,
  TakeOverRotationRequest,
} from '@/lib/api/groups'
import type { UserDetail, UserProjection } from '@/lib/api/users'
import { bytesToBase64 } from '@/lib/crypto/base64'
import { SigningContext } from '@/lib/crypto/signing-context'
import { compositeSign, compositeVerify } from '@/lib/crypto/composite'
import type { AdmissionRecord } from '@/lib/crypto/admission'
import type { GrantAnchor, GrantRecord } from '@/lib/crypto/grant-chain'
import {
  admissionPayload,
  roleGrantPayload,
  rotationRekeyPayload,
  rotationStartPayload,
  trustAnchorPayload,
} from '@/lib/crypto/group'
import type { StoredAnchorPin } from '@/lib/groups/anchorPin'
import { keySetDigest, pinPayload, type PinRecord } from '@/lib/crypto/pin'
import { buildOwnKeyHistory, type OwnKeyHistory } from '@/lib/crypto/own-history'
import { makeKeyChange, rowId } from '@/lib/crypto/own-history.testkit'
import { describeRotation, runRotation, type RotationDeps } from './runRotation'
import {
  prepareReadmit,
  readmitFailureMessage,
  readmittableAfter,
  runReadmit,
  type ReadmitDeps,
} from './runReadmit'
import { fingerprint } from '@/lib/crypto/fingerprint'
import { CLOCK_SKEW_MESSAGE } from './replyState'
import { approveFailureMessage, prepareApprove, runApprove, type ApproveDeps } from './runApprove'
import { base64ToBytes } from '@/lib/crypto/base64'
import {
  breakMLDSAHalf,
  fixedWrappingPublicKey,
  testSigningKey,
  type TestSigningKey as SigningKey,
} from '@/lib/crypto/identity.testkit'
import { pinDigestB64 } from '@/lib/crypto/pin.testkit'

const ME = 'a0000000-0000-4000-8000-000000000001'
const GROUP = 'g0000000-0000-4000-8000-000000000009'
const b64 = bytesToBase64
const me = testSigningKey()

interface Person {
  readonly id: string
  readonly signing: SigningKey
  readonly wrapping: Uint8Array
}

let counter = 0
function person(): Person {
  counter++
  const id = `u${String(counter).padStart(7, '0')}-0000-4000-8000-000000000000`
  return { id, signing: testSigningKey(), wrapping: fixedWrappingPublicKey(counter % 250) }
}

function served(p: Person): UserProjection {
  return {
    userId: p.id,
    username: p.id,
    signingPublicKey: b64(p.signing.publicKey),
    wrappingPublicKey: b64(p.wrapping),
    supersededSigningKeys: [],
    keyEpoch: 0,
  }
}

function pinFor(p: Person, overrideWrapping?: Uint8Array, keyEpoch = 0): PinRecord {
  const wrapping = overrideWrapping ?? p.wrapping
  const payload = pinPayload(
    ME,
    p.id,
    me.publicKey,
    wrapping,
    keySetDigest([p.signing.publicKey]),
    keyEpoch,
    '2026-10-21',
  )
  return {
    pinnedUserId: p.id,
    signingKeySetDigest: pinDigestB64([b64(p.signing.publicKey)]),
    wrappingPublicKey: b64(wrapping),
    pinnerSigningPublicKey: b64(me.publicKey),
    signature: b64(compositeSign(me, SigningContext.Pin, payload)),
    keyEpoch,
    signedDay: '2026-10-21',
  }
}

type Marker = NonNullable<GroupDetail['rotation']>

const REMOVED = 'r0000000-0000-4000-8000-000000000042'

/**
 * A rotation marker as the server serves one after a signed removal (#178):
 * `signer` (default: the caller) names `removed` for `generation`. Overrides
 * model a marker that was tampered with or predates signing.
 */
function startMarker(
  generation: number,
  o: {
    startedBy?: string
    signer?: SigningKey
    removed?: string
    signedFor?: { removed?: string; generation?: number }
    unsigned?: boolean
  } = {},
): Marker {
  const startedBy = o.startedBy ?? ME
  const removed = o.removed ?? REMOVED
  const base = { generation, startedAt: 't', startedBy }
  if (o.unsigned) return base
  const payload = rotationStartPayload(
    GROUP,
    startedBy,
    o.signedFor?.removed ?? removed,
    o.signedFor?.generation ?? generation,
  )
  return {
    ...base,
    removedUserId: removed,
    startSignature: b64(compositeSign(o.signer ?? me, SigningContext.RotationStart, payload)),
  }
}

/**
 * The chain link for `generation` as the server serves one after a signed
 * removal (#178): `signer` (default: the caller) names `removed` for
 * generation + 1. Overrides model a link that was blanked or forged.
 */
function removalLink(
  generation: number,
  o: {
    remover?: string
    signer?: SigningKey
    removed?: string
    signedFor?: { removed?: string; generation?: number }
    unsigned?: boolean
  } = {},
): KeychainLink {
  const remover = o.remover ?? ME
  const removed = o.removed ?? REMOVED
  const base = { generation, wrapped: { nonce: 'n', ciphertext: 'c' } }
  if (o.unsigned) return base
  const payload = rotationStartPayload(
    GROUP,
    remover,
    o.signedFor?.removed ?? removed,
    o.signedFor?.generation ?? generation + 1,
  )
  return {
    ...base,
    removerUserId: remover,
    removedUserId: removed,
    startSignature: b64(compositeSign(o.signer ?? me, SigningContext.RotationStart, payload)),
  }
}

/**
 * The marker of a self re-key (#62): `startedBy` signed, under the rekey
 * context, that they re-keyed their own entry. Overrides model a forgery.
 */
function rekeyMarker(
  generation: number,
  o: {
    startedBy?: string
    signer?: SigningKey
    rekeyed?: string
    reason?: string
    context?: SigningContext
    signedFor?: { rekeyed?: string; generation?: number; reason?: string }
    unsigned?: boolean
    alsoRemoved?: string
  } = {},
): Marker {
  const startedBy = o.startedBy ?? ME
  const rekeyed = o.rekeyed ?? startedBy
  const base = {
    generation,
    startedAt: 't',
    startedBy,
    rekeyedUserId: rekeyed,
    rekeyReason: o.reason ?? 'self',
    ...(o.alsoRemoved !== undefined && { removedUserId: o.alsoRemoved }),
  }
  if (o.unsigned) return base
  const payload = rotationRekeyPayload(
    GROUP,
    startedBy,
    o.signedFor?.rekeyed ?? rekeyed,
    o.signedFor?.generation ?? generation,
    (o.signedFor?.reason ?? o.reason ?? 'self') as 'self',
  )
  return {
    ...base,
    startSignature: b64(
      compositeSign(o.signer ?? me, o.context ?? SigningContext.RotationRekey, payload),
    ),
  }
}

/** The chain link a self re-key left for `generation` (#62). */
function rekeyLink(
  generation: number,
  o: {
    admin?: string
    signer?: SigningKey
    rekeyed?: string
    reason?: string
    signedFor?: { rekeyed?: string; generation?: number; reason?: string }
    unsigned?: boolean
    noSignature?: boolean
  } = {},
): KeychainLink {
  const admin = o.admin ?? ME
  const rekeyed = o.rekeyed ?? admin
  const base = { generation, wrapped: { nonce: 'n', ciphertext: 'c' } }
  if (o.unsigned) return base
  const payload = rotationRekeyPayload(
    GROUP,
    admin,
    o.signedFor?.rekeyed ?? rekeyed,
    o.signedFor?.generation ?? generation + 1,
    (o.signedFor?.reason ?? o.reason ?? 'self') as 'self',
  )
  if (o.noSignature) {
    return {
      ...base,
      removerUserId: admin,
      rekeyedUserId: rekeyed,
      rekeyReason: o.reason ?? 'self',
    }
  }
  return {
    ...base,
    removerUserId: admin,
    rekeyedUserId: rekeyed,
    rekeyReason: o.reason ?? 'self',
    startSignature: b64(compositeSign(o.signer ?? me, SigningContext.RotationRekey, payload)),
  }
}

const ROOT_DAY = '2026-03-01'
const ADMIT_DAY = '2026-03-10'
const ROOT_REF = `GRANT#${ME}#${ROOT_DAY}#0000000000000001`

/** A person whose id can appear in a GRANT# address (hex), for an inviter other than the creator. */
function inviterPerson(): Person {
  counter++
  const id = `f${String(counter).padStart(7, '0')}-0000-4000-8000-000000000000`
  return { id, signing: testSigningKey(), wrapping: fixedWrappingPublicKey(counter % 250) }
}

/** An admission of `p` signed by `inviter` under `ref` and `day`, as the server stores one. */
function admissionOf(
  p: Person,
  o: {
    inviter?: string
    key?: SigningKey
    ref?: string
    day?: string
    /** Signed group-key generation (default 0). */
    generation?: number
    inviteId?: string
    /** Sign over these keys instead of p's (the record then carries them). */
    keys?: { ed?: Uint8Array; x?: Uint8Array }
  } = {},
): AdmissionRecord {
  const inviter = o.inviter ?? ME
  const ed = o.keys?.ed ?? p.signing.publicKey
  const x = o.keys?.x ?? p.wrapping
  const ref = o.ref ?? ROOT_REF
  const day = o.day ?? ADMIT_DAY
  const inviteId = o.inviteId ?? `invite-${p.id}`
  const payload = admissionPayload(
    GROUP,
    inviter,
    p.id,
    ed,
    x,
    inviteId,
    ref,
    day,
    o.generation ?? 0,
  )
  return {
    inviteeUserId: p.id,
    inviterUserId: inviter,
    inviteId,
    inviteeSigningPublicKey: b64(ed),
    inviteeWrappingPublicKey: b64(x),
    inviterGrantRef: ref,
    day,
    generation: o.generation ?? 0,
    signature: b64(compositeSign(o.key ?? me, SigningContext.Admission, payload)),
  }
}

interface Row {
  person: Person
  role: MemberRole
  generation: number
}

class Fake {
  members = new Map<string, Row>()
  marker: Marker | undefined = startMarker(1)
  ownGeneration = 1
  role: GroupDetail['role'] = 'admin'
  visibility: GroupDetail['visibility'] = 'private'
  pins = new Map<string, PinRecord>()
  /** The key the worker holds for the caller; `me` until a test rotates them. */
  ownKey: SigningKey = me
  /** What loadOwnKeyHistory returns; undefined leaves the dep out, as before rotation existed. */
  ownHistory: OwnKeyHistory | null | undefined
  /** Set by rotateCaller: how the server now serves the caller. */
  servedCaller: UserProjection | undefined
  pinKeysError: Error | undefined
  listPinsError: Error | undefined
  /** Per-member dormancy inputs (#62): the keyEpoch served and the entry's wrapEpoch. */
  epochs = new Map<string, { key: number; wrap?: number }>()
  /** Per-member KEYCHANGE# chains served by the single-user read (#62); absent reads as empty. */
  details = new Map<string, UserDetail['keyChanges']>()
  detailError: Error | undefined
  /** Signing keys a member rotated away from, served as superseded (#62). */
  superseded = new Map<string, Uint8Array>()
  detailReads: string[] = []

  // The group's signed history: ME created it, so ME's root grant anchors the
  // chain, and every member `add`ed is admitted by ME unless a test says not.
  anchor: GrantAnchor = {
    creatorUserId: ME,
    creatorSigningPublicKey: b64(me.publicKey),
    trustAnchorSignature: b64(
      compositeSign(me, SigningContext.TrustAnchor, trustAnchorPayload(ME, me.publicKey, GROUP)),
    ),
    rootGrantSortKey: ROOT_REF,
  }
  grants: GrantRecord[] = [
    {
      sortKey: ROOT_REF,
      subjectUserId: ME,
      grantedRole: 'admin',
      grantorUserId: ME,
      signature: b64(
        compositeSign(
          me,
          SigningContext.RoleGrant,
          roleGrantPayload(GROUP, ME, 'admin', ROOT_REF, ''),
        ),
      ),
    },
  ]
  admissions = new Map<string, AdmissionRecord>()
  /**
   * The chain links the server serves (#178). Unset means an honest history:
   * one link per generation below ownGeneration, each the caller removing
   * REMOVED. A test sets it to model who was removed, or what a server hides.
   */
  links: KeychainLink[] | undefined
  keychainPageSize = 1000
  keychainError: Error | undefined
  keychainReads: [number, number][] = []
  anchorPin: StoredAnchorPin | null = null
  listAdmissionsError: Error | undefined
  admissionReads = 0

  // A member who LEFT started this rotation (#178) and minted no key. They are
  // no longer listed but are still a user the server can serve.
  outsiders = new Map<string, Person>()
  takeOverError: Error | undefined
  /** Keys the server claims a person superseded, with no proof (it just serves them). */
  fabricatedSuperseded = new Map<string, SigningKey>()
  /** Errors the next takeover calls throw, in order, before succeeding. */
  takeOverFailures: Error[] = []
  /** How many times the job asked the worker to mint a takeover key. */
  mints = 0
  /** Models a server that accepts a takeover but leaves the leaver's marker as it was. */
  ignoreTakeOver = false
  takeOvers: { request: TakeOverRotationRequest; subject: string }[] = []
  /** Runs once, before the first takeover reaches the server (a racing admin). */
  beforeTakeOver: (() => void) | undefined

  // call logs
  userReads: string[][] = []
  rewrapBatches: { generation: number; users: string[] }[] = []
  completed: number[] = []
  pinned: string[] = []
  cryptoRecipients: string[][] = []
  // hooks run before the Nth server call of a kind; may mutate state or throw
  onRewrap: ((n: number) => void)[] = []
  onComplete: ((n: number) => void)[] = []

  constructor() {
    this.members.set(ME, {
      person: { id: ME, signing: me, wrapping: fixedWrappingPublicKey(0) },
      role: 'admin',
      generation: 1,
    })
  }

  add(
    p: Person,
    role: MemberRole = 'member',
    generation = 0,
    pin: PinRecord | null | 'auto' = 'auto',
    admission: AdmissionRecord | null | 'auto' = 'auto',
  ): Person {
    this.members.set(p.id, { person: p, role, generation })
    if (admission === 'auto') this.admissions.set(p.id, admissionOf(p))
    else if (admission !== null) this.admissions.set(p.id, admission)
    if (pin === 'auto') this.pins.set(p.id, pinFor(p))
    else if (pin !== null) this.pins.set(p.id, pin)
    return p
  }

  /**
   * Makes the caller an admin the creator promoted, instead of the creator, so
   * the creator is a listed member with no admission of their own and the
   * caller's invitations rest on a promoted admin's grant. Returns the creator
   * and the caller's grant address.
   */
  promoted(): { creator: Person; myGrant: GrantRecord; creatorKey: SigningKey } {
    const creator = inviterPerson()
    const creatorKey = creator.signing
    const rootRef = `GRANT#${creator.id}#${ROOT_DAY}#0000000000000002`
    this.anchor = {
      creatorUserId: creator.id,
      creatorSigningPublicKey: b64(creatorKey.publicKey),
      trustAnchorSignature: b64(
        compositeSign(
          creatorKey,
          SigningContext.TrustAnchor,
          trustAnchorPayload(creator.id, creatorKey.publicKey, GROUP),
        ),
      ),
      rootGrantSortKey: rootRef,
    }
    const rootGrant: GrantRecord = {
      sortKey: rootRef,
      subjectUserId: creator.id,
      grantedRole: 'admin',
      grantorUserId: creator.id,
      signature: b64(
        compositeSign(
          creatorKey,
          SigningContext.RoleGrant,
          roleGrantPayload(GROUP, creator.id, 'admin', rootRef, ''),
        ),
      ),
    }
    const myRef = `GRANT#${ME}#2026-03-03#0000000000000003`
    const myGrant: GrantRecord = {
      sortKey: myRef,
      subjectUserId: ME,
      grantedRole: 'admin',
      grantorUserId: creator.id,
      grantorGrantRef: rootRef,
      signature: b64(
        compositeSign(
          creatorKey,
          SigningContext.RoleGrant,
          roleGrantPayload(GROUP, ME, 'admin', myRef, rootRef),
        ),
      ),
    }
    this.grants = [rootGrant, myGrant]
    // The creator is a member too, behind like the rest, with no admission.
    this.add(creator, 'admin', 0, 'auto', null)
    return { creator, myGrant, creatorKey }
  }

  /**
   * The caller rotated their account keys (#62): everything they signed before
   * (pins, the root grant, the admission, removal links) is under `me`, the
   * key they rotated away from, and the worker now holds `to`. The server
   * serves `to` with `me` superseded. `listed` says which of their pins the
   * rotation put in its roster; by default all of them, as a real rotation does.
   */
  rotateCaller(
    to: SigningKey,
    o: { day?: string; listed?: 'all' | 'none'; chainTo?: SigningKey } = {},
  ): void {
    const day = o.day ?? '2026-10-22'
    const ids =
      o.listed === 'none'
        ? []
        : [...this.pins.values()].map((p) =>
            rowId(`PIN#${p.pinnedUserId}`, base64ToBytes(p.signature)),
          )
    const kc = makeKeyChange({
      userId: ME,
      from: me,
      to: o.chainTo ?? to,
      epoch: 1,
      day,
      listed: ids,
    })
    this.ownKey = to
    this.ownHistory = buildOwnKeyHistory({
      userId: ME,
      ownSigningKey: to.publicKey,
      changes: [kc.change],
      rosters: [kc.roster],
    })
    this.servedCaller = {
      userId: ME,
      username: ME,
      signingPublicKey: b64(to.publicKey),
      wrappingPublicKey: b64(fixedWrappingPublicKey(0)),
      supersededSigningKeys: [
        { publicKey: b64(me.publicKey), from: '2026-01-01T00:00:00Z', until: `${day}T00:00:00Z` },
      ],
      keyEpoch: 1,
    }
  }

  supersededOf(id: string): Pick<UserProjection, 'supersededSigningKeys'> {
    const old = this.superseded.get(id)
    return {
      supersededSigningKeys:
        old === undefined
          ? []
          : [{ publicKey: b64(old), from: '2026-01-01T00:00:00Z', until: '2026-10-20T00:00:00Z' }],
    }
  }

  gen(p: Person): number {
    return this.members.get(p.id)!.generation
  }

  deps(): RotationDeps {
    let rewrapN = 0
    let completeN = 0
    return {
      selfUserId: ME,
      getGroup: async () =>
        ({
          groupId: GROUP,
          visibility: this.visibility,
          role: this.role,
          generation: this.ownGeneration,
          nameGeneration: 0,
          revocationMode: 'rotating',
          expirationDays: 0,
          version: 0,
          wrappedGroupKey: { kemCiphertext: 'e', nonce: 'n', ciphertext: 'c' },
          ...(this.marker ? { rotation: this.marker } : {}),
        }) as GroupDetail,
      listAllMembers: async () =>
        [...this.members.values()].map((r): MemberEntry => ({
          userId: r.person.id,
          role: r.role,
          generation: r.generation,
          ...(this.epochs.get(r.person.id)?.wrap !== undefined && {
            wrapEpoch: this.epochs.get(r.person.id)!.wrap!,
          }),
        })),
      getUsers: async (ids) => {
        this.userReads.push([...ids])
        return new Map(
          ids.flatMap((id) => {
            const r = this.members.get(id)
            if (id === ME && this.servedCaller) return [[id, this.servedCaller] as const]
            if (r) {
              const keyEpoch = this.epochs.get(id)?.key ?? 0
              return [[id, { ...served(r.person), ...this.supersededOf(id), keyEpoch }] as const]
            }
            const o = this.outsiders.get(id)
            if (!o) return []
            const extra = this.fabricatedSuperseded.get(id)
            const projection = { ...served(o), ...this.supersededOf(id) }
            return [
              [
                id,
                extra
                  ? {
                      ...projection,
                      supersededSigningKeys: [
                        {
                          publicKey: b64(extra.publicKey),
                          from: '2026-01-01',
                          until: '2026-02-01',
                        },
                      ],
                    }
                  : projection,
              ] as const,
            ]
          }),
        )
      },
      getUserDetail: async (id) => {
        this.detailReads.push(id)
        if (this.detailError) throw this.detailError
        const person = this.members.get(id)?.person ?? this.outsiders.get(id)
        if (!person) throw new ApiError(404, 'not found')
        return {
          ...served(person),
          ...this.supersededOf(id),
          keyEpoch: this.epochs.get(id)?.key ?? 0,
          keyChanges: this.details.get(id) ?? [],
        }
      },
      getKeychain: async (_g, from, to) => {
        this.keychainReads.push([from, to])
        if (this.keychainError) throw this.keychainError
        const all =
          this.links ?? Array.from({ length: this.ownGeneration }, (_, n) => removalLink(n))
        const inRange = all.filter((l) => l.generation >= from && l.generation <= to)
        const page = inRange.slice(0, this.keychainPageSize)
        const next = inRange[this.keychainPageSize]
        return { links: page, ...(next !== undefined && { nextFrom: next.generation }) }
      },
      listGrants: async () => ({ anchor: this.anchor, grants: this.grants }),
      listDesignations: async () => ({ designations: [] }),
      listAdmissions: async () => {
        this.admissionReads++
        if (this.listAdmissionsError) throw this.listAdmissionsError
        return { admissions: [...this.admissions.values()] }
      },
      readPin: () => this.anchorPin,
      writePin: (_g, pin) => {
        this.anchorPin = pin
        return true
      },
      ownSigningKey: async () => b64(this.ownKey.publicKey),
      ...(this.ownHistory !== undefined && {
        loadOwnKeyHistory: async () => this.ownHistory ?? null,
      }),
      listPins: async () => {
        if (this.listPinsError) throw this.listPinsError
        return [...this.pins.values()]
      },
      pinKeys: async (id, _keys, wrapping) => {
        if (this.pinKeysError) throw this.pinKeysError
        this.pinned.push(id)
        this.pins.set(
          id,
          pinFor(this.members.get(id)!.person, new Uint8Array(Buffer.from(wrapping, 'base64'))),
        )
      },
      rewrapCrypto: async (req) => {
        this.cryptoRecipients.push(req.recipients.map((r) => r.userId))
        // The key wrapped to must be the one that was pin-checked.
        for (const r of req.recipients) {
          expect(r.wrappingPublicKey).toBe(b64(this.members.get(r.userId)!.person.wrapping))
        }
        return {
          wraps: req.recipients.map((r) => ({
            userId: r.userId,
            wrappedKey: { kemCiphertext: 'e', nonce: 'n', ciphertext: `for-${r.userId}` },
          })),
        }
      },
      rewrapMembers: async (_g, req) => {
        rewrapN++
        this.onRewrap[rewrapN - 1]?.(rewrapN)
        const users = req.wraps.map((w: RewrapEntry) => w.userId)
        this.rewrapBatches.push({ generation: req.generation, users })
        // The server's two modes: with a marker it must name this generation and
        // members at or behind it are accepted (retry-safe); with none this is a
        // catch-up and members must be STRICTLY behind.
        if (this.marker && this.marker.generation !== req.generation) {
          throw new ApiError(409, 'no matching rotation', 'rotation_not_active')
        }
        // all-or-nothing, like the server
        for (const u of users) {
          const row = this.members.get(u)
          const ok =
            row &&
            (this.marker ? row.generation <= req.generation : row.generation < req.generation)
          if (!ok) {
            throw new ApiError(409, 'member changed', 'member_changed')
          }
        }
        for (const u of users) this.members.get(u)!.generation = req.generation
      },
      completeRotation: async (_g, generation) => {
        completeN++
        this.onComplete[completeN - 1]?.(completeN)
        if (!this.marker) throw new ApiError(409, 'not active', 'rotation_not_active')
        for (const r of this.members.values()) {
          if (r.generation < generation) throw new ApiError(409, 'behind', 'members_behind')
        }
        this.completed.push(generation)
        this.marker = undefined
      },
      takeOverCrypto: async (req) => {
        this.mints++
        const generation = req.ownGeneration + 1
        return {
          generation,
          link: { nonce: 'new-link-n', ciphertext: 'new-link-c' },
          removerWrappedKey: { kemCiphertext: 'ne', nonce: 'nn', ciphertext: 'nc' },
          startSignature: b64(
            compositeSign(
              me,
              SigningContext.RotationStart,
              rotationStartPayload(GROUP, ME, req.subjectUserId, generation),
            ),
          ),
        }
      },
      takeOverRotation: async (_g, request) => {
        const hook = this.beforeTakeOver
        this.beforeTakeOver = undefined
        hook?.()
        const queued = this.takeOverFailures.shift()
        if (queued) throw queued
        if (this.takeOverError) throw this.takeOverError
        if (this.ignoreTakeOver) return
        const m = this.marker
        // The server only takes over a leaver's unclaimed marker for the next generation.
        if (!m || m.startedBy !== m.removedUserId || m.generation !== request.generation) {
          throw new ApiError(409, 'not active', 'rotation_not_active')
        }
        const subject = m.removedUserId!
        this.takeOvers.push({ request, subject })
        // It replaces the leaver's marker with the admin's and writes the link.
        this.marker = {
          generation: request.generation,
          startedAt: 't',
          startedBy: ME,
          removedUserId: subject,
          startSignature: request.startSignature,
        }
        this.links = [
          ...(this.links ?? []).filter((l) => l.generation < request.generation - 1),
          {
            generation: request.generation - 1,
            wrapped: request.link,
            removerUserId: ME,
            removedUserId: subject,
            startSignature: request.startSignature,
          },
        ]
        this.ownGeneration = request.generation
        this.members.get(ME)!.generation = request.generation
      },
    }
  }
}

describe('runRotation', () => {
  it('re-wraps every member who is behind, admins first, then completes', async () => {
    const f = new Fake()
    const carol = f.add(person())
    const eve = f.add(person(), 'admin')
    const dave = f.add(person())

    const out = await runRotation(f.deps(), GROUP)

    expect(out).toEqual({ status: 'completed', rewrapped: 3 })
    expect(f.rewrapBatches).toHaveLength(1)
    expect(f.rewrapBatches[0]!.generation).toBe(1)
    // The other admin is first, so any re-wrapped admin can resume.
    expect(f.rewrapBatches[0]!.users[0]).toBe(eve.id)
    expect(new Set(f.rewrapBatches[0]!.users)).toEqual(new Set([eve.id, carol.id, dave.id]))
    expect(f.completed).toEqual([1])
    expect([carol, dave, eve].map((p) => f.gen(p))).toEqual([1, 1, 1])
  })

  it('never wraps to the caller', async () => {
    const f = new Fake()
    f.add(person())
    await runRotation(f.deps(), GROUP)
    expect(f.rewrapBatches.flatMap((b) => b.users)).not.toContain(ME)
  })

  it('sends batches of at most 25', async () => {
    const f = new Fake()
    for (let i = 0; i < 60; i++) f.add(person())
    const out = await runRotation(f.deps(), GROUP)
    expect(out).toEqual({ status: 'completed', rewrapped: 60 })
    expect(f.rewrapBatches.map((b) => b.users.length)).toEqual([25, 25, 10])
  })

  it('re-wraps only members who are behind (resume skips those already moved)', async () => {
    const f = new Fake()
    const done = f.add(person(), 'admin', 1)
    const todo = f.add(person(), 'member', 0)
    const out = await runRotation(f.deps(), GROUP)
    expect(out).toEqual({ status: 'completed', rewrapped: 1 })
    expect(f.rewrapBatches.flatMap((b) => b.users)).toEqual([todo.id])
    expect(f.rewrapBatches.flatMap((b) => b.users)).not.toContain(done.id)
  })

  it('resumes after a lost response: state, not a cursor, decides what is left', async () => {
    const f = new Fake()
    const people = [f.add(person()), f.add(person()), f.add(person())]
    // The first batch lands on the server but the response is lost.
    const deps = f.deps()
    let first = true
    const lossy: RotationDeps = {
      ...deps,
      rewrapMembers: async (g, req) => {
        await deps.rewrapMembers(g, req)
        if (first) {
          first = false
          throw new TypeError('network error')
        }
      },
    }
    const run1 = await runRotation(lossy, GROUP)
    expect(run1.status).toBe('incomplete')
    expect(f.marker).toBeDefined()

    // A fresh run finds nobody behind (the batch did land) and just completes.
    f.rewrapBatches = []
    const run2 = await runRotation(f.deps(), GROUP)
    expect(run2).toEqual({ status: 'completed', rewrapped: 0 })
    expect(f.rewrapBatches).toHaveLength(0)
    expect(people.map((p) => f.gen(p))).toEqual([1, 1, 1])
  })

  it('re-lists and retries when a member left mid-batch (member_changed)', async () => {
    const f = new Fake()
    const leaver = f.add(person())
    const stay = f.add(person())
    f.onRewrap[0] = () => {
      f.members.delete(leaver.id) // leaves between the listing and the write
    }
    const out = await runRotation(f.deps(), GROUP)
    expect(out).toEqual({ status: 'completed', rewrapped: 1 })
    expect(f.gen(stay)).toBe(1)
  })

  it('completes again after a new behind member appears before completion', async () => {
    const f = new Fake()
    f.add(person())
    const late = person()
    f.onComplete[0] = () => {
      f.add(late) // joins one generation behind just before the first completion
    }
    const out = await runRotation(f.deps(), GROUP)
    expect(out).toEqual({ status: 'completed', rewrapped: 2 })
    expect(f.gen(late)).toBe(1)
    expect(f.completed).toEqual([1])
  })

  it('treats rotation_not_active at completion as done', async () => {
    const f = new Fake()
    f.add(person(), 'member', 1) // nobody behind; another admin finished it first
    f.marker = startMarker(1)
    const deps = f.deps()
    const out = await runRotation(
      {
        ...deps,
        completeRotation: async () => {
          throw new ApiError(409, 'not active', 'rotation_not_active')
        },
      },
      GROUP,
    )
    expect(out).toEqual({ status: 'completed', rewrapped: 0 })
  })

  it('starts over once when the rotation is superseded under a re-wrap, and does not loop', async () => {
    const f = new Fake()
    f.add(person())
    f.onRewrap[0] = () => {
      f.marker = startMarker(2) // a newer rotation began meanwhile
    }
    const deps = f.deps()
    let reads = 0
    const out = await runRotation(
      {
        ...deps,
        getGroup: async (g) => {
          reads++
          return deps.getGroup(g)
        },
      },
      GROUP,
    )
    // One restart (two reads), then the caller is behind the new rotation.
    expect(reads).toBe(2)
    expect(out.status).toBe('cannot-resume')
  })

  it('keeps the re-wrapped count across a restart', async () => {
    const f = new Fake()
    for (let i = 0; i < 26; i++) f.add(person())
    f.onRewrap[1] = () => {
      f.marker = startMarker(2) // superseded after the first batch of 25 landed
      f.ownGeneration = 2
      f.members.get(ME)!.generation = 2
    }
    const out = await runRotation(f.deps(), GROUP)
    expect(out).toEqual({ status: 'completed', rewrapped: 25 + 26 })
  })

  describe('pin checks (fail closed)', () => {
    it('never wraps to a member whose served key mismatches their pin, and does not complete', async () => {
      const f = new Fake()
      const ok = f.add(person())
      const swapped = person()
      // pinned wrapping key differs from what the server now serves
      f.add(swapped, 'member', 0, pinFor(swapped, fixedWrappingPublicKey(250)))

      const out = await runRotation(f.deps(), GROUP)

      expect(out).toEqual({
        status: 'blocked',
        blocked: [swapped.id],
        changed: [swapped.id],
        rewrapped: 1,
      })
      expect(f.cryptoRecipients.flat()).toEqual([ok.id])
      expect(f.gen(swapped)).toBe(0)
      expect(f.completed).toEqual([])
      expect(f.pinned).toEqual([]) // never re-pins over a mismatch
    })

    // A pin signed at a higher epoch than the server now serves is a rollback,
    // and a rollback with substituted keys must block exactly as a mismatch does
    // (every caller allowlists match / first-sight; none may fall through).
    it('never wraps to a member whose served keys are a rollback of a different pinned key', async () => {
      const f = new Fake()
      const ok = f.add(person())
      const swapped = person()
      // pinned at epoch 1 with a different wrapping key; the server serves epoch 0
      f.add(swapped, 'member', 0, pinFor(swapped, fixedWrappingPublicKey(250), 1))

      const out = await runRotation(f.deps(), GROUP)

      expect(out).toEqual({ status: 'blocked', blocked: [swapped.id], rewrapped: 1 })
      expect(f.cryptoRecipients.flat()).toEqual([ok.id])
      expect(f.gen(swapped)).toBe(0)
      expect(f.completed).toEqual([])
      expect(f.pinned).toEqual([])
    })

    it('re-reads pins every pass: a retry never re-pins over a key pinned earlier in the run', async () => {
      const f = new Fake()
      const x = f.add(person(), 'member', 0, null) // first-sight
      const leaver = f.add(person())
      f.onRewrap[0] = () => {
        f.members.delete(leaver.id) // forces member_changed on the batch
        // the server now serves a different wrapping key for x
        f.members.get(x.id)!.person = { ...x, wrapping: fixedWrappingPublicKey(251) }
        // An admission for the new key too, so this reaches the PIN check
        // (a substituted key with no admission is refused earlier, below).
        f.admissions.set(x.id, admissionOf(x, { keys: { x: fixedWrappingPublicKey(251) } }))
      }
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'blocked', blocked: [x.id], changed: [x.id], rewrapped: 0 })
      expect(f.pinned).toEqual([x.id]) // pinned once, never re-pinned
      expect(f.gen(x)).toBe(0)
      expect(f.completed).toEqual([])
    })

    it('treats a pin with a bad signature as blocked', async () => {
      const f = new Fake()
      const p = person()
      const forged = { ...pinFor(p), signature: b64(new Uint8Array(64)) }
      f.add(p, 'member', 0, forged)
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', blocked: [p.id] })
      expect(out).not.toHaveProperty('changed') // no accept action for a bad signature
      expect(f.cryptoRecipients).toEqual([])
    })

    it('pins a first-sight member, then wraps to the pinned key', async () => {
      const f = new Fake()
      const p = f.add(person(), 'member', 0, null)
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'completed', rewrapped: 1 })
      expect(f.pinned).toEqual([p.id])
    })

    it('stops without wrapping when a first-sight pin cannot be stored', async () => {
      const f = new Fake()
      f.add(person(), 'member', 0, null)
      f.pinKeysError = new Error('offline')
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('incomplete')
      expect(f.cryptoRecipients).toEqual([])
    })

    it('stops without wrapping anything when the pin set cannot be read', async () => {
      const f = new Fake()
      f.add(person())
      f.listPinsError = new Error('offline')
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'incomplete', rewrapped: 0 })
      expect(f.cryptoRecipients).toEqual([])
      expect(f.rewrapBatches).toEqual([])
    })

    it("stops when a recipient's keys cannot be fetched", async () => {
      const f = new Fake()
      f.add(person())
      const deps = f.deps()
      const out = await runRotation(
        {
          ...deps,
          getUsers: async () => new Map(), // nothing readable
        },
        GROUP,
      )
      expect(out.status).toBe('incomplete')
      expect(f.cryptoRecipients).toEqual([])
    })

    it('says why the keys could not be fetched, so a 401 reads as a sign-in problem', async () => {
      const f = new Fake()
      const p = f.add(person())
      const out = await runRotation(
        {
          ...f.deps(),
          getUsers: async (_ids, onError) => {
            onError?.(new ApiError(401, 'not authenticated'))
            return new Map()
          },
        },
        GROUP,
      )
      expect(out.status).toBe('incomplete')
      expect(JSON.stringify(out)).toContain(`could not fetch keys for ${p.id}: not authenticated`)
    })
  })

  describe('removal history (#178)', () => {
    // The signed removal at generation 1 (link 0) names `x`, who is still
    // listed by the server and still holds the admission they had before.
    function relisted(f: Fake, admissionGeneration: number): Person {
      const x = person()
      f.add(x, 'member', 0, 'auto', admissionOf(x, { generation: admissionGeneration }))
      f.links = [removalLink(0, { removed: x.id })]
      return x
    }

    it('refuses a removed member the server re-lists with their old admission', async () => {
      const f = new Fake()
      const real = f.add(person())
      const x = relisted(f, 0)

      const out = await runRotation(f.deps(), GROUP)

      expect(out).toEqual({ status: 'blocked', blocked: [], unadmitted: [x.id], rewrapped: 1 })
      expect(f.cryptoRecipients.flat()).toEqual([real.id])
      expect(f.pinned).toEqual([])
      expect(f.completed).toEqual([])
    })

    it('wraps to a removed member who was invited again after the removal', async () => {
      const f = new Fake()
      const x = relisted(f, 1)

      const out = await runRotation(f.deps(), GROUP)

      expect(out).toEqual({ status: 'completed', rewrapped: 1 })
      expect(f.cryptoRecipients.flat()).toEqual([x.id])
    })

    it('judges a repeat removal against the newest one', async () => {
      const f = new Fake()
      f.ownGeneration = 2
      f.marker = startMarker(2)
      f.members.get(ME)!.generation = 2
      const x = person()
      // Removed at generation 1, invited again at generation 1, removed again at 2.
      f.add(x, 'member', 0, 'auto', admissionOf(x, { generation: 1 }))
      f.links = [removalLink(0, { removed: x.id }), removalLink(1, { removed: x.id })]
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [x.id] })
    })

    it('refuses the creator re-listed after another admin removed them, until invited again', async () => {
      const f = new Fake()
      const { creator } = f.promoted()
      f.links = [removalLink(0, { removed: creator.id })]
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [creator.id] })
      expect(f.cryptoRecipients.flat()).not.toContain(creator.id)
    })

    it('still exempts a creator nobody removed', async () => {
      const f = new Fake()
      const { creator } = f.promoted()
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'completed', rewrapped: 1 })
      expect(f.cryptoRecipients.flat()).toEqual([creator.id])
    })

    it('accepts a record signed by another admin whose served keys match the pin', async () => {
      const f = new Fake()
      const eve = f.add(person(), 'admin')
      const x = person()
      f.add(x, 'member', 0, 'auto', admissionOf(x, { generation: 0 }))
      f.links = [removalLink(0, { remover: eve.id, signer: eve.signing, removed: x.id })]
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [x.id] })
      expect(f.cryptoRecipients.flat()).toEqual([eve.id])
    })

    it('stops when the other admin who signed a removal serves keys that do not match the pin', async () => {
      const f = new Fake()
      const eve = f.add(person(), 'admin')
      f.pins.set(eve.id, pinFor({ ...eve, signing: testSigningKey() }))
      f.links = [removalLink(0, { remover: eve.id, signer: eve.signing })]
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('incomplete')
      expect(JSON.stringify(out)).toContain('do not match your pin')
      expect(f.cryptoRecipients).toEqual([])
    })

    it('stops when the other admin who signed a removal serves a rollback of the pinned keys', async () => {
      const f = new Fake()
      const eve = f.add(person(), 'admin')
      f.pins.set(eve.id, pinFor({ ...eve, signing: testSigningKey() }, undefined, 1))
      f.links = [removalLink(0, { remover: eve.id, signer: eve.signing })]
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('incomplete')
      expect(JSON.stringify(out)).toContain('do not match your pin')
      expect(f.cryptoRecipients).toEqual([])
    })

    const stops: [string, (f: Fake) => void, string][] = [
      ['a generation is missing from the chain', (f) => (f.links = []), 'missing the removal'],
      [
        'a link is blanked',
        (f) => (f.links = [removalLink(0, { unsigned: true })]),
        'without a signed record',
      ],
      [
        'a link is signed by another key',
        (f) => (f.links = [removalLink(0, { signer: testSigningKey() })]),
        'does not verify',
      ],
      [
        'a link has a broken ML-DSA half (#407)',
        (f) => {
          const l = removalLink(0)
          f.links = [{ ...l, startSignature: breakMLDSAHalf(l.startSignature!) }]
        },
        'does not verify',
      ],
      [
        'a link names someone else than the signature covers',
        (f) => (f.links = [removalLink(0, { signedFor: { removed: 'someone-else' } })]),
        'does not verify',
      ],
      [
        'a link is replayed at another generation',
        (f) => (f.links = [removalLink(0, { signedFor: { generation: 2 } })]),
        'does not verify',
      ],
      [
        'a link lists a generation twice',
        (f) => (f.links = [removalLink(0), removalLink(0)]),
        'twice',
      ],
      [
        'the chain cannot be read',
        (f) => (f.keychainError = new Error('boom')),
        "could not read the group's removal history: boom",
      ],
    ]
    for (const [name, arrange, reason] of stops) {
      it(`wraps to no one when ${name}`, async () => {
        const f = new Fake()
        f.add(person())
        arrange(f)
        const out = await runRotation(f.deps(), GROUP)
        expect(out.status).toBe('incomplete')
        expect(JSON.stringify(out)).toContain(reason)
        expect(f.cryptoRecipients).toEqual([])
        expect(f.completed).toEqual([])
      })
    }

    it('reads every page of the chain', async () => {
      const f = new Fake()
      f.ownGeneration = 3
      f.marker = startMarker(3)
      f.members.get(ME)!.generation = 3
      f.keychainPageSize = 1
      f.add(person())
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'completed', rewrapped: 1 })
      expect(f.keychainReads.map(([from]) => from)).toEqual([0, 1, 2])
    })

    it('does not read the chain when nobody needs checking', async () => {
      const f = new Fake()
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'completed', rewrapped: 0 })
      expect(f.keychainReads).toEqual([])
    })
  })

  describe('admissions (#178)', () => {
    it('does not wrap to, or pin, a member nobody admitted, and does not complete', async () => {
      const f = new Fake()
      const real = f.add(person())
      // The server lists an account it made up: no admission record.
      const fake = f.add(person(), 'member', 0, null, null)

      const out = await runRotation(f.deps(), GROUP)

      expect(out).toEqual({
        status: 'blocked',
        blocked: [],
        unadmitted: [fake.id],
        // Not in the removal history, so Re-admit is offered. The fingerprint
        // the admin must confirm is what stops a server-invented account.
        readmittable: [fake.id],
        rewrapped: 1,
      })
      expect(f.cryptoRecipients.flat()).toEqual([real.id])
      expect(f.pinned).toEqual([]) // an unadmitted account is not even pinned
      expect(f.gen(fake)).toBe(0)
      expect(f.completed).toEqual([])
    })

    it('refuses an admission the server forged (signed by a key that is not the inviter)', async () => {
      const f = new Fake()
      const fake = person()
      f.add(fake, 'member', 0, null, admissionOf(fake, { key: testSigningKey() }))
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [fake.id] })
      expect(f.cryptoRecipients).toEqual([])
    })

    it('refuses a member whose served wrapping key is not the one admitted (key substitution)', async () => {
      const f = new Fake()
      const p = person()
      // Admitted with the real key; the server now serves another.
      f.add(p, 'member', 0, null, admissionOf(p))
      f.members.get(p.id)!.person = { ...p, wrapping: fixedWrappingPublicKey(200) }
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [p.id] })
      expect(f.cryptoRecipients).toEqual([])
      expect(f.pinned).toEqual([])
    })

    it("refuses another member's admission relabelled onto an account the server made up", async () => {
      const f = new Fake()
      const real = f.add(person())
      const fake = person()
      const stolen = { ...f.admissions.get(real.id)!, inviteeUserId: fake.id }
      f.add(fake, 'member', 0, null, stolen)
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [fake.id] })
      expect(f.cryptoRecipients.flat()).toEqual([real.id])
    })

    it('exempts the creator, who has no admission, and wraps to members a promoted admin invited', async () => {
      const f = new Fake()
      const { creator, myGrant } = f.promoted()
      const invited = person()
      f.add(invited, 'member', 0, 'auto', admissionOf(invited, { ref: myGrant.sortKey }))
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'completed', rewrapped: 2 })
      expect(new Set(f.cryptoRecipients.flat())).toEqual(new Set([creator.id, invited.id]))
    })

    it('does not exempt anyone else from a missing admission when the caller is not the creator', async () => {
      const f = new Fake()
      const { creator } = f.promoted()
      const fake = f.add(person(), 'member', 0, null, null)
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [fake.id] })
      expect(f.cryptoRecipients.flat()).toEqual([creator.id])
    })

    it('refuses an admission by someone who had lost the admin role by then', async () => {
      const f = new Fake()
      const { creatorKey, myGrant } = f.promoted()
      // The creator demoted the caller on 03-05; an admission dated 03-10 that
      // still cites the old grant cannot be the caller acting as an admin.
      const demoteRef = `GRANT#${ME}#2026-03-05#0000000000000004`
      f.grants.push({
        sortKey: demoteRef,
        subjectUserId: ME,
        grantedRole: 'member',
        grantorUserId: f.anchor.creatorUserId,
        grantorGrantRef: f.anchor.rootGrantSortKey,
        signature: b64(
          compositeSign(
            creatorKey,
            SigningContext.RoleGrant,
            roleGrantPayload(GROUP, ME, 'member', demoteRef, f.anchor.rootGrantSortKey),
          ),
        ),
      })
      const late = person()
      f.add(late, 'member', 0, null, admissionOf(late, { ref: myGrant.sortKey, day: '2026-03-10' }))
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [late.id] })
      expect(f.cryptoRecipients.flat()).not.toContain(late.id)
    })

    it('wraps to a member admitted before the inviter was later demoted', async () => {
      const f = new Fake()
      const { creatorKey, myGrant } = f.promoted()
      const demoteRef = `GRANT#${ME}#2026-03-20#0000000000000005`
      f.grants.push({
        sortKey: demoteRef,
        subjectUserId: ME,
        grantedRole: 'member',
        grantorUserId: f.anchor.creatorUserId,
        grantorGrantRef: f.anchor.rootGrantSortKey,
        signature: b64(
          compositeSign(
            creatorKey,
            SigningContext.RoleGrant,
            roleGrantPayload(GROUP, ME, 'member', demoteRef, f.anchor.rootGrantSortKey),
          ),
        ),
      })
      const early = person()
      f.add(
        early,
        'member',
        0,
        'auto',
        admissionOf(early, { ref: myGrant.sortKey, day: '2026-03-10' }),
      )
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('completed')
      expect(f.cryptoRecipients.flat()).toContain(early.id)
    })

    it.each([
      [
        'the records cannot be read',
        (f: Fake) => (f.listAdmissionsError = new Error('boom')),
        /boom/,
      ],
      [
        'the group anchor differs from the one pinned',
        (f: Fake) => {
          f.anchorPin = {
            creatorUserId: ME,
            creatorSigningPublicKey: b64(testSigningKey().publicKey),
          }
        },
        /anchor changed/,
      ],
      [
        'the root grant is not served',
        (f: Fake) => {
          f.grants = []
        },
        /root grant/,
      ],
    ])('stops without wrapping to anyone when %s', async (_name, break_, reason) => {
      const f = new Fake()
      f.add(person())
      break_(f)
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('incomplete')
      expect(JSON.stringify(out)).toMatch(reason)
      expect(f.cryptoRecipients).toEqual([])
      expect(f.rewrapBatches).toEqual([])
      expect(f.completed).toEqual([])
    })

    it('reads the admissions only when a recipient needs checking', async () => {
      const f = new Fake()
      f.marker = undefined
      f.add(person(), 'member', 1) // already current: nobody is behind
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'none' })
      expect(f.admissionReads).toBe(0)
    })

    it('reads the admissions once per pass, not once per batch or member', async () => {
      const f = new Fake()
      for (let i = 0; i < 60; i++) f.add(person())
      await runRotation(f.deps(), GROUP)
      expect(f.admissionReads).toBe(1)
    })
  })

  describe('a member who rotated since their admission (#62)', () => {
    /** `p` after rotating: new keys at the same id, the chain served, an epoch-1 projection. */
    function rotated(f: Fake, p: Person, o: { day?: string; chainTo?: SigningKey } = {}): Person {
      const next: Person = {
        id: p.id,
        signing: testSigningKey(),
        wrapping: fixedWrappingPublicKey(201),
      }
      const kc = makeKeyChange({
        userId: p.id,
        from: p.signing,
        to: o.chainTo ?? next.signing,
        epoch: 1,
        day: o.day ?? '2026-10-20',
        oldWrapping: p.wrapping,
        newWrapping: next.wrapping,
      })
      f.members.get(p.id)!.person = next
      f.details.set(p.id, [kc.change])
      f.epochs.set(p.id, { key: 1 })
      f.superseded.set(p.id, p.signing.publicKey)
      return next
    }

    it('counts the old admission through the verified chain, then stops at the pin until approved', async () => {
      const f = new Fake()
      const p = f.add(person())
      rotated(f, p)
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', blocked: [p.id] })
      expect(out).not.toHaveProperty('unadmitted')
      expect(out).not.toHaveProperty('readmittable')
      expect(f.cryptoRecipients).toEqual([])
      expect(f.detailReads).toEqual([p.id])
    })

    it('wraps to the new keys once the pin is approved', async () => {
      const f = new Fake()
      const p = f.add(person())
      const next = rotated(f, p)
      // An approved pin covers the whole served set: the new key and the one it replaced.
      const keys = [next.signing.publicKey, p.signing.publicKey]
      const payload = pinPayload(
        ME,
        p.id,
        me.publicKey,
        next.wrapping,
        keySetDigest(keys),
        1,
        '2026-10-21',
      )
      f.pins.set(p.id, {
        ...pinFor(next, undefined, 1),
        signingKeySetDigest: pinDigestB64(keys.map(b64)),
        signature: b64(compositeSign(me, SigningContext.Pin, payload)),
      })
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'completed', rewrapped: 1 })
      expect(f.cryptoRecipients.flat()).toEqual([p.id])
    })

    it('reads a member whose keys did not change without fetching a chain', async () => {
      const f = new Fake()
      f.add(person())
      await runRotation(f.deps(), GROUP)
      expect(f.detailReads).toEqual([])
    })

    it('does not count it when the served chain is empty (key substitution)', async () => {
      const f = new Fake()
      const p = f.add(person())
      rotated(f, p)
      f.details.set(p.id, [])
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [p.id] })
      expect(f.cryptoRecipients).toEqual([])
    })

    it('does not count it when the chain ends at a key the server does not serve', async () => {
      const f = new Fake()
      const p = f.add(person())
      rotated(f, p, { chainTo: testSigningKey() })
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [p.id] })
    })

    it('does not count it when the admission is dated after the rotation', async () => {
      const f = new Fake()
      const p = f.add(person())
      rotated(f, p, { day: '2026-03-05' })
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [p.id] })
    })

    it('stops with the reason when the chain cannot be read, instead of offering Re-admit', async () => {
      const f = new Fake()
      const p = f.add(person())
      rotated(f, p)
      f.detailError = new Error('boom')
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'incomplete', reason: expect.stringMatching(/boom/) })
      expect(f.cryptoRecipients).toEqual([])
    })
  })

  describe("the caller's key history", () => {
    it('stops with the reason when it could not be loaded, before any grant is read', async () => {
      const f = new Fake()
      f.add(person())
      let grantReads = 0
      const base = f.deps()
      const deps: RotationDeps = {
        ...base,
        ownKeyHistoryFailure: async () => 'offline',
        listGrants: async (...args) => {
          grantReads++
          return base.listGrants(...args)
        },
      }
      const out = await runRotation(deps, GROUP)
      expect(out).toMatchObject({ status: 'incomplete' })
      expect(out.status === 'incomplete' && out.reason).toBe(
        'could not load your key history: offline; try again',
      )
      expect(grantReads).toBe(0)
      expect(f.completed).toEqual([])
    })

    it('carries on when it loaded', async () => {
      const f = new Fake()
      f.add(person())
      const out = await runRotation({ ...f.deps(), ownKeyHistoryFailure: async () => null }, GROUP)
      expect(out.status).toBe('completed')
    })
  })

  describe('key reads', () => {
    it('reads each batch of recipients in one call, not one per member', async () => {
      const f = new Fake()
      const people = Array.from({ length: 30 }, () => f.add(person()))
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('completed')
      // 30 behind members at 25 per rewrap batch: two key reads, not thirty.
      // The single-id read between them is the grant chain's one look at the
      // creator's keys (#178), made once for the pass, not once per member.
      expect(f.userReads.map((ids) => ids.length)).toEqual([25, 1, 5])
      expect(f.userReads[1]).toEqual([ME])
      expect(new Set(f.userReads.flat())).toEqual(new Set([ME, ...people.map((p) => p.id)]))
    })
  })

  describe('exclude', () => {
    it('never wraps to an excluded user the server still lists, and does not complete', async () => {
      const f = new Fake()
      const ok = f.add(person())
      const removed = f.add(person()) // valid pin: only the exclude set stops this one
      const out = await runRotation(f.deps(), GROUP, { exclude: new Set([removed.id]) })
      expect(f.cryptoRecipients.flat()).toEqual([ok.id])
      expect(f.gen(removed)).toBe(0)
      expect(f.completed).toEqual([])
      expect(out.status).toBe('incomplete') // the server insists they are behind: fails safe
    })

    it('completes normally when the server honestly no longer lists them', async () => {
      const f = new Fake()
      f.add(person())
      const out = await runRotation(f.deps(), GROUP, { exclude: new Set(['gone-user']) })
      expect(out).toEqual({ status: 'completed', rewrapped: 1 })
    })

    it('keeps excluding across a restart', async () => {
      const f = new Fake()
      const removed = f.add(person())
      f.add(person())
      f.onRewrap[0] = () => {
        f.marker = startMarker(2)
        f.ownGeneration = 2
        f.members.get(ME)!.generation = 2
      }
      await runRotation(f.deps(), GROUP, { exclude: new Set([removed.id]) })
      expect(f.cryptoRecipients.flat()).not.toContain(removed.id)
    })
  })

  describe('signed start record (#178)', () => {
    // An admin other than the caller started the rotation; the caller resumes it.
    function resumedBy(f: Fake, removed: Person, o: Parameters<typeof startMarker>[1] = {}) {
      const starter = f.add(person(), 'admin', 1)
      f.marker = startMarker(1, {
        startedBy: starter.id,
        signer: starter.signing,
        removed: removed.id,
        ...o,
      })
      return starter
    }

    it('excludes the member the starter named, with no help from the caller', async () => {
      const f = new Fake()
      const ok = f.add(person())
      const removed = f.add(person()) // listed by the server, valid pin
      resumedBy(f, removed)
      const out = await runRotation(f.deps(), GROUP)
      expect(f.cryptoRecipients.flat()).toEqual([ok.id])
      expect(f.gen(removed)).toBe(0)
      expect(f.completed).toEqual([])
      expect(out.status).toBe('incomplete') // the server insists they are behind: fails safe
    })

    it('accepts a record the caller signed themselves', async () => {
      const f = new Fake()
      const removed = f.add(person())
      f.marker = startMarker(1, { removed: removed.id })
      await runRotation(f.deps(), GROUP)
      expect(f.cryptoRecipients).toEqual([])
      expect(f.gen(removed)).toBe(0)
    })

    it('stops, wrapping to no one, when the marker has no signed record', async () => {
      const f = new Fake()
      f.add(person())
      f.marker = startMarker(1, { unsigned: true })
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('incomplete')
      expect(JSON.stringify(out)).toContain('signed record')
      expect(f.cryptoRecipients).toEqual([])
      expect(f.completed).toEqual([])
    })

    it.each([
      ['another signer', (f: Fake, r: Person) => resumedBy(f, r, { signer: testSigningKey() })],
      [
        'the starter with a broken ML-DSA half (#407)',
        (f: Fake, r: Person) => {
          resumedBy(f, r)
          f.marker = { ...f.marker!, startSignature: breakMLDSAHalf(f.marker!.startSignature!) }
        },
      ],
      ['another subject', (f: Fake, r: Person) => resumedBy(f, r, { signedFor: { removed: 'x' } })],
      [
        'another generation',
        (f: Fake, r: Person) => resumedBy(f, r, { signedFor: { generation: 2 } }),
      ],
    ])('stops when the signature is by %s', async (_name, build) => {
      const f = new Fake()
      f.add(person())
      build(f, f.add(person()))
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('incomplete')
      expect(JSON.stringify(out)).toContain('does not verify')
      expect(f.cryptoRecipients).toEqual([])
    })

    it("stops when the starter's served keys disagree with the caller's pin", async () => {
      const f = new Fake()
      const removed = f.add(person())
      const starter = resumedBy(f, removed)
      // The server now serves different keys for the starter than the pin records.
      f.pins.set(starter.id, pinFor({ ...starter, signing: testSigningKey() }))
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('incomplete')
      expect(JSON.stringify(out)).toContain('do not match your pin')
      expect(f.cryptoRecipients).toEqual([])
    })

    it("says why when the starter's keys cannot be fetched", async () => {
      const f = new Fake()
      const removed = f.add(person())
      const starter = resumedBy(f, removed)
      const deps = f.deps()
      const out = await runRotation(
        {
          ...deps,
          getUsers: async (ids, onError) => {
            if (ids.includes(starter.id)) {
              onError?.(new ApiError(401, 'not authenticated'))
              return new Map()
            }
            return deps.getUsers(ids, onError)
          },
        },
        GROUP,
      )
      expect(out.status).toBe('incomplete')
      expect(JSON.stringify(out)).toContain('not authenticated')
      expect(f.cryptoRecipients).toEqual([])
    })

    it('keeps excluding the named member after a restart on a newer marker', async () => {
      const f = new Fake()
      const removed = f.add(person())
      f.add(person())
      resumedBy(f, removed)
      f.onRewrap[0] = () => {
        // Another removal supersedes the marker mid-run, naming someone else.
        f.marker = startMarker(2)
        f.ownGeneration = 2
        f.members.get(ME)!.generation = 2
      }
      await runRotation(f.deps(), GROUP)
      expect(f.cryptoRecipients.flat()).not.toContain(removed.id)
    })
  })

  describe('a rotation a member started by leaving (#178)', () => {
    // ME holds generation 1; a member who has since LEFT started the rotation
    // to 2 and signed only that they are the member removed. No key exists yet.
    function leftBehind(f: Fake, trust: 'admission' | 'pin' | 'none' = 'admission') {
      const leaver = person()
      f.outsiders.set(leaver.id, leaver)
      // What makes the leaver's key worth signing a removal for: the inviter's
      // admission (kept by the leave for exactly this), or the caller's pin.
      if (trust === 'admission') f.admissions.set(leaver.id, admissionOf(leaver))
      if (trust === 'pin') f.pins.set(leaver.id, pinFor(leaver))
      f.ownGeneration = 1
      f.members.get(ME)!.generation = 1
      f.marker = startMarker(2, {
        startedBy: leaver.id,
        signer: leaver.signing,
        removed: leaver.id,
      })
      f.links = [removalLink(0)]
      return leaver
    }

    // PR #209 round 3: the takeover is the first path where the client turns a
    // marker into ITS OWN new signature, so a leaver's key the server merely
    // served (first sight) is not enough.
    describe("trusting the leaver's key before signing their removal", () => {
      it("takes nothing over when the leaver's signature has a broken ML-DSA half (#407)", async () => {
        const control = new Fake()
        leftBehind(control, 'admission')
        await runRotation(control.deps(), GROUP)
        expect(control.mints).toBe(1)

        const f = new Fake()
        leftBehind(f, 'admission')
        f.marker = { ...f.marker!, startSignature: breakMLDSAHalf(f.marker!.startSignature!) }
        expect((await runRotation(f.deps(), GROUP)).status).toBe('incomplete')
        expect(f.mints).toBe(0)
        expect(f.takeOvers).toEqual([])
      })

      it('takes over for a leaver who has since rotated: the chain carries their admission to the served keys', async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'admission')
        const next: Person = {
          id: leaver.id,
          signing: testSigningKey(),
          wrapping: fixedWrappingPublicKey(202),
        }
        f.outsiders.set(leaver.id, next)
        f.superseded.set(leaver.id, leaver.signing.publicKey)
        f.details.set(leaver.id, [
          makeKeyChange({
            userId: leaver.id,
            from: leaver.signing,
            to: next.signing,
            epoch: 1,
            day: '2026-10-20',
            oldWrapping: leaver.wrapping,
            newWrapping: next.wrapping,
          }).change,
        ])
        await runRotation(f.deps(), GROUP)
        expect(f.detailReads).toEqual([leaver.id])
        expect(f.mints).toBe(1)
      })

      it('takes over for a leaver who rotated and THEN left: the start is signed by the live key', async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'admission')
        const next: Person = {
          id: leaver.id,
          signing: testSigningKey(),
          wrapping: fixedWrappingPublicKey(202),
        }
        f.outsiders.set(leaver.id, next)
        f.superseded.set(leaver.id, leaver.signing.publicKey)
        f.details.set(leaver.id, [
          makeKeyChange({
            userId: leaver.id,
            from: leaver.signing,
            to: next.signing,
            epoch: 1,
            day: '2026-10-20',
            oldWrapping: leaver.wrapping,
            newWrapping: next.wrapping,
          }).change,
        ])
        f.marker = startMarker(2, {
          startedBy: leaver.id,
          signer: next.signing,
          removed: leaver.id,
        })
        await runRotation(f.deps(), GROUP)
        expect(f.mints).toBe(1)
      })

      it('takes over for a leaver who rotated twice and signs with the newest key', async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'admission')
        const mid: Person = {
          id: leaver.id,
          signing: testSigningKey(),
          wrapping: fixedWrappingPublicKey(202),
        }
        const next: Person = {
          id: leaver.id,
          signing: testSigningKey(),
          wrapping: fixedWrappingPublicKey(203),
        }
        f.outsiders.set(leaver.id, next)
        f.superseded.set(leaver.id, leaver.signing.publicKey)
        f.details.set(leaver.id, [
          makeKeyChange({
            userId: leaver.id,
            from: leaver.signing,
            to: mid.signing,
            epoch: 1,
            day: '2026-10-20',
            oldWrapping: leaver.wrapping,
            newWrapping: mid.wrapping,
          }).change,
          makeKeyChange({
            userId: leaver.id,
            from: mid.signing,
            to: next.signing,
            epoch: 2,
            day: '2026-10-22',
            oldWrapping: mid.wrapping,
            newWrapping: next.wrapping,
          }).change,
        ])
        f.marker = startMarker(2, {
          startedBy: leaver.id,
          signer: next.signing,
          removed: leaver.id,
        })
        await runRotation(f.deps(), GROUP)
        expect(f.mints).toBe(1)
      })

      it('takes nothing over for a rotated leaver whose start is signed by an unrelated key', async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'admission')
        const next: Person = {
          id: leaver.id,
          signing: testSigningKey(),
          wrapping: fixedWrappingPublicKey(202),
        }
        f.outsiders.set(leaver.id, next)
        f.superseded.set(leaver.id, leaver.signing.publicKey)
        f.details.set(leaver.id, [
          makeKeyChange({
            userId: leaver.id,
            from: leaver.signing,
            to: next.signing,
            epoch: 1,
            day: '2026-10-20',
            oldWrapping: leaver.wrapping,
            newWrapping: next.wrapping,
          }).change,
        ])
        f.marker = startMarker(2, {
          startedBy: leaver.id,
          signer: testSigningKey(),
          removed: leaver.id,
        })
        expect((await runRotation(f.deps(), GROUP)).status).toBe('incomplete')
        expect(f.mints).toBe(0)
      })

      it("stops with the reason when a rotated leaver's chain cannot be read", async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'admission')
        f.outsiders.set(leaver.id, { ...leaver, wrapping: fixedWrappingPublicKey(202) })
        f.detailError = new Error('boom')
        const out = await runRotation(f.deps(), GROUP)
        expect(out).toMatchObject({ status: 'incomplete', reason: expect.stringMatching(/boom/) })
        expect(f.mints).toBe(0)
      })

      it('takes nothing over for a rotated leaver whose chain is not served', async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'admission')
        const next: Person = {
          id: leaver.id,
          signing: testSigningKey(),
          wrapping: fixedWrappingPublicKey(202),
        }
        f.outsiders.set(leaver.id, next)
        f.superseded.set(leaver.id, leaver.signing.publicKey)
        expect((await runRotation(f.deps(), GROUP)).status).toBe('incomplete')
        expect(f.mints).toBe(0)
      })

      it('takes nothing over for a forged leave: an unpinned member, a key the server made up', async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'none')
        const forged = { ...leaver, signing: testSigningKey() }
        f.outsiders.set(leaver.id, forged)
        f.marker = startMarker(2, {
          startedBy: leaver.id,
          signer: forged.signing,
          removed: leaver.id,
        })
        const out = await runRotation(f.deps(), GROUP)
        expect(out).toMatchObject({
          status: 'incomplete',
          reason: expect.stringMatching(/pin|admi/),
        })
        expect(f.mints).toBe(0)
        expect(f.takeOvers).toEqual([])
      })

      it('takes nothing over for a genuine-looking leave by someone nobody admitted or pinned', async () => {
        const f = new Fake()
        leftBehind(f, 'none')
        const out = await runRotation(f.deps(), GROUP)
        expect(out.status).toBe('incomplete')
        expect(f.mints).toBe(0)
        expect(f.takeOvers).toEqual([])
      })

      it('takes nothing over when the admission is for other keys than the ones served now', async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'none')
        const forged = { ...leaver, signing: testSigningKey() }
        f.outsiders.set(leaver.id, forged)
        f.admissions.set(leaver.id, admissionOf(leaver)) // admits the REAL key
        f.marker = startMarker(2, {
          startedBy: leaver.id,
          signer: forged.signing,
          removed: leaver.id,
        })
        expect((await runRotation(f.deps(), GROUP)).status).toBe('incomplete')
        expect(f.mints).toBe(0)
      })

      it("takes nothing over when a fabricated 'superseded' key signed it and the real key keeps the admission valid", async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'admission') // admits the leaver's REAL key
        const fabricated = testSigningKey()
        f.fabricatedSuperseded.set(leaver.id, fabricated)
        f.marker = startMarker(2, {
          startedBy: leaver.id,
          signer: fabricated,
          removed: leaver.id,
        })
        const out = await runRotation(f.deps(), GROUP)
        expect(out).toMatchObject({
          status: 'incomplete',
          reason: expect.stringMatching(/key their admission names/),
        })
        expect(f.mints).toBe(0)
      })

      it("takes nothing over when a fabricated 'superseded' key signed it for the creator", async () => {
        const f = new Fake()
        const { creator } = f.promoted()
        const fabricated = testSigningKey()
        f.members.delete(creator.id)
        f.pins.delete(creator.id)
        f.outsiders.set(creator.id, creator)
        f.fabricatedSuperseded.set(creator.id, fabricated)
        f.marker = startMarker(2, {
          startedBy: creator.id,
          signer: fabricated,
          removed: creator.id,
        })
        f.links = [removalLink(0)]
        const out = await runRotation(f.deps(), GROUP)
        expect(out).toMatchObject({
          status: 'incomplete',
          reason: expect.stringMatching(/anchor names/),
        })
        expect(f.mints).toBe(0)
      })

      it('takes nothing over for a creator the removal history already lists as removed', async () => {
        const f = new Fake()
        const { creator, creatorKey } = f.promoted()
        f.members.delete(creator.id)
        f.pins.delete(creator.id)
        f.outsiders.set(creator.id, creator)
        f.marker = startMarker(2, {
          startedBy: creator.id,
          signer: creatorKey,
          removed: creator.id,
        })
        f.links = [removalLink(0, { removed: creator.id })] // removed earlier, at generation 1
        expect((await runRotation(f.deps(), GROUP)).status).toBe('incomplete')
        expect(f.mints).toBe(0)
      })

      describe('the wrap record (#280)', () => {
        const signed = () =>
          vi.fn((_req: unknown) => Promise.resolve({ wrapSignature: 'ws', wrapDay: '2026-10-27' }))
        function withSigner(f: Fake, sign: ReturnType<typeof signed>) {
          const base = f.deps()
          return {
            ...base,
            signWrapRecord: sign,
            getUserDetail: (id: string) =>
              id === ME ? Promise.resolve({ keyEpoch: 5 } as UserDetail) : base.getUserDetail!(id),
          }
        }

        it("signs the admin's own entry at the generation the takeover mints, to their own epoch", async () => {
          const f = new Fake()
          leftBehind(f, 'admission')
          const sign = signed()
          expect((await runRotation(withSigner(f, sign), GROUP)).status).toBe('completed')
          expect(sign).toHaveBeenCalledWith({
            userId: ME,
            groupId: GROUP,
            memberUserId: ME,
            generation: 2,
            keyEpoch: 5,
            reason: 'self',
          })
          expect(f.takeOvers[0]!.request).toMatchObject({
            wrapSignature: 'ws',
            wrapDay: '2026-10-27',
          })
        })

        it('sends the takeover again without the record when the server refuses it', async () => {
          const f = new Fake()
          leftBehind(f, 'admission')
          f.takeOverFailures.push(new ApiError(400, 'does not verify', 'bad_signature'))
          const out = await runRotation(withSigner(f, signed()), GROUP)
          expect(out.status).toBe('completed')
          expect(f.takeOvers).toHaveLength(1)
          expect(f.takeOvers[0]!.request).not.toHaveProperty('wrapSignature')
          expect(f.takeOvers[0]!.request).not.toHaveProperty('wrapDay')
        })
      })

      // PR #209 round 4: a member removed once and re-invited AFTER the removal
      // is admitted again (isAdmitted), so their leave must be takeable.
      it('takes over the leave of a member who was removed once and re-invited after the removal', async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'none')
        f.links = [removalLink(0, { removed: leaver.id })] // removed, removedAt = 1
        f.admissions.set(leaver.id, admissionOf(leaver, { generation: 1 }))
        const out = await runRotation(f.deps(), GROUP)
        expect(out.status).toBe('completed')
        expect(f.takeOvers).toHaveLength(1)
      })

      it('takes nothing over for a removed member whose only admission is from before the removal', async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'none')
        f.links = [removalLink(0, { removed: leaver.id })] // removed, removedAt = 1
        f.admissions.set(leaver.id, admissionOf(leaver, { generation: 0 }))
        const out = await runRotation(f.deps(), GROUP)
        expect(out.status).toBe('incomplete')
        expect(f.mints).toBe(0)
        expect(f.takeOvers).toEqual([])
      })

      it('takes over the leave of a creator who was removed once and re-invited after the removal', async () => {
        const f = new Fake()
        const { creator, creatorKey, myGrant } = f.promoted()
        f.members.delete(creator.id)
        f.pins.delete(creator.id)
        f.outsiders.set(creator.id, creator)
        f.admissions.set(creator.id, admissionOf(creator, { generation: 1, ref: myGrant.sortKey }))
        f.marker = startMarker(2, {
          startedBy: creator.id,
          signer: creatorKey,
          removed: creator.id,
        })
        f.links = [removalLink(0, { removed: creator.id })]
        const out = await runRotation(f.deps(), GROUP)
        expect(out.status).toBe('completed')
        expect(f.takeOvers).toHaveLength(1)
      })

      it('takes nothing over when the server fabricates the key AND an admission for it, not signed by the inviter', async () => {
        const f = new Fake()
        const leaver = leftBehind(f, 'none')
        const forged = { ...leaver, signing: testSigningKey() }
        f.outsiders.set(leaver.id, forged)
        // The record names the forged key, signed by a key that is nobody's
        // inviter: only the admission's own verification can refuse it.
        f.admissions.set(leaver.id, admissionOf(forged, { key: testSigningKey() }))
        f.marker = startMarker(2, {
          startedBy: leaver.id,
          signer: forged.signing,
          removed: leaver.id,
        })
        const out = await runRotation(f.deps(), GROUP)
        expect(out).toMatchObject({
          status: 'incomplete',
          reason: expect.stringMatching(/no admission signed/),
        })
        expect(f.mints).toBe(0)
      })

      it('takes over on a pin alone, with no admission to check', async () => {
        const f = new Fake()
        leftBehind(f, 'pin')
        const out = await runRotation(f.deps(), GROUP)
        expect(out.status).toBe('completed')
        expect(f.takeOvers).toHaveLength(1)
        expect(f.admissionReads).toBe(0) // the pin settled it
      })

      it('takes nothing over when the admissions or the removal history cannot be read', async () => {
        const f = new Fake()
        leftBehind(f, 'admission')
        f.listAdmissionsError = new Error('boom')
        expect((await runRotation(f.deps(), GROUP)).status).toBe('incomplete')
        expect(f.mints).toBe(0)
      })

      it("accepts the group creator's own key as the anchor says, and no other", async () => {
        const ok = new Fake()
        const { creator, creatorKey } = ok.promoted()
        for (const f of [ok]) {
          f.members.delete(creator.id)
          f.pins.delete(creator.id)
          f.outsiders.set(creator.id, creator)
          f.marker = startMarker(2, {
            startedBy: creator.id,
            signer: creatorKey,
            removed: creator.id,
          })
          f.links = [removalLink(0)]
        }
        expect((await runRotation(ok.deps(), GROUP)).status).toBe('completed')
        expect(ok.takeOvers).toHaveLength(1)

        const forged = new Fake()
        const c2 = forged.promoted()
        const fakeKey = testSigningKey()
        forged.members.delete(c2.creator.id)
        forged.pins.delete(c2.creator.id)
        forged.outsiders.set(c2.creator.id, { ...c2.creator, signing: fakeKey })
        forged.marker = startMarker(2, {
          startedBy: c2.creator.id,
          signer: fakeKey,
          removed: c2.creator.id,
        })
        forged.links = [removalLink(0)]
        expect((await runRotation(forged.deps(), GROUP)).status).toBe('incomplete')
        expect(forged.mints).toBe(0)
      })
    })

    it('tries the takeover once more after a lost race that left the marker unclaimed', async () => {
      const f = new Fake()
      leftBehind(f)
      f.takeOverFailures = [new ApiError(409, 'busy', 'conflict_retry')]
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('completed')
      expect(f.takeOvers).toHaveLength(1)
    })

    it('says to run again, not that another admin must resume, when the retry is busy too', async () => {
      const f = new Fake()
      leftBehind(f)
      f.takeOverFailures = [
        new ApiError(409, 'busy', 'conflict_retry'),
        new ApiError(409, 'busy', 'conflict_retry'),
      ]
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'incomplete', reason: expect.stringMatching(/again/) })
      expect(f.takeOvers).toEqual([])
    })

    it('mints the key itself, naming the leaver, then re-wraps everyone and finishes', async () => {
      const f = new Fake()
      const leaver = leftBehind(f)
      const bob = f.add(person(), 'member', 1)
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'completed', rewrapped: 1 })
      expect(f.takeOvers).toHaveLength(1)
      const { request, subject } = f.takeOvers[0]!
      expect(subject).toBe(leaver.id)
      expect(request.generation).toBe(2)
      // Signed by the admin, naming the same leaver as removed.
      // ML-DSA signing is hedged, so check the signature rather than its bytes.
      expect(
        compositeVerify(
          me.publicKey,
          SigningContext.RotationStart,
          rotationStartPayload(GROUP, ME, leaver.id, 2),
          base64ToBytes(request.startSignature),
        ),
      ).toBe(true)
      expect(f.gen(bob)).toBe(2)
      expect(f.completed).toEqual([2])
    })

    it('never wraps to the leaver, who is no longer listed but could be re-listed', async () => {
      const f = new Fake()
      const leaver = leftBehind(f)
      // A server re-lists the leaver with their old admission.
      f.members.set(leaver.id, { person: leaver, role: 'member', generation: 0 })
      f.admissions.set(leaver.id, admissionOf(leaver))
      const out = await runRotation(f.deps(), GROUP)
      expect(f.cryptoRecipients.flat()).not.toContain(leaver.id)
      expect(out.status).toBe('incomplete') // the rotation cannot finish while they are "behind"
    })

    it('does not trust a marker whose start record does not verify', async () => {
      const f = new Fake()
      const leaver = leftBehind(f)
      // Signed by someone other than the leaver it names as starter.
      f.marker = startMarker(2, {
        startedBy: leaver.id,
        signer: testSigningKey(),
        removed: leaver.id,
      })
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('incomplete')
      expect(f.mints).toBe(0)
      expect(f.takeOvers).toEqual([])
    })

    it("does not take over an admin's rotation", async () => {
      const f = new Fake()
      leftBehind(f)
      // An admin's removal (startedBy is not the removed member).
      f.marker = startMarker(2, { startedBy: ME, removed: REMOVED })
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('cannot-resume')
      expect(f.mints).toBe(0)
      expect(f.takeOvers).toEqual([])
    })

    it('stands back when another admin took it over first', async () => {
      const f = new Fake()
      const leaver = leftBehind(f)
      f.beforeTakeOver = () => {
        // The other admin wins the race: the marker is theirs now, at generation 2.
        f.marker = startMarker(2, { startedBy: 'other-admin', removed: leaver.id })
      }
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('cannot-resume')
      expect(f.takeOvers).toEqual([])
    })

    it('stops on any other takeover failure', async () => {
      const f = new Fake()
      leftBehind(f)
      f.takeOverError = new ApiError(500, 'boom', 'internal')
      expect((await runRotation(f.deps(), GROUP)).status).toBe('incomplete')
      expect(f.takeOvers).toEqual([])
    })

    it('does not take over when this admin is not at the leaver’s generation', async () => {
      const f = new Fake()
      leftBehind(f)
      f.ownGeneration = 0
      f.members.get(ME)!.generation = 0
      expect((await runRotation(f.deps(), GROUP)).status).toBe('cannot-resume')
      expect(f.mints).toBe(0)
      expect(f.takeOvers).toEqual([])
    })

    it('tries once, not forever, if the marker is still the leaver’s after a takeover', async () => {
      const f = new Fake()
      leftBehind(f)
      f.ignoreTakeOver = true
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('cannot-resume')
      expect(f.mints).toBe(1)
    })
  })

  describe('describeRotation', () => {
    const label = (id: string) => `<${id}>`
    it('says nothing when there was nothing to do', () => {
      expect(describeRotation({ status: 'none' }, label)).toBeNull()
    })
    it('reports a finished rotation, with and without a count', () => {
      expect(describeRotation({ status: 'completed', rewrapped: 3 }, label)).toEqual({
        kind: 'info',
        text: 'Key rotation finished: 3 members moved to the new group key.',
      })
      expect(describeRotation({ status: 'completed', rewrapped: 0 }, label)?.text).toBe(
        'Key rotation finished.',
      )
    })
    it('reports a catch-up, singular and plural', () => {
      expect(describeRotation({ status: 'caught-up', rewrapped: 1 }, label)?.text).toMatch(
        /^1 member who had fallen behind was moved/,
      )
      expect(describeRotation({ status: 'caught-up', rewrapped: 2 }, label)?.text).toMatch(
        /^2 members who had fallen behind were moved/,
      )
    })
    it('names the people a pin check blocked, as an error', () => {
      const note = describeRotation({ status: 'blocked', blocked: ['x', 'y'], rewrapped: 1 }, label)
      expect(note?.kind).toBe('error')
      expect(note?.text).toContain('<x>, <y>')
      expect(note?.text).toContain('NOT given the new group key')
      expect(note?.text).not.toContain('invitation')
    })

    it('tells the admin a changed member can be accepted, apart from a plain pin failure', () => {
      const one = describeRotation(
        { status: 'blocked', blocked: ['x'], changed: ['x'], rewrapped: 0 },
        label,
      )
      expect(one?.kind).toBe('error')
      expect(one?.text).toContain('<x> has new keys')
      expect(one?.text).toContain('Accept key change')
      expect(one?.text).not.toContain("<x> don't match")
      expect(one?.text).toContain('NOT given the new group key')

      const mixed = describeRotation(
        { status: 'blocked', blocked: ['y', 'a', 'b'], changed: ['a', 'b'], rewrapped: 0 },
        label,
      )
      expect(mixed?.text).toContain("<y> don't match")
      expect(mixed?.text).toContain('<a>, <b> have new keys')
      expect(mixed?.text).not.toContain('<y>, <a>')
    })

    it('names members no invitation backs, and says so apart from a pin mismatch', () => {
      const only = describeRotation(
        { status: 'blocked', blocked: [], unadmitted: ['x'], rewrapped: 0 },
        label,
      )
      expect(only?.kind).toBe('error')
      expect(only?.text).toContain('<x> is listed as a member')
      expect(only?.text).toContain('backs them')
      expect(only?.text).toContain('invitation')
      // Nothing says Re-admit unless the removal history cleared the member.
      expect(only?.text).not.toContain('Re-admit')
      expect(only?.text).toContain('can only come back through a fresh invitation')
      expect(only?.text).not.toContain("don't match")
      expect(only?.text).toContain('NOT given the new group key')

      const both = describeRotation(
        { status: 'blocked', blocked: ['y'], unadmitted: ['a', 'b'], rewrapped: 0 },
        label,
      )
      expect(both?.text).toContain("<y> don't match")
      expect(both?.text).toContain('<a>, <b> are listed as members')
      expect(both?.text).toContain('backs them')
      expect(both?.text).not.toContain('backs it')
    })
    it('reports an incomplete run as an error with its reason, and cannot-resume as info', () => {
      const inc = describeRotation({ status: 'incomplete', reason: 'offline', rewrapped: 0 }, label)
      expect(inc).toMatchObject({ kind: 'error' })
      expect(inc?.text).toContain('offline')
      expect(describeRotation({ status: 'cannot-resume', reason: 'r' }, label)?.kind).toBe('info')
    })
  })

  describe('who may run it', () => {
    it('does nothing for a non-admin', async () => {
      const f = new Fake()
      f.add(person())
      f.role = 'member'
      expect(await runRotation(f.deps(), GROUP)).toEqual({ status: 'none' })
      expect(f.rewrapBatches).toEqual([])
    })

    it('does nothing for a public group', async () => {
      const f = new Fake()
      f.add(person())
      f.visibility = 'public'
      expect(await runRotation(f.deps(), GROUP)).toEqual({ status: 'none' })
    })

    it('says cannot-resume, and writes nothing, when the caller is behind the rotation', async () => {
      const f = new Fake()
      f.add(person())
      f.ownGeneration = 0
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('cannot-resume')
      expect(f.rewrapBatches).toEqual([])
      expect(f.completed).toEqual([])
    })
  })

  describe('catch-up with no rotation running', () => {
    it("brings a behind member up to the caller's generation without completing anything", async () => {
      const f = new Fake()
      f.marker = undefined
      const late = f.add(person())
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'caught-up', rewrapped: 1 })
      expect(f.gen(late)).toBe(1)
      expect(f.completed).toEqual([])
    })

    it('does nothing when nobody is behind', async () => {
      const f = new Fake()
      f.marker = undefined
      f.add(person(), 'member', 1)
      expect(await runRotation(f.deps(), GROUP)).toEqual({ status: 'none' })
      expect(f.rewrapBatches).toEqual([])
    })
  })
})

// Re-admitting a member (#178 part 5b). The fake server accepts a re-admission
// only if its signature covers the keys it serves for the member, as the real
// one does, and stores it as the member's admission, so a rotation run after
// it proves the new record actually verifies.
describe('re-admitting a member', () => {
  const TODAY = '2026-03-20'
  const now = () => Date.parse(`${TODAY}T10:00:00Z`)
  const INVITE = 'b0000000-0000-4000-8000-0000000000aa'

  interface Calls {
    signed: Parameters<ReadmitDeps['signReadmission']>[0][]
    posted: { userId: string; body: Parameters<ReadmitDeps['readmitMember']>[2] }[]
    order: string[]
  }

  function readmitDeps(
    f: Fake,
    o: {
      role?: GroupDetail['role']
      grantRef?: string
      postError?: Error
      signError?: Error
    } = {},
  ): { deps: ReadmitDeps; calls: Calls } {
    const calls: Calls = { signed: [], posted: [], order: [] }
    const base = f.deps()
    const deps: ReadmitDeps = {
      ...base,
      getGroup: async (g) => ({
        ...(await base.getGroup(g)),
        role: o.role ?? 'admin',
        myGrantSortKey: o.grantRef ?? ROOT_REF,
      }),
      pinKeys: async (...args) => {
        calls.order.push('pin')
        await base.pinKeys(...args)
      },
      signReadmission: async (req) => {
        calls.order.push('sign')
        calls.signed.push(req)
        if (o.signError) throw o.signError
        const payload = admissionPayload(
          req.groupId,
          req.userId,
          req.subjectUserId,
          base64ToBytes(req.subjectSigningPublicKey),
          base64ToBytes(req.subjectWrappingPublicKey),
          req.inviteId,
          req.inviterGrantRef,
          req.day,
          req.generation,
        )
        return {
          inviterGrantRef: req.inviterGrantRef,
          day: req.day,
          signature: b64(compositeSign(me, SigningContext.Admission, payload)),
        }
      },
      readmitMember: async (_g, userId, body) => {
        calls.order.push('post')
        calls.posted.push({ userId, body })
        if (o.postError) throw o.postError
        // Like the server: the record is stored over the keys IT holds.
        const m = f.members.get(userId)!.person
        f.admissions.set(userId, {
          inviteeUserId: userId,
          inviterUserId: ME,
          inviteId: body.inviteId,
          inviteeSigningPublicKey: b64(m.signing.publicKey),
          inviteeWrappingPublicKey: b64(m.wrapping),
          inviterGrantRef: body.inviterGrantRef,
          day: body.day,
          generation: body.generation,
          signature: body.signature,
        })
      },
      newInviteId: () => INVITE,
      now,
    }
    return { deps, calls }
  }

  /** A member whose stored admission was signed by a key nobody can match: it never verifies. */
  function unadmitted(f: Fake, pin: PinRecord | null | 'auto' = 'auto'): Person {
    const x = person()
    f.add(x, 'member', 0, pin, admissionOf(x, { key: testSigningKey() }))
    return x
  }

  const printOf = (p: Person) => fingerprint(p.signing.publicKey, p.wrapping)

  it('checks the pin the caller signed under the key they have since rotated away from', async () => {
    const f = new Fake()
    const x = unadmitted(f)
    f.rotateCaller(testSigningKey())
    const { deps } = readmitDeps(f)
    expect(await prepareReadmit(deps, GROUP, x.id)).toEqual({ ok: true, fingerprint: printOf(x) })
    f.ownHistory = undefined
    const { deps: bare } = readmitDeps(f)
    expect(await prepareReadmit(bare, GROUP, x.id)).toMatchObject({
      ok: false,
      kind: 'pinMismatch',
    })
  })

  it('offers Re-admit for an unadmitted member, signs over their served keys, and the rotation then finishes', async () => {
    const f = new Fake()
    const x = unadmitted(f)
    const first = await runRotation(f.deps(), GROUP)
    expect(first).toMatchObject({ status: 'blocked', unadmitted: [x.id], readmittable: [x.id] })

    const { deps, calls } = readmitDeps(f)
    const prepared = await prepareReadmit(deps, GROUP, x.id)
    expect(prepared).toEqual({ ok: true, fingerprint: printOf(x) })
    expect(calls.signed).toEqual([]) // showing a fingerprint signs nothing

    expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true })
    expect(calls.signed).toEqual([
      {
        userId: ME,
        groupId: GROUP,
        subjectUserId: x.id,
        subjectSigningPublicKey: b64(x.signing.publicKey),
        subjectWrappingPublicKey: b64(x.wrapping),
        inviteId: INVITE,
        inviterGrantRef: ROOT_REF,
        day: TODAY,
        generation: 1,
      },
    ])
    expect(calls.posted).toHaveLength(1)
    expect(calls.posted[0]!.userId).toBe(x.id)

    expect(await runRotation(f.deps(), GROUP)).toEqual({ status: 'completed', rewrapped: 1 })
    expect(f.cryptoRecipients.flat()).toEqual([x.id])
  })

  it('says a member who rotated since their admission is already admitted, and offers no Re-admit', async () => {
    const f = new Fake()
    const p = f.add(person())
    const next: Person = {
      id: p.id,
      signing: testSigningKey(),
      wrapping: fixedWrappingPublicKey(201),
    }
    f.members.get(p.id)!.person = next
    f.superseded.set(p.id, p.signing.publicKey)
    f.details.set(p.id, [
      makeKeyChange({
        userId: p.id,
        from: p.signing,
        to: next.signing,
        epoch: 1,
        day: '2026-10-20',
        oldWrapping: p.wrapping,
        newWrapping: next.wrapping,
      }).change,
    ])
    // The pin was approved for the new keys (the whole served set).
    const keys = [next.signing.publicKey, p.signing.publicKey]
    const payload = pinPayload(
      ME,
      p.id,
      me.publicKey,
      next.wrapping,
      keySetDigest(keys),
      0,
      '2026-10-21',
    )
    f.pins.set(p.id, {
      ...pinFor(next),
      signingKeySetDigest: pinDigestB64(keys.map(b64)),
      signature: b64(compositeSign(me, SigningContext.Pin, payload)),
    })
    const { deps } = readmitDeps(f)
    expect(await prepareReadmit(deps, GROUP, p.id)).toEqual({ ok: false, kind: 'alreadyAdmitted' })
  })

  it('reports a failed chain read instead of offering Re-admit', async () => {
    const f = new Fake()
    const p = f.add(person())
    const next = { ...p, wrapping: fixedWrappingPublicKey(201) }
    f.members.get(p.id)!.person = next
    f.pins.set(p.id, pinFor(next))
    f.detailError = new Error('boom')
    const { deps } = readmitDeps(f)
    expect(await prepareReadmit(deps, GROUP, p.id)).toMatchObject({
      ok: false,
      kind: 'unchecked',
      reason: expect.stringMatching(/boom/),
    })
  })

  it('works for an ambassador too', async () => {
    const f = new Fake()
    const x = unadmitted(f)
    const { deps, calls } = readmitDeps(f, { role: 'ambassador' })
    expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true })
    expect(calls.posted).toHaveLength(1)
  })

  describe('removal history', () => {
    // The signed removal at generation 1 (link 0) names `x`, who the server
    // re-lists with the admission they held before.
    function removedAndRelisted(f: Fake): Person {
      const x = person()
      f.add(x, 'member', 0, 'auto', admissionOf(x, { generation: 0 }))
      f.links = [removalLink(0, { removed: x.id })]
      return x
    }

    it('never names a removed member as re-admittable', async () => {
      const f = new Fake()
      const x = removedAndRelisted(f)
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked', unadmitted: [x.id] })
      expect(out).not.toHaveProperty('readmittable')
    })

    it('refuses to prepare or sign for a removed member, and sends nothing', async () => {
      const f = new Fake()
      const x = removedAndRelisted(f)
      const { deps, calls } = readmitDeps(f)
      expect(await prepareReadmit(deps, GROUP, x.id)).toEqual({ ok: false, kind: 'removed' })
      // Even a caller who somehow holds the right fingerprint.
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'removed',
      })
      expect(calls.signed).toEqual([])
      expect(calls.posted).toEqual([])
      expect(f.pinned).toEqual([])
    })

    it('splits a mixed set: only the one the history does not name is readmittable', async () => {
      const f = new Fake()
      const removed = removedAndRelisted(f)
      const lost = unadmitted(f)
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toMatchObject({ status: 'blocked' })
      if (out.status !== 'blocked') throw new Error('unreachable')
      expect([...(out.unadmitted ?? [])].sort()).toEqual([removed.id, lost.id].sort())
      expect(out.readmittable).toEqual([lost.id])
    })

    it('judges the removal history fresh, not by what the roster showed', async () => {
      const f = new Fake()
      const x = unadmitted(f)
      const { deps, calls } = readmitDeps(f)
      expect(await prepareReadmit(deps, GROUP, x.id)).toMatchObject({ ok: true })
      // A removal of x lands between the fingerprint and the confirmation.
      f.links = [removalLink(0, { removed: x.id })]
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'removed',
      })
      expect(calls.signed).toEqual([])
    })
  })

  it('declines to replace an admission that still verifies', async () => {
    const f = new Fake()
    const x = f.add(person()) // admitted by ME, valid
    const { deps, calls } = readmitDeps(f)
    expect(await prepareReadmit(deps, GROUP, x.id)).toEqual({ ok: false, kind: 'alreadyAdmitted' })
    expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({
      ok: false,
      kind: 'alreadyAdmitted',
    })
    expect(calls.signed).toEqual([])
    expect(calls.posted).toEqual([])
  })

  describe('pins and the fingerprint', () => {
    it('blocks on a pin mismatch, before showing a fingerprint or signing', async () => {
      const f = new Fake()
      const x = unadmitted(f, pinFor({ ...person(), id: 'ignored' } as Person))
      // A valid pin of a different key set for x.
      f.pins.set(x.id, pinFor(x, fixedWrappingPublicKey(251)))
      const { deps, calls } = readmitDeps(f)
      expect(await prepareReadmit(deps, GROUP, x.id)).toEqual({ ok: false, kind: 'pinMismatch' })
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'pinMismatch',
      })
      expect(calls.signed).toEqual([])
      expect(calls.posted).toEqual([])
    })

    it('blocks on a rollback of a different pinned key, before showing a fingerprint or signing', async () => {
      const f = new Fake()
      const x = unadmitted(f, pinFor({ ...person(), id: 'ignored' } as Person))
      // Pinned at epoch 1 with a different wrapping key; the server serves epoch 0.
      f.pins.set(x.id, pinFor(x, fixedWrappingPublicKey(251), 1))
      const { deps, calls } = readmitDeps(f)
      expect(await prepareReadmit(deps, GROUP, x.id)).toEqual({ ok: false, kind: 'pinMismatch' })
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'pinMismatch',
      })
      expect(calls.signed).toEqual([])
      expect(calls.posted).toEqual([])
    })

    it('signs nothing for a fingerprint other than the one their keys give', async () => {
      const f = new Fake()
      const x = unadmitted(f)
      const other = person()
      const { deps, calls } = readmitDeps(f)
      expect(await runReadmit(deps, GROUP, x.id, printOf(other))).toEqual({
        ok: false,
        kind: 'keysChanged',
      })
      expect(await runReadmit(deps, GROUP, x.id, '')).toEqual({ ok: false, kind: 'keysChanged' })
      expect(calls.signed).toEqual([])
      expect(f.pinned).toEqual([])
    })

    it('signs nothing when their keys changed after the fingerprint was shown', async () => {
      const f = new Fake()
      const x = unadmitted(f, null)
      const { deps, calls } = readmitDeps(f)
      const prepared = await prepareReadmit(deps, GROUP, x.id)
      expect(prepared).toEqual({ ok: true, fingerprint: printOf(x) })
      // The server now serves a different wrapping key for x.
      f.members.set(x.id, {
        person: { ...x, wrapping: fixedWrappingPublicKey(250) },
        role: 'member',
        generation: 0,
      })
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'keysChanged',
      })
      expect(calls.signed).toEqual([])
      expect(f.pinned).toEqual([])
    })

    it('pins a first-sight member before signing, so the confirmed keys are the saved ones', async () => {
      const f = new Fake()
      const x = unadmitted(f, null)
      const { deps, calls } = readmitDeps(f)
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true })
      expect(f.pinned).toEqual([x.id])
      expect(calls.order).toEqual(['pin', 'sign', 'post'])
    })

    it('does not pin again when they are already pinned', async () => {
      const f = new Fake()
      const x = unadmitted(f)
      const { deps, calls } = readmitDeps(f)
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true })
      expect(f.pinned).toEqual([])
      expect(calls.order).toEqual(['sign', 'post'])
    })

    it('signs nothing if their keys cannot be saved', async () => {
      const f = new Fake()
      const x = unadmitted(f, null)
      f.pinKeysError = new Error('offline')
      const { deps, calls } = readmitDeps(f)
      const out = await runReadmit(deps, GROUP, x.id, printOf(x))
      expect(out).toMatchObject({ ok: false, kind: 'unchecked' })
      expect(calls.signed).toEqual([])
    })
  })

  describe('fails closed', () => {
    it('signs nothing when the admission history cannot be read', async () => {
      const f = new Fake()
      const x = unadmitted(f)
      f.listAdmissionsError = new Error('offline')
      const { deps, calls } = readmitDeps(f)
      expect(await prepareReadmit(deps, GROUP, x.id)).toMatchObject({
        ok: false,
        kind: 'unchecked',
      })
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toMatchObject({
        ok: false,
        kind: 'unchecked',
      })
      expect(calls.signed).toEqual([])
    })

    it('signs nothing when the removal history cannot be read', async () => {
      const f = new Fake()
      const x = unadmitted(f)
      f.keychainError = new Error('offline')
      const { deps, calls } = readmitDeps(f)
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toMatchObject({
        ok: false,
        kind: 'unchecked',
      })
      expect(calls.signed).toEqual([])
    })

    it('signs nothing when your pins cannot be read', async () => {
      const f = new Fake()
      const x = unadmitted(f)
      f.listPinsError = new Error('offline')
      const { deps, calls } = readmitDeps(f)
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toMatchObject({
        ok: false,
        kind: 'unchecked',
      })
      expect(calls.signed).toEqual([])
    })
  })

  describe('who and what', () => {
    it('refuses a plain member', async () => {
      const f = new Fake()
      const x = unadmitted(f)
      const { deps, calls } = readmitDeps(f, { role: 'member' })
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'forbidden',
      })
      expect(calls.signed).toEqual([])
    })

    it('refuses without a grant of your own on record', async () => {
      const f = new Fake()
      const x = unadmitted(f)
      const { deps, calls } = readmitDeps(f, { grantRef: '' })
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'grantMissing',
      })
      expect(calls.signed).toEqual([])
    })

    it('refuses to re-admit yourself', async () => {
      const f = new Fake()
      const { deps, calls } = readmitDeps(f)
      expect(await runReadmit(deps, GROUP, ME, 'x')).toMatchObject({ ok: false, kind: 'rejected' })
      expect(calls.signed).toEqual([])
    })

    it('reports a cold worker as needing a login, and sends nothing', async () => {
      const f = new Fake()
      const x = unadmitted(f)
      const { deps, calls } = readmitDeps(f, {
        signError: new Error('worker: no live keys cached -- log in again'),
      })
      expect(await runReadmit(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'coldKeys',
      })
      expect(calls.posted).toEqual([])
    })
  })

  describe('the server says no', () => {
    async function withPostError(err: Error) {
      const f = new Fake()
      const x = unadmitted(f)
      const { deps } = readmitDeps(f, { postError: err })
      return runReadmit(deps, GROUP, x.id, printOf(x))
    }

    it('maps a stale grant or role to "reload"', async () => {
      for (const code of ['grantor_ref_stale', 'grantor_changed', 'conflict_retry']) {
        expect(await withPostError(new ApiError(409, 'stale', code))).toEqual({
          ok: false,
          kind: 'stale',
        })
      }
    })

    it('passes through the same-day-grants refusal with the server message', async () => {
      const out = await withPostError(
        new ApiError(409, 'your role changed on the same day', 'grantor_role_changed_same_day'),
      )
      expect(out).toEqual({
        ok: false,
        kind: 'rejected',
        message: 'your role changed on the same day',
      })
      expect(readmitFailureMessage(out as never)).toBe('your role changed on the same day')
    })

    it('says the device clock is wrong for a refused signing day (400 clock_skew)', async () => {
      const out = await withPostError(
        new ApiError(400, 'day: not within tolerance of the current UTC day', 'clock_skew'),
      )
      expect(out).toEqual({ ok: false, kind: 'rejected', message: CLOCK_SKEW_MESSAGE })
      expect(readmitFailureMessage(out as never)).toBe(CLOCK_SKEW_MESSAGE)
      // Only a 400 with the code means a clock problem.
      expect(await withPostError(new ApiError(400, 'day: must be a date'))).toEqual({
        ok: false,
        kind: 'rejected',
        message: 'day: must be a date',
      })
      expect(await withPostError(new ApiError(422, 'other', 'clock_skew'))).toEqual({
        ok: false,
        kind: 'rejected',
        message: 'other',
      })
    })

    it('treats bad_signature as changed keys, a deleted subject as deleted', async () => {
      expect(await withPostError(new ApiError(400, 'bad', 'bad_signature'))).toEqual({
        ok: false,
        kind: 'keysChanged',
      })
      expect(await withPostError(new ApiError(410, 'gone', 'subject_deleted'))).toEqual({
        ok: false,
        kind: 'deleted',
      })
    })

    it('calls a 5xx or a network error ambiguous', async () => {
      expect(await withPostError(new ApiError(500, 'boom'))).toEqual({
        ok: false,
        kind: 'ambiguous',
      })
      expect(await withPostError(new TypeError('network'))).toEqual({
        ok: false,
        kind: 'ambiguous',
      })
    })
  })

  describe('getGroup fails before anything is signed', () => {
    it('is unchecked, not ambiguous, for a network error or a 5xx', async () => {
      for (const err of [new TypeError('network'), new ApiError(503, 'down')]) {
        const f = new Fake()
        const x = unadmitted(f)
        const { deps, calls } = readmitDeps(f)
        const failing: ReadmitDeps = {
          ...deps,
          getGroup: async () => {
            throw err
          },
        }
        expect(await prepareReadmit(failing, GROUP, x.id)).toMatchObject({
          ok: false,
          kind: 'unchecked',
        })
        expect(await runReadmit(failing, GROUP, x.id, printOf(x))).toMatchObject({
          ok: false,
          kind: 'unchecked',
        })
        expect(calls.signed).toEqual([])
        expect(calls.posted).toEqual([])
      }
    })
  })

  describe('which members the screen offers', () => {
    const prev = new Set(['p'])
    it('takes the readmittable members of a blocked run, never the removed ones', () => {
      const out = readmittableAfter(
        {
          status: 'blocked',
          blocked: [],
          unadmitted: ['a', 'r'],
          readmittable: ['a'],
          rewrapped: 0,
        },
        prev,
      )
      expect([...out]).toEqual(['a'])
    })
    it('clears the set when a run finishes, catches up, or has nothing to do', () => {
      for (const status of ['none', 'completed', 'caught-up'] as const) {
        const outcome = status === 'none' ? { status } : ({ status, rewrapped: 1 } as const)
        expect(readmittableAfter(outcome, prev).size).toBe(0)
      }
    })
    it('keeps the last answer when a run stopped early or has no one to run it', () => {
      expect(readmittableAfter({ status: 'incomplete', reason: 'x', rewrapped: 0 }, prev)).toBe(
        prev,
      )
      expect(readmittableAfter({ status: 'cannot-resume', reason: 'x' }, prev)).toBe(prev)
      expect(readmittableAfter(undefined, prev)).toBe(prev)
    })
  })

  describe('the rotation message', () => {
    const label = (id: string) => `<${id}>`

    it('points at Re-admit for a readmittable member and not for a removed one', () => {
      const both = describeRotation(
        {
          status: 'blocked',
          blocked: [],
          unadmitted: ['a', 'r'],
          readmittable: ['a'],
          rewrapped: 0,
        },
        label,
      )
      expect(both?.text).toContain('use Re-admit next to their name')
      expect(both?.text).toContain('can only come back through a fresh invitation')
      expect(both?.text).not.toContain('remove them and invite them again')

      const onlyReadmittable = describeRotation(
        { status: 'blocked', blocked: [], unadmitted: ['a'], readmittable: ['a'], rewrapped: 0 },
        label,
      )
      expect(onlyReadmittable?.text).toContain('Re-admit')
      expect(onlyReadmittable?.text).not.toContain('fresh invitation')
    })
  })
})

describe('a self re-key rotation (#62)', () => {
  it('resumes from a verified re-key marker and wraps the members who are behind', async () => {
    const f = new Fake()
    const m = f.add(person())
    f.marker = rekeyMarker(1)
    const out = await runRotation(f.deps(), GROUP)
    expect(out).toEqual({ status: 'completed', rewrapped: 1 })
    expect(f.cryptoRecipients.flat()).toEqual([m.id])
    expect(f.completed).toEqual([1])
  })

  it('removes no one: a member the marker does not name is never excluded', async () => {
    const f = new Fake()
    const a = f.add(person())
    const b = f.add(person())
    f.marker = rekeyMarker(1)
    await runRotation(f.deps(), GROUP)
    expect(f.cryptoRecipients.flat().sort()).toEqual([a.id, b.id].sort())
  })

  it('resumes from a verified approval marker: the approved member is already current', async () => {
    const f = new Fake()
    const approved = f.add(person(), 'member', 1) // the start wrote their entry at the new generation
    const behind = f.add(person())
    f.marker = rekeyMarker(1, { reason: 'approval', rekeyed: approved.id })
    const out = await runRotation(f.deps(), GROUP)
    expect(out).toEqual({ status: 'completed', rewrapped: 1 })
    expect(f.cryptoRecipients.flat()).toEqual([behind.id])
    expect(f.takeOvers).toEqual([])
    expect(f.mints).toBe(0)
  })

  const refused: [string, () => Marker, string][] = [
    [
      'an approval signed as a self re-key',
      () => rekeyMarker(1, { reason: 'approval', rekeyed: REMOVED, signedFor: { reason: 'self' } }),
      'does not verify',
    ],
    [
      'an approval naming another member than the one signed',
      () => rekeyMarker(1, { reason: 'approval', rekeyed: REMOVED, signedFor: { rekeyed: 'x' } }),
      'does not verify',
    ],
    [
      'an approval signed by another key',
      () => rekeyMarker(1, { reason: 'approval', rekeyed: REMOVED, signer: testSigningKey() }),
      'does not verify',
    ],
    [
      'an approval with a broken ML-DSA half (#407)',
      () => {
        const m = rekeyMarker(1, { reason: 'approval', rekeyed: REMOVED })
        return { ...m, startSignature: breakMLDSAHalf(m.startSignature!) }
      },
      'does not verify',
    ],
    [
      'a self re-key with a broken ML-DSA half (#407)',
      () => {
        const m = rekeyMarker(1)
        return { ...m, startSignature: breakMLDSAHalf(m.startSignature!) }
      },
      'does not verify',
    ],
    [
      'an approval signed for another generation',
      () => rekeyMarker(1, { reason: 'approval', rekeyed: REMOVED, signedFor: { generation: 2 } }),
      'does not verify',
    ],
    [
      'a self re-key signed as an approval',
      () => rekeyMarker(1, { signedFor: { reason: 'approval' } }),
      'does not verify',
    ],
    [
      'of an unknown reason',
      () => rekeyMarker(1, { reason: 'other', rekeyed: REMOVED }),
      'kind this app cannot check',
    ],
    [
      'signed by another key',
      () => rekeyMarker(1, { signer: testSigningKey() }),
      'does not verify',
    ],
    [
      'signed under the removal context',
      () => rekeyMarker(1, { context: SigningContext.RotationStart }),
      'does not verify',
    ],
    [
      'signed for another generation',
      () => rekeyMarker(1, { signedFor: { generation: 2 } }),
      'does not verify',
    ],
    [
      'signed for another member',
      () => rekeyMarker(1, { signedFor: { rekeyed: 'someone-else' } }),
      'does not verify',
    ],
    ['carrying no signature', () => rekeyMarker(1, { unsigned: true }), 'missing or malformed'],
    [
      'an approval naming its own signer',
      () => rekeyMarker(1, { reason: 'approval' }),
      'kind this app cannot check',
    ],
    [
      'naming a member other than its signer',
      () => rekeyMarker(1, { rekeyed: REMOVED }),
      'kind this app cannot check',
    ],
    [
      'that also names a removed member',
      () => rekeyMarker(1, { alsoRemoved: REMOVED }),
      'missing or malformed',
    ],
  ]
  for (const [name, marker, reason] of refused) {
    it(`wraps to no one when the marker is ${name}`, async () => {
      const f = new Fake()
      f.add(person())
      f.marker = marker()
      const out = await runRotation(f.deps(), GROUP)
      expect(out.status).toBe('incomplete')
      expect(JSON.stringify(out)).toContain(reason)
      expect(f.cryptoRecipients).toEqual([])
      expect(f.completed).toEqual([])
    })
  }

  it('is not mistaken for a leave: no takeover is attempted', async () => {
    const f = new Fake()
    f.add(person())
    f.marker = rekeyMarker(1)
    await runRotation(f.deps(), GROUP)
    expect(f.takeOvers).toEqual([])
    expect(f.mints).toBe(0)
  })

  describe('in the key chain below the caller', () => {
    it('is accepted when its record verifies', async () => {
      const f = new Fake()
      const m = f.add(person())
      f.marker = undefined
      f.links = [rekeyLink(0)]
      f.members.get(m.id)!.generation = 0
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'caught-up', rewrapped: 1 })
    })

    it('is accepted as an approval when its record verifies', async () => {
      const f = new Fake()
      const m = f.add(person())
      f.marker = undefined
      f.links = [rekeyLink(0, { reason: 'approval', rekeyed: REMOVED })]
      f.members.get(m.id)!.generation = 0
      const out = await runRotation(f.deps(), GROUP)
      expect(out).toEqual({ status: 'caught-up', rewrapped: 1 })
    })

    const stops: [string, () => KeychainLink, string][] = [
      [
        'an approval forged',
        () => rekeyLink(0, { reason: 'approval', rekeyed: REMOVED, signer: testSigningKey() }),
        'does not verify',
      ],
      [
        'an approval signed as a self re-key',
        () => rekeyLink(0, { reason: 'approval', rekeyed: REMOVED, signedFor: { reason: 'self' } }),
        'does not verify',
      ],
      [
        'an approval signed for another member',
        () => rekeyLink(0, { reason: 'approval', rekeyed: REMOVED, signedFor: { rekeyed: 'x' } }),
        'does not verify',
      ],
      [
        'a self re-key naming another member',
        () => rekeyLink(0, { rekeyed: REMOVED }),
        'cannot check',
      ],
      [
        'an approval of the signer themself',
        () => rekeyLink(0, { reason: 'approval' }),
        'cannot check',
      ],
      [
        'of an unknown reason',
        () => rekeyLink(0, { reason: 'other', rekeyed: REMOVED }),
        'cannot check',
      ],
      ['forged', () => rekeyLink(0, { signer: testSigningKey() }), 'does not verify'],
      ['blanked', () => rekeyLink(0, { unsigned: true }), 'without a signed record'],
      [
        'stripped of its signature',
        () => rekeyLink(0, { noSignature: true }),
        'malformed re-key record',
      ],
      [
        'replayed at another generation',
        () => rekeyLink(0, { signedFor: { generation: 2 } }),
        'does not verify',
      ],
    ]
    for (const [name, link, reason] of stops) {
      it(`stops when the link is ${name}`, async () => {
        const f = new Fake()
        f.add(person())
        f.marker = undefined
        f.links = [link()]
        const out = await runRotation(f.deps(), GROUP)
        expect(out.status).toBe('incomplete')
        expect(JSON.stringify(out)).toContain(reason)
        expect(f.cryptoRecipients).toEqual([])
      })
    }

    it('records nobody as removed', async () => {
      // A re-key link sits beside a real removal; only the removal is a removal.
      const f = new Fake()
      f.ownGeneration = 2
      f.members.get(ME)!.generation = 2
      f.marker = undefined
      const removed = f.add(person(), 'member', 1)
      f.links = [rekeyLink(0), removalLink(1, { removed: removed.id })]
      const out = await runRotation(f.deps(), GROUP)
      expect(JSON.stringify(out)).not.toContain('malformed')
    })
  })
})

describe('a rotation job by an admin whose own keys rotated (#62)', () => {
  const newMe = testSigningKey()

  function world(): { f: Fake; m: Person } {
    const f = new Fake()
    const m = f.add(person())
    f.marker = rekeyMarker(1, { signer: newMe })
    return { f, m }
  }

  it('re-wraps the members behind: old pins, root grant, admission and removal links still verify', async () => {
    const { f, m } = world()
    f.rotateCaller(newMe)
    const out = await runRotation(f.deps(), GROUP)
    expect(out).toEqual({ status: 'completed', rewrapped: 1 })
    expect(f.gen(m)).toBe(1)
    expect(f.completed).toEqual([1])
  })

  it('trusts the key of a member who left by their pin, which was signed under the old key', async () => {
    const { f, m } = world()
    const leaver = person()
    f.outsiders.set(leaver.id, leaver)
    f.pins.set(leaver.id, pinFor(leaver))
    f.ownGeneration = 1
    f.members.get(ME)!.generation = 1
    f.marker = startMarker(2, { startedBy: leaver.id, signer: leaver.signing, removed: leaver.id })
    f.links = [removalLink(0)]
    f.members.get(m.id)!.generation = 1
    f.rotateCaller(newMe)
    const out = await runRotation(f.deps(), GROUP)
    expect(out).toEqual({ status: 'completed', rewrapped: 1 })
    expect(f.takeOvers).toHaveLength(1)
  })

  it("checks another admin's removal record against the pin the caller signed under the old key", async () => {
    const f = new Fake()
    const eve = f.add(person(), 'admin')
    const x = person()
    f.add(x, 'member', 0, 'auto', admissionOf(x, { generation: 0 }))
    f.links = [removalLink(0, { remover: eve.id, signer: eve.signing, removed: x.id })]
    f.rotateCaller(newMe)
    const out = await runRotation(f.deps(), GROUP)
    expect(out).toMatchObject({ status: 'blocked', unadmitted: [x.id] })
    expect(f.cryptoRecipients.flat()).toEqual([eve.id])
  })

  it('wraps to nobody when the rotation did not list the pins it signed under the old key', async () => {
    const { f, m } = world()
    f.rotateCaller(newMe, { listed: 'none' })
    const out = await runRotation(f.deps(), GROUP)
    expect(out.status).toBe('blocked')
    expect(f.gen(m)).toBe(0)
    expect(f.cryptoRecipients).toEqual([])
  })

  it('wraps to nobody without a verified history (the failure a gate used to hide)', async () => {
    const { f, m } = world()
    f.rotateCaller(newMe)
    f.ownHistory = undefined
    const out = await runRotation(f.deps(), GROUP)
    expect(out.status).toBe('incomplete')
    expect(f.gen(m)).toBe(0)
  })

  it('wraps to nobody when the history cannot be built (a chain that ends at another key)', async () => {
    const { f, m } = world()
    f.rotateCaller(newMe, { chainTo: testSigningKey() })
    expect(f.ownHistory).toBeNull()
    const out = await runRotation(f.deps(), GROUP)
    expect(out.status).toBe('incomplete')
    expect(f.gen(m)).toBe(0)
  })

  it('wraps to nobody when the server serves a superseded key the chain does not contain', async () => {
    const { f, m } = world()
    f.rotateCaller(newMe)
    f.servedCaller = {
      ...f.servedCaller!,
      supersededSigningKeys: [
        ...f.servedCaller!.supersededSigningKeys,
        { publicKey: b64(testSigningKey().publicKey), from: '2026-01-01', until: '2026-02-01' },
      ],
    }
    const out = await runRotation(f.deps(), GROUP)
    expect(out.status).toBe('incomplete')
    expect(f.gen(m)).toBe(0)
  })
})

describe('approving a dormant member (#62)', () => {
  interface Calls {
    order: string[]
    rewraps: { userId: string; body: ApproveRewrapRequest }[]
    rekeys: { userId: string; body: ApproveRekeyRequest }[]
    minted: { memberUserId: string; memberWrappingPublicKey: string }[]
  }

  const printOf = (p: Person) => fingerprint(p.signing.publicKey, p.wrapping)
  const api = (status: number, code?: string) => new ApiError(status, 'nope', code)

  /**
   * A group at generation 1 with the caller as `role`, and one member `x`
   * whose keys changed (served keyEpoch 1, entry wrapped at epoch 0).
   */
  function setup(o: { memberGeneration?: number; pin?: PinRecord | null; open?: boolean } = {}) {
    const f = new Fake()
    f.marker = undefined
    const x = person()
    f.add(x, 'member', o.memberGeneration ?? 0, o.pin === undefined ? null : o.pin, 'auto')
    f.epochs.set(x.id, { key: 1, wrap: 0 })
    return { f, x, open: o.open ?? false }
  }

  function approveDeps(
    f: Fake,
    o: {
      role?: GroupDetail['role']
      open?: boolean
      rewrapError?: Error
      rekeyError?: Error
      /** Throw this even though the write is stored, like a lost response. */
      landThenThrow?: Error
      /** Signs who wrapped (#280); absent means the caller signs nothing. */
      sign?: ApproveDeps['signWrapRecord']
      /** Refuse only the first plain wrap, as a server does a record it cannot verify. */
      refuseFirstRewrap?: Error
    } = {},
  ): { deps: ApproveDeps; calls: Calls } {
    const calls: Calls = { order: [], rewraps: [], rekeys: [], minted: [] }
    const base = f.deps()
    const land = (userId: string, generation: number, keyEpoch: number) => {
      f.members.get(userId)!.generation = generation
      f.epochs.set(userId, { key: f.epochs.get(userId)!.key, wrap: keyEpoch })
    }
    const deps: ApproveDeps = {
      ...base,
      ...(o.sign !== undefined && { signWrapRecord: o.sign }),
      getGroup: async (g) => ({
        ...(await base.getGroup(g)),
        role: o.role ?? 'admin',
        revocationMode: o.open === true ? 'open' : 'rotating',
        ...(o.open === true && { visibility: 'public' as const }),
      }),
      pinKeys: async (...args) => {
        calls.order.push('pin')
        await base.pinKeys(...args)
      },
      approveRewrap: async (_g, userId, body) => {
        calls.order.push('rewrap')
        calls.rewraps.push({ userId, body })
        if (o.refuseFirstRewrap && calls.rewraps.length === 1) throw o.refuseFirstRewrap
        if (o.rewrapError) throw o.rewrapError
        land(userId, body.generation, body.keyEpoch)
        if (o.landThenThrow) throw o.landThenThrow
      },
      startApprovalCrypto: async (req) => {
        calls.order.push('mint')
        calls.minted.push({
          memberUserId: req.memberUserId,
          memberWrappingPublicKey: req.memberWrappingPublicKey,
        })
        return {
          generation: req.ownGeneration + 1,
          link: { nonce: 'ln', ciphertext: 'lc' },
          removerWrappedKey: { kemCiphertext: 'e', nonce: 'n', ciphertext: 'own' },
          startSignature: 'sig',
          memberWrappedKey: { kemCiphertext: 'e', nonce: 'n', ciphertext: 'member' },
        }
      },
      approveRekey: async (_g, userId, body) => {
        calls.order.push('rekey')
        calls.rekeys.push({ userId, body })
        if (o.rekeyError) throw o.rekeyError
        land(userId, body.generation, body.memberKeyEpoch)
        if (o.landThenThrow) throw o.landThenThrow
      },
    }
    return { deps, calls }
  }

  it('wraps plainly to a member behind the caller, after pinning what was confirmed', async () => {
    const { f, x } = setup({ memberGeneration: 0 })
    const { deps, calls } = approveDeps(f)
    expect(await prepareApprove(deps, GROUP, x.id)).toEqual({ ok: true, fingerprint: printOf(x) })
    expect(calls.order).toEqual([]) // showing a fingerprint writes nothing
    expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'rewrap' })
    expect(calls.order).toEqual(['pin', 'rewrap'])
    expect(calls.rewraps).toEqual([
      {
        userId: x.id,
        body: {
          generation: 1,
          wrappedKey: { kemCiphertext: 'e', nonce: 'n', ciphertext: `for-${x.id}` },
          keyEpoch: 1,
        },
      },
    ])
    expect(calls.rekeys).toEqual([])
  })

  it('mints a new key for a member on the current key, with the epoch they were read at', async () => {
    const { f, x } = setup({ memberGeneration: 1 })
    const { deps, calls } = approveDeps(f)
    expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'rekey' })
    expect(calls.order).toEqual(['pin', 'mint', 'rekey'])
    expect(calls.minted).toEqual([{ memberUserId: x.id, memberWrappingPublicKey: b64(x.wrapping) }])
    expect(calls.rekeys[0]!.body).toMatchObject({ generation: 2, memberKeyEpoch: 1 })
    expect(calls.rewraps).toEqual([])
  })

  it('tells an ambassador to ask an admin when approving needs a new key, before writing anything', async () => {
    const { f, x } = setup({ memberGeneration: 1 })
    const { deps, calls } = approveDeps(f, { role: 'ambassador' })
    expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
      ok: false,
      kind: 'askAdmin',
    })
    expect(calls.order).toEqual([])
  })

  it('lets an ambassador wrap plainly to a member who is behind', async () => {
    const { f, x } = setup({ memberGeneration: 0 })
    const { deps, calls } = approveDeps(f, { role: 'ambassador' })
    expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'rewrap' })
    expect(calls.rewraps).toHaveLength(1)
  })

  describe('the wrap record (#280)', () => {
    const signed = () =>
      vi.fn((_req: unknown) => Promise.resolve({ wrapSignature: 'ws', wrapDay: '2026-10-27' }))

    it('signs a plain wrap for the entry it writes, and sends the signature with it', async () => {
      const { f, x } = setup({ memberGeneration: 0 })
      const sign = signed()
      const { deps, calls } = approveDeps(f, { sign })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'rewrap' })
      expect(sign).toHaveBeenCalledTimes(1)
      expect(sign).toHaveBeenCalledWith({
        userId: deps.selfUserId,
        groupId: GROUP,
        memberUserId: x.id,
        generation: 1,
        keyEpoch: 1,
        reason: 'approval',
      })
      expect(calls.rewraps[0]!.body).toMatchObject({ wrapSignature: 'ws', wrapDay: '2026-10-27' })
    })

    it('signs a re-key for the generation it mints, not the one it started from', async () => {
      const { f, x } = setup({ memberGeneration: 1 })
      const sign = signed()
      const { deps, calls } = approveDeps(f, { sign })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'rekey' })
      expect(sign).toHaveBeenCalledWith({
        userId: deps.selfUserId,
        groupId: GROUP,
        memberUserId: x.id,
        generation: 2,
        keyEpoch: 1,
        reason: 'approval',
      })
      expect(calls.rekeys[0]!.body).toMatchObject({ wrapSignature: 'ws', wrapDay: '2026-10-27' })
    })

    it('sends the wrap again without the record when the server refuses it, and approves', async () => {
      const { f, x } = setup({ memberGeneration: 0 })
      const { deps, calls } = approveDeps(f, {
        sign: signed(),
        refuseFirstRewrap: api(400, 'bad_signature'),
      })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'rewrap' })
      expect(calls.rewraps).toHaveLength(2)
      expect(calls.rewraps[0]!.body).toHaveProperty('wrapSignature')
      expect(calls.rewraps[1]!.body).not.toHaveProperty('wrapSignature')
      expect(calls.rewraps[1]!.body).not.toHaveProperty('wrapDay')
    })

    it('approves without a record when signing fails: the record is evidence, not a gate', async () => {
      const { f, x } = setup({ memberGeneration: 0 })
      const sign = vi.fn(() => Promise.reject(new Error('worker went away')))
      const { deps, calls } = approveDeps(f, { sign })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'rewrap' })
      expect(sign).toHaveBeenCalledTimes(1)
      expect(calls.rewraps[0]!.body).not.toHaveProperty('wrapSignature')
      expect(calls.rewraps[0]!.body).not.toHaveProperty('wrapDay')
    })
  })

  it('wraps plainly in an Open group whatever the member generation', async () => {
    const { f, x } = setup({ memberGeneration: 1 })
    const { deps, calls } = approveDeps(f, { open: true })
    expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'rewrap' })
    expect(calls.rekeys).toEqual([])
  })

  describe('when the server disagrees with the roster', () => {
    it('re-keys after rekey_required', async () => {
      const { f, x } = setup({ memberGeneration: 0 })
      const { deps, calls } = approveDeps(f, { rewrapError: api(409, 'rekey_required') })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'rekey' })
      expect(calls.order).toEqual(['pin', 'rewrap', 'mint', 'rekey'])
    })

    it('tells an ambassador to ask an admin after rekey_required', async () => {
      const { f, x } = setup({ memberGeneration: 0 })
      const { deps, calls } = approveDeps(f, {
        role: 'ambassador',
        rewrapError: api(409, 'rekey_required'),
      })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'askAdmin',
      })
      expect(calls.rekeys).toEqual([])
      expect(calls.minted).toEqual([])
    })

    it('wraps plainly after rekey_not_required', async () => {
      const { f, x } = setup({ memberGeneration: 1 })
      const { deps, calls } = approveDeps(f, { rekeyError: api(409, 'rekey_not_required') })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'rewrap' })
      expect(calls.order).toEqual(['pin', 'mint', 'rekey', 'rewrap'])
    })

    it('is stale, not a loop, when both endpoints send it to the other', async () => {
      const { f, x } = setup({ memberGeneration: 0 })
      const { deps, calls } = approveDeps(f, {
        rewrapError: api(409, 'rekey_required'),
        rekeyError: api(409, 'rekey_not_required'),
      })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'stale',
      })
      expect(calls.rewraps).toHaveLength(1)
      expect(calls.rekeys).toHaveLength(1)
    })
  })

  it('treats member_not_dormant as already approved, on either endpoint', async () => {
    for (const [gen, opts] of [
      [0, { rewrapError: api(409, 'member_not_dormant') }],
      [1, { rekeyError: api(409, 'member_not_dormant') }],
    ] as const) {
      const { f, x } = setup({ memberGeneration: gen })
      const { deps } = approveDeps(f, opts)
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'already' })
    }
  })

  it('reports their keys changing under the write as a changed fingerprint', async () => {
    for (const [gen, opts] of [
      [0, { rewrapError: api(409, 'wrap_epoch_stale') }],
      [1, { rekeyError: api(409, 'wrap_epoch_stale') }],
    ] as const) {
      const { f, x } = setup({ memberGeneration: gen })
      const { deps } = approveDeps(f, opts)
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'keysChanged',
      })
    }
  })

  describe('a write whose outcome is unknown', () => {
    it('settles as approved when the roster then shows it landed, whatever the lost reply was', async () => {
      for (const [gen, lost] of [
        [0, new TypeError('network')],
        [0, api(400)],
        [0, api(503)],
        [1, new TypeError('network')],
        [1, api(400)],
        [1, api(503)],
      ] as const) {
        const { f, x } = setup({ memberGeneration: gen })
        const { deps, calls } = approveDeps(f, { landThenThrow: lost })
        expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
          ok: true,
          how: 'already',
        })
        expect(calls.rewraps.length + calls.rekeys.length).toBe(1) // read, not resent
      }
    })

    it('stays ambiguous when the roster shows it did not land', async () => {
      for (const [gen, opts] of [
        [0, { rewrapError: new TypeError('network') }],
        [1, { rekeyError: api(503) }],
      ] as const) {
        const { f, x } = setup({ memberGeneration: gen })
        const { deps } = approveDeps(f, opts)
        expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
          ok: false,
          kind: 'ambiguous',
        })
      }
    })

    it('calls a code-less 400 stale, not unconfirmed, when the member is still dormant', async () => {
      for (const [gen, opts] of [
        [0, { rewrapError: api(400) }],
        [1, { rekeyError: api(400) }],
      ] as const) {
        const { f, x } = setup({ memberGeneration: gen })
        const { deps } = approveDeps(f, opts)
        expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
          ok: false,
          kind: 'stale',
        })
      }
    })

    it('stays ambiguous when the settling read itself fails', async () => {
      const { f, x } = setup({ memberGeneration: 0 })
      const { deps: base } = approveDeps(f, { rewrapError: api(400) })
      let reads = 0
      const deps: ApproveDeps = {
        ...base,
        listAllMembers: async (g) => {
          if (++reads > 1) throw new Error('503')
          return base.listAllMembers(g)
        },
      }
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'ambiguous',
      })
    })
  })

  describe('pins and the fingerprint', () => {
    it('blocks on other keys at the served epoch or a rollback, before showing a fingerprint or writing', async () => {
      for (const epoch of [1, 2]) {
        const { f, x } = setup({ memberGeneration: 0 })
        f.pins.set(x.id, pinFor(x, fixedWrappingPublicKey(251), epoch))
        const { deps, calls } = approveDeps(f)
        expect(await prepareApprove(deps, GROUP, x.id)).toEqual({ ok: false, kind: 'pinMismatch' })
        expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
          ok: false,
          kind: 'pinMismatch',
        })
        expect(calls.order).toEqual([])
      }
    })

    it('says a member changed keys since the pin, which is not a tampering warning', async () => {
      const { f, x } = setup({ memberGeneration: 0 })
      f.pins.set(x.id, pinFor(x, fixedWrappingPublicKey(251), 0))
      const { deps, calls } = approveDeps(f)
      expect(await prepareApprove(deps, GROUP, x.id)).toEqual({ ok: false, kind: 'keysRotated' })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'keysRotated',
      })
      expect(calls.order).toEqual([])
      expect(approveFailureMessage({ ok: false, kind: 'keysRotated' })).not.toMatch(/another way/)
    })

    it('does not call a pin with a bad signature a key change, whatever its epoch', async () => {
      const { f, x } = setup({ memberGeneration: 0 })
      const pin = pinFor(x, fixedWrappingPublicKey(251), 0)
      f.pins.set(x.id, { ...pin, signature: b64(new Uint8Array(64).fill(7)) })
      const { deps, calls } = approveDeps(f)
      expect(await prepareApprove(deps, GROUP, x.id)).toEqual({ ok: false, kind: 'pinMismatch' })
      expect(calls.order).toEqual([])
    })

    it('goes ahead on a pin that already matches, without re-pinning', async () => {
      const { f, x } = setup({ memberGeneration: 0, pin: null })
      f.pins.set(x.id, pinFor(x, undefined, 1))
      const { deps, calls } = approveDeps(f)
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: true, how: 'rewrap' })
      expect(calls.order).toEqual(['rewrap'])
    })

    it('writes nothing when the keys served now are not the ones whose fingerprint was confirmed', async () => {
      const { f, x } = setup({ memberGeneration: 0 })
      const { deps, calls } = approveDeps(f)
      for (const confirmed of [printOf(person()), '']) {
        expect(await runApprove(deps, GROUP, x.id, confirmed)).toEqual({
          ok: false,
          kind: 'keysChanged',
        })
      }
      expect(calls.order).toEqual([]) // not even a pin
    })

    it('does not approve when the pin cannot be saved', async () => {
      const { f, x } = setup({ memberGeneration: 0 })
      f.pinKeysError = new Error('503')
      const { deps, calls } = approveDeps(f)
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toMatchObject({
        ok: false,
        kind: 'unchecked',
      })
      expect(calls.rewraps).toEqual([])
    })
  })

  describe('who and when', () => {
    it('is not for a plain member', async () => {
      const { f, x } = setup()
      const { deps, calls } = approveDeps(f, { role: 'member' })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'forbidden',
      })
      expect(calls.order).toEqual([])
    })

    it('refuses to approve the caller', async () => {
      const { f } = setup()
      const { deps } = approveDeps(f)
      expect(await prepareApprove(deps, GROUP, ME)).toMatchObject({ ok: false, kind: 'rejected' })
    })

    it('has nothing to approve for a member whose entry is current', async () => {
      const { f, x } = setup()
      f.epochs.set(x.id, { key: 1, wrap: 1 })
      const { deps, calls } = approveDeps(f)
      expect(await prepareApprove(deps, GROUP, x.id)).toEqual({ ok: false, kind: 'notDormant' })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'notDormant',
      })
      expect(calls.order).toEqual([])
    })

    it('waits for a running rotation', async () => {
      const { f, x } = setup()
      f.marker = startMarker(2)
      const { deps, calls } = approveDeps(f)
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'rotationRunning',
      })
      expect(calls.order).toEqual([])
    })

    it('says a deleted account or a departed member is gone', async () => {
      const { f, x } = setup()
      f.members.delete(x.id)
      const { deps } = approveDeps(f)
      expect(await prepareApprove(deps, GROUP, x.id)).toEqual({ ok: false, kind: 'notFound' })
    })

    it('reports a failed key read as unchecked, never as clean', async () => {
      const { f, x } = setup()
      f.listPinsError = new Error('503')
      const { deps } = approveDeps(f)
      expect(await prepareApprove(deps, GROUP, x.id)).toMatchObject({
        ok: false,
        kind: 'unchecked',
      })
    })

    it('maps a cold worker to a password prompt', async () => {
      const { f, x } = setup({ memberGeneration: 1 })
      const { deps: base } = approveDeps(f)
      const deps: ApproveDeps = {
        ...base,
        startApprovalCrypto: async () => {
          throw new Error('crypto: no live keys cached')
        },
      }
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({
        ok: false,
        kind: 'coldKeys',
      })
    })
  })

  it('maps in-progress and stale conflicts', async () => {
    for (const [code, kind] of [
      ['rotation_in_progress', 'rotationRunning'],
      ['key_epoch_stale', 'stale'],
      ['conflict_retry', 'stale'],
      ['rotation_not_active', 'stale'],
    ] as const) {
      const { f, x } = setup({ memberGeneration: 1 })
      const { deps } = approveDeps(f, { rekeyError: api(409, code) })
      expect(await runApprove(deps, GROUP, x.id, printOf(x))).toEqual({ ok: false, kind })
    }
  })

  it('has a message for every failure, and the ambassador one names an admin', () => {
    const kinds = [
      'pinMismatch',
      'keysRotated',
      'keysChanged',
      'forbidden',
      'authRequired',
      'notFound',
      'deleted',
      'coldKeys',
      'notDormant',
      'askAdmin',
      'rotationRunning',
      'stale',
      'ambiguous',
    ] as const
    for (const kind of kinds) {
      expect(approveFailureMessage({ ok: false, kind })).toMatch(/\S/)
    }
    expect(approveFailureMessage({ ok: false, kind: 'askAdmin' })).toContain('Ask an admin')
    expect(approveFailureMessage({ ok: false, kind: 'unchecked', reason: 'boom' })).toContain(
      'boom',
    )
  })
})
