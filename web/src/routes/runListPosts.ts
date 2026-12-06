// The async body behind the post list -- #43, docs/DESIGN.md "For the reader".
// A plain function over injected deps, like runCreatePost.ts. One call loads one
// page: the group (for the caller's key), the GENKEY# links back to the oldest
// post on the page, the page itself, and each distinct author's keys.
//
// What a reader trusts, and what it does not:
//   - A post opens under the key of ITS generation, or it is `unreadable`. The
//     nonce is not signed, so that says nothing about the author.
//   - The signature is checked under the author's signing keys for the sort
//     key's day (lib/crypto/post-check). Those keys are what the server serves,
//     so they are anchored first, the same rule as the roster's grant check:
//     your own key from the worker; anyone else's against your signed pin. A
//     matching pin is 'pinned'; no pin yet is trusted on first use, saved, and
//     shown as 'first-seen'; a pin that mismatches, rolled back or does not
//     verify is never re-pinned over, and the post is 'unchecked' with the
//     reason. A failed read is 'unchecked', never 'invalid'.
//   - The decrypted `at` is whatever the author signed: a post whose time is not
//     on the sort key's day is flagged `timeSuspect`.
//   - An edited post (#45) is signed on the day of the edit, which the row serves
//     as `signedDay`; the signature is checked over that day. Whether it was
//     edited, and when, comes only from the decrypted `editedAt`, which must be
//     on that day and not before `at` (post-check's postTimeSuspect).
//   - A deleted post is served as its sort key alone, and shown as a placeholder
//     with no author: nothing is opened or checked for it.
//
// Order: the server pages newest sort key first, which is newest day first and
// random within a day, so each page is re-sorted within each day by the decrypted
// time, newest first, unreadable posts last. A day that runs over a page boundary
// is ordered within each page only.

import { ApiError } from '@/lib/api/auth'
import type { GroupDetail, ListPostsResponse, WireLivePost, WirePost } from '@/lib/api/groups'
import type { UserDetail } from '@/lib/api/users'
import { base64ToBytes, bytesToBase64 } from '@/lib/crypto/base64'
import type { OwnKeyHistory } from '@/lib/crypto/own-history'
import { evaluatePin, servedSigningKeySet, type PinRecord } from '@/lib/crypto/pin'
import {
  postTimeSuspect,
  sortKeyDay,
  type AuthorKeys,
  type SignatureVerdict,
} from '@/lib/crypto/post-check'
import { checkSignaturesOrUnchecked, type SignatureCheck } from '@/lib/crypto/signature-check'
import type { OpenedPost } from '@/lib/crypto/worker-protocol'
import { isLiveKeysError } from './runListGroups'

export interface ListPostsDeps {
  readonly getGroup: (groupId: string) => Promise<GroupDetail>
  /** The GENKEY# links for generations `from`..`to`-1; undefined when they could not be read. */
  readonly getChain: (
    groupId: string,
    from: number,
    to: number,
  ) => Promise<
    readonly { generation: number; wrapped: { nonce: string; ciphertext: string } }[] | undefined
  >
  readonly listPosts: (groupId: string, cursor?: string) => Promise<ListPostsResponse>
  readonly openPosts: (req: {
    readonly userId: string
    readonly groupId: string
    readonly generation: number
    readonly wrappedGroupKey: { kemCiphertext: string; nonce: string; ciphertext: string }
    readonly chain?: readonly {
      readonly generation: number
      readonly wrapped: { nonce: string; ciphertext: string }
    }[]
    readonly posts: readonly {
      readonly sortKey: string
      readonly generation: number
      readonly nonce: string
      readonly ciphertext: string
    }[]
  }) => Promise<readonly OpenedPost[]>
  /**
   * Checks a page's signatures (#407): the crypto worker's checkSignatures in
   * the app, so composite verification stays off the main thread.
   */
  readonly checkSignatures: (
    items: readonly SignatureCheck[],
  ) => Promise<readonly SignatureVerdict[]>
  readonly getUserDetail: (userId: string) => Promise<UserDetail>
  readonly selfUserId: string
  /** The caller's own CURRENT signing public key (base64), from the worker. */
  readonly ownSigningKey: () => Promise<string>
  readonly loadOwnKeyHistory?: (ownSigningKey: Uint8Array) => Promise<OwnKeyHistory | null>
  readonly listPins: () => Promise<readonly PinRecord[]>
  /** Signs and stores a pin (base64 keys). Rejects if it could not be saved. */
  readonly pinKeys: (
    pinnedUserId: string,
    signingPublicKeys: readonly string[],
    wrappingPublicKey: string,
    keyEpoch: number,
  ) => Promise<void>
}

/** What opening a set of served posts needs. */
type OpenPostsDeps = Pick<
  ListPostsDeps,
  'getChain' | 'openPosts' | 'selfUserId' | 'checkSignatures'
>

/** What anchoring an author's keys needs; the thread reader (runLoadThread) shares it. */
export type AuthorResolverDeps = Pick<
  ListPostsDeps,
  'getUserDetail' | 'selfUserId' | 'ownSigningKey' | 'loadOwnKeyHistory' | 'listPins' | 'pinKeys'
>

/** How an author's keys were anchored before their signature was checked. */
export type KeyAnchor = 'own' | 'pinned' | 'first-seen'

export type AuthorCheck =
  | {
      readonly kind: 'keys'
      readonly keys: AuthorKeys
      readonly anchor: KeyAnchor
      readonly username: string | null
    }
  | { readonly kind: 'unchecked'; readonly reason: string; readonly username: string | null }

export type PostSignature =
  | { readonly kind: 'valid' }
  | { readonly kind: 'invalid' }
  | { readonly kind: 'unchecked'; readonly reason: string }

export interface PostView {
  readonly sortKey: string
  /** The UTC day in the sort key. */
  readonly day: string
  readonly authorUserId: string
  /** Null for a deleted account or an author whose profile could not be read. */
  readonly authorName: string | null
  readonly content:
    | {
        readonly kind: 'opened'
        readonly title: string
        readonly body: string
        readonly at: string
        /** When it was last edited (#45), from the decrypted post alone; absent if never edited. */
        readonly editedAt?: string
        /** A decrypted time is off its day (postTimeSuspect), so neither is shown. */
        readonly timeSuspect: boolean
      }
    | { readonly kind: 'unreadable' }
  /** The day an edit was signed on, as served; absent for a post never edited. */
  readonly signedDay?: string
  readonly signature: PostSignature
  /** How the author's keys were anchored; absent when they were not (see signature). */
  readonly keyAnchor?: KeyAnchor
}

/** A deleted post (#45): its place in the list, and nothing about who wrote or deleted it. */
export interface DeletedPostView {
  readonly deleted: true
  readonly sortKey: string
  /** The UTC day in the sort key, or '' for a malformed one. */
  readonly day: string
}

export type PostEntry = PostView | DeletedPostView

export function isDeletedPost(entry: PostEntry): entry is DeletedPostView {
  return 'deleted' in entry
}

export type PageResult =
  | { readonly ok: true; readonly posts: readonly PostEntry[]; readonly nextCursor?: string }
  | {
      readonly ok: false
      readonly kind: 'notFound' | 'authRequired' | 'coldKeys' | 'chain' | 'failed'
    }

/**
 * Resolves each author's anchored keys once and remembers the answer for the
 * life of the resolver (one screen visit), so a long list reads each author a
 * single time. The pins and the caller's own key are read lazily, on the first
 * author who is not the caller.
 */
export function makeAuthorResolver(
  deps: AuthorResolverDeps,
): (userId: string) => Promise<AuthorCheck> {
  const cache = new Map<string, Promise<AuthorCheck>>()
  // Answers that came from a failed read, not from the keys: asked again next page.
  const transient = new WeakSet<AuthorCheck>()
  const couldNotRead = (reason: string, username: string | null): AuthorCheck => {
    const check: AuthorCheck = { kind: 'unchecked', reason, username }
    transient.add(check)
    return check
  }
  let ground:
    | Promise<{
        own: Uint8Array
        pins: Map<string, PinRecord>
        history: OwnKeyHistory | undefined
      }>
    | undefined
  const readGround = () => {
    ground ??= (async () => {
      const own = base64ToBytes(await deps.ownSigningKey())
      const pins = new Map((await deps.listPins()).map((p) => [p.pinnedUserId, p]))
      const history = (await deps.loadOwnKeyHistory?.(own)) ?? undefined
      return { own, pins, history }
    })()
    // A failed read is not remembered: the next author tries again.
    const attempt = ground
    attempt.catch(() => {
      if (ground === attempt) ground = undefined
    })
    return attempt
  }

  async function resolve(userId: string): Promise<AuthorCheck> {
    let served: UserDetail
    try {
      served = await deps.getUserDetail(userId)
    } catch {
      return couldNotRead('their keys could not be read', null)
    }
    const username = served.username === '' ? null : served.username
    const keys: AuthorKeys = {
      signingPublicKey: served.signingPublicKey,
      keyChanges: served.keyChanges,
    }
    let g: Awaited<ReturnType<typeof readGround>>
    try {
      g = await readGround()
    } catch {
      return couldNotRead('your own keys or saved keys could not be read', username)
    }
    if (userId === deps.selfUserId) {
      return sameKey(served.signingPublicKey, g.own)
        ? { kind: 'keys', keys, anchor: 'own', username }
        : {
            kind: 'unchecked',
            reason: 'the keys served for you are not the ones you hold',
            username,
          }
    }
    const verdict = evaluatePin({
      pinnerUserId: deps.selfUserId,
      pinnerSigningPublicKey: g.own,
      pinnerHistory: g.history,
      pinnedUserId: userId,
      pin: g.pins.get(userId),
      served,
    })
    if (verdict === 'match') return { kind: 'keys', keys, anchor: 'pinned', username }
    if (verdict === 'first-sight') {
      const set = servedSigningKeySet(served)
      if (set === null) {
        return { kind: 'unchecked', reason: 'the keys served for them are malformed', username }
      }
      try {
        await deps.pinKeys(
          userId,
          set.map(bytesToBase64),
          served.wrappingPublicKey,
          served.keyEpoch,
        )
      } catch {
        return couldNotRead(
          'their keys could not be saved, so nothing vouches for them yet',
          username,
        )
      }
      return { kind: 'keys', keys, anchor: 'first-seen', username }
    }
    return { kind: 'unchecked', reason: unanchoredReason(verdict), username }
  }

  return (userId) => {
    let found = cache.get(userId)
    if (found === undefined) {
      const attempt = resolve(userId).catch((): AuthorCheck =>
        couldNotRead('their keys could not be read', null),
      )
      found = attempt
      cache.set(userId, attempt)
      void attempt.then((check) => {
        if (transient.has(check) && cache.get(userId) === attempt) cache.delete(userId)
      })
    }
    return found
  }
}

function sameKey(b64: string, key: Uint8Array): boolean {
  try {
    const bytes = base64ToBytes(b64)
    return bytes.length === key.length && bytes.every((x, i) => x === key[i])
  } catch {
    return false
  }
}

function unanchoredReason(verdict: ReturnType<typeof evaluatePin>): string {
  switch (verdict) {
    case 'mismatch':
      return 'their keys changed since you saved them'
    case 'rollback':
      return 'the server shows older keys for them than you saw before'
    default:
      return 'the copy of their keys you saved does not verify'
  }
}

/** Loads, opens and checks one page of posts. Never throws. */
export async function loadPostsPage(
  deps: ListPostsDeps,
  resolveAuthor: (userId: string) => Promise<AuthorCheck>,
  groupId: string,
  cursor?: string,
): Promise<PageResult> {
  let detail: GroupDetail
  let page: ListPostsResponse
  try {
    ;[detail, page] = await Promise.all([deps.getGroup(groupId), deps.listPosts(groupId, cursor)])
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return { ok: false, kind: 'notFound' }
    if (err instanceof ApiError && err.status === 401) return { ok: false, kind: 'authRequired' }
    return { ok: false, kind: 'failed' }
  }
  if (detail.role === '' || detail.wrappedGroupKey === undefined) {
    return { ok: false, kind: 'notFound' }
  }
  const views = await viewsOf(deps, resolveAuthor, groupId, detail, page.posts)
  if (!views.ok) return views
  return {
    ok: true,
    posts: orderWithinDays(views.views),
    ...(page.nextCursor !== undefined && page.nextCursor !== '' && { nextCursor: page.nextCursor }),
  }
}

/**
 * Opens and checks posts as served, in the order given. A tombstone has no ciphertext
 * or author, and its generation is served as 0, which must not pull the key chain back
 * to the group's first generation.
 */
async function viewsOf(
  deps: OpenPostsDeps,
  resolveAuthor: (userId: string) => Promise<AuthorCheck>,
  groupId: string,
  detail: GroupDetail,
  posts: readonly WirePost[],
): Promise<
  { readonly ok: true; readonly views: readonly PostEntry[] } | Extract<PageResult, { ok: false }>
> {
  const live = posts.filter((p): p is WireLivePost => p.deleted !== true)
  const attempt = await openAll(deps, detail, groupId, live)
  if (!attempt.ok) return attempt
  const opened = new Map(live.map((p, i) => [p, attempt.opened[i]!] as const))
  const authors = await Promise.all(
    [...new Set(live.map((p) => p.authorUserId))].map(
      async (id) => [id, await resolveAuthor(id)] as const,
    ),
  )
  const byAuthor = new Map(authors)
  // One worker call for the page's signatures; an author whose keys were not
  // read is unchecked without one.
  const checked = live.filter((p) => byAuthor.get(p.authorUserId)!.kind !== 'unchecked')
  const verdicts = await checkSignaturesOrUnchecked(
    deps.checkSignatures,
    checked.map((p): SignatureCheck => {
      const author = byAuthor.get(p.authorUserId)!
      return {
        kind: 'post',
        input: {
          groupId,
          authorUserId: p.authorUserId,
          sortKey: p.sortKey,
          generation: p.generation,
          ciphertext: p.ciphertext,
          signature: p.signature,
          signedDay: p.signedDay,
          author: author.kind === 'keys' ? author.keys : undefined,
        },
      }
    }),
  )
  const verdictOf = new Map(checked.map((p, i) => [p, verdicts[i]!] as const))
  return {
    ok: true,
    views: posts.map((p): PostEntry => {
      if (p.deleted === true) {
        return { deleted: true, sortKey: p.sortKey, day: sortKeyDay(p.sortKey) ?? '' }
      }
      const author = byAuthor.get(p.authorUserId)!
      const signature: PostSignature =
        author.kind === 'unchecked'
          ? { kind: 'unchecked', reason: author.reason }
          : verdictOf.get(p)!
      return viewOf(p, opened.get(p)!, author, signature)
    }),
  }
}

/** What loadPost needs: the list's deps, with a single read in place of the list. */
export type LoadPostDeps = Omit<ListPostsDeps, 'listPosts'> & {
  readonly getPost: (postId: string) => Promise<WirePost>
}

export type PostResult =
  { readonly ok: true; readonly post: PostEntry } | Extract<PageResult, { ok: false }>

/**
 * Loads, opens and checks one post by its id (#318), the way a page of the list
 * does, for the thread page. Never throws.
 */
export async function loadPost(
  deps: LoadPostDeps,
  resolveAuthor: (userId: string) => Promise<AuthorCheck>,
  groupId: string,
  postId: string,
): Promise<PostResult> {
  let detail: GroupDetail
  let wire: WirePost
  try {
    ;[detail, wire] = await Promise.all([deps.getGroup(groupId), deps.getPost(postId)])
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return { ok: false, kind: 'notFound' }
    if (err instanceof ApiError && err.status === 401) return { ok: false, kind: 'authRequired' }
    return { ok: false, kind: 'failed' }
  }
  if (detail.role === '' || detail.wrappedGroupKey === undefined) {
    return { ok: false, kind: 'notFound' }
  }
  const views = await viewsOf(deps, resolveAuthor, groupId, detail, [wire])
  if (!views.ok) return views
  return { ok: true, post: views.views[0]! }
}

async function openAll(
  deps: OpenPostsDeps,
  detail: GroupDetail,
  groupId: string,
  posts: readonly WireLivePost[],
): Promise<
  { readonly ok: true; readonly opened: readonly OpenedPost[] } | Extract<PageResult, { ok: false }>
> {
  if (posts.length === 0) return { ok: true, opened: [] }
  const oldest = Math.min(...posts.map((p) => p.generation))
  let chain: Awaited<ReturnType<ListPostsDeps['getChain']>> = []
  if (oldest < detail.generation) {
    chain = await deps.getChain(groupId, oldest, detail.generation)
    // A failed read of the chain is not a post that does not open.
    if (chain === undefined) return { ok: false, kind: 'chain' }
  }
  try {
    const opened = await deps.openPosts({
      userId: deps.selfUserId,
      groupId,
      generation: detail.generation,
      wrappedGroupKey: detail.wrappedGroupKey!,
      ...(chain.length > 0 && { chain }),
      posts: posts.map((p) => ({
        sortKey: p.sortKey,
        generation: p.generation,
        nonce: p.nonce,
        ciphertext: p.ciphertext,
      })),
    })
    return { ok: true, opened }
  } catch (err) {
    return { ok: false, kind: isLiveKeysError(err) ? 'coldKeys' : 'failed' }
  }
}

function viewOf(
  p: WireLivePost,
  o: OpenedPost,
  author: AuthorCheck,
  signature: PostSignature,
): PostView {
  const day = sortKeyDay(p.sortKey) ?? ''
  return {
    sortKey: p.sortKey,
    day,
    authorUserId: p.authorUserId,
    authorName: author.username,
    content:
      o.kind === 'opened'
        ? {
            kind: 'opened',
            title: o.title,
            body: o.body,
            at: o.at,
            ...(o.editedAt !== undefined && { editedAt: o.editedAt }),
            timeSuspect: postTimeSuspect({
              sortKey: p.sortKey,
              signedDay: p.signedDay,
              at: o.at,
              editedAt: o.editedAt,
            }),
          }
        : { kind: 'unreadable' },
    ...(p.signedDay !== undefined && { signedDay: p.signedDay }),
    signature,
    ...(author.kind === 'keys' && { keyAnchor: author.anchor }),
  }
}

function trustRank(v: PostEntry): number {
  if (isDeletedPost(v)) return 3
  if (v.content.kind === 'unreadable') return 2
  return v.content.timeSuspect ? 1 : 0
}

/**
 * Keeps the server's day order; inside a day, posts with a trusted time newest
 * first, then posts whose time is suspect, then unreadable ones, then deleted
 * ones (they have no time to place them by).
 */
function orderWithinDays(views: readonly PostEntry[]): PostEntry[] {
  const days: PostEntry[][] = []
  for (const v of views) {
    const last = days[days.length - 1]
    if (last !== undefined && last[0]!.day === v.day) last.push(v)
    else days.push([v])
  }
  return days.flatMap((group) =>
    group
      .map((v, i) => ({ v, i }))
      .sort((a, b) => {
        const ra = trustRank(a.v)
        const rb = trustRank(b.v)
        if (ra !== rb) return ra - rb
        // Only a trusted time orders posts; a suspect one keeps the served order.
        // A post is placed by when it was written, never by when it was edited.
        const ca = isDeletedPost(a.v) ? undefined : a.v.content
        const cb = isDeletedPost(b.v) ? undefined : b.v.content
        if (ca?.kind === 'opened' && cb?.kind === 'opened' && ra === 0 && ca.at !== cb.at) {
          return ca.at < cb.at ? 1 : -1
        }
        return a.i - b.i
      })
      .map((x) => x.v),
  )
}
