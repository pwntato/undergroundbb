import { describe, expect, it, vi } from 'vitest'
import { runSignatureChecks, type SignatureCheck } from '@/lib/crypto/signature-check'
import { ApiError } from '@/lib/api/auth'
import type { GroupDetail, WireLivePost, WirePost } from '@/lib/api/groups'
import type { UserDetail } from '@/lib/api/users'
import { bytesToBase64 } from '@/lib/crypto/base64'
import { SigningContext } from '@/lib/crypto/signing-context'
import { type CompositeSigningKey, compositeSign } from '@/lib/crypto/composite'
import { signedPayload } from '@/lib/crypto/payload'
import { keySetDigest, pinPayload, type PinRecord } from '@/lib/crypto/pin'
import type { OpenedPost } from '@/lib/crypto/worker-protocol'
import {
  isDeletedPost,
  loadPostsPage,
  makeAuthorResolver,
  type ListPostsDeps,
  type PostView,
} from './runListPosts'
import { fixedWrappingPublicKey, testSigningKey } from '@/lib/crypto/identity.testkit'
import { pinDigestB64 } from '@/lib/crypto/pin.testkit'

const GROUP = 'a0000000-0000-4000-8000-000000000001'
const ME = 'b0000000-0000-4000-8000-000000000002'
const ALICE = 'c0000000-0000-4000-8000-000000000003'
const b64 = bytesToBase64
const me = testSigningKey()
const aliceKey = testSigningKey()
const WRAP = fixedWrappingPublicKey(5)

const WRAPPED = { kemCiphertext: 'e', nonce: 'n', ciphertext: 'c' }
const DETAIL = {
  groupId: GROUP,
  role: 'member',
  generation: 0,
  wrappedGroupKey: WRAPPED,
} as unknown as GroupDetail

function detailOf(id: string, key: CompositeSigningKey, username: string): UserDetail {
  return {
    userId: id,
    username,
    signingPublicKey: b64(key.publicKey),
    wrappingPublicKey: b64(WRAP),
    supersededSigningKeys: [],
    keyEpoch: 0,
    keyChanges: [],
  }
}

function pinOf(id: string, key: CompositeSigningKey, signer: CompositeSigningKey = me): PinRecord {
  const payload = pinPayload(
    ME,
    id,
    me.publicKey,
    WRAP,
    keySetDigest([key.publicKey]),
    0,
    '2026-10-01',
  )
  return {
    pinnedUserId: id,
    signingKeySetDigest: pinDigestB64([b64(key.publicKey)]),
    wrappingPublicKey: b64(WRAP),
    pinnerSigningPublicKey: b64(me.publicKey),
    signature: b64(compositeSign(signer, SigningContext.Pin, payload)),
    keyEpoch: 0,
    signedDay: '2026-10-01',
  }
}

let counter = 0
function wirePost(
  author: string,
  key: CompositeSigningKey,
  day: string,
  over: { generation?: number; signedGeneration?: number; signedDay?: string } = {},
): WireLivePost {
  counter += 1
  const sortKey = `POST#${day}#${counter.toString(16).padStart(16, '0')}`
  const ciphertext = new Uint8Array(60).fill(counter)
  const generation = over.generation ?? 0
  const payload = signedPayload(
    author,
    GROUP,
    sortKey,
    over.signedGeneration ?? generation,
    over.signedDay ?? day,
    ciphertext,
  )
  return {
    sortKey,
    authorUserId: author,
    generation,
    nonce: b64(new Uint8Array(12)),
    ciphertext: b64(ciphertext),
    signature: b64(compositeSign(key, SigningContext.Post, payload)),
    ...(over.signedDay !== undefined && { signedDay: over.signedDay }),
  }
}

/** A deleted post exactly as the server serves one: every field but the sort key empty. */
function tombstone(day: string): WirePost {
  counter += 1
  return {
    sortKey: `POST#${day}#${counter.toString(16).padStart(16, '0')}`,
    authorUserId: '',
    generation: 0,
    nonce: '',
    ciphertext: '',
    signature: '',
    deleted: true,
  } as unknown as WirePost
}

const opened = (at: string, title = 't'): OpenedPost => ({ kind: 'opened', title, body: 'b', at })

interface World {
  posts: WirePost[]
  nextCursor?: string
  open?: (p: WireLivePost) => OpenedPost
  users?: Record<string, UserDetail>
  pins?: PinRecord[]
}

type Mocked = Record<
  'getGroup' | 'getChain' | 'listPosts' | 'openPosts' | 'getUserDetail' | 'listPins' | 'pinKeys',
  ReturnType<typeof vi.fn>
>

function depsFor(w: World): ListPostsDeps & Mocked {
  const users = w.users ?? {
    [ME]: detailOf(ME, me, 'me'),
    [ALICE]: detailOf(ALICE, aliceKey, 'alice'),
  }
  return {
    getGroup: vi.fn().mockResolvedValue(DETAIL),
    getChain: vi.fn().mockResolvedValue([]),
    listPosts: vi.fn().mockResolvedValue({
      posts: w.posts,
      ...(w.nextCursor !== undefined && { nextCursor: w.nextCursor }),
    }),
    openPosts: vi.fn().mockImplementation(async (req: { posts: { sortKey: string }[] }) =>
      req.posts.map((rp) => {
        const p = w.posts.find((x) => x.sortKey === rp.sortKey)!
        if (p.deleted === true) throw new Error(`opened a tombstone ${p.sortKey}`)
        return w.open ? w.open(p) : opened(`${p.sortKey.slice(5, 15)}T12:00:00.000Z`)
      }),
    ),
    // The worker's check, run inline (#407).
    checkSignatures: vi
      .fn()
      .mockImplementation(async (items: readonly SignatureCheck[]) => runSignatureChecks(items)),
    getUserDetail: vi.fn().mockImplementation(async (id: string) => {
      const u = users[id]
      if (u === undefined) throw new ApiError(404, 'no such user')
      return u
    }),
    selfUserId: ME,
    ownSigningKey: vi.fn().mockResolvedValue(b64(me.publicKey)),
    listPins: vi.fn().mockResolvedValue(w.pins ?? [pinOf(ALICE, aliceKey)]),
    pinKeys: vi.fn().mockResolvedValue(undefined),
  }
}

async function load(w: World, cursor?: string) {
  const deps = depsFor(w)
  const res = await loadPostsPage(deps, makeAuthorResolver(deps), GROUP, cursor)
  return { res, deps }
}

function entries(res: Awaited<ReturnType<typeof load>>['res']) {
  if (!res.ok) throw new Error(`expected a page, got ${res.kind}`)
  return res.posts
}

/** The page's posts, none of them deleted. */
function views(res: Awaited<ReturnType<typeof load>>['res']): PostView[] {
  return entries(res).map((p) => {
    if (isDeletedPost(p)) throw new Error(`unexpected tombstone ${p.sortKey}`)
    return p
  })
}

describe('loadPostsPage', () => {
  it('opens posts, checks the signature under anchored keys, and says how the keys were anchored', async () => {
    const mine = wirePost(ME, me, '2026-10-28')
    const hers = wirePost(ALICE, aliceKey, '2026-10-28')
    const { res } = await load({ posts: [mine, hers] })
    const [a, b] = views(res)
    expect(a).toMatchObject({
      authorName: 'me',
      signature: { kind: 'valid' },
      keyAnchor: 'own',
      content: { kind: 'opened', timeSuspect: false },
    })
    expect(b).toMatchObject({
      authorName: 'alice',
      signature: { kind: 'valid' },
      keyAnchor: 'pinned',
    })
  })

  it('checks the page in one worker call and shows the verdicts it returns (#407)', async () => {
    const posts = [wirePost(ME, me, '2026-10-28'), wirePost(ALICE, aliceKey, '2026-10-28')]
    const deps = depsFor({ posts })
    // Not the inline check: a verdict only the dep could have produced.
    vi.mocked(deps.checkSignatures).mockResolvedValue([{ kind: 'invalid' }, { kind: 'valid' }])
    const res = await loadPostsPage(deps, makeAuthorResolver(deps), GROUP)
    expect(deps.checkSignatures).toHaveBeenCalledTimes(1)
    const items = vi.mocked(deps.checkSignatures).mock.calls[0]![0]
    expect(items.map((i) => [i.kind, i.input.authorUserId])).toEqual([
      ['post', ME],
      ['post', ALICE],
    ])
    expect(views(res).map((v) => v.signature)).toEqual([{ kind: 'invalid' }, { kind: 'valid' }])
  })

  it('is unchecked, never valid or invalid, when the worker check fails (#407)', async () => {
    const posts = [wirePost(ME, me, '2026-10-28'), wirePost(ALICE, aliceKey, '2026-10-28')]
    for (const fail of [
      () => Promise.reject(new Error('worker crashed')),
      () => Promise.resolve([{ kind: 'valid' } as const]), // one verdict for two posts
    ]) {
      const deps = depsFor({ posts })
      vi.mocked(deps.checkSignatures).mockImplementation(fail)
      const res = await loadPostsPage(deps, makeAuthorResolver(deps), GROUP)
      expect(views(res).map((v) => v.signature)).toEqual([
        { kind: 'unchecked', reason: 'the signature check did not run' },
        { kind: 'unchecked', reason: 'the signature check did not run' },
      ])
    }
  })

  it('sends no check for a post whose author keys were not read (#407)', async () => {
    const posts = [wirePost(ME, me, '2026-10-28'), wirePost(ALICE, aliceKey, '2026-10-28')]
    const deps = depsFor({ posts, users: { [ME]: detailOf(ME, me, 'me') } })
    const res = await loadPostsPage(deps, makeAuthorResolver(deps), GROUP)
    const items = vi.mocked(deps.checkSignatures).mock.calls[0]![0]
    expect(items.map((i) => i.input.authorUserId)).toEqual([ME])
    expect(views(res).map((v) => v.signature.kind)).toEqual(['valid', 'unchecked'])
  })

  it('pins an author seen for the first time once, and says so', async () => {
    const p1 = wirePost(ALICE, aliceKey, '2026-10-28')
    const p2 = wirePost(ALICE, aliceKey, '2026-10-28')
    const { res, deps } = await load({ posts: [p1, p2], pins: [] })
    expect(views(res).map((v) => v.keyAnchor)).toEqual(['first-seen', 'first-seen'])
    expect(views(res).every((v) => v.signature.kind === 'valid')).toBe(true)
    expect(deps.pinKeys).toHaveBeenCalledTimes(1)
    expect(deps.pinKeys).toHaveBeenCalledWith(ALICE, [b64(aliceKey.publicKey)], b64(WRAP), 0)
    expect(deps.getUserDetail).toHaveBeenCalledTimes(1)
  })

  it('never re-pins over a changed key and does not check a post under it', async () => {
    const stale = testSigningKey()
    const post = wirePost(ALICE, aliceKey, '2026-10-28')
    const { res, deps } = await load({ posts: [post], pins: [pinOf(ALICE, stale)] })
    const [v] = views(res)
    expect(v!.signature).toEqual({
      kind: 'unchecked',
      reason: 'their keys changed since you saved them',
    })
    expect(v!.keyAnchor).toBeUndefined()
    expect(deps.pinKeys).not.toHaveBeenCalled()
    // The post itself is still shown: the reader is told it could not vouch for the author.
    expect(v!.content.kind).toBe('opened')
  })

  it('treats a pin that does not verify as unchecked, not as a match', async () => {
    const forged = pinOf(ALICE, aliceKey, testSigningKey())
    const { res } = await load({ posts: [wirePost(ALICE, aliceKey, '2026-10-28')], pins: [forged] })
    expect(views(res)[0]!.signature).toMatchObject({ kind: 'unchecked' })
  })

  it('is unchecked when a first-seen pin cannot be saved', async () => {
    const deps = depsFor({ posts: [wirePost(ALICE, aliceKey, '2026-10-28')], pins: [] })
    deps.pinKeys.mockRejectedValue(new Error('storage'))
    const res = await loadPostsPage(deps, makeAuthorResolver(deps), GROUP)
    expect(views(res)[0]!.signature).toMatchObject({ kind: 'unchecked' })
  })

  it('flags a signature that does not verify under the anchored keys', async () => {
    const imposter = testSigningKey()
    const forged = wirePost(ALICE, imposter, '2026-10-28')
    const wrongGeneration = wirePost(ALICE, aliceKey, '2026-10-28', { signedGeneration: 3 })
    const { res } = await load({ posts: [forged, wrongGeneration] })
    expect(views(res).map((v) => v.signature.kind)).toEqual(['invalid', 'invalid'])
  })

  it('flags a post whose decrypted time is not on the sort key’s day, and still checks its signature', async () => {
    const post = wirePost(ALICE, aliceKey, '2026-10-28')
    const { res } = await load({ posts: [post], open: () => opened('2026-10-29T00:00:00.000Z') })
    expect(views(res)[0]).toMatchObject({
      content: { kind: 'opened', timeSuspect: true },
      signature: { kind: 'valid' },
    })
  })

  it('shows a post that does not open as unreadable, without touching its signature verdict', async () => {
    const post = wirePost(ALICE, aliceKey, '2026-10-28')
    const { res } = await load({ posts: [post], open: () => ({ kind: 'unreadable' }) })
    expect(views(res)[0]).toMatchObject({
      content: { kind: 'unreadable' },
      signature: { kind: 'valid' },
    })
  })

  it('is unchecked, never invalid, when an author’s keys cannot be read', async () => {
    const post = wirePost(ALICE, aliceKey, '2026-10-28')
    const { res } = await load({ posts: [post], users: { [ME]: detailOf(ME, me, 'me') } })
    const [v] = views(res)
    expect(v!.signature).toEqual({ kind: 'unchecked', reason: 'their keys could not be read' })
    expect(v!.authorName).toBeNull()
  })

  it('is unchecked when the keys served for you are not the ones you hold', async () => {
    const post = wirePost(ME, me, '2026-10-28')
    const swapped = detailOf(ME, testSigningKey(), 'me')
    const { res } = await load({ posts: [post], users: { [ME]: swapped } })
    expect(views(res)[0]!.signature).toMatchObject({ kind: 'unchecked' })
  })

  it('is unchecked when your own key or your pins cannot be read', async () => {
    const deps = depsFor({ posts: [wirePost(ALICE, aliceKey, '2026-10-28')] })
    deps.listPins.mockRejectedValue(new Error('down'))
    const res = await loadPostsPage(deps, makeAuthorResolver(deps), GROUP)
    expect(views(res)[0]!.signature).toMatchObject({ kind: 'unchecked' })
  })

  it('tries again on the next author after your own keys or pins could not be read', async () => {
    const deps = depsFor({ posts: [], pins: [pinOf(ALICE, aliceKey)] })
    deps.listPins.mockRejectedValueOnce(new Error('blip'))
    const resolve = makeAuthorResolver(deps)
    const first = await resolve(ALICE)
    expect(first).toMatchObject({ kind: 'unchecked' })
    const again = await resolve(ALICE)
    expect(again).toMatchObject({ kind: 'keys', anchor: 'pinned' })
    expect(deps.listPins).toHaveBeenCalledTimes(2)
  })

  it('tries an author again after their keys could not be read, and keeps a changed key refused', async () => {
    const deps = depsFor({ posts: [], pins: [pinOf(ALICE, testSigningKey())] })
    deps.getUserDetail.mockRejectedValueOnce(new Error('blip'))
    const resolve = makeAuthorResolver(deps)
    expect(await resolve(ALICE)).toMatchObject({ kind: 'unchecked', username: null })
    // The second try reads the keys, which differ from the pin: refused, and remembered.
    expect(await resolve(ALICE)).toMatchObject({
      kind: 'unchecked',
      reason: expect.stringContaining('changed'),
    })
    await resolve(ALICE)
    expect(deps.getUserDetail).toHaveBeenCalledTimes(2)
  })

  it('sorts a post with a suspect time after the trusted ones and before unreadable', async () => {
    const trusted = wirePost(ALICE, aliceKey, '2026-10-28')
    const suspect = wirePost(ALICE, aliceKey, '2026-10-28')
    const unreadable = wirePost(ALICE, aliceKey, '2026-10-28')
    const at: Record<string, OpenedPost> = {
      [trusted.sortKey]: opened('2026-10-28T01:00:00.000Z'),
      [suspect.sortKey]: opened('2026-10-28T23:00:00.000Z'),
      [unreadable.sortKey]: { kind: 'unreadable' },
    }
    // The suspect post claims a later time than the trusted one; its time is not on the day.
    at[suspect.sortKey] = opened('9999-12-31T23:59:59.000Z')
    const { res } = await load({
      posts: [unreadable, suspect, trusted],
      open: (p) => at[p.sortKey]!,
    })
    expect(views(res).map((v) => v.sortKey)).toEqual([
      trusted.sortKey,
      suspect.sortKey,
      unreadable.sortKey,
    ])
  })

  it('orders by day as served, and within a day by the decrypted time, unreadable last', async () => {
    const d2a = wirePost(ALICE, aliceKey, '2026-10-29')
    const d2b = wirePost(ALICE, aliceKey, '2026-10-29')
    const d2c = wirePost(ALICE, aliceKey, '2026-10-29')
    const d1a = wirePost(ALICE, aliceKey, '2026-10-28')
    const d1b = wirePost(ALICE, aliceKey, '2026-10-28')
    const at: Record<string, OpenedPost> = {
      [d2a.sortKey]: opened('2026-10-29T08:00:00.000Z'),
      [d2b.sortKey]: { kind: 'unreadable' },
      [d2c.sortKey]: opened('2026-10-29T20:00:00.000Z'),
      [d1a.sortKey]: opened('2026-10-28T01:00:00.000Z'),
      [d1b.sortKey]: opened('2026-10-28T23:00:00.000Z'),
    }
    const { res } = await load({
      posts: [d2a, d2b, d2c, d1a, d1b],
      open: (p) => at[p.sortKey]!,
    })
    expect(views(res).map((v) => v.sortKey)).toEqual([
      d2c.sortKey,
      d2a.sortKey,
      d2b.sortKey,
      d1b.sortKey,
      d1a.sortKey,
    ])
  })

  it('passes the cursor through and reports the next one', async () => {
    const { res, deps } = await load(
      {
        posts: [wirePost(ALICE, aliceKey, '2026-10-28')],
        nextCursor: 'POST#2026-10-28#0000000000000001',
      },
      'POST#2026-10-29#0000000000000009',
    )
    expect(deps.listPosts).toHaveBeenCalledWith(GROUP, 'POST#2026-10-29#0000000000000009')
    expect(res.ok && res.nextCursor).toBe('POST#2026-10-28#0000000000000001')
  })

  it('is an empty page, without opening anything, when there are no posts', async () => {
    const { res, deps } = await load({ posts: [] })
    expect(res).toEqual({ ok: true, posts: [] })
    expect(deps.openPosts).not.toHaveBeenCalled()
  })

  it('fetches the chain back to the oldest post only when one is older than the caller’s key', async () => {
    const old = wirePost(ALICE, aliceKey, '2026-10-27', { generation: 1 })
    const fresh = wirePost(ALICE, aliceKey, '2026-10-28', { generation: 3 })
    const deps = depsFor({ posts: [fresh, old] })
    deps.getGroup.mockResolvedValue({ ...DETAIL, generation: 3 })
    const link = { generation: 1, wrapped: { nonce: 'n', ciphertext: 'c' } }
    deps.getChain.mockResolvedValue([link])
    await loadPostsPage(deps, makeAuthorResolver(deps), GROUP)
    expect(deps.getChain).toHaveBeenCalledWith(GROUP, 1, 3)
    expect(deps.openPosts.mock.calls[0]![0]).toMatchObject({ generation: 3, chain: [link] })

    const same = depsFor({ posts: [fresh] })
    same.getGroup.mockResolvedValue({ ...DETAIL, generation: 3 })
    await loadPostsPage(same, makeAuthorResolver(same), GROUP)
    expect(same.getChain).not.toHaveBeenCalled()
  })

  it('reports a chain that could not be read, instead of calling every old post unreadable', async () => {
    const old = wirePost(ALICE, aliceKey, '2026-10-27', { generation: 0 })
    const deps = depsFor({ posts: [old] })
    deps.getGroup.mockResolvedValue({ ...DETAIL, generation: 2 })
    deps.getChain.mockResolvedValue(undefined)
    expect(await loadPostsPage(deps, makeAuthorResolver(deps), GROUP)).toEqual({
      ok: false,
      kind: 'chain',
    })
    expect(deps.openPosts).not.toHaveBeenCalled()
  })

  it('maps the failures to a kind the screen can word', async () => {
    const post = wirePost(ALICE, aliceKey, '2026-10-28')
    for (const [err, kind] of [
      [new ApiError(404, 'x'), 'notFound'],
      [new ApiError(401, 'x'), 'authRequired'],
      [new ApiError(500, 'x'), 'failed'],
      [new Error('boom'), 'failed'],
    ] as const) {
      const deps = depsFor({ posts: [post] })
      deps.listPosts.mockRejectedValue(err)
      expect(await loadPostsPage(deps, makeAuthorResolver(deps), GROUP)).toEqual({
        ok: false,
        kind,
      })
    }
    const cold = depsFor({ posts: [post] })
    cold.openPosts.mockRejectedValue(new Error('worker: no live keys cached -- log in'))
    expect(await loadPostsPage(cold, makeAuthorResolver(cold), GROUP)).toEqual({
      ok: false,
      kind: 'coldKeys',
    })
    const broken = depsFor({ posts: [post] })
    broken.openPosts.mockRejectedValue(new Error('unwrap failed'))
    expect(await loadPostsPage(broken, makeAuthorResolver(broken), GROUP)).toEqual({
      ok: false,
      kind: 'failed',
    })
    const gone = depsFor({ posts: [post] })
    gone.getGroup.mockResolvedValue({ ...DETAIL, role: '' })
    expect(await loadPostsPage(gone, makeAuthorResolver(gone), GROUP)).toEqual({
      ok: false,
      kind: 'notFound',
    })
  })

  it('remembers an author across pages through the same resolver', async () => {
    const deps = depsFor({ posts: [wirePost(ALICE, aliceKey, '2026-10-28')], pins: [] })
    const resolve = makeAuthorResolver(deps)
    await loadPostsPage(deps, resolve, GROUP)
    await loadPostsPage(deps, resolve, GROUP)
    expect(deps.getUserDetail).toHaveBeenCalledTimes(1)
    expect(deps.pinKeys).toHaveBeenCalledTimes(1)
  })

  describe('deleted posts (#45)', () => {
    it('shows a tombstone as its place alone, opening and checking nothing for it', async () => {
      const gone = tombstone('2026-10-28')
      const kept = wirePost(ALICE, aliceKey, '2026-10-28')
      const { res, deps } = await load({ posts: [gone, kept] })
      const page = entries(res)
      expect(page).toEqual([
        expect.objectContaining({ sortKey: kept.sortKey, authorName: 'alice' }),
        { deleted: true, sortKey: gone.sortKey, day: '2026-10-28' },
      ])
      expect(
        deps.openPosts.mock.calls[0]![0].posts.map((p: { sortKey: string }) => p.sortKey),
      ).toEqual([kept.sortKey])
      // The tombstone's empty author is never looked up.
      expect(deps.getUserDetail).not.toHaveBeenCalledWith('')
    })

    it('orders a tombstone after the readable, suspect and unreadable posts of its day', async () => {
      const gone = tombstone('2026-10-28')
      const good = wirePost(ALICE, aliceKey, '2026-10-28')
      const bad = wirePost(ALICE, aliceKey, '2026-10-28')
      const older = wirePost(ALICE, aliceKey, '2026-10-27')
      const { res } = await load({
        posts: [gone, bad, good, older],
        open: (p) =>
          p === bad ? { kind: 'unreadable' } : opened(`${p.sortKey.slice(5, 15)}T12:00:00.000Z`),
      })
      expect(entries(res).map((p) => p.sortKey)).toEqual([
        good.sortKey,
        bad.sortKey,
        gone.sortKey,
        older.sortKey,
      ])
    })

    it("does not let a tombstone's served generation 0 pull the key chain back", async () => {
      const deps = depsFor({
        posts: [
          tombstone('2026-10-28'),
          wirePost(ALICE, aliceKey, '2026-10-28', { generation: 3 }),
        ],
      })
      deps.getGroup.mockResolvedValue({ ...DETAIL, generation: 3 })
      const res = await loadPostsPage(deps, makeAuthorResolver(deps), GROUP)
      expect(res.ok).toBe(true)
      expect(deps.getChain).not.toHaveBeenCalled()
    })

    it('opens nothing for a page of nothing but tombstones', async () => {
      const gone = tombstone('2026-10-28')
      const { res, deps } = await load({ posts: [gone] })
      expect(entries(res)).toEqual([{ deleted: true, sortKey: gone.sortKey, day: '2026-10-28' }])
      expect(deps.openPosts).not.toHaveBeenCalled()
    })
  })

  describe('edited posts (#45)', () => {
    const EDIT_DAY = '2026-10-30'
    const editedOpen =
      (editedAt: string) =>
      (p: WireLivePost): OpenedPost => ({
        kind: 'opened',
        title: 't',
        body: 'b',
        at: `${p.sortKey.slice(5, 15)}T12:00:00.000Z`,
        editedAt,
      })

    it('checks the signature over the served signedDay and passes editedAt through', async () => {
      const post = wirePost(ALICE, aliceKey, '2026-10-28', { signedDay: EDIT_DAY })
      const { res } = await load({ posts: [post], open: editedOpen(`${EDIT_DAY}T08:00:00.000Z`) })
      const [v] = views(res)
      expect(v!.signature).toEqual({ kind: 'valid' })
      expect(v!.signedDay).toBe(EDIT_DAY)
      expect(v!.content).toEqual({
        kind: 'opened',
        title: 't',
        body: 'b',
        at: '2026-10-28T12:00:00.000Z',
        editedAt: `${EDIT_DAY}T08:00:00.000Z`,
        timeSuspect: false,
      })
    })

    it('is invalid when the row does not serve the day the edit signed', async () => {
      const post = wirePost(ALICE, aliceKey, '2026-10-28', { signedDay: EDIT_DAY })
      const { signedDay: _dropped, ...withoutDay } = post
      const { res } = await load({
        posts: [withoutDay],
        open: editedOpen(`${EDIT_DAY}T08:00:00.000Z`),
      })
      expect(views(res)[0]!.signature).toEqual({ kind: 'invalid' })
    })

    it('flags an editedAt off the signed day as suspect', async () => {
      const post = wirePost(ALICE, aliceKey, '2026-10-28', { signedDay: EDIT_DAY })
      const { res } = await load({ posts: [post], open: editedOpen('2026-10-29T08:00:00.000Z') })
      const [v] = views(res)
      expect(v!.signature).toEqual({ kind: 'valid' })
      expect(v!.content).toMatchObject({ timeSuspect: true })
    })

    it('shows no edit for a version 1 post, even with a signedDay on the row', async () => {
      const post = wirePost(ALICE, aliceKey, '2026-10-28', { signedDay: EDIT_DAY })
      const { res } = await load({ posts: [post] })
      const [v] = views(res)
      expect(v!.signature).toEqual({ kind: 'valid' })
      expect(v!.content.kind === 'opened' && 'editedAt' in v!.content).toBe(false)
      expect(v!.content).toMatchObject({ timeSuspect: false })
    })
  })
})
