import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  DETAIL_COMPLETION_CONCURRENCY,
  USER_BATCH_SIZE,
  getUsers,
  getUsersBatch,
  type UserProjection,
} from './users'

const user = (userId: string): UserProjection => ({
  userId,
  username: `name-${userId}`,
  signingPublicKey: '',
  wrappingPublicKey: '',
  supersededSigningKeys: [],
  keyEpoch: 0,
})

function response(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: '',
    json: () => Promise.resolve(body),
  }
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('getUsers', () => {
  it('asks once for a small set, deduplicated, and keys the answer by id', async () => {
    const fetchMock = vi.fn((_url: string, init: RequestInit) => {
      const { ids } = JSON.parse(init.body as string) as { ids: string[] }
      return Promise.resolve(response(200, { users: ids.filter((i) => i !== 'gone').map(user) }))
    })
    vi.stubGlobal('fetch', fetchMock)
    const got = await getUsers(['a', 'b', 'a', 'gone'])
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/users:batch')
    expect([...got.keys()].sort()).toEqual(['a', 'b'])
  })

  it('splits a large roster at the cap: 250 ids is 3 requests', async () => {
    const sizes: number[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn((_url: string, init: RequestInit) => {
        const { ids } = JSON.parse(init.body as string) as { ids: string[] }
        sizes.push(ids.length)
        return Promise.resolve(response(200, { users: ids.map(user) }))
      }),
    )
    const ids = Array.from({ length: 250 }, (_, i) => `id${i}`)
    const got = await getUsers(ids)
    expect(sizes).toEqual([USER_BATCH_SIZE, USER_BATCH_SIZE, 50])
    expect(got.size).toBe(250)
  })

  it('leaves the ids of a failed request absent without throwing, and keeps the others', async () => {
    let call = 0
    vi.stubGlobal(
      'fetch',
      vi.fn((_url: string, init: RequestInit) => {
        const { ids } = JSON.parse(init.body as string) as { ids: string[] }
        return Promise.resolve(
          ++call <= 2
            ? response(503, { error: 'try again' })
            : response(200, { users: ids.map(user) }),
        )
      }),
    )
    const ids = Array.from({ length: 150 }, (_, i) => `id${i}`)
    const got = await getUsers(ids)
    expect(got.has('id0')).toBe(false)
    expect(got.has('id100')).toBe(true)
    expect(got.size).toBe(50)
  })

  it('retries a 503 chunk once and keeps the result when the retry works', async () => {
    let call = 0
    const fetchMock = vi.fn((_url: string, init: RequestInit) => {
      const { ids } = JSON.parse(init.body as string) as { ids: string[] }
      return Promise.resolve(
        ++call === 1
          ? response(503, { error: 'try again' })
          : response(200, { users: ids.map(user) }),
      )
    })
    vi.stubGlobal('fetch', fetchMock)
    const onError = vi.fn()
    const got = await getUsers(['a', 'b'], onError)
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(got.size).toBe(2)
    expect(onError).not.toHaveBeenCalled()
  })

  it('does not retry a 401, and reports why the chunk failed', async () => {
    const fetchMock = vi.fn().mockResolvedValue(response(401, { error: 'not authenticated' }))
    vi.stubGlobal('fetch', fetchMock)
    const onError = vi.fn()
    expect((await getUsers(['a'], onError)).size).toBe(0)
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(onError).toHaveBeenCalledTimes(1)
    expect(onError.mock.calls[0]?.[0]).toMatchObject({ status: 401, message: 'not authenticated' })
  })

  it('treats a network error as unreadable', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')))
    expect((await getUsers(['a'])).size).toBe(0)
  })

  it('ignores a projection the server was not asked for', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(response(200, { users: [user('a'), user('zzz')] })),
    )
    expect([...(await getUsers(['a'])).keys()]).toEqual(['a'])
  })

  it('makes no request for no ids', async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    expect((await getUsers([])).size).toBe(0)
    expect(fetchMock).not.toHaveBeenCalled()
  })
})

// #407: the batch read serves only a user's most recent superseded keys (8);
// getUsers completes a cut-short list from the single read.
describe('getUsers key histories', () => {
  const key = (i: number) => ({ publicKey: `k${i}`, from: `f${i}`, until: `u${i}` })
  const rotated = (userId: string, epoch: number, served: number): UserProjection => ({
    ...user(userId),
    keyEpoch: epoch,
    supersededSigningKeys: Array.from({ length: served }, (_, i) => key(epoch - served + i)),
  })
  const full = (userId: string, epoch: number) => ({
    ...rotated(userId, epoch, epoch),
    keyChanges: [],
  })

  it('replaces a cut-short list with the single read, and leaves a whole one alone', async () => {
    const fetchMock = vi.fn((url: string) => {
      if (url === '/api/users:batch') {
        return Promise.resolve(response(200, { users: [rotated('a', 64, 8), rotated('b', 3, 3)] }))
      }
      expect(url).toBe('/api/users/a')
      return Promise.resolve(response(200, full('a', 64)))
    })
    vi.stubGlobal('fetch', fetchMock)
    const got = await getUsers(['a', 'b'])
    expect(fetchMock).toHaveBeenCalledTimes(2)
    expect(got.get('a')?.supersededSigningKeys).toHaveLength(64)
    expect(got.get('a')?.supersededSigningKeys[0]).toEqual(key(0))
    expect(got.get('a')).not.toHaveProperty('keyChanges')
    expect(got.get('b')?.supersededSigningKeys).toHaveLength(3)
  })

  it('leaves a user out, and reports why, when the single read fails or is still short', async () => {
    for (const detail of [
      response(503, { error: 'busy' }),
      response(200, { ...rotated('a', 64, 8), keyChanges: [] }),
    ]) {
      vi.stubGlobal(
        'fetch',
        vi.fn((url: string) =>
          Promise.resolve(
            url === '/api/users:batch' ? response(200, { users: [rotated('a', 64, 8)] }) : detail,
          ),
        ),
      )
      const errors: unknown[] = []
      const got = await getUsers(['a'], (e) => errors.push(e))
      expect(got.has('a')).toBe(false)
      expect(errors).toHaveLength(1)
    }
  })

  it('completes cut-short lists a few at a time, not one by one or all at once', async () => {
    const ids = Array.from({ length: 10 }, (_, i) => `u${i}`)
    let inFlight = 0
    let peak = 0
    const fetchMock = vi.fn(async (url: string) => {
      if (url === '/api/users:batch') {
        return response(200, { users: ids.map((id) => rotated(id, 64, 8)) })
      }
      inFlight++
      peak = Math.max(peak, inFlight)
      await new Promise((r) => setTimeout(r, 1))
      inFlight--
      return response(200, full(decodeURIComponent(url.slice('/api/users/'.length)), 64))
    })
    vi.stubGlobal('fetch', fetchMock)
    const got = await getUsers(ids)
    expect(fetchMock).toHaveBeenCalledTimes(1 + ids.length)
    expect(peak).toBe(DETAIL_COMPLETION_CONCURRENCY)
    expect(peak).toBeGreaterThan(1)
    for (const id of ids) expect(got.get(id)?.supersededSigningKeys).toHaveLength(64)
  })

  it('getUsersBatch serves the batch as is, for name lookups', async () => {
    const fetchMock = vi.fn().mockResolvedValue(response(200, { users: [rotated('a', 64, 8)] }))
    vi.stubGlobal('fetch', fetchMock)
    const got = await getUsersBatch(['a'])
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(got.get('a')?.supersededSigningKeys).toHaveLength(8)
  })
})
