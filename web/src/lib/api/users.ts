// Typed client for GET /api/users/{id} -- issue #157 -- and POST
// /api/users:batch -- issue #160; see internal/handlers/users.go. The server exposes an allowlist projection:
// the username and public keys, nothing that could be used to attack a
// password offline. Keys cross the wire as standard-padded base64.

import type { WireKeyChange } from '@/lib/crypto/own-history'
import { ApiError } from './auth.js'

export interface WireSupersededKey {
  readonly publicKey: string
  readonly from: string
  readonly until?: string
}

export interface UserProjection {
  readonly userId: string
  readonly username: string
  readonly signingPublicKey: string
  readonly wrappingPublicKey: string
  readonly supersededSigningKeys: readonly WireSupersededKey[]
  /** How many times the user has rotated their keys (#62); 0 if never. */
  readonly keyEpoch: number
  /** A tombstoned account (#77): `username` is empty and the keys are served only so old signatures verify. */
  readonly deleted?: boolean
  /** The user's self-description (#75), plaintext and visible to every signed-in user; absent if none. */
  readonly bio?: string
  /** The UTC day they registered, "YYYY-MM-DD" (#75); absent for accounts older than the field. */
  readonly createdDay?: string
}

async function readJSON(res: Response): Promise<unknown> {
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
    throw new ApiError(res.status, message)
  }
  return data
}

/** Throws ApiError(404) for an unknown user, 401 without a session. */
export async function getUser(userId: string): Promise<UserProjection> {
  const res = await fetch(`/api/users/${encodeURIComponent(userId)}`, {
    credentials: 'same-origin',
  })
  return (await readJSON(res)) as UserProjection
}

/** The single-user read also serves the user's whole KEYCHANGE# chain (empty if they never rotated). */
export interface UserDetail extends UserProjection {
  readonly keyChanges: readonly WireKeyChange[]
}

/** GET /api/users/{id} with its key-change chain; a response without the chain is malformed. */
export async function getUserDetail(userId: string): Promise<UserDetail> {
  const res = await fetch(`/api/users/${encodeURIComponent(userId)}`, {
    credentials: 'same-origin',
  })
  const data = (await readJSON(res)) as UserDetail
  if (!Array.isArray(data.keyChanges)) throw new ApiError(res.status, 'malformed response')
  return data
}

/** Ids per POST /api/users:batch; the server refuses more (db.MaxBatchUsers). */
export const USER_BATCH_SIZE = 100

async function postBatch(chunk: readonly string[]): Promise<{ users?: readonly UserProjection[] }> {
  const res = await fetch('/api/users:batch', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ids: chunk }),
  })
  return (await readJSON(res)) as { users?: readonly UserProjection[] }
}

/** Single reads getUsers runs at once to complete truncated key histories. */
export const DETAIL_COMPLETION_CONCURRENCY = 4

/**
 * The projections of every readable user among `ids`, keyed by id, in as few
 * requests as the cap allows (a 1,000-member roster is 10, not 1,000). Never
 * throws: an id the server does not know, and every id in a request that
 * failed (401, 503, a network error), is simply absent, so callers treat
 * "absent" as unreadable exactly as they treated a failed getUser. The server
 * answers 503 rather than "not found" for users it could not read, so a
 * throttled read is never mistaken for a missing user. A 503 means "try
 * again", so a chunk that gets one is retried once before its ids are given up
 * on. `onError` receives the reason a chunk failed outright (after that retry),
 * for callers that can tell the user why; ids absent without it were unknown.
 *
 * Every projection returned carries its user's whole superseded-key list: a
 * batch entry cut short (keyHistoryTruncated, a user with more than eight
 * rotations) is replaced by the single read, and left out if that read fails.
 */
export async function getUsers(
  ids: readonly string[],
  onError?: (err: unknown) => void,
): Promise<ReadonlyMap<string, UserProjection>> {
  const found = await getUsersBatch(ids, onError)
  const out = new Map(found)
  const truncated = [...found].filter(([, u]) => keyHistoryTruncated(u)).map(([id]) => id)
  const complete = async (id: string): Promise<void> => {
    try {
      const detail = await getUserDetail(id)
      if (detail.userId !== id || keyHistoryTruncated(detail))
        throw new ApiError(0, 'malformed response')
      const { keyChanges: _, ...projection } = detail
      out.set(id, projection)
    } catch (err) {
      // An incomplete key list would make an old signature or a pin look
      // wrong, so the user is left out (unreadable) instead.
      out.delete(id)
      onError?.(err)
    }
  }
  // A few at a time: a roster of long-rotated users is otherwise N reads of up
  // to ~1.3 MB each one after another, and all at once is N in flight.
  for (let i = 0; i < truncated.length; i += DETAIL_COMPLETION_CONCURRENCY) {
    await Promise.all(truncated.slice(i, i + DETAIL_COMPLETION_CONCURRENCY).map(complete))
  }
  return out
}

/**
 * Whether a projection's superseded keys are fewer than its rotations: the
 * batch read serves only the most recent (db.RowSupersededKeys, #407), and
 * getUserDetail serves them all.
 */
export function keyHistoryTruncated(u: UserProjection): boolean {
  return u.supersededSigningKeys.length < u.keyEpoch
}

/**
 * getUsers without completing key histories: a projection's
 * supersededSigningKeys may hold only the most recent keys
 * (keyHistoryTruncated). For callers that need only names, the current keys
 * or the deleted flag; anything that checks a signature or a pin uses
 * getUsers.
 */
export async function getUsersBatch(
  ids: readonly string[],
  onError?: (err: unknown) => void,
): Promise<ReadonlyMap<string, UserProjection>> {
  const distinct = [...new Set(ids)]
  const found = new Map<string, UserProjection>()
  for (let i = 0; i < distinct.length; i += USER_BATCH_SIZE) {
    const chunk = distinct.slice(i, i + USER_BATCH_SIZE)
    try {
      const data = await postBatch(chunk).catch((err: unknown) => {
        if (err instanceof ApiError && err.status === 503) return postBatch(chunk)
        throw err
      })
      const asked = new Set(chunk)
      for (const u of data.users ?? []) {
        // Only what was asked for: a server answer for another id is ignored.
        if (asked.has(u.userId)) found.set(u.userId, u)
      }
    } catch (err) {
      // This chunk's ids stay absent.
      onError?.(err)
    }
  }
  return found
}

/** The longest bio, in characters; the server enforces it too (handlers.MaxBioRunes). */
export const MAX_BIO_CHARS = 280
/** The longest bio in UTF-8 bytes (handlers.MaxBioBytes): 280 emoji would be 1,120 bytes and is refused. */
export const MAX_BIO_BYTES = 1024

/** PUT /api/account/bio (#75). An empty or blank bio clears it; returns the bio as stored (trimmed). */
export async function putBio(bio: string): Promise<string> {
  const res = await fetch('/api/account/bio', {
    method: 'PUT',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ bio }),
  })
  const data = (await readJSON(res)) as { bio?: unknown }
  return typeof data.bio === 'string' ? data.bio : ''
}
