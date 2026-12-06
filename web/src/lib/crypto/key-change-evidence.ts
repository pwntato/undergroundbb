// What a client can show someone deciding whether to accept another user's key
// change (#62, docs/DESIGN.md "Other admins after an approval"): is there a
// signed rotation from the keys they saved to the keys the server serves now?
//
// The answer informs a human and authorizes nothing. Accepting always goes
// through the fingerprint comparison; this only says how much the server's
// own history backs the change.
//
//   - 'signed-rotation': the served KEYCHANGE# chain verifies (every link signed
//     by both keys it names, no gap, ending at the served key), there is a
//     rotation right after the pinned epoch, and the keys the chain says the
//     user held at the pinned epoch are exactly the pinned set (its
//     keySetDigest). That rotation starts at the key current then, so whoever
//     held the saved key made this change.
//   - 'no-link': the chain verifies but does not lead from the saved keys: no
//     rotation after the pinned epoch, or a key set there that is not the
//     pinned one. The keys changed without a signature from the old ones.
//   - 'unverified': the chain does not verify, or does not end at the served key.
//
// Pure and never throws.

import { base64ToBytes } from './base64.js'
import { buildOwnKeyHistory, type WireKeyChange } from './own-history.js'
import { keySetDigest, type PinRecord, type ServedUserKeys } from './pin.js'

export type KeyChangeEvidence = 'signed-rotation' | 'no-link' | 'unverified'

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i])
}

export function keyChangeEvidence(input: {
  readonly userId: string
  readonly pin: Pick<PinRecord, 'signingKeySetDigest' | 'keyEpoch'>
  readonly served: Pick<ServedUserKeys, 'signingPublicKey'>
  readonly changes: readonly WireKeyChange[]
}): KeyChangeEvidence {
  let servedCurrent: Uint8Array
  let pinned: Uint8Array
  try {
    servedCurrent = base64ToBytes(input.served.signingPublicKey)
    pinned = base64ToBytes(input.pin.signingKeySetDigest)
  } catch {
    return 'unverified'
  }
  // The chain is verified exactly as the caller's own is: the same links and
  // signatures, ending at the key we were told is current. No rosters: they are
  // the owner's to read and say nothing about this question.
  const history = buildOwnKeyHistory({
    userId: input.userId,
    ownSigningKey: servedCurrent,
    changes: input.changes,
    rosters: [],
  })
  if (history === null) return 'unverified'
  // At epoch e the user held the old keys of links 1..e and the key link e+1
  // retired: the old keys of every link up to e+1, as GET /api/users/{id}
  // serves them (SupersededKeysFromChain) plus the current one. A pin signed
  // the digest of that set, so rebuild it from the chain and compare.
  const upTo = input.pin.keyEpoch + 1
  if (!history.links.some((l) => l.epoch === upTo)) return 'no-link'
  const held: Uint8Array[] = []
  for (const l of history.links) {
    if (l.epoch <= upTo && !held.some((k) => sameBytes(k, l.oldSigning))) held.push(l.oldSigning)
  }
  return sameBytes(keySetDigest(held), pinned) ? 'signed-rotation' : 'no-link'
}
