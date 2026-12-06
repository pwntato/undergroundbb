// Checking a page of post and comment signatures in one go, so the crypto
// worker (worker.ts) can do it off the main thread (#407). A composite
// signature takes an ML-DSA-65 verify on top of the Ed25519 one, and the #405
// benchmark put a 50-post page at about 190 ms of verification at 4x CPU
// slowdown, which is too long to hold the main thread.
//
// Everything here is plain data both ways, so it crosses postMessage as is.
// Pure and never throws: a malformed item is a verdict, not an error.

import { checkCommentSignature } from './comment-check.js'
import { checkPostSignature, type SignatureVerdict } from './post-check.js'

/** One signature to check: a post's or a comment's, with what its check needs. */
export type SignatureCheck =
  | { readonly kind: 'post'; readonly input: Parameters<typeof checkPostSignature>[0] }
  | { readonly kind: 'comment'; readonly input: Parameters<typeof checkCommentSignature>[0] }

/** One verdict per item, in the same order. */
export function runSignatureChecks(items: readonly SignatureCheck[]): SignatureVerdict[] {
  return items.map((item) =>
    item.kind === 'post' ? checkPostSignature(item.input) : checkCommentSignature(item.input),
  )
}

/**
 * Checks items through `check` (the worker, in the app), and falls back to
 * unchecked when the call fails or answers with the wrong number of verdicts:
 * a check that did not run is never shown as valid, and never as a forgery.
 */
export async function checkSignaturesOrUnchecked(
  check: (items: readonly SignatureCheck[]) => Promise<readonly SignatureVerdict[]>,
  items: readonly SignatureCheck[],
): Promise<readonly SignatureVerdict[]> {
  if (items.length === 0) return []
  const unchecked = (): SignatureVerdict[] =>
    items.map(() => ({ kind: 'unchecked', reason: 'the signature check did not run' }))
  try {
    const verdicts = await check(items)
    return verdicts.length === items.length ? verdicts : unchecked()
  } catch {
    return unchecked()
  }
}
