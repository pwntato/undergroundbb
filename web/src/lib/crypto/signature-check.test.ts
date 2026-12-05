import { describe, expect, it, vi } from 'vitest'
import { bytesToBase64 as b64 } from './base64.js'
import { compositeSign } from './composite.js'
import { breakMLDSAHalf, testSigningKey } from './identity.testkit.js'
import { signedPayload } from './payload'
import { SigningContext } from './signing-context.js'
import {
  checkSignaturesOrUnchecked,
  runSignatureChecks,
  type SignatureCheck,
} from './signature-check.js'

const GROUP = 'a0000000-0000-4000-8000-000000000001'
const AUTHOR = 'b0000000-0000-4000-8000-000000000002'
const DAY = '2026-10-28'
const SORT_KEY = `POST#${DAY}#00112233445566ff`
const CT = new Uint8Array(60).fill(7)
const key = testSigningKey()
const author = { signingPublicKey: b64(key.publicKey), keyChanges: [] }

function post(context: SigningContext = SigningContext.Post): SignatureCheck {
  const payload = signedPayload(AUTHOR, GROUP, SORT_KEY, 0, DAY, CT)
  return {
    kind: 'post',
    input: {
      groupId: GROUP,
      authorUserId: AUTHOR,
      sortKey: SORT_KEY,
      generation: 0,
      ciphertext: b64(CT),
      signature: b64(compositeSign(key, context, payload)),
      author,
    },
  }
}

function comment(context: SigningContext = SigningContext.Comment): SignatureCheck {
  const payload = signedPayload(AUTHOR, GROUP, 'CMT#0001', 0, DAY, CT)
  return {
    kind: 'comment',
    input: {
      groupId: GROUP,
      authorUserId: AUTHOR,
      path: '0001',
      generation: 0,
      signedDay: DAY,
      ciphertext: b64(CT),
      signature: b64(compositeSign(key, context, payload)),
      author,
    },
  }
}

function withSignature(item: SignatureCheck, signature: string): SignatureCheck {
  return { ...item, input: { ...item.input, signature } } as SignatureCheck
}

function broken(item: SignatureCheck): SignatureCheck {
  return withSignature(item, breakMLDSAHalf(item.input.signature))
}

describe('runSignatureChecks', () => {
  it('checks each item under its own kind and keeps the order', () => {
    expect(
      runSignatureChecks([
        post(),
        comment(),
        broken(post()),
        broken(comment()),
        // A post signature presented as a comment, and the other way round.
        withSignature(comment(), comment(SigningContext.Post).input.signature),
        withSignature(post(), post(SigningContext.Comment).input.signature),
      ]),
    ).toEqual([
      { kind: 'valid' },
      { kind: 'valid' },
      { kind: 'invalid' },
      { kind: 'invalid' },
      { kind: 'invalid' },
      { kind: 'invalid' },
    ])
  })

  it('crosses postMessage as plain data', () => {
    const items = [post(), comment()]
    expect(runSignatureChecks(structuredClone(items))).toEqual(runSignatureChecks(items))
  })
})

describe('checkSignaturesOrUnchecked', () => {
  const unchecked = { kind: 'unchecked', reason: 'the signature check did not run' }

  it('makes no call for an empty page', async () => {
    const check = vi.fn()
    expect(await checkSignaturesOrUnchecked(check, [])).toEqual([])
    expect(check).not.toHaveBeenCalled()
  })

  it('passes the verdicts through', async () => {
    const check = vi.fn(async (items: readonly SignatureCheck[]) => runSignatureChecks(items))
    expect(await checkSignaturesOrUnchecked(check, [post(), broken(comment())])).toEqual([
      { kind: 'valid' },
      { kind: 'invalid' },
    ])
  })

  it('is unchecked for every item when the check fails or answers short', async () => {
    const items = [post(), comment()]
    expect(await checkSignaturesOrUnchecked(() => Promise.reject(new Error('x')), items)).toEqual([
      unchecked,
      unchecked,
    ])
    expect(
      await checkSignaturesOrUnchecked(() => Promise.resolve([{ kind: 'valid' }]), items),
    ).toEqual([unchecked, unchecked])
  })
})
