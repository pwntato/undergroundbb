// Behavior not covered by the shared vector suite: round-tripping through
// real generated keys, and the error cases (unsupported version, malformed
// framing) that a fixed vector alone doesn't exercise.

import { describe, expect, it } from 'vitest'

import { generateCompositeSigningKey } from './composite.js'
import {
  decodeKeyBundle,
  encodeKeyBundle,
  KEY_BUNDLE_VERSION_2,
  MalformedKeyBundleError,
  UnsupportedKeyBundleVersionError,
  type KeyBundle,
} from './keybundle.js'
import { generateXWingKey } from './xwing.js'

function fixedBundle(): KeyBundle {
  return { signingSeed: generateCompositeSigningKey().seed, wrappingSeed: generateXWingKey().seed }
}

describe('encodeKeyBundle / decodeKeyBundle', () => {
  it('round-trips real generated keys', () => {
    const bundle = fixedBundle()
    const encoded = encodeKeyBundle(bundle)
    const decoded = decodeKeyBundle(encoded)

    expect(decoded.signingSeed).toEqual(bundle.signingSeed)
    expect(decoded.wrappingSeed).toEqual(bundle.wrappingSeed)
  })

  it('starts with the version byte', () => {
    const encoded = encodeKeyBundle(fixedBundle())
    expect(encoded[0]).toBe(KEY_BUNDLE_VERSION_2)
  })

  it('rejects an unsupported version byte', () => {
    const encoded = encodeKeyBundle(fixedBundle())
    encoded[0] = KEY_BUNDLE_VERSION_2 + 1

    expect(() => decodeKeyBundle(encoded)).toThrow(UnsupportedKeyBundleVersionError)
  })

  // The pre-post-quantum format is gone, not read as two seeds: prod is
  // wiped before this ships (#408), so a version 1 blob can only be a mistake.
  it('rejects a version 1 bundle', () => {
    const encoded = encodeKeyBundle(fixedBundle())
    encoded[0] = 1

    expect(() => decodeKeyBundle(encoded)).toThrow(UnsupportedKeyBundleVersionError)
  })

  describe('rejects malformed input', () => {
    const valid = encodeKeyBundle(fixedBundle())

    it('empty', () => {
      expect(() => decodeKeyBundle(new Uint8Array(0))).toThrow(MalformedKeyBundleError)
    })

    it('version byte only', () => {
      expect(() => decodeKeyBundle(valid.slice(0, 1))).toThrow(MalformedKeyBundleError)
    })

    it('truncated length prefix', () => {
      expect(() => decodeKeyBundle(valid.slice(0, 3))).toThrow(MalformedKeyBundleError)
    })

    it('truncated first field', () => {
      expect(() => decodeKeyBundle(valid.slice(0, 10))).toThrow(MalformedKeyBundleError)
    })

    it('length prefix claims more than present', () => {
      const tampered = valid.slice()
      tampered[4] = 0xff
      expect(() => decodeKeyBundle(tampered)).toThrow(MalformedKeyBundleError)
    })

    it('trailing garbage', () => {
      const tampered = new Uint8Array(valid.length + 1)
      tampered.set(valid, 0)
      tampered[valid.length] = 0x00
      expect(() => decodeKeyBundle(tampered)).toThrow(MalformedKeyBundleError)
    })
  })

  // A wrong-size seed would wrap and register successfully and then fail
  // every later login, undetectably, since the server never sees this
  // plaintext to catch the mismatch.
  describe('rejects wrong-size fields', () => {
    const valid = fixedBundle()

    it('64-byte signing seed', () => {
      const oversized = new Uint8Array(64)
      oversized.set(valid.signingSeed, 0)
      oversized.set(valid.signingSeed, 32)
      expect(() =>
        encodeKeyBundle({ signingSeed: oversized, wrappingSeed: valid.wrappingSeed }),
      ).toThrow(MalformedKeyBundleError)
    })

    it('empty signing seed', () => {
      expect(() =>
        encodeKeyBundle({ signingSeed: new Uint8Array(0), wrappingSeed: valid.wrappingSeed }),
      ).toThrow(MalformedKeyBundleError)
    })

    it('short wrapping seed', () => {
      expect(() =>
        encodeKeyBundle({
          signingSeed: valid.signingSeed,
          wrappingSeed: valid.wrappingSeed.slice(0, 16),
        }),
      ).toThrow(MalformedKeyBundleError)
    })

    it('empty wrapping seed', () => {
      expect(() =>
        encodeKeyBundle({ signingSeed: valid.signingSeed, wrappingSeed: new Uint8Array(0) }),
      ).toThrow(MalformedKeyBundleError)
    })
  })

  // Documents parity with Go's fix for the aliasing bug review found there:
  // decodeKeyBundle must return copies, not views over the input buffer, so
  // zeroing the input after decoding -- the ordinary thing to do with an
  // unwrapped plaintext once its keys are extracted -- cannot silently zero
  // the decoded KeyBundle too. TS's Uint8Array.slice() already copies, so
  // this was true before the Go-side fix; this test makes that guarantee
  // explicit and durable rather than incidental.
  it('returns independent copies, not views over the input buffer', () => {
    const bundle = fixedBundle()
    const encoded = encodeKeyBundle(bundle)
    const decoded = decodeKeyBundle(encoded)

    encoded.fill(0)

    expect(decoded.signingSeed).toEqual(bundle.signingSeed)
    expect(decoded.wrappingSeed).toEqual(bundle.wrappingSeed)
  })
})
