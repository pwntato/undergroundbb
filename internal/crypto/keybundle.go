package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// KeyBundleVersion2 is the only encoding of a KeyBundle this build reads or
// writes. Version 1 (an Ed25519 seed and an X25519 scalar) was removed with
// the post-quantum key change (#402, #406): prod is wiped before this ships
// (#408), so no version 1 blob is left to read. The version byte stays so a
// later change can add a format without reinterpreting this one.
const KeyBundleVersion2 byte = 2

// ErrUnsupportedKeyBundleVersion is returned when DecodeKeyBundle reads a
// version byte this build does not know how to parse, version 1 included. It
// is kept apart from ErrMalformedKeyBundle so a caller can tell "this is a
// blob from another format" from "this blob is corrupt".
var ErrUnsupportedKeyBundleVersion = errors.New("crypto: unsupported key bundle version")

// ErrMalformedKeyBundle is returned when a blob's length fields do not
// describe the bytes actually present -- truncated, padded, or otherwise not
// a value EncodeKeyBundle could have produced.
var ErrMalformedKeyBundle = errors.New("crypto: malformed key bundle")

// KeyBundle is the plaintext a client wraps under the password- or
// recovery-code-derived key (WrappedPrivateKeys /
// RecoveryWrappedPrivateKeys) at registration and unwraps at login,
// change-password or recovery. The password copy and the recovery copy hold
// the same bundle, so a password reset keeps every key. It holds two
// 32-byte seeds and nothing else:
//
//   - SigningSeed: the composite Ed25519 + ML-DSA-65 seed (#405,
//     CompositeSigningKeyFromSeed).
//   - WrappingSeed: the X-Wing seed (#401, XWingKeyFromSeed). Always fresh
//     randomness at signup, never derived from another key.
//
// The public keys are left out: they are stored and served in plaintext
// anyway, and each seed determines its public key.
type KeyBundle struct {
	SigningSeed  []byte
	WrappingSeed []byte
}

// EncodeKeyBundle serializes b as KeyBundleVersion2: a 1-byte version tag
// followed by each field as a 4-byte big-endian length prefix and its bytes,
// SigningSeed first -- the same length-prefixed convention SignedPayload
// uses (see payload.go).
//
// Once a real user's blob is encrypted under this encoding, what version 2
// means must never change: the server never sees this plaintext, so nothing
// could detect or repair a blob that silently decodes to the wrong keys. A
// new layout gets a new version byte.
//
// Returns ErrMalformedKeyBundle if either seed is not exactly 32 bytes,
// caught here rather than at the caller's next login, when nothing could
// repair it.
func EncodeKeyBundle(b KeyBundle) ([]byte, error) {
	if len(b.SigningSeed) != CompositeSeedSize || len(b.WrappingSeed) != XWingSeedSize {
		return nil, ErrMalformedKeyBundle
	}

	fields := [][]byte{b.SigningSeed, b.WrappingSeed}

	size := 1
	for _, f := range fields {
		size += 4 + len(f)
	}

	out := make([]byte, 0, size)
	out = append(out, KeyBundleVersion2)
	for _, f := range fields {
		out = appendLengthPrefixed(out, f)
	}
	return out, nil
}

// DecodeKeyBundle reverses EncodeKeyBundle, checking both seeds are exactly
// 32 bytes rather than trusting the blob's own length prefixes. Any version
// byte other than KeyBundleVersion2 returns ErrUnsupportedKeyBundleVersion.
//
// The returned fields are copies, not sub-slices of data, so a caller can
// zero data once it has the keys without wiping the KeyBundle too (and an
// append to SigningSeed cannot spill into the next field).
func DecodeKeyBundle(data []byte) (KeyBundle, error) {
	if len(data) < 1 {
		return KeyBundle{}, ErrMalformedKeyBundle
	}
	if data[0] != KeyBundleVersion2 {
		return KeyBundle{}, ErrUnsupportedKeyBundleVersion
	}
	rest := data[1:]

	signingSeed, rest, err := readLengthPrefixed(rest)
	if err != nil {
		return KeyBundle{}, err
	}
	if len(signingSeed) != CompositeSeedSize {
		return KeyBundle{}, ErrMalformedKeyBundle
	}

	wrappingSeed, rest, err := readLengthPrefixed(rest)
	if err != nil {
		return KeyBundle{}, err
	}
	if len(wrappingSeed) != XWingSeedSize {
		return KeyBundle{}, ErrMalformedKeyBundle
	}

	if len(rest) != 0 {
		return KeyBundle{}, ErrMalformedKeyBundle
	}

	return KeyBundle{
		SigningSeed:  bytes.Clone(signingSeed),
		WrappingSeed: bytes.Clone(wrappingSeed),
	}, nil
}

// readLengthPrefixed reads one EncodeKeyBundle-style length-prefixed field
// from the front of data, returning the field and the remaining bytes.
func readLengthPrefixed(data []byte) (field, rest []byte, err error) {
	if len(data) < 4 {
		return nil, nil, ErrMalformedKeyBundle
	}
	n := binary.BigEndian.Uint32(data[:4])
	data = data[4:]
	if uint64(n) > uint64(len(data)) {
		return nil, nil, ErrMalformedKeyBundle
	}
	return data[:n], data[n:], nil
}

// SigningKey expands b.SigningSeed into the composite signing keypair.
func (b KeyBundle) SigningKey() (*CompositeSigningKey, error) {
	return CompositeSigningKeyFromSeed(b.SigningSeed)
}

// WrappingKey expands b.WrappingSeed into the X-Wing keypair.
func (b KeyBundle) WrappingKey() (*XWingKey, error) {
	return XWingKeyFromSeed(b.WrappingSeed)
}
