package crypto

import (
	"bytes"
	"testing"
)

func fixedTestKeyBundle(t *testing.T) KeyBundle {
	t.Helper()
	sign, err := GenerateCompositeSigningKey()
	if err != nil {
		t.Fatalf("GenerateCompositeSigningKey: %v", err)
	}
	wrap, err := GenerateXWingKey()
	if err != nil {
		t.Fatalf("GenerateXWingKey: %v", err)
	}
	return KeyBundle{
		SigningSeed:  sign.Seed,
		WrappingSeed: wrap.Seed,
	}
}

// mustEncode is EncodeKeyBundle for tests that already know b is
// well-formed and want to fail loudly, rather than via a silent nil slice,
// if that assumption is ever wrong.
func mustEncode(t *testing.T, b KeyBundle) []byte {
	t.Helper()
	encoded, err := EncodeKeyBundle(b)
	if err != nil {
		t.Fatalf("EncodeKeyBundle: %v", err)
	}
	return encoded
}

func TestKeyBundleRoundTrip(t *testing.T) {
	want := fixedTestKeyBundle(t)
	encoded := mustEncode(t, want)

	got, err := DecodeKeyBundle(encoded)
	if err != nil {
		t.Fatalf("DecodeKeyBundle: %v", err)
	}
	if !bytes.Equal(got.SigningSeed, want.SigningSeed) {
		t.Errorf("SigningSeed = %x, want %x", got.SigningSeed, want.SigningSeed)
	}
	if !bytes.Equal(got.WrappingSeed, want.WrappingSeed) {
		t.Errorf("WrappingSeed = %x, want %x", got.WrappingSeed, want.WrappingSeed)
	}
}

func TestKeyBundleEncodingStartsWithVersion(t *testing.T) {
	b := fixedTestKeyBundle(t)
	encoded := mustEncode(t, b)
	if len(encoded) == 0 || encoded[0] != KeyBundleVersion2 {
		t.Fatalf("encoded[0] = %v, want KeyBundleVersion2 (%d)", encoded[:min(1, len(encoded))], KeyBundleVersion2)
	}
}

func TestKeyBundleReconstructsUsableKeys(t *testing.T) {
	b := fixedTestKeyBundle(t)

	signKey, err := b.SigningKey()
	if err != nil {
		t.Fatalf("SigningKey: %v", err)
	}
	msg := []byte("test message")
	sig, err := CompositeSign(signKey, ContextPost, msg)
	if err != nil {
		t.Fatalf("CompositeSign: %v", err)
	}
	if !CompositeVerify(signKey.PublicKey, ContextPost, msg, sig) {
		t.Fatal("signature from reconstructed signing key failed to verify")
	}

	wrapKey, err := b.WrappingKey()
	if err != nil {
		t.Fatalf("WrappingKey: %v", err)
	}
	w, err := HybridWrap(wrapKey.PublicKey, []byte("group key"), []byte("aad"))
	if err != nil {
		t.Fatalf("HybridWrap: %v", err)
	}
	got, err := HybridUnwrap(wrapKey, w, []byte("aad"))
	if err != nil || string(got) != "group key" {
		t.Fatalf("HybridUnwrap = %q, %v; want the wrapped plaintext", got, err)
	}
}

// TestDecodeKeyBundleRefusesVersion1 pins that the pre-post-quantum format
// (an Ed25519 seed and an X25519 scalar under version byte 1) is gone, not
// silently read as two seeds: prod is wiped before this ships (#408), so a
// version 1 blob can only be a mistake.
func TestDecodeKeyBundleRefusesVersion1(t *testing.T) {
	encoded := mustEncode(t, fixedTestKeyBundle(t))
	encoded[0] = 1
	if _, err := DecodeKeyBundle(encoded); err != ErrUnsupportedKeyBundleVersion {
		t.Fatalf("err = %v, want ErrUnsupportedKeyBundleVersion", err)
	}
}

func TestDecodeKeyBundleUnsupportedVersion(t *testing.T) {
	b := fixedTestKeyBundle(t)
	encoded := mustEncode(t, b)
	encoded[0] = KeyBundleVersion2 + 1 // a version this build does not know

	_, err := DecodeKeyBundle(encoded)
	if err != ErrUnsupportedKeyBundleVersion {
		t.Fatalf("err = %v, want ErrUnsupportedKeyBundleVersion", err)
	}
}

func TestDecodeKeyBundleMalformed(t *testing.T) {
	valid := mustEncode(t, fixedTestKeyBundle(t))

	cases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"version byte only", valid[:1]},
		{"truncated length prefix", valid[:3]},
		{"truncated first field", valid[:10]},
		{"length prefix claims more than present", func() []byte {
			d := append([]byte(nil), valid...)
			// Bump the first field's length prefix (bytes 1-4) past what's
			// actually there.
			d[4] = 0xff
			return d
		}()},
		{"trailing garbage", append(append([]byte(nil), valid...), 0x00)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeKeyBundle(tc.data)
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if err != ErrMalformedKeyBundle {
				t.Fatalf("err = %v, want ErrMalformedKeyBundle", err)
			}
		})
	}
}

// TestEncodeKeyBundleRejectsWrongSizeFields covers the guard on both seed
// lengths: a wrong-size seed would wrap and register successfully and then
// fail every later login, undetectably, since the server never sees this
// plaintext to catch the mismatch.
func TestEncodeKeyBundleRejectsWrongSizeFields(t *testing.T) {
	valid := fixedTestKeyBundle(t)

	cases := []struct {
		name string
		b    KeyBundle
	}{
		{
			"64-byte signing seed",
			KeyBundle{SigningSeed: append(append([]byte(nil), valid.SigningSeed...), valid.SigningSeed...), WrappingSeed: valid.WrappingSeed},
		},
		{
			"empty signing seed",
			KeyBundle{SigningSeed: nil, WrappingSeed: valid.WrappingSeed},
		},
		{
			"short wrapping seed",
			KeyBundle{SigningSeed: valid.SigningSeed, WrappingSeed: valid.WrappingSeed[:16]},
		},
		{
			"empty wrapping seed",
			KeyBundle{SigningSeed: valid.SigningSeed, WrappingSeed: nil},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EncodeKeyBundle(tc.b)
			if err != ErrMalformedKeyBundle {
				t.Fatalf("err = %v, want ErrMalformedKeyBundle", err)
			}
		})
	}
}

// TestDecodeKeyBundleReturnsIndependentCopies covers the aliasing bug review
// found: DecodeKeyBundle used to return sub-slices of its input, so zeroing
// the input buffer -- the ordinary thing to do with an unwrapped plaintext
// once its keys are extracted -- silently zeroed the decoded KeyBundle too.
// Now it returns copies, matching the TypeScript port (Uint8Array.slice()
// always copies).
func TestDecodeKeyBundleReturnsIndependentCopies(t *testing.T) {
	want := fixedTestKeyBundle(t)
	encoded := mustEncode(t, want)

	decoded, err := DecodeKeyBundle(encoded)
	if err != nil {
		t.Fatalf("DecodeKeyBundle: %v", err)
	}

	// Zero the input buffer, as a caller done with an unwrapped plaintext
	// would.
	for i := range encoded {
		encoded[i] = 0
	}

	if !bytes.Equal(decoded.SigningSeed, want.SigningSeed) {
		t.Fatalf("decoded.SigningSeed changed after zeroing the input buffer: got %x, want %x", decoded.SigningSeed, want.SigningSeed)
	}
	if !bytes.Equal(decoded.WrappingSeed, want.WrappingSeed) {
		t.Fatalf("decoded.WrappingSeed changed after zeroing the input buffer: got %x, want %x", decoded.WrappingSeed, want.WrappingSeed)
	}
}

// TestKeyBundleSwapIsUndetectableByLength documents a limitation rather than
// guarding against one: both seeds are 32 bytes, so encoding the two fields
// swapped decodes successfully -- DecodeKeyBundle's length checks cannot tell
// them apart. The real guard is at the unwrap call site: re-derive both
// public keys from the decoded seeds and compare them against the account's
// stored SigningPublicKey/WrappingPublicKey.
func TestKeyBundleSwapIsUndetectableByLength(t *testing.T) {
	b := fixedTestKeyBundle(t)
	swapped := KeyBundle{
		SigningSeed:  b.WrappingSeed,
		WrappingSeed: b.SigningSeed,
	}
	encoded := mustEncode(t, swapped)
	decoded, err := DecodeKeyBundle(encoded)
	if err != nil {
		t.Fatalf("DecodeKeyBundle: %v", err)
	}
	if !bytes.Equal(decoded.SigningSeed, b.WrappingSeed) {
		t.Fatal("expected the swap to round-trip byte-for-byte, proving no size-based detection occurs")
	}
}
