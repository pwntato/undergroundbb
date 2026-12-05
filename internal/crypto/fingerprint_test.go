package crypto

import (
	"bytes"
	"strings"
	"testing"
)

// fingerprintKeys returns a fresh composite signing public key and X-Wing
// wrapping public key, the two keys a v2 fingerprint covers.
func fingerprintKeys(t *testing.T) (signing, wrapping []byte) {
	t.Helper()
	s, err := GenerateCompositeSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	w, err := GenerateXWingKey()
	if err != nil {
		t.Fatal(err)
	}
	return s.PublicKey, w.PublicKey
}

func TestFingerprintShape(t *testing.T) {
	pub, wpub := fingerprintKeys(t)

	fp, err := Fingerprint(pub, wpub)
	if err != nil {
		t.Fatal(err)
	}

	groups := strings.Split(fp, "-")
	if len(groups) != 12 {
		t.Fatalf("got %d groups, want 12", len(groups))
	}
	digitCount := 0
	for _, g := range groups {
		if len(g) != 5 {
			t.Fatalf("group %q has length %d, want 5", g, len(g))
		}
		for _, c := range g {
			if c < '0' || c > '9' {
				t.Fatalf("group %q contains non-digit %q", g, c)
			}
		}
		digitCount += len(g)
	}
	if digitCount != 60 {
		t.Fatalf("got %d digits, want 60", digitCount)
	}
}

func TestFingerprintDeterministic(t *testing.T) {
	pub, wpub := fingerprintKeys(t)

	fp1, err := Fingerprint(pub, wpub)
	if err != nil {
		t.Fatal(err)
	}
	fp2, err := Fingerprint(pub, wpub)
	if err != nil {
		t.Fatal(err)
	}
	if fp1 != fp2 {
		t.Fatalf("Fingerprint is not deterministic: %q != %q", fp1, fp2)
	}
}

func TestFingerprintBindsBothKeys(t *testing.T) {
	pub1, wpub1 := fingerprintKeys(t)
	pub2, wpub2 := fingerprintKeys(t)

	base, err := Fingerprint(pub1, wpub1)
	if err != nil {
		t.Fatal(err)
	}

	// Changing only the signing key must change the fingerprint -- otherwise
	// an operator could swap the signing key undetected.
	diffSigning, err := Fingerprint(pub2, wpub1)
	if err != nil {
		t.Fatal(err)
	}
	if base == diffSigning {
		t.Fatal("fingerprint did not change when the signing key changed")
	}

	// Changing only the wrapping key must change the fingerprint -- this is
	// the substitution DESIGN.md calls out: group keys wrap to this key, so
	// a fingerprint that ignored it would let an operator swap it silently.
	diffWrapping, err := Fingerprint(pub1, wpub2)
	if err != nil {
		t.Fatal(err)
	}
	if base == diffWrapping {
		t.Fatal("fingerprint did not change when the wrapping key changed")
	}
}

// TestFingerprintBindsEveryHalf covers #406's "covers both halves": a
// fingerprint over only the classical halves would let an operator swap the
// ML-DSA or ML-KEM half while a comparison still passed.
func TestFingerprintBindsEveryHalf(t *testing.T) {
	pub, wpub := fingerprintKeys(t)
	base, err := Fingerprint(pub, wpub)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		sign, wrp []byte
		at        int // byte to flip
		inSigning bool
	}{
		{"Ed25519 half", pub, wpub, 0, true},
		{"ML-DSA-65 half", pub, wpub, CompositePublicKeySize - 1, true},
		{"ML-KEM-768 half", pub, wpub, 0, false},
		{"X25519 half", pub, wpub, XWingPublicKeySize - 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, w := bytes.Clone(tc.sign), bytes.Clone(tc.wrp)
			if tc.inSigning {
				s[tc.at] ^= 1
			} else {
				w[tc.at] ^= 1
			}
			got, err := Fingerprint(s, w)
			if err != nil {
				t.Fatal(err)
			}
			if got == base {
				t.Fatal("fingerprint did not change")
			}
		})
	}
}

func TestFingerprintRejectsMalformedKeys(t *testing.T) {
	pub, wpub := fingerprintKeys(t)

	if _, err := Fingerprint(make([]byte, 10), wpub); err != ErrInvalidPublicKey {
		t.Fatalf("got err %v, want ErrInvalidPublicKey", err)
	}
	if _, err := Fingerprint(pub, make([]byte, 10)); err != ErrInvalidPublicKey {
		t.Fatalf("got err %v, want ErrInvalidPublicKey", err)
	}
	// The pre-#406 key sizes (bare Ed25519 and X25519) are refused too.
	if _, err := Fingerprint(pub[:32], wpub); err != ErrInvalidPublicKey {
		t.Fatalf("32-byte signing key: got err %v, want ErrInvalidPublicKey", err)
	}
	if _, err := Fingerprint(pub, wpub[len(wpub)-32:]); err != ErrInvalidPublicKey {
		t.Fatalf("32-byte wrapping key: got err %v, want ErrInvalidPublicKey", err)
	}
}
