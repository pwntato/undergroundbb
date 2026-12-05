package crypto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"filippo.io/edwards25519"
)

func mustCompositeKey(t *testing.T) *CompositeSigningKey {
	t.Helper()
	k, err := GenerateCompositeSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCompositeSignVerify(t *testing.T) {
	k := mustCompositeKey(t)
	if len(k.PublicKey) != CompositePublicKeySize {
		t.Fatalf("public key is %d bytes, want %d", len(k.PublicKey), CompositePublicKeySize)
	}
	msg := []byte("payload")
	sig, err := CompositeSign(k, ContextPost, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != CompositeSignatureSize {
		t.Fatalf("signature is %d bytes, want %d", len(sig), CompositeSignatureSize)
	}
	if !CompositeVerify(k.PublicKey, ContextPost, msg, sig) {
		t.Fatal("valid signature refused")
	}

	// Hedged: two signatures of the same message differ in the ML-DSA half
	// (Ed25519 is deterministic, so that half repeats).
	sig2, err := CompositeSign(k, ContextPost, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig[:ed25519.SignatureSize], sig2[:ed25519.SignatureSize]) {
		t.Fatal("Ed25519 half should be deterministic")
	}
	if bytes.Equal(sig[ed25519.SignatureSize:], sig2[ed25519.SignatureSize:]) {
		t.Fatal("ML-DSA half repeated: signing is not hedged")
	}
	if !CompositeVerify(k.PublicKey, ContextPost, msg, sig2) {
		t.Fatal("second signature refused")
	}
}

func TestCompositeVerifyRefuses(t *testing.T) {
	k := mustCompositeKey(t)
	other := mustCompositeKey(t)
	msg := []byte("payload")
	sig, err := CompositeSign(k, ContextPost, msg)
	if err != nil {
		t.Fatal(err)
	}
	otherSig, err := CompositeSign(other, ContextPost, msg)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(b []byte, i int) []byte {
		c := append([]byte(nil), b...)
		c[i] ^= 1
		return c
	}
	splice := func(edFrom, mlFrom []byte) []byte {
		return append(append([]byte(nil), edFrom[:ed25519.SignatureSize]...), mlFrom[ed25519.SignatureSize:]...)
	}

	cases := map[string]struct {
		pub, msg, sig []byte
		ctx           SigningContext
	}{
		"wrong context":             {k.PublicKey, msg, sig, ContextComment},
		"wrong message":             {k.PublicKey, []byte("other"), sig, ContextPost},
		"wrong key":                 {other.PublicKey, msg, sig, ContextPost},
		"flipped Ed25519 half":      {k.PublicKey, msg, flip(sig, 0), ContextPost},
		"flipped ML-DSA half":       {k.PublicKey, msg, flip(sig, ed25519.SignatureSize+10), ContextPost},
		"ML-DSA half from another":  {k.PublicKey, msg, splice(sig, otherSig), ContextPost},
		"Ed25519 half from another": {k.PublicKey, msg, splice(otherSig, sig), ContextPost},
		"short signature":           {k.PublicKey, msg, sig[:CompositeSignatureSize-1], ContextPost},
		"Ed25519 signature only":    {k.PublicKey, msg, sig[:ed25519.SignatureSize], ContextPost},
		"short public key":          {k.PublicKey[:CompositePublicKeySize-1], msg, sig, ContextPost},
		"Ed25519 public key only":   {k.PublicKey[:ed25519.PublicKeySize], msg, sig, ContextPost},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if CompositeVerify(tc.pub, tc.ctx, tc.msg, tc.sig) {
				t.Fatal("verified")
			}
		})
	}
}

// TestCompositeNeedsBothHalves is the point of the composite: a forger who
// can make one half (a quantum computer against Ed25519, or a flaw in ML-DSA)
// still fails without the other. The forger here holds one half's real
// private key and signs that half correctly; the other half is junk.
func TestCompositeNeedsBothHalves(t *testing.T) {
	k := mustCompositeKey(t)
	msg := []byte("payload")
	m := CompositeMessage(ContextPost, msg)

	edOnly := append(ed25519.Sign(k.ed, m), make([]byte, CompositeSignatureSize-ed25519.SignatureSize)...)
	if CompositeVerify(k.PublicKey, ContextPost, msg, edOnly) {
		t.Fatal("a correct Ed25519 half alone verified")
	}

	mlSig, err := k.ml.Sign(nil, m, nil)
	if err != nil {
		t.Fatal(err)
	}
	mlOnly := append(make([]byte, ed25519.SignatureSize), mlSig...)
	if CompositeVerify(k.PublicKey, ContextPost, msg, mlOnly) {
		t.Fatal("a correct ML-DSA half alone verified")
	}
}

// TestCompositeHalfIsNotALegacySignature checks the domain separation: the
// Ed25519 half of a composite signature does not verify as an ordinary
// Ed25519 signature over the same context and message (ctx || 0x00 ||
// message, the form records were signed in before #407).
func TestCompositeHalfIsNotALegacySignature(t *testing.T) {
	k := mustCompositeKey(t)
	msg := []byte("payload")
	sig, err := CompositeSign(k, ContextPost, msg)
	if err != nil {
		t.Fatal(err)
	}
	edPub := ed25519.PublicKey(k.PublicKey[:ed25519.PublicKeySize])
	legacy := append(append([]byte(ContextPost), 0x00), msg...)
	if ed25519.Verify(edPub, legacy, sig[:ed25519.SignatureSize]) {
		t.Fatal("the Ed25519 half verified as a plain signature")
	}
	if !ed25519.Verify(edPub, CompositeMessage(ContextPost, msg), sig[:ed25519.SignatureSize]) {
		t.Fatal("the Ed25519 half should verify over the composite message")
	}
}

func TestCompositeKeyFromSeed(t *testing.T) {
	k := mustCompositeKey(t)
	again, err := CompositeSigningKeyFromSeed(k.Seed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.PublicKey, k.PublicKey) {
		t.Fatal("same seed gave a different public key")
	}
	for _, n := range []int{0, 31, 33, 64} {
		if _, err := CompositeSigningKeyFromSeed(make([]byte, n)); err == nil {
			t.Fatalf("accepted a %d-byte seed", n)
		}
	}
}

func TestParseCompositePublicKey(t *testing.T) {
	k := mustCompositeKey(t)
	if err := ParseCompositePublicKey(k.PublicKey); err != nil {
		t.Fatalf("valid key refused: %v", err)
	}
	for name, b := range map[string][]byte{
		"empty":                   nil,
		"one byte short":          k.PublicKey[:CompositePublicKeySize-1],
		"one byte long":           append(append([]byte(nil), k.PublicKey...), 0),
		"Ed25519 public key only": k.PublicKey[:ed25519.PublicKeySize],
		// y = p + 3 encodes a real point of large order, but not in its
		// canonical form (y = 3), so only the canonical check refuses it.
		"non-canonical Ed25519 half": append(mustHexBytes(t, "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), k.PublicKey[ed25519.PublicKeySize:]...),
	} {
		t.Run(name, func(t *testing.T) {
			if err := ParseCompositePublicKey(b); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// smallOrderEd25519Keys are Ed25519 public key encodings of small-order
// points (order 1, 2, 4 and 8), plus a non-canonical encoding of the
// identity. Each can be paired with a junk Ed25519 half that "verifies" for
// any message, so a composite key must never carry one (review of #410).
var smallOrderEd25519Keys = map[string]string{
	"identity (order 1)":                "0100000000000000000000000000000000000000000000000000000000000000",
	"order 2":                           "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"order 4":                           "0000000000000000000000000000000000000000000000000000000000000000",
	"order 8":                           "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"identity, non-canonical y = p + 1": "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
}

// TestCompositeRefusesSmallOrderEd25519Keys reproduces the review finding:
// an attacker's key made of the identity point and a victim's real ML-DSA
// key, with an Ed25519 half of R = identity, S = 0, must not verify, and the
// key must not parse.
func TestCompositeRefusesSmallOrderEd25519Keys(t *testing.T) {
	victim := mustCompositeKey(t)
	msg := []byte("anything at all")
	victimSig, err := CompositeSign(victim, ContextPost, msg)
	if err != nil {
		t.Fatal(err)
	}
	for name, edHex := range smallOrderEd25519Keys {
		t.Run(name, func(t *testing.T) {
			edPub, err := hex.DecodeString(edHex)
			if err != nil {
				t.Fatal(err)
			}
			// Each must be a real point, so this tests the small-order rule
			// and not only a decode failure.
			if _, err := new(edwards25519.Point).SetBytes(edPub); err != nil {
				t.Fatalf("test key is not a point: %v", err)
			}
			pub := append(append([]byte(nil), edPub...), victim.PublicKey[ed25519.PublicKeySize:]...)
			if err := ParseCompositePublicKey(pub); err == nil {
				t.Error("ParseCompositePublicKey accepted the key")
			}
			// Ed25519 half: R = this small-order point, S = 0.
			sig := append(append(append([]byte(nil), edPub...), make([]byte, 32)...), victimSig[ed25519.SignatureSize:]...)
			if CompositeVerify(pub, ContextPost, msg, sig) {
				t.Error("CompositeVerify accepted a forged signature under the key")
			}
		})
	}
}

func mustHexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := new(edwards25519.Point).SetBytes(b); err != nil {
		t.Fatalf("%s is not a point: %v", s, err)
	}
	return b
}
