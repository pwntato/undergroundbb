package handlers

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/pwntato/undergroundbb/internal/crypto"
)

// testIdentity is a real composite signing key and X-Wing wrapping key, the
// pair every account holds since #402/#406. Registration refuses anything
// that does not parse as both, so even tests that never sign or wrap need
// genuine keys.
type testIdentity struct {
	sign *crypto.CompositeSigningKey
	wrap *crypto.XWingKey
}

func newTestIdentity() testIdentity {
	sign, err := crypto.GenerateCompositeSigningKey()
	if err != nil {
		panic(err) // test-only helper; crypto/rand failing means the environment is broken
	}
	wrap, err := crypto.GenerateXWingKey()
	if err != nil {
		panic(err)
	}
	return testIdentity{sign: sign, wrap: wrap}
}

// newSigningPub and newWrappingPub return a fresh valid public key of each
// kind, for tests that only need distinct keys.
func newSigningPub() []byte  { return newTestIdentity().sign.PublicKey }
func newWrappingPub() []byte { return newTestIdentity().wrap.PublicKey }

// breakMLDSAHalf flips the last byte of a base64 composite signature, which
// lies in the ML-DSA-65 half: the Ed25519 half still verifies on its own.
func breakMLDSAHalf(t *testing.T, sigB64 string) string {
	t.Helper()
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != crypto.CompositeSignatureSize {
		t.Fatalf("not a composite signature: %d bytes, %v", len(sig), err)
	}
	sig[len(sig)-1] ^= 1
	return base64.StdEncoding.EncodeToString(sig)
}

// smallOrderEd25519Half returns pub with its Ed25519 half replaced by the
// identity point (a small-order point), keeping the real ML-DSA-65 half.
func smallOrderEd25519Half(pub []byte) []byte {
	out := bytes.Clone(pub)
	clear(out[:32])
	out[0] = 1
	return out
}

// lowOrderX25519Half returns an X-Wing public key with its X25519 half
// replaced by u = 0, a low-order point, keeping the real ML-KEM-768 half.
func lowOrderX25519Half(pub []byte) []byte {
	out := bytes.Clone(pub)
	clear(out[len(out)-32:])
	return out
}
