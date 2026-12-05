package crypto

import (
	"crypto/ecdh"
	"crypto/ed25519"
)

// Interim helpers, #402/#406 until #403/#407.
//
// Every identity now holds a composite signing key (Ed25519 + ML-DSA-65) and
// an X-Wing wrapping key (ML-KEM-768 + X25519). Login and rotate-keys already
// use the full composite signature. Every other signed record still carries
// an Ed25519 signature made with the composite key's Ed25519 half (#407
// moves them to composite signatures), and every group-key wrap still wraps
// to the X-Wing key's X25519 half (#403 moves them to HybridWrap). Prod is
// wiped before release (#408), so this interim state never holds real data.
//
// Both halves are well defined: a composite public key starts with its
// Ed25519 public key, and an X-Wing public key ends with its X25519 public
// key.

// Ed25519Half returns the Ed25519 public key at the front of a composite
// public key, or false if pub is not composite-sized.
func Ed25519Half(compositePub []byte) (ed25519.PublicKey, bool) {
	if len(compositePub) != CompositePublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(compositePub[:ed25519.PublicKeySize]), true
}

// Ed25519PrivateKey returns the composite key's Ed25519 half, for signing
// the records that are not composite-signed yet (#407).
func (k *CompositeSigningKey) Ed25519PrivateKey() ed25519.PrivateKey {
	return k.ed
}

// VerifyRecord checks an Ed25519 signature on a signed record against the
// Ed25519 half of the signer's composite public key. #407 replaces its body
// with CompositeVerify. Like Verify, it returns false for every failure.
//
// The whole key must pass ParseCompositePublicKey first, as in the client's
// verifyRecord: a small-order Ed25519 half verifies a forged signature over
// any message, and a key that ParseCompositePublicKey refuses must never
// verify anything (review of #411).
func VerifyRecord(compositePub []byte, ctx SigningContext, message, signature []byte) bool {
	if ParseCompositePublicKey(compositePub) != nil {
		return false
	}
	ed, ok := Ed25519Half(compositePub)
	if !ok {
		return false
	}
	return Verify(ed, ctx, message, signature)
}

// X25519Half returns the X25519 public key at the end of an X-Wing public
// key, or false if pub is not X-Wing-sized.
func X25519Half(xwingPub []byte) ([]byte, bool) {
	if len(xwingPub) != XWingPublicKeySize {
		return nil, false
	}
	return xwingPub[XWingPublicKeySize-32:], true
}

// X25519PrivateKey returns the X-Wing key's X25519 half, for unwrapping the
// X25519 wraps that are not hybrid yet (#403).
func (k *XWingKey) X25519PrivateKey() *ecdh.PrivateKey {
	return k.x25519
}
