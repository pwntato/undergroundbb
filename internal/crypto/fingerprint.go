package crypto

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"strings"
)

// fingerprintDomain is the domain-separation prefix folded into every
// fingerprint, so a fingerprint can never collide with a hash computed for
// any other purpose over the same two public keys. v2 covers the composite
// signing key and the X-Wing wrapping key (#406, #402); v1 covered the bare
// Ed25519 and X25519 keys.
const fingerprintDomain = "underground-bb:fingerprint:v2"

// fingerprintDigits is the displayed length of a fingerprint: 60 decimal
// digits in twelve groups of five, per docs/DESIGN.md.
const fingerprintDigits = 60

// Fingerprint computes a user's fingerprint per docs/DESIGN.md: SHA-256 over
// a domain-separation prefix followed by both of the user's current public
// keys in a fixed order (composite Ed25519 + ML-DSA-65 signing key, then
// X-Wing wrapping key), displayed as 60 decimal digits in twelve groups of
// five.
//
// Both keys are covered, each in full (both halves), because the wrapping
// key is what substitution attacks actually target (group keys wrap to it);
// covering only the signing key would let an operator swap the wrapping key
// while a fingerprint comparison still passed, and covering only one half of
// either key would let an operator swap the other half. Only current keys are
// covered -- a superseded signing key from a prior rotation is never
// included, so rotating does not change a fingerprint a counterparty already
// verified.
//
// Decimal digits rather than hex are what make reading the whole value aloud
// realistic, which is the only fingerprint comparison worth anything. A
// 256-bit digest needs up to 78 decimal digits to represent in full; taking
// only the LOW-ORDER 60 digits of that decimal expansion (zero-padded on the
// left to a full 78 digits first, so the cut point is always the same
// position regardless of the digest's magnitude) is an arbitrary but fixed
// and collision-resistant-enough truncation -- 60 decimal digits (~199 bits)
// is far beyond what grinding a preimage match at both ends of a comparison
// could feasibly attack, quantum computers included (Grover halves it to
// ~99 bits).
func Fingerprint(signingPub, wrappingPub []byte) (string, error) {
	if len(signingPub) != CompositePublicKeySize {
		return "", ErrInvalidPublicKey
	}
	if len(wrappingPub) != XWingPublicKeySize {
		return "", ErrInvalidPublicKey
	}

	h := sha256.New()
	h.Write([]byte(fingerprintDomain))
	h.Write(signingPub)
	h.Write(wrappingPub)
	digest := h.Sum(nil)

	return formatFingerprint(digest), nil
}

// formatFingerprint renders a 32-byte digest as its decimal expansion
// zero-padded to 78 digits (2^256-1 needs at most 78 decimal digits), takes
// the low-order 60 of those digits, and groups them in fives separated by
// hyphens.
func formatFingerprint(digest []byte) string {
	n := new(big.Int).SetBytes(digest)
	full := fmt.Sprintf("%078s", n.String())
	digits := full[len(full)-fingerprintDigits:]

	var b strings.Builder
	b.Grow(fingerprintDigits + fingerprintDigits/5 - 1)
	for i := 0; i < len(digits); i += 5 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(digits[i : i+5])
	}
	return b.String()
}
