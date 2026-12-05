package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"errors"

	"filippo.io/edwards25519"
)

// Composite signatures (#405): Ed25519 and ML-DSA-65 over the same message,
// both stored, both required. A forger has to break both, so the signature
// holds while either does. A large quantum computer breaks Ed25519 (it can
// compute the private key from the public key); ML-DSA-65 (FIPS 204) is
// built to survive one. Ed25519 stays in so that a flaw found in the much
// younger ML-DSA cannot alone forge anything either.
//
// Nothing calls this yet: #406 gives every identity a composite key and #407
// moves every signed record onto it. Prod is wiped before it goes live
// (#408), so there are no Ed25519-only signatures to keep accepting.
//
// Layout, all fixed widths:
//
//	private key  32-byte seed
//	public key   Ed25519 public key (32) || ML-DSA-65 public key (1952)
//	signature    Ed25519 signature (64) || ML-DSA-65 signature (3309)
//
// SHAKE256(seed) expands to 64 bytes: the first 32 are the Ed25519 seed,
// the last 32 the ML-DSA-65 seed (xi, FIPS 204). The same argument as for
// X-Wing makes one seed safe: whoever recovers the Ed25519 private key from
// its public key cannot run SHAKE256 backwards to the ML-DSA half. This is
// also the expansion @noble/post-quantum's combineSigners(32,
// expandSeedXof(shake256), ed25519, ml_dsa65) uses, which the web tests use
// as an independent check.
const (
	CompositeSeedSize      = 32
	CompositePublicKeySize = ed25519.PublicKeySize + 1952
	CompositeSignatureSize = ed25519.SignatureSize + 3309
)

// compositeDomain starts every message a composite key signs. Both halves
// sign CompositeMessage(ctx, message), never the bare message and never the
// plain ctx||0x00||message form, so neither half can be cut off and passed off as a
// signature in some other scheme: an Ed25519 half lifted out of a composite
// signature would only verify against an Ed25519 verifier that was handed
// this exact prefix, and no SigningContext is named "composite-sig".
const compositeDomain = "underground-bb:composite-sig:v1"

// CompositeSigningKey is a composite keypair. Seed is the whole private key.
type CompositeSigningKey struct {
	Seed      []byte
	PublicKey []byte
	ed        ed25519.PrivateKey
	ml        *mldsa.PrivateKey
}

// GenerateCompositeSigningKey makes a keypair from a fresh random seed.
func GenerateCompositeSigningKey() (*CompositeSigningKey, error) {
	seed := make([]byte, CompositeSeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return CompositeSigningKeyFromSeed(seed)
}

// CompositeSigningKeyFromSeed expands a 32-byte seed into the keypair.
func CompositeSigningKeyFromSeed(seed []byte) (*CompositeSigningKey, error) {
	if len(seed) != CompositeSeedSize {
		return nil, errors.New("crypto: composite signing seed must be 32 bytes")
	}
	expanded := sha3.SumSHAKE256(seed, 64)
	ed := ed25519.NewKeyFromSeed(expanded[:32])
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), expanded[32:])
	if err != nil {
		return nil, err
	}
	pub := make([]byte, 0, CompositePublicKeySize)
	pub = append(pub, ed.Public().(ed25519.PublicKey)...)
	pub = append(pub, ml.PublicKey().Bytes()...)
	return &CompositeSigningKey{
		Seed:      append([]byte(nil), seed...),
		PublicKey: pub,
		ed:        ed,
		ml:        ml,
	}, nil
}

// CompositeSign signs message under ctx with both halves. The ML-DSA half is
// hedged (FIPS 204's default: fresh randomness mixed into each signature).
func CompositeSign(k *CompositeSigningKey, ctx SigningContext, message []byte) ([]byte, error) {
	return compositeSign(k, ctx, message, false)
}

// CompositeSignDeterministic uses ML-DSA's deterministic variant. It exists
// ONLY so the test vectors can pin a signature byte for byte; every other
// caller uses CompositeSign.
func CompositeSignDeterministic(k *CompositeSigningKey, ctx SigningContext, message []byte) ([]byte, error) {
	return compositeSign(k, ctx, message, true)
}

func compositeSign(k *CompositeSigningKey, ctx SigningContext, message []byte, deterministic bool) ([]byte, error) {
	m := CompositeMessage(ctx, message)
	var mlSig []byte
	var err error
	if deterministic {
		mlSig, err = k.ml.SignDeterministic(m, nil)
	} else {
		mlSig, err = k.ml.Sign(nil, m, nil)
	}
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 0, CompositeSignatureSize)
	sig = append(sig, ed25519.Sign(k.ed, m)...)
	sig = append(sig, mlSig...)
	return sig, nil
}

// CompositeVerify reports whether signature is a composite signature of
// message under ctx by pub: both halves must verify. Like Verify, it returns
// false for any failure (wrong context, message, key, a malformed key or
// signature, or either half alone), and callers must not try to tell these
// apart.
func CompositeVerify(pub []byte, ctx SigningContext, message, signature []byte) bool {
	if len(signature) != CompositeSignatureSize || ParseCompositePublicKey(pub) != nil {
		return false
	}
	mlPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub[ed25519.PublicKeySize:])
	if err != nil {
		return false
	}
	m := CompositeMessage(ctx, message)
	// Check both halves every time rather than stopping at the first
	// failure. Nothing here is secret, but it keeps the rule simple: a
	// signature is valid only when both checks pass.
	edOK := ed25519.Verify(ed25519.PublicKey(pub[:ed25519.PublicKeySize]), m, signature[:ed25519.SignatureSize])
	mlOK := mldsa.Verify(mlPub, m, signature[ed25519.SignatureSize:], nil) == nil
	return edOK && mlOK
}

// ParseCompositePublicKey checks that b is a well-formed composite public
// key. The server runs it before storing a user's signing key (#406), and
// CompositeVerify runs it on every key it is handed, so a key refused here
// can never verify anything.
//
// The Ed25519 half must be the canonical encoding of a point that is not of
// small order. A small-order key (the identity, or any of the other seven
// points whose order divides 8) lets a junk Ed25519 half "verify" for any
// message, and Go and noble disagree about some of those signatures, so the
// server and the browser would disagree about whether the record is genuine
// (review of #410). web/src/lib/crypto/composite.ts applies the same rule.
//
// The ML-DSA-65 half is a length check only: every 1952-byte string decodes
// as an ML-DSA-65 public key, so there is nothing more to check. A bad one
// simply never verifies.
func ParseCompositePublicKey(b []byte) error {
	if len(b) != CompositePublicKeySize {
		return ErrInvalidPublicKey
	}
	edPub := b[:ed25519.PublicKeySize]
	p, err := new(edwards25519.Point).SetBytes(edPub)
	if err != nil {
		return ErrInvalidPublicKey
	}
	// SetBytes accepts non-canonical encodings; re-encoding catches them.
	if !bytes.Equal(p.Bytes(), edPub) {
		return ErrInvalidPublicKey
	}
	// Small order means [8]P is the identity.
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return ErrInvalidPublicKey
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b[ed25519.PublicKeySize:]); err != nil {
		return ErrInvalidPublicKey
	}
	return nil
}

// CompositeMessage is what both halves sign (exported for the test vectors):
// compositeDomain || 0x00 || ctx || 0x00 || message. No SigningContext
// contains a zero byte, so the encoding is unambiguous.
func CompositeMessage(ctx SigningContext, message []byte) []byte {
	out := make([]byte, 0, len(compositeDomain)+1+len(ctx)+1+len(message))
	out = append(out, compositeDomain...)
	out = append(out, 0x00)
	out = append(out, ctx...)
	out = append(out, 0x00)
	out = append(out, message...)
	return out
}
