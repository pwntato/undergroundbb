package crypto

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"errors"
)

// X-Wing is the hybrid post-quantum KEM this package wraps group keys with
// (#401): ML-KEM-768 and X25519 side by side, their two shared secrets
// combined with SHA3-256, so a wrap stays confidential as long as either half
// holds. It is the construction draft-connolly-cfrg-xwing-kem specifies and
// the one @noble/post-quantum ships as ml_kem768_x25519, which the web client
// uses directly. This file is the Go side of the same bytes: the server never
// wraps or unwraps anything, so it exists for the shared test vectors and for
// validating public keys the server stores (#402, #403).
//
// Key layout, all fixed widths:
//
//	private key  32-byte seed
//	public key   ML-KEM-768 encapsulation key (1184) || X25519 public key (32)
//	ciphertext   ML-KEM-768 ciphertext (1088) || X25519 ephemeral public key (32)
//
// The private key is only the seed. SHAKE256(seed) expands to 96 bytes: the
// first 64 are the ML-KEM-768 seed (d || z, FIPS 203), the last 32 the X25519
// private key. A quantum attacker who recovers the X25519 private key from the
// public key cannot run SHAKE256 backwards to the seed, so the ML-KEM half
// stays out of reach. That is why deriving both halves from one seed is fine
// here, and why nothing may ever derive the seed from an X25519 key.
const (
	XWingSeedSize       = 32
	XWingPublicKeySize  = mlkem.EncapsulationKeySize768 + 32
	XWingCiphertextSize = mlkem.CiphertextSize768 + 32
	// xwingEncapsRandomSize is the derandomized encapsulation input: 32 bytes
	// of ML-KEM coins, then the 32-byte X25519 ephemeral private key. The
	// order matches @noble/post-quantum's encapsulate(publicKey, randomness).
	xwingEncapsRandomSize = 64
)

// xwingLabel is X-Wing's domain-separation label, the six ASCII bytes \.//^\
// (hex 5c2e2f2f5e5c), fixed by the spec.
const xwingLabel = `\.//^\`

// hybridWrapInfo labels the HKDF step that turns an X-Wing shared secret into
// an AES-256-GCM key. It is a new label, never the removed X25519-only wrap's
// "underground-bb:x25519-wrap:v1" (#403), so a key from one scheme can never
// be mistaken for a key from the other.
const hybridWrapInfo = "underground-bb:xwing-wrap:v1"

// ErrInvalidCiphertext is returned when a hybrid wrap's KEM ciphertext has the
// wrong length or its X25519 half is not a usable point.
var ErrInvalidCiphertext = errors.New("crypto: invalid KEM ciphertext")

// XWingKey is an X-Wing keypair. Seed is the whole private key; the expanded
// halves are kept so decapsulation does not re-run SHAKE256 and key setup.
type XWingKey struct {
	Seed      []byte
	PublicKey []byte
	mlkem     *mlkem.DecapsulationKey768
	x25519    *ecdh.PrivateKey
}

// GenerateXWingKey generates a new X-Wing keypair from a fresh random seed.
func GenerateXWingKey() (*XWingKey, error) {
	seed := make([]byte, XWingSeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return XWingKeyFromSeed(seed)
}

// XWingKeyFromSeed expands a 32-byte seed into the keypair, exactly as
// X-Wing's KeyGen does.
func XWingKeyFromSeed(seed []byte) (*XWingKey, error) {
	if len(seed) != XWingSeedSize {
		return nil, errors.New("crypto: X-Wing seed must be 32 bytes")
	}
	expanded := sha3.SumSHAKE256(seed, 96)
	dk, err := mlkem.NewDecapsulationKey768(expanded[:64])
	if err != nil {
		return nil, err
	}
	sk, err := ecdh.X25519().NewPrivateKey(expanded[64:])
	if err != nil {
		return nil, err
	}
	pub := make([]byte, 0, XWingPublicKeySize)
	pub = append(pub, dk.EncapsulationKey().Bytes()...)
	pub = append(pub, sk.PublicKey().Bytes()...)
	return &XWingKey{
		Seed:      append([]byte(nil), seed...),
		PublicKey: pub,
		mlkem:     dk,
		x25519:    sk,
	}, nil
}

// lowOrderProbe is the fixed X25519 private key parseXWingPublicKey runs its
// trial ECDH with. It protects nothing; it only has to be a valid scalar.
var lowOrderProbe = func() *ecdh.PrivateKey {
	k, err := ecdh.X25519().NewPrivateKey(make([]byte, 32))
	if err != nil {
		panic(err)
	}
	return k
}()

// xwingPublicKey is a parsed X-Wing public key.
type xwingPublicKey struct {
	mlkem  *mlkem.EncapsulationKey768
	x25519 *ecdh.PublicKey
	raw    []byte
}

// ParseXWingPublicKey checks that b is a well-formed X-Wing public key: the
// right length, an ML-KEM-768 encapsulation key that passes FIPS 203's
// modulus check, and an X25519 key that is not a low-order point. The server calls this before
// storing a user's wrapping key (#402), so a client is never served a key
// that every wrap would fail against.
func ParseXWingPublicKey(b []byte) error {
	_, err := parseXWingPublicKey(b)
	return err
}

func parseXWingPublicKey(b []byte) (*xwingPublicKey, error) {
	if len(b) != XWingPublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	ek, err := mlkem.NewEncapsulationKey768(b[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	xpub, err := ecdh.X25519().NewPublicKey(b[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	// NewPublicKey takes any 32 bytes, including a low-order point, against
	// which every ECDH (and so every wrap) fails. A trial ECDH finds one: the
	// clamped scalar is a multiple of 8, so the result is all zeros, which
	// ECDH refuses, exactly when the point is low order. Any fixed private
	// key will do.
	if _, err := lowOrderProbe.ECDH(xpub); err != nil {
		return nil, ErrInvalidPublicKey
	}
	return &xwingPublicKey{mlkem: ek, x25519: xpub, raw: b}, nil
}

// xwingEncapsulate is X-Wing's Encaps. random nil means fresh randomness;
// otherwise it must be xwingEncapsRandomSize bytes and the result is
// reproducible, which only the test vectors may rely on.
func xwingEncapsulate(pk *xwingPublicKey, random []byte) (sharedSecret, ciphertext []byte, err error) {
	var ssM, ctM []byte
	var ephemeral *ecdh.PrivateKey
	if random == nil {
		ssM, ctM = pk.mlkem.Encapsulate()
		ephemeral, err = ecdh.X25519().GenerateKey(rand.Reader)
	} else {
		if len(random) != xwingEncapsRandomSize {
			return nil, nil, errors.New("crypto: X-Wing encapsulation randomness must be 64 bytes")
		}
		ssM, ctM, err = encapsulate768Derandomized(pk.mlkem, random[:32])
		if err != nil {
			return nil, nil, err
		}
		ephemeral, err = ecdh.X25519().NewPrivateKey(random[32:])
	}
	if err != nil {
		return nil, nil, err
	}
	ssX, err := ephemeral.ECDH(pk.x25519)
	if err != nil {
		return nil, nil, err
	}
	ctX := ephemeral.PublicKey().Bytes()
	ct := make([]byte, 0, XWingCiphertextSize)
	ct = append(ct, ctM...)
	ct = append(ct, ctX...)
	return xwingCombine(ssM, ssX, ctX, pk.raw[mlkem.EncapsulationKeySize768:]), ct, nil
}

// Decapsulate is X-Wing's Decaps: the shared secret ct encapsulates to k.
// ML-KEM decapsulation never fails on a well-sized ciphertext (a tampered
// one yields an unrelated secret, so the AES-GCM step after it fails), so an
// error here means a malformed ciphertext.
func (k *XWingKey) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != XWingCiphertextSize {
		return nil, ErrInvalidCiphertext
	}
	ssM, err := k.mlkem.Decapsulate(ct[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	ctX := ct[mlkem.CiphertextSize768:]
	epub, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	ssX, err := k.x25519.ECDH(epub)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	return xwingCombine(ssM, ssX, ctX, k.PublicKey[mlkem.EncapsulationKeySize768:]), nil
}

// xwingCombine is X-Wing's combiner:
// SHA3-256(ss_M || ss_X || ct_X || pk_X || label). The ML-KEM ciphertext and
// public key are left out on purpose; the spec explains why ML-KEM already
// binds them.
func xwingCombine(ssM, ssX, ctX, pkX []byte) []byte {
	in := make([]byte, 0, len(ssM)+len(ssX)+len(ctX)+len(pkX)+len(xwingLabel))
	in = append(in, ssM...)
	in = append(in, ssX...)
	in = append(in, ctX...)
	in = append(in, pkX...)
	in = append(in, xwingLabel...)
	sum := sha3.Sum256(in)
	return sum[:]
}

// HybridWrapped is a group key (or other secret) wrapped to an X-Wing public
// key: the KEM ciphertext plus an AES-256-GCM nonce and ciphertext.
type HybridWrapped struct {
	KEMCiphertext []byte
	Nonce         []byte
	Ciphertext    []byte
}

// HybridWrap wraps plaintext to an X-Wing public key: encapsulate, derive an
// AES-256-GCM key from the shared secret with HKDF-SHA256 under
// hybridWrapInfo, and encrypt with a fresh random nonce. It is the only way
// a secret is wrapped to a user's key: the X25519-only wrap was removed in
// #403, with no reading path, since prod is wiped first (#408).
//
// aad binds the wrap to its address, per the AAD table in docs/DESIGN.md
// (e.g. group id and generation number).
//
// HybridWrap gives confidentiality only, no sender authentication.
// recipientPub is a public value (the server stores and serves it), so anyone
// can make a HybridWrapped that HybridUnwrap accepts. Under this project's
// threat model the server is untrusted and can write to the table, so it
// could substitute a member's wrapped group key with one it made itself, and
// the recipient would unwrap it. Callers MUST authenticate a wrap
// independently before trusting it: e.g. the invite handshake in
// docs/DESIGN.md only wraps to a key the invitee signed in an earlier step.
func HybridWrap(recipientPub, plaintext, aad []byte) (*HybridWrapped, error) {
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return hybridWrap(recipientPub, nil, nonce, plaintext, aad)
}

// HybridWrapDeterministic fixes the encapsulation randomness and the GCM
// nonce. It exists ONLY to generate and check the fixed test vectors under
// internal/crypto/testdata. Any other use repeats a KEM ciphertext and a GCM
// nonce, which is the break documented on Encrypt.
func HybridWrapDeterministic(recipientPub, random, nonce, plaintext, aad []byte) (*HybridWrapped, error) {
	if random == nil {
		return nil, errors.New("crypto: HybridWrapDeterministic needs fixed randomness")
	}
	return hybridWrap(recipientPub, random, nonce, plaintext, aad)
}

func hybridWrap(recipientPub, random, nonce, plaintext, aad []byte) (*HybridWrapped, error) {
	pk, err := parseXWingPublicKey(recipientPub)
	if err != nil {
		return nil, err
	}
	ss, ct, err := xwingEncapsulate(pk, random)
	if err != nil {
		return nil, err
	}
	key, err := deriveHybridWrapKey(ss)
	if err != nil {
		return nil, err
	}
	ciphertext, err := EncryptWithNonce(key, nonce, plaintext, aad)
	if err != nil {
		return nil, err
	}
	return &HybridWrapped{KEMCiphertext: ct, Nonce: nonce, Ciphertext: ciphertext}, nil
}

// HybridUnwrap reverses HybridWrap. aad must match exactly what HybridWrap
// authenticated.
func HybridUnwrap(k *XWingKey, w *HybridWrapped, aad []byte) ([]byte, error) {
	ss, err := k.Decapsulate(w.KEMCiphertext)
	if err != nil {
		return nil, err
	}
	key, err := deriveHybridWrapKey(ss)
	if err != nil {
		return nil, err
	}
	return Decrypt(key, w.Nonce, w.Ciphertext, aad)
}

// deriveHybridWrapKey turns the X-Wing shared secret into the AES-256-GCM
// key. X-Wing's combiner already binds the X25519 ciphertext and public key,
// so nothing else goes into info. This derivation must never change once real
// data exists under it: a silently changed derivation locks every member out
// of every group key wrapped under the old one (#20, docs/DESIGN.md).
func deriveHybridWrapKey(sharedSecret []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, sharedSecret, nil, hybridWrapInfo, KeySize)
}
