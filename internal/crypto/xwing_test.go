package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"errors"
	"testing"
)

func mustXWingKey(t *testing.T) *XWingKey {
	t.Helper()
	k, err := GenerateXWingKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestXWingKeyMatchesStdlibHPKE checks our seed expansion against Go's own
// X-Wing (crypto/hpke's MLKEM768X25519 KEM), a second implementation: the
// same 32-byte seed must give the same public key.
func TestXWingKeyMatchesStdlibHPKE(t *testing.T) {
	for i := 0; i < 8; i++ {
		k := mustXWingKey(t)
		ref, err := hpke.MLKEM768X25519().NewPrivateKey(k.Seed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ref.PublicKey().Bytes(), k.PublicKey) {
			t.Fatalf("public key differs from crypto/hpke's for seed %x", k.Seed)
		}
	}
}

// TestHybridWrapDecapsulatesUnderStdlibHPKE checks the other direction
// against crypto/hpke: a ciphertext hpke.Seal makes to our public key carries
// an X-Wing encapsulation, and the hpke recipient built from our seed opens
// it. Together with the test above this pins key expansion and the public key
// layout. It cannot check our Decapsulate (crypto/hpke does not expose the
// shared secret, and Decapsulate accepts any 1120 bytes); the noble vectors
// pin Encaps/Decaps byte for byte.
func TestHybridWrapDecapsulatesUnderStdlibHPKE(t *testing.T) {
	k := mustXWingKey(t)
	pub, err := hpke.MLKEM768X25519().NewPublicKey(k.PublicKey)
	if err != nil {
		t.Fatalf("crypto/hpke refused our public key: %v", err)
	}
	ct, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("info"), []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := hpke.MLKEM768X25519().NewPrivateKey(k.Seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("info"), ct); err != nil {
		t.Fatalf("crypto/hpke could not open with our seed: %v", err)
	}
}

func TestHybridWrapRoundTrip(t *testing.T) {
	k := mustXWingKey(t)
	plaintext := []byte("a 32-byte group key goes here!!!")
	aad := []byte("GROUP#g:MEMBER#u:GEN#1")
	w, err := HybridWrap(k.PublicKey, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.KEMCiphertext) != XWingCiphertextSize {
		t.Fatalf("KEM ciphertext is %d bytes, want %d", len(w.KEMCiphertext), XWingCiphertextSize)
	}
	got, err := HybridUnwrap(k, w, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("got %q", got)
	}

	// Two wraps of the same plaintext never share a KEM ciphertext or nonce.
	w2, err := HybridWrap(k.PublicKey, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(w.KEMCiphertext, w2.KEMCiphertext) || bytes.Equal(w.Nonce, w2.Nonce) {
		t.Fatal("two wraps repeated their randomness")
	}
}

func TestHybridUnwrapRefuses(t *testing.T) {
	k := mustXWingKey(t)
	aad := []byte("GROUP#g:MEMBER#u:GEN#1")
	w, err := HybridWrap(k.PublicKey, []byte("secret"), aad)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(b []byte, i int) []byte {
		c := append([]byte(nil), b...)
		c[i] ^= 1
		return c
	}

	cases := map[string]struct {
		key *XWingKey
		w   *HybridWrapped
		aad []byte
	}{
		"wrong aad":               {k, w, []byte("GROUP#g:MEMBER#u:GEN#2")},
		"wrong key":               {mustXWingKey(t), w, aad},
		"tampered ML-KEM half":    {k, &HybridWrapped{flip(w.KEMCiphertext, 0), w.Nonce, w.Ciphertext}, aad},
		"tampered X25519 half":    {k, &HybridWrapped{flip(w.KEMCiphertext, mlkem.CiphertextSize768), w.Nonce, w.Ciphertext}, aad},
		"tampered AES ciphertext": {k, &HybridWrapped{w.KEMCiphertext, w.Nonce, flip(w.Ciphertext, 0)}, aad},
		"short KEM ciphertext":    {k, &HybridWrapped{w.KEMCiphertext[:XWingCiphertextSize-1], w.Nonce, w.Ciphertext}, aad},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := HybridUnwrap(tc.key, tc.w, tc.aad); err == nil {
				t.Fatal("unwrap succeeded")
			}
		})
	}
}

// TestHybridWrapNeedsBothHalves is the point of a hybrid: an attacker who
// breaks one half (a quantum computer against X25519, or a flaw in ML-KEM)
// and so knows that half's shared secret still cannot derive the wrapping
// key without the other.
func TestHybridWrapNeedsBothHalves(t *testing.T) {
	k := mustXWingKey(t)
	aad := []byte("aad")
	random := bytes.Repeat([]byte{7}, xwingEncapsRandomSize)
	w, err := HybridWrapDeterministic(k.PublicKey, random, bytes.Repeat([]byte{9}, NonceSize), []byte("secret"), aad)
	if err != nil {
		t.Fatal(err)
	}

	// The real halves, recomputed from the recipient's side.
	ssM, err := k.mlkem.Decapsulate(w.KEMCiphertext[:mlkem.CiphertextSize768])
	if err != nil {
		t.Fatal(err)
	}
	ctX := w.KEMCiphertext[mlkem.CiphertextSize768:]
	epub, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		t.Fatal(err)
	}
	ssX, err := k.x25519.ECDH(epub)
	if err != nil {
		t.Fatal(err)
	}
	pkX := k.PublicKey[mlkem.EncapsulationKeySize768:]

	open := func(ssM, ssX []byte) error {
		key, err := deriveHybridWrapKey(xwingCombine(ssM, ssX, ctX, pkX))
		if err != nil {
			return err
		}
		_, err = Decrypt(key, w.Nonce, w.Ciphertext, aad)
		return err
	}
	if err := open(ssM, ssX); err != nil {
		t.Fatalf("both real halves must open it: %v", err)
	}
	wrong := bytes.Repeat([]byte{1}, 32)
	if err := open(wrong, ssX); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("X25519 half alone opened it (err %v)", err)
	}
	if err := open(ssM, wrong); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("ML-KEM half alone opened it (err %v)", err)
	}
}

func TestParseXWingPublicKey(t *testing.T) {
	k := mustXWingKey(t)
	if err := ParseXWingPublicKey(k.PublicKey); err != nil {
		t.Fatalf("valid key refused: %v", err)
	}

	// An ML-KEM coefficient of 0xFFF (4095) is above q = 3329, which FIPS
	// 203's modulus check refuses.
	badMLKEM := append([]byte(nil), k.PublicKey...)
	badMLKEM[0], badMLKEM[1] = 0xff, 0x0f

	// An all-zero X25519 half is a low-order point: every ECDH against it
	// fails, so every wrap to the key would fail.
	lowOrderX25519 := append([]byte(nil), k.PublicKey...)
	copy(lowOrderX25519[mlkem.EncapsulationKeySize768:], make([]byte, 32))
	// u = 1 is another of the small-order points (order 4).
	orderFourX25519 := append([]byte(nil), lowOrderX25519...)
	orderFourX25519[mlkem.EncapsulationKeySize768] = 1

	for name, b := range map[string][]byte{
		"low-order X25519 half": lowOrderX25519,
		"order-4 X25519 half":   orderFourX25519,
		"empty":                 nil,
		"one byte short":        k.PublicKey[:XWingPublicKeySize-1],
		"one byte long":         append(append([]byte(nil), k.PublicKey...), 0),
		"X25519 key only":       k.PublicKey[mlkem.EncapsulationKeySize768:],
		"bad ML-KEM key":        badMLKEM,
	} {
		t.Run(name, func(t *testing.T) {
			if err := ParseXWingPublicKey(b); !errors.Is(err, ErrInvalidPublicKey) {
				t.Fatalf("err = %v, want ErrInvalidPublicKey", err)
			}
			if _, err := HybridWrap(b, []byte("x"), nil); err == nil {
				t.Fatal("HybridWrap accepted the key")
			}
		})
	}
}

func TestXWingKeyFromSeedRefusesWrongLength(t *testing.T) {
	for _, n := range []int{0, 31, 33, 64} {
		if _, err := XWingKeyFromSeed(make([]byte, n)); err == nil {
			t.Fatalf("accepted a %d-byte seed", n)
		}
	}
}

func TestHybridWrapDeterministicNeedsRandomness(t *testing.T) {
	k := mustXWingKey(t)
	if _, err := HybridWrapDeterministic(k.PublicKey, nil, make([]byte, NonceSize), []byte("x"), nil); err == nil {
		t.Fatal("accepted nil randomness")
	}
	if _, err := HybridWrapDeterministic(k.PublicKey, make([]byte, 63), make([]byte, NonceSize), []byte("x"), nil); err == nil {
		t.Fatal("accepted 63 bytes of randomness")
	}
}
