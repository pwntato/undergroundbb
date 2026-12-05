package crypto

import (
	"bytes"
	"crypto/ecdh"
	"testing"
)

// TestVerifyRecordUsesEd25519Half pins the interim record check (#406 until
// #407): a record signed by the composite key's Ed25519 half verifies under
// the full composite public key, and nothing else does.
func TestVerifyRecordUsesEd25519Half(t *testing.T) {
	k, err := GenerateCompositeSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateCompositeSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("record")
	sig, err := Sign(k.Ed25519PrivateKey(), ContextPost, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyRecord(k.PublicKey, ContextPost, msg, sig) {
		t.Fatal("Ed25519-half signature did not verify under the composite key")
	}
	if VerifyRecord(other.PublicKey, ContextPost, msg, sig) {
		t.Fatal("verified under another user's key")
	}
	if VerifyRecord(k.PublicKey, ContextComment, msg, sig) {
		t.Fatal("verified under another context")
	}
	// A bare 32-byte key (the pre-#406 shape) is refused, even the right one.
	if VerifyRecord(k.PublicKey[:32], ContextPost, msg, sig) {
		t.Fatal("verified under a bare Ed25519 key")
	}
}

// TestVerifyRecordRefusesSmallOrderKey pins the review of #411: a composite
// key whose Ed25519 half is the identity point is refused, although plain
// Ed25519 accepts the forgery R = identity, S = 0 under it for any message.
func TestVerifyRecordRefusesSmallOrderKey(t *testing.T) {
	k, err := GenerateCompositeSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(k.PublicKey)
	clear(bad[:32])
	bad[0] = 1 // the identity point
	forged := make([]byte, 64)
	forged[0] = 1 // R = identity, S = 0
	msg := []byte("anything at all")
	if !Verify(bad[:32], ContextPost, msg, forged) {
		t.Fatal("plain Ed25519 refused the forgery; the test no longer shows what it guards")
	}
	if VerifyRecord(bad, ContextPost, msg, forged) {
		t.Fatal("VerifyRecord accepted a forgery under a small-order composite key")
	}
}

// TestX25519HalfMatchesXWingKey pins that the X25519 key at the end of an
// X-Wing public key is the public key of the X-Wing key's X25519 half, so an
// interim X25519 wrap to X25519Half(pub) unwraps with X25519PrivateKey().
func TestX25519HalfMatchesXWingKey(t *testing.T) {
	k, err := GenerateXWingKey()
	if err != nil {
		t.Fatal(err)
	}
	half, ok := X25519Half(k.PublicKey)
	if !ok {
		t.Fatal("X25519Half refused a real X-Wing key")
	}
	if !bytes.Equal(half, k.X25519PrivateKey().PublicKey().Bytes()) {
		t.Fatal("X25519Half does not match the X25519 private key's public key")
	}
	recipient, err := ecdh.X25519().NewPublicKey(half)
	if err != nil {
		t.Fatal(err)
	}
	w, err := Wrap(recipient, []byte("group key"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unwrap(k.X25519PrivateKey(), w, []byte("aad"))
	if err != nil || string(got) != "group key" {
		t.Fatalf("Unwrap = %q, %v", got, err)
	}
	if _, ok := X25519Half(half); ok {
		t.Fatal("X25519Half accepted a bare 32-byte key")
	}
}
