package handlers

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/pwntato/undergroundbb/internal/crypto"
	"github.com/pwntato/undergroundbb/internal/db"
)

// fullWrap is a well-formed hybrid wrap of a group key: an X-Wing KEM
// ciphertext, a GCM nonce, and a 32-byte key plus its tag.
func fullWrap() wrappedKey {
	return wrappedKey{
		KEMCiphertext: b64(crypto.XWingCiphertextSize),
		Nonce:         b64(crypto.NonceSize),
		Ciphertext:    b64(wrappedGroupKeyCiphertextSize),
	}
}

// TestDecodeWrappedKeyRefusesX25519OnlyWraps pins #403's server half: the only
// wrap the server stores is a hybrid X-Wing wrap. A wrap made the old way (a
// 32-byte X25519 ephemeral key where the KEM ciphertext goes), or sent in the
// old wire shape (ephemeralPub, no kemCiphertext), is refused.
func TestDecodeWrappedKeyRefusesX25519OnlyWraps(t *testing.T) {
	if _, err := decodeWrappedKey(fullWrap()); err != nil {
		t.Fatalf("a full hybrid wrap was refused: %v", err)
	}
	for _, n := range []int{32, crypto.XWingCiphertextSize - 1, crypto.XWingCiphertextSize + 1} {
		w := fullWrap()
		w.KEMCiphertext = b64(n)
		if _, err := decodeWrappedKey(w); err == nil {
			t.Errorf("a %d-byte kemCiphertext was accepted", n)
		}
	}

	old := `{"ephemeralPub":"` + b64(32) + `","nonce":"` + b64(crypto.NonceSize) + `","ciphertext":"` + b64(wrappedGroupKeyCiphertextSize) + `"}`
	var w wrappedKey
	if err := json.Unmarshal([]byte(old), &w); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeWrappedKey(w); err == nil {
		t.Error("a wrap in the old ephemeralPub wire shape was accepted")
	}
}

// TestSignedAndWrapBodiesFitTheirCaps checks every request body that carries
// a hybrid wrap (about 1.1 KB larger than the X25519 wrap it replaced, #403)
// or a composite signature (3373 bytes, 4500 in base64, where an Ed25519
// signature was 64, #407) against its MaxBytesReader cap, with every other
// field at the largest value the handler accepts or a client sends. A body
// over its cap is refused before it is read, so this is what would break
// first.
func TestSignedAndWrapBodiesFitTheirCaps(t *testing.T) {
	uuid := "00000000-0000-4000-8000-000000000000"
	sig := b64(crypto.CompositeSignatureSize)
	// A grant sort key is GRANT#<day>#<uuid>#<uuid>-ish; 256 is well past it.
	ref := strings.Repeat("G", 256)
	link := wrappedBlob{Nonce: b64(crypto.NonceSize), Ciphertext: b64(wrappedGroupKeyCiphertextSize)}
	wr := wrapRecordFields{WrapSignature: sig, WrapDay: "2026-12-04"}
	// A private group's encrypted name or description at its largest.
	maxText := wrappedBlob{Nonce: b64(crypto.NonceSize), Ciphertext: b64(maxGroupCiphertextLen)}
	adm := &admissionRequest{InviterGrantRef: ref, Day: "2026-12-04", Signature: sig}

	rewrap := rewrapMembersRequest{Generation: math.MaxInt64}
	for range db.MaxRewrapBatch {
		rewrap.Wraps = append(rewrap.Wraps, memberRewrapIn{UserID: uuid, WrappedKey: fullWrap(), WrapEpoch: math.MaxUint64})
	}

	dm := &dmRequestBody{RecipientUserID: uuid, RequestID: uuid, WrappedGroupKey: fullWrap()}
	dm.Admission.Signature = sig
	dm.Admission.Day = "2026-12-04"

	cases := []struct {
		name string
		body any
		cap  int
	}{
		{"handoff", handoffRequest{Generation: math.MaxInt64, NewWrappingPublicKey: b64(crypto.XWingPublicKeySize), WrappedGroupKey: fullWrap()}, maxHandoffBodyBytes},
		{"rewrap members, full batch", rewrap, maxRewrapBodyBytes},
		{"remove member with rotation", removeMemberRequest{GrantSortKey: ref, GrantorGrantRef: ref, Signature: sig, Rotation: &removeRotationRequest{
			Generation: math.MaxInt64, Link: link, RemoverWrappedKey: fullWrap(), StartSignature: sig, wrapRecordFields: wr,
		}}, maxChangeRoleBodyBytes},
		{"approve rekey", approveRekeyRequest{Generation: math.MaxInt64, Link: link, WrappedKey: fullWrap(), MemberWrappedKey: fullWrap(), MemberKeyEpoch: math.MaxUint64, StartSignature: sig}, maxRewrapBodyBytes},
		{"complete invite", completeInviteRequest{WrappedGroupKey: fullWrap(), Generation: math.MaxInt64, Admission: adm}, maxCompleteInviteBodyBytes},
		{"approve join request", approveJoinRequestRequest{RequestID: uuid, WrappedGroupKey: fullWrap(), Generation: math.MaxInt64, Admission: adm}, maxCompleteInviteBodyBytes},
		{"create DM", createGroupRequest{GroupID: uuid, GroupKeyWrapped: fullWrap(), TrustAnchorSignature: sig, RootGrantSignature: sig, RootGrantSortKey: ref, DM: dm}, maxCreateGroupBodyBytes},
		{"create private group", createGroupRequest{GroupID: uuid, GroupKeyWrapped: fullWrap(), TrustAnchorSignature: sig, RootGrantSignature: sig, RootGrantSortKey: ref,
			NameCiphertext: maxText, DescriptionCiphertext: maxText}, maxCreateGroupBodyBytes},
		{"self-wrap", selfWrapRequest{Generation: math.MaxInt64, WrappedKey: fullWrap(), wrapRecordFields: wr}, maxRewrapBodyBytes},
		{"approve rewrap", approveRewrapRequest{Generation: math.MaxInt64, WrappedKey: fullWrap(), KeyEpoch: math.MaxUint64, wrapRecordFields: wr}, maxRewrapBodyBytes},
		{"take over rotation", takeOverRotationRequest{Generation: math.MaxInt64, Link: link, WrappedKey: fullWrap(), StartSignature: sig, wrapRecordFields: wr}, maxRewrapBodyBytes},
		{"self re-key", selfRekeyRequest{Generation: math.MaxInt64, Link: link, WrappedKey: fullWrap(), StartSignature: sig, wrapRecordFields: wr}, maxRewrapBodyBytes},

		// Signed, no wrap (#407).
		{"create invite", createInviteRequest{InviteID: uuid, ExpiresAt: ref, CreationSignature: sig}, maxInviteBodyBytes},
		{"accept invite", acceptInviteRequest{AcceptanceSignature: sig, InviteMAC: b64(inviteMACSize)}, maxInviteBodyBytes},
		{"create join request", createJoinRequestRequest{RequestID: uuid, Signature: sig}, maxJoinRequestBodyBytes},
		{"change role", changeRoleRequest{Role: "ambassador", GrantSortKey: ref, GrantorGrantRef: ref, Signature: sig}, maxChangeRoleBodyBytes},
		{"leave with demotion and rotation", leaveGroupRequest{GrantSortKey: ref, GrantorGrantRef: ref, Signature: sig, Rotation: &leaveRotationRequest{Generation: math.MaxInt64, StartSignature: sig}}, maxChangeRoleBodyBytes},
		{"readmit", readmitRequest{InviteID: uuid, Generation: math.MaxInt64, InviterGrantRef: ref, Day: "2026-12-04", Signature: sig}, maxChangeRoleBodyBytes},
		{"designate successor", putDesignationRequest{DesignationSortKey: ref, SuccessorUserID: uuid, PeriodDays: math.MaxInt32, AdminGrantRef: ref, Signature: sig}, maxDesignationBodyBytes},
		{"claim designation", claimDesignationRequest{DesignationSortKey: ref, ClaimSortKey: ref, Signature: sig}, maxClaimBodyBytes},
		{"verification", verificationRequest{Fingerprint: ref, VerifierSigningPublicKey: b64(crypto.CompositePublicKeySize), Signature: sig, SignedDay: "2026-12-04"}, maxVerificationBodyBytes},
		{"pin, most keys", maxPin(), maxPinBodyBytes},
	}
	for _, tc := range cases {
		b, err := json.Marshal(tc.body)
		if err != nil {
			t.Fatal(err)
		}
		// Leave room for fields this test does not set (wrap record fields on
		// the smaller requests, and anything added later).
		if len(b)+512 > tc.cap {
			t.Errorf("%s: largest body is %d bytes, cap %d leaves under 512 bytes of room", tc.name, len(b), tc.cap)
		}
		t.Logf("%s: %d of %d bytes", tc.name, len(b), tc.cap)
	}
}

// maxPin is a pin at its largest: maxPinSigningKeys composite signing keys.
func maxPin() pinRequest {
	p := pinRequest{
		WrappingPublicKey:      b64(crypto.XWingPublicKeySize),
		PinnerSigningPublicKey: b64(crypto.CompositePublicKeySize),
		Signature:              b64(crypto.CompositeSignatureSize),
		KeyEpoch:               math.MaxUint64,
		SignedDay:              "2026-12-04",
	}
	for range maxPinSigningKeys {
		p.SigningPublicKeys = append(p.SigningPublicKeys, b64(crypto.CompositePublicKeySize))
	}
	return p
}
