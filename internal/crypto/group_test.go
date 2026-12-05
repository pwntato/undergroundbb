package crypto

import (
	"bytes"
	"testing"
)

func TestTrustAnchorPayloadDeterministic(t *testing.T) {
	p1 := TrustAnchorPayload("creator-1", []byte("pubkey-1"), "group-1")
	p2 := TrustAnchorPayload("creator-1", []byte("pubkey-1"), "group-1")
	if !bytes.Equal(p1, p2) {
		t.Fatal("TrustAnchorPayload is not deterministic")
	}
}

func TestTrustAnchorPayloadDistinguishesEveryField(t *testing.T) {
	base := TrustAnchorPayload("creator-1", []byte("pubkey-1"), "group-1")

	cases := map[string][]byte{
		"creatorUUID":             TrustAnchorPayload("creator-2", []byte("pubkey-1"), "group-1"),
		"creatorSigningPublicKey": TrustAnchorPayload("creator-1", []byte("pubkey-2"), "group-1"),
		"groupID":                 TrustAnchorPayload("creator-1", []byte("pubkey-1"), "group-2"),
	}

	for name, other := range cases {
		if bytes.Equal(base, other) {
			t.Errorf("changing %s did not change the payload", name)
		}
	}
}

// TestTrustAnchorPayloadFieldBoundariesAreUnambiguous mirrors
// TestSignedPayloadFieldBoundariesAreUnambiguous: a naive concatenation
// without length prefixes would let two different field splits collide.
func TestTrustAnchorPayloadFieldBoundariesAreUnambiguous(t *testing.T) {
	p1 := TrustAnchorPayload("ab", []byte("c"), "group-1")
	p2 := TrustAnchorPayload("a", []byte("bc"), "group-1")
	if bytes.Equal(p1, p2) {
		t.Fatal("field boundary is ambiguous: (\"ab\",\"c\") and (\"a\",\"bc\") produced the same payload")
	}
}

// TestTrustAnchorPayloadSignsUnderContext verifies the payload is meant to
// be signed with ContextTrustAnchor specifically, and that a signature over
// it does not verify under a different context even with identical bytes --
// the same replay concern ContextRoleGrant and ContextPost/ContextComment
// each guard against.
func TestTrustAnchorPayloadSignsUnderContext(t *testing.T) {
	priv := mustCompositeKey(t)
	pub := priv.PublicKey
	payload := TrustAnchorPayload("creator-1", pub, "group-1")

	sig, err := CompositeSign(priv, ContextTrustAnchor, payload)
	if err != nil {
		t.Fatal(err)
	}
	if !CompositeVerify(pub, ContextTrustAnchor, payload, sig) {
		t.Fatal("signature over TrustAnchorPayload failed to verify")
	}

	grantSig, err := CompositeSign(priv, ContextRoleGrant, payload)
	if err != nil {
		t.Fatal(err)
	}
	if CompositeVerify(pub, ContextTrustAnchor, payload, grantSig) {
		t.Fatal("a role-grant signature verified as a trust-anchor signature over the same payload bytes")
	}
}

func TestRoleGrantPayloadDeterministic(t *testing.T) {
	p1 := RoleGrantPayload("group-1", "subject-1", "admin", "GRANT#subject-1#2026-09-06#aaaa", "")
	p2 := RoleGrantPayload("group-1", "subject-1", "admin", "GRANT#subject-1#2026-09-06#aaaa", "")
	if !bytes.Equal(p1, p2) {
		t.Fatal("RoleGrantPayload is not deterministic")
	}
}

func TestRoleGrantPayloadDistinguishesEveryField(t *testing.T) {
	base := RoleGrantPayload("group-1", "subject-1", "admin", "GRANT#subject-1#2026-09-06#aaaa", "GRANT#subject-1#2026-09-05#cccc")

	cases := map[string][]byte{
		"groupID":         RoleGrantPayload("group-2", "subject-1", "admin", "GRANT#subject-1#2026-09-06#aaaa", "GRANT#subject-1#2026-09-05#cccc"),
		"subjectUUID":     RoleGrantPayload("group-1", "subject-2", "admin", "GRANT#subject-1#2026-09-06#aaaa", "GRANT#subject-1#2026-09-05#cccc"),
		"role":            RoleGrantPayload("group-1", "subject-1", "member", "GRANT#subject-1#2026-09-06#aaaa", "GRANT#subject-1#2026-09-05#cccc"),
		"grantSortKey":    RoleGrantPayload("group-1", "subject-1", "admin", "GRANT#subject-1#2026-09-06#bbbb", "GRANT#subject-1#2026-09-05#cccc"),
		"grantorGrantRef": RoleGrantPayload("group-1", "subject-1", "admin", "GRANT#subject-1#2026-09-06#aaaa", "GRANT#subject-1#2026-09-05#dddd"),
	}

	for name, other := range cases {
		if bytes.Equal(base, other) {
			t.Errorf("changing %s did not change the payload", name)
		}
	}
}

// TestRoleGrantPayloadRootGrantHasEmptyRef covers the root-grant shape #34
// produces: an empty grantorGrantRef, distinguishable from any non-root
// grant's payload precisely because "" is still one more length-prefixed
// field, not an omitted one -- see TestTrustAnchorPayloadFieldBoundariesAreUnambiguous
// for why an omitted field would be the dangerous version of this.
func TestRoleGrantPayloadRootGrantHasEmptyRef(t *testing.T) {
	root := RoleGrantPayload("group-1", "creator-1", "admin", "GRANT#creator-1#2026-09-06#aaaa", "")
	nonRoot := RoleGrantPayload("group-1", "creator-1", "admin", "GRANT#creator-1#2026-09-06#aaaa", "GRANT#creator-1#2026-09-05#bbbb")
	if bytes.Equal(root, nonRoot) {
		t.Fatal("a root grant (empty ref) must not collide with a non-root grant referencing a real predecessor")
	}
}

func TestMemberWrapAADDeterministic(t *testing.T) {
	a1 := MemberWrapAAD("group-1", "member-1", 0)
	a2 := MemberWrapAAD("group-1", "member-1", 0)
	if !bytes.Equal(a1, a2) {
		t.Fatal("MemberWrapAAD is not deterministic")
	}
}

func TestMemberWrapAADDistinguishesEveryField(t *testing.T) {
	base := MemberWrapAAD("group-1", "member-1", 3)

	cases := map[string][]byte{
		"groupID":    MemberWrapAAD("group-2", "member-1", 3),
		"memberUUID": MemberWrapAAD("group-1", "member-2", 3),
		"generation": MemberWrapAAD("group-1", "member-1", 4),
	}

	for name, other := range cases {
		if bytes.Equal(base, other) {
			t.Errorf("changing %s did not change the AAD", name)
		}
	}
}

// TestMemberWrapAADZeroPadsGeneration covers the six-digit zero-padding
// docs/DESIGN.md requires ("GENKEY#000008, not GENKEY#8"), applied here to
// the matching GEN# component of a member wrap's AAD.
func TestMemberWrapAADZeroPadsGeneration(t *testing.T) {
	got := string(MemberWrapAAD("group-1", "member-1", 8))
	want := "GROUP#group-1:MEMBER#member-1:GEN#000008"
	if got != want {
		t.Errorf("MemberWrapAAD(...,8) = %q, want %q", got, want)
	}
}

func TestGroupNameAADDeterministic(t *testing.T) {
	a1 := GroupNameAAD("group-1", GroupNameField, 0)
	a2 := GroupNameAAD("group-1", GroupNameField, 0)
	if !bytes.Equal(a1, a2) {
		t.Fatal("GroupNameAAD is not deterministic")
	}
}

func TestGroupNameAADDistinguishesEveryField(t *testing.T) {
	base := GroupNameAAD("group-1", GroupNameField, 3)

	cases := map[string][]byte{
		"groupID":    GroupNameAAD("group-2", GroupNameField, 3),
		"field":      GroupNameAAD("group-1", GroupDescriptionField, 3),
		"generation": GroupNameAAD("group-1", GroupNameField, 4),
	}

	for name, other := range cases {
		if bytes.Equal(base, other) {
			t.Errorf("changing %s did not change the AAD", name)
		}
	}
}

// TestGroupNameAADZeroPadsGeneration mirrors TestMemberWrapAADZeroPadsGeneration.
func TestGroupNameAADZeroPadsGeneration(t *testing.T) {
	got := string(GroupNameAAD("group-1", GroupNameField, 8))
	want := "GROUP#group-1:NAME:GEN#000008"
	if got != want {
		t.Errorf("GroupNameAAD(...,8) = %q, want %q", got, want)
	}
}

// TestRoleGrantPayloadSignsUnderContext verifies the payload is meant to be
// signed with ContextRoleGrant, with the same cross-context rejection
// TestTrustAnchorPayloadSignsUnderContext checks in the other direction.
func TestRoleGrantPayloadSignsUnderContext(t *testing.T) {
	priv := mustCompositeKey(t)
	pub := priv.PublicKey
	payload := RoleGrantPayload("group-1", "creator-1", "admin", "GRANT#creator-1#2026-09-06#aaaa", "")

	sig, err := CompositeSign(priv, ContextRoleGrant, payload)
	if err != nil {
		t.Fatal(err)
	}
	if !CompositeVerify(pub, ContextRoleGrant, payload, sig) {
		t.Fatal("signature over RoleGrantPayload failed to verify")
	}

	anchorSig, err := CompositeSign(priv, ContextTrustAnchor, payload)
	if err != nil {
		t.Fatal(err)
	}
	if CompositeVerify(pub, ContextRoleGrant, payload, anchorSig) {
		t.Fatal("a trust-anchor signature verified as a role-grant signature over the same payload bytes")
	}
}

func TestGenKeyAADDistinguishesEveryField(t *testing.T) {
	base := GenKeyAAD("group-1", 3)
	for name, other := range map[string][]byte{
		"groupID":    GenKeyAAD("group-2", 3),
		"generation": GenKeyAAD("group-1", 4),
	} {
		if bytes.Equal(base, other) {
			t.Errorf("changing %s did not change the AAD", name)
		}
	}
	// Distinct from every other AAD built over the same group and generation, so
	// a ciphertext cannot be replayed across item classes.
	if bytes.Equal(GenKeyAAD("group-1", 3), MemberWrapAAD("group-1", "m", 3)) ||
		bytes.Equal(GenKeyAAD("group-1", 3), GroupNameAAD("group-1", GroupNameField, 3)) {
		t.Error("GenKeyAAD collides with another AAD")
	}
}

// The sort key and the AAD must name the generation identically (six digits).
func TestGenKeyAADZeroPadsGeneration(t *testing.T) {
	if got, want := string(GenKeyAAD("group-1", 8)), "GROUP#group-1:GENKEY#000008"; got != want {
		t.Errorf("GenKeyAAD(...,8) = %q, want %q", got, want)
	}
}

func TestSuccessorDesignationPayloadDistinguishesEveryField(t *testing.T) {
	const dk, ref = "DESIGNATION#admin-1#2026-09-10#aaaa", "GRANT#admin-1#2026-09-06#cccc"
	base := SuccessorDesignationPayload("group-1", "admin-1", "succ-1", 90, dk, ref)
	cases := map[string][]byte{
		"groupID":            SuccessorDesignationPayload("group-2", "admin-1", "succ-1", 90, dk, ref),
		"adminUUID":          SuccessorDesignationPayload("group-1", "admin-2", "succ-1", 90, dk, ref),
		"successorUUID":      SuccessorDesignationPayload("group-1", "admin-1", "succ-2", 90, dk, ref),
		"revocation":         SuccessorDesignationPayload("group-1", "admin-1", "", 90, dk, ref),
		"periodDays":         SuccessorDesignationPayload("group-1", "admin-1", "succ-1", 91, dk, ref),
		"designationSortKey": SuccessorDesignationPayload("group-1", "admin-1", "succ-1", 90, "DESIGNATION#admin-1#2026-09-10#bbbb", ref),
		"adminGrantRef":      SuccessorDesignationPayload("group-1", "admin-1", "succ-1", 90, dk, "GRANT#admin-1#2026-09-06#dddd"),
	}
	for name, other := range cases {
		if bytes.Equal(base, other) {
			t.Errorf("changing %s did not change the payload", name)
		}
	}
	if !bytes.Equal(base, SuccessorDesignationPayload("group-1", "admin-1", "succ-1", 90, dk, ref)) {
		t.Fatal("SuccessorDesignationPayload is not deterministic")
	}
}

func TestSuccessorClaimPayloadDistinguishesEveryField(t *testing.T) {
	const dk, ck = "DESIGNATION#admin-1#2026-09-10#aaaa", "GRANT#succ-1#2026-12-09#bbbb"
	base := SuccessorClaimPayload("group-1", "succ-1", dk, ck)
	cases := map[string][]byte{
		"groupID":            SuccessorClaimPayload("group-2", "succ-1", dk, ck),
		"successorUUID":      SuccessorClaimPayload("group-1", "succ-2", dk, ck),
		"designationSortKey": SuccessorClaimPayload("group-1", "succ-1", "DESIGNATION#admin-1#2026-09-10#cccc", ck),
		"claimSortKey":       SuccessorClaimPayload("group-1", "succ-1", dk, "GRANT#succ-1#2026-12-09#dddd"),
	}
	for name, other := range cases {
		if bytes.Equal(base, other) {
			t.Errorf("changing %s did not change the payload", name)
		}
	}
}

func TestReactionAADIsPinnedAndBindsEveryField(t *testing.T) {
	const pid = "11111111-1111-4111-8111-111111111111#2026-10-28#00112233445566ff"
	const user = "22222222-2222-4222-8222-222222222222"
	got := string(ReactionAAD(pid, "0001.0002", user, 3))
	want := "POST#" + pid + ":RXN#0001.0002#" + user + ":GEN#000003"
	if got != want {
		t.Fatalf("ReactionAAD = %q, want %q", got, want)
	}
	base := ReactionAAD(pid, "0001.0002", user, 3)
	for name, other := range map[string][]byte{
		"post":       ReactionAAD(pid+"x", "0001.0002", user, 3),
		"target":     ReactionAAD(pid, "0001.0003", user, 3),
		"post level": ReactionAAD(pid, "0000", user, 3),
		"reactor":    ReactionAAD(pid, "0001.0002", user+"x", 3),
		"generation": ReactionAAD(pid, "0001.0002", user, 4),
		"a comment":  CommentAAD(pid, "0001.0002", 3),
	} {
		if bytes.Equal(base, other) {
			t.Errorf("changing the %s did not change the AAD", name)
		}
	}
}

func TestReactionCiphertextSizeIsOneByteAndATag(t *testing.T) {
	key := make([]byte, 32)
	for _, plain := range [][]byte{{1}, {7}} {
		_, ct, err := Encrypt(key, plain, ReactionAAD("p", "0000", "u", 0))
		if err != nil {
			t.Fatal(err)
		}
		if len(ct) != ReactionCiphertextSize {
			t.Errorf("a sealed %d-byte reaction is %d bytes, want %d", len(plain), len(ct), ReactionCiphertextSize)
		}
	}
}
