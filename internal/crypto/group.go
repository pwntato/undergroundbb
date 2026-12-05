package crypto

import (
	"fmt"
	"strconv"
)

// TrustAnchorPayload builds the canonical byte string a group's trust-anchor
// signature covers -- see docs/DESIGN.md, "Roles and the chain of trust":
// "The anchor is signed by the creator at group creation" over the creator's
// uuid, their composite signing public key at that moment, and the group id. Signing
// the group id as well as the creator's own identity is what stops a
// creator-signed anchor from one group being replayed as the anchor of a
// different group the same creator did not create -- the same relocation
// concern SignedPayload's own doc comment describes for posts and comments,
// applied here to a group's root of trust instead.
//
// Sign this payload under ContextTrustAnchor; verify it the same way. Same
// length-prefixed encoding as SignedPayload, for the same reason (an
// unambiguous concatenation without relying on a separator byte the fields
// themselves might contain) -- and the same permanent-lockout warning
// applies: this encoding must never change once a real group's anchor has
// been signed under it, since every existing chain-walk verification would
// break.
func TrustAnchorPayload(creatorUUID string, creatorSigningPublicKey []byte, groupID string) []byte {
	fields := [][]byte{
		[]byte(creatorUUID),
		creatorSigningPublicKey,
		[]byte(groupID),
	}
	return lengthPrefixedConcat(fields)
}

// RoleGrantPayload builds the canonical byte string a role-grant signature
// covers -- see docs/DESIGN.md, "Roles and the chain of trust." A grant
// binds the group id (so a grant signed for one group cannot be replayed
// into another), the subject uuid and the role granted, the grant's own
// address (grantSortKey, the "GRANT#<uuid>#<YYYY-MM-DD>#<rand>" sort key
// this exact grant will be written under), and the grantor's own current
// grant reference -- the sort key of the grant that authorized the grantor
// to act, so a chain walk can confirm the grantor held Admin at the moment
// they signed this one. For the root grant a group's creation writes (#34),
// the subject IS the grantor and grantorGrantRef is empty: there is no
// predecessor grant to point at, which is exactly what makes it the root --
// see Group.TrustAnchorSignature's own doc comment for how a verifier is
// meant to terminate there instead of expecting a predecessor.
//
// grantSortKey is signed, not just chosen by whoever writes the row,
// because DESIGN.md's chain walk relies on the day in a grant's own sort
// key to pick which of the grantor's superseded signing keys verifies it
// (see "For posts and grants the day in the sort key gives that to the
// resolution required," and "verifying a grant signed on day D means
// finding the grantor's grant that was current on D"). Without the address
// itself in the signed bytes, a grant's signature says nothing about which
// row it is allowed to land in or which day it was really signed: the
// server (or anyone who can write rows) could copy a legitimately-signed
// grant's signature onto a new GRANT# row at a different day, replaying a
// revoked or superseded role, or backdating a grant signed after a subject
// lost admin. Binding grantSortKey closes both: a copied signature only
// verifies at the exact address it was signed for, and the day a verifier
// reads for key-selection is the same day the signer committed to.
//
// Sign this payload under ContextRoleGrant; verify it the same way. Same
// length-prefixed encoding as SignedPayload and TrustAnchorPayload, and the
// same warning: this must never change once a real grant has been signed
// under it.
func RoleGrantPayload(groupID, subjectUUID, role, grantSortKey, grantorGrantRef string) []byte {
	fields := [][]byte{
		[]byte(groupID),
		[]byte(subjectUUID),
		[]byte(role),
		[]byte(grantSortKey),
		[]byte(grantorGrantRef),
	}
	return lengthPrefixedConcat(fields)
}

// SuccessorDesignationPayload builds the bytes an admin signs (under
// ContextSuccessorDesignation) to name the member who takes over if they go
// inactive -- docs/DESIGN.md, "Inactivity: the admin pre-signs a successor".
// An empty successorUUID is the revocation form: it names nobody, and the
// newest designation by day wins.
//
// designationSortKey is the row's own address, DESIGNATION#<admin
// uuid>#<YYYY-MM-DD>#<rand>, signed for the same reason RoleGrantPayload
// signs grantSortKey: the day in the address is what a verifier uses to pick
// the admin's signing key and to order designations, so a copied signature
// must only verify at the address it was signed for. adminGrantRef is the
// sort key of the admin's own current grant, so the designation is bound to
// the admin standing it was made under; the claim check requires that grant
// to still be current. periodDays is the decimal inactivity period, signed
// so the server cannot shorten it.
//
// Same length-prefixed encoding as RoleGrantPayload, and the same warning:
// this must never change once a real designation has been signed under it.
func SuccessorDesignationPayload(groupID, adminUUID, successorUUID string, periodDays int, designationSortKey, adminGrantRef string) []byte {
	fields := [][]byte{
		[]byte(groupID),
		[]byte(adminUUID),
		[]byte(successorUUID),
		[]byte(strconv.Itoa(periodDays)),
		[]byte(designationSortKey),
		[]byte(adminGrantRef),
	}
	return lengthPrefixedConcat(fields)
}

// RotationStartPayload builds the bytes the admin who removes a member from a
// Rotating group signs (under ContextRotationStart) when they start the key
// rotation -- docs/DESIGN.md, "The recipient set is taken from the server"
// (#178). It binds the removal to the rotation it began: the group, the
// remover, the removed subject and the generation being rotated to, so a
// signature cannot be moved to another group, subject or generation. A
// resuming admin reads the subject from the marker and excludes them from the
// re-wrap without trusting the server's member list.
//
// generation is signed as its decimal string. Same length-prefixed encoding
// as RoleGrantPayload, and the same warning: this must never change once a
// real rotation has been signed under it.
func RotationStartPayload(groupID, removerUUID, subjectUUID string, generation int64) []byte {
	fields := [][]byte{
		[]byte(groupID),
		[]byte(removerUUID),
		[]byte(subjectUUID),
		[]byte(strconv.FormatInt(generation, 10)),
	}
	return lengthPrefixedConcat(fields)
}

// Rekey reasons: why the rotation was started. They are signed, so a record
// cannot be replayed as the other kind.
const (
	// RekeyReasonSelf: an admin re-keys their own entry after rotating their keys.
	RekeyReasonSelf = "self"
	// RekeyReasonApproval: an admin approves another member's new keys.
	RekeyReasonApproval = "approval"
)

// RotationRekeyPayload builds the bytes an admin signs (under
// ContextRotationRekey) when they start a rotation that removes no one: the
// group, the admin, the member whose entry the rotation re-keys (the admin
// themself for RekeyReasonSelf), the generation rotated to and the reason.
// Same encoding as RotationStartPayload, and the same warning: it must never
// change once a real rotation has been signed under it.
func RotationRekeyPayload(groupID, adminUUID, memberUUID string, generation int64, reason string) []byte {
	fields := [][]byte{
		[]byte(groupID),
		[]byte(adminUUID),
		[]byte(memberUUID),
		[]byte(strconv.FormatInt(generation, 10)),
		[]byte(reason),
	}
	return lengthPrefixedConcat(fields)
}

// WrapRecordPayload builds the bytes a wrapper signs (under ContextWrapRecord)
// when they set a member's group-key entry (#280, docs/DESIGN.md, "Who wrapped
// a member's entry"): the group, the wrapper, the member whose entry it is
// (the wrapper themself for RekeyReasonSelf), the generation the entry was
// wrapped at, the member's KeyEpoch it was wrapped to (stored as the entry's
// WrapEpoch), the reason and the UTC day. Binding the generation and epoch is
// what ties a record to one wrap: a reader rebuilds them from the entry as it
// stands, so a record left over from an earlier wrap fails to verify.
//
// generation and keyEpoch are signed as decimal strings. Same encoding as
// RotationRekeyPayload, and the same warning: it must never change once a real
// wrap has been signed under it.
func WrapRecordPayload(groupID, wrapperUUID, memberUUID string, generation int64, keyEpoch uint64, reason, day string) []byte {
	fields := [][]byte{
		[]byte(groupID),
		[]byte(wrapperUUID),
		[]byte(memberUUID),
		[]byte(strconv.FormatInt(generation, 10)),
		[]byte(strconv.FormatUint(keyEpoch, 10)),
		[]byte(reason),
		[]byte(day),
	}
	return lengthPrefixedConcat(fields)
}

// AdmissionPayload builds the bytes the inviter signs (under ContextAdmission)
// when they complete an invite -- docs/DESIGN.md, "The recipient set is taken
// from the server" (#178). It is the durable record that this inviter admitted
// this invitee, with these keys, into this group: the invite rows are deleted
// at completion and a plain member has no grant, so without it nothing signed
// says who is a member. A rotating admin checks it before wrapping the new
// group key to anyone, so a server cannot list an account it made up.
//
// inviteeSigning and inviteeWrapping are the raw public keys the invitee signed
// at acceptance, so the record binds the keys the server must then serve for
// them. inviterGrantRef is the sort key of the inviter's own current grant
// (the creator's is the group's root grant; an inviter is always an admin or
// ambassador, so there is always one), and day is the UTC date (YYYY-MM-DD) the verifier uses to pick the
// inviter's signing key and judge their role. inviteID is signed so one
// record cannot stand in for another invite of the same pair. generation is
// the group-key generation the inviter held (the one the new member's key is
// wrapped under), signed as its decimal string: a removal at generation g is
// older than any admission at generation g or later, which is how a verifier
// tells a rejoin from a removed member re-listed with their old record (#178).
//
// Same length-prefixed encoding as RoleGrantPayload, and the same warning:
// this must never change once a real admission has been signed under it.
func AdmissionPayload(groupID, inviterUUID, inviteeUUID string, inviteeSigning, inviteeWrapping []byte, inviteID, inviterGrantRef, day string, generation int64) []byte {
	fields := [][]byte{
		[]byte(groupID),
		[]byte(inviterUUID),
		[]byte(inviteeUUID),
		inviteeSigning,
		inviteeWrapping,
		[]byte(inviteID),
		[]byte(inviterGrantRef),
		[]byte(day),
		[]byte(strconv.FormatInt(generation, 10)),
	}
	return lengthPrefixedConcat(fields)
}

// SuccessorClaimPayload builds the bytes a designated successor signs (under
// ContextSuccessorClaim) to claim the admin role -- docs/DESIGN.md,
// "Inactivity: the admin pre-signs a successor". claimSortKey is the new
// GRANT# row's own address, so the claim day is signed by the claimant, not
// chosen by the server, and a signature copied to another row or day does
// not verify. designationSortKey names the designation relied on. The role
// is deliberately not in the payload: a designation can only confer admin,
// and the verifier requires that of any row that cites one.
//
// This must never change once a real claim has been signed under it.
func SuccessorClaimPayload(groupID, successorUUID, designationSortKey, claimSortKey string) []byte {
	fields := [][]byte{
		[]byte(groupID),
		[]byte(successorUUID),
		[]byte(designationSortKey),
		[]byte(claimSortKey),
	}
	return lengthPrefixedConcat(fields)
}

// MemberWrapAAD builds the AAD for wrapping or unwrapping a single member's
// copy of a group's generation key -- see docs/DESIGN.md's AAD table,
// "Member's wrapped group key | group id + member uuid + generation
// number." Unlike a GENKEY# chain link (member-independent: one wrapped
// value per generation, shared machinery for every member who ever reads
// it), a member's own entry point on their MEMBER# item is wrapped
// specifically to THEM, so the AAD must bind which member it belongs to as
// well as which group and generation -- without the member uuid, an
// attacker with write access could swap two members' wrapped entries at
// the same generation and both AEAD tags would still verify.
//
// The encoding is "GROUP#<gid>:MEMBER#<uid>:GEN#<nnnnnn>" -- the same
// "<PK>:<rest>" shape CredentialWrapAAD uses, with the generation number
// zero-padded to six digits to match GENKEY#'s own sort-key convention
// (docs/DESIGN.md: "The generation number is zero-padded to six digits").
// This is a string AAD, not a length-prefixed byte encoding like
// TrustAnchorPayload/RoleGrantPayload -- CredentialWrapAAD's own doc
// comment already establishes "<PK>:<rest>" as this package's AAD
// convention specifically (as opposed to SignedPayload's own length-prefix
// convention for multi-field SIGNED payloads), and gid/uid/generation
// cannot collide across the `:`/`#` delimiters here for the same reason
// CredentialWrapAAD's fields cannot: gid and uid are both idgen.UUID-shaped
// (never containing `:` or `#`), and the generation number is a fixed
// 6-digit field.
//
// This must never change once a real member wrap exists under it -- the
// same permanent-lockout warning every AAD and signed-payload encoding in
// this package carries.
func MemberWrapAAD(groupID, memberUUID string, generation uint64) []byte {
	return fmt.Appendf(nil, "GROUP#%s:MEMBER#%s:GEN#%06d", groupID, memberUUID, generation)
}

// GenKeyAAD builds the AAD for a GENKEY# chain link -- see docs/DESIGN.md's
// AAD table, "Generation key | group id + generation number." generation is
// the link's own index n: GENKEY#<n> holds generation n's key encrypted under
// generation n+1's, so n is the generation of the key the link CONTAINS and is
// the same number its sort key carries (db.GenKeySortKey).
//
// Unlike MemberWrapAAD there is no member in it: the link is group-wide and
// member-independent (one per rotation, not one per member). Without the
// binding, an attacker with write access could swap two links with both tags
// still verifying and the chain would silently yield the wrong generation key.
//
// The encoding is "GROUP#<gid>:GENKEY#<nnnnnn>", generation zero-padded to six
// digits like the sort key and every other AAD here; it is the string the
// "genkey_chain" test vector has always pinned. This must never change once a
// real chain link exists under it.
func GenKeyAAD(groupID string, generation uint64) []byte {
	return fmt.Appendf(nil, "GROUP#%s:GENKEY#%06d", groupID, generation)
}

// PostAAD builds the AAD for a post's ciphertext -- see docs/DESIGN.md's AAD
// table, "Post | PK + SK (group, day, rand) + generation number." sortKey is
// the post's full sort key, "POST#<YYYY-MM-DD>#<rand>", so a post copied to
// another day's key, another group or another generation fails to open.
//
// The encoding is "GROUP#<gid>:<sortKey>:GEN#<nnnnnn>", the same convention as
// MemberWrapAAD and GroupNameAAD. The group id and sort key never contain ':'
// (a UUID, and a validated "POST#" + date + hex), so the fields cannot run
// together.
//
// This must never change once a real post exists under it.
func PostAAD(groupID, sortKey string, generation uint64) []byte {
	return fmt.Appendf(nil, "GROUP#%s:%s:GEN#%06d", groupID, sortKey, generation)
}

// CommentAAD builds the AAD for a comment's ciphertext -- see docs/DESIGN.md's
// AAD table, "Comment | POST#<pid> + CMT#<path> + generation number." postID is
// the post's full address, "<gid>#<YYYY-MM-DD>#<rand>", and path the comment's
// materialized path, "0003.0001.0002", so a comment moved under another post,
// to another path or to another generation fails to open.
//
// The encoding is "POST#<pid>:CMT#<path>:GEN#<nnnnnn>", the same convention as
// PostAAD. A post id is a UUID, a date and hex joined by '#', and a path is
// digits and dots, so neither contains ':' and the fields cannot run together.
//
// This must never change once a real comment exists under it.
func CommentAAD(postID, path string, generation uint64) []byte {
	return fmt.Appendf(nil, "POST#%s:CMT#%s:GEN#%06d", postID, path, generation)
}

// ReactionPlaintextSize and ReactionCiphertextSize pin a sealed reaction's
// length. The plaintext is one byte, an index into the client's fixed emoji
// table (docs/DESIGN.md, "Writing a reaction" under "Posts"), so every reaction seals to the same
// length and the ciphertext's size says nothing about which one it is. The
// server refuses any other length.
const (
	ReactionPlaintextSize  = 1
	ReactionCiphertextSize = ReactionPlaintextSize + 16
)

// ReactionAAD builds the AAD for a reaction's ciphertext -- see docs/DESIGN.md's
// AAD table, "Reaction | POST#<pid> + RXN#<cmtpath>#<reactor> + generation."
// target is the comment path, or "0000" for the post itself, and reactorID the
// reactor's user id, so a reaction moved to another post, target, reactor or
// generation fails to open.
//
// The encoding is "POST#<pid>:RXN#<target>#<reactor>:GEN#<nnnnnn>", the
// convention of CommentAAD. Neither a post id, a path nor a user id contains
// ':', so the fields cannot run together.
//
// This must never change once a real reaction exists under it.
func ReactionAAD(postID, target, reactorID string, generation uint64) []byte {
	return fmt.Appendf(nil, "POST#%s:RXN#%s#%s:GEN#%06d", postID, target, reactorID, generation)
}

// GroupNameAAD builds the AAD for encrypting or decrypting a private
// group's name or description -- see docs/DESIGN.md's AAD table, "Group
// name/description | group id + generation number." field distinguishes
// the name from the description (two different ciphertexts under the same
// group id and generation, which would otherwise share an AAD and let an
// attacker with write access swap one for the other with both tags still
// verifying).
//
// The encoding is "GROUP#<gid>:<field>:GEN#<nnnnnn>" -- same convention as
// MemberWrapAAD. field is a fixed literal ("NAME" or "DESC", see
// GroupNameField/GroupDescriptionField) rather than caller-supplied, so it
// cannot collide with the generation suffix or introduce an unintended
// delimiter.
//
// This must never change once a real group's name/description exists under
// it.
func GroupNameAAD(groupID string, field GroupTextField, generation uint64) []byte {
	return fmt.Appendf(nil, "GROUP#%s:%s:GEN#%06d", groupID, field, generation)
}

// GroupTextField names which of a group's two encrypted text fields
// GroupNameAAD is being built for.
type GroupTextField string

const (
	GroupNameField        GroupTextField = "NAME"
	GroupDescriptionField GroupTextField = "DESC"
)

// lengthPrefixedConcat concatenates fields using the same 4-byte
// big-endian length-prefix encoding SignedPayload documents and uses
// inline -- factored out here so TrustAnchorPayload and RoleGrantPayload
// share it exactly rather than each re-deriving the same byte layout.
func lengthPrefixedConcat(fields [][]byte) []byte {
	var size int
	for _, f := range fields {
		size += 4 + len(f)
	}
	out := make([]byte, 0, size)
	for _, f := range fields {
		out = appendLengthPrefixed(out, f)
	}
	return out
}
