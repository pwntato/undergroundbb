package crypto

// SigningContext identifies which protocol a signature belongs to. It is
// prepended to every signed payload (CompositeMessage) so a signature valid in one context can
// never be replayed as valid in another — a signed login challenge must not
// verify as a signed post, and a signed post must not verify as a role grant,
// even if the remaining bytes happen to coincide.
type SigningContext string

const (
	// ContextLoginChallenge signs a server-issued login challenge nonce.
	ContextLoginChallenge SigningContext = "underground-bb:login-challenge:v1"
	// ContextPost signs a post's address-bound payload.
	ContextPost SigningContext = "underground-bb:post:v1"
	// ContextComment signs a comment's address-bound payload.
	ContextComment SigningContext = "underground-bb:comment:v1"
	// ContextRoleGrant signs a role grant in the group's chain of trust.
	ContextRoleGrant SigningContext = "underground-bb:role-grant:v1"
	// ContextInvite signs an invite handshake step.
	ContextInvite SigningContext = "underground-bb:invite:v1"
	// ContextTrustAnchor signs a group's creator-signed trust anchor.
	ContextTrustAnchor SigningContext = "underground-bb:trust-anchor:v1"
	// ContextPin signs a user's pin of another user's key set. v2 (#62) adds
	// the signed day and the pinned user's KeyEpoch; v3 (#404) signs the key
	// set as its KeySetDigest instead of the keys. A verifier uses only this
	// context, so a row claiming an older version fails.
	ContextPin SigningContext = "underground-bb:pin:v3"
	// ContextVerification signs a user's record that they compared another
	// user's fingerprint out of band and it matched (#65). v2 (#62) adds the
	// signed day.
	ContextVerification SigningContext = "underground-bb:verification:v2"
	// ContextKeyRotation signs a user's key rotation (#62), once under the
	// old signing key and once under the new one.
	ContextKeyRotation SigningContext = "underground-bb:key-rotation:v1"
	// ContextSuccessorDesignation signs an admin's designation of the member
	// who takes over if they go inactive (#161).
	ContextSuccessorDesignation SigningContext = "underground-bb:successor-designation:v1"
	// ContextSuccessorClaim signs a designated successor's claim of the
	// admin role under such a designation (#161).
	ContextSuccessorClaim SigningContext = "underground-bb:successor-claim:v1"
	// ContextRotationStart signs the start of a key rotation, naming the
	// member whose removal began it (#178).
	ContextRotationStart SigningContext = "underground-bb:rotation-start:v1"
	// ContextRotationRekey signs the start of a re-key: a rotation that
	// removes no one and exists to bring one member's entry to a new X-Wing
	// key (#62). It is its own context, not a field of ContextRotationStart's
	// payload, so no signature made for a removal can be read as a re-key.
	ContextRotationRekey SigningContext = "underground-bb:rotation-rekey:v1"
	// ContextAdmission signs the admission of an invitee into a group, by the
	// admin or ambassador who invited them (#178).
	ContextAdmission SigningContext = "underground-bb:admission:v1"
	// ContextWrapRecord signs who wrapped a member's group-key entry, for the
	// "accept key change" prompt (#280). Its own context so a wrap record can
	// never be read as a re-key, an admission or a pin.
	ContextWrapRecord SigningContext = "underground-bb:wrap-record:v1"
	// ContextJoinRequest signs a request to join a public group (#72): the
	// requester's own keys, bound to one request in one group. Its own context
	// so a join request can never be read as an invite acceptance or an
	// admission.
	ContextJoinRequest SigningContext = "underground-bb:join-request:v1"
)
