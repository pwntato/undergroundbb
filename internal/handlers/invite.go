package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/pwntato/undergroundbb/internal/crypto"
	"github.com/pwntato/undergroundbb/internal/db"
	"github.com/pwntato/undergroundbb/internal/idgen"
	"github.com/pwntato/undergroundbb/internal/models"
)

// encodeBase64 is base64.StdEncoding.EncodeToString under a shorter name --
// this file has enough outbound-encoding call sites (getInvite and
// pendingInviteCompletions both hand back several public keys/signatures at
// once) that spelling it out each time would be noisier than everywhere
// else in this package that only does it once or twice inline.
func encodeBase64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// maxInviteBodyBytes and maxCompleteInviteBodyBytes bound their respective
// request bodies -- same reasoning as maxCreateGroupBodyBytes/
// maxRegisterBodyBytes, sized generously above the largest legitimate
// payload.
const (
	maxInviteBodyBytes         = 8 * 1024
	maxCompleteInviteBodyBytes = 8 * 1024
)

// minInviteTTL and maxInviteTTL bound an invite's requested lifetime -- a
// server-side policy choice, like maxGroupNameLen, rather than a protocol
// requirement. A floor rules out a link that expires before it could
// plausibly reach the invitee (an email, a chat message); a ceiling matches
// completionDeadlineDuration's own order of magnitude, since a much longer
// unaccepted-link lifetime would extend the invite disclosure window
// THREAT_MODEL treats as the more sensitive half for no real benefit.
//
// maxInviteTTL is 31 days, not a flat 30 -- PR #146 round-2 review's own
// catch: expiresAt must now be exactly the end of a UTC day
// ("...T23:59:59Z", this file's own createInvite doc comment), and
// CreateInviteScreen.tsx's "30 days" option means "the end of the UTC day
// 30 DAYS FROM NOW," which is itself up to just under 24h MORE than a flat
// 30*24h away depending on what time of day the invite is created. A
// literal 30*24h cap rejected that option on every submission except one
// created at exactly 23:59:59Z. The extra day of slack absorbs exactly
// that rounding, without meaningfully loosening the policy the ceiling
// exists to enforce.
const (
	minInviteTTL = 1 * time.Hour
	maxInviteTTL = 31 * 24 * time.Hour
)

// createInviteRequest is the wire shape of POST /api/groups/{groupId}/invites
// -- issue #38. See docs/DESIGN.md, "Invites -- the signed handshake," step
// 1. The client signs crypto.InviteCreationPayload(inviteId, groupId,
// inviterSigningPublicKey, expiresAt) under crypto.ContextInvite --
// InviterSigningPublicKey is NOT a request field, the same reasoning
// createGroupRequest's own doc comment gives for CreatorSigningPublicKey:
// it is re-derived from the caller's own session-authenticated PROFILE, and
// verifying against a key the caller supplied would only prove they control
// whatever key they feel like sending.
type createInviteRequest struct {
	// InviteID is client-generated, exactly like createGroupRequest.GroupID
	// and for the identical reason: the signed payload binds the invite id,
	// so the client must know the real one before it signs, before this
	// request is ever sent.
	InviteID string `json:"inviteId"`
	// ExpiresAt is the RFC 3339 deadline the client signed -- validated
	// against minInviteTTL/maxInviteTTL below, and used to derive the
	// stored TTL (db.CreateInvite rounds it to the end of its UTC day).
	ExpiresAt string `json:"expiresAt"`
	// CreationSignature is crypto.CompositeSign(inviterKey, ContextInvite,
	// crypto.InviteCreationPayload(inviteId, groupId, inviterSigningPublicKey,
	// expiresAt)).
	CreationSignature string `json:"creationSignature"`
}

type createInviteResponse struct {
	InviteID string `json:"inviteId"`
}

// createInvite implements POST /api/groups/{groupId}/invites -- issue #38.
// Authenticated by requireSession; additionally requires the caller hold
// Admin or Ambassador in the target group (docs/DESIGN.md: "Admin or
// Ambassador only"), checked via a plain GetItem on their own MEMBER# item
// -- the same hot-path role check every other role-gated write in this
// schema uses.
func (h *Handler) createInvite(w http.ResponseWriter, r *http.Request) {
	userID, ok := sessionUserID(r)
	if !ok {
		WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	groupID := r.PathValue("groupId")
	if !idgen.ValidUUID(groupID) {
		WriteError(w, http.StatusBadRequest, "groupId: must be a well-formed, lowercase UUIDv4")
		return
	}

	membership, err := h.db.GetMembership(r.Context(), groupID, userID)
	if err != nil {
		WriteInternalError(w, r, err, "could not create invite")
		return
	}
	if membership == nil || (membership.Role != models.RoleAdmin && membership.Role != models.RoleAmbassador) {
		// Same shape for "not a member at all" and "a member, but only a
		// plain Member" -- neither may invite, and distinguishing the two
		// to the caller would confirm group membership to someone who
		// might not have any, an unnecessary enumeration channel this
		// endpoint has no reason to open.
		WriteError(w, http.StatusForbidden, "must be an admin or ambassador of this group to create an invite")
		return
	}

	// Refuse early, with the same code completion uses, when the group is
	// already full: otherwise the invitee accepts and then never joins. This is a
	// courtesy read; CompleteInvite is what enforces the cap.
	group, gErr := h.db.GetGroup(r.Context(), groupID)
	if gErr != nil {
		WriteInternalError(w, r, gErr, "could not create invite")
		return
	}
	// A direct message is exactly two people (#73): there is no one to invite. CompleteInvite
	// refuses a DM too, so an invite cannot complete into one by any route.
	if group != nil && group.GroupType == "dm" {
		WriteError(w, http.StatusBadRequest, "a direct message has no invites")
		return
	}
	if capN := h.memberCap(group); capN > 0 {
		n, cErr := h.db.CountMembers(r.Context(), groupID)
		if cErr != nil {
			WriteInternalError(w, r, cErr, "could not create invite")
			return
		}
		if n >= capN {
			WriteErrorWithCode(w, http.StatusConflict, "this group is at its member limit: a Rotating group re-keys whenever a member is removed, and that is what bounds its size", "group_full")
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxInviteBodyBytes)
	var req createInviteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "malformed request body")
		return
	}

	if !idgen.ValidUUID(req.InviteID) {
		WriteError(w, http.StatusBadRequest, "inviteId: must be a well-formed, lowercase UUIDv4")
		return
	}

	expiresAt, err := time.Parse(time.RFC3339, req.ExpiresAt)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "expiresAt: must be a valid RFC 3339 timestamp")
		return
	}
	// Enforced server-side, not merely suggested to the client: expiresAt
	// must be exactly the end of a UTC day ("...T23:59:59Z", no
	// milliseconds, no non-UTC offset). Without this, expiresAt (stored
	// in plaintext next to InviterUserID and, after acceptance, the
	// invitee) dates invite creation to the millisecond -- Date.now() + N
	// hours then toISOString() always carries milliseconds in a real
	// browser, and rounding only the stored TTL (RoundUpToEndOfUTCDay)
	// does not help, since the signed string sits right next to it with
	// its own, sharper precision. Forcing exactly this format also
	// permanently forecloses the verbatim-string/millisecond mismatch bug
	// this PR's own db.CreateInviteInput.ExpiresAt doc comment describes:
	// a value with no milliseconds in the first place cannot suffer from
	// a reformatting that silently drops them.
	if !strings.HasSuffix(req.ExpiresAt, "T23:59:59Z") {
		WriteError(w, http.StatusBadRequest, "expiresAt: must be exactly the end of a UTC day (\"...T23:59:59Z\")")
		return
	}
	if ttl := time.Until(expiresAt); ttl < minInviteTTL || ttl > maxInviteTTL {
		WriteError(w, http.StatusBadRequest, "expiresAt: must be between 1 hour and 31 days from now")
		return
	}

	creationSig, err := decodeBase64Field(req.CreationSignature, crypto.CompositeSignatureSize, crypto.CompositeSignatureSize)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "creationSignature: "+err.Error())
		return
	}

	// The inviter's signing key is read from their OWN session-authenticated
	// PROFILE, never trusted from the request body -- see createGroup's own
	// doc comment for the identical reasoning applied to a group's creator.
	inviter, err := h.db.GetUserByID(r.Context(), userID)
	if err != nil {
		WriteInternalError(w, r, err, "could not create invite")
		return
	}

	payload := crypto.InviteCreationPayload(req.InviteID, groupID, inviter.SigningPublicKey, req.ExpiresAt)
	if !crypto.CompositeVerify(inviter.SigningPublicKey, crypto.ContextInvite, payload, creationSig) {
		WriteError(w, http.StatusBadRequest, "creationSignature: does not verify against the caller's current signing key")
		return
	}

	in := db.CreateInviteInput{
		InviteID:                req.InviteID,
		GroupID:                 groupID,
		InviterUserID:           userID,
		InviterSigningPublicKey: inviter.SigningPublicKey,
		CreationSignature:       creationSig,
		// The exact wire string, not a reformatted one -- see
		// db.CreateInviteInput.ExpiresAt's own doc comment: this is what
		// CreationSignature actually covers (crypto.InviteCreationPayload
		// signs req.ExpiresAt's bytes directly, two lines above), and
		// re-deriving it from expiresAt.Format() would silently produce a
		// different string whenever the client's original timestamp
		// carried sub-second precision (every real JS toISOString() call).
		ExpiresAt:       req.ExpiresAt,
		ExpiresAtParsed: expiresAt,
	}
	if err := h.db.CreateInvite(r.Context(), in); err != nil {
		if errors.Is(err, db.ErrInviteIDTaken) {
			WriteErrorWithCode(w, http.StatusConflict, "inviteId is taken", "invite_id_taken")
			return
		}
		WriteInternalError(w, r, err, "could not create invite")
		return
	}

	WriteJSON(w, http.StatusCreated, createInviteResponse{InviteID: req.InviteID})
}

// getInviteResponse is the wire shape of GET /api/invites/{id} -- issue #39,
// step 2's prerequisite read. Unauthenticated by design: an invite is a
// link handed to someone who may not have an account yet
// (models.Invite's own doc comment). Carries everything the invitee's
// client needs to independently verify the inviter's signature (never
// trusting that the server already checked it -- the same reasoning every
// other signature in this schema gets) before ever showing the invitee a
// "you've been invited" screen or letting them accept.
//
// InviterWrappingPublicKey is NOT part of the signed step-1 payload (only
// InviterSigningPublicKey is -- crypto.InviteCreationPayload) and is not
// stored on the INVITE# row at all; it is read fresh from the inviter's own
// current PROFILE for exactly one purpose: docs/DESIGN.md's fingerprint
// verification ("invite links additionally carry the inviter's fingerprint
// in the URL fragment... so the invitee's client can check it against a
// value the server never saw"). A fingerprint needs BOTH of a user's
// current public keys (fingerprint.ts/crypto.Fingerprint), so the invitee's
// client cannot recompute -- and therefore cannot check -- the fingerprint
// without this field, even though the cryptographic handshake itself never
// touches it. This is a live read of current state, not the value that was
// true at invite-creation time -- acceptable because verification is a
// human, out-of-band affordance ("available rather than mandatory"), not a
// signed claim: if the inviter has since rotated keys, the fragment
// (captured at creation time) and this live value will simply, correctly,
// no longer match, which is exactly what should happen.
type getInviteResponse struct {
	GroupID                  string `json:"groupId"`
	InviterUserID            string `json:"inviterUserId"`
	InviterSigningPublicKey  string `json:"inviterSigningPublicKey"`
	InviterWrappingPublicKey string `json:"inviterWrappingPublicKey"`
	ExpiresAt                string `json:"expiresAt"`
	CreationSignature        string `json:"creationSignature"`
	// Accepted reports whether this invite has already been claimed --
	// present so a client following a stale or already-used link gets an
	// honest "already accepted" state rather than being invited to sign
	// step 2 against a row that will just reject it with
	// ErrInviteAlreadyAccepted.
	Accepted bool `json:"accepted"`
	// GroupName is the group's plaintext name, present only when the group
	// is public (#155). A private group's name is ciphertext under a key the
	// invitee does not hold until step 3, so it is omitted rather than sent.
	// Public names are discoverable by design (the directory, #71, lists
	// them), so naming one to someone holding the invite id discloses nothing
	// a public group has not already opted into.
	GroupName string `json:"groupName,omitempty"`
}

// publicGroupName returns the plaintext name of groupID if it is a public
// group, and "" otherwise (private, or no such group). A failed read is an
// error, so the caller does not mistake it for "private".
func (h *Handler) publicGroupName(ctx context.Context, groupID string) (string, error) {
	g, err := h.db.GetGroup(ctx, groupID)
	if err != nil || g == nil {
		return "", err
	}
	if g.Visibility != models.VisibilityPublic {
		return "", nil
	}
	return g.NamePlaintext, nil
}

// getInvite implements GET /api/invites/{id} -- issue #39. An invite nobody
// has accepted is refused with 410 once its signed ExpiresAt has passed, as
// acceptInvite does (#158): TTL deletion is eventual, so without this a dead
// link would keep serving its group id and inviter keys until the sweep. The
// accept path still re-checks, since that is the check with a side effect to
// protect. An ACCEPTED invite stays readable after ExpiresAt, so an invitee
// reopening their link sees "already accepted" rather than "expired".
func (h *Handler) getInvite(w http.ResponseWriter, r *http.Request) {
	inviteID := r.PathValue("id")
	if !idgen.ValidUUID(inviteID) {
		WriteError(w, http.StatusBadRequest, "id: must be a well-formed, lowercase UUIDv4")
		return
	}

	invite, err := h.db.GetInvite(r.Context(), inviteID)
	if err != nil {
		WriteInternalError(w, r, err, "could not fetch invite")
		return
	}
	if invite == nil {
		WriteError(w, http.StatusNotFound, "invite not found or expired")
		return
	}
	if invite.InvitedUserID == "" {
		expiresAt, err := time.Parse(time.RFC3339, invite.ExpiresAt)
		if err != nil {
			WriteInternalError(w, r, err, "could not fetch invite")
			return
		}
		if time.Now().After(expiresAt) {
			WriteError(w, http.StatusGone, "invite has expired")
			return
		}
	}

	// See getInviteResponse's own doc comment for why this second read
	// (the inviter's current PROFILE) exists solely to serve
	// InviterWrappingPublicKey. GetUserByID returns ErrUserNotFound (never
	// a nil user with a nil error) if the PROFILE is somehow missing -- the
	// inviter's own account cannot have been deleted (no delete-account
	// flow exists in this schema), so that would mean a data inconsistency
	// this handler cannot repair; either way it falls into the generic
	// 500 below rather than serving a response with a silently empty key.
	inviter, err := h.db.GetUserByID(r.Context(), invite.InviterUserID)
	if err != nil {
		WriteInternalError(w, r, err, "could not fetch invite")
		return
	}

	groupName, err := h.publicGroupName(r.Context(), invite.GroupID)
	if err != nil {
		WriteInternalError(w, r, err, "could not fetch invite")
		return
	}

	WriteJSON(w, http.StatusOK, getInviteResponse{
		GroupName:                groupName,
		GroupID:                  invite.GroupID,
		InviterUserID:            invite.InviterUserID,
		InviterSigningPublicKey:  encodeBase64(invite.InviterSigningPublicKey),
		InviterWrappingPublicKey: encodeBase64(inviter.WrappingPublicKey),
		ExpiresAt:                invite.ExpiresAt,
		CreationSignature:        encodeBase64(invite.CreationSignature),
		Accepted:                 invite.InvitedUserID != "",
	})
}

// revokeInvite implements DELETE /api/invites/{id} -- docs/DESIGN.md: "An
// invite can also be revoked, by deleting the INVITE# row: before
// acceptance that is the only remedy for a link sent to the wrong address
// or known to have leaked." Authenticated as the INVITER: this handler
// reads the invite first and checks invite.InviterUserID == the caller's
// own session userID BEFORE ever calling db.RevokeInvite, rather than
// letting a caller-supplied inviterUserID address the SENT# delete
// directly -- the same "second party must never name a row in the
// inviter's own partition directly" principle acceptInvite's own doc
// comment establishes.
//
// Pre-acceptance only -- see db.RevokeInvite's own doc comment for why:
// once step 2 has run, the invitee has already been told "you're in," and
// deleting the rows out from under them would silently strand them with
// no membership and no remaining record anything was ever accepted.
func (h *Handler) revokeInvite(w http.ResponseWriter, r *http.Request) {
	userID, ok := sessionUserID(r)
	if !ok {
		WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	inviteID := r.PathValue("id")
	if !idgen.ValidUUID(inviteID) {
		WriteError(w, http.StatusBadRequest, "id: must be a well-formed, lowercase UUIDv4")
		return
	}

	invite, err := h.db.GetInvite(r.Context(), inviteID)
	if err != nil {
		WriteInternalError(w, r, err, "could not revoke invite")
		return
	}
	if invite == nil {
		WriteError(w, http.StatusNotFound, "invite not found or expired")
		return
	}
	if invite.InviterUserID != userID {
		// Same shape as a not-found response -- confirming "this invite
		// exists, but you didn't create it" to a caller who is not its
		// inviter is an enumeration channel this endpoint has no reason to
		// open, the same reasoning createInvite's own 403 doc comment
		// gives for not distinguishing "not a member" from "a member, but
		// not admin/ambassador."
		WriteError(w, http.StatusNotFound, "invite not found or expired")
		return
	}
	if invite.InvitedUserID != "" {
		WriteErrorWithCode(w, http.StatusConflict, "this invite has already been accepted and can no longer be revoked", "invite_already_accepted")
		return
	}

	if err := h.db.RevokeInvite(r.Context(), inviteID, userID); err != nil {
		if errors.Is(err, db.ErrInviteAlreadyAcceptedForRevoke) {
			// A race between our GetInvite above and RevokeInvite's own
			// conditional delete (accepted, or already revoked, in
			// between) -- same response as the earlier pre-check.
			WriteErrorWithCode(w, http.StatusConflict, "this invite has already been accepted and can no longer be revoked", "invite_already_accepted")
			return
		}
		WriteInternalError(w, r, err, "could not revoke invite")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// acceptInviteRequest is the wire shape of POST /api/invites/{id}/accept --
// issue #39, step 2. Authenticated: the invitee must have an account
// (freshly created or existing) and a session before accepting, since
// InvitedUserID names a real uuid the membership CompleteInvite later
// writes under -- unlike GET /api/invites/{id}, which is deliberately
// reachable before signup so the invite's content can be shown first.
type acceptInviteRequest struct {
	// AcceptanceSignature is crypto.CompositeSign(inviteeKey, ContextInvite,
	// crypto.InviteAcceptancePayload(inviteId, ed25519Pub, wrappingPub)) --
	// ed25519Pub/wrappingPub are NOT separate request fields; they are read
	// from the caller's own session-authenticated PROFILE, the same
	// "re-derive from the session, never trust the request" split every
	// other signing key in this handler package gets.
	AcceptanceSignature string `json:"acceptanceSignature"`
	// InviteMAC is crypto.ComputeInviteMAC(k, the same payload
	// AcceptanceSignature covers), k being the per-invite secret carried
	// in the invite link's own URL fragment. This server cannot verify it
	// -- it never sees k, and never will -- and does not try to. It is
	// stored opaquely and served back at
	// GET /api/invites/pending-completions purely so the INVITER's own
	// client, the one party who can re-derive k, can verify it there
	// before ever trusting the keys above. See
	// crypto.DeriveInviteMACKey's own doc comment for what this closes:
	// without it, this handler's own signature check alone lets a
	// malicious server mint its own keypair, sign its own payload, and
	// pass -- proving only that a keypair is self-consistent, never that
	// it belongs to the real invitee.
	InviteMAC string `json:"inviteMAC"`
}

// acceptInvite implements POST /api/invites/{id}/accept -- issue #39, step
// 2. Order of checks matches the issue's own requirement exactly:
//  1. Look up the invite. Missing -> ErrInviteNotFound (covers both "never
//     existed" and "already TTL-swept").
//  2. Verify the INVITER's signature over the step-1 payload (defense in
//     depth: the invitee's client already had to do this before showing an
//     accept button per getInvite's own doc comment, but the server does
//     not trust that happened).
//  3. THEN check ExpiresAt against now -- "verify the inviter's signature
//     first, then check expires_at... An unverified expires_at is a value
//     the server could have altered, so checking it before verifying the
//     signature is checking the attacker's number."
//  4. Verify the INVITEE's own signature over the step-2 payload.
//  5. AcceptInvite's own conditional write enforces single-use.
func (h *Handler) acceptInvite(w http.ResponseWriter, r *http.Request) {
	userID, ok := sessionUserID(r)
	if !ok {
		WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	inviteID := r.PathValue("id")
	if !idgen.ValidUUID(inviteID) {
		WriteError(w, http.StatusBadRequest, "id: must be a well-formed, lowercase UUIDv4")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxInviteBodyBytes)
	var req acceptInviteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	acceptanceSig, err := decodeBase64Field(req.AcceptanceSignature, crypto.CompositeSignatureSize, crypto.CompositeSignatureSize)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "acceptanceSignature: "+err.Error())
		return
	}
	// This handler cannot verify inviteMAC (it never has k) -- only decodes
	// and length-checks it, then stores it opaquely for the inviter's own
	// client to check at step 3. See acceptInviteRequest.InviteMAC's own
	// doc comment.
	inviteMAC, err := decodeBase64Field(req.InviteMAC, inviteMACSize, inviteMACSize)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "inviteMAC: "+err.Error())
		return
	}

	invite, err := h.db.GetInvite(r.Context(), inviteID)
	if err != nil {
		WriteInternalError(w, r, err, "could not accept invite")
		return
	}
	if invite == nil {
		WriteError(w, http.StatusNotFound, "invite not found or expired")
		return
	}

	// Step 1's signature, checked BEFORE the expiry -- see this handler's
	// own doc comment for why the order is load-bearing, not stylistic.
	creationPayload := crypto.InviteCreationPayload(inviteID, invite.GroupID, invite.InviterSigningPublicKey, invite.ExpiresAt)
	if !crypto.CompositeVerify(invite.InviterSigningPublicKey, crypto.ContextInvite, creationPayload, invite.CreationSignature) {
		WriteError(w, http.StatusBadRequest, "invite's own creation signature does not verify -- this invite cannot be trusted")
		return
	}

	expiresAt, err := time.Parse(time.RFC3339, invite.ExpiresAt)
	if err != nil {
		WriteInternalError(w, r, err, "could not accept invite")
		return
	}
	if time.Now().After(expiresAt) {
		WriteError(w, http.StatusGone, "invite has expired")
		return
	}

	invitee, err := h.db.GetUserByID(r.Context(), userID)
	if err != nil {
		WriteInternalError(w, r, err, "could not accept invite")
		return
	}

	acceptancePayload := crypto.InviteAcceptancePayload(inviteID, invitee.SigningPublicKey, invitee.WrappingPublicKey)
	if !crypto.CompositeVerify(invitee.SigningPublicKey, crypto.ContextInvite, acceptancePayload, acceptanceSig) {
		WriteError(w, http.StatusBadRequest, "acceptanceSignature: does not verify against the caller's current keys")
		return
	}

	// Reject a caller who already holds a membership in this invite's own
	// group -- including the inviter accepting their own link. Without
	// this, AcceptInvite's single-use condition (attribute_not_exists on
	// InvitedUserID) still lets it through: an existing member, or the
	// inviter themselves, "uses up" an invite meant for someone else,
	// silently leaving the intended invitee's link dead with no
	// membership to show for it. Checked here rather than left to
	// CompleteInvite's own ErrAlreadyMember guard -- that guard fires only
	// at step 3, after this invite has already been consumed at step 2.
	existingMembership, err := h.db.GetMembership(r.Context(), invite.GroupID, userID)
	if err != nil {
		WriteInternalError(w, r, err, "could not accept invite")
		return
	}
	if existingMembership != nil {
		WriteErrorWithCode(w, http.StatusConflict, "you are already a member of this group", "already_member")
		return
	}

	err = h.db.AcceptInvite(r.Context(), db.AcceptInviteInput{
		InviteID:                 inviteID,
		InvitedUserID:            userID,
		InvitedEd25519PublicKey:  invitee.SigningPublicKey,
		InvitedWrappingPublicKey: invitee.WrappingPublicKey,
		AcceptanceSignature:      acceptanceSig,
		InviteMAC:                inviteMAC,
	})
	if err != nil {
		if errors.Is(err, db.ErrInviteAlreadyAccepted) {
			WriteErrorWithCode(w, http.StatusConflict, "this invite has already been accepted", "invite_already_accepted")
			return
		}
		if errors.Is(err, db.ErrInviteNotFound) {
			// A race between our GetInvite above and the conditional write
			// (e.g. TTL-swept in between) -- same response as the earlier
			// not-found check.
			WriteError(w, http.StatusNotFound, "invite not found or expired")
			return
		}
		WriteInternalError(w, r, err, "could not accept invite")
		return
	}

	WriteJSON(w, http.StatusOK, map[string]string{"groupId": invite.GroupID})
}

// pendingInviteCompletionEntry is one invite in
// GET /api/invites/pending-completions's response -- issue #40, step 3.
// Carries everything the inviter's own client needs to wrap the group key
// to the invitee's signed keys and re-verify AcceptanceSignature itself
// (never trusting that the server already checked it -- the same
// defense-in-depth reasoning getInviteResponse's own doc comment gives).
type pendingInviteCompletionEntry struct {
	InviteID                 string `json:"inviteId"`
	GroupID                  string `json:"groupId"`
	InvitedUserID            string `json:"invitedUserId"`
	InvitedEd25519PublicKey  string `json:"invitedEd25519PublicKey"`
	InvitedWrappingPublicKey string `json:"invitedWrappingPublicKey"`
	AcceptanceSignature      string `json:"acceptanceSignature"`
	// InviteMAC is served back opaquely -- see
	// acceptInviteRequest.InviteMAC's own doc comment. The inviter's own
	// client re-derives k from its own long-term signing seed and verifies
	// this before ever wrapping the group key to InvitedWrappingPublicKey.
	InviteMAC string `json:"inviteMAC"`
}

type pendingInviteCompletionsResponse struct {
	Invites []pendingInviteCompletionEntry `json:"invites"`
}

// pendingInviteCompletions implements GET /api/invites/pending-completions
// -- issue #40, step 3's discovery query: "the next time the inviter's
// client is online," this is what that client calls (on login, per
// docs/DESIGN.md: "completion is driven by that query on login, not by the
// notification path") to find its own invites that have been accepted and
// are awaiting completion.
func (h *Handler) pendingInviteCompletions(w http.ResponseWriter, r *http.Request) {
	userID, ok := sessionUserID(r)
	if !ok {
		WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	pending, err := h.db.PendingInviteCompletions(r.Context(), userID)
	if err != nil {
		WriteInternalError(w, r, err, "could not list pending invite completions")
		return
	}

	entries := make([]pendingInviteCompletionEntry, 0, len(pending))
	for _, p := range pending {
		entries = append(entries, pendingInviteCompletionEntry{
			InviteID:                 p.InviteID,
			GroupID:                  p.GroupID,
			InvitedUserID:            p.InvitedUserID,
			InvitedEd25519PublicKey:  encodeBase64(p.InvitedEd25519PublicKey),
			InvitedWrappingPublicKey: encodeBase64(p.InvitedWrappingPublicKey),
			AcceptanceSignature:      encodeBase64(p.AcceptanceSignature),
			InviteMAC:                encodeBase64(p.InviteMAC),
		})
	}
	WriteJSON(w, http.StatusOK, pendingInviteCompletionsResponse{Invites: entries})
}

// completeInviteRequest is the wire shape of
// POST /api/invites/{id}/complete -- issue #40, step 3. The inviter's own
// client wraps the group key to the invitee's signed X-Wing key (from
// GET /api/invites/pending-completions, re-verified client-side before
// this call is ever made) and posts the result here.
type completeInviteRequest struct {
	WrappedGroupKey wrappedKey `json:"wrappedGroupKey"`
	// Generation is the group-key generation this wrap is under -- always 0
	// today (no key rotation exists yet, #78), carried as a real field
	// rather than hardcoded so completing against a rotated group needs no
	// wire-shape change later.
	Generation int64 `json:"generation"`
	// Admission is the inviter's signed record of this admission (#178),
	// required: without it the new member would be unprovable to a rotating
	// admin, who refuses to wrap the new group key to anyone no admin vouched
	// for. A browser still on a bundle from before this field gets 400
	// admission_required and a reload fixes it.
	Admission *admissionRequest `json:"admission"`
}

// admissionRequest is the inviter's part of completeInviteRequest: the
// signature over crypto.AdmissionPayload, and the two inputs to it the server
// cannot derive itself (the invitee's keys come from the SENT# row and the
// invite id from the path).
type admissionRequest struct {
	// InviterGrantRef must be the inviter's own current grant (the creator's
	// is the root grant), the same value the server would demand for a role
	// change.
	InviterGrantRef string `json:"inviterGrantRef"`
	// Day is the UTC date (YYYY-MM-DD) the verifier judges the inviter's role
	// and key on, held to the same clock tolerance as a grant's.
	Day       string `json:"day"`
	Signature string `json:"signature"`
}

// memberCap is the most members a group may have: the deployment's Rotating cap
// (config.MaxRotatingGroupMembers) for a Rotating group, 0 (no cap) for an Open
// one.
func (h *Handler) memberCap(g *models.Group) int {
	if g != nil && g.RevocationMode == models.RevocationRotating {
		return h.cfg.MaxRotatingGroupMembers
	}
	return 0
}

// completeInvite implements POST /api/invites/{id}/complete -- issue #40,
// step 3. Authenticated as the INVITER (never the invitee -- the invitee
// has no part in step 3 at all, per docs/DESIGN.md: "step 3 happens
// automatically the next time the inviter's client is online").
//
// This handler does not itself verify AcceptanceSignature -- the inviter's
// own client is the party whose verification of it actually protects the
// handshake (docs/DESIGN.md: "wraps the group key to the X-Wing key that
// was signed in step 2 -- never to a key the server offers unilaterally"),
// matching db.CompleteInvite's own doc comment. What this handler DOES
// check is that the caller is genuinely this invite's inviter, by reading
// PendingInviteCompletions.INVITE#<iid>'s own row scoped to the caller's
// own USER# partition rather than trusting a groupId/invitedUserId the
// request body might otherwise supply -- the same "second party must never
// name a row in the inviter's own partition directly" principle #39's
// design comment establishes for acceptance.
func (h *Handler) completeInvite(w http.ResponseWriter, r *http.Request) {
	userID, ok := sessionUserID(r)
	if !ok {
		WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	inviteID := r.PathValue("id")
	if !idgen.ValidUUID(inviteID) {
		WriteError(w, http.StatusBadRequest, "id: must be a well-formed, lowercase UUIDv4")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCompleteInviteBodyBytes)
	var req completeInviteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	wrappedGroupKey, err := decodeWrappedKey(req.WrappedGroupKey)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "wrappedGroupKey: "+err.Error())
		return
	}
	if req.Generation < 0 {
		WriteError(w, http.StatusBadRequest, "generation: must not be negative")
		return
	}
	if req.Admission == nil {
		WriteErrorWithCode(w, http.StatusBadRequest, "admission: required; reload to get the current app", "admission_required")
		return
	}
	admissionSig, err := decodeBase64Field(req.Admission.Signature, crypto.CompositeSignatureSize, crypto.CompositeSignatureSize)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "admission.signature: "+err.Error())
		return
	}
	admissionDay, err := time.Parse("2006-01-02", req.Admission.Day)
	if err != nil || admissionDay.Format("2006-01-02") != req.Admission.Day {
		WriteError(w, http.StatusBadRequest, "admission.day: must be a UTC date, YYYY-MM-DD")
		return
	}
	if skew := time.Since(admissionDay.UTC()); skew < -grantDaySkewTolerance || skew > 24*time.Hour+grantDaySkewTolerance {
		WriteErrorWithCode(w, http.StatusBadRequest, "admission.day: not within tolerance of the current UTC day", "clock_skew")
		return
	}

	// Find this exact invite among the caller's OWN pending completions --
	// this is what proves the caller is really this invite's inviter (their
	// own USER# partition is where the SENT# row lives) and, in the same
	// read, hands back the invitee's identity/keys this handler needs to
	// write the membership. A caller-supplied invitedUserId would let
	// anyone complete an invite as if it were theirs; there is deliberately
	// no such field on completeInviteRequest.
	pending, err := h.db.PendingInviteCompletions(r.Context(), userID)
	if err != nil {
		WriteInternalError(w, r, err, "could not complete invite")
		return
	}
	var match *models.SentInvite
	for i := range pending {
		if pending[i].InviteID == inviteID {
			match = &pending[i]
			break
		}
	}
	if match == nil {
		WriteError(w, http.StatusNotFound, "no pending invite completion with this id for the caller")
		return
	}

	// The SENT# row alone only proves the caller WAS an admin or
	// ambassador at CREATE time, up to maxInviteTTL earlier, plus
	// the completion deadline and its grace week -- it says nothing about whether they
	// still hold that role now. Without this check, an inviter demoted to
	// Member or removed from the group entirely (#36/#37, next in M4)
	// could still complete a pending invite and have the server write a
	// MEMBER# for someone the group's CURRENT admins never approved.
	// createInvite's own check (the same GetMembership call, same
	// Admin/Ambassador requirement) is what this mirrors -- see
	// docs/DESIGN.md: "the current role... gates writes... with a plain
	// GetItem."
	inviterMembership, err := h.db.GetMembership(r.Context(), match.GroupID, userID)
	if err != nil {
		WriteInternalError(w, r, err, "could not complete invite")
		return
	}
	if inviterMembership == nil ||
		(inviterMembership.Role != models.RoleAdmin && inviterMembership.Role != models.RoleAmbassador) {
		WriteError(w, http.StatusForbidden, "must currently be an admin or ambassador of this group to complete an invite")
		return
	}
	// req.Generation is otherwise taken purely on the client's word --
	// harmless today (no key rotation exists yet, #78, so every
	// membership's generation is always 0), but DESIGN.md is explicit that
	// "the chain link must be committed before any membership item points
	// at the new generation." Requiring it to match the inviter's OWN
	// current generation (now already in hand from the role check above)
	// is a cheap guard against a stale or misbehaving client writing a
	// membership pointing at a superseded generation once rotation exists.
	if req.Generation != inviterMembership.Generation {
		WriteError(w, http.StatusBadRequest, "generation: does not match the caller's current generation")
		return
	}

	// The admission names the inviter's own current grant, so a verifier can
	// judge their role from the chain. Checked against the server's record, as
	// a role change is, so a stale client re-signs instead of storing a record
	// that can never verify.
	group, err := h.db.GetGroup(r.Context(), match.GroupID)
	if err != nil {
		WriteInternalError(w, r, err, "could not complete invite")
		return
	}
	if group == nil {
		WriteErrorWithCode(w, http.StatusGone, "this group no longer exists", "group_gone")
		return
	}
	currentRef, _ := currentGrantRef(inviterMembership, group, userID)
	if currentRef == "" || req.Admission.InviterGrantRef != currentRef {
		WriteErrorWithCode(w, http.StatusConflict, "admission.inviterGrantRef is not your current grant; reload and re-sign", "grantor_ref_stale")
		return
	}
	if !h.admissionGrantDaysOK(w, r, match.GroupID, userID, currentRef, admissionDay, "admission.day", "could not complete invite") {
		return
	}
	// The signature is checked here as well as by every rotating client, so
	// a record that could never verify is refused up front instead of
	// stranding the new member at the next rotation.
	inviter, err := h.db.GetUserByID(r.Context(), userID)
	if err != nil || inviter == nil {
		WriteInternalError(w, r, err, "could not complete invite")
		return
	}
	admissionPayload := crypto.AdmissionPayload(match.GroupID, userID, match.InvitedUserID,
		match.InvitedEd25519PublicKey, match.InvitedWrappingPublicKey, inviteID, currentRef, req.Admission.Day, req.Generation)
	if !crypto.CompositeVerify(inviter.SigningPublicKey, crypto.ContextAdmission, admissionPayload, admissionSig) {
		WriteErrorWithCode(w, http.StatusBadRequest, "admission.signature: does not verify against the caller's current signing key", "bad_signature")
		return
	}

	// The wrap goes to the X-Wing key the invitee signed at acceptance. If they
	// have rotated since, that key is no longer theirs and the membership would
	// be dormant on arrival; the invite can never complete, so say so and clear
	// it, and they are invited again (#62). A deleted invitee is left to the
	// transaction, which reports invitee_deleted.
	invitee, err := h.db.GetUserByID(r.Context(), match.InvitedUserID)
	if err != nil {
		WriteInternalError(w, r, err, "could not complete invite")
		return
	}
	if invitee.DeletedAt == "" && (!bytes.Equal(invitee.WrappingPublicKey, match.InvitedWrappingPublicKey) ||
		!bytes.Equal(invitee.SigningPublicKey, match.InvitedEd25519PublicKey)) {
		h.writeInviteeKeysChanged(w, r, inviteID, userID)
		return
	}

	err = h.db.CompleteInvite(r.Context(), db.CompleteInviteInput{
		InviteID:        inviteID,
		GroupID:         match.GroupID,
		InviterUserID:   userID,
		InvitedUserID:   match.InvitedUserID,
		InviteeKeyEpoch: invitee.KeyEpoch,
		Generation:      req.Generation,
		WrappedGroupKey: wrappedGroupKey,
		Role:            models.RoleMember,
		MaxMembers:      h.memberCap(group),
		Admission: models.Admission{
			InviterUserID:            userID,
			InviteID:                 inviteID,
			InviteeEd25519PublicKey:  match.InvitedEd25519PublicKey,
			InviteeWrappingPublicKey: match.InvitedWrappingPublicKey,
			InviterGrantRef:          currentRef,
			Day:                      req.Admission.Day,
			Generation:               req.Generation,
			Signature:                admissionSig,
		},
	})
	if err != nil {
		if errors.Is(err, db.ErrInviteAlreadyCompleted) {
			// Another of the inviter's own sessions (two tabs/devices)
			// completed this same invite first -- not an error the caller
			// needs to alarm about, the membership already exists.
			WriteJSON(w, http.StatusOK, map[string]string{"status": "already completed"})
			return
		}
		if errors.Is(err, db.ErrInviterNotEligible) {
			h.writeInviterNotEligible(w, r, match.GroupID, userID)
			return
		}
		if errors.Is(err, db.ErrGroupFull) {
			// The invite is left pending: a member leaving frees a slot, and the
			// invite's own completion deadline ends it otherwise.
			WriteErrorWithCode(w, http.StatusConflict, "this group is at its member limit: a Rotating group re-keys whenever a member is removed, and that is what bounds its size", "group_full")
			return
		}
		if errors.Is(err, db.ErrGroupGone) {
			// Backstop for a narrow race: the inviter's membership read above
			// passed, then the last member left and deleted the group before
			// this write. LeaveGroup clears a leaver's own invites, so in the
			// ordinary case this is never reached (the membership check 403s
			// first); clear the two invite rows so a racing invite does not
			// linger in pending-completions.
			if cleanupErr := h.db.CleanupAlreadyMemberInvite(r.Context(), inviteID, userID); cleanupErr != nil {
				WriteInternalError(w, r, cleanupErr, "could not complete invite")
				return
			}
			WriteErrorWithCode(w, http.StatusGone, "this group no longer exists", "group_gone")
			return
		}
		if errors.Is(err, db.ErrWrapEpochStale) {
			// The invitee rotated between the read above and the write.
			h.writeInviteeKeysChanged(w, r, inviteID, userID)
			return
		}
		if errors.Is(err, db.ErrInviteeDeleted) {
			// The invitee deleted their account after accepting (#77). The
			// invite can never complete, so clear its rows as the group-gone
			// branch does.
			if cleanupErr := h.db.CleanupAlreadyMemberInvite(r.Context(), inviteID, userID); cleanupErr != nil {
				WriteInternalError(w, r, cleanupErr, "could not complete invite")
				return
			}
			WriteErrorWithCode(w, http.StatusGone, "the invited account no longer exists", "invitee_deleted")
			return
		}
		if errors.Is(err, db.ErrAlreadyMember) {
			// The membership this call would have created already exists
			// some other way -- but the two invite rows are still there,
			// and would otherwise become a zombie: pending-completions
			// keeps returning this same invite, and every future login
			// re-unwraps, re-wraps, and hits this exact 409 again, until
			// the row's TTL (completion deadline plus a grace week) eventually sweeps it. Run
			// a follow-up cleanup transaction (no membership write, since
			// there is nothing left to write) so this invite stops
			// showing up as pending. CleanupAlreadyMemberInvite's own
			// deletes are unconditional (its own doc comment explains
			// why -- a racing second cleanup/completion attempt having
			// already cleared one or both rows first is simply a no-op,
			// never an error), so any error it does return here is a
			// genuine infra failure, not "already cleaned up."
			if cleanupErr := h.db.CleanupAlreadyMemberInvite(r.Context(), inviteID, userID); cleanupErr != nil {
				WriteInternalError(w, r, cleanupErr, "could not complete invite")
				return
			}
			WriteErrorWithCode(w, http.StatusConflict, "invitee is already a member of this group", "already_member")
			return
		}
		WriteInternalError(w, r, err, "could not complete invite")
		return
	}

	WriteJSON(w, http.StatusOK, map[string]string{"status": "completed"})
}

// sentInviteEntry is one invite in GET /api/invites/sent -- issue #41. The
// group is named by id only: a private group's name is ciphertext the
// server cannot render, so the client resolves it from its own group list.
type sentInviteEntry struct {
	InviteID  string `json:"inviteId"`
	GroupID   string `json:"groupId"`
	ExpiresAt string `json:"expiresAt"`
	// Accepted is true once an invitee has completed step 2 and the invite
	// is awaiting the inviter's own step 3 (#40). CompletionDeadline,
	// Overdue and RemovalDate are set only then. Overdue means the deadline
	// has passed with step 3 still not done (#83); the row stays visible
	// until RemovalDate, when DynamoDB's TTL may sweep it.
	Accepted           bool   `json:"accepted"`
	CompletionDeadline string `json:"completionDeadline,omitempty"`
	Overdue            bool   `json:"overdue,omitempty"`
	RemovalDate        string `json:"removalDate,omitempty"`
}

type sentInvitesResponse struct {
	Invites []sentInviteEntry `json:"invites"`
}

// sentInvites implements GET /api/invites/sent -- issue #41: the caller's
// own outstanding invites, so an inviter can see (and revoke, via DELETE
// /api/invites/{id}) links they have handed out.
func (h *Handler) sentInvites(w http.ResponseWriter, r *http.Request) {
	userID, ok := sessionUserID(r)
	if !ok {
		WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	now := time.Now()
	views, err := h.db.ListSentInvites(r.Context(), userID, now)
	if err != nil {
		WriteInternalError(w, r, err, "could not list sent invites")
		return
	}

	entries := make([]sentInviteEntry, 0, len(views))
	for _, v := range views {
		e := sentInviteEntry{
			InviteID:  v.InviteID,
			GroupID:   v.GroupID,
			ExpiresAt: v.ExpiresAt,
			Accepted:  v.InvitedUserID != "",
		}
		if e.Accepted {
			deadline := v.EffectiveCompletionDeadline()
			e.CompletionDeadline = time.Unix(deadline, 0).UTC().Format(time.RFC3339)
			e.Overdue = now.Unix() > deadline
			e.RemovalDate = time.Unix(v.TTL, 0).UTC().Format(time.RFC3339)
		}
		entries = append(entries, e)
	}
	WriteJSON(w, http.StatusOK, sentInvitesResponse{Invites: entries})
}

// receivedInviteEntry is one invite in GET /api/invites/received -- issue
// #41. Every entry is one the caller has already accepted and that is
// waiting on its inviter, so the only state to report is the deadline.
type receivedInviteEntry struct {
	InviteID           string `json:"inviteId"`
	GroupID            string `json:"groupId"`
	InviterUserID      string `json:"inviterUserId"`
	CompletionDeadline string `json:"completionDeadline"`
	// Overdue and RemovalDate: see sentInviteEntry. An overdue entry is the
	// invitee's only signal that the inviter never completed, since the
	// acceptance was already reported to them as a success (#83).
	Overdue     bool   `json:"overdue,omitempty"`
	RemovalDate string `json:"removalDate"`
	// GroupName: see getInviteResponse. Public groups only (#155).
	GroupName string `json:"groupName,omitempty"`
}

type receivedInvitesResponse struct {
	Invites []receivedInviteEntry `json:"invites"`
}

// receivedInvites implements GET /api/invites/received -- issue #41, and
// the invitee half of #83: an accepted invite stays visible as "waiting on
// the inviter" until step 3 completes.
func (h *Handler) receivedInvites(w http.ResponseWriter, r *http.Request) {
	userID, ok := sessionUserID(r)
	if !ok {
		WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	now := time.Now()
	invites, err := h.db.ListReceivedInvites(r.Context(), userID)
	if err != nil {
		WriteInternalError(w, r, err, "could not list received invites")
		return
	}

	// One read per distinct group, not per invite.
	names := make(map[string]string)
	entries := make([]receivedInviteEntry, 0, len(invites))
	for _, inv := range invites {
		name, seen := names[inv.GroupID]
		if !seen {
			name, err = h.publicGroupName(r.Context(), inv.GroupID)
			if err != nil {
				WriteInternalError(w, r, err, "could not list received invites")
				return
			}
			names[inv.GroupID] = name
		}
		entries = append(entries, receivedInviteEntry{
			GroupName:          name,
			InviteID:           strings.TrimPrefix(inv.PK, "INVITE#"),
			GroupID:            inv.GroupID,
			InviterUserID:      inv.InviterUserID,
			CompletionDeadline: time.Unix(inv.EffectiveCompletionDeadline(), 0).UTC().Format(time.RFC3339),
			Overdue:            now.Unix() > inv.EffectiveCompletionDeadline(),
			RemovalDate:        time.Unix(inv.TTL, 0).UTC().Format(time.RFC3339),
		})
	}
	WriteJSON(w, http.StatusOK, receivedInvitesResponse{Invites: entries})
}

// writeInviterNotEligible answers a CompleteInvite whose inviter check failed.
// That check covers role AND key generation, so re-read to tell them apart:
// an inviter who is still admin or ambassador had their key moved under them
// (a rotation re-wrapped them), which is retryable (409), not a 403.
func (h *Handler) writeInviterNotEligible(w http.ResponseWriter, r *http.Request, groupID, inviterID string) {
	now, err := h.db.GetMembership(r.Context(), groupID, inviterID)
	if err == nil && now != nil && (now.Role == models.RoleAdmin || now.Role == models.RoleAmbassador) {
		WriteErrorWithCode(w, http.StatusConflict, "your group key changed; reload and retry", "conflict_retry")
		return
	}
	WriteError(w, http.StatusForbidden, "must currently be an admin or ambassador of this group")
}

// writeInviteeKeysChanged answers a completion whose invitee has rotated their
// keys since they accepted (#62). The admission and the wrap would name a key
// they no longer hold, so the invite can never complete: clear its rows, as the
// deleted-invitee branch does, and tell the inviter to invite them again.
func (h *Handler) writeInviteeKeysChanged(w http.ResponseWriter, r *http.Request, inviteID, inviterID string) {
	if err := h.db.CleanupAlreadyMemberInvite(r.Context(), inviteID, inviterID); err != nil {
		WriteInternalError(w, r, err, "could not complete invite")
		return
	}
	WriteErrorWithCode(w, http.StatusConflict, "the invited person changed their keys after accepting; invite them again", "invitee_keys_changed")
}
