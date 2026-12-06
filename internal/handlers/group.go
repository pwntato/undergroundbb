package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pwntato/undergroundbb/internal/config"
	"github.com/pwntato/undergroundbb/internal/crypto"
	"github.com/pwntato/undergroundbb/internal/db"
	"github.com/pwntato/undergroundbb/internal/idgen"
	"github.com/pwntato/undergroundbb/internal/models"
)

// maxGroupNameLen and maxGroupDescriptionLen bound the plaintext fields a
// PUBLIC group submits. There is no equivalent bound documented in
// docs/DESIGN.md -- like usernamePattern's bounds, this is a server-side
// policy choice rather than a protocol requirement, generous relative to
// any real name or description but well short of turning this endpoint into
// an arbitrary-text store.
const (
	maxGroupNameLen        = 200
	maxGroupDescriptionLen = 2000
)

// maxGroupCiphertextLen bounds a PRIVATE group's encrypted name/description
// ciphertext -- generous relative to what AES-256-GCM over a name or
// description this short actually produces, same reasoning as
// maxCiphertextLen in register.go.
const maxGroupCiphertextLen = 4096

// grantDaySkewTolerance bounds how far a client-chosen RootGrantSortKey's
// day may drift from the server's own UTC clock, in either direction --
// generous enough to absorb ordinary client/server clock drift and request
// latency without opening a window a client could use to meaningfully
// backdate or postdate a grant relative to a real rotation event, which
// happens on the scale of DESIGN.md's key-history retention, not hours.
const grantDaySkewTolerance = 2 * time.Hour

// maxCreateGroupBodyBytes bounds the request body -- same reasoning as
// maxRegisterBodyBytes, sized generously above the largest legitimate
// payload (a private group's two ciphertext fields plus two signatures).
const maxCreateGroupBodyBytes = 32 * 1024

// createGroupRequest is the wire shape of POST /api/groups. See
// docs/DESIGN.md, "Groups" and "Roles and the chain of trust."
//
// The client generates the group key, wraps it to its own X-Wing public key
// (crypto.HybridWrap), and signs both the trust anchor (crypto.TrustAnchorPayload
// under crypto.ContextTrustAnchor) and the self-signed root role grant
// (crypto.RoleGrantPayload under crypto.ContextRoleGrant, with an empty
// grantorGrantRef -- see models.RoleGrant's own doc comment on why the root
// grant has no predecessor to reference). CreatorSigningPublicKey is NOT
// read from this request for anything security-relevant -- see createGroup's
// own doc comment on why it is re-derived from the caller's own
// session-authenticated PROFILE instead, and is only decoded from the wire
// here in the sense that it never is: there is no such field, deliberately.
type createGroupRequest struct {
	// GroupID is client-generated, exactly like registerRequest.UserID and
	// for the identical reason: TrustAnchorPayload and RoleGrantPayload both
	// bind the group id into what TrustAnchorSignature/RootGrantSignature
	// cover, so the client must already know the real gid before it signs
	// either one -- a server-assigned id handed back only after this request
	// arrives would be signing nothing the server could ever verify against.
	// idgen.ValidUUID enforces the same exact shape idgen.UUID() itself
	// produces, the same check register.go applies to UserID.
	GroupID string `json:"groupId"`

	Visibility string `json:"visibility"`

	// NamePlaintext and DescriptionPlaintext are set when Visibility is
	// "public"; NameCiphertext/DescriptionCiphertext when it is "private".
	// Exactly one pair is expected per Visibility -- validated below (both
	// that the pair matching Visibility is well-formed, and that the OTHER
	// pair is empty, PR #142 review), not by the JSON shape itself, matching
	// registerRequest's own field-by-field validation style rather than a
	// oneof encoded into the type system. Rejecting a populated off-visibility
	// pair, rather than silently ignoring it, matters specifically for a
	// private group carrying namePlaintext: ignoring it would still have let
	// a buggy client send a private group's plaintext name over the wire
	// with no error telling it that value was never stored.
	NamePlaintext         string      `json:"namePlaintext,omitempty"`
	DescriptionPlaintext  string      `json:"descriptionPlaintext,omitempty"`
	NameCiphertext        wrappedBlob `json:"nameCiphertext,omitempty"`
	DescriptionCiphertext wrappedBlob `json:"descriptionCiphertext,omitempty"`

	RevocationMode string `json:"revocationMode"`

	// ExpirationDays is the group's message-expiration policy, or 0 to mean
	// "never expire" -- see validateExpirationDays for how this is checked
	// against the deployment's config.AllowGroupExpirationOff. The server does
	// not apply config.DefaultExpirationDays: the web client sends it, and an
	// omitted field decodes to 0.
	ExpirationDays int64 `json:"expirationDays"`

	// GroupKeyWrapped is the Generation 0 group key, hybrid-wrapped
	// (crypto.HybridWrap) to the creator's own X-Wing public key -- their own
	// WrappingPublicKey, already on file from registration, not resent here.
	// A wrappedKey, not a wrappedBlob -- see models.WrappedKey's own doc
	// comment for why a hybrid wrap needs the KEM ciphertext as a
	// third field alongside nonce/ciphertext.
	GroupKeyWrapped wrappedKey `json:"groupKeyWrapped"`

	// TrustAnchorSignature is crypto.CompositeSign(creatorKey, ContextTrustAnchor,
	// crypto.TrustAnchorPayload(creatorUUID, creatorSigningPublicKey, gid)) --
	// see createGroup's own doc comment for how gid is chosen and
	// creatorSigningPublicKey is sourced before this signature can be
	// verified.
	TrustAnchorSignature string `json:"trustAnchorSignature"`
	// RootGrantSortKey is the "GRANT#<uuid>#<YYYY-MM-DD>#<rand>" sort key
	// the root grant will be written under, client-generated (matching
	// GroupID's own reasoning): RoleGrantPayload now signs the grant's own
	// address (see that function's own doc comment for why), so the client
	// must choose it before signing, before this request is ever sent. The
	// server validates its shape and that its day is within clock-skew
	// tolerance of now -- see createGroup's own validation below -- rather
	// than trusting it outright.
	RootGrantSortKey string `json:"rootGrantSortKey"`
	// RootGrantSignature is crypto.CompositeSign(creatorKey, ContextRoleGrant,
	// crypto.RoleGrantPayload(gid, creatorUUID, "admin", rootGrantSortKey, "")).
	RootGrantSignature string `json:"rootGrantSignature"`

	// DM, when present, makes this a direct message (#73): see dmRequestBody.
	DM *dmRequestBody `json:"dm,omitempty"`
}

// createGroupResponse confirms the group was created and echoes back the
// client-chosen ids the client needs to address it -- GroupID to fetch or
// link to the group, and RootGrantSortKey so a caller that only kept the
// signed request around (not its own generated values) can still address
// (or a future grant can reference) the root grant it just wrote, without a
// separate query to discover it. Both are already known to the caller that
// sent this request; this is a convenience echo, not new information.
type createGroupResponse struct {
	GroupID          string `json:"groupId"`
	RootGrantSortKey string `json:"rootGrantSortKey"`
}

// createGroup implements POST /api/groups -- issue #34. Authenticated by
// requireSession (wired in RegisterRoutes).
//
// GroupID is client-generated (see createGroupRequest.GroupID's own doc
// comment for why: the signatures below must cover the real gid, which
// means the client has to know it before it signs, which means it cannot be
// something this handler hands back afterward). This handler validates its
// shape with idgen.ValidUUID and otherwise treats it exactly like
// register.go treats UserID: a value the server did not generate and so
// cannot assume is collision-free, guarded by db.CreateGroup's own
// attribute_not_exists(PK) condition (ErrGroupIDTaken) rather than trust.
//
// The GRANT# sort key is also client-generated, like GroupID -- see
// createGroupRequest.RootGrantSortKey's own doc comment for why
// RoleGrantPayload now signs the grant's own address. This handler
// validates its shape and day (idgen.ValidGrantSortKey, grantDaySkewTolerance)
// rather than generating it, the same "client decides, server checks"
// split GroupID gets.
func (h *Handler) createGroup(w http.ResponseWriter, r *http.Request) {
	userID, ok := sessionUserID(r)
	if !ok {
		WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCreateGroupBodyBytes)
	var req createGroupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "malformed request body")
		return
	}

	if !idgen.ValidUUID(req.GroupID) {
		WriteError(w, http.StatusBadRequest, "groupId: must be a well-formed, lowercase UUIDv4")
		return
	}

	if req.Visibility != models.VisibilityPrivate && req.Visibility != models.VisibilityPublic {
		WriteError(w, http.StatusBadRequest, "visibility: must be \"private\" or \"public\"")
		return
	}
	if req.RevocationMode != models.RevocationRotating && req.RevocationMode != models.RevocationOpen {
		WriteError(w, http.StatusBadRequest, "revocationMode: must be \"rotating\" or \"open\"")
		return
	}
	// A public group is always Open (DESIGN.md): there is no re-key to run for a group that anyone can
	// ask to join, and the self-wrap and the handoff already treat every public group as Open.
	if req.Visibility == models.VisibilityPublic && req.RevocationMode != models.RevocationOpen {
		WriteError(w, http.StatusBadRequest, "revocationMode: a public group must be \"open\"")
		return
	}

	expirationDays, err := validateExpirationDays(req.ExpirationDays, h.cfg.AllowGroupExpirationOff)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	var namePlaintext, descriptionPlaintext string
	var nameCiphertext, descriptionCiphertext *models.WrappedBlob
	// A direct message has no name or description; dmCreateInput rejects any, once the creator's
	// signing key is known.
	if req.DM == nil && req.Visibility == models.VisibilityPublic {
		if !wrappedBlobEmpty(req.NameCiphertext) || !wrappedBlobEmpty(req.DescriptionCiphertext) {
			WriteError(w, http.StatusBadRequest, "nameCiphertext/descriptionCiphertext: must not be set for a public group")
			return
		}
		namePlaintext, err = validateGroupText(req.NamePlaintext, maxGroupNameLen, "namePlaintext", false)
		if err != nil {
			WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		descriptionPlaintext, err = validateGroupText(req.DescriptionPlaintext, maxGroupDescriptionLen, "descriptionPlaintext", true)
		if err != nil {
			WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else if req.DM == nil {
		if req.NamePlaintext != "" || req.DescriptionPlaintext != "" {
			WriteError(w, http.StatusBadRequest, "namePlaintext/descriptionPlaintext: must not be set for a private group")
			return
		}
		nc, err := decodeGroupCiphertext(req.NameCiphertext, "nameCiphertext")
		if err != nil {
			WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		nameCiphertext = &nc
		dc, err := decodeGroupCiphertext(req.DescriptionCiphertext, "descriptionCiphertext")
		if err != nil {
			WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		descriptionCiphertext = &dc
	}

	groupKeyWrapped, err := decodeWrappedKey(req.GroupKeyWrapped)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "groupKeyWrapped: "+err.Error())
		return
	}

	trustAnchorSig, err := decodeBase64Field(req.TrustAnchorSignature, crypto.CompositeSignatureSize, crypto.CompositeSignatureSize)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "trustAnchorSignature: "+err.Error())
		return
	}
	rootGrantSig, err := decodeBase64Field(req.RootGrantSignature, crypto.CompositeSignatureSize, crypto.CompositeSignatureSize)
	if err != nil {
		WriteError(w, http.StatusBadRequest, "rootGrantSignature: "+err.Error())
		return
	}

	// The creator's signing key is read from their OWN session-authenticated
	// PROFILE, never trusted from the request body -- there is no field for
	// it. This is what makes the two Verify calls below mean anything: a
	// signature verified against a key the caller sent would only prove the
	// caller controls whatever key it feels like sending, which is no
	// authentication of "the key that was current at group creation" at all.
	// See DESIGN.md, "Pinning the key... matters because... anchoring on the
	// uuid alone would still let the server choose."
	creator, err := h.db.GetUserByID(r.Context(), userID)
	if err != nil {
		WriteInternalError(w, r, err, "could not create group")
		return
	}

	groupID := req.GroupID

	anchorPayload := crypto.TrustAnchorPayload(userID, creator.SigningPublicKey, groupID)
	if !crypto.CompositeVerify(creator.SigningPublicKey, crypto.ContextTrustAnchor, anchorPayload, trustAnchorSig) {
		WriteError(w, http.StatusBadRequest, "trustAnchorSignature: does not verify against the caller's current signing key")
		return
	}

	// RootGrantSortKey is the grant's own address, now part of what
	// RoleGrantPayload signs (see that function's own doc comment for why)
	// -- validated for shape (idgen.ValidGrantSortKey, the same "client
	// decides, server checks the shape" split GroupID gets) and for a day
	// within clock-skew tolerance of now, so a grant cannot be backdated or
	// postdated into a day the chain walk would resolve against the wrong
	// superseded signing key.
	day, ok := idgen.ValidGrantSortKey(req.RootGrantSortKey, userID)
	if !ok {
		WriteError(w, http.StatusBadRequest, "rootGrantSortKey: must be a well-formed GRANT# sort key for the caller's own uuid")
		return
	}
	if skew := time.Since(day.UTC()); skew < -grantDaySkewTolerance || skew > 24*time.Hour+grantDaySkewTolerance {
		WriteErrorWithCode(w, http.StatusBadRequest, "rootGrantSortKey: day is not within tolerance of the current UTC day", "clock_skew")
		return
	}
	rootGrantSortKey := req.RootGrantSortKey

	// The root grant has no predecessor to reference (models.RoleGrant's own
	// doc comment) -- grantorGrantRef is the empty string here, never a
	// caller-supplied value, since the caller cannot reference a grant that
	// does not yet exist.
	grantPayload := crypto.RoleGrantPayload(groupID, userID, models.RoleAdmin, rootGrantSortKey, "")
	if !crypto.CompositeVerify(creator.SigningPublicKey, crypto.ContextRoleGrant, grantPayload, rootGrantSig) {
		WriteError(w, http.StatusBadRequest, "rootGrantSignature: does not verify against the caller's current signing key")
		return
	}

	var dmInput *db.CreateDMInput
	if req.DM != nil {
		var dmOK bool
		dmInput, dmOK = h.dmCreateInput(w, r, &req, userID, creator.SigningPublicKey)
		if !dmOK {
			return
		}
	}

	in := db.CreateGroupInput{
		GroupID: groupID,
		DM:      dmInput,

		CreatorUserID:           userID,
		CreatorSigningPublicKey: creator.SigningPublicKey,
		CreatorKeyEpoch:         creator.KeyEpoch,
		TrustAnchorSignature:    trustAnchorSig,

		Visibility: req.Visibility,

		NamePlaintext:         namePlaintext,
		DescriptionPlaintext:  descriptionPlaintext,
		NameCiphertext:        nameCiphertext,
		DescriptionCiphertext: descriptionCiphertext,

		RevocationMode: req.RevocationMode,
		ExpirationDays: expirationDays,

		GenerationKeyWrapped: groupKeyWrapped,

		RootGrantSortKey:   rootGrantSortKey,
		RootGrantSignature: rootGrantSig,
	}

	// storedRootGrantSortKey is what actually got written -- rootGrantSortKey
	// on a fresh create, but the ORIGINAL attempt's key on a lost-response
	// retry (db.CreateGroup's own doc comment): the client re-signs a brand
	// new grantSortKey on every attempt including a resumed one, so echoing
	// back rootGrantSortKey here on a retry would hand out an address
	// nothing was ever written under (PR #142 round 2 review).
	storedRootGrantSortKey, err := h.db.CreateGroup(r.Context(), in)
	if err != nil && in.DM != nil {
		// A pair marker can outlive its group if a cleanup failed; clear one that names a group
		// that is gone and try once more.
		var exists *db.DMExistsError
		if errors.As(err, &exists) {
			if g, gerr := h.db.GetGroup(r.Context(), exists.GroupID); gerr == nil && g == nil {
				if clearErr := h.db.ClearStaleDMPair(r.Context(), db.DMPairPK(userID, in.DM.RecipientUserID), exists.GroupID); clearErr == nil {
					storedRootGrantSortKey, err = h.db.CreateGroup(r.Context(), in)
				}
			}
		}
	}
	if err != nil {
		if writeDMCreateError(w, err) {
			return
		}
		if errors.Is(err, db.ErrCreatorDeleted) {
			WriteErrorWithCode(w, http.StatusGone, "this account was deleted", "account_deleted")
			return
		}
		if errors.Is(err, db.ErrWrapEpochStale) {
			WriteErrorWithCode(w, http.StatusConflict, "your keys were rotated by another request; reload and try again", "key_epoch_stale")
			return
		}
		if errors.Is(err, db.ErrGroupIDTaken) {
			// db.CreateGroup already checked (db.isOwnGroupCreation) whether
			// this is the caller's own earlier, successful call being
			// resent after a lost response, and returned nil instead of
			// this error if so -- see that function's own doc comment.
			// Reaching here means it wasn't: a genuine collision with a
			// different group (someone else's, or this caller's own
			// resend with regenerated signed material), so the client must
			// generate a new groupId and resubmit, not retry this exact
			// request unchanged.
			WriteErrorWithCode(w, http.StatusConflict, "groupId is taken", "group_id_taken")
			return
		}
		WriteInternalError(w, r, err, "could not create group")
		return
	}

	WriteJSON(w, http.StatusCreated, createGroupResponse{
		GroupID:          groupID,
		RootGrantSortKey: storedRootGrantSortKey,
	})
}

// compositeSignatureB64Len is a composite signature's length in base64 (4500
// bytes, #407): the room a request body needs for each signature it carries.
// The post and comment caps add it to their ciphertext-derived limit.
const compositeSignatureB64Len = (crypto.CompositeSignatureSize + 2) / 3 * 4

// inviteMACSize is HMAC-SHA256's fixed output width -- crypto.ComputeInviteMAC's
// return length, named rather than left as a bare 32.
const inviteMACSize = 32

// wrappedGroupKeyCiphertextSize is the exact byte width of a hybrid-wrapped
// group key's ciphertext: crypto.KeySize (32, the group key being wrapped)
// plus AES-GCM's 16-byte authentication tag, always exactly 48 bytes for a
// well-formed wrap -- there is no variable-length plaintext here the way a
// group's name or description ciphertext has (maxGroupCiphertextLen's own
// reasoning). An exact check catches a client that wrapped the wrong thing
// (PR #142 review), the same reasoning kemCiphertext and nonce already get
// exact-length checks for in decodeWrappedKey.
const wrappedGroupKeyCiphertextSize = crypto.KeySize + 16

// validateGroupText enforces a plaintext public-group field's length bound.
// allowEmpty is false for the name (a public group must be named something)
// and true for the description (optional). A whitespace-only value is
// rejected the same as an empty one when allowEmpty is false (PR #142
// review): unlike the description, the name becomes a GSI1 directory entry
// (db.CreateGroup's own GSI1SK write) that every visitor to the public
// directory sees, so "   " passing this check would surface as a listed
// group with no visible name.
func validateGroupText(s string, maxLen int, field string, allowEmpty bool) (string, error) {
	if strings.TrimSpace(s) == "" && !allowEmpty {
		return "", fieldError(field + " is required for a public group")
	}
	if len(s) > maxLen {
		return "", fieldError(field + " exceeds the maximum allowed length")
	}
	return s, nil
}

// wrappedBlobEmpty reports whether b is the zero value -- both fields
// unset, meaning the client never populated this wrappedBlob at all. Used
// to reject a public group's request carrying a private group's
// nameCiphertext/descriptionCiphertext fields (or vice versa): a
// well-formed wrappedBlob has both Nonce and Ciphertext non-empty, so
// either one being non-empty here means the client sent something for the
// wrong visibility, not that it left the field out.
func wrappedBlobEmpty(b wrappedBlob) bool {
	return b.Nonce == "" && b.Ciphertext == ""
}

// decodeGroupCiphertext decodes a private group's encrypted name or
// description field, wrapping decodeWrappedBlob's error with the field name
// the same way every other per-field validation in this package does.
func decodeGroupCiphertext(b wrappedBlob, field string) (models.WrappedBlob, error) {
	decoded, err := decodeWrappedBlob(b)
	if err != nil {
		return models.WrappedBlob{}, fieldError(field + ": " + err.Error())
	}
	if len(decoded.Ciphertext) > maxGroupCiphertextLen {
		return models.WrappedBlob{}, fieldError(field + ": ciphertext exceeds the maximum allowed length")
	}
	return decoded, nil
}

// wrappedKey is the wire shape of a hybrid X-Wing wrap (crypto.HybridWrapped,
// #403) -- the kemCiphertext field wrappedBlob does not carry, needed to ever
// unwrap it again. See models.WrappedKey's own doc comment.
type wrappedKey struct {
	KEMCiphertext string `json:"kemCiphertext"`
	Nonce         string `json:"nonce"`
	Ciphertext    string `json:"ciphertext"`
}

// decodeWrappedKey decodes a hybrid-wrapped field, the models.WrappedKey
// counterpart of decodeWrappedBlob. kemCiphertext must be exactly
// crypto.XWingCiphertextSize, so a wrap made the old X25519-only way (a
// 32-byte ephemeral key) is refused (#403): there is no X25519-only wrap
// format any more, on the wire or in the table.
func decodeWrappedKey(k wrappedKey) (models.WrappedKey, error) {
	kemCiphertext, err := decodeBase64Field(k.KEMCiphertext, crypto.XWingCiphertextSize, crypto.XWingCiphertextSize)
	if err != nil {
		return models.WrappedKey{}, fieldError("kemCiphertext: " + err.Error())
	}
	nonce, err := decodeBase64Field(k.Nonce, crypto.NonceSize, crypto.NonceSize)
	if err != nil {
		return models.WrappedKey{}, fieldError("nonce: " + err.Error())
	}
	ciphertext, err := decodeBase64Field(k.Ciphertext, wrappedGroupKeyCiphertextSize, wrappedGroupKeyCiphertextSize)
	if err != nil {
		return models.WrappedKey{}, fieldError("ciphertext: " + err.Error())
	}
	return models.WrappedKey{KEMCiphertext: kemCiphertext, Nonce: nonce, Ciphertext: ciphertext}, nil
}

// encodeWrappedBlob is decodeWrappedBlob's inverse -- issue #35 is the
// first endpoint that SENDS a WrappedBlob to the client rather than only
// ever receiving one, so this direction did not exist before it.
func encodeWrappedBlob(b models.WrappedBlob) wrappedBlob {
	return wrappedBlob{
		Nonce:      base64.StdEncoding.EncodeToString(b.Nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(b.Ciphertext),
	}
}

// encodeWrappedKey is decodeWrappedKey's inverse, for the same reason
// encodeWrappedBlob exists: issue #35 sends a member's own WrappedGroupKey
// back to them so their browser can unwrap it, the first outbound use of
// this shape.
func encodeWrappedKey(k models.WrappedKey) wrappedKey {
	return wrappedKey{
		KEMCiphertext: base64.StdEncoding.EncodeToString(k.KEMCiphertext),
		Nonce:         base64.StdEncoding.EncodeToString(k.Nonce),
		Ciphertext:    base64.StdEncoding.EncodeToString(k.Ciphertext),
	}
}

// groupListEntry is one group in GET /api/groups's response -- issue #35.
// Exactly one of the two field pairs is populated, matching Visibility, the
// same split createGroupRequest's own doc comment describes for the
// opposite (write) direction: NamePlaintext/DescriptionPlaintext for a
// public group, NameCiphertext/DescriptionCiphertext for a private one. The
// member's own WrappedGroupKey is served for both: a private group needs it
// to decrypt the name, and any group needs it for a key rotation's handoff
// row.
type groupListEntry struct {
	GroupID    string `json:"groupId"`
	Visibility string `json:"visibility"`
	Role       string `json:"role"`
	Generation int64  `json:"generation"`
	// NoRotation is true for a group with no re-key (Open or public): a
	// rotation of the caller's account keys owes a handoff row there whatever
	// their role, and finishes with a self-wrap.
	NoRotation bool `json:"noRotation"`
	// NameGeneration is the key generation the private name/description
	// ciphertexts are encrypted under. It is NOT the member's Generation:
	// rotation does not re-encrypt the name (docs/DESIGN.md), so once
	// rotation exists the two diverge, and the name's AAD must be built
	// from this value.
	NameGeneration int64 `json:"nameGeneration"`
	// GroupType is "dm" for a direct message (#73) and absent for an ordinary group. DMWith is the
	// OTHER person's user id; a DM has no name, so a client shows that person's username instead.
	GroupType string `json:"groupType,omitempty"`
	DMWith    string `json:"dmWith,omitempty"`

	NamePlaintext        string `json:"namePlaintext,omitempty"`
	DescriptionPlaintext string `json:"descriptionPlaintext,omitempty"`

	NameCiphertext        *wrappedBlob `json:"nameCiphertext,omitempty"`
	DescriptionCiphertext *wrappedBlob `json:"descriptionCiphertext,omitempty"`
	WrappedGroupKey       *wrappedKey  `json:"wrappedGroupKey,omitempty"`
}

// groupListItem is a groupListEntry as GET /api/groups returns it. Unread and UnreadMore are only
// there when the request asked for counts (?unread=1) and the count worked (#145): absent means
// "not counted", never zero, so a client cannot mistake it for a real zero. The group detail
// response embeds groupListEntry, not this, so it has no such fields.
type groupListItem struct {
	groupListEntry
	// Unread counts up to 99; UnreadMore means "at least this many".
	Unread     *int `json:"unread,omitempty"`
	UnreadMore bool `json:"unreadMore,omitempty"`
}

// listGroupsResponse is the wire shape of GET /api/groups. NextCursor is
// empty on the last page; pass it back as ?cursor= (#414).
type listGroupsResponse struct {
	Groups     []groupListItem `json:"groups"`
	NextCursor string          `json:"nextCursor,omitempty"`
}

// The group list is paged (#414): every entry carries the caller's hybrid
// wrap, and a private group's name and description ciphertexts can be 4 KB
// each, so an unpaged list passed Lambda's 6 MB response limit at a few
// thousand groups. A full page of the largest possible entries stays well
// under it (TestListGroupsPagesPastTheResponseLimit).
const (
	defaultGroupPageSize = 200
	maxGroupPageSize     = 200
)

// setDMFields marks a direct message and names the other person. The pair marker key on the
// group's META is "DMPAIR#<lo>#<hi>" and is never rewritten, so it names the other person even
// after they have left.
func setDMFields(entry *groupListEntry, g *models.Group, callerID string) {
	if g.GroupType != "dm" {
		return
	}
	entry.GroupType = "dm"
	parts := strings.Split(g.DMPairPK, "#")
	if len(parts) != 3 {
		return
	}
	for _, id := range parts[1:] {
		if id != callerID {
			entry.DMWith = id
		}
	}
}

// listGroups implements GET /api/groups -- issue #35. Authenticated by
// requireSession, same as createGroup.
//
// This is db.ListGroups' one GSI1 Query (the caller's own memberships) plus
// one META GetItem-equivalent per group (db.ListGroups' own BatchGetItem
// fan-out), exactly the read shape docs/DESIGN.md names as the product's
// hottest path: "Rendering a user's group list is... one GSI1 Query...
// plus one GetItem per group." This handler does no decryption of its
// own -- a private group's name and description are ciphertext under the
// group key, which only the caller's own browser can unwrap (its wrapping
// private key never leaves the crypto worker, per worker.ts's own doc
// comment), so this response hands back exactly the ciphertext and the
// caller's own WrappedGroupKey and nothing more.
//
// With ?unread=1 each entry also carries the caller's unread notification count for that group
// (#145): see unreadCounts for what it reads and what it costs. Only the web app shell asks (on page
// changes and after a mark-read), because the same call serves login, Invites and Rotate keys,
// which never show it. The count is decoration: if it
// fails the groups are returned without counts rather than failing the list.
//
// One page at a time (#414): ?limit= (1 to maxGroupPageSize) and ?cursor=,
// the nextCursor of the page before, as on GET /api/groups/{id}/members.
// Unread counts cover the groups on the page.
func (h *Handler) listGroups(w http.ResponseWriter, r *http.Request) {
	userID, ok := sessionUserID(r)
	if !ok {
		WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	limit := defaultGroupPageSize
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxGroupPageSize {
			WriteError(w, http.StatusBadRequest, "limit: must be between 1 and "+strconv.Itoa(maxGroupPageSize))
			return
		}
		limit = n
	}
	cursor := r.URL.Query().Get("cursor")
	if cursor != "" && !idgen.ValidUUID(cursor) {
		WriteError(w, http.StatusBadRequest, "cursor: malformed")
		return
	}

	memberships, groups, next, err := h.db.ListGroups(r.Context(), userID, cursor, limit)
	if err != nil {
		WriteInternalError(w, r, err, "could not list groups")
		return
	}

	// db.ListGroups already drops a membership whose META vanished (a state
	// this schema does not otherwise produce -- see that function's own doc
	// comment) rather than erroring the whole call, so memberships and
	// groups are the same length here, in matching order, safe to zip by
	// index rather than re-joining by id a second time.
	memberOf := make(map[string]bool, len(memberships))
	for _, m := range memberships {
		memberOf[strings.TrimPrefix(m.PK, "GROUP#")] = true
	}
	var unread map[string]int
	var unreadMore map[string]bool
	if r.URL.Query().Get("unread") == "1" {
		var cerr error
		ctx, cancel := context.WithTimeout(r.Context(), unreadCountTimeout)
		unread, unreadMore, cerr = h.unreadCounts(r.WithContext(ctx), userID, memberOf)
		cancel()
		if cerr != nil {
			log.Printf("%s %s: counting unread notifications: %v", r.Method, r.URL.Path, cerr)
			unread, unreadMore = nil, nil
		}
	}
	entries := make([]groupListItem, 0, len(memberships))
	for i, m := range memberships {
		g := groups[i]
		entry := groupListEntry{
			GroupID:        strings.TrimPrefix(m.PK, "GROUP#"),
			Visibility:     g.Visibility,
			Role:           m.Role,
			Generation:     m.Generation,
			NoRotation:     g.HasNoRotation(),
			NameGeneration: g.NameGeneration,
		}
		setDMFields(&entry, &g, userID)
		if g.Visibility == models.VisibilityPublic {
			entry.NamePlaintext = g.NamePlaintext
			entry.DescriptionPlaintext = g.DescriptionPlaintext
		} else {
			if g.NameCiphertext != nil {
				nc := encodeWrappedBlob(*g.NameCiphertext)
				entry.NameCiphertext = &nc
			}
			if g.DescriptionCiphertext != nil {
				dc := encodeWrappedBlob(*g.DescriptionCiphertext)
				entry.DescriptionCiphertext = &dc
			}
		}
		// The caller's own wrap, public groups included: rotating keys needs it
		// for every group they administer (docs/DESIGN.md, "The self re-key must
		// survive a closed tab"), and it is their own ciphertext.
		wk := encodeWrappedKey(m.WrappedGroupKey)
		entry.WrappedGroupKey = &wk
		item := groupListItem{groupListEntry: entry}
		if unread != nil {
			n := unread[entry.GroupID]
			item.Unread = &n
			item.UnreadMore = unreadMore[entry.GroupID]
		}
		entries = append(entries, item)
	}

	WriteJSON(w, http.StatusOK, listGroupsResponse{Groups: entries, NextCursor: next})
}

// maxExpirationDays bounds a group's expiration policy from above --
// generous relative to any real retention policy (about 10 years), but
// enough to matter once posts start computing a TTL as
// days * 86400 seconds from now (PR #142 review): a huge, effectively
// unbounded int64 here would risk overflowing that arithmetic once #34's
// sibling issues actually consume ExpirationDays this way.
const maxExpirationDays = config.MaxExpirationDays

// errExpirationOffNotAllowed and errExpirationDaysInvalid are
// validateExpirationDays' failure modes.
var (
	errExpirationOffNotAllowed = fieldError("expirationDays: this deployment does not allow groups to disable expiration (expirationDays must be positive)")
	errExpirationDaysInvalid   = fieldError("expirationDays: must be zero (never expire) or a positive number of days, up to 3650")
)

// validateExpirationDays checks a group's requested expiration policy.
// Zero means "never expire" (models.Group.ExpirationDays' own doc comment)
// and is only accepted when allowOff (config.Config.AllowGroupExpirationOff)
// permits it -- a deployment may forbid disabling the one forward-secrecy
// mechanism that works at any group size, per docs/DESIGN.md, "Message
// expiration." A negative value is never valid; there is no meaning for it.
func validateExpirationDays(days int64, allowOff bool) (int64, error) {
	if days < 0 || days > maxExpirationDays {
		return 0, errExpirationDaysInvalid
	}
	if days == 0 {
		if !allowOff {
			return 0, errExpirationOffNotAllowed
		}
		return 0, nil
	}
	return days, nil
}

// groupDetailResponse is the wire shape of GET /api/groups/{groupId} -- issue
// #36. It is a groupListEntry plus the settings a detail screen shows:
// revocation mode (always displayed, never editable), the expiration policy,
// and the Version and NameGeneration a later PUT must echo back. Role is
// empty for a non-member viewing a public group, who also gets no
// WrappedGroupKey.
type groupDetailResponse struct {
	groupListEntry
	RevocationMode string `json:"revocationMode"`
	ExpirationDays int64  `json:"expirationDays"`
	Version        int64  `json:"version"`
	// MemberCap is the most members this group may have: the deployment's
	// Rotating cap, or 0 (no cap) for an Open group (#60).
	MemberCap int `json:"memberCap"`
	// MyGrantSortKey is the caller's OWN current grant address -- what a role
	// change must sign as grantorGrantRef (changeRoleRequest). Members only;
	// empty when the server has no grant on record for the caller.
	MyGrantSortKey string `json:"myGrantSortKey,omitempty"`
	// Rotation is the group's in-progress key rotation, members only; absent
	// when none is running. While present, new posts still use generation
	// Rotation.Generation-1.
	Rotation *rotationState `json:"rotation,omitempty"`
}

// rotationState is the wire shape of the ROTATION marker.
type rotationState struct {
	Generation int64  `json:"generation"`
	StartedAt  string `json:"startedAt"`
	StartedBy  string `json:"startedBy"`
	// RemovedUserID and StartSignature (base64) are the signed record of whose
	// removal began the rotation (#178); absent on a marker from before it.
	RemovedUserID  string `json:"removedUserId,omitempty"`
	StartSignature string `json:"startSignature,omitempty"`
	// RekeyedUserID and RekeyReason say the rotation removed no one and
	// re-keyed one member's entry (#62); StartSignature is then over the
	// re-key payload.
	RekeyedUserID string `json:"rekeyedUserId,omitempty"`
	RekeyReason   string `json:"rekeyReason,omitempty"`
}

// currentGrantRef is a member's own current grant address: the one recorded
// on their membership, or for a creator on a group made before that field
// existed, the group's root grant. Shared by getGroup and changeMemberRole so
// the value the client is told to sign is the value the server will demand.
func currentGrantRef(m *models.Membership, g *models.Group, userID string) (ref string, stored bool) {
	if m.GrantSortKey != "" {
		return m.GrantSortKey, true
	}
	if g.CreatorUserID == userID {
		return g.RootGrantSortKey, false
	}
	return "", false
}

// groupNotFound is the one response for "no such group" and "a private group
// you are not in" alike: docs/DESIGN.md wants a private group invisible to
// non-members, which a distinct 403 would betray.
func groupNotFound(w http.ResponseWriter) {
	WriteError(w, http.StatusNotFound, "group not found")
}

// getGroup implements GET /api/groups/{groupId} -- issue #36. Members of any
// group see it; anyone signed in sees a public group; a private group is 404
// to non-members. The response carries no CreatedAt (issue #147) and no
// roster (issue #37 is members-only, always).
func (h *Handler) getGroup(w http.ResponseWriter, r *http.Request) {
	userID, ok := sessionUserID(r)
	if !ok {
		WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	groupID := r.PathValue("groupId")
	if !idgen.ValidUUID(groupID) {
		groupNotFound(w)
		return
	}

	// Both reads happen before either 404 branch: a nonexistent group and a
	// private group the caller is not in must cost the same two round trips,
	// or latency alone would reveal which group ids exist.
	g, err := h.db.GetGroup(r.Context(), groupID)
	if err != nil {
		WriteInternalError(w, r, err, "could not load group")
		return
	}
	m, err := h.db.GetMembership(r.Context(), groupID, userID)
	if err != nil {
		WriteInternalError(w, r, err, "could not load group")
		return
	}
	if g == nil || (m == nil && g.Visibility != models.VisibilityPublic) {
		groupNotFound(w)
		return
	}

	entry := groupListEntry{
		GroupID:        groupID,
		Visibility:     g.Visibility,
		NameGeneration: g.NameGeneration,
	}
	setDMFields(&entry, g, userID)
	if m != nil {
		entry.Role = m.Role
		entry.Generation = m.Generation
	}
	if g.Visibility == models.VisibilityPublic {
		entry.NamePlaintext = g.NamePlaintext
		entry.DescriptionPlaintext = g.DescriptionPlaintext
	} else {
		if g.NameCiphertext != nil {
			nc := encodeWrappedBlob(*g.NameCiphertext)
			entry.NameCiphertext = &nc
		}
		if g.DescriptionCiphertext != nil {
			dc := encodeWrappedBlob(*g.DescriptionCiphertext)
			entry.DescriptionCiphertext = &dc
		}
	}
	// A member's own wrap, public groups included; a visitor to a public group
	// has none.
	if m != nil {
		wk := encodeWrappedKey(m.WrappedGroupKey)
		entry.WrappedGroupKey = &wk
	}

	entry.NoRotation = g.HasNoRotation()
	resp := groupDetailResponse{
		groupListEntry: entry,
		RevocationMode: g.RevocationMode,
		ExpirationDays: g.ExpirationDays,
		Version:        g.Version,
		MemberCap:      h.memberCap(g),
	}
	if m != nil {
		resp.MyGrantSortKey, _ = currentGrantRef(m, g, userID)
		rot, err := h.db.GetRotation(r.Context(), groupID)
		if err != nil {
			WriteInternalError(w, r, err, "could not load group")
			return
		}
		if rot != nil {
			resp.Rotation = &rotationState{
				Generation:    rot.Generation,
				StartedAt:     rot.StartedAt,
				StartedBy:     rot.StartedBy,
				RemovedUserID: rot.RemovedUserID,
				RekeyedUserID: rot.RekeyedUserID,
				RekeyReason:   rot.RekeyReason,
			}
			if len(rot.StartSignature) > 0 {
				resp.Rotation.StartSignature = base64.StdEncoding.EncodeToString(rot.StartSignature)
			}
		}
	}
	WriteJSON(w, http.StatusOK, resp)
}

const maxUpdateGroupBodyBytes = 16 * 1024

// updateGroupRequest is the wire shape of PUT /api/groups/{groupId}: a full
// replacement of name, description and expiration policy, so there is no
// partial-update ambiguity. Revocation mode and visibility are absent on
// purpose. Version must be the value GET returned; a stale one is a 409.
// The same one-pair-per-visibility rule as createGroupRequest applies, and a
// private group's NameGeneration is the generation the ciphertexts were
// encrypted under (crypto.GroupNameAAD).
type updateGroupRequest struct {
	Version int64 `json:"version"`

	NamePlaintext         string      `json:"namePlaintext,omitempty"`
	DescriptionPlaintext  string      `json:"descriptionPlaintext,omitempty"`
	NameCiphertext        wrappedBlob `json:"nameCiphertext,omitempty"`
	DescriptionCiphertext wrappedBlob `json:"descriptionCiphertext,omitempty"`
	NameGeneration        int64       `json:"nameGeneration"`

	ExpirationDays int64 `json:"expirationDays"`
}

// updateGroup implements PUT /api/groups/{groupId} -- issue #36. Admin only,
// judged from the caller's own MEMBER# row (signed role grants are #37's
// concern); db.UpdateGroupSettings re-checks Admin inside its transaction so
// a concurrent demotion cannot slip through the gap.
func (h *Handler) updateGroup(w http.ResponseWriter, r *http.Request) {
	userID, ok := sessionUserID(r)
	if !ok {
		WriteError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	groupID := r.PathValue("groupId")
	if !idgen.ValidUUID(groupID) {
		groupNotFound(w)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxUpdateGroupBodyBytes)
	var req updateGroupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		WriteError(w, http.StatusBadRequest, "malformed request body")
		return
	}

	// Both reads before either 404 branch -- see getGroup.
	g, err := h.db.GetGroup(r.Context(), groupID)
	if err != nil {
		WriteInternalError(w, r, err, "could not update group")
		return
	}
	m, err := h.db.GetMembership(r.Context(), groupID, userID)
	if err != nil {
		WriteInternalError(w, r, err, "could not update group")
		return
	}
	if g == nil || (m == nil && g.Visibility != models.VisibilityPublic) {
		groupNotFound(w)
		return
	}
	if m == nil || m.Role != models.RoleAdmin {
		WriteError(w, http.StatusForbidden, "only a group admin can edit group settings")
		return
	}
	if g.GroupType == "dm" {
		WriteError(w, http.StatusBadRequest, "a direct message has no editable settings")
		return
	}

	if req.Version < 0 {
		WriteError(w, http.StatusBadRequest, "version: must not be negative")
		return
	}
	expirationDays, err := validateExpirationDays(req.ExpirationDays, h.cfg.AllowGroupExpirationOff)
	if err != nil {
		WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	in := db.UpdateGroupSettingsInput{
		GroupID:         groupID,
		AdminUserID:     userID,
		Visibility:      g.Visibility,
		ExpectedVersion: req.Version,
		ExpirationDays:  expirationDays,
	}
	if g.Visibility == models.VisibilityPublic {
		if !wrappedBlobEmpty(req.NameCiphertext) || !wrappedBlobEmpty(req.DescriptionCiphertext) || req.NameGeneration != 0 {
			WriteError(w, http.StatusBadRequest, "nameCiphertext/descriptionCiphertext/nameGeneration: must not be set for a public group")
			return
		}
		in.NamePlaintext, err = validateGroupText(req.NamePlaintext, maxGroupNameLen, "namePlaintext", false)
		if err != nil {
			WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		in.DescriptionPlaintext, err = validateGroupText(req.DescriptionPlaintext, maxGroupDescriptionLen, "descriptionPlaintext", true)
		if err != nil {
			WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		if req.NamePlaintext != "" || req.DescriptionPlaintext != "" {
			WriteError(w, http.StatusBadRequest, "namePlaintext/descriptionPlaintext: must not be set for a private group")
			return
		}
		// The admin can only have encrypted under a generation they hold,
		// and their membership records the newest one. The stored
		// generation must never move backward.
		if req.NameGeneration != m.Generation || req.NameGeneration < g.NameGeneration {
			WriteError(w, http.StatusBadRequest, "nameGeneration: must be the caller's current key generation")
			return
		}
		nc, err := decodeGroupCiphertext(req.NameCiphertext, "nameCiphertext")
		if err != nil {
			WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		dc, err := decodeGroupCiphertext(req.DescriptionCiphertext, "descriptionCiphertext")
		if err != nil {
			WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		in.NameCiphertext, in.DescriptionCiphertext, in.NameGeneration = &nc, &dc, req.NameGeneration
	}

	if err := h.db.UpdateGroupSettings(r.Context(), in); err != nil {
		switch {
		case errors.Is(err, db.ErrGroupVersionConflict):
			WriteErrorWithCode(w, http.StatusConflict, "the group changed since you loaded it; reload and retry", "version_conflict")
		case errors.Is(err, db.ErrNotGroupAdmin):
			WriteError(w, http.StatusForbidden, "only a group admin can edit group settings")
		case errors.Is(err, db.ErrRotationInProgress):
			WriteErrorWithCode(w, http.StatusConflict, "a key rotation is in progress; edit the group once it finishes", "rotation_in_progress")
		default:
			WriteInternalError(w, r, err, "could not update group")
		}
		return
	}
	WriteJSON(w, http.StatusOK, map[string]int64{"version": req.Version + 1})
}
