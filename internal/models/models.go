// Package models defines the record types stored in the single DynamoDB table.
//
// The table is single-table design: every record carries PK/SK plus a Type
// discriminator, with GSI1 supporting the secondary access patterns. Concrete
// types land alongside the features that need them (M3 onward); this package
// currently defines only the shape every record shares.
package models

import "strings"

// Record is the field set common to every item in the table. Concrete record
// types embed it.
type Record struct {
	PK   string `dynamodbav:"PK"`
	SK   string `dynamodbav:"SK"`
	Type string `dynamodbav:"Type"`

	// GSI1PK and GSI1SK are set only on records participating in GSI1.
	GSI1PK string `dynamodbav:"GSI1PK,omitempty"`
	GSI1SK string `dynamodbav:"GSI1SK,omitempty"`

	// CreatedAt is an RFC 3339 timestamp.
	CreatedAt string `dynamodbav:"CreatedAt,omitempty"`
}

// User is the USER#<uuid> / PROFILE item — see docs/DESIGN.md, "The user item
// is mixed, not wholly encrypted."
//
// It is a mixed item, not wholly encrypted: Username and the public keys are
// plaintext the system reads directly (login lookup, signature verification,
// the GET /api/users/:id projection). The Argon2id salt and parameters travel
// with the item rather than a client constant, per DESIGN.md's "storing them
// is the part that cannot be added later" — a client deriving from its own
// compiled-in numbers could never have them changed without locking out every
// existing user. WrappedPrivateKeys and PreferencesBlob are opaque ciphertext
// the server never decrypts.
type User struct {
	Record

	// Username is stored as typed and displayed as typed. Uniqueness is
	// case-insensitive and enforced by the USERNAME#<lower> claim item, not
	// by this field.
	Username string `dynamodbav:"Username"`

	// SigningPublicKey is the user's current composite signing public key, raw bytes.
	SigningPublicKey []byte `dynamodbav:"SigningPublicKey"`
	// WrappingPublicKey is the user's current X-Wing public key, raw bytes.
	WrappingPublicKey []byte `dynamodbav:"WrappingPublicKey"`

	// SupersededSigningKeys holds prior composite signing public keys with the interval
	// each was current for, so a signature written before a rotation can
	// still be verified. Empty until #62 (key rotation) exists.
	SupersededSigningKeys []SupersededKey `dynamodbav:"SupersededSigningKeys,omitempty"`

	// Salt is the Argon2id salt used to derive the password key that wraps
	// PrivateKeys. Client-generated, opaque to the server.
	Salt []byte `dynamodbav:"Salt"`
	// Argon2Params are the Argon2id parameters Salt was used with -- read by
	// the client on login rather than assumed, so a future increase in cost
	// only applies going forward. See docs/DESIGN.md, "The Argon2id
	// parameters are m=64 MiB, t=3, p=1."
	Argon2Params Argon2Params `dynamodbav:"Argon2Params"`
	// WrappedPrivateKeys is the AES-256-GCM-wrapped composite signing + X-Wing private
	// keys, opaque ciphertext the server stores and serves but never opens.
	WrappedPrivateKeys WrappedBlob `dynamodbav:"WrappedPrivateKeys"`

	// PreferencesBlob is the encrypted theme/font preferences, sealed under a
	// key derived from the user's X-Wing seed rather than the
	// password -- see docs/DESIGN.md, so preferences survive a password
	// change or recovery. Absent at signup; a fresh account has no
	// preferences to encrypt yet.
	PreferencesBlob *WrappedBlob `dynamodbav:"PreferencesBlob,omitempty"`

	// Bio is the user's self-description (#75): plaintext, readable by every
	// signed-in user through the users projection, capped by the handler.
	// Absent until the user writes one; removed with the account.
	Bio string `dynamodbav:"Bio,omitempty"`
	// CreatedDay is the UTC day the account was registered ("2006-01-02"),
	// served as "member since" (#75). Day resolution on purpose: CreatedAt is
	// left unset on real users because a full-resolution time is a timing leak
	// (#147). Absent on accounts registered before #75.
	CreatedDay string `dynamodbav:"CreatedDay,omitempty"`

	// CredentialVersion is bumped by every credential re-wrap (password
	// change or recovery reset) and gates that rewrite's transaction
	// condition -- see docs/DESIGN.md, "the fourth [contested write] is the
	// credential re-wrap." Registration sets it to 1.
	CredentialVersion int64 `dynamodbav:"CredentialVersion"`

	// FailedVerifyCount counts failed composite signature verifications at
	// login step 4 -- NOT wrong passwords, which fail inside the browser at
	// step 3 and never reach the server. See docs/DESIGN.md, "This means the
	// server cannot count wrong passwords." Incremented on a failed step 4,
	// cleared on a successful one. A failed conditional delete on the
	// CHALLENGE item (replay, an expired or already-spent nonce) is explicitly
	// NOT a signature failure and must not touch this field -- see issue
	// #27's round-24 review comment.
	FailedVerifyCount int64 `dynamodbav:"FailedVerifyCount,omitempty"`
	// LockUntil is an RFC 3339 timestamp compared on read, not a TTL --
	// PROFILE never expires and must outlive the lock. Empty/absent means
	// not locked. Set after the 5th failure within the counting window: see
	// docs/DESIGN.md, "five-attempts-in-five-minutes."
	LockUntil string `dynamodbav:"LockUntil,omitempty"`

	// DeletedAt is an RFC 3339 timestamp, set once by account deletion (#77).
	// A deleted account's PROFILE is a tombstone, never removed: user uuids
	// are never reused (see docs/DESIGN.md, the AAD table), and the public
	// keys stay so grants and signatures the user made can still be verified.
	// Username, salt, wrapped private keys, preferences, lock state and
	// LastLoginDay are removed; the USERNAME claim and RECOVERY item are deleted.
	DeletedAt string `dynamodbav:"DeletedAt,omitempty"`
	// LastLoginDay is the UTC day ("2006-01-02") of the last successful login
	// (#161). Day resolution on purpose, and written at most once a day, so
	// login is the only place that touches it. Empty on a row from before it
	// existed. It is a server attestation: only the server's claim check reads it.
	// Account deletion removes it with the rest of what a tombstone does not need.
	LastLoginDay string `dynamodbav:"LastLoginDay,omitempty"`
	// SessionGeneration is the counter session tokens carry (#224). Logout
	// increments it, which makes every token issued at a lower value invalid.
	// Absent (0) on a row from before it existed.
	SessionGeneration int64 `dynamodbav:"SessionGeneration,omitempty"`
	// KeyEpoch counts this user's key rotations (#62): 0 for an account that
	// has never rotated, and an absent attribute reads as 0. It is plaintext
	// and served, and it orders key states so a client that has seen epoch 2
	// can recognise a server now serving epoch 1 (a pin's rollback verdict).
	KeyEpoch uint64 `dynamodbav:"KeyEpoch,omitempty"`
	// TestAccount marks an account registered for automated testing: its
	// username starts with TestUsernamePrefix and the register request sent
	// TestAccountHeader. The scheduled purge only touches accounts that carry
	// both this flag and the prefix. Set once at registration, never changed.
	TestAccount bool `dynamodbav:"TestAccount,omitempty"`
}

// TestUsernamePrefix is reserved for automated-test accounts. Registration
// refuses it unless the request opts in with TestAccountHeader, and refuses
// that header on any other name, so the prefix and models.User.TestAccount
// always agree. Usernames are case-insensitive, so compare lowercased.
const TestUsernamePrefix = "zz-delete-test-"

// TestAccountGSI1PK is the GSI1 partition every test account's PROFILE is
// indexed under (GSI1SK is "<CreatedAt>#<uuid>"), which is how the purge finds
// them with a Query rather than a Scan.
const TestAccountGSI1PK = "TESTACCOUNT"

// TestAccountHeader is the request header that opts a registration in to being
// a test account. It is not a secret: it only keeps real users from landing in
// the purge by accident. Test accounts get no special treatment anywhere else.
const TestAccountHeader = "X-Test-Account"

// HasTestUsernamePrefix reports whether username falls in the reserved
// test-account namespace.
func HasTestUsernamePrefix(username string) bool {
	return strings.HasPrefix(strings.ToLower(username), TestUsernamePrefix)
}

// SupersededKey is a prior composite signing public key and the interval it was
// current for, retained so a signature written before a rotation can still
// be verified against the key that was live when it was made.
type SupersededKey struct {
	PublicKey []byte `dynamodbav:"PublicKey"`
	// From and Until are RFC 3339 timestamps. Until is empty for the key that
	// was current when superseded (i.e. up to the moment of rotation).
	From  string `dynamodbav:"From"`
	Until string `dynamodbav:"Until"`
}

// Argon2Params are the Argon2id tuning parameters a wrapped blob was derived
// under. See docs/DESIGN.md, "The Argon2id parameters are m=64 MiB, t=3,
// p=1, and they are stored on the item rather than compiled into the
// client."
type Argon2Params struct {
	MemoryKiB   int64 `dynamodbav:"MemoryKiB"`
	Iterations  int64 `dynamodbav:"Iterations"`
	Parallelism int64 `dynamodbav:"Parallelism"`
}

// WrappedBlob is an opaque AES-256-GCM-wrapped payload: a nonce and the
// ciphertext (tag appended, per crypto.Encrypt's convention). The server
// stores and serves it but has no way to open it -- it holds no key that
// could. Used where the wrapping key is derived directly (Argon2id from a
// password or recovery code) rather than via a KEM -- see
// WrappedKey's own doc comment for why a hybrid wrap needs a third field
// this type does not have.
type WrappedBlob struct {
	Nonce      []byte `dynamodbav:"Nonce"`
	Ciphertext []byte `dynamodbav:"Ciphertext"`
}

// WrappedKey is an opaque hybrid X-Wing wrap -- crypto.HybridWrap's output
// (crypto.HybridWrapped), stored exactly as produced: the X-Wing KEM
// ciphertext (ML-KEM-768 + X25519, crypto.XWingCiphertextSize bytes)
// alongside the AES-256-GCM nonce and ciphertext. Distinct from WrappedBlob
// because unwrapping needs the KEM ciphertext from THIS SPECIFIC wrap to
// decapsulate the shared secret. WrappedBlob's two fields are correct for
// WrappedPrivateKeys and RecoveryWrappedPrivateKeys, where the wrapping key
// comes directly from Argon2id and no KEM is involved -- conflating the two
// here would silently drop the one field an unwrap cannot function without.
// Used for Membership.WrappedGroupKey and every other wrap to a user's
// X-Wing key. There is no X25519-only wrap format (#403).
type WrappedKey struct {
	KEMCiphertext []byte `dynamodbav:"KEMCiphertext"`
	Nonce         []byte `dynamodbav:"Nonce"`
	Ciphertext    []byte `dynamodbav:"Ciphertext"`
}

// Recovery is the USER#<uuid> / RECOVERY item -- a second copy of the
// private keys, wrapped under a key derived from a recovery code the client
// generates, independent of the password. See docs/DESIGN.md, "The
// recovery copy is a separate item, not an attribute of the profile."
//
// Salt and Argon2Params are this item's own, unrelated to User's -- the
// recovery derivation has no dependence on the password, which is the whole
// point of the item.
type Recovery struct {
	Record

	Salt               []byte       `dynamodbav:"Salt"`
	Argon2Params       Argon2Params `dynamodbav:"Argon2Params"`
	WrappedPrivateKeys WrappedBlob  `dynamodbav:"WrappedPrivateKeys"`

	// VerifierSalt, VerifierArgon2Params and Verifier gate this item's own
	// release: an Argon2id hash of the recovery code, computed client-side
	// under its own salt and parameters -- separate from Salt/Argon2Params
	// above, which wrap the private keys, so that holding the verifier does
	// not yield the wrapping key. See docs/DESIGN.md, "The server holds a
	// verifier... derived separately from the wrapping key so that holding
	// the verifier does not yield the wrapper," and issue #31's round-28
	// review comment.
	//
	// The server never computes a verifier, only checks one
	// (crypto.CheckRecoveryVerifier) against a plaintext code presented at
	// recovery time -- consistent with every other credential field on this
	// item, and with docs/DESIGN.md's "server never sees a password... or
	// any plaintext," which the recovery code is equivalent to (see
	// THREAT_MODEL.md, "the recovery code," "equivalent to the password").
	// Set at registration and replaced, alongside a freshly issued code, by
	// every credential re-wrap.
	VerifierSalt         []byte       `dynamodbav:"VerifierSalt"`
	VerifierArgon2Params Argon2Params `dynamodbav:"VerifierArgon2Params"`
	Verifier             []byte       `dynamodbav:"Verifier"`

	// CredentialVersion mirrors User.CredentialVersion -- both items rewrite
	// together on every credential change, under the same transaction
	// condition. Registration sets it to 1.
	CredentialVersion int64 `dynamodbav:"CredentialVersion"`

	// LastRewrapToken is the client-generated IdempotencyToken the most
	// recent db.RewrapCredentials call carried, or empty if that call didn't
	// set one or none has landed since registration. Opaque to this package
	// beyond that.
	//
	// Exists so recoveryCodeReset (internal/handlers/recovery.go) can
	// recognize its own lost-response retry: resolveRecovery re-checks the
	// presented code against THIS item's own Verifier on every call, so once
	// a reset has landed, a retry presenting the same (now stale) code fails
	// resolveRecovery's check before ever reaching RewrapCredentials -- there
	// is no separate "stale version, but let me check if it's my own write"
	// step to catch it the way issue #124's fix catches Register's retry.
	// The token is the fallback: when resolveRecovery's code check fails,
	// recoveryCodeReset additionally checks whether this field matches a
	// token the retry presents, at the CredentialVersion the client's
	// original request itself would have produced -- see db.IsOwnRewrap's
	// own doc comment for the full check. Issue #130.
	LastRewrapToken []byte `dynamodbav:"LastRewrapToken,omitempty"`

	// FailedVerifyCount and LockUntil are this item's own lockout pair,
	// deliberately separate from User's fields of the same name -- see
	// resolveRecovery's doc comment (internal/handlers/recovery.go) for why
	// a wrong recovery code must never touch the login lockout: reusing that
	// counter would let a recovery-guessing attacker lock a user out of
	// logging in, and would corrupt a counter DESIGN.md scopes to step-4
	// signature failures specifically. Same shape and semantics as User's
	// pair (rolling window via LockUntil-as-window-marker, RFC 3339 compared
	// on read, not a TTL) but counts failed verifier checks in
	// resolveRecovery instead. Issue #136.
	FailedVerifyCount int64  `dynamodbav:"FailedVerifyCount,omitempty"`
	LockUntil         string `dynamodbav:"LockUntil,omitempty"`
}

// Challenge is the USER#<uuid> / CHALLENGE and CHALLENGE#2 items -- one of two
// slots per user, never keyed by nonce. See docs/DESIGN.md, "The challenge is a
// bounded pair of slots per user," and issue #27's round-22 comment: keying by
// nonce would let an unauthenticated caller inflate a chosen user's partition
// without bound, since only a TTL (eventual, not immediate) would ever remove
// the items. A slot is rewritten only after its nonce has expired (#390).
//
// Holds nothing but the nonce -- see docs/DESIGN.md, "The challenge item
// holds a random number and nothing else: no key material, nothing derived
// from the password." TTL is the table's actual DynamoDB TTL attribute
// (terraform/dynamodb.tf: attribute_name = "TTL") -- a short-lived item is
// exactly what TTL is for here, unlike User.LockUntil, which must outlive
// its own item and so is a plain compared-on-read timestamp instead.
type Challenge struct {
	Record

	Nonce []byte `dynamodbav:"Nonce"`
	TTL   int64  `dynamodbav:"TTL"`
}

// UsernameClaim is the USERNAME#<lower> / CLAIM item that makes a username
// unique case-insensitively and resolves a login's username to a uuid. See
// docs/DESIGN.md, "The claim is only a claim because the write is
// conditional on attribute_not_exists(PK)."
type UsernameClaim struct {
	Record

	// UserID is the uuid this username resolves to -- what makes the claim a
	// lookup and not merely a lock.
	UserID string `dynamodbav:"UserID"`
}

// Revocation mode values. See Group.RevocationMode and docs/DESIGN.md,
// "Revocation mode."
const (
	RevocationRotating = "rotating"
	RevocationOpen     = "open"
)

// Group visibility values. See Group.Visibility and docs/DESIGN.md,
// "Visibility -- private and public groups."
const (
	VisibilityPrivate = "private"
	VisibilityPublic  = "public"
)

// Group is the GROUP#<gid> / META item -- see docs/DESIGN.md, "Data model"
// and "Roles and the chain of trust." TTL never: a group's own record does
// not expire, only the posts inside it do, per group policy.
//
// Name and Description are plaintext for a public group and opaque
// ciphertext (AES-256-GCM under the group key) for a private one -- this
// package stores whichever the client sent and does not interpret either,
// since only a member holding the group key can tell the difference. The
// wire and db layers are what choose which of NamePlaintext/NameCiphertext
// is populated, matching Visibility.
type Group struct {
	Record

	// CreatorUserID and CreatorSigningPublicKey anchor the chain of trust:
	// a grant-chain walk terminates by checking that the root GRANT# is
	// self-signed by this key, belonging to this uuid. Both are stored
	// rather than inferred from "no predecessor" -- see DESIGN.md's own
	// reasoning for why an inferred root is forgeable by the server. The key
	// is the one that was current AT CREATION, which may since have been
	// superseded by a rotation; verifying an old root grant's signature
	// means checking it against this key, not the creator's current one.
	CreatorUserID           string `dynamodbav:"CreatorUserID"`
	CreatorSigningPublicKey []byte `dynamodbav:"CreatorSigningPublicKey"`

	// JoinSeq counts the joins made to a Rotating group while a member cap
	// applies (#60). CompleteInvite reads it, counts the members, and writes
	// its own join conditioned on JoinSeq being unchanged, so two joins that
	// both saw room for one more cannot both succeed. Absent means 0.
	JoinSeq int64 `dynamodbav:"JoinSeq,omitempty"`
	// TrustAnchorSignature is the creator's composite signature (under
	// crypto.ContextTrustAnchor) over CreatorUserID + CreatorSigningPublicKey
	// + the group id -- see DESIGN.md, "The anchor is signed by the creator
	// at group creation." Without this, an unsigned anchor field would only
	// move the operator's freedom to fabricate a chain root from
	// verification time to a rewritten attribute; a client must check this
	// signature before trusting CreatorUserID/CreatorSigningPublicKey at all.
	TrustAnchorSignature []byte `dynamodbav:"TrustAnchorSignature"`

	// RootGrantSortKey is the address of this group's root GRANT# item
	// ("GRANT#<uuid>#<YYYY-MM-DD>#<rand>") -- stored on META (PR #142 round
	// 2 review) so a lost-response retry of group creation can echo back
	// the actually-written root grant's address instead of the retry
	// request's own freshly re-signed one, which points at a row that was
	// never written (the client re-signs a fresh grantSortKey on every
	// attempt, including a resumed one -- see db.isOwnGroupCreation's own
	// doc comment). Unlike GenerationKeyWrapped (removed from this struct
	// in the same review round for going stale at rotation), this value
	// never changes after creation: the root grant is permanent and
	// append-only, so a copy here carries none of that staleness risk.
	RootGrantSortKey string `dynamodbav:"RootGrantSortKey"`

	// Visibility is VisibilityPrivate or VisibilityPublic, chosen at
	// creation and not changeable afterward -- switching a group's
	// visibility would mean re-encrypting or newly encrypting its name and
	// description, and DESIGN.md does not describe that migration.
	Visibility string `dynamodbav:"Visibility"`

	// NamePlaintext and DescriptionPlaintext hold a PUBLIC group's name and
	// description as typed. Empty (and absent from GSI1) for a private
	// group -- see DESIGN.md, "Private groups write no entry at all."
	NamePlaintext        string `dynamodbav:"NamePlaintext,omitempty"`
	DescriptionPlaintext string `dynamodbav:"DescriptionPlaintext,omitempty"`

	// NameCiphertext and DescriptionCiphertext hold a PRIVATE group's name
	// and description, AES-256-GCM under the group key at NameGeneration
	// (0 at creation) -- see the AAD table in DESIGN.md, "Group
	// name/description" (AAD: group id + field + generation number). Absent
	// for a public group.
	NameCiphertext        *WrappedBlob `dynamodbav:"NameCiphertext,omitempty"`
	DescriptionCiphertext *WrappedBlob `dynamodbav:"DescriptionCiphertext,omitempty"`

	// RevocationMode is RevocationRotating or RevocationOpen, chosen at
	// creation. May later convert Rotating -> Open (not built by this
	// issue) but never the reverse -- see DESIGN.md, "Revocation mode."
	RevocationMode string `dynamodbav:"RevocationMode"`

	// ExpirationDays is the group's message-expiration policy in days, or 0
	// to mean "never expire" -- only valid when this deployment's
	// config.AllowGroupExpirationOff permits it. See DESIGN.md, "Message
	// expiration," and config.Config.AllowGroupExpirationOff.
	ExpirationDays int64 `dynamodbav:"ExpirationDays"`

	// NameGeneration is the key generation NameCiphertext and
	// DescriptionCiphertext are encrypted under (DESIGN.md: "META records
	// the generation it was encrypted under"). Zero at creation, which is
	// also what an absent attribute reads as, so groups created before this
	// field existed need no migration. Always zero for a public group.
	NameGeneration int64 `dynamodbav:"NameGeneration"`

	// Version counts successful settings edits (PUT /api/groups/{id}), for
	// optimistic concurrency between admins. Absent reads as zero.
	Version int64 `dynamodbav:"Version"`

	// Type is "dm" for a direct-message group, absent/empty for an ordinary
	// group -- see DESIGN.md, "Direct messages": "type is a plaintext
	// attribute on the group's META item, not a separate row." Not settable
	// through this issue's create-group endpoint (#73 builds DMs); the field
	// exists on the model now because it lives on this same item, not
	// because #34 populates it.
	//
	// Named GroupType, not Type, despite the dynamodbav tag matching either
	// way -- Group embeds Record, which already has its own Type field (the
	// item's kind, "Group"); a same-named GroupType.Type would shadow
	// Record.Type in Go (g.Type would mean this field, g.Record.Type the
	// item kind), silently breaking any future g.Type == "Group" or
	// g.Type = "dm" check on the wrong field. attributevalue itself
	// marshals both correctly regardless of the Go field name -- this is
	// purely for readers and future writers of this struct, not a wire
	// concern.
	GroupType string `dynamodbav:"GroupType,omitempty"`

	// DMPairPK is the DMPAIR#<lo>#<hi> key of the pair marker (#73), set only on a "dm" group so a
	// leave can remove the marker without knowing who the other person was.
	DMPairPK string `dynamodbav:"DMPairPK,omitempty"`
}

// DM pair statuses. A pair marker is pending until the recipient accepts, active after that, and
// declined while the recipient's refusal cools off.
const (
	DMPairPending  = "pending"
	DMPairActive   = "active"
	DMPairDeclined = "declined"
)

// DMPair is the DMPAIR#<lower uuid>#<higher uuid> / PAIR item (#73, docs/DESIGN.md, "Direct
// messages"): at most one per unordered pair of users, so a DM between two people is never
// created twice, in either direction at once. Its conditional put is what makes that race-free.
// TTL is set only while declined: the sender cannot start a new DM until it passes, and readers
// treat a row whose TTL has passed as absent (DynamoDB's own deletion can lag).
type DMPair struct {
	Record

	GroupID      string `dynamodbav:"GroupID"`
	SenderUserID string `dynamodbav:"SenderUserID"`
	Status       string `dynamodbav:"Status"`
	DeclinedBy   string `dynamodbav:"DeclinedBy,omitempty"`
	TTL          int64  `dynamodbav:"TTL,omitempty"`
}

// DMRequest is the GROUP#<gid> / DMREQ#<recipient uuid> item (#73): the sender's wrap of the group
// key to the recipient, and the admission the sender signed for them, held until the recipient
// opens the conversation. It lives in the group's partition, so the sender never writes into the
// recipient's own partition; GSI1 (USER#<recipient> / DMREQ#<gid>) is how the recipient finds it.
// No TTL: it ends by accept, decline or the sender withdrawing.
type DMRequest struct {
	Record

	GroupID                    string     `dynamodbav:"GroupID"`
	SenderUserID               string     `dynamodbav:"SenderUserID"`
	RecipientUserID            string     `dynamodbav:"RecipientUserID"`
	RequestID                  string     `dynamodbav:"RequestID"`
	RecipientSigningPublicKey  []byte     `dynamodbav:"RecipientSigningPublicKey"`
	RecipientWrappingPublicKey []byte     `dynamodbav:"RecipientWrappingPublicKey"`
	RecipientKeyEpoch          uint64     `dynamodbav:"RecipientKeyEpoch"`
	WrappedGroupKey            WrappedKey `dynamodbav:"WrappedGroupKey"`
	// Admission is the sender's signed record (Signature, Day, InviterGrantRef, Generation); the
	// invitee fields repeat the keys above.
	AdmissionDay      string `dynamodbav:"AdmissionDay"`
	AdmissionGrantRef string `dynamodbav:"AdmissionGrantRef"`
	AdmissionSig      []byte `dynamodbav:"AdmissionSig"`
}

// HasNoRotation reports whether the group has no re-key to run, so a member's
// key change is a self-wrap of the one key it holds: an Open group, or a public
// one (always Open). Rotating private groups return false.
func (g *Group) HasNoRotation() bool {
	return g.RevocationMode == RevocationOpen || g.Visibility == VisibilityPublic
}

// Group roles. See Membership.Role and docs/DESIGN.md, "Roles and the chain
// of trust."
const (
	RoleAdmin      = "admin"
	RoleAmbassador = "ambassador"
	RoleMember     = "member"
)

// Membership is the GROUP#<gid> / MEMBER#<uuid> item -- see docs/DESIGN.md,
// "Data model." GSI1PK is USER#<uuid>, GSI1SK is GROUP#<gid>, which is what
// makes "list my groups" (#35) one GSI1 Query. TTL never: a membership
// itself does not expire, independent of the group's message-retention
// policy.
type Membership struct {
	Record

	// Role is RoleAdmin, RoleAmbassador or RoleMember, gating write access on
	// the hot path with a plain GetItem -- see DESIGN.md, "the current role
	// lives on the membership item and gates writes... this history [the
	// GRANT# chain] is read only by the chain walk, which is already the
	// slow path."
	Role string `dynamodbav:"Role"`

	// Generation is the newest key generation this member's WrappedGroupKey
	// is wrapped for. Always 0 at creation, since Generation 0 is the only
	// generation a brand-new group has.
	Generation int64 `dynamodbav:"Generation"`

	// WrappedGroupKey is this member's own hybrid-wrapped copy of the group
	// key at Generation, per MemberWrapAAD (group id + member uuid +
	// generation number) -- a WrappedKey, not a WrappedBlob, since unwrapping
	// a hybrid wrap needs the KEM ciphertext from this specific wrap
	// (WrappedKey's own doc comment). This member's MEMBER# item is the only
	// place their wrapped entry point to the group key lives -- there is no
	// second copy on META (db.CreateGroupInput.GenerationKeyWrapped's own
	// doc comment: PR #142 review dropped that duplicate, since a copy on
	// META would go stale at the first rotation while still looking current
	// to anyone who fetched it).
	WrappedGroupKey WrappedKey `dynamodbav:"WrappedGroupKey"`

	// GrantSortKey is the sort key of the GRANT# row that most recently set
	// this member's Role -- exact "current grant" bookkeeping, since two
	// grants signed on the same UTC day sort by their random suffix, not by
	// order of issue. It is what a grantor's next grant must reference as
	// its grantorGrantRef (RoleGrant.GrantorGrantRef). Absent for a member
	// who has never been granted anything (an invited plain Member), and
	// for a group creator on groups created before this field existed --
	// there the current grant is Group.RootGrantSortKey.
	GrantSortKey string `dynamodbav:"GrantSortKey,omitempty"`

	// WrapEpoch is the recipient's KeyEpoch when WrappedGroupKey was wrapped
	// (#62); an absent attribute reads as 0. A membership is dormant exactly
	// when WrapEpoch is behind the user's PROFILE KeyEpoch: the entry point is
	// wrapped to a key the user has since rotated away from. Every path that
	// writes a wrap sets it from the epoch the client wrapped to and checks it
	// in the same transaction, so a wrap to a key that was just replaced is
	// refused instead of stored. Server-held and unsigned, see DESIGN.md,
	// "Dormancy is derived, not stored."
	WrapEpoch uint64 `dynamodbav:"WrapEpoch,omitempty"`

	// WrapperUserID, WrapReason, WrapDay and WrapSignature are the wrap record
	// (#280): who set this entry's wrap, why ("self" or "approval"), on which
	// UTC day, and their signature under crypto.ContextWrapRecord over
	// crypto.WrapRecordPayload for this entry's Generation and WrapEpoch. Set
	// only by the writes that sign one and left behind by the others, so a
	// reader rebuilds the payload from the entry's own Generation and
	// WrapEpoch: a record from an earlier wrap then fails to verify.
	WrapperUserID string `dynamodbav:"WrapperUserID,omitempty"`
	WrapReason    string `dynamodbav:"WrapReason,omitempty"`
	WrapDay       string `dynamodbav:"WrapDay,omitempty"`
	WrapSignature []byte `dynamodbav:"WrapSignature,omitempty"`
}

// RoleGrant is a GROUP#<gid> / GRANT#<uuid>#<YYYY-MM-DD, UTC>#<rand> item --
// see docs/DESIGN.md, "Roles and the chain of trust": "Grants are
// append-only, and that is what makes the chain walkable." SubjectUserID is
// duplicated off the sort key (rather than parsed back out of it) so a
// grant-chain walk's Query result can read it directly. TTL never -- "GRANT#
// items must stay verifiable back to the group creator forever."
type RoleGrant struct {
	Record

	// SubjectUserID is who this grant is FOR -- the uuid receiving or
	// having their role changed. For the root grant #34 writes, this is the
	// creator's own uuid: a self-grant, which is what anchors the chain (see
	// Group.TrustAnchorSignature's own doc comment).
	SubjectUserID string `dynamodbav:"SubjectUserID"`
	// GrantedRole is the role this grant confers -- RoleAdmin for the root
	// grant, since the creator is always Admin.
	GrantedRole string `dynamodbav:"GrantedRole"`

	// GrantorUserID and GrantorSigningPublicKey identify who signed this
	// grant and under which key -- for the root grant, identical to
	// SubjectUserID and the group's CreatorSigningPublicKey, since it is
	// self-signed. A later grant chain (#37) will have these differ from
	// SubjectUserID/GrantedRole's subject.
	GrantorUserID           string `dynamodbav:"GrantorUserID"`
	GrantorSigningPublicKey []byte `dynamodbav:"GrantorSigningPublicKey"`
	// GrantorGrantRef is the sort key of the grantor's own current grant when
	// this one was signed -- the grantorGrantRef input to
	// crypto.RoleGrantPayload, stored so a verifier can rebuild the signed
	// bytes. Empty for the root grant.
	GrantorGrantRef string `dynamodbav:"GrantorGrantRef,omitempty"`

	// ViaDesignation is set only on the row a designated successor's claim
	// writes (#161, docs/DESIGN.md, "Inactivity"): the sort key of the
	// DESIGNATION# row it relies on. It tells a verifier to use the
	// successor-claim rule instead of the ordinary grant rule: Signature is
	// then the SUCCESSOR's (under crypto.ContextSuccessorClaim), GrantorUserID
	// the designating admin, and GrantorGrantRef the grant that admin signed
	// the designation against. Empty on every other grant.
	ViaDesignation string `dynamodbav:"ViaDesignation,omitempty"`

	// Signature is the grantor's composite signature (under
	// crypto.ContextRoleGrant) over the grant's content -- group id, subject
	// uuid, granted role, and (for a non-root grant) a pointer to the
	// grantor's own current grant, so a chain walk can verify each link was
	// signed by someone who held Admin at the time. The exact signed payload
	// is defined where the signing helper lives (internal/crypto), not here;
	// this field only stores the resulting opaque bytes.
	Signature []byte `dynamodbav:"Signature"`
}

// Invite is the INVITE#<iid> / META item -- see docs/DESIGN.md, "Invites --
// the signed handshake" and issues #38/#39/#40. Written at step 1
// (creation) with no invitee identity at all -- GSI1PK/GSI1SK are left
// unset, since GET /api/invites/:id is unauthenticated by design and an
// invite is a link handed to someone who may not have an account yet. The
// GSI1PK "USER#<invitee>" / GSI1SK "INVITE#<YYYY-MM-DD, UTC>#<rand>" entry
// is added at step 2 (acceptance), once there is a uuid to point at -- see
// InvitedUserID's own doc comment for why the write that adds it also names
// this field.
//
// TTL is the signed ExpiresAt before acceptance, and after it the completion
// deadline PLUS a grace window (db.abandonedGraceDuration), both rounded to
// the end of their UTC day per the global TTL-rounding rule. It must never be
// set to the deadline itself: that would sweep the rows the moment it passes,
// the silent abandonment #83 prevents. The deadline is CompletionDeadline. See
// docs/DESIGN.md, "Invites -- the signed handshake," #38's own issue comments,
// and RoundUpToEndOfUTCDay. This package stores
// whichever the caller computed; the rounding and deadline arithmetic live
// in the db layer (db.AcceptInvite), matching this schema's usual "db
// computes storage values, models just holds them" split.
type Invite struct {
	Record

	// TTL is the DynamoDB TTL attribute -- the signed ExpiresAt (as a Unix
	// epoch) before acceptance, replaced at acceptance with the completion
	// deadline plus db.abandonedGraceDuration, rounded up to the end of its UTC
	// day (db.RoundUpToEndOfUTCDay, db.AcceptInvite). It is NOT the deadline
	// after acceptance -- that is CompletionDeadline. See this struct's own
	// doc comment.
	TTL int64 `dynamodbav:"TTL"`
	// CompletionDeadline is set at acceptance (Unix seconds, rounded to the
	// end of a UTC day like every stored TTL). It is the DEADLINE, kept apart
	// from TTL so that passing it surfaces the invite as overdue instead of
	// deleting it: TTL is the deadline plus db.abandonedGraceDuration, the
	// window in which both parties see it as overdue. Zero on an unaccepted
	// invite and on rows written before this field existed; use
	// EffectiveCompletionDeadline.
	CompletionDeadline int64 `dynamodbav:"CompletionDeadline,omitempty"`

	GroupID string `dynamodbav:"GroupID"`

	InviterUserID           string `dynamodbav:"InviterUserID"`
	InviterSigningPublicKey []byte `dynamodbav:"InviterSigningPublicKey"`
	// CreationSignature is the inviter's composite signature (crypto.CompositeSign
	// under crypto.ContextInvite, over crypto.InviteCreationPayload) proving
	// InviterUserID actually holds InviterSigningPublicKey's private half at
	// the moment this invite was created. Stored so GET /api/invites/:id can
	// hand it back to an accountless invitee's client, which independently
	// verifies it before ever trusting InviterSigningPublicKey -- the same
	// "the server's own check is not what protects the invitee" reasoning
	// Group.TrustAnchorSignature's doc comment gives for a group's anchor.
	CreationSignature []byte `dynamodbav:"CreationSignature"`

	// ExpiresAt is the RFC 3339 (UTC) deadline the inviter signed at step 1
	// -- part of what CreationSignature covers, so the server cannot alter
	// an invite's advertised lifetime without invalidating the signature.
	// This is a plain string field, read on accept (before checking TTL,
	// which is only eventually consistent -- see #39's own issue comments)
	// -- distinct from the TTL attribute, which starts out numerically equal
	// to this value but is REPLACED at acceptance with a completion
	// deadline, while this field never changes.
	ExpiresAt string `dynamodbav:"ExpiresAt"`

	// InvitedUserID is empty until step 2 (acceptance) and, once set, never
	// changes -- see docs/DESIGN.md's "single-use" requirement: the
	// acceptance write is conditional on this field being ABSENT, so a
	// second holder of the same link (a forwarded message, a screenshot)
	// gets an explicit "already accepted" error rather than silently
	// overwriting the first acceptance. This is what makes the invite a
	// bearer token bound to exactly one accepter rather than a permissive
	// multi-use join link (a different object this schema does not have).
	InvitedUserID string `dynamodbav:"InvitedUserID,omitempty"`
	// InvitedSigningPublicKey and InvitedWrappingPublicKey are the keys the
	// invitee signed in AcceptanceSignature -- what step 3 wraps the group
	// key to, never a key the server could otherwise offer unilaterally.
	InvitedSigningPublicKey  []byte `dynamodbav:"InvitedSigningPublicKey,omitempty"`
	InvitedWrappingPublicKey []byte `dynamodbav:"InvitedWrappingPublicKey,omitempty"`
	// AcceptanceSignature is the invitee's composite signature (crypto.CompositeSign
	// under crypto.ContextInvite, over crypto.InviteAcceptancePayload) over
	// {invite_id, signing_pub, wrapping_pub} -- what step 3 verifies before
	// ever wrapping the group key to the keys named above. Stored (rather
	// than only checked once at accept time and discarded) so step 3's
	// completion query can re-verify it independently, the same
	// defense-in-depth reasoning every other signature in this schema gets:
	// the inviter's own client verifying this is what actually protects the
	// handshake, not the server having checked it first.
	AcceptanceSignature []byte `dynamodbav:"AcceptanceSignature,omitempty"`
	// InviteMAC is MAC_k(crypto.InviteAcceptancePayload(...)) -- k being the
	// per-invite secret carried in the invite link's own URL fragment,
	// never sent to any server (crypto.DeriveInviteMACKey's own doc
	// comment). This server stores and serves it back opaquely: it cannot
	// derive k and has no way to check this value itself, and does not try
	// to. Its only purpose is reaching the inviter's own client at step 3
	// (PendingInviteCompletions), the one party who CAN re-derive k and
	// verify it, closing the gap AcceptanceSignature alone leaves open --
	// see that same doc comment for what that gap is.
	InviteMAC []byte `dynamodbav:"InviteMAC,omitempty"`
}

// SentInvite is the USER#<inviter> / SENT#<iid> item -- the inviter's own
// copy of an invite they created, addressed by their own partition rather
// than the invite id, so step 3 (db.PendingInviteCompletions) can find "my
// invites that have been accepted and are awaiting completion" with a plain
// Query -- something neither INVITE#<iid> (needs the id you're trying to
// discover) nor a GSI keyed to the invitee can answer. See docs/DESIGN.md,
// "Invites -- the signed handshake," on why this second row exists at all.
//
// Deleted once step 3 completes -- so a Query against this partition prefix
// always returns pending work, never a history (docs/DESIGN.md: "the
// inviter's client lists USER#<inviter>/SENT# and completes anything
// accepted, deleting each row as it completes"). Carries no GSI1 entry: it
// is only ever read by its own owner's direct Query on PK, matching
// docs/DESIGN.md's schema table ("blank GSI1PK/GSI1SK").
//
// Duplicates GroupID, InvitedUserID, InvitedSigningPublicKey,
// InvitedWrappingPublicKey and AcceptanceSignature off the INVITE# row rather
// than requiring a second read to fetch them -- step 3's completion query
// already has to read this row to discover the invite exists at all, and
// everything it needs to wrap the group key and write the membership is
// naturally available here without a second GetItem per pending invite.
type SentInvite struct {
	Record

	// TTL mirrors Invite.TTL -- both rows take their lifetime from the same
	// signed ExpiresAt and are updated together at acceptance.
	TTL int64 `dynamodbav:"TTL"`
	// CompletionDeadline mirrors Invite.CompletionDeadline.
	CompletionDeadline int64 `dynamodbav:"CompletionDeadline,omitempty"`

	GroupID string `dynamodbav:"GroupID"`
	// InviteID recovers the INVITE#<iid> row's address -- duplicated off
	// this item's own SK ("SENT#<iid>") rather than parsed back out of it
	// everywhere a caller needs it, matching RoleGrant.SubjectUserID's own
	// reasoning for storing what the sort key would otherwise require
	// parsing.
	InviteID string `dynamodbav:"InviteID"`

	// InvitedUserID, InvitedSigningPublicKey, InvitedWrappingPublicKey and
	// AcceptanceSignature are empty/nil until acceptance, then set together
	// in the same TransactWriteItems that sets INVITE#<iid>'s own copies --
	// see db.AcceptInvite.
	InvitedUserID            string `dynamodbav:"InvitedUserID,omitempty"`
	InvitedSigningPublicKey  []byte `dynamodbav:"InvitedSigningPublicKey,omitempty"`
	InvitedWrappingPublicKey []byte `dynamodbav:"InvitedWrappingPublicKey,omitempty"`
	AcceptanceSignature      []byte `dynamodbav:"AcceptanceSignature,omitempty"`
	// InviteMAC duplicates Invite.InviteMAC -- see that field's own doc
	// comment. This is the copy PendingInviteCompletions actually reads
	// (this row, not INVITE#<iid>, is what step 3's discovery query
	// scans), so the inviter's client can re-derive k and verify it before
	// ever wrapping the group key.
	InviteMAC []byte `dynamodbav:"InviteMAC,omitempty"`
}

// EffectiveCompletionDeadline is the accepted invite's completion deadline as
// Unix seconds. Rows accepted before CompletionDeadline existed carried the
// deadline in TTL, so fall back to it.
func (i Invite) EffectiveCompletionDeadline() int64 {
	if i.CompletionDeadline != 0 {
		return i.CompletionDeadline
	}
	return i.TTL
}

// EffectiveCompletionDeadline: see Invite.EffectiveCompletionDeadline.
func (s SentInvite) EffectiveCompletionDeadline() int64 {
	if s.CompletionDeadline != 0 {
		return s.CompletionDeadline
	}
	return s.TTL
}

// Pin is the USER#<pinner> / PIN#<pinned uuid> item -- issue #63, docs/DESIGN.md
// "Key pinning and verification". It is the pinning user's own signed record of
// the key set they saw for another user, stored under the pinner's partition
// and keyed by the pinned user's uuid (never their username). The server
// verifies the signature at write and never again: the reader is the pinner's
// client, which must verify it itself, since a stored signature the client does
// not check protects against nothing. No CreatedAt: a full-resolution write
// time next to a signed record is the timing leak #147 tracks.
type Pin struct {
	Record

	// SigningKeySetDigest is crypto.KeySetDigest of the pinned user's composite
	// signing key set as the pinner saw it: current and superseded, as a set.
	// A digest, not the keys, so the row stays one size however many times the
	// pinned user rotates (#404).
	SigningKeySetDigest []byte `dynamodbav:"SigningKeySetDigest"`
	// WrappingPublicKey is the pinned user's current X-Wing key.
	WrappingPublicKey []byte `dynamodbav:"WrappingPublicKey"`
	// PinnerSigningPublicKey is the key Signature was made under. Untrusted on
	// read: a client verifies only under its own current key and treats any
	// other value as tampering, until #62 adds a signed continuity link.
	PinnerSigningPublicKey []byte `dynamodbav:"PinnerSigningPublicKey"`
	Signature              []byte `dynamodbav:"Signature"`
	// KeyEpoch is the pinned user's KeyEpoch the pinner saw, and SignedDay the
	// UTC day the pin was signed ("2006-01-02"); both are inside the signed
	// payload (since pin v2, #62).
	KeyEpoch  uint64 `dynamodbav:"KeyEpoch"`
	SignedDay string `dynamodbav:"SignedDay"`
}

// Verification is the USER#<verifier> / VERIFIED#<verified uuid> item -- issue
// #65, docs/DESIGN.md "Key pinning and verification". It is the verifier's
// signed record that they compared the verified user's fingerprint out of band
// and it matched. The signature covers the fingerprint string, which covers
// both of the verified user's current public keys, so a record stops applying
// the moment either key changes. Like a pin, the server checks the signature
// at write and never again: the reader is the verifier's own client. No
// CreatedAt, for the same timing reason as Pin (#147).
type Verification struct {
	Record

	// Fingerprint is the verified user's fingerprint as the verifier compared it.
	Fingerprint string `dynamodbav:"Fingerprint"`
	// VerifierSigningPublicKey is the key Signature was made under. Untrusted
	// on read: a client verifies only under its own current key.
	VerifierSigningPublicKey []byte `dynamodbav:"VerifierSigningPublicKey"`
	Signature                []byte `dynamodbav:"Signature"`
	// SignedDay is the UTC day the record was signed ("2006-01-02"), inside the
	// signed payload (verification v2, #62). A row without it is a v1 row.
	SignedDay string `dynamodbav:"SignedDay"`
}

// GenerationKey is one link of a group's key chain: GROUP#<gid> /
// GENKEY#<nnnnnn> holds generation n's key wrapped under generation n+1's,
// written once per rotation for the whole group. SK carries n zero-padded to
// six digits. Never carries a TTL: deleting a middle link would strand every
// older generation (docs/DESIGN.md, "GENKEY# items carry no TTL").
//
// Wrapped is AES-256-GCM under the new group key (a WrappedBlob, not a
// WrappedKey: no KEM is involved), with AAD binding group id and generation.
//
// RemoverUserID, RemovedUserID and StartSignature are the signed record of the
// removal that minted generation n+1 (crypto.RotationStartPayload for
// (group, remover, removed, n+1)), kept here because the ROTATION marker is
// deleted when the rotation finishes. Links are contiguous, so a verifier that
// holds generation G can demand a record for every n < G and see a withheld
// one as a gap (#178). Absent on a link written before they existed, which a
// verifier treats as unverifiable.
type GenerationKey struct {
	Record

	Wrapped        WrappedBlob `dynamodbav:"Wrapped"`
	RemoverUserID  string      `dynamodbav:"RemoverUserID,omitempty"`
	RemovedUserID  string      `dynamodbav:"RemovedUserID,omitempty"`
	StartSignature []byte      `dynamodbav:"StartSignature,omitempty"`
	// RekeyedUserID and RekeyReason replace RemoverUserID/RemovedUserID for a
	// link minted by a re-key, which removes no one (#62): RemoverUserID is the
	// admin, RekeyedUserID the member whose entry it re-keyed, and
	// StartSignature is under crypto.ContextRotationRekey over
	// crypto.RotationRekeyPayload.
	RekeyedUserID string `dynamodbav:"RekeyedUserID,omitempty"`
	RekeyReason   string `dynamodbav:"RekeyReason,omitempty"`
}

// Rotation is the GROUP#<gid> / ROTATION marker: a key rotation that has
// started and not yet finished. Its existence means new posts still use
// Generation-1 and some members may not yet hold Generation. Nothing on the
// server acts on it; admin clients compare StartedAt to the staleness deadline
// on group load and surface a stalled rotation (docs/DESIGN.md, "The rotation
// marker is the one item with a liveness requirement"). Never carries a TTL.
//
// Progress is deliberately not recorded here: resume is driven by member
// state (Membership.Generation behind this one), because BatchWriteItem's
// UnprocessedItems is a subset, not a prefix.
type Rotation struct {
	Record

	// Generation is the key generation being rotated TO.
	Generation int64 `dynamodbav:"Generation"`
	// StartedAt is an RFC 3339 timestamp.
	StartedAt string `dynamodbav:"StartedAt"`
	// StartedBy is the admin whose browser minted the new key and holds it.
	StartedBy string `dynamodbav:"StartedBy"`
	// RemovedUserID is the member whose removal started this rotation, and
	// StartSignature is StartedBy's composite signature over
	// crypto.RotationStartPayload naming them (#178). A resuming admin
	// excludes RemovedUserID from the re-wrap without trusting the member
	// list the server serves. Both are absent on a marker written before
	// #178, which a client treats as unverifiable.
	RemovedUserID  string `dynamodbav:"RemovedUserID,omitempty"`
	StartSignature []byte `dynamodbav:"StartSignature,omitempty"`
	// RekeyedUserID and RekeyReason mark a rotation that removed no one: a
	// re-key of one member's entry (#62). Exclusive with RemovedUserID; the
	// signature is then over crypto.RotationRekeyPayload.
	RekeyedUserID string `dynamodbav:"RekeyedUserID,omitempty"`
	RekeyReason   string `dynamodbav:"RekeyReason,omitempty"`
}

// Admission is the GROUP#<gid> / ADMISSION#<invitee uuid> item (#178,
// docs/DESIGN.md, "The recipient set is taken from the server"): the inviter's
// signed record that they admitted this invitee, with these keys, into the
// group. Written in the same transaction as the membership at CompleteInvite,
// because the invite rows are deleted then and a plain member has no grant, so
// nothing else signed says who is a member. A rejoin overwrites it. No TTL,
// like GRANT#; the group sweep removes it with the rest of the partition.
//
// The signature is under crypto.ContextAdmission over crypto.AdmissionPayload.
// No signing key is stored: a verifier resolves the inviter's key for Day from
// their key history, as it does for a grant.
type Admission struct {
	Record

	// InviteeUserID is duplicated off the sort key so a listing reads it directly.
	InviteeUserID            string `dynamodbav:"InviteeUserID"`
	InviterUserID            string `dynamodbav:"InviterUserID"`
	InviteID                 string `dynamodbav:"InviteID"`
	InviteeSigningPublicKey  []byte `dynamodbav:"InviteeSigningPublicKey"`
	InviteeWrappingPublicKey []byte `dynamodbav:"InviteeWrappingPublicKey"`
	// InviterGrantRef is the sort key of the inviter's own current grant when
	// they signed.
	InviterGrantRef string `dynamodbav:"InviterGrantRef"`
	// Day is the signed UTC date (YYYY-MM-DD).
	Day string `dynamodbav:"Day"`
	// Generation is the signed group-key generation the inviter held (the one
	// the invitee's key is wrapped under). A removal at generation g makes any
	// admission below g stale, so a removed member re-listed with their old
	// record is told apart from a rejoin (#178).
	Generation int64  `dynamodbav:"Generation"`
	Signature  []byte `dynamodbav:"Signature"`
}

// Join request statuses. A request is pending until an admin or ambassador
// decides it: approval deletes the row (the membership and the admission record
// replace it), denial keeps it as StatusDenied until its cool-off TTL ends.
const (
	JoinRequestPending = "pending"
	JoinRequestDenied  = "denied"
)

// JoinRequest is the GROUP#<gid> / REQ#<requester uuid> item (#72, docs/DESIGN.md,
// "Visibility -- private and public groups"): a request to join a public group.
// The sort key is the requester's own uuid, so there is exactly one slot per user
// per group; GSI1 (USER#<requester> / REQ#<day>#<rand>) serves the requester
// listing their own requests, with the day-plus-random sort key every GSI1 entry
// in a user's partition uses.
//
// The keys and signature are the requester's, signed under crypto.ContextJoinRequest
// over crypto.JoinRequestPayload. The server checks that signature on the way in,
// but it is not what protects the group: the approver's client verifies it again
// and wraps the group key to the keys that were signed.
//
// TTL is the only expiry. A pending request lives joinRequestPendingTTL; a denied
// one keeps its row with a short cool-off TTL, so the requester sees "declined"
// rather than a request that vanished, the slot frees itself, and a single denial
// is never a ban. Readers treat a row whose TTL has passed as absent, because
// DynamoDB's own deletion can lag by about 48 hours.
type JoinRequest struct {
	Record

	TTL int64 `dynamodbav:"TTL"`

	RequestID       string `dynamodbav:"RequestID"`
	GroupID         string `dynamodbav:"GroupID"`
	RequesterUserID string `dynamodbav:"RequesterUserID"`
	// Status is JoinRequestPending or JoinRequestDenied.
	Status            string `dynamodbav:"Status"`
	SigningPublicKey  []byte `dynamodbav:"SigningPublicKey"`
	WrappingPublicKey []byte `dynamodbav:"WrappingPublicKey"`
	Signature         []byte `dynamodbav:"Signature"`
}

// SuccessorDesignation is the GROUP#<gid> / DESIGNATION#<admin uuid>#<day>#<rand>
// item (#161, docs/DESIGN.md, "Inactivity: the admin pre-signs a successor").
// Append-only, like GRANT#: the newest by day wins, and one with an empty
// SuccessorUserID revokes. No TTL, for the same reason GRANT# has none.
//
// No signing key is stored: nothing in the signed payload binds one, so a
// verifier resolves the admin's key for the row's day from their key history,
// as it does for a grant. AdminUserID is duplicated off the sort key so a
// listing can read it directly.
type SuccessorDesignation struct {
	Record

	AdminUserID string `dynamodbav:"AdminUserID"`
	// SuccessorUserID is empty for a revocation.
	SuccessorUserID string `dynamodbav:"SuccessorUserID,omitempty"`
	// PeriodDays is the signed inactivity period, 30 to 365.
	PeriodDays int `dynamodbav:"PeriodDays"`
	// AdminGrantRef is the sort key of the admin's own current grant when this
	// was signed -- an input to crypto.SuccessorDesignationPayload.
	AdminGrantRef string `dynamodbav:"AdminGrantRef"`
	// Signature is the admin's composite signature under
	// crypto.ContextSuccessorDesignation.
	Signature []byte `dynamodbav:"Signature"`
}

// KeyChange is the USER#<uuid> / KEYCHANGE#<epoch> item (#62, docs/DESIGN.md,
// "What a rotation writes"): the payload both keys signed to introduce the
// new key set, and both signatures, written once by rotate-keys and never
// edited. The rows form a chain, each new signing key introduced by the one
// before it. KeyEpoch is the epoch this rotation produced (the row's sort key
// is its zero-padded form). Roster is the list behind RosterDigest; it is
// served only to the owner, since its length would tell anyone how many people
// the user has pinned or verified. No CreatedAt: Day is the whole timestamp.
type KeyChange struct {
	Record

	KeyEpoch             uint64 `dynamodbav:"KeyEpoch"`
	Day                  string `dynamodbav:"Day"`
	OldSigningPublicKey  []byte `dynamodbav:"OldSigningPublicKey"`
	OldWrappingPublicKey []byte `dynamodbav:"OldWrappingPublicKey"`
	NewSigningPublicKey  []byte `dynamodbav:"NewSigningPublicKey"`
	NewWrappingPublicKey []byte `dynamodbav:"NewWrappingPublicKey"`
	RosterDigest         []byte `dynamodbav:"RosterDigest"`
	// Roster is every entry (crypto.RosterEntryID) behind RosterDigest. A list
	// of 16-byte ids can be empty, which DynamoDB stores as an empty list.
	Roster       [][]byte `dynamodbav:"Roster"`
	OldSignature []byte   `dynamodbav:"OldSignature"`
	NewSignature []byte   `dynamodbav:"NewSignature"`
}

// Handoff is the USER#<uuid> / HANDOFF#<groupId> item (#62): a group's current
// key wrapped to the user's NEW X-Wing key before rotate-keys, so the user's
// self re-key survives a closed tab (docs/DESIGN.md, "The self re-key must
// survive a closed tab"). Ciphertext only. No TTL, ever: the rows of a
// committed rotation are the only copy of the key a sole admin can still
// reach. No CreatedAt.
type Handoff struct {
	Record

	GroupID string `dynamodbav:"GroupID"`
	// Generation is the generation WrappedGroupKey holds, the group's newest
	// GENKEY# link when the row was written (crypto.HandoffWrapAAD binds it).
	Generation int64 `dynamodbav:"Generation"`
	// NewWrappingPublicKey is the X-Wing key WrappedGroupKey is wrapped to.
	NewWrappingPublicKey []byte     `dynamodbav:"NewWrappingPublicKey"`
	WrappedGroupKey      WrappedKey `dynamodbav:"WrappedGroupKey"`
}

// HandoffSeq is the USER#<uuid> / HANDOFFSEQ item (#62): a counter that every
// PutHandoff and DeleteHandoff bumps in its own transaction and that
// rotate-keys' transaction checks is still the value its handoff check read, so
// a handoff row written or removed after that check fails the rotation instead
// of stranding it (docs/DESIGN.md, "A handoff change during a rotation"). Absent
// reads as 0. No TTL and no timestamp.
type HandoffSeq struct {
	Record

	Seq int64 `dynamodbav:"Seq"`
}

// RotationCooldown is the USER#<uuid> / ROTCOOLDOWN item rotate-keys writes
// (#62): while it exists and its TTL is in the future, a second rotation is
// refused. It is an item with a TTL rather than a timestamp on PROFILE so that
// no permanent full-resolution record of when someone rotated keys is left
// next to their keys (#147). DynamoDB deletes expired items late, so the
// reader compares TTL to the clock.
type RotationCooldown struct {
	Record

	TTL int64 `dynamodbav:"TTL"`
}

// Post is the GROUP#<gid> / POST#<YYYY-MM-DD, UTC>#<rand> item (#42). The title,
// body and exact time are one AES-256-GCM ciphertext under the group key at
// Generation, bound to the item's address by crypto.PostAAD and signed by
// AuthorUserID over crypto.SignedPayload. The sort key discloses only the day;
// the server never holds the exact time. TTL is the group's ExpirationDays
// from the write, rounded up to the end of its UTC day, and is absent for a
// group that never expires.
type Post struct {
	Record

	AuthorUserID string `dynamodbav:"AuthorUserID"`
	Generation   int64  `dynamodbav:"Generation"`
	Nonce        []byte `dynamodbav:"Nonce"`
	Ciphertext   []byte `dynamodbav:"Ciphertext"`
	Signature    []byte `dynamodbav:"Signature"`
	TTL          int64  `dynamodbav:"TTL,omitempty"`
	// SignedDay is the UTC day of the signature on an EDITED post. A new post
	// has none, because its sort key already carries the day it was signed; an
	// edit signs on a later day, which the sort key cannot say, so the edit
	// writes it here and a reader uses it in place of the sort key's day.
	SignedDay string `dynamodbav:"SignedDay,omitempty"`
	// Deleted marks a tombstone (#45); see Comment.Deleted. UsedNonces are the
	// nonces earlier editions were sealed under; see Comment.UsedNonces.
	Deleted    bool     `dynamodbav:"Deleted,omitempty"`
	UsedNonces [][]byte `dynamodbav:"UsedNonces,omitempty,binaryset"`
}

// Comment is the POST#<pid> / CMT#<path> item (#44). <pid> is the post's full
// address, <gid>#<YYYY-MM-DD>#<rand>, and <path> the materialized path
// "0003.0001.0002", whose lexicographic order is depth-first display order.
// The text is one AES-256-GCM ciphertext under the group key at Generation,
// bound to its address by crypto.CommentAAD and signed by AuthorUserID over
// crypto.SignedPayload with SignedDay, the UTC day it was signed: a comment's
// sort key carries no day, and the day is what tells a verifier which key
// interval to check the signature against. TTL is copied from the parent post,
// so the row discloses when the post expires and nothing about when the
// comment was made; it is absent for a post that never expires.
type Comment struct {
	Record

	AuthorUserID string `dynamodbav:"AuthorUserID"`
	Generation   int64  `dynamodbav:"Generation"`
	SignedDay    string `dynamodbav:"SignedDay"`
	Nonce        []byte `dynamodbav:"Nonce"`
	Ciphertext   []byte `dynamodbav:"Ciphertext"`
	Signature    []byte `dynamodbav:"Signature"`
	TTL          int64  `dynamodbav:"TTL,omitempty"`
	// Deleted marks a tombstone (#45): the row stays so replies keep their
	// place, and everything but the author, path and TTL is removed. It is a
	// flag, not a time, so the row does not say when the delete happened.
	Deleted bool `dynamodbav:"Deleted,omitempty"`
	// UsedNonces are the nonces earlier editions were sealed under, kept so an
	// edit can never go back to one: every edition shares the key and the AAD,
	// and a nonce used twice under one key breaks GCM. Added by an edit,
	// removed by a delete.
	UsedNonces [][]byte `dynamodbav:"UsedNonces,omitempty,binaryset"`
}

// Reaction is the POST#<pid> / RXN#<cmtpath>#<reactor> item (#46), keyed by its
// reactor so it can be undone and a repeat is idempotent. <cmtpath> is the
// comment it attaches to, or 0000 for the post itself. The emoji is the one
// encrypted thing; there is no creation time and no signature, and TTL is
// copied from the parent post. The ciphertext is always crypto.ReactionCiphertextSize bytes.
type Reaction struct {
	Record

	Generation int64  `dynamodbav:"Generation"`
	Nonce      []byte `dynamodbav:"Nonce"`
	Ciphertext []byte `dynamodbav:"Ciphertext"`
	TTL        int64  `dynamodbav:"TTL,omitempty"`
}

// Notification is the USER#<uuid> / NOTIF#<day>#<rand> item (#68, docs/DESIGN.md, "Notification
// items hold identifiers, not text"): that someone replied to or reacted to something of the
// recipient's, as identifiers only. The server cannot name the group or the actor in words and
// never holds a word of content, so the client renders the sentence. No CreatedAt: a reply
// notification's sort key carries the day, and a reaction's a placeholder (a reaction is never
// dated). TTL is copied from the post the notification points at, so it expires with it (never,
// for a post that never expires) and says nothing about when the activity happened.
type Notification struct {
	Record

	// Kind is NotificationReply or NotificationReaction (package db).
	Kind        string `dynamodbav:"Kind"`
	ActorUserID string `dynamodbav:"ActorUserID"`
	GroupID     string `dynamodbav:"GroupID"`
	// PostID is the post's full address, as comments and reactions key it.
	PostID string `dynamodbav:"PostID"`
	// CmtPath is where the notification lands: the new reply's path, or the comment a reaction is
	// on (0000 for the post itself).
	CmtPath string `dynamodbav:"CmtPath"`
	// Read is stored explicitly (never omitted) so an unread filter has an attribute to test.
	Read bool  `dynamodbav:"Read"`
	TTL  int64 `dynamodbav:"TTL,omitempty"`
}
