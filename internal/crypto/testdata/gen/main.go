// Command gen regenerates internal/crypto/testdata/vectors.json from this
// project's own crypto primitives, run against fixed inputs. See
// internal/crypto/testdata/README.md for what each category means and why
// this must not be run casually once real data exists under these values.
package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"golang.org/x/crypto/argon2"

	"github.com/pwntato/undergroundbb/internal/crypto"
)

// fixedSeed expands a short label into deterministic key material via
// SHA-256, so every run of this generator produces byte-identical output
// without checking in raw random bytes by hand. This is a test-fixture
// convenience, not a cryptographic derivation used anywhere else in the
// project — it exists only so a reviewer can regenerate and diff.
func fixedSeed(label string) []byte {
	sum := sha256.Sum256([]byte("underground-bb:test-vector-seed:" + label))
	return sum[:]
}

func fixedEd25519Key(label string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := fixedSeed(label)[:ed25519.SeedSize]
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv
}

func fixedX25519Key(label string) *ecdh.PrivateKey {
	seed := fixedSeed(label)
	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		panic(err)
	}
	return priv
}

type kdfVector struct {
	Password string `json:"password"`
	SaltHex  string `json:"salt_hex"`
	M        uint32 `json:"m_kib"`
	T        uint32 `json:"t"`
	P        uint8  `json:"p"`
	KeyHex   string `json:"key_hex"`
}

type aeadVector struct {
	Name          string `json:"name"`
	KeyHex        string `json:"key_hex"`
	NonceHex      string `json:"nonce_hex"`
	PlaintextHex  string `json:"plaintext_hex"`
	AADHex        string `json:"aad_hex"`
	CiphertextHex string `json:"ciphertext_hex"`
}

type aeadNegativeVector struct {
	Name          string `json:"name"`
	KeyHex        string `json:"key_hex"`
	NonceHex      string `json:"nonce_hex"`
	CiphertextHex string `json:"ciphertext_hex"`
	AADHex        string `json:"aad_hex"`
	WrongAADHex   string `json:"wrong_aad_hex"`
}

type signingVector struct {
	Name         string `json:"name"`
	PrivateHex   string `json:"private_key_hex"`
	PublicHex    string `json:"public_key_hex"`
	Context      string `json:"context"`
	MessageHex   string `json:"message_hex"`
	SignatureHex string `json:"signature_hex"`
}

type signedPayloadVector struct {
	Name          string `json:"name"`
	PrivateHex    string `json:"private_key_hex"`
	PublicHex     string `json:"public_key_hex"`
	Context       string `json:"context"`
	AuthorUUID    string `json:"author_uuid"`
	GroupID       string `json:"group_id"`
	SortKey       string `json:"sort_key"`
	Generation    uint64 `json:"generation"`
	UTCDay        string `json:"utc_day"`
	CiphertextHex string `json:"ciphertext_hex"`
	PayloadHex    string `json:"payload_hex"`
	SignatureHex  string `json:"signature_hex"`
}

type wrapVector struct {
	Name              string `json:"name"`
	RecipientPrivHex  string `json:"recipient_private_key_hex"`
	RecipientPubHex   string `json:"recipient_public_key_hex"`
	EphemeralPrivHex  string `json:"ephemeral_private_key_hex"`
	EphemeralPubHex   string `json:"ephemeral_public_key_hex"`
	PlaintextHex      string `json:"plaintext_hex"`
	AADHex            string `json:"aad_hex"`
	WrappedNonceHex   string `json:"wrapped_nonce_hex"`
	WrappedCiphertext string `json:"wrapped_ciphertext_hex"`
}

type genkeyChainVector struct {
	Name            string `json:"name"`
	GroupID         string `json:"group_id"`
	Generation      uint64 `json:"generation"`
	GenNKeyHex      string `json:"gen_n_key_hex"`
	GenNPlus1KeyHex string `json:"gen_n_plus_1_key_hex"`
	AADHex          string `json:"aad_hex"`
	LinkNonceHex    string `json:"link_nonce_hex"`
	LinkCiphertext  string `json:"link_ciphertext_hex"`
	ForwardMustFail bool   `json:"forward_must_fail"`
}

type fingerprintVector struct {
	Name           string `json:"name"`
	SigningPubHex  string `json:"signing_public_key_hex"`
	WrappingPubHex string `json:"wrapping_public_key_hex"`
	Fingerprint    string `json:"fingerprint"`
}

// credentialWrapVector proves CredentialWrapAAD's encoding byte-for-byte,
// the same way wrapVector proves the GENKEY AAD -- see credential.go's own
// doc comment for why this one specifically needed pinning down rather than
// being left to whatever each implementation happened to guess.
type credentialWrapVector struct {
	Name          string `json:"name"`
	UserID        string `json:"user_id"`
	Copy          string `json:"copy"`
	AADHex        string `json:"aad_hex"`
	KeyHex        string `json:"key_hex"`
	PlaintextHex  string `json:"plaintext_hex"`
	NonceHex      string `json:"nonce_hex"`
	CiphertextHex string `json:"ciphertext_hex"`
}

// keyBundleVector proves EncodeKeyBundle's exact byte layout -- see
// keybundle.go's own doc comment for why this specific encoding, like the
// credential-wrap AAD before it, had no code pinning its format before #33
// needed one.
type keyBundleVector struct {
	Name            string `json:"name"`
	SigningSeedHex  string `json:"signing_seed_hex"`
	WrappingSeedHex string `json:"wrapping_seed_hex"`
	EncodedHex      string `json:"encoded_hex"`
}

// trustAnchorVector proves TrustAnchorPayload's exact encoding -- issue #34,
// the same reasoning as signedPayloadVector: a group's root of trust is
// verified by every future member's client, so this payload's byte layout
// must be pinned across Go and TypeScript before any real group exists
// under it.
type trustAnchorVector struct {
	Name         string `json:"name"`
	PrivateHex   string `json:"private_key_hex"`
	PublicHex    string `json:"public_key_hex"`
	CreatorUUID  string `json:"creator_uuid"`
	GroupID      string `json:"group_id"`
	PayloadHex   string `json:"payload_hex"`
	SignatureHex string `json:"signature_hex"`
}

// roleGrantVector proves RoleGrantPayload's exact encoding, for both the
// root-grant shape (empty grantorGrantRef) and a non-root grant referencing
// a real predecessor -- see RoleGrantPayload's own doc comment.
type roleGrantVector struct {
	Name            string `json:"name"`
	PrivateHex      string `json:"private_key_hex"`
	PublicHex       string `json:"public_key_hex"`
	GroupID         string `json:"group_id"`
	SubjectUUID     string `json:"subject_uuid"`
	Role            string `json:"role"`
	GrantSortKey    string `json:"grant_sort_key"`
	GrantorGrantRef string `json:"grantor_grant_ref"`
	PayloadHex      string `json:"payload_hex"`
	SignatureHex    string `json:"signature_hex"`
}

// successorDesignationVector proves SuccessorDesignationPayload's exact
// encoding (#161), for a named successor and for the revocation form (empty
// successor uuid).
type successorDesignationVector struct {
	Name               string `json:"name"`
	PrivateHex         string `json:"private_key_hex"`
	PublicHex          string `json:"public_key_hex"`
	GroupID            string `json:"group_id"`
	AdminUUID          string `json:"admin_uuid"`
	SuccessorUUID      string `json:"successor_uuid"`
	PeriodDays         int    `json:"period_days"`
	DesignationSortKey string `json:"designation_sort_key"`
	AdminGrantRef      string `json:"admin_grant_ref"`
	PayloadHex         string `json:"payload_hex"`
	SignatureHex       string `json:"signature_hex"`
}

// rotationRekeyVector proves RotationRekeyPayload's exact encoding (#62).
type rotationRekeyVector struct {
	Name         string `json:"name"`
	PrivateHex   string `json:"private_key_hex"`
	PublicHex    string `json:"public_key_hex"`
	GroupID      string `json:"group_id"`
	AdminUUID    string `json:"admin_uuid"`
	MemberUUID   string `json:"member_uuid"`
	Generation   int64  `json:"generation"`
	Reason       string `json:"reason"`
	PayloadHex   string `json:"payload_hex"`
	SignatureHex string `json:"signature_hex"`
}

// wrapRecordVector proves WrapRecordPayload's exact encoding (#280).
type wrapRecordVector struct {
	Name         string `json:"name"`
	PrivateHex   string `json:"private_key_hex"`
	PublicHex    string `json:"public_key_hex"`
	GroupID      string `json:"group_id"`
	WrapperUUID  string `json:"wrapper_uuid"`
	MemberUUID   string `json:"member_uuid"`
	Generation   int64  `json:"generation"`
	KeyEpoch     uint64 `json:"key_epoch"`
	Reason       string `json:"reason"`
	Day          string `json:"day"`
	PayloadHex   string `json:"payload_hex"`
	SignatureHex string `json:"signature_hex"`
}

// rotationStartVector proves RotationStartPayload's exact encoding (#178).
type rotationStartVector struct {
	Name         string `json:"name"`
	PrivateHex   string `json:"private_key_hex"`
	PublicHex    string `json:"public_key_hex"`
	GroupID      string `json:"group_id"`
	RemoverUUID  string `json:"remover_uuid"`
	SubjectUUID  string `json:"subject_uuid"`
	Generation   int64  `json:"generation"`
	PayloadHex   string `json:"payload_hex"`
	SignatureHex string `json:"signature_hex"`
}

// admissionVector proves AdmissionPayload's exact encoding (#178).
type admissionVector struct {
	Name            string `json:"name"`
	PrivateHex      string `json:"private_key_hex"`
	PublicHex       string `json:"public_key_hex"`
	GroupID         string `json:"group_id"`
	InviterUUID     string `json:"inviter_uuid"`
	InviteeUUID     string `json:"invitee_uuid"`
	InviteeEdHex    string `json:"invitee_ed25519_hex"`
	InviteeXHex     string `json:"invitee_x25519_hex"`
	InviteID        string `json:"invite_id"`
	InviterGrantRef string `json:"inviter_grant_ref"`
	Day             string `json:"day"`
	Generation      int64  `json:"generation"`
	PayloadHex      string `json:"payload_hex"`
	SignatureHex    string `json:"signature_hex"`
}

// successorClaimVector proves SuccessorClaimPayload's exact encoding (#161).
type successorClaimVector struct {
	Name               string `json:"name"`
	PrivateHex         string `json:"private_key_hex"`
	PublicHex          string `json:"public_key_hex"`
	GroupID            string `json:"group_id"`
	SuccessorUUID      string `json:"successor_uuid"`
	DesignationSortKey string `json:"designation_sort_key"`
	ClaimSortKey       string `json:"claim_sort_key"`
	PayloadHex         string `json:"payload_hex"`
	SignatureHex       string `json:"signature_hex"`
}

// pinVector proves PinPayload's exact encoding, including that the signing
// key set is order-independent: two cases list the same keys in different
// orders and must produce the same payload.
type pinVector struct {
	Name              string   `json:"name"`
	PrivateHex        string   `json:"private_key_hex"`
	PublicHex         string   `json:"public_key_hex"`
	PinnerUUID        string   `json:"pinner_uuid"`
	PinnedUUID        string   `json:"pinned_uuid"`
	WrappingPublicHex string   `json:"wrapping_public_key_hex"`
	SigningKeysHex    []string `json:"signing_keys_hex"`
	KeyEpoch          uint64   `json:"key_epoch"`
	SignedDay         string   `json:"signed_day"`
	PayloadHex        string   `json:"payload_hex"`
	SignatureHex      string   `json:"signature_hex"`
}

// verificationVector proves VerificationPayload's exact encoding (#65). The
// fingerprint is the real one Fingerprint returns for the verified user's keys,
// so the vector also ties the signed string to what a person actually compared.
type verificationVector struct {
	Name            string `json:"name"`
	PrivateHex      string `json:"private_key_hex"`
	PublicHex       string `json:"public_key_hex"`
	VerifierUUID    string `json:"verifier_uuid"`
	VerifiedUUID    string `json:"verified_uuid"`
	VerifiedSignHex string `json:"verified_signing_public_key_hex"`
	VerifiedWrapHex string `json:"verified_wrapping_public_key_hex"`
	Fingerprint     string `json:"fingerprint"`
	SignedDay       string `json:"signed_day"`
	PayloadHex      string `json:"payload_hex"`
	SignatureHex    string `json:"signature_hex"`
}

// keyRotationVector proves KeyRotationPayload's exact encoding (#62) and that
// the old-key and new-key signatures are over the same bytes. The roster
// digest is computed by RosterDigest from the listed (sk, signature) rows.
type keyRotationVector struct {
	Name            string      `json:"name"`
	UserUUID        string      `json:"user_uuid"`
	OldPrivateHex   string      `json:"old_private_key_hex"`
	OldSigningHex   string      `json:"old_signing_public_key_hex"`
	OldWrappingHex  string      `json:"old_wrapping_public_key_hex"`
	NewPrivateHex   string      `json:"new_private_key_hex"`
	NewSigningHex   string      `json:"new_signing_public_key_hex"`
	NewWrappingHex  string      `json:"new_wrapping_public_key_hex"`
	UTCDay          string      `json:"utc_day"`
	KeyEpoch        uint64      `json:"key_epoch"`
	RosterRows      []rosterRow `json:"roster_rows"`
	RosterDigestHex string      `json:"roster_digest_hex"`
	PayloadHex      string      `json:"payload_hex"`
	OldSignatureHex string      `json:"old_signature_hex"`
	NewSignatureHex string      `json:"new_signature_hex"`
}

// rosterRow is one PIN# or VERIFIED# row listed in a rotation's roster.
type rosterRow struct {
	SK           string `json:"sk"`
	SignatureHex string `json:"signature_hex"`
	EntryIDHex   string `json:"entry_id_hex"`
}

// handoffWrapVector proves HandoffWrapAAD's exact encoding (#62), plus the
// AES-256-GCM ciphertext it produces under a fixed key/nonce/plaintext, and
// that two groups' rows have different AADs.
type handoffWrapVector struct {
	Name                 string `json:"name"`
	UserUUID             string `json:"user_uuid"`
	GroupID              string `json:"group_id"`
	Generation           uint64 `json:"generation"`
	NewWrappingPublicHex string `json:"new_wrapping_public_key_hex"`
	AADHex               string `json:"aad_hex"`
	KeyHex               string `json:"key_hex"`
	PlaintextHex         string `json:"plaintext_hex"`
	NonceHex             string `json:"nonce_hex"`
	CiphertextHex        string `json:"ciphertext_hex"`
}

// memberWrapVector proves MemberWrapAAD's exact encoding -- the same
// reasoning as credentialWrapVector: pinning the AAD string itself, plus
// the AES-256-GCM ciphertext it produces under a fixed key/nonce/plaintext,
// so a member's own wrapped group-key entry point never drifts between
// implementations.
type memberWrapVector struct {
	Name          string `json:"name"`
	GroupID       string `json:"group_id"`
	MemberUUID    string `json:"member_uuid"`
	Generation    uint64 `json:"generation"`
	AADHex        string `json:"aad_hex"`
	KeyHex        string `json:"key_hex"`
	PlaintextHex  string `json:"plaintext_hex"`
	NonceHex      string `json:"nonce_hex"`
	CiphertextHex string `json:"ciphertext_hex"`
}

// groupNameVector proves GroupNameAAD's exact encoding, for both the name
// and description fields at the same group id and generation -- proving
// the two encode to genuinely different AAD, the same shape
// credentialWrapVector proves for PROFILE vs. RECOVERY.
type groupNameVector struct {
	Name          string `json:"name"`
	GroupID       string `json:"group_id"`
	Field         string `json:"field"`
	Generation    uint64 `json:"generation"`
	AADHex        string `json:"aad_hex"`
	KeyHex        string `json:"key_hex"`
	PlaintextHex  string `json:"plaintext_hex"`
	NonceHex      string `json:"nonce_hex"`
	CiphertextHex string `json:"ciphertext_hex"`
}

// postAADVector proves PostAAD's exact encoding (#42).
type postAADVector struct {
	Name          string `json:"name"`
	GroupID       string `json:"group_id"`
	SortKey       string `json:"sort_key"`
	Generation    uint64 `json:"generation"`
	AADHex        string `json:"aad_hex"`
	KeyHex        string `json:"key_hex"`
	PlaintextHex  string `json:"plaintext_hex"`
	NonceHex      string `json:"nonce_hex"`
	CiphertextHex string `json:"ciphertext_hex"`
}

// commentAADVector proves CommentAAD's exact encoding (#44).
type commentAADVector struct {
	Name          string `json:"name"`
	PostID        string `json:"post_id"`
	Path          string `json:"path"`
	Generation    uint64 `json:"generation"`
	AADHex        string `json:"aad_hex"`
	KeyHex        string `json:"key_hex"`
	PlaintextHex  string `json:"plaintext_hex"`
	NonceHex      string `json:"nonce_hex"`
	CiphertextHex string `json:"ciphertext_hex"`
}

// reactionAADVector proves ReactionAAD's exact encoding (#46).
type reactionAADVector struct {
	Name          string `json:"name"`
	PostID        string `json:"post_id"`
	Target        string `json:"target"`
	ReactorID     string `json:"reactor_id"`
	Generation    uint64 `json:"generation"`
	AADHex        string `json:"aad_hex"`
	KeyHex        string `json:"key_hex"`
	PlaintextHex  string `json:"plaintext_hex"`
	NonceHex      string `json:"nonce_hex"`
	CiphertextHex string `json:"ciphertext_hex"`
}

// inviteCreationVector proves InviteCreationPayload's exact encoding (#38)
// -- the invite handshake's step-1 signed payload. Note there is no
// ephemeral_pubkey field: docs/DESIGN.md's now-resolved open question
// dropped it before this code was written.
type inviteCreationVector struct {
	Name         string `json:"name"`
	PrivateHex   string `json:"private_key_hex"`
	PublicHex    string `json:"public_key_hex"`
	InviteID     string `json:"invite_id"`
	GroupID      string `json:"group_id"`
	ExpiresAt    string `json:"expires_at"`
	PayloadHex   string `json:"payload_hex"`
	SignatureHex string `json:"signature_hex"`
}

// inviteAcceptanceVector proves InviteAcceptancePayload's exact encoding
// (#39) -- the invite handshake's step-2 signed payload, signed by the
// invitee under their own (freshly generated, not yet server-known) keys.
type inviteAcceptanceVector struct {
	Name                 string `json:"name"`
	PrivateHex           string `json:"private_key_hex"`
	PublicHex            string `json:"public_key_hex"`
	InviteID             string `json:"invite_id"`
	InvitedEd25519PubHex string `json:"invited_ed25519_pub_hex"`
	InvitedX25519PubHex  string `json:"invited_x25519_pub_hex"`
	PayloadHex           string `json:"payload_hex"`
	SignatureHex         string `json:"signature_hex"`
}

// joinRequestVector proves JoinRequestPayload's exact encoding (#72): the
// payload a requester signs, under their own keys, to ask to join a public
// group.
type joinRequestVector struct {
	Name                   string `json:"name"`
	PrivateHex             string `json:"private_key_hex"`
	PublicHex              string `json:"public_key_hex"`
	RequestID              string `json:"request_id"`
	GroupID                string `json:"group_id"`
	RequesterUserID        string `json:"requester_user_id"`
	RequesterEd25519PubHex string `json:"requester_ed25519_pub_hex"`
	RequesterX25519PubHex  string `json:"requester_x25519_pub_hex"`
	PayloadHex             string `json:"payload_hex"`
	SignatureHex           string `json:"signature_hex"`
}

// inviteMACVector proves DeriveInviteMACKey/ComputeInviteMAC's exact
// encoding (PR #146 round-1 review's blocking finding #1) -- the per-invite
// MAC that closes the gap plain signature verification leaves open. See
// crypto.DeriveInviteMACKey's own doc comment for the full reasoning.
type inviteMACVector struct {
	Name                 string `json:"name"`
	InviterSeedHex       string `json:"inviter_seed_hex"`
	InviteID             string `json:"invite_id"`
	InvitedEd25519PubHex string `json:"invited_ed25519_pub_hex"`
	InvitedX25519PubHex  string `json:"invited_x25519_pub_hex"`
	MACKeyHex            string `json:"mac_key_hex"`
	PayloadHex           string `json:"payload_hex"`
	MACHex               string `json:"mac_hex"`
}

type xwingWrapVector struct {
	Name            string `json:"name"`
	SeedHex         string `json:"seed_hex"`
	PublicKeyHex    string `json:"public_key_hex"`
	EncapsRandomHex string `json:"encaps_random_hex"`
	KEMCiphertext   string `json:"kem_ciphertext_hex"`
	SharedSecretHex string `json:"shared_secret_hex"`
	PlaintextHex    string `json:"plaintext_hex"`
	AADHex          string `json:"aad_hex"`
	NonceHex        string `json:"nonce_hex"`
	CiphertextHex   string `json:"ciphertext_hex"`
}

type compositeSignatureVector struct {
	Name                string `json:"name"`
	SeedHex             string `json:"seed_hex"`
	PublicKeyHex        string `json:"public_key_hex"`
	Context             string `json:"context"`
	MessageHex          string `json:"message_hex"`
	CompositeMessageHex string `json:"composite_message_hex"`
	SignatureHex        string `json:"signature_hex"`
}

type compositeRefusedKeyVector struct {
	Name         string `json:"name"`
	PublicKeyHex string `json:"public_key_hex"`
}

type vectorFile struct {
	Version              int                          `json:"version"`
	KDF                  []kdfVector                  `json:"kdf"`
	AEAD                 []aeadVector                 `json:"aead"`
	AEADNegative         []aeadNegativeVector         `json:"aead_negative"`
	Signing              []signingVector              `json:"signing"`
	SignedPayload        []signedPayloadVector        `json:"signed_payload"`
	Wrapping             []wrapVector                 `json:"wrapping"`
	XWingWrap            []xwingWrapVector            `json:"xwing_wrap"`
	CompositeSignature   []compositeSignatureVector   `json:"composite_signature"`
	CompositeRefusedKey  []compositeRefusedKeyVector  `json:"composite_refused_public_key"`
	GenkeyChain          []genkeyChainVector          `json:"genkey_chain"`
	Fingerprint          []fingerprintVector          `json:"fingerprint"`
	CredentialWrap       []credentialWrapVector       `json:"credential_wrap"`
	KeyBundle            []keyBundleVector            `json:"key_bundle"`
	TrustAnchor          []trustAnchorVector          `json:"trust_anchor"`
	RoleGrant            []roleGrantVector            `json:"role_grant"`
	SuccessorDesignation []successorDesignationVector `json:"successor_designation"`
	SuccessorClaim       []successorClaimVector       `json:"successor_claim"`
	RotationStart        []rotationStartVector        `json:"rotation_start"`
	RotationRekey        []rotationRekeyVector        `json:"rotation_rekey"`
	WrapRecord           []wrapRecordVector           `json:"wrap_record"`
	Admission            []admissionVector            `json:"admission"`
	Pin                  []pinVector                  `json:"pin"`
	Verification         []verificationVector         `json:"verification"`
	KeyRotation          []keyRotationVector          `json:"key_rotation"`
	HandoffWrap          []handoffWrapVector          `json:"handoff_wrap_aad"`
	MemberWrap           []memberWrapVector           `json:"member_wrap_aad"`
	GroupName            []groupNameVector            `json:"group_name_aad"`
	PostAAD              []postAADVector              `json:"post_aad"`
	CommentAAD           []commentAADVector           `json:"comment_aad"`
	ReactionAAD          []reactionAADVector          `json:"reaction_aad"`
	InviteCreation       []inviteCreationVector       `json:"invite_creation"`
	InviteAcceptance     []inviteAcceptanceVector     `json:"invite_acceptance"`
	InviteMAC            []inviteMACVector            `json:"invite_mac"`
	JoinRequest          []joinRequestVector          `json:"join_request"`
}

func main() {
	out := vectorFile{Version: 1}

	// --- KDF ---
	// Argon2id parameters match docs/DESIGN.md's stored values: m=64 MiB, t=3, p=1.
	{
		password := "correct horse battery staple"
		salt := fixedSeed("kdf-salt-1")[:16]
		m := uint32(64 * 1024) // KiB
		t := uint32(3)
		p := uint8(1)
		key := argon2.IDKey([]byte(password), salt, t, m, p, uint32(crypto.KeySize))
		out.KDF = append(out.KDF, kdfVector{
			Password: password,
			SaltHex:  hex.EncodeToString(salt),
			M:        m,
			T:        t,
			P:        p,
			KeyHex:   hex.EncodeToString(key),
		})
	}

	// --- AEAD ---
	{
		key := fixedSeed("aead-key-1")[:crypto.KeySize]
		nonce := fixedSeed("aead-nonce-1")[:crypto.NonceSize]
		plaintext := []byte("the group key rotates on member removal")
		aad := []byte("GROUP#g1:POST#2026-09-06#a1b2:gen3")
		ciphertext, err := crypto.EncryptWithNonce(key, nonce, plaintext, aad)
		if err != nil {
			panic(err)
		}
		out.AEAD = append(out.AEAD, aeadVector{
			Name:          "basic",
			KeyHex:        hex.EncodeToString(key),
			NonceHex:      hex.EncodeToString(nonce),
			PlaintextHex:  hex.EncodeToString(plaintext),
			AADHex:        hex.EncodeToString(aad),
			CiphertextHex: hex.EncodeToString(ciphertext),
		})
		out.AEADNegative = append(out.AEADNegative, aeadNegativeVector{
			Name:          "wrong_aad_must_fail",
			KeyHex:        hex.EncodeToString(key),
			NonceHex:      hex.EncodeToString(nonce),
			CiphertextHex: hex.EncodeToString(ciphertext),
			AADHex:        hex.EncodeToString(aad),
			WrongAADHex:   hex.EncodeToString([]byte("GROUP#g1:POST#2026-09-06#a1b2:gen4")),
		})
	}

	// --- Signing: one case per SigningContext ---
	{
		pub, priv := fixedEd25519Key("signing-key-1")
		contexts := []crypto.SigningContext{
			crypto.ContextLoginChallenge,
			crypto.ContextPost,
			crypto.ContextComment,
			crypto.ContextRoleGrant,
			crypto.ContextInvite,
			crypto.ContextTrustAnchor,
		}
		for _, ctx := range contexts {
			message := []byte("fixed test message for " + string(ctx))
			sig, err := crypto.Sign(priv, ctx, message)
			if err != nil {
				panic(err)
			}
			out.Signing = append(out.Signing, signingVector{
				Name:         string(ctx),
				PrivateHex:   hex.EncodeToString(priv),
				PublicHex:    hex.EncodeToString(pub),
				Context:      string(ctx),
				MessageHex:   hex.EncodeToString(message),
				SignatureHex: hex.EncodeToString(sig),
			})
		}
	}

	// --- SignedPayload: post and comment ---
	{
		pub, priv := fixedEd25519Key("payload-key-1")
		ciphertext := []byte("encrypted post body goes here")

		postPayload := crypto.SignedPayload("author-uuid-1", "group-uuid-1", "POST#2026-09-06#a1b2c3", 3, "2026-09-06", ciphertext)
		postSig, err := crypto.Sign(priv, crypto.ContextPost, postPayload)
		if err != nil {
			panic(err)
		}
		out.SignedPayload = append(out.SignedPayload, signedPayloadVector{
			Name:          "post",
			PrivateHex:    hex.EncodeToString(priv),
			PublicHex:     hex.EncodeToString(pub),
			Context:       string(crypto.ContextPost),
			AuthorUUID:    "author-uuid-1",
			GroupID:       "group-uuid-1",
			SortKey:       "POST#2026-09-06#a1b2c3",
			Generation:    3,
			UTCDay:        "2026-09-06",
			CiphertextHex: hex.EncodeToString(ciphertext),
			PayloadHex:    hex.EncodeToString(postPayload),
			SignatureHex:  hex.EncodeToString(postSig),
		})

		// Comments carry no day in their sort key (materialized path only),
		// so the UTC day here is load-bearing for the payload rather than
		// redundant with it — see docs/DESIGN.md:90-93.
		commentPayload := crypto.SignedPayload("author-uuid-1", "group-uuid-1", "CMT#0001", 3, "2026-09-06", ciphertext)
		commentSig, err := crypto.Sign(priv, crypto.ContextComment, commentPayload)
		if err != nil {
			panic(err)
		}
		out.SignedPayload = append(out.SignedPayload, signedPayloadVector{
			Name:          "comment",
			PrivateHex:    hex.EncodeToString(priv),
			PublicHex:     hex.EncodeToString(pub),
			Context:       string(crypto.ContextComment),
			AuthorUUID:    "author-uuid-1",
			GroupID:       "group-uuid-1",
			SortKey:       "CMT#0001",
			Generation:    3,
			UTCDay:        "2026-09-06",
			CiphertextHex: hex.EncodeToString(ciphertext),
			PayloadHex:    hex.EncodeToString(commentPayload),
			SignatureHex:  hex.EncodeToString(commentSig),
		})
	}

	// --- Wrapping ---
	{
		recipientPriv := fixedX25519Key("wrap-recipient-1")
		ephemeralPriv := fixedX25519Key("wrap-ephemeral-1")
		plaintext := fixedSeed("wrap-plaintext-1")[:crypto.KeySize]
		aad := []byte("GROUP#g1:GENKEY#000004")
		nonce := fixedSeed("wrap-nonce-1")[:crypto.NonceSize]

		wrapped, err := crypto.WrapWithEphemeralAndNonce(recipientPriv.PublicKey(), ephemeralPriv, nonce, plaintext, aad)
		if err != nil {
			panic(err)
		}
		out.Wrapping = append(out.Wrapping, wrapVector{
			Name:              "basic",
			RecipientPrivHex:  hex.EncodeToString(recipientPriv.Bytes()),
			RecipientPubHex:   hex.EncodeToString(recipientPriv.PublicKey().Bytes()),
			EphemeralPrivHex:  hex.EncodeToString(ephemeralPriv.Bytes()),
			EphemeralPubHex:   hex.EncodeToString(ephemeralPriv.PublicKey().Bytes()),
			PlaintextHex:      hex.EncodeToString(plaintext),
			AADHex:            hex.EncodeToString(aad),
			WrappedNonceHex:   hex.EncodeToString(wrapped.Nonce),
			WrappedCiphertext: hex.EncodeToString(wrapped.Ciphertext),
		})
	}

	// --- X-Wing hybrid wrap (#401) ---
	// Two recipients, two AADs. The web client checks these with
	// @noble/post-quantum's ml_kem768_x25519, an implementation independent
	// of this one, so they pin X-Wing itself as well as our wrap around it.
	for _, tc := range []struct{ name, label, aad string }{
		{"member_wrap", "xwing-1", "GROUP#g1:MEMBER#u1:GEN#000004"},
		{"genkey_link", "xwing-2", "GROUP#g2:GENKEY#000007"},
	} {
		k, err := crypto.XWingKeyFromSeed(fixedSeed(tc.label + "-seed"))
		if err != nil {
			panic(err)
		}
		random := append(fixedSeed(tc.label+"-mlkem-coins"), fixedSeed(tc.label+"-x25519-ephemeral")...)
		plaintext := fixedSeed(tc.label + "-plaintext")[:crypto.KeySize]
		nonce := fixedSeed(tc.label + "-nonce")[:crypto.NonceSize]
		w, err := crypto.HybridWrapDeterministic(k.PublicKey, random, nonce, plaintext, []byte(tc.aad))
		if err != nil {
			panic(err)
		}
		ss, err := k.Decapsulate(w.KEMCiphertext)
		if err != nil {
			panic(err)
		}
		out.XWingWrap = append(out.XWingWrap, xwingWrapVector{
			Name:            tc.name,
			SeedHex:         hex.EncodeToString(k.Seed),
			PublicKeyHex:    hex.EncodeToString(k.PublicKey),
			EncapsRandomHex: hex.EncodeToString(random),
			KEMCiphertext:   hex.EncodeToString(w.KEMCiphertext),
			SharedSecretHex: hex.EncodeToString(ss),
			PlaintextHex:    hex.EncodeToString(plaintext),
			AADHex:          hex.EncodeToString([]byte(tc.aad)),
			NonceHex:        hex.EncodeToString(w.Nonce),
			CiphertextHex:   hex.EncodeToString(w.Ciphertext),
		})
	}

	// --- Composite Ed25519 + ML-DSA-65 signature (#405) ---
	// The ML-DSA half is signed deterministically so the bytes are fixed;
	// production signing is hedged. The web suite checks these against
	// noble's ed25519 and ml_dsa65, independent implementations.
	for _, tc := range []struct {
		name, label string
		ctx         crypto.SigningContext
		message     []byte
	}{
		{"post", "composite-1", crypto.ContextPost, []byte("a post payload")},
		{"login_challenge", "composite-2", crypto.ContextLoginChallenge, fixedSeed("composite-2-nonce")},
	} {
		k, err := crypto.CompositeSigningKeyFromSeed(fixedSeed(tc.label + "-seed"))
		if err != nil {
			panic(err)
		}
		sig, err := crypto.CompositeSignDeterministic(k, tc.ctx, tc.message)
		if err != nil {
			panic(err)
		}
		out.CompositeSignature = append(out.CompositeSignature, compositeSignatureVector{
			Name:                tc.name,
			SeedHex:             hex.EncodeToString(k.Seed),
			PublicKeyHex:        hex.EncodeToString(k.PublicKey),
			Context:             string(tc.ctx),
			MessageHex:          hex.EncodeToString(tc.message),
			CompositeMessageHex: hex.EncodeToString(crypto.CompositeMessage(tc.ctx, tc.message)),
			SignatureHex:        hex.EncodeToString(sig),
		})
	}

	// --- Composite public keys both sides must refuse (review of #410) ---
	// A real ML-DSA-65 half with an Ed25519 half that is small order or not
	// canonically encoded. Go's ParseCompositePublicKey and the web's
	// isValidCompositePublicKey must both refuse every one.
	{
		k, err := crypto.CompositeSigningKeyFromSeed(fixedSeed("composite-refused-seed"))
		if err != nil {
			panic(err)
		}
		for _, tc := range []struct{ name, edHex string }{
			{"identity", "0100000000000000000000000000000000000000000000000000000000000000"},
			{"order_2", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
			{"order_4", "0000000000000000000000000000000000000000000000000000000000000000"},
			{"order_8", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"},
			{"identity_noncanonical", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
			{"large_order_noncanonical", "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
		} {
			ed, err := hex.DecodeString(tc.edHex)
			if err != nil {
				panic(err)
			}
			out.CompositeRefusedKey = append(out.CompositeRefusedKey, compositeRefusedKeyVector{
				Name:         tc.name,
				PublicKeyHex: hex.EncodeToString(append(ed, k.PublicKey[32:]...)),
			})
		}
	}

	// --- Credential wrap AAD (#30) ---
	// Two vectors under the SAME userID and key material, differing only in
	// which copy -- proving CredentialWrapAAD produces genuinely different
	// AAD (and therefore a genuinely different ciphertext) for PROFILE vs.
	// RECOVERY, not just a string that happens to round-trip through one
	// path. This is what a relocation between the two items would need to
	// survive, per docs/DESIGN.md's AAD table.
	{
		userID := "11111111-2222-3333-4444-555555555555"
		key := fixedSeed("credential-wrap-key-1")[:crypto.KeySize]
		plaintext := fixedSeed("credential-wrap-plaintext-1")

		for _, tc := range []struct {
			name       string
			copy       crypto.CredentialCopy
			nonceLabel string
		}{
			{"profile", crypto.CredentialCopyProfile, "credential-wrap-nonce-profile-1"},
			{"recovery", crypto.CredentialCopyRecovery, "credential-wrap-nonce-recovery-1"},
		} {
			aad := crypto.CredentialWrapAAD(userID, tc.copy)
			nonce := fixedSeed(tc.nonceLabel)[:crypto.NonceSize]
			ciphertext, err := crypto.EncryptWithNonce(key, nonce, plaintext, aad)
			if err != nil {
				panic(err)
			}
			out.CredentialWrap = append(out.CredentialWrap, credentialWrapVector{
				Name:          tc.name,
				UserID:        userID,
				Copy:          string(tc.copy),
				AADHex:        hex.EncodeToString(aad),
				KeyHex:        hex.EncodeToString(key),
				PlaintextHex:  hex.EncodeToString(plaintext),
				NonceHex:      hex.EncodeToString(nonce),
				CiphertextHex: hex.EncodeToString(ciphertext),
			})
		}
	}

	// --- Key bundle encoding (#33; version 2, #402/#406) ---
	// The composite signing seed and the X-Wing wrapping seed.
	{
		bundle := crypto.KeyBundle{
			SigningSeed:  fixedSeed("keybundle-v2-signing-1"),
			WrappingSeed: fixedSeed("keybundle-v2-wrapping-1"),
		}
		encoded, err := crypto.EncodeKeyBundle(bundle)
		if err != nil {
			panic(err)
		}
		out.KeyBundle = append(out.KeyBundle, keyBundleVector{
			Name:            "basic",
			SigningSeedHex:  hex.EncodeToString(bundle.SigningSeed),
			WrappingSeedHex: hex.EncodeToString(bundle.WrappingSeed),
			EncodedHex:      hex.EncodeToString(encoded),
		})
	}

	// --- GENKEY chain link (the #20-named negative vector) ---
	{
		genN := fixedSeed("genkey-n-1")[:crypto.KeySize]
		genNPlus1 := fixedSeed("genkey-n+1-1")[:crypto.KeySize]
		aad := crypto.GenKeyAAD("g1", 1)
		nonce := fixedSeed("genkey-link-nonce-1")[:crypto.NonceSize]
		ciphertext, err := crypto.EncryptWithNonce(genNPlus1, nonce, genN, aad)
		if err != nil {
			panic(err)
		}
		out.GenkeyChain = append(out.GenkeyChain, genkeyChainVector{
			Name:            "gen_n_under_gen_n_plus_1",
			GroupID:         "g1",
			Generation:      1,
			GenNKeyHex:      hex.EncodeToString(genN),
			GenNPlus1KeyHex: hex.EncodeToString(genNPlus1),
			AADHex:          hex.EncodeToString(aad),
			LinkNonceHex:    hex.EncodeToString(nonce),
			LinkCiphertext:  hex.EncodeToString(ciphertext),
			ForwardMustFail: true,
		})
	}

	// --- Fingerprint (v2: composite signing key + X-Wing wrapping key) ---
	{
		sign, err := crypto.CompositeSigningKeyFromSeed(fixedSeed("fingerprint-v2-signing-1"))
		if err != nil {
			panic(err)
		}
		wrap, err := crypto.XWingKeyFromSeed(fixedSeed("fingerprint-v2-wrapping-1"))
		if err != nil {
			panic(err)
		}
		fp, err := crypto.Fingerprint(sign.PublicKey, wrap.PublicKey)
		if err != nil {
			panic(err)
		}
		out.Fingerprint = append(out.Fingerprint, fingerprintVector{
			Name:           "basic",
			SigningPubHex:  hex.EncodeToString(sign.PublicKey),
			WrappingPubHex: hex.EncodeToString(wrap.PublicKey),
			Fingerprint:    fp,
		})
	}

	// --- Trust anchor (#34) ---
	{
		pub, priv := fixedEd25519Key("trust-anchor-key-1")
		creatorUUID := "creator-uuid-1"
		groupID := "group-uuid-2"

		payload := crypto.TrustAnchorPayload(creatorUUID, pub, groupID)
		sig, err := crypto.Sign(priv, crypto.ContextTrustAnchor, payload)
		if err != nil {
			panic(err)
		}
		out.TrustAnchor = append(out.TrustAnchor, trustAnchorVector{
			Name:         "basic",
			PrivateHex:   hex.EncodeToString(priv),
			PublicHex:    hex.EncodeToString(pub),
			CreatorUUID:  creatorUUID,
			GroupID:      groupID,
			PayloadHex:   hex.EncodeToString(payload),
			SignatureHex: hex.EncodeToString(sig),
		})
	}

	// --- Pin (#63): same key set listed in two orders, one payload ---
	{
		pub, priv := fixedEd25519Key("pin-key-1")
		pinned1, _ := fixedEd25519Key("pin-target-key-1")
		pinned2, _ := fixedEd25519Key("pin-target-key-2")
		wrapping := sha256.Sum256([]byte("pin-wrapping-key"))
		pinnerUUID := "pinner-uuid-1"
		pinnedUUID := "pinned-uuid-1"
		orders := []struct {
			name  string
			keys  [][]byte
			epoch uint64
		}{
			{"two_keys", [][]byte{pinned1, pinned2}, 1},
			{"two_keys_reordered", [][]byte{pinned2, pinned1}, 1},
			{"one_key", [][]byte{pinned1}, 0},
			// Same keys as two_keys but a different epoch: the epoch is signed.
			{"two_keys_epoch_2", [][]byte{pinned1, pinned2}, 2},
		}
		for _, o := range orders {
			payload := crypto.PinPayload(pinnerUUID, pinnedUUID, pub, wrapping[:], o.keys, o.epoch, "2026-10-21")
			sig, err := crypto.Sign(priv, crypto.ContextPin, payload)
			if err != nil {
				panic(err)
			}
			hexKeys := make([]string, 0, len(o.keys))
			for _, k := range o.keys {
				hexKeys = append(hexKeys, hex.EncodeToString(k))
			}
			out.Pin = append(out.Pin, pinVector{
				Name:              o.name,
				PrivateHex:        hex.EncodeToString(priv),
				PublicHex:         hex.EncodeToString(pub),
				PinnerUUID:        pinnerUUID,
				PinnedUUID:        pinnedUUID,
				WrappingPublicHex: hex.EncodeToString(wrapping[:]),
				SigningKeysHex:    hexKeys,
				KeyEpoch:          o.epoch,
				SignedDay:         "2026-10-21",
				PayloadHex:        hex.EncodeToString(payload),
				SignatureHex:      hex.EncodeToString(sig),
			})
		}
	}

	// --- Verification (#65): two different verified users, so a payload
	// cannot be mistaken for another user's ---
	{
		pub, priv := fixedEd25519Key("verification-key-1")
		for _, tc := range []struct{ name, seed, verified string }{
			{"first_user", "verification-target-1", "verified-uuid-1"},
			{"second_user", "verification-target-2", "verified-uuid-2"},
		} {
			// The verified user's keys are composite + X-Wing (#402/#406), so
			// the fingerprint is a real v2 one. The verifier still signs with
			// Ed25519 until #407.
			targetSignKey, err := crypto.CompositeSigningKeyFromSeed(fixedSeed(tc.seed))
			if err != nil {
				panic(err)
			}
			targetWrapKey, err := crypto.XWingKeyFromSeed(fixedSeed(tc.seed + "-wrapping"))
			if err != nil {
				panic(err)
			}
			targetSign, targetWrap := targetSignKey.PublicKey, targetWrapKey.PublicKey
			fp, err := crypto.Fingerprint(targetSign, targetWrap)
			if err != nil {
				panic(err)
			}
			payload := crypto.VerificationPayload("verifier-uuid-1", tc.verified, pub, fp, "2026-10-21")
			sig, err := crypto.Sign(priv, crypto.ContextVerification, payload)
			if err != nil {
				panic(err)
			}
			out.Verification = append(out.Verification, verificationVector{
				Name:            tc.name,
				PrivateHex:      hex.EncodeToString(priv),
				PublicHex:       hex.EncodeToString(pub),
				VerifierUUID:    "verifier-uuid-1",
				VerifiedUUID:    tc.verified,
				VerifiedSignHex: hex.EncodeToString(targetSign),
				VerifiedWrapHex: hex.EncodeToString(targetWrap),
				Fingerprint:     fp,
				SignedDay:       "2026-10-21",
				PayloadHex:      hex.EncodeToString(payload),
				SignatureHex:    hex.EncodeToString(sig),
			})
		}
	}

	// --- Key rotation (#62): with a roster, and with an empty one ---
	{
		userUUID := "rotating-uuid-1"
		oldPub, oldPriv := fixedEd25519Key("rotation-old-signing")
		newPub, newPriv := fixedEd25519Key("rotation-new-signing")
		oldWrap := fixedX25519Key("rotation-old-wrapping").PublicKey().Bytes()
		newWrap := fixedX25519Key("rotation-new-wrapping").PublicKey().Bytes()
		sigA := fixedSeed("rotation-roster-sig-a")
		sigB := fixedSeed("rotation-roster-sig-b")
		cases := []struct {
			name  string
			epoch uint64
			rows  []rosterRow
			sigs  [][]byte
		}{
			{"with_roster", 0, []rosterRow{{SK: "PIN#pinned-uuid-1"}, {SK: "VERIFIED#verified-uuid-1"}}, [][]byte{sigA, sigB}},
			{"empty_roster", 3, nil, nil},
		}
		for _, c := range cases {
			var entries [][]byte
			for i := range c.rows {
				id := crypto.RosterEntryID(c.rows[i].SK, c.sigs[i])
				c.rows[i].SignatureHex = hex.EncodeToString(c.sigs[i])
				c.rows[i].EntryIDHex = hex.EncodeToString(id)
				entries = append(entries, id)
			}
			digest := crypto.RosterDigest(entries)
			payload := crypto.KeyRotationPayload(userUUID, oldPub, oldWrap, newPub, newWrap, "2026-10-21", c.epoch, digest)
			oldSig, err := crypto.Sign(oldPriv, crypto.ContextKeyRotation, payload)
			if err != nil {
				panic(err)
			}
			newSig, err := crypto.Sign(newPriv, crypto.ContextKeyRotation, payload)
			if err != nil {
				panic(err)
			}
			out.KeyRotation = append(out.KeyRotation, keyRotationVector{
				Name:            c.name,
				UserUUID:        userUUID,
				OldPrivateHex:   hex.EncodeToString(oldPriv),
				OldSigningHex:   hex.EncodeToString(oldPub),
				OldWrappingHex:  hex.EncodeToString(oldWrap),
				NewPrivateHex:   hex.EncodeToString(newPriv),
				NewSigningHex:   hex.EncodeToString(newPub),
				NewWrappingHex:  hex.EncodeToString(newWrap),
				UTCDay:          "2026-10-21",
				KeyEpoch:        c.epoch,
				RosterRows:      c.rows,
				RosterDigestHex: hex.EncodeToString(digest),
				PayloadHex:      hex.EncodeToString(payload),
				OldSignatureHex: hex.EncodeToString(oldSig),
				NewSignatureHex: hex.EncodeToString(newSig),
			})
		}
	}

	// --- Handoff wrap AAD (#62): two groups, same user and generation ---
	{
		userUUID := "rotating-uuid-1"
		newWrap := fixedX25519Key("rotation-new-wrapping").PublicKey().Bytes()
		for _, tc := range []struct {
			name, groupID string
			generation    uint64
		}{
			{"group_a", "group-uuid-a", 4},
			{"group_b", "group-uuid-b", 4},
		} {
			key := fixedSeed("handoff-wrap-key-" + tc.name)[:crypto.KeySize]
			plaintext := fixedSeed("handoff-wrap-plaintext-" + tc.name)[:crypto.KeySize]
			nonce := fixedSeed("handoff-wrap-nonce-" + tc.name)[:crypto.NonceSize]
			aad := crypto.HandoffWrapAAD(userUUID, tc.groupID, tc.generation, newWrap)
			ciphertext, err := crypto.EncryptWithNonce(key, nonce, plaintext, aad)
			if err != nil {
				panic(err)
			}
			out.HandoffWrap = append(out.HandoffWrap, handoffWrapVector{
				Name:                 tc.name,
				UserUUID:             userUUID,
				GroupID:              tc.groupID,
				Generation:           tc.generation,
				NewWrappingPublicHex: hex.EncodeToString(newWrap),
				AADHex:               hex.EncodeToString(aad),
				KeyHex:               hex.EncodeToString(key),
				PlaintextHex:         hex.EncodeToString(plaintext),
				NonceHex:             hex.EncodeToString(nonce),
				CiphertextHex:        hex.EncodeToString(ciphertext),
			})
		}
	}

	// --- Role grant (#34): root grant (empty ref) and a non-root grant ---
	{
		pub, priv := fixedEd25519Key("role-grant-key-1")
		groupID := "group-uuid-2"
		creatorUUID := "creator-uuid-1"

		rootGrantSortKey := "GRANT#" + creatorUUID + "#2026-09-06#f0e1d2c3b4a59687"
		rootPayload := crypto.RoleGrantPayload(groupID, creatorUUID, "admin", rootGrantSortKey, "")
		rootSig, err := crypto.Sign(priv, crypto.ContextRoleGrant, rootPayload)
		if err != nil {
			panic(err)
		}
		out.RoleGrant = append(out.RoleGrant, roleGrantVector{
			Name:            "root",
			PrivateHex:      hex.EncodeToString(priv),
			PublicHex:       hex.EncodeToString(pub),
			GroupID:         groupID,
			SubjectUUID:     creatorUUID,
			Role:            "admin",
			GrantSortKey:    rootGrantSortKey,
			GrantorGrantRef: "",
			PayloadHex:      hex.EncodeToString(rootPayload),
			SignatureHex:    hex.EncodeToString(rootSig),
		})

		subjectUUID := "member-uuid-1"
		grantRef := "GRANT#" + creatorUUID + "#2026-09-06#a1b2c3d4e5f6a1b2"
		nonRootGrantSortKey := "GRANT#" + subjectUUID + "#2026-09-07#1122334455667788"
		nonRootPayload := crypto.RoleGrantPayload(groupID, subjectUUID, "member", nonRootGrantSortKey, grantRef)
		nonRootSig, err := crypto.Sign(priv, crypto.ContextRoleGrant, nonRootPayload)
		if err != nil {
			panic(err)
		}
		out.RoleGrant = append(out.RoleGrant, roleGrantVector{
			Name:            "non_root",
			PrivateHex:      hex.EncodeToString(priv),
			PublicHex:       hex.EncodeToString(pub),
			GroupID:         groupID,
			SubjectUUID:     subjectUUID,
			Role:            "member",
			GrantSortKey:    nonRootGrantSortKey,
			GrantorGrantRef: grantRef,
			PayloadHex:      hex.EncodeToString(nonRootPayload),
			SignatureHex:    hex.EncodeToString(nonRootSig),
		})
	}

	// --- Rotation start (#178) ---
	{
		removerPub, removerPriv := fixedEd25519Key("rotation-start-remover-1")
		groupID := "group-uuid-3"
		removerUUID := "remover-uuid-1"
		subjectUUID := "subject-uuid-1"
		payload := crypto.RotationStartPayload(groupID, removerUUID, subjectUUID, 3)
		sig, err := crypto.Sign(removerPriv, crypto.ContextRotationStart, payload)
		if err != nil {
			panic(err)
		}
		out.RotationStart = append(out.RotationStart, rotationStartVector{
			Name:         "generation 3",
			PrivateHex:   hex.EncodeToString(removerPriv),
			PublicHex:    hex.EncodeToString(removerPub),
			GroupID:      groupID,
			RemoverUUID:  removerUUID,
			SubjectUUID:  subjectUUID,
			Generation:   3,
			PayloadHex:   hex.EncodeToString(payload),
			SignatureHex: hex.EncodeToString(sig),
		})
	}

	// --- Rotation re-key (#62) ---
	{
		adminPub, adminPriv := fixedEd25519Key("rotation-rekey-admin-1")
		groupID := "group-uuid-5"
		adminUUID := "admin-uuid-1"
		memberUUID := "member-uuid-1"
		for _, tc := range []struct{ name, member, reason string }{
			{"self", adminUUID, crypto.RekeyReasonSelf},
			{"approval", memberUUID, crypto.RekeyReasonApproval},
		} {
			payload := crypto.RotationRekeyPayload(groupID, adminUUID, tc.member, 4, tc.reason)
			sig, err := crypto.Sign(adminPriv, crypto.ContextRotationRekey, payload)
			if err != nil {
				panic(err)
			}
			out.RotationRekey = append(out.RotationRekey, rotationRekeyVector{
				Name:         tc.name,
				PrivateHex:   hex.EncodeToString(adminPriv),
				PublicHex:    hex.EncodeToString(adminPub),
				GroupID:      groupID,
				AdminUUID:    adminUUID,
				MemberUUID:   tc.member,
				Generation:   4,
				Reason:       tc.reason,
				PayloadHex:   hex.EncodeToString(payload),
				SignatureHex: hex.EncodeToString(sig),
			})
		}
	}

	// --- Wrap record (#280) ---
	{
		wrapperPub, wrapperPriv := fixedEd25519Key("wrap-record-wrapper-1")
		groupID := "group-uuid-6"
		wrapperUUID := "wrapper-uuid-1"
		memberUUID := "member-uuid-2"
		for _, tc := range []struct {
			name, member, reason string
			epoch                uint64
		}{
			{"self", wrapperUUID, crypto.RekeyReasonSelf, 2},
			{"approval", memberUUID, crypto.RekeyReasonApproval, 3},
		} {
			payload := crypto.WrapRecordPayload(groupID, wrapperUUID, tc.member, 5, tc.epoch, tc.reason, "2026-10-27")
			sig, err := crypto.Sign(wrapperPriv, crypto.ContextWrapRecord, payload)
			if err != nil {
				panic(err)
			}
			out.WrapRecord = append(out.WrapRecord, wrapRecordVector{
				Name:         tc.name,
				PrivateHex:   hex.EncodeToString(wrapperPriv),
				PublicHex:    hex.EncodeToString(wrapperPub),
				GroupID:      groupID,
				WrapperUUID:  wrapperUUID,
				MemberUUID:   tc.member,
				Generation:   5,
				KeyEpoch:     tc.epoch,
				Reason:       tc.reason,
				Day:          "2026-10-27",
				PayloadHex:   hex.EncodeToString(payload),
				SignatureHex: hex.EncodeToString(sig),
			})
		}
	}

	// --- Admission (#178) ---
	{
		inviterPub, inviterPriv := fixedEd25519Key("admission-inviter-1")
		inviteePub, _ := fixedEd25519Key("admission-invitee-1")
		inviteeX := fixedX25519Key("admission-invitee-1").PublicKey().Bytes()
		groupID := "group-uuid-4"
		inviterUUID := "inviter-uuid-1"
		inviteeUUID := "invitee-uuid-1"
		inviteID := "invite-uuid-1"
		day := "2026-10-07"
		grantRef := "GRANT#" + inviterUUID + "#2026-09-06#a1b2c3d4e5f6a1b2"
		// The inviter's grant ref is signed, so a different ref (here the
		// creator's root grant) must produce a different payload.
		rootRef := "GRANT#" + inviterUUID + "#2026-09-01#0f1e2d3c4b5a6978"
		// The generation is signed too, so the same record at another
		// generation must produce a different payload.
		for _, tc := range []struct {
			name, ref  string
			generation int64
		}{
			{"inviter holds a promoted grant", grantRef, 0},
			{"inviter is the creator (root grant ref)", rootRef, 0},
			{"admitted under a rotated group key", grantRef, 3},
		} {
			payload := crypto.AdmissionPayload(groupID, inviterUUID, inviteeUUID, inviteePub, inviteeX, inviteID, tc.ref, day, tc.generation)
			sig, err := crypto.Sign(inviterPriv, crypto.ContextAdmission, payload)
			if err != nil {
				panic(err)
			}
			out.Admission = append(out.Admission, admissionVector{
				Name:            tc.name,
				PrivateHex:      hex.EncodeToString(inviterPriv),
				PublicHex:       hex.EncodeToString(inviterPub),
				GroupID:         groupID,
				InviterUUID:     inviterUUID,
				InviteeUUID:     inviteeUUID,
				InviteeEdHex:    hex.EncodeToString(inviteePub),
				InviteeXHex:     hex.EncodeToString(inviteeX),
				InviteID:        inviteID,
				InviterGrantRef: tc.ref,
				Day:             day,
				Generation:      tc.generation,
				PayloadHex:      hex.EncodeToString(payload),
				SignatureHex:    hex.EncodeToString(sig),
			})
		}
	}

	// --- Successor designation and claim (#161) ---
	{
		adminPub, adminPriv := fixedEd25519Key("successor-designation-admin-1")
		groupID := "group-uuid-2"
		adminUUID := "admin-uuid-1"
		successorUUID := "successor-uuid-1"
		adminGrantRef := "GRANT#" + adminUUID + "#2026-09-06#a1b2c3d4e5f6a1b2"

		designationSortKey := "DESIGNATION#" + adminUUID + "#2026-09-10#0a1b2c3d4e5f6071"
		payload := crypto.SuccessorDesignationPayload(groupID, adminUUID, successorUUID, 90, designationSortKey, adminGrantRef)
		sig, err := crypto.Sign(adminPriv, crypto.ContextSuccessorDesignation, payload)
		if err != nil {
			panic(err)
		}
		out.SuccessorDesignation = append(out.SuccessorDesignation, successorDesignationVector{
			Name:               "named",
			PrivateHex:         hex.EncodeToString(adminPriv),
			PublicHex:          hex.EncodeToString(adminPub),
			GroupID:            groupID,
			AdminUUID:          adminUUID,
			SuccessorUUID:      successorUUID,
			PeriodDays:         90,
			DesignationSortKey: designationSortKey,
			AdminGrantRef:      adminGrantRef,
			PayloadHex:         hex.EncodeToString(payload),
			SignatureHex:       hex.EncodeToString(sig),
		})

		revokeSortKey := "DESIGNATION#" + adminUUID + "#2026-09-12#7f6e5d4c3b2a1908"
		revokePayload := crypto.SuccessorDesignationPayload(groupID, adminUUID, "", 30, revokeSortKey, adminGrantRef)
		revokeSig, err := crypto.Sign(adminPriv, crypto.ContextSuccessorDesignation, revokePayload)
		if err != nil {
			panic(err)
		}
		out.SuccessorDesignation = append(out.SuccessorDesignation, successorDesignationVector{
			Name:               "revocation",
			PrivateHex:         hex.EncodeToString(adminPriv),
			PublicHex:          hex.EncodeToString(adminPub),
			GroupID:            groupID,
			AdminUUID:          adminUUID,
			SuccessorUUID:      "",
			PeriodDays:         30,
			DesignationSortKey: revokeSortKey,
			AdminGrantRef:      adminGrantRef,
			PayloadHex:         hex.EncodeToString(revokePayload),
			SignatureHex:       hex.EncodeToString(revokeSig),
		})

		succPub, succPriv := fixedEd25519Key("successor-claim-1")
		claimSortKey := "GRANT#" + successorUUID + "#2026-12-09#1122334455667788"
		claimPayload := crypto.SuccessorClaimPayload(groupID, successorUUID, designationSortKey, claimSortKey)
		claimSig, err := crypto.Sign(succPriv, crypto.ContextSuccessorClaim, claimPayload)
		if err != nil {
			panic(err)
		}
		out.SuccessorClaim = append(out.SuccessorClaim, successorClaimVector{
			Name:               "claim",
			PrivateHex:         hex.EncodeToString(succPriv),
			PublicHex:          hex.EncodeToString(succPub),
			GroupID:            groupID,
			SuccessorUUID:      successorUUID,
			DesignationSortKey: designationSortKey,
			ClaimSortKey:       claimSortKey,
			PayloadHex:         hex.EncodeToString(claimPayload),
			SignatureHex:       hex.EncodeToString(claimSig),
		})
	}

	// --- Member wrap AAD (#34) ---
	{
		groupID := "group-uuid-2"
		memberUUID := "member-uuid-1"
		var generation uint64 = 0
		key := fixedSeed("member-wrap-key-1")[:crypto.KeySize]
		plaintext := fixedSeed("member-wrap-plaintext-1")[:crypto.KeySize]
		nonce := fixedSeed("member-wrap-nonce-1")[:crypto.NonceSize]

		aad := crypto.MemberWrapAAD(groupID, memberUUID, generation)
		ciphertext, err := crypto.EncryptWithNonce(key, nonce, plaintext, aad)
		if err != nil {
			panic(err)
		}
		out.MemberWrap = append(out.MemberWrap, memberWrapVector{
			Name:          "generation_0",
			GroupID:       groupID,
			MemberUUID:    memberUUID,
			Generation:    generation,
			AADHex:        hex.EncodeToString(aad),
			KeyHex:        hex.EncodeToString(key),
			PlaintextHex:  hex.EncodeToString(plaintext),
			NonceHex:      hex.EncodeToString(nonce),
			CiphertextHex: hex.EncodeToString(ciphertext),
		})
	}

	// --- Group name AAD (#34) ---
	{
		groupID := "group-uuid-2"
		var generation uint64 = 0
		key := fixedSeed("group-name-key-1")[:crypto.KeySize]

		for _, tc := range []struct {
			name       string
			field      crypto.GroupTextField
			plaintext  []byte
			nonceLabel string
		}{
			{"name", crypto.GroupNameField, []byte("Book Club"), "group-name-nonce-name-1"},
			{"description", crypto.GroupDescriptionField, []byte("We read books"), "group-name-nonce-description-1"},
		} {
			aad := crypto.GroupNameAAD(groupID, tc.field, generation)
			nonce := fixedSeed(tc.nonceLabel)[:crypto.NonceSize]
			ciphertext, err := crypto.EncryptWithNonce(key, nonce, tc.plaintext, aad)
			if err != nil {
				panic(err)
			}
			out.GroupName = append(out.GroupName, groupNameVector{
				Name:          tc.name,
				GroupID:       groupID,
				Field:         string(tc.field),
				Generation:    generation,
				AADHex:        hex.EncodeToString(aad),
				KeyHex:        hex.EncodeToString(key),
				PlaintextHex:  hex.EncodeToString(tc.plaintext),
				NonceHex:      hex.EncodeToString(nonce),
				CiphertextHex: hex.EncodeToString(ciphertext),
			})
		}
	}

	// --- Post AAD (#42) ---
	{
		groupID := "group-uuid-2"
		key := fixedSeed("post-aad-key-1")[:crypto.KeySize]
		for _, tc := range []struct {
			name       string
			sortKey    string
			generation uint64
			nonceLabel string
		}{
			{"generation_0", "POST#2026-10-28#00112233445566ff", 0, "post-aad-nonce-0"},
			{"generation_3", "POST#2026-10-28#00112233445566ff", 3, "post-aad-nonce-3"},
		} {
			plaintext := []byte(`{"title":"Hello","body":"First post","at":"2026-10-28T12:34:56.789Z"}`)
			aad := crypto.PostAAD(groupID, tc.sortKey, tc.generation)
			nonce := fixedSeed(tc.nonceLabel)[:crypto.NonceSize]
			ciphertext, err := crypto.EncryptWithNonce(key, nonce, plaintext, aad)
			if err != nil {
				panic(err)
			}
			out.PostAAD = append(out.PostAAD, postAADVector{
				Name:          tc.name,
				GroupID:       groupID,
				SortKey:       tc.sortKey,
				Generation:    tc.generation,
				AADHex:        hex.EncodeToString(aad),
				KeyHex:        hex.EncodeToString(key),
				PlaintextHex:  hex.EncodeToString(plaintext),
				NonceHex:      hex.EncodeToString(nonce),
				CiphertextHex: hex.EncodeToString(ciphertext),
			})
		}
	}

	// --- Comment and reaction AAD (#44, #46) ---
	// These two were first written into vectors.json by hand (#303, #309), so their key and nonce are the
	// literal sequences those files hold (0x40.. and 0x01..), not fixedSeed output: the generator must
	// reproduce the committed file, and a changed input here would change every ciphertext below.
	{
		postID := "group-uuid-2#2026-10-28#00112233445566ff"
		key := make([]byte, crypto.KeySize)
		for i := range key {
			key[i] = 0x40 + byte(i)
		}
		nonce := make([]byte, crypto.NonceSize)
		for i := range nonce {
			nonce[i] = 0x01 + byte(i)
		}
		for _, tc := range []struct {
			name       string
			path       string
			generation uint64
		}{
			{"top_level_generation_0", "0001", 0},
			{"nested_generation_3", "0003.0001.0002", 3},
		} {
			plaintext := []byte("a reply that says hello")
			aad := crypto.CommentAAD(postID, tc.path, tc.generation)
			ciphertext, err := crypto.EncryptWithNonce(key, nonce, plaintext, aad)
			if err != nil {
				panic(err)
			}
			out.CommentAAD = append(out.CommentAAD, commentAADVector{
				Name:          tc.name,
				PostID:        postID,
				Path:          tc.path,
				Generation:    tc.generation,
				AADHex:        hex.EncodeToString(aad),
				KeyHex:        hex.EncodeToString(key),
				PlaintextHex:  hex.EncodeToString(plaintext),
				NonceHex:      hex.EncodeToString(nonce),
				CiphertextHex: hex.EncodeToString(ciphertext),
			})
		}
		for _, tc := range []struct {
			name       string
			target     string
			reactorID  string
			generation uint64
			plaintext  byte
		}{
			{"post_level_generation_0", "0000", "user-uuid-1", 0, 0x01},
			{"nested_comment_generation_3", "0003.0001.0002", "user-uuid-2", 3, 0x07},
		} {
			plaintext := []byte{tc.plaintext}
			aad := crypto.ReactionAAD(postID, tc.target, tc.reactorID, tc.generation)
			ciphertext, err := crypto.EncryptWithNonce(key, nonce, plaintext, aad)
			if err != nil {
				panic(err)
			}
			out.ReactionAAD = append(out.ReactionAAD, reactionAADVector{
				Name:          tc.name,
				PostID:        postID,
				Target:        tc.target,
				ReactorID:     tc.reactorID,
				Generation:    tc.generation,
				AADHex:        hex.EncodeToString(aad),
				KeyHex:        hex.EncodeToString(key),
				PlaintextHex:  hex.EncodeToString(plaintext),
				NonceHex:      hex.EncodeToString(nonce),
				CiphertextHex: hex.EncodeToString(ciphertext),
			})
		}
	}

	// --- Invite creation (#38) ---
	{
		pub, priv := fixedEd25519Key("invite-creation-key-1")
		inviteID := "invite-uuid-1"
		groupID := "group-uuid-2"
		expiresAt := "2026-09-13T00:00:00Z"

		payload := crypto.InviteCreationPayload(inviteID, groupID, pub, expiresAt)
		sig, err := crypto.Sign(priv, crypto.ContextInvite, payload)
		if err != nil {
			panic(err)
		}
		out.InviteCreation = append(out.InviteCreation, inviteCreationVector{
			Name:         "basic",
			PrivateHex:   hex.EncodeToString(priv),
			PublicHex:    hex.EncodeToString(pub),
			InviteID:     inviteID,
			GroupID:      groupID,
			ExpiresAt:    expiresAt,
			PayloadHex:   hex.EncodeToString(payload),
			SignatureHex: hex.EncodeToString(sig),
		})
	}

	// --- Invite acceptance (#39) ---
	{
		pub, priv := fixedEd25519Key("invite-acceptance-key-1")
		invitedEd25519Pub, _ := fixedEd25519Key("invite-acceptance-invited-ed25519-1")
		invitedX25519Priv := fixedX25519Key("invite-acceptance-invited-x25519-1")
		invitedX25519Pub := invitedX25519Priv.PublicKey().Bytes()
		inviteID := "invite-uuid-1"

		payload := crypto.InviteAcceptancePayload(inviteID, invitedEd25519Pub, invitedX25519Pub)
		sig, err := crypto.Sign(priv, crypto.ContextInvite, payload)
		if err != nil {
			panic(err)
		}
		out.InviteAcceptance = append(out.InviteAcceptance, inviteAcceptanceVector{
			Name:                 "basic",
			PrivateHex:           hex.EncodeToString(priv),
			PublicHex:            hex.EncodeToString(pub),
			InviteID:             inviteID,
			InvitedEd25519PubHex: hex.EncodeToString(invitedEd25519Pub),
			InvitedX25519PubHex:  hex.EncodeToString(invitedX25519Pub),
			PayloadHex:           hex.EncodeToString(payload),
			SignatureHex:         hex.EncodeToString(sig),
		})
	}

	// --- Join request (#72) ---
	{
		pub, priv := fixedEd25519Key("join-request-key-1")
		requesterX25519Priv := fixedX25519Key("join-request-x25519-1")
		requesterX25519Pub := requesterX25519Priv.PublicKey().Bytes()
		requestID := "request-uuid-1"
		groupID := "group-uuid-1"
		requesterUserID := "requester-uuid-1"

		payload := crypto.JoinRequestPayload(requestID, groupID, requesterUserID, pub, requesterX25519Pub)
		sig, err := crypto.Sign(priv, crypto.ContextJoinRequest, payload)
		if err != nil {
			panic(err)
		}
		out.JoinRequest = append(out.JoinRequest, joinRequestVector{
			Name:                   "basic",
			PrivateHex:             hex.EncodeToString(priv),
			PublicHex:              hex.EncodeToString(pub),
			RequestID:              requestID,
			GroupID:                groupID,
			RequesterUserID:        requesterUserID,
			RequesterEd25519PubHex: hex.EncodeToString(pub),
			RequesterX25519PubHex:  hex.EncodeToString(requesterX25519Pub),
			PayloadHex:             hex.EncodeToString(payload),
			SignatureHex:           hex.EncodeToString(sig),
		})
	}

	// --- Invite MAC (PR #146 round-1 review's blocking finding #1) ---
	{
		inviterSeed := fixedSeed("invite-mac-inviter-1")[:ed25519.SeedSize]
		invitedEd25519Pub, _ := fixedEd25519Key("invite-mac-invited-ed25519-1")
		invitedX25519Priv := fixedX25519Key("invite-mac-invited-x25519-1")
		invitedX25519Pub := invitedX25519Priv.PublicKey().Bytes()
		inviteID := "invite-uuid-mac-1"

		macKey, err := crypto.DeriveInviteMACKey(inviterSeed, inviteID)
		if err != nil {
			panic(err)
		}
		payload := crypto.InviteAcceptancePayload(inviteID, invitedEd25519Pub, invitedX25519Pub)
		mac := crypto.ComputeInviteMAC(macKey, payload)

		out.InviteMAC = append(out.InviteMAC, inviteMACVector{
			Name:                 "basic",
			InviterSeedHex:       hex.EncodeToString(inviterSeed),
			InviteID:             inviteID,
			InvitedEd25519PubHex: hex.EncodeToString(invitedEd25519Pub),
			InvitedX25519PubHex:  hex.EncodeToString(invitedX25519Pub),
			MACKeyHex:            hex.EncodeToString(macKey),
			PayloadHex:           hex.EncodeToString(payload),
			MACHex:               hex.EncodeToString(mac),
		})
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
