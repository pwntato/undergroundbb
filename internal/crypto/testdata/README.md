# Crypto test vectors

`vectors.json` is the shared known-answer file issue #24 asks for: fixed
inputs and their expected outputs, checked in and consumed by both the Go
suite (`internal/crypto/vectors_test.go`, `-run Vector`) and, once #21/#22
land, the TypeScript suite. CI fails if either implementation diverges from
this file.

All byte values are lowercase hex strings. All numbers are decimal. This
file is not meant to be regenerated casually — every value here is either a
literal fixed input (chosen once, arbitrarily) or the result of running this
project's own primitives against a fixed input, and a real code change that
alters any output here is exactly the class of regression this suite exists
to catch. See `docs/DESIGN.md`, "Testing", for what each category pins and
why.

## Categories

- `kdf`: Argon2id `(password, salt, m, t, p) -> key`. The parameters are
  read from the vector file itself, not from a compiled-in constant, so this
  vector fails if the read path or the parameters change — see #20/#21.
- `aead`: AES-256-GCM `(key, nonce, plaintext, aad) -> ciphertext`, plus a
  negative case with a mismatched AAD that must fail to decrypt.
- `signing`: Ed25519 `(private key, context, message) -> signature`, one
  case per `SigningContext`, plus the two `SignedPayload` cases (post and
  comment) built from their constituent fields per `docs/DESIGN.md`.
- `xwing_wrap`: X-Wing hybrid wrap (#401), the only wrap to a user's key
  since #403 removed the X25519-only one, `(seed, encapsulation randomness,
  nonce, plaintext, aad) -> public key, KEM ciphertext, shared secret,
  ciphertext`. The randomness is 64 bytes: 32 of ML-KEM coins, then the
  32-byte X25519 ephemeral key, the order `@noble/post-quantum`'s
  `encapsulate` takes. The web side checks these with noble's
  `ml_kem768_x25519`, an implementation independent of ours, so they pin
  X-Wing itself as well as our HKDF + AES-GCM wrap around it.
- `genkey_chain`: the `GENKEY#` chain link, built from `aead` directly
  (generation N encrypted under generation N+1, see `docs/DESIGN.md`) and
  its negative direction (generation N cannot decrypt it).
- `composite_signature`: composite Ed25519 + ML-DSA-65 signature (#405)
  `(seed, context, message) -> public key, signed message, signature`. The
  ML-DSA half is signed deterministically so the bytes are fixed (production
  signing is hedged). The web side signs the same message with noble's
  `ed25519` and `ml_dsa65` and must get the same bytes.
- `composite_refused_public_key`: composite public keys that both
  `ParseCompositePublicKey` (Go) and `isValidCompositePublicKey` (web) must
  refuse: a real ML-DSA-65 half with an Ed25519 half that is a small-order
  point or not canonically encoded (review of #410).
- `fingerprint`: `(composite signing pub, X-Wing wrapping pub) -> fingerprint
  string` (v2, #402/#406: the full keys, every half).
- `credential_wrap`: `(user id, copy) -> AAD`, plus the AES-256-GCM
  ciphertext that AAD produces under a fixed key/nonce/plaintext — pinning
  `CredentialWrapAAD`'s exact encoding (`docs/DESIGN.md`'s "Wrapped private
  keys" AAD row) so the client's own PROFILE and RECOVERY wraps never drift
  from each other or from a future server-side reader. Two cases, same user
  id and key material, one per copy — proving the two encode to genuinely
  different AAD rather than colliding.
- `key_bundle`: `(composite signing seed, X-Wing wrapping seed) -> encoded
  bytes` (version 2, #402/#406),
  pinning `EncodeKeyBundle`'s plaintext layout for the blob that gets wrapped
  under `WrappedPrivateKeys`/`RecoveryWrappedPrivateKeys` — a 1-byte version
  tag followed by each field length-prefixed, big-endian. This is the
  plaintext *inside* the AEAD, never seen by the server either way, but it
  is exactly as unaddable-retroactively as the AAD above: an encoding change
  after a real wrap exists would make every existing user's blob decode to
  the wrong bytes with nothing able to detect it before the client tried to
  use them as keys.
- `trust_anchor`: `(creator uuid, creator signing public key, group id) ->
  payload`, plus the Ed25519 signature over it — pinning `TrustAnchorPayload`
  (#34), the group-creation counterpart of `signed_payload` above. A group's
  root of trust is verified by every future member's client, so this
  encoding must be byte-identical across Go and TypeScript before any real
  group exists under it.
- `pin`: `(pinner uuid, pinned uuid, pinner signing public key, wrapping
  public key, signing key set, pinned KeyEpoch, UTC day) -> key set digest,
  payload`, plus the composite signature over it — pinning `KeySetDigest` and
  `PinPayload` (v3, #404; signed under `underground-bb:pin:v3`). The payload
  signs the key set's digest, not the keys. The set is sorted and repeats are
  dropped before hashing, so two cases list the same keys in different orders,
  and a fifth repeats a key, and all three must share a digest and a payload; a
  fourth case differs from the first only in its epoch, proving the epoch is
  signed.
- `verification`: `(verifier uuid, verified uuid, verifier signing public
  key, fingerprint, UTC day) -> payload`, plus the Ed25519 signature over it —
  pinning `VerificationPayload` (v2, #62; signed under
  `underground-bb:verification:v2`), a user's signed record that they compared
  another user's fingerprint out of band. Two cases for two different
  verified users, each carrying the real `Fingerprint` of its keys so the
  signed string is tied to what a person actually reads out.
- `key_rotation`: `(user uuid, old and new signing and wrapping public keys,
  UTC day, KeyEpoch, roster digest) -> payload`, plus two signatures over the
  same bytes, one by the old Ed25519 key and one by the new, under
  `underground-bb:key-rotation:v1` — pinning `KeyRotationPayload` (#62), plus
  `RosterEntryID` (`SHA-256(SK || signature)` truncated to 16 bytes) and
  `RosterDigest` (order-independent) behind its last field. Two cases: a
  roster of one pin and one verification row, and an empty roster at a later
  epoch. Each signature must verify only under its own key.
- `handoff_wrap_aad`: `(user uuid, group id, generation, new wrapping public
  key) -> AAD`, plus the AES-256-GCM ciphertext that AAD produces under a
  fixed key/nonce/plaintext — pinning `HandoffWrapAAD` (#62), the AAD for a
  rotation handoff row's wrap of a group key to the user's new X25519 key. Two
  cases differ only in the group id, and a row must not open under the other's
  AAD.
- `role_grant`: `(group id, subject uuid, role, grantor grant ref) ->
  payload`, plus the Ed25519 signature over it — pinning `RoleGrantPayload`
  (#34). Two cases: a root grant (empty grantor grant ref, no predecessor to
  reference) and a non-root grant referencing a real one, proving the two
  shapes produce genuinely different payloads.
- `successor_designation`: `(group id, admin uuid, successor uuid, period
  days, designation sort key, admin grant ref) -> payload`, plus the Ed25519
  signature over it — pinning `SuccessorDesignationPayload` (#161). Two
  cases: a named successor and the revocation form (empty successor uuid).
- `successor_claim`: `(group id, successor uuid, designation sort key, claim
  sort key) -> payload`, plus the Ed25519 signature over it — pinning
  `SuccessorClaimPayload` (#161). The role is deliberately not signed.
- `rotation_start`: `(group id, remover uuid, subject uuid, generation) ->
  payload`, plus the Ed25519 signature over it — pinning
  `RotationStartPayload` (#178), what the admin who starts a rotation signs
  to name the removed member.
- `rotation_rekey`: `(group id, admin uuid, member uuid, generation, reason)
  -> payload`, plus the Ed25519 signature over it — pinning
  `RotationRekeyPayload` (#62), what an admin signs to start a rotation that
  removes no one. The `self` and `approval` cases differ in member and reason.
- `admission`: `(group id, inviter uuid, invitee uuid, invitee ed25519 key,
  invitee x25519 key, invite id, inviter grant ref, day, generation) ->
  payload`, plus
  the Ed25519 signature over it — pinning `AdmissionPayload` (#178), what an
  inviter signs when they complete an invite. Three cases: an inviter with a
  promoted grant, the creator (root grant ref), and an admission under a
  rotated group key (generation 3), proving the grant ref and the generation
  are part of what is signed.
- `member_wrap_aad`: `(group id, member uuid, generation) -> AAD`, plus the
  AES-256-GCM ciphertext that AAD produces under a fixed key/nonce/plaintext
  — pinning `MemberWrapAAD` (#34), the AAD for a single member's own wrapped
  copy of a group's generation key (`docs/DESIGN.md`'s AAD table, "Member's
  wrapped group key"). Unlike a `GENKEY#` chain link, this wrap is
  member-specific, so the AAD binds the member uuid as well as the group id
  and generation number.
- `group_name_aad`: `(group id, field, generation) -> AAD`, plus the
  AES-256-GCM ciphertext that AAD produces under a fixed key/nonce/plaintext
  — pinning `GroupNameAAD` (#34), the AAD for a private group's encrypted
  name and description (`docs/DESIGN.md`'s AAD table, "Group
  name/description"). Two cases, same group id and key material, one per
  field — proving the two encode to genuinely different AAD rather than
  colliding, the same shape `credential_wrap` proves for `PROFILE` vs.
  `RECOVERY`.
- `post_aad`: `(group id, sort key, generation) -> AAD`, plus the AES-256-GCM
  ciphertext that AAD produces under a fixed key/nonce/plaintext — pinning
  `PostAAD` (#42), the AAD a post's sealed title/body is bound to. Two
  generations of the same post.
- `comment_aad`: `(post id, path, generation) -> AAD`, plus the ciphertext
  under a fixed key/nonce/plaintext — pinning `CommentAAD` (#44). A
  top-level comment at generation 0 and a nested one at generation 3; the Go
  test also checks the ciphertext does not open under another generation,
  path or post, or read as a post.
- `reaction_aad`: `(post id, target, reactor id, generation) -> AAD`, plus
  the one-byte sealed reaction — pinning `ReactionAAD` (#46). A reaction on
  the post and one on a nested comment, by different reactors.
- `invite_creation`: `(invite id, group id, inviter ed25519 key, expires at)
  -> payload`, plus the inviter's Ed25519 signature — pinning
  `InviteCreationPayload` (#38).
- `invite_acceptance`: `(invite id, invitee ed25519 key, invitee x25519 key)
  -> payload`, plus the invitee's signature under their own keys — pinning
  `InviteAcceptancePayload` (#39), step 2 of the invite handshake.
- `invite_mac`: `(inviter seed, invite id) -> MAC key`, and `(invite id, invitee ed25519
  key, invitee x25519 key) -> payload` with its HMAC — pinning
  `DeriveInviteMACKey` and `ComputeInviteMAC`, which close the gap plain
  signature verification leaves open (PR #146).
- `join_request`: `(request id, group id, requester uuid, requester ed25519
  key, requester x25519 key) -> payload`, plus the requester's signature
  under their own keys — pinning `JoinRequestPayload` (#72). It has no MAC:
  a stranger has no invite secret, so a first request is trust on first use.

## Regenerating

`go run ./internal/crypto/testdata/gen > internal/crypto/testdata/vectors.json`
is the only way to change this file.
`TestVectorsFileIsWhatTheGeneratorWrites` fails if the committed JSON differs
from the generator's output by a single byte, so a category cannot live only
in the JSON (#352). The generator computes every non-arbitrary value fresh
from this package's own code. This is safe to do BEFORE any of these
primitives have shipped data — it becomes unsafe (a silent lockout) the
moment a value here has protected anything real. See the permanent-lockout
warnings on `deriveWrappingKey` and `SignedPayload` in the package itself.
