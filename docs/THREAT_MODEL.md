# UndergroundBB — Threat Model

This document states plainly what UndergroundBB protects, what it does not, and where the
guarantees end. If you are deciding whether to trust it with something that matters, read the
[Limitations](#limitations) section first — it is the honest part.

For how the system works, see [DESIGN.md](DESIGN.md).

## What is protected

**Message content.** Post titles, post bodies, comments, and reactions are encrypted with AES-256-GCM
under a group key that the server never possesses. A complete copy of the database yields ciphertext.
Reactions are encrypted in their content but not in their existence: a dump shows that a given user
reacted to a given post or comment, and only the emoji itself is unreadable — the reactor's id is
in the sort key, because that is what makes a reaction removable. It does **not** show when: the key
carries the target and the reactor, with no day prefix and no timestamp, and reactions record no
creation time. They are the one item here that discloses an association without a date — a property
that depends on the reaction's TTL being **copied from its parent post** rather than computed when
the reaction is written, since a computed one would date it in plaintext. The notification a
reaction sends is held to the same rule: its key carries a placeholder day, not the real one.

**Private keys.** Stored encrypted under an Argon2id-derived key. The password is never transmitted
and never stored in any form, including hashed.

**Private group names and descriptions.** Encrypted under the group key. Public groups, by
definition, have plaintext names and descriptions so they can be listed and searched — that is the
trade they make, and it is why the choice is per-group.

**Email addresses.** Optional, and encrypted at rest under a key **held by the server**, so a
stolen database *alone* does not yield them. Be precise about which attack that covers: the
protection is against a dump reaching someone who does not also hold the server's key, and a
compromise deep enough to read the server's key reads the addresses too. This is the one item in
this section the server can decrypt — it has to, in order to send mail. If you do not want the
operator to have your email address, do not provide one; in-app notifications work without it.

**Key substitution during invites.** The invite handshake requires the invitee to sign their own
public keys, but a signature alone only proves those keys are mutually consistent — every value it
is checked against arrives in the same server response, so a signature by itself does not rule out
the server minting its own keypair and self-signing. What actually blocks that is `invite_mac`: an
HMAC keyed by a secret (`k`) derived from the inviter's own long-term signing key and carried only in
the invite link's URL fragment, which the server never sees and therefore cannot reproduce. **This
protection has a precondition: the link itself must reach the invitee out of band, never through this
server.** `k` rides in the fragment specifically because browsers never transmit it — but that
guarantee is about the literal link, not about UBB in general. Posts are encrypted under the group
key regardless of a group's visibility, so pasting a link into one does not itself expose `k` to the
server — the real risk is a feature that relays the link through a mechanism the server can read, such
as a server-mediated invite-by-email or notification feature. If a future feature ever does that, the
operator sees `k` and the substitution this section describes as blocked becomes possible again. See
`docs/DESIGN.md`, "Invites — the signed handshake," for the full mechanism and this same caveat stated
for anyone building such a feature.

**Role claims.** Role grants are signed by the granting admin, forming a verifiable chain back to
the group creator. A server cannot fabricate a role.

**User preferences.** Theme and font choices live in an encrypted blob inside the user item, sealed
under a key only that user holds, so they do not become another identifying signal in a database
dump. These are self-directed settings only — there is no display name, and users are named
everywhere by their plaintext username. The rest of that item — username, public keys, salt, wrapped
private keys, the optional **bio** (#75) and the registration **day** — is necessarily readable, and
the email is encrypted under a server key rather than a user one. Only the preferences blob is beyond
the operator's reach. The bio is free text the user chose to write, stored in plaintext and served to
every signed-in user, including people who share no group with them, so it is identifying text in a
dump and on the site; the profile editor says so. The registration day is day resolution, the same
granularity as the timing the database-dump row already covers, so it adds no new class of leak.

**Against a future quantum computer (#401 to #408).** Data copied today cannot be opened later by
someone with a large quantum computer. Group keys are wrapped with X-Wing (ML-KEM-768 and X25519
together), so a wrap stays closed as long as either half holds. Everything else is symmetric
encryption (AES-256-GCM) and hashing, which a quantum computer does not meaningfully weaken at these
sizes. Every signature is composite (Ed25519 and ML-DSA-65), so none can be forged either; see the
attack table below. Traffic to the site is protected the same way: CloudFront negotiates the hybrid
TLS key exchange `X25519MLKEM768` (checked against undergroundbb.com on 2026-12-05) with any browser
that offers it. A browser that does not gets a classical exchange, and traffic recorded from it could
be read later. All of this holds from the prod wipe (#408) on: after it no classical-only wrap is
stored, and no code can read one. The exception is the database's point-in-time recovery backups.
Those taken before the wipe still hold X25519-only wraps until they age out, 35 days by default
(DynamoDB's retention, which `terraform/dynamodb.tf` does not change).

## What is not protected

These are deliberate design decisions, not oversights.

### The social graph

Membership records are stored in plaintext. **A database dump reveals exactly who is in which
groups.** For many users this matters more than message content — knowing that a particular set of
people share a private group is often the substance of the story.

This was chosen consciously: hiding it would require pseudonymous membership keyed by an HMAC of the
group key, which would break the ability to list a user's groups efficiently and would push that
listing into an encrypted blob requiring a read-modify-write on every join and leave.

**This includes direct messages.** A DM is a group like any other and its membership is recorded the
same way, so a dump reveals who direct-messages whom as plainly as it reveals group rosters — and
that is the pairwise case, the one with the smallest anonymity set and usually the most to give
away. The pairwise case gets no special treatment, and nobody should assume it does.

**A pending DM is visible before the recipient has done anything.** The recipient's own membership row is
written only when they open the conversation, but they need some way to find the message, so the slot the
sender writes carries a GSI1 entry on the recipient. A dump taken in that window shows "A sent B a DM" and cannot
show whether B ever looked. It is a weaker edge than a membership (it is deleted on accept, decline or
withdrawal, a sender may have at most 20 outstanding, and a decline keeps that sender out for 7 days),
but it is a record a stranger can create about any user whose id they know. Declining is the remedy.

**It also includes invitations still outstanding, which is intent rather than association.** The
inviter's copy of an invite is stored under their own id, so a dump shows that a user invited
someone to a group even though nobody joined — and the invitee may have no account at all.

**The dates are asymmetric, deliberately, but only to a day on either side.** The inviter's row is
keyed `SENT#<iid>` and carries no time component in its *key*, so nothing dates *inviting* from the
key alone. The invitee's side keeps a day (`INVITE#<YYYY-MM-DD, UTC>#<rand>` in GSI1), so a dump does
date *being invited* — and the half that is dated that way is association rather than intent, the
weaker disclosure of the two. **Both rows carry a TTL, though**, and after acceptance that TTL is a
completion deadline measured from acceptance; unrounded it would date the acceptance to the second in
the inviter's partition, which is the sharper half and would invert the asymmetry entirely. The
day-rounding rule on stored TTLs is what holds the inviter's side to day granularity, so the key
shape alone is not what buys this.

This is also bounded in time: the row is deleted when the invite completes, and until then its
lifetime is the signed `expires_at` before acceptance and a **completion deadline** after it (plus a one-week grace window in which a passed deadline is shown as overdue rather than swept; the deadline is stored as its own day-rounded attribute, which discloses no more than the rounded TTL does). So
what a dump yields is **invitations currently outstanding, not a history of every approach the user
has ever made.** The deadline is what makes that true. Completion is client-driven and runs on the
inviter's next login, so without one an inviter who never returned would leave a permanent record of
attempted contact — outliving by an unbounded margin the deliberately short-lived invite it points
at, which would invert the whole point of giving invites a lifetime.

The mitigating factor is that UndergroundBB performs **no identity verification**. Accounts are a
username and an optional encrypted email. The graph therefore links pseudonyms to pseudonyms.

### Public group names and descriptions

A public group's name and description are stored in plaintext, because a directory cannot list or
search what it cannot read. This is the entire trade a public group makes, and it is chosen per
group at creation. Its **posts remain encrypted** — public means discoverable, not readable — and
its member list, like every group's, is visible only to members. A private group writes no directory
entry at all, so it is **absent from the index rather than filtered out of it**: there is no listing
a bug or a permissive query could expose it through.

### Activity timing

Sort keys carry day-level granularity, so a dump reveals what day something was posted and by whom.
Precise timestamps exist only inside the encrypted payload, which is why the ids in sort keys are
**random rather than time-ordered** — a ULID or similar would have put a millisecond timestamp in
plaintext beside the day prefix and made the day meaningless.

**The sort key is not the only place a time can hide, and the TTL attribute is the other one.** A
DynamoDB TTL is a Unix epoch in seconds stored as a plaintext number, because DynamoDB reads it
itself, and six item classes carry one (the key-rotation cooldown is the newest). Left unrounded it would give back everything the random ids
withhold: a post's TTL minus the group's retention policy — an attribute on the same group's `META`
item, in the same dump — is the second the post was written. **Stored TTLs are therefore rounded up
to the end of their UTC day**, which puts the attribute at the same resolution as the key and costs
at most a day of extra retention. That rule is load-bearing for every claim in this section, and it
is stated in DESIGN.md beside the schema table that assigns the TTLs.

**Comments are the exception, and they disclose sequence.** A comment's sort key is a materialized
path of sibling ordinals, so a dump shows the exact order of a thread — third top-level comment,
first reply beneath it — though not the wall-clock time of any of them. Read alongside day prefixes,
that bounds how a conversation interleaved within a day. The ordinals are what make one query return
a thread in display order, and that structure was judged worth the disclosure; it is named here
because it is genuinely more than the day-level granularity everything else exposes.

**The rotation marker is the second exception, and it discloses a time.** `ROTATION` carries a plaintext
`StartedAt` at second resolution, because the one-hour staleness deadline that surfaces an abandoned
rotation to the remaining admins needs sub-day resolution (DESIGN.md, "The rotation marker is the one
item with a liveness requirement"). It is deleted when the rotation completes, but it has no TTL and a
stalled rotation (a closed tab nobody resumes) keeps it indefinitely, so a dump can date the removal or
leave that started one to the second for as long as it stays stalled. The permanent `GENKEY#` link
written in the same transaction deliberately carries no time, so a completed rotation leaves none
behind. No row carries a creation time at finer than day resolution except this marker's `StartedAt` and
a test account's `PROFILE`, whose `CreatedAt` the purge compares against its cutoff; a real member's
`MEMBER#` row keeps only its UTC day, because the successor claim reads it as the join date.

**This includes notifications**, which are `NOTIF#<YYYY-MM-DD, UTC>#<rand>` (a reaction's has a placeholder day and a computed id, see below) in the *user's* own
partition. That is a per-user timeline rather than a per-group one, and it spans every group the
user belongs to, so it is a distinct disclosure from "what day something was posted in this group" —
which is why it gets the same day-granular, randomly-ordered treatment.

**Their TTL discloses something the key does not, and rounding does not remove it.** A notification's
TTL is copied from the post it points at, so the gap between a notification's day and its expiry
day is that group's retention policy minus the post's age when the activity happened. That varies,
but it still lets a reader who can decrypt nothing partition a user's notifications by originating
group and correlate the buckets against the retention policies visible on group `META` items in the
same dump. And the item itself carries the group's id and the actor's id in the clear (identifiers
only, no text), so it names the group outright. Neither is hidden; the notification is what
discloses who interacted with this user, in which group, and on what day. **Reaction notifications
are the exception on the day**: their key carries a placeholder day (`0000-00-00`), because a real
one would date a reaction, which the schema otherwise never does. The key does carry the day of the
post the reaction is on, which the row already holds in `PostID`, so it adds nothing. They still say
who reacted to what. Taking a reaction back, or deleting the comment or post it is on, deletes its notification, as
deleting a comment deletes the one it sent; deleting the account sweeps every notification.

**`LastLoginDay` is a third place a day hides, and it is per user rather than per item.** `PROFILE`
carries the UTC day of the user's last successful login (#161), kept so the successor-claim check can
tell an abandoned group from an away admin. It is day resolution, the latest value only, and it is
written for every user, including one who never posts or joins anything, so a dump shows when a lurker
was last around. That was judged acceptable at day resolution and is needed for the claim; account
deletion removes it.

The `not_inactive` refusal also names the day to retry (#197), which is the latest, over every admin,
of the later of their last login and the designation's day, plus the period. When an admin's login is
the later of the two, that date minus the period is their `LastLoginDay`. So a designated successor
(a member the designating admin chose) learns the day-resolution last login of the latest-active admin
in the group, including an admin who never chose them, and can re-request daily to watch it move. It
is the same day-resolution value a dump shows, limited to the one admin whose activity is blocking the
claim, and only to someone who may claim once it passes. It was accepted so a refused successor knows
when to come back; if that is too much, the message can go back to naming only the period.

What day-level timing still gives an observer is real: activity on a given date, per user, per
group, and a rough correlation of who was active on the same days, plus thread sequence where
comments are involved. What it withholds is the fine-grained analysis that a millisecond timeline
supports — inter-post intervals, session boundaries, and reply latency in wall-clock terms. That
last one matters most in the pairwise case named under [the social graph](#the-social-graph): in a
two-member DM, millisecond reply latency correlates two accounts far more strongly than membership
alone, and membership is the disclosure this document already treats as the serious one.

### Usernames

Usernames are stored in plaintext — login requires looking a user up by name — and are
**confirmable one at a time**: the signup availability check and `/auth/challenge` both reveal
whether a given name exists. There is no username search, and the design deliberately provides no
read path for one — matching partial names would need a `Scan` or a search index, and the schema
has neither — so an attacker can test names but cannot ask for a list of them. Both endpoints are
rate-limited; neither is private. Confirming names one at a time is still enough to enumerate a
deployment given time, which is what the lockout weakness below assumes.

### Volume and structure

The number of groups, their member counts, post counts, thread shapes, and ciphertext lengths are
all visible in a dump. Padding could obscure lengths; it is not currently implemented.

**A deleted post leaves a tombstone**, which keeps replies coherent but is itself a durable record
that something was posted there, by whom, and on what day it was removed. Tombstones expire with
the group's retention policy like any other item — so in a group that has disabled expiration, the
marker is permanent even though the content is gone.

### Login material

`POST /api/auth/challenge` returns the salt and the wrapped private keys for any username given to
it. This is unavoidable — a client needs both to attempt a login — but it means **material for an
offline password-cracking attack is available on request.**

This is precisely why Argon2id is used rather than a fast hash: it makes offline guessing expensive
rather than impossible. Weak passwords remain weak. The endpoint is rate-limited per IP (100 requests
per five minutes across `/api/auth/*` and `/api/account/recovery-code*`, about 1,200 an hour from one
source), and accounts lock for five minutes after five failed **signature verifications**, but neither
prevents a determined attacker from collecting blobs.

**The lockout in particular does nothing here, by design and not by omission.** It is enforced on
the verify leg only, so a locked account is still issued challenges and still hands out its salt and
wrapped keys for the duration of the lock. Locking the challenge leg as well would not change the
picture — an attacker after blobs collects them before provoking any lock, or from accounts they
never attack at all — and it would add a third way to deny one named account on top of the two
below. **Harvesting is bounded by the rate limit and by Argon2id; the lockout is orthogonal to it.** The lockout counts signature failures rather than wrong
passwords because a wrong password fails inside the browser and never reaches the server — see the
login sequence in [DESIGN.md](DESIGN.md); it is a control on credential stuffing, not on guessing.
It is **not** what stops replay either — that is the single-use nonce, since a replayed valid
signature verifies successfully and so never increments a counter of failures.

It is unavoidable only for an *unauthenticated* endpoint, which is a choice rather than a law. A
proof-of-work or CAPTCHA in front of blob release would not change the cryptography, but it would
raise the cost of harvesting blobs in bulk — the exact gap named above. It is not in v1 because it
trades a real usability and accessibility cost on every login against an attacker who, at this
project's scale, can equally well collect blobs slowly. That trade is worth revisiting if the
deployment is large enough to be worth harvesting.

**The lockout is itself an availability weakness.** It is keyed on the account, not the source, and
usernames are enumerable — so anyone can lock any account by submitting five bad signatures against
its username, and keep it locked by repeating. This is a deliberate inheritance from the original
implementation. Its value is narrower than it first appears: since the challenge endpoint already
hands out crackable material, an attacker who wants to guess a password does it offline, where no
lockout reaches them. What the lockout still bounds is **online** abuse — credential stuffing
against a known account. A source-scoped counter would avoid the denial of service but is trivially
defeated by rotating IPs, which is the harder problem. Naming it plainly: an attacker who wants to
keep a specific user logged out can do so, and no design in this document prevents that. (There was a
second, invisible way to do it, a flood of challenge requests that left no trace in the lockout
counter. It is closed; see below.)

**What that same attacker cannot do is inflate the victim's partition.** The lockout counter and the
login challenge are both **bounded** in `USER#<uuid>`: the counter is an attribute update, and the
challenge is one of two fixed slots per user, never one item per nonce. So repeated unauthenticated
requests against a chosen username do not grow storage without bound and do not accumulate items that
a TTL then has to remove on an eventual schedule. Cardinality is closed.

**Nor can they replace the nonce the victim is signing.** An earlier version overwrote one slot on
every request, so a sustained flood against a username replaced the victim's outstanding challenge
faster than they could answer it: their signature came back matching a nonce that was no longer
there, and the login failed. Argon2id made that easy for the attacker, because the victim's leg is
deliberately slow and retrying lost the race again. It also left no trace, since no signature failure
is recorded and the lockout counter stayed at zero, and the WAF could not reach it because its rules
key on source IP and the attack was keyed on username (#390). That is closed by how the challenge is
issued, not by a rate: a request for a user who already has a nonce with at least 45 seconds left is
answered with that same nonce and writes nothing, and a nonce is replaced only after it has expired.
A nonce that has been handed out stays spendable for at least 45 seconds whatever anyone does to the
endpoint. DESIGN.md ("The challenge is a bounded pair of slots per user") has the rules and why they
need two slots.

**What remains is the lockout path, and it is the visible one.** Everyone who asks gets the same
nonce, so someone else can spend it by sending a bad signature before the user does. That is counted
as a failed verification, five of them lock the account for five minutes, and a locked account says
so, which is the weakness named above and costs the attacker a challenge request and a verify request
per attempt. The user can ask again and sign the next nonce.

### The recovery code

At signup every account is issued a **recovery code**, and a second copy of the private keys is
wrapped under it. It is therefore **a second full credential**: anyone holding it can unwrap the
same private keys, and through them every group key the user holds. It is equivalent to the
password, not a lesser factor.

Three things follow, and none of them is stated anywhere else:

- **Its strength is where the user put it.** The code is high-entropy and generated for the user, so
  unlike a password it cannot be guessed — the Argon2id stretching applied when wrapping under it is
  defence in depth rather than the primary control. What guards it is storage. A code in a password
  manager is strong; the same code on a sticky note or in a screenshot is the weakest thing in this
  document. Of every limitation listed here, this is the one an attacker is likeliest to reach
  without any skill at all.
- **It is not available on request.** Unlike the password-wrapped blob described in
  [Login material](#login-material), which `/auth/challenge` hands to anyone naming a username, the
  recovery-wrapped copy is released only after the code itself has been **presented and checked
  against a server-held verifier** — an Argon2id hash of the code, derived separately from the
  wrapping key so that holding the verifier does not yield the wrapper. Recovery does need the blob:
  unwrapping the private keys requires it and the recovery salt, and a user recovering has no
  session and no password, so there is no route that could avoid releasing it. What the gate buys is
  real, though: the release is against a high-entropy secret rather than a user-chosen password, it
  is rate-limitable per account, and **a failed attempt is observable server-side** in a way offline
  cracking never is — see [DESIGN.md's Recovery section](DESIGN.md#recovery) for the account-level
  lockout that makes both of those literal rather than merely possible in principle. A database dump
  still exposes the blob, like everything else in the table.
- **A leaked code is neutralized only by changing the password.** There is no "revoke my recovery
  code" operation, because a password change already reissues the code and re-wraps the copy under
  the new one, invalidating the old, and it also ends every existing session, so it is the one action
  that answers both a leaked code and a stolen session. A user who believes their code has leaked
  should change their password — an instruction worth putting in front of them, since nothing about
  it is obvious.

The converse of the guarantee in the README — lose both password and code and the data is gone — is
that holding either one is total account access, indefinitely, until a password change.

## Limitations

The three things below are the real boundaries of what this software can promise.

### 1. A malicious operator can serve malicious JavaScript

**This is the fundamental limitation of end-to-end encryption in a web application, and it applies to
UndergroundBB exactly as it applies to every other browser-based E2E product.**

The server delivers the code that performs the encryption. An operator who is compromised, coerced,
or dishonest can ship a modified bundle that exfiltrates passwords or plaintext. No amount of
client-side cryptography prevents this, because the client-side cryptography is itself delivered by
the server.

What this design achieves is raising the cost: an attacker must push a detectable code change rather
than simply reading a database. Subresource integrity and reproducible builds narrow the gap further
but do not close it.

Subresource integrity is built (`web/plugins/sri.ts`): after the build writes `dist/`, every
`/assets/` script and stylesheet tag in `index.html` gets a SHA-384 `integrity` hash of the file as
written, and a build that finds no such tag, or a tag with no file behind it, fails. What that buys:
a tampered or swapped main script or stylesheet in the bucket or on the CDN is refused by the
browser while `index.html` is intact. What it does not: `index.html` carries the hashes and comes from the same operator, so
whoever can change it can change the hashes, which is the operator case this section is about. The
crypto worker is covered too: `new Worker(url)` has no integrity option, so the worker is inlined
into the hashed main bundle and started from a Blob URL (#248). That costs `worker-src blob:` in the
CSP, which lets script that already runs start a worker from text it builds; it does not let any
script run that `script-src` forbids.

**If your threat model includes the operator of the server, use a native application with an
independently verified binary. This is not that.**

### 2. Roles are not a cryptographic boundary

Signed role grants prevent a *server* from fabricating roles. They do not prevent a member who
genuinely holds a role from abusing it, and they cannot: a member with the group key can encrypt
anything to that group, and an Ambassador can invite anyone they choose.

Roles coordinate behaviour among people who already share a key. They are not a containment
mechanism.

### 3. Removal cannot undo access

A removed member retains any group key they were given, and any content they already decrypted.
Rotation cuts them off from future posts; nothing recovers the past. In `Open` groups, without
rotation, a removed member could decrypt future posts too if they retain a copy of the data.

Rotation is not instantaneous. It is a resumable batched job, and new posts use the previous
generation until it finishes — well under a second in a small group, and a few seconds at the
1,000-member cap. The number that matters is not the normal case, though: if the client running the
rotation fails partway, the window stays open until someone resumes the job, which could be minutes
or longer. Anything posted before it closes is readable by the removed member. Removal is therefore
an eventual cryptographic boundary, not an immediate one.

Expiration is the mitigation that actually scales — content that no longer exists cannot be read.
**Where a deployment permits it, a group can disable expiration**, and such a group has none of this:
past content is retained indefinitely, and removal's boundary is bounded by rotation alone. That is a
deliberate option for groups that need a permanent record, and it should be chosen knowing it
switches off the only mechanism here that limits past exposure at any group size.

## Specific attack scenarios

| Attack | Outcome |
|---|---|
| Database dump stolen | Content safe. Social graph, usernames, day-level timing (no finer — sort-key ids are random, not time-ordered), volume, and **currently outstanding invitations** — who approached whom, even where nobody joined, bounded by the completion deadline rather than kept as history, and undated on the inviter's side — exposed. Also exposed: **offline-cracking material for every account** — the salt and password-wrapped keys, and the recovery-wrapped copy, which is released online only against a presented recovery code and is otherwise reachable only in a dump. Encrypted emails are not readable without the server's key. |
| Server compromised, database only | Same as above, **plus email addresses** if the compromise reaches the server-held email key, which a database-only dump does not. |
| Server compromised, attacker serves modified JS | **Total compromise.** See Limitation 1. |
| Malicious operator swaps a public key at invite time | Blocked, provided the invite link reaches the invitee out of band (not through UBB itself) — `invite_mac`, keyed by a secret the operator never sees, not the invitee's signature alone (which proves the keys are self-consistent but not who holds them). See "Key substitution during invites" above. |
| Malicious operator fabricates a role grant | Blocked — clients verify the signature chain back to a **stored, creator-signed anchor** on the group's `META` (the creator's uuid and the signing key current at creation), checking each grant against the key that was current when it was signed. Without a stored anchor the operator could nominate a root of its own, so the anchor is what makes this row true. |
| Malicious operator deletes a pin, then substitutes that key | **Possible.** A pin's signature authenticates its contents, not its existence, and nothing binds the pin *set* — so a withheld pin is indistinguishable from genuine first contact and the hard-block never fires. Fingerprint verification is the only control. See the pinning section in [DESIGN.md](DESIGN.md). |
| Malicious operator lies about a key on first contact | **Possible.** TOFU pins the key from that point on, and fingerprints are displayed for out-of-band verification, but a first sighting has nothing to compare against. |
| Operator or a database dump learns who verified whom | **Visible.** A verification is `VERIFIED#<verified uuid>` in the verifier's own partition, keyed in plaintext like `PIN#`, so the verification graph is readable at rest, though never to other users: the API serves a record only to its verifier. A "verified each other" badge was declined (#250) because it would extend that graph to the people in it. See "What 'I verified them' is" in [DESIGN.md](DESIGN.md). |
| First DM to a user never contacted before | **Possible.** No handshake counterparty exists to sign their own keys — the sender picks the recipient — so the server supplies that key with nothing to check it against. TOFU pins it and later changes hard-block; fingerprint verification is the only control on the first message. This is a structural gap rather than an attack: it is present whether or not anyone is attacking. |
| First request to join a public group from someone the approver has never seen | **Possible.** A join request has no invite link, so there is no secret shared with the approver to bind the signed keys to the person asking (an invite's `invite_mac` does exactly that). The server supplies the requester's keys with nothing to check them against, and a server that swapped them would get the group key wrapped to a key of its own while the real requester is never keyed. The approver's client verifies the signature and pins the keys from then on (a later change hard-blocks), and shows the fingerprint; verifying it out of band is the only control on the first sighting. The reach is bounded: anyone can already ask to join a public group, so the operator could simply register an account of its own. What the substitution adds is being admitted *as* a real person. Posts in a public group stay encrypted under the group key; public means discoverable, not readable. |
| Author deletes a post, expecting it to be gone | **Advisory only.** The stored copy is replaced with a tombstone, but any member who already read the post could have kept a copy, exactly as with removal (Limitation 3). Deletion removes what the server holds, not what has been seen. |
| Member forges a post as another member | Blocked — posts are signed with the author's composite signing key, and superseded public keys are retained so a rotation does not turn the author's own history into unverifiable content. |
| Someone with a large quantum computer forges a signature (a post, a grant, a pin or any other signed record) | Blocked: every signature is composite (#407). Ed25519 and ML-DSA-65 sign the same message, both are stored, and the server and every reader require both. Recovering an Ed25519 private key from its public key forges nothing without the ML-DSA-65 half. See DESIGN.md, "Post-quantum signatures". |
| Operator forges or restores a reaction | **Possible.** Reactions are not signed. The operator alone can bring back a reaction its reactor removed, or put back the emoji they replaced, by rewriting a copy of an old row (the row has no time or counter to make it stale). The operator together with any group key (an operator who is also a member, or a removed member who still has the key before a rotation) can invent reactions from any member with any emoji. Reactions are as trustworthy as the server; posts and comments are not, because they are signed. See "Reactions are not signed" in [DESIGN.md](DESIGN.md). |
| Operator restores an old edition of a comment or post, or a deleted comment or post | **Possible, not detectable.** An edit replaces the row and a delete removes the sealed text, but every older edition was signed by its author for the same address, and nothing in the signature or the AAD says which edition is current (the signing day is the author's own claim). An operator who kept a copy can put back the text before an edit or the text of a deleted comment or post, and readers verify it (an edited post carries its own signing day, `SignedDay`, which is the author's claim, like a comment's). The operator cannot write new text or edit one comment into another. Deletion is advisory for the same reason a member may keep a copy: the UI says so. See "Editing and deleting a comment" and "Editing and deleting a post" in [DESIGN.md](DESIGN.md). |
| Attacker obtains a user's recovery code | **Total account compromise**, equivalent to learning the password. Neutralized only by a password change, which reissues the code. See [The recovery code](#the-recovery-code). |
| Attacker holding a user's keys and password rotates the victim's keys | **Account lockout, plus the victim's admin seat.** In groups where the victim is not an admin they get no group content: no admin wraps to a fingerprint the real person did not give them. In groups where the victim is an admin they can self-approve, as the owner could, and keep reading future generations until a co-admin removes the identity; a sole-admin group cannot recover. The victim loses the account, as with a password change by someone who holds the password and recovery code. One rotation per 24 hours bounds the churn. |
| Stolen keys after the owner rotates | **Not cut off until an admin acts, and the window can be unbounded.** In every group, `Rotating` included, the old keys keep reading new content until an admin approves the new keys (which mints a generation if the member's entry is at the current one) or an ordinary rotation mints one without the dormant member. The rotating user closes the window at once only in groups where they are an admin (self-approval). **In `Open` groups it never closes**, and the rotation flow says so. The only prompt a normal admin gets is the roster mismatch. **Against an operator that holds the old keys the window also stays open for every admin who has nothing newer than the pre-rotation pin**: the operator can serve the old key set and epoch, the admin's pin reads `match`, and new generations are wrapped to the old key, until the pin-set manifest exists. |
| Operator holds a leaked superseded signing key | **Can forge backdated grants and comments** inside the old key's interval; this is the by-day retention design and rotation does not change it. **Cannot forge pins or verification records**: a record signed under a superseded key counts only if the rotation's signed roster digest lists it, and the served key chain must end at the key the client unwrapped. A non-operator cannot write at all (current-key check, day skew, sessions revoked). |
| Anyone claims a rotation for a user who lost both credentials | **Refused.** Rotation needs a signature from the current signing key, so it cannot rescue a user with neither the password nor the recovery code. |
| Login challenge response replayed | Blocked — the nonce is stored server-side and spent by a conditional delete (tried against each of the user's two challenge slots), so a captured response is worthless the moment it is used once. Note the lockout does not help here: a replayed *valid* signature never fails verification, so nothing counts it. |
| Session cookie stolen | Reads ciphertext, membership and metadata; **no plaintext and no keys**, which stay in the browser. Cannot forge posts — those carry a composite signature the cookie cannot produce. Revoked by a password change, a recovery reset or a key rotation, each of which bumps the session generation (the caller's own cookie is reissued); otherwise valid until it expires, and unaffected by lockout. |
| Offline password cracking from a stolen database | Possible; cost is set by Argon2id parameters and the user's password strength. |
| Brute-force login over the network | Rate-limited per IP, plus a five-attempt lockout — but an attacker after a password guesses **offline** instead, where neither control reaches. See [Login material](#login-material). |
| Attacker keeps one named account locked out | **Possible.** The lockout is keyed on the account, not the source, and usernames are enumerable, so five bad signatures lock any account and repeating keeps it locked. Deliberate inheritance from the original implementation; a source-scoped counter is defeated by rotating IPs. See [Login material](#login-material). |
| Attacker floods `/auth/challenge` for one named account | **Blocked (#390).** A request for a user who already has a nonce with at least 45 seconds left is answered with that nonce and writes nothing, and a nonce is replaced only after it expires, so a flood from any number of addresses cannot replace the nonce the victim is signing and a handed-out nonce stays spendable for at least 45 seconds. Storage is bounded at two items per user and writes at one per 75 seconds per username. Sharing the nonce means someone else can spend it with a bad signature, which is the lockout row above: counted, visible, and a lock lasts five minutes. See [DESIGN.md](DESIGN.md) ("The challenge is a bounded pair of slots per user"). |
| Malicious custom theme attempting exfiltration | Blocked — themes are validated JSON tokens, never CSS. See below. |
| Malicious operator keeps a removed member on the re-wrap list | **Blocked** for a rotation a signed removal started: the marker carries the remover's signature naming the removed member, and a resuming admin excludes them whatever the member list says (an unverifiable marker stops the run). **Still possible** by withholding the marker or the record, and the operator can still list an account it made up (nothing signs admission yet, #178). See "The recipient set is taken from the server" in [DESIGN.md](DESIGN.md). |
| Removed member reading future posts | **Eventually blocked** in `Rotating` groups — new posts use the old generation until rotation finishes, and a rotation abandoned by its client stays open until an admin notices the stale marker and resumes it. Possible indefinitely in `Open` groups. |
| Malicious operator flips a group's revocation mode (Rotating to Open, or reports Open for a Rotating group) | **Not prevented.** The mode, chosen at creation or converted by an admin, is a plain flag the server holds and clients believe, unsigned. A server that flips it makes later removals stop re-keying (and lifts the member cap), so a removed member keeps reading new content. Signing the mode (or the conversion) would close it, but only if the creation-time mode were signed too, which it is not. |

## Why custom themes are JSON, not CSS

In an application holding plaintext private keys in browser memory, **any script execution on the
page is a total compromise** — not defacement, but exfiltration of keys and every readable message.

A "custom CSS" feature would open several paths to that outcome:

- `url()` in a stylesheet issues network requests; combined with attribute selectors this can
  exfiltrate data character by character.
- `@import` loads remote CSS, bypassing any validation performed on the submitted text.
- `@font-face` with a remote `src` is the same exfiltration channel in another form.
- A theme able to set `position` and `z-index` can overlay the interface — covering a real button
  with a fake one, or **displaying a key fingerprint that is not the real fingerprint**, defeating
  the verification UI itself.

Sanitizing CSS means maintaining a denylist, and CSS denylists have a long history of being bypassed.

Instead, a theme is a JSON object of token values. Colors must match a color pattern; fonts must come
from a curated list or name a locally installed font; lengths must fall within bounded ranges.
Validated values are applied through the CSSOM as custom properties. **No user-supplied string ever
reaches the page as CSS syntax**, so the attacks above are structurally impossible rather than
filtered. A Content-Security-Policy of `style-src 'self'` without `unsafe-inline` backs this up.

**That is one directive of a policy this design needs to state deliberately, and it is not the one
defending the claim this section opens with.** `style-src` answers the theming threat; script
execution is the total compromise, and the directive that bounds it was unstated. The full policy,
served as a response header from CloudFront:

```
default-src 'none';
script-src 'self' 'wasm-unsafe-eval';
worker-src blob:;
style-src 'self';
img-src 'self' data:;
connect-src 'self';
object-src 'none';
base-uri 'none';
frame-ancestors 'none';
```

The same response headers policy also sends `Strict-Transport-Security` (one year, `includeSubDomains`,
no preload), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`
and a `Permissions-Policy` that disables camera, microphone, geolocation, payment and USB. Because of
`no-referrer`, browsers send `Origin: null` on same-origin non-GET requests; any CSRF check has to use
`Sec-Fetch-Site`, not `Origin`.

Five of the CSP directives are load-bearing in ways worth naming:

- **`'wasm-unsafe-eval'`, and specifically not `'unsafe-eval'`.** Argon2id runs in WebAssembly, and
  some instantiation paths need an allowance for it. An implementer who hits a WASM CSP error and
  reaches for `'unsafe-eval'` has quietly removed the protection this section calls total;
  `'wasm-unsafe-eval'` exists precisely so WASM can be allowed without allowing `eval`.
- **`connect-src 'self'`** is what bounds where a compromised bundle can exfiltrate to. Limitation 1
  says subresource integrity narrows the modified-JS gap — SRI only helps if the policy also stops
  the page loading script from somewhere else, so the two controls are stated a document apart and
  only work as a pair.
- **`worker-src blob:`, and specifically not `'self'`.** The crypto worker is inlined into the
  SRI-hashed main bundle and started from a Blob URL, because `new Worker(url)` cannot carry an
  integrity hash (#248). A developer who hits a worker CSP error and adds `'self'` only loosens the
  policy, and one who drops `&inline` to go back to a worker file silently reopens #248: a swapped
  worker file would no longer be caught by the bundle's hash. The SRI plugin fails the build when
  any emitted script is not hash-tagged in `index.html`.
- **`base-uri 'none'`** closes `<base>` hijacking of relative script URLs, which otherwise routes
  around `script-src 'self'`.
- **`frame-ancestors 'none'`** closes clickjacking. This section already worries about an overlay
  presenting a false fingerprint and shuts the *theme* route to it; framing is the other route to the
  same outcome, and the fingerprint-verification UI is exactly the confirm-this-value interface those
  attacks target.

The SPA is static behind CloudFront, so this is response-header configuration in Terraform — cheap
to specify now, and much harder to retrofit once a bundle depends on a laxer default.

## Reporting a vulnerability

Please report privately rather than in a public issue. Use the **Report a vulnerability** button
under this repository's **Security** tab, which opens a private advisory visible only to the
maintainers.

**What to expect, stated honestly because the alternative is silence:** this is a personal project,
not a funded one, and it has no on-call rotation. The best-effort target is an acknowledgement
within **one week**. There is no bounty. Fixes are made in the open and the advisory is published
once a fix is available, crediting the reporter unless they prefer otherwise. If a report goes
unacknowledged past that window, escalating publicly is a reasonable thing to do — a project that
cannot answer a security report in a week has no standing to ask for continued silence.
