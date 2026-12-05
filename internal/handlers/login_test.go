package handlers

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/pwntato/undergroundbb/internal/config"
	"github.com/pwntato/undergroundbb/internal/crypto"
	"github.com/pwntato/undergroundbb/internal/idgen"
	"github.com/pwntato/undergroundbb/internal/models"
)

// registeredUser bundles a registered account's response with the real keys
// it was registered under, so tests can produce genuine signatures.
//
//   - signKey is the composite signing key; signPub is its public key, the
//     account's SigningPublicKey. Login and rotate-keys sign with signKey.
//   - signPriv is signKey's Ed25519 half, which every other signed record
//     still uses until #407 (see crypto.VerifyRecord).
//   - wrapPub is the account's X-Wing WrappingPublicKey. Tests sign over it
//     (crypto.InviteAcceptancePayload and friends), so the handlers' checks
//     compare real signatures against the exact bytes GetUserByID reads back.
type registeredUser struct {
	username string
	userID   string
	signKey  *crypto.CompositeSigningKey
	signPub  []byte
	signPriv ed25519.PrivateKey
	wrapKey  *crypto.XWingKey
	wrapPub  []byte
}

func registerTestUser(t *testing.T, h *Handler) registeredUser {
	t.Helper()
	id := newTestIdentity()
	pub, priv, wrapPub := id.sign.PublicKey, id.sign.Ed25519PrivateKey(), id.wrap.PublicKey

	username := randomUsername(t)
	req := validRegisterRequest(username)
	req.SigningPublicKey = base64.StdEncoding.EncodeToString(pub)
	req.WrappingPublicKey = base64.StdEncoding.EncodeToString(wrapPub)

	rec := doRegister(t, h, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status = %d, want %d, body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	var resp registerResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decoding register response: %v", err)
	}

	return registeredUser{username: username, userID: resp.UserID, signKey: id.sign, signPub: pub, signPriv: priv, wrapKey: id.wrap, wrapPub: wrapPub}
}

func doChallenge(t *testing.T, h *Handler, username string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(challengeRequest{Username: username})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/challenge", bytes.NewReader(body)))
	return rec
}

func doVerify(t *testing.T, h *Handler, req verifyRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/auth/verify", bytes.NewReader(body)))
	return rec
}

// completeLogin runs challenge+sign+verify for user against h, failing the
// test on any unexpected error. Returns the verify response recorder so
// callers can inspect the cookie/status themselves.
func completeLogin(t *testing.T, h *Handler, user registeredUser) *httptest.ResponseRecorder {
	t.Helper()
	chRec := doChallenge(t, h, user.username)
	if chRec.Code != http.StatusOK {
		t.Fatalf("challenge status = %d, body: %s", chRec.Code, chRec.Body.String())
	}
	var ch challengeResponse
	if err := json.Unmarshal(chRec.Body.Bytes(), &ch); err != nil {
		t.Fatalf("decoding challenge response: %v", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(ch.Nonce)
	if err != nil {
		t.Fatalf("decoding nonce: %v", err)
	}
	sig, err := crypto.CompositeSign(user.signKey, crypto.ContextLoginChallenge, nonce)
	if err != nil {
		t.Fatalf("CompositeSign: %v", err)
	}

	return doVerify(t, h, verifyRequest{
		Username:  user.username,
		Nonce:     ch.Nonce,
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
}

func TestLoginHappyPath(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	user := registerTestUser(t, h)

	rec := completeLogin(t, h, user)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify status = %d, want %d, body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	cookies := rec.Result().Cookies()
	var sessionCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("no session cookie set")
	}
	if !sessionCookie.HttpOnly {
		t.Error("session cookie is not HttpOnly")
	}
	if !sessionCookie.Secure {
		t.Error("session cookie is not Secure")
	}
	if sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("session cookie SameSite = %v, want Lax", sessionCookie.SameSite)
	}

	userID, _, err := h.sessions.Verify(sessionCookie.Value)
	if err != nil {
		t.Fatalf("session token does not verify: %v", err)
	}
	if userID != user.userID {
		t.Errorf("session names user %q, want %q", userID, user.userID)
	}

	var resp verifyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decoding verify response: %v", err)
	}
	if resp.UserID != user.userID {
		t.Errorf("response UserID = %q, want %q", resp.UserID, user.userID)
	}
	// A fresh registration sets CredentialVersion to 1 (db.Register) -- this
	// is the only route by which a logged-in client (as opposed to one
	// recovering, which gets its own copy from recoveryReleaseResponse) ever
	// learns it, so PUT /api/account/password's ExpectedCredentialVersion has
	// something to read.
	if resp.CredentialVersion != 1 {
		t.Errorf("response CredentialVersion = %d, want 1", resp.CredentialVersion)
	}
}

func TestChallengeUnknownUsername(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	rec := doChallenge(t, h, randomUsername(t))

	// Must still return 200 with a plausible-shaped response -- see
	// challenge's own doc comment on why an unknown username isn't a
	// distinct status/shape.
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	var ch challengeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ch); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	if ch.Nonce == "" {
		t.Error("Nonce is empty")
	}
	if ch.Salt == "" {
		t.Error("Salt is empty")
	}
	if !idgen.ValidUUID(ch.UserID) {
		t.Errorf("UserID = %q, want a well-formed decoy uuid", ch.UserID)
	}
}

// TestChallengeUnknownUsernameDecoyUserIDVaries confirms the decoy uuid is
// freshly random per call rather than one fixed placeholder shared by every
// unknown username -- a shared constant would be trivially recognizable as
// the decoy. This is shape-matching, not an enumeration defense: like the
// decoy salt, a per-request decoy still differs from a real account's stable
// uuid across repeated requests, which docs/THREAT_MODEL.md's "Usernames"
// section already accepts (/auth/challenge confirms whether a name exists).
func TestChallengeUnknownUsernameDecoyUserIDVaries(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	username := randomUsername(t)

	first := doChallenge(t, h, username)
	var firstCh challengeResponse
	if err := json.Unmarshal(first.Body.Bytes(), &firstCh); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	second := doChallenge(t, h, username)
	var secondCh challengeResponse
	if err := json.Unmarshal(second.Body.Bytes(), &secondCh); err != nil {
		t.Fatalf("decoding response: %v", err)
	}

	if firstCh.UserID == secondCh.UserID {
		t.Errorf("decoy UserID did not vary across requests: got %q both times", firstCh.UserID)
	}
}

func TestVerifyUnknownUsername(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	priv := newTestIdentity().sign
	nonce := make([]byte, challengeNonceSize)
	sig, err := crypto.CompositeSign(priv, crypto.ContextLoginChallenge, nonce)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	rec := doVerify(t, h, verifyRequest{
		Username:  randomUsername(t),
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d, body: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
}

func TestVerifyWrongSignature(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	user := registerTestUser(t, h)

	chRec := doChallenge(t, h, user.username)
	var ch challengeResponse
	if err := json.Unmarshal(chRec.Body.Bytes(), &ch); err != nil {
		t.Fatalf("decoding challenge response: %v", err)
	}

	// Sign with a DIFFERENT keypair -- a real signature, just the wrong key,
	// which is what should actually fail verification against the stored
	// public key (as opposed to a malformed/garbage signature, covered
	// elsewhere).
	otherPriv := newTestIdentity().sign
	nonce, _ := base64.StdEncoding.DecodeString(ch.Nonce)
	wrongSig, err := crypto.CompositeSign(otherPriv, crypto.ContextLoginChallenge, nonce)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	rec := doVerify(t, h, verifyRequest{
		Username:  user.username,
		Nonce:     ch.Nonce,
		Signature: base64.StdEncoding.EncodeToString(wrongSig),
	})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d, body: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
}

func TestVerifyReplayFails(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	user := registerTestUser(t, h)

	chRec := doChallenge(t, h, user.username)
	var ch challengeResponse
	if err := json.Unmarshal(chRec.Body.Bytes(), &ch); err != nil {
		t.Fatalf("decoding challenge response: %v", err)
	}
	nonce, _ := base64.StdEncoding.DecodeString(ch.Nonce)
	sig, err := crypto.CompositeSign(user.signKey, crypto.ContextLoginChallenge, nonce)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	verifyReq := verifyRequest{Username: user.username, Nonce: ch.Nonce, Signature: base64.StdEncoding.EncodeToString(sig)}

	first := doVerify(t, h, verifyReq)
	if first.Code != http.StatusOK {
		t.Fatalf("first verify status = %d, want %d, body: %s", first.Code, http.StatusOK, first.Body.String())
	}

	// Replaying the exact same (valid!) request a second time must fail --
	// the nonce is already consumed. Must NOT be treated as a signature
	// failure (see verify's own doc comment): asserting the specific message
	// here, not just non-200, to catch a regression that conflates the two.
	second := doVerify(t, h, verifyReq)
	if second.Code != http.StatusUnauthorized {
		t.Fatalf("replay status = %d, want %d, body: %s", second.Code, http.StatusUnauthorized, second.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(second.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding body: %v", err)
	}
	if body["error"] != verifyErrorChallengeInvalid {
		t.Errorf("error = %q, want %q", body["error"], verifyErrorChallengeInvalid)
	}
}

func TestVerifyWithoutChallengeFails(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	user := registerTestUser(t, h)

	// Sign a nonce the server never issued -- no matching CHALLENGE item
	// exists at all.
	nonce := make([]byte, challengeNonceSize)
	sig, err := crypto.CompositeSign(user.signKey, crypto.ContextLoginChallenge, nonce)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	rec := doVerify(t, h, verifyRequest{
		Username:  user.username,
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d, body: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
}

// TestLockoutAfterFiveFailures covers docs/DESIGN.md's
// "five-attempts-in-five-minutes" and the round-26 review comment: the lock
// is enforced at verify, and a locked account's valid-credential login is
// rejected -- distinctly from a bad signature -- while the lock holds.
func TestLockoutAfterFiveFailures(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	user := registerTestUser(t, h)
	otherPriv := newTestIdentity().sign

	for i := range lockThreshold {
		chRec := doChallenge(t, h, user.username)
		var ch challengeResponse
		if err := json.Unmarshal(chRec.Body.Bytes(), &ch); err != nil {
			t.Fatalf("decoding challenge response: %v", err)
		}
		nonce, _ := base64.StdEncoding.DecodeString(ch.Nonce)
		wrongSig, err := crypto.CompositeSign(otherPriv, crypto.ContextLoginChallenge, nonce)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		rec := doVerify(t, h, verifyRequest{
			Username:  user.username,
			Nonce:     ch.Nonce,
			Signature: base64.StdEncoding.EncodeToString(wrongSig),
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: status = %d, want %d, body: %s", i+1, rec.Code, http.StatusUnauthorized, rec.Body.String())
		}
	}

	// Now attempt a REAL login with the correct key -- must be rejected as
	// locked, not accepted, even though the signature would otherwise be
	// valid.
	rec := completeLogin(t, h, user)
	if rec.Code != http.StatusForbidden {
		t.Errorf("locked-account login status = %d, want %d, body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
}

// TestChallengeFloodDoesNotBlockLogin is #390 end to end. Somebody who knows the username asks
// for challenges in a loop while the user is deriving their signature. The user's nonce must still
// be good when the signature arrives, and the flood must not have touched the lockout counter
// either (issue #27's round-24 comment: a failed conditional delete is not a signature failure).
func TestChallengeFloodDoesNotBlockLogin(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	user := registerTestUser(t, h)

	first := doChallenge(t, h, user.username)
	var firstCh challengeResponse
	if err := json.Unmarshal(first.Body.Bytes(), &firstCh); err != nil {
		t.Fatalf("decoding challenge response: %v", err)
	}
	for range lockThreshold + 20 {
		rec := doChallenge(t, h, user.username)
		var ch challengeResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &ch); err != nil {
			t.Fatalf("decoding flood response: %v", err)
		}
		if ch.Nonce != firstCh.Nonce {
			t.Fatalf("a request during the window was handed a different nonce: the user's would be replaced")
		}
	}

	// The user's signature over the FIRST nonce arrives after the flood and must land.
	nonce, _ := base64.StdEncoding.DecodeString(firstCh.Nonce)
	sig, err := crypto.CompositeSign(user.signKey, crypto.ContextLoginChallenge, nonce)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	rec := doVerify(t, h, verifyRequest{
		Username:  user.username,
		Nonce:     firstCh.Nonce,
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login after a flood status = %d, want %d, body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

// TestChallengeIssuedAgainAfterSpend: a spent nonce is gone, and the next request gets a new one.
func TestChallengeIssuedAgainAfterSpend(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	user := registerTestUser(t, h)

	first := doChallenge(t, h, user.username)
	var firstCh challengeResponse
	if err := json.Unmarshal(first.Body.Bytes(), &firstCh); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	nonce, _ := base64.StdEncoding.DecodeString(firstCh.Nonce)
	sig, _ := crypto.CompositeSign(user.signKey, crypto.ContextLoginChallenge, nonce)
	if rec := doVerify(t, h, verifyRequest{Username: user.username, Nonce: firstCh.Nonce, Signature: base64.StdEncoding.EncodeToString(sig)}); rec.Code != http.StatusOK {
		t.Fatalf("first login status = %d", rec.Code)
	}

	var next challengeResponse
	if err := json.Unmarshal(doChallenge(t, h, user.username).Body.Bytes(), &next); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	if next.Nonce == firstCh.Nonce {
		t.Error("the nonce that was just spent was handed out again")
	}
}

// TestSharedNonceCanBeSpentWithABadSignature documents what #390 leaves in place on purpose.
// Everyone who asks gets the same nonce, so someone who is not the user can spend it by sending a
// bad signature before the user does. That is the lockout path, not a silent one: the bad
// signature is counted, and five of them lock the account (TestLockoutAfterFiveFailures). The
// design accepts that denial because it shows (an account that is locked says so) and is bounded
// (five minutes, rate limited), unlike the flood it replaces.
func TestSharedNonceCanBeSpentWithABadSignature(t *testing.T) {
	database := testDB(t)
	h := New(config.FromEnv(), database)
	user := registerTestUser(t, h)
	otherPriv := newTestIdentity().sign

	userCh := doChallenge(t, h, user.username)
	var ch challengeResponse
	if err := json.Unmarshal(userCh.Body.Bytes(), &ch); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	// The other party asks, gets the same nonce, and spends it with a signature that is not the user's.
	var theirs challengeResponse
	if err := json.Unmarshal(doChallenge(t, h, user.username).Body.Bytes(), &theirs); err != nil {
		t.Fatalf("decoding: %v", err)
	}
	if theirs.Nonce != ch.Nonce {
		t.Fatal("setup: the second request was not handed the same nonce")
	}
	nonce, _ := base64.StdEncoding.DecodeString(theirs.Nonce)
	badSig, _ := crypto.CompositeSign(otherPriv, crypto.ContextLoginChallenge, nonce)
	rec := doVerify(t, h, verifyRequest{Username: user.username, Nonce: theirs.Nonce, Signature: base64.StdEncoding.EncodeToString(badSig)})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad-signature verify status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	// The user's own signature now finds the nonce spent...
	goodSig, _ := crypto.CompositeSign(user.signKey, crypto.ContextLoginChallenge, nonce)
	rec = doVerify(t, h, verifyRequest{Username: user.username, Nonce: ch.Nonce, Signature: base64.StdEncoding.EncodeToString(goodSig)})
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("user's verify after the nonce was spent status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	// ...and the attempt was counted, which is what makes this the visible lockout path.
	got, err := database.GetUserByID(context.Background(), user.userID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if got.FailedVerifyCount != 1 {
		t.Errorf("FailedVerifyCount = %d, want 1", got.FailedVerifyCount)
	}
	// The user can simply ask again and log in.
	if rec := completeLogin(t, h, user); rec.Code != http.StatusOK {
		t.Errorf("retry login status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestVerifyMalformedRequests(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	user := registerTestUser(t, h)

	cases := []struct {
		name string
		req  verifyRequest
	}{
		{"empty nonce", verifyRequest{Username: user.username, Nonce: "", Signature: base64.StdEncoding.EncodeToString(make([]byte, crypto.CompositeSignatureSize))}},
		{"not base64 nonce", verifyRequest{Username: user.username, Nonce: "not-valid-base64!!", Signature: base64.StdEncoding.EncodeToString(make([]byte, crypto.CompositeSignatureSize))}},
		{"wrong length nonce", verifyRequest{Username: user.username, Nonce: base64.StdEncoding.EncodeToString([]byte("short")), Signature: base64.StdEncoding.EncodeToString(make([]byte, crypto.CompositeSignatureSize))}},
		{"empty signature", verifyRequest{Username: user.username, Nonce: base64.StdEncoding.EncodeToString(make([]byte, challengeNonceSize)), Signature: ""}},
		{"wrong length signature", verifyRequest{Username: user.username, Nonce: base64.StdEncoding.EncodeToString(make([]byte, challengeNonceSize)), Signature: base64.StdEncoding.EncodeToString([]byte("short"))}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doVerify(t, h, tc.req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d, body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}
}

// TestChallengeReturnsUserSpecificMaterial confirms the happy-path response
// actually carries this user's real salt/params/wrapped keys, not the
// unknown-username placeholder shape -- reading the stored item directly
// via a raw client, independent of the handler under test.
func TestChallengeReturnsUserSpecificMaterial(t *testing.T) {
	table := testTableName()
	ddb := rawDDB(t)
	h := New(config.FromEnv(), testDB(t))
	user := registerTestUser(t, h)

	out, err := ddb.GetItem(context.Background(), &dynamodb.GetItemInput{
		TableName: aws.String(table),
		Key: map[string]types.AttributeValue{
			"PK": &types.AttributeValueMemberS{Value: "USER#" + user.userID},
			"SK": &types.AttributeValueMemberS{Value: "PROFILE"},
		},
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		t.Fatalf("GetItem: %v", err)
	}
	var stored models.User
	if err := attributevalue.UnmarshalMap(out.Item, &stored); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	rec := doChallenge(t, h, user.username)
	var ch challengeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ch); err != nil {
		t.Fatalf("decoding challenge response: %v", err)
	}

	if ch.UserID != user.userID {
		t.Errorf("UserID = %q, want %q", ch.UserID, user.userID)
	}
	if ch.Salt != base64.StdEncoding.EncodeToString(stored.Salt) {
		t.Errorf("Salt does not match the stored value")
	}
	if ch.WrappedPrivateKeys.Ciphertext != base64.StdEncoding.EncodeToString(stored.WrappedPrivateKeys.Ciphertext) {
		t.Errorf("WrappedPrivateKeys.Ciphertext does not match the stored value")
	}
	if ch.Argon2Params.MemoryKiB != stored.Argon2Params.MemoryKiB {
		t.Errorf("Argon2Params.MemoryKiB = %d, want %d", ch.Argon2Params.MemoryKiB, stored.Argon2Params.MemoryKiB)
	}
}

// TestVerifyRefusesAnEd25519OnlySignature is #406's login case: the user's
// own key makes a valid Ed25519 half, but the ML-DSA-65 half is garbage. The
// login is refused like any wrong signature and counts toward the lockout,
// so an attacker who could forge only classical signatures gets nowhere.
func TestVerifyRefusesAnEd25519OnlySignature(t *testing.T) {
	database := testDB(t)
	h := New(config.FromEnv(), database)
	user := registerTestUser(t, h)

	var ch challengeResponse
	if err := json.Unmarshal(doChallenge(t, h, user.username).Body.Bytes(), &ch); err != nil {
		t.Fatalf("decoding challenge response: %v", err)
	}
	nonce, _ := base64.StdEncoding.DecodeString(ch.Nonce)
	sig, err := crypto.CompositeSign(user.signKey, crypto.ContextLoginChallenge, nonce)
	if err != nil {
		t.Fatalf("CompositeSign: %v", err)
	}
	// Keep the real Ed25519 half and replace the ML-DSA half with junk.
	for i := ed25519.SignatureSize; i < len(sig); i++ {
		sig[i] = byte(i)
	}
	if !ed25519.Verify(user.signPub[:ed25519.PublicKeySize], crypto.CompositeMessage(crypto.ContextLoginChallenge, nonce), sig[:ed25519.SignatureSize]) {
		t.Fatal("setup: the Ed25519 half should verify on its own")
	}

	rec := doVerify(t, h, verifyRequest{Username: user.username, Nonce: ch.Nonce, Signature: base64.StdEncoding.EncodeToString(sig)})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d, body: %s", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
	got, err := database.GetUserByID(context.Background(), user.userID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if got.FailedVerifyCount != 1 {
		t.Errorf("FailedVerifyCount = %d, want 1", got.FailedVerifyCount)
	}
}
