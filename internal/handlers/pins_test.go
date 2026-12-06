package handlers

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pwntato/undergroundbb/internal/config"
	"github.com/pwntato/undergroundbb/internal/crypto"
)

func pinB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// signedPin builds a pin request signed by pinner over the given fields.
func signedPin(t *testing.T, pinner registeredUser, pinnedID string, wrapping []byte, keys ...[]byte) pinRequest {
	t.Helper()
	return signedPinAt(t, pinner, pinnedID, wrapping, 0, utcToday(), keys...)
}

func utcToday() string { return time.Now().UTC().Format("2006-01-02") }

// signedPinAt is signedPin with an explicit pinned KeyEpoch and signed day.
func signedPinAt(t *testing.T, pinner registeredUser, pinnedID string, wrapping []byte, epoch uint64, day string, keys ...[]byte) pinRequest {
	t.Helper()
	digest := crypto.KeySetDigest(keys)
	payload := crypto.PinPayload(pinner.userID, pinnedID, pinner.signPub, wrapping, digest, epoch, day)
	sig, err := crypto.CompositeSign(pinner.signKey, crypto.ContextPin, payload)
	if err != nil {
		t.Fatal(err)
	}
	return pinRequest{
		SigningKeySetDigest:    pinB64(digest),
		WrappingPublicKey:      pinB64(wrapping),
		PinnerSigningPublicKey: pinB64(pinner.signPub),
		Signature:              pinB64(sig),
		KeyEpoch:               epoch,
		SignedDay:              day,
	}
}

func doPutPin(t *testing.T, h *Handler, cookie *http.Cookie, pinnedID string, body any) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/pins/"+pinnedID, bytes.NewReader(raw))
	if cookie != nil {
		req.AddCookie(cookie)
	}
	mux.ServeHTTP(rec, req)
	return rec
}

func doListPins(t *testing.T, h *Handler, cookie *http.Cookie, query string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/pins"+query, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	mux.ServeHTTP(rec, req)
	return rec
}

func decodePins(t *testing.T, rec *httptest.ResponseRecorder) listPinsResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	var resp listPinsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestPutPinRoundTripsAndReplaces(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	alice, cookie := loggedInUser(t, h)
	bob := registerTestUser(t, h)

	req := signedPin(t, alice, bob.userID, bob.wrapPub, bob.signPub)
	if rec := doPutPin(t, h, cookie, bob.userID, req); rec.Code != http.StatusNoContent {
		t.Fatalf("put: %d %s", rec.Code, rec.Body.String())
	}
	resp := decodePins(t, doListPins(t, h, cookie, ""))
	if len(resp.Pins) != 1 || resp.Pins[0].PinnedUserID != bob.userID ||
		resp.Pins[0].Signature != req.Signature ||
		resp.Pins[0].PinnerSigningPublicKey != pinB64(alice.signPub) ||
		resp.Pins[0].WrappingPublicKey != pinB64(bob.wrapPub) ||
		resp.Pins[0].SigningKeySetDigest != pinB64(crypto.KeySetDigest([][]byte{bob.signPub})) {
		t.Fatalf("pins = %+v", resp.Pins)
	}

	// Re-pinning replaces rather than duplicates.
	extra := newSigningPub()
	req2 := signedPin(t, alice, bob.userID, bob.wrapPub, bob.signPub, extra)
	if rec := doPutPin(t, h, cookie, bob.userID, req2); rec.Code != http.StatusNoContent {
		t.Fatalf("re-put: %d %s", rec.Code, rec.Body.String())
	}
	resp = decodePins(t, doListPins(t, h, cookie, ""))
	if len(resp.Pins) != 1 || resp.Pins[0].SigningKeySetDigest != req2.SigningKeySetDigest || resp.Pins[0].Signature != req2.Signature {
		t.Fatalf("after replace pins = %+v", resp.Pins)
	}
}

func TestPutPinRejectsBadInput(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	alice, cookie := loggedInUser(t, h)
	bob := registerTestUser(t, h)
	carol := registerTestUser(t, h)
	good := signedPin(t, alice, bob.userID, bob.wrapPub, bob.signPub)

	if rec := doPutPin(t, h, nil, bob.userID, good); rec.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d, want 401", rec.Code)
	}
	if rec := doPutPin(t, h, cookie, alice.userID, signedPin(t, alice, alice.userID, alice.wrapPub, alice.signPub)); rec.Code != http.StatusBadRequest {
		t.Errorf("self pin: %d, want 400", rec.Code)
	}
	if rec := doPutPin(t, h, cookie, "not-a-uuid", good); rec.Code != http.StatusNotFound {
		t.Errorf("malformed id: %d, want 404", rec.Code)
	}
	if rec := doPutPin(t, h, cookie, "3f0c7a52-1111-4222-8333-444455556666", signedPin(t, alice, "3f0c7a52-1111-4222-8333-444455556666", bob.wrapPub, bob.signPub)); rec.Code != http.StatusNotFound {
		t.Errorf("unknown pinned user: %d, want 404", rec.Code)
	}

	// Mutation targets: each must fail on the SIGNATURE, so the body is
	// otherwise well-formed.
	copied := good // signed for bob, submitted for carol
	if rec := doPutPin(t, h, cookie, carol.userID, copied); rec.Code != http.StatusBadRequest {
		t.Errorf("pin copied to another pinned user: %d, want 400", rec.Code)
	}
	tampered := good
	tampered.WrappingPublicKey = pinB64(carol.wrapPub)
	if rec := doPutPin(t, h, cookie, bob.userID, tampered); rec.Code != http.StatusBadRequest {
		t.Errorf("tampered wrapping key: %d, want 400", rec.Code)
	}
	brokenMLDSA := good
	brokenMLDSA.Signature = breakMLDSAHalf(t, good.Signature)
	if rec := doPutPin(t, h, cookie, bob.userID, brokenMLDSA); rec.Code != http.StatusBadRequest {
		t.Errorf("ML-DSA half broken: %d, want 400", rec.Code)
	}
	other := newTestIdentity().sign
	forged := signedPin(t, registeredUser{userID: alice.userID, signKey: other, signPub: other.PublicKey}, bob.userID, bob.wrapPub, bob.signPub)
	if rec := doPutPin(t, h, cookie, bob.userID, forged); rec.Code != http.StatusConflict {
		t.Errorf("signed under a key that is not my current one: %d, want 409", rec.Code)
	}
	wrongCtxPayload := crypto.PinPayload(alice.userID, bob.userID, alice.signPub, bob.wrapPub, crypto.KeySetDigest([][]byte{bob.signPub}), 0, utcToday())
	wrongCtx, _ := crypto.CompositeSign(alice.signKey, crypto.ContextRoleGrant, wrongCtxPayload)
	badCtx := good
	badCtx.Signature = pinB64(wrongCtx)
	if rec := doPutPin(t, h, cookie, bob.userID, badCtx); rec.Code != http.StatusBadRequest {
		t.Errorf("wrong signing context: %d, want 400", rec.Code)
	}

	// v2: the day and the epoch are signed, so changing either after signing
	// fails on the signature; an unsigned-but-consistent change fails earlier.
	dayTampered := good
	dayTampered.SignedDay = time.Now().UTC().Add(-time.Hour * 24).Format("2006-01-02")
	if rec := doPutPin(t, h, cookie, bob.userID, dayTampered); rec.Code != http.StatusBadRequest {
		t.Errorf("signed day changed after signing: %d, want 400", rec.Code)
	}
	for name, day := range map[string]string{
		"backdated":   time.Now().UTC().Add(-72 * time.Hour).Format("2006-01-02"),
		"future":      time.Now().UTC().Add(72 * time.Hour).Format("2006-01-02"),
		"not a date":  "yesterday",
		"wrong shape": "2026-1-2",
	} {
		req := signedPinAt(t, alice, bob.userID, bob.wrapPub, 0, day, bob.signPub)
		if rec := doPutPin(t, h, cookie, bob.userID, req); rec.Code != http.StatusBadRequest {
			t.Errorf("signed day %s (%q): %d, want 400", name, day, rec.Code)
		}
	}
	staleEpoch := signedPinAt(t, alice, bob.userID, bob.wrapPub, 3, utcToday(), bob.signPub)
	rec := doPutPin(t, h, cookie, bob.userID, staleEpoch)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "pin_epoch_stale") {
		t.Errorf("epoch the pinned user is not at: %d %s, want 409 pin_epoch_stale", rec.Code, rec.Body.String())
	}
	epochTampered := good
	epochTampered.KeyEpoch = 1
	if rec := doPutPin(t, h, cookie, bob.userID, epochTampered); rec.Code != http.StatusConflict {
		t.Errorf("epoch changed after signing: %d, want 409 (checked against the served epoch first)", rec.Code)
	}

	shape := func(mutate func(*pinRequest)) *httptest.ResponseRecorder {
		r := good
		mutate(&r)
		return doPutPin(t, h, cookie, bob.userID, r)
	}
	if rec := shape(func(r *pinRequest) { r.SigningKeySetDigest = "" }); rec.Code != http.StatusBadRequest {
		t.Errorf("no key set digest: %d, want 400", rec.Code)
	}
	if rec := shape(func(r *pinRequest) { r.SigningKeySetDigest = pinB64(make([]byte, crypto.KeySetDigestSize-1)) }); rec.Code != http.StatusBadRequest {
		t.Errorf("short digest: %d, want 400", rec.Code)
	}
	if rec := shape(func(r *pinRequest) { r.SigningKeySetDigest = pinB64(make([]byte, crypto.KeySetDigestSize+1)) }); rec.Code != http.StatusBadRequest {
		t.Errorf("long digest: %d, want 400", rec.Code)
	}
	// Signed by the pinner over the wrong-length digest, so only the length
	// check stands between it and the table.
	for _, n := range []int{crypto.KeySetDigestSize - 1, crypto.KeySetDigestSize + 1} {
		odd := make([]byte, n)
		payload := crypto.PinPayload(alice.userID, bob.userID, alice.signPub, bob.wrapPub, odd, 0, utcToday())
		oddSig, err := crypto.CompositeSign(alice.signKey, crypto.ContextPin, payload)
		if err != nil {
			t.Fatal(err)
		}
		if rec := shape(func(r *pinRequest) { r.SigningKeySetDigest, r.Signature = pinB64(odd), pinB64(oddSig) }); rec.Code != http.StatusBadRequest {
			t.Errorf("signed %d-byte digest: %d, want 400", n, rec.Code)
		}
	}
	if rec := shape(func(r *pinRequest) { r.SigningKeySetDigest = "!!!" }); rec.Code != http.StatusBadRequest {
		t.Errorf("digest not base64: %d, want 400", rec.Code)
	}
	if rec := shape(func(r *pinRequest) {
		r.SigningKeySetDigest = pinB64(crypto.KeySetDigest([][]byte{bob.signPub, newSigningPub()}))
	}); rec.Code != http.StatusBadRequest {
		t.Errorf("digest changed after signing: %d, want 400", rec.Code)
	}
	if rec := shape(func(r *pinRequest) { r.WrappingPublicKey = "!!!" }); rec.Code != http.StatusBadRequest {
		t.Errorf("bad wrapping key: %d, want 400", rec.Code)
	}
	if rec := shape(func(r *pinRequest) { r.Signature = pinB64(make([]byte, crypto.CompositeSignatureSize-1)) }); rec.Code != http.StatusBadRequest {
		t.Errorf("short signature: %d, want 400", rec.Code)
	}

	if got := decodePins(t, doListPins(t, h, cookie, "")); len(got.Pins) != 0 {
		t.Errorf("a rejected write stored %d pins, want 0", len(got.Pins))
	}
}

func TestListPinsIsPrivatePaginatedAndValidated(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	alice, aliceCookie := loggedInUser(t, h)
	_, bobCookie := loggedInUser(t, h)
	for i := 0; i < 3; i++ {
		target := registerTestUser(t, h)
		if rec := doPutPin(t, h, aliceCookie, target.userID, signedPin(t, alice, target.userID, target.wrapPub, target.signPub)); rec.Code != http.StatusNoContent {
			t.Fatalf("put %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}

	if rec := doListPins(t, h, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d, want 401", rec.Code)
	}
	if got := decodePins(t, doListPins(t, h, bobCookie, "")); len(got.Pins) != 0 {
		t.Errorf("another user sees %d of alice's pins, want 0", len(got.Pins))
	}

	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for {
		q := "?limit=2"
		if cursor != "" {
			q += "&cursor=" + cursor
		}
		page := decodePins(t, doListPins(t, h, aliceCookie, q))
		for _, p := range page.Pins {
			if seen[p.PinnedUserID] {
				t.Fatalf("pin %s served twice", p.PinnedUserID)
			}
			seen[p.PinnedUserID] = true
		}
		pages++
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
		if pages > 5 {
			t.Fatal("pagination did not terminate")
		}
	}
	if len(seen) != 3 || pages != 2 {
		t.Errorf("saw %d pins over %d pages, want 3 over 2", len(seen), pages)
	}

	for _, q := range []string{"?limit=0", "?limit=201", "?limit=x", "?cursor=nope"} {
		if rec := doListPins(t, h, aliceCookie, q); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", q, rec.Code)
		}
	}
}

// TestPinOfAUserPastManyRotationsIsOneSize is #404's fix: a pin carried every
// signing key the pinned user had held, so after 64 rotations (65 keys) nobody
// could newly pin them, and the row would pass DynamoDB's 400 KB item limit at
// about 190. A pin now signs and stores the set's digest: 300 keys pin, the
// pin comes back with the digest of those keys, and the body is the same size
// as a pin of one key.
func TestPinOfAUserPastManyRotationsIsOneSize(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	alice, cookie := loggedInUser(t, h)
	bob := registerTestUser(t, h)
	keys := [][]byte{bob.signPub}
	for len(keys) < 300 {
		keys = append(keys, newSigningPub())
	}
	many := signedPin(t, alice, bob.userID, bob.wrapPub, keys...)
	if rec := doPutPin(t, h, cookie, bob.userID, many); rec.Code != http.StatusNoContent {
		t.Fatalf("put with %d keys: %d %s", len(keys), rec.Code, rec.Body.String())
	}
	resp := decodePins(t, doListPins(t, h, cookie, ""))
	if len(resp.Pins) != 1 || resp.Pins[0].SigningKeySetDigest != pinB64(crypto.KeySetDigest(keys)) {
		t.Fatalf("pins = %+v", resp.Pins)
	}
	one, _ := json.Marshal(signedPin(t, alice, bob.userID, bob.wrapPub, bob.signPub))
	big, _ := json.Marshal(many)
	if len(big) != len(one) {
		t.Errorf("a pin of %d keys is %d bytes, a pin of one is %d; want the same", len(keys), len(big), len(one))
	}
}
