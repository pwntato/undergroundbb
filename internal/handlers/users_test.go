package handlers

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/pwntato/undergroundbb/internal/config"
	"github.com/pwntato/undergroundbb/internal/models"
)

func doGetUser(t *testing.T, h *Handler, cookie *http.Cookie, id string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/users/"+id, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	mux.ServeHTTP(rec, req)
	return rec
}

func TestGetUserProjection(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	target := registerTestUser(t, h)
	_, cookie := loggedInUser(t, h)

	rec := doGetUser(t, h, cookie, target.userID)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body: %s", rec.Code, rec.Body.String())
	}
	var got userProjection
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.UserID != target.userID || got.Username != target.username {
		t.Errorf("identity = %q/%q, want %q/%q", got.UserID, got.Username, target.userID, target.username)
	}
	if got.SigningPublicKey != base64.StdEncoding.EncodeToString(target.signPub) ||
		got.WrappingPublicKey != base64.StdEncoding.EncodeToString(target.wrapPub) {
		t.Errorf("keys do not match registered keys: %+v", got)
	}
	if got.SupersededSigningKeys == nil || len(got.SupersededSigningKeys) != 0 {
		t.Errorf("supersededSigningKeys = %#v, want empty non-nil (serialises as [])", got.SupersededSigningKeys)
	}
}

// The projection is an allowlist: none of the item's secret-bearing fields
// may appear in the body, whatever their JSON names.
func TestGetUserProjectionLeaksNothingElse(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	target := registerTestUser(t, h)
	_, cookie := loggedInUser(t, h)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(doGetUser(t, h, cookie, target.userID).Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"userId": true, "username": true, "signingPublicKey": true, "wrappingPublicKey": true, "supersededSigningKeys": true, "keyEpoch": true, "keyChanges": true, "createdDay": true}
	for k := range raw {
		if !want[k] {
			t.Errorf("unexpected field %q in projection", k)
		}
	}
	if len(raw) != len(want) {
		t.Errorf("got %d fields, want %d", len(raw), len(want))
	}
}

func TestGetUserAuthAndNotFound(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	target := registerTestUser(t, h)
	_, cookie := loggedInUser(t, h)

	if rec := doGetUser(t, h, nil, target.userID); rec.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d, want 401", rec.Code)
	}
	unknown := doGetUser(t, h, cookie, "3f0c7a52-1111-4222-8333-444455556666")
	malformed := doGetUser(t, h, cookie, "not-a-uuid")
	if unknown.Code != 404 || malformed.Code != 404 {
		t.Fatalf("statuses = %d %d, want 404 both", unknown.Code, malformed.Code)
	}
	if unknown.Body.String() != malformed.Body.String() {
		t.Error("404 bodies differ")
	}
}

// TestGetUserServesSupersededKeys: after two real rotations the single read
// serves both old keys, rebuilt from the KEYCHANGE# chain (#407), with the same
// intervals the PROFILE row holds, and the batch read serves the same list
// while it fits the row (db.RowSupersededKeys).
func TestGetUserServesSupersededKeys(t *testing.T) {
	h := noCooldown(t)
	target, cookie := loggedInUser(t, h)
	first := signedRotation(t, target, rotateOpts{})
	if rec := doRotateKeys(t, h, cookie, first.req); rec.Code != http.StatusOK {
		t.Fatalf("first rotation: %d %s", rec.Code, rec.Body.String())
	}
	second := signedRotation(t, first.next, rotateOpts{epoch: 1, credVersion: 2})
	if rec := doRotateKeys(t, h, loginCookie(t, h, first.next), second.req); rec.Code != http.StatusOK {
		t.Fatalf("second rotation: %d %s", rec.Code, rec.Body.String())
	}
	_, cookie = loggedInUser(t, h)

	stored, err := h.db.GetUserByID(t.Context(), target.userID)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]supersededKeyEntry, 0, len(stored.SupersededSigningKeys))
	for _, k := range stored.SupersededSigningKeys {
		want = append(want, supersededKeyEntry{PublicKey: base64.StdEncoding.EncodeToString(k.PublicKey), From: k.From, Until: k.Until})
	}
	if len(want) != 2 || want[0].PublicKey != base64.StdEncoding.EncodeToString(target.signPub) || want[1].PublicKey != base64.StdEncoding.EncodeToString(first.next.signPub) {
		t.Fatalf("row's superseded keys = %+v, want the first and second keys", want)
	}

	var got userProjection
	if err := json.Unmarshal(doGetUser(t, h, cookie, target.userID).Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.SupersededSigningKeys, want) {
		t.Errorf("single read superseded = %+v, want %+v", got.SupersededSigningKeys, want)
	}
	code, batch, body := doBatchUsers(t, h, cookie, []string{target.userID})
	if code != http.StatusOK || len(batch.Users) != 1 {
		t.Fatalf("batch: %d %s", code, body)
	}
	if !reflect.DeepEqual(batch.Users[0].SupersededSigningKeys, want) {
		t.Errorf("batch superseded = %+v, want %+v", batch.Users[0].SupersededSigningKeys, want)
	}
}

// KeyEpoch is plaintext and served (#62); an account that never rotated has no
// attribute and reads as 0.
func TestProjectUserServesKeyEpoch(t *testing.T) {
	if got := projectUser("u", &models.User{}, nil).KeyEpoch; got != 0 {
		t.Errorf("absent KeyEpoch served as %d, want 0", got)
	}
	if got := projectUser("u", &models.User{KeyEpoch: 2}, nil).KeyEpoch; got != 2 {
		t.Errorf("KeyEpoch = %d, want 2", got)
	}
}
