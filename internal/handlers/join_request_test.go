package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/pwntato/undergroundbb/internal/config"
	"github.com/pwntato/undergroundbb/internal/crypto"
	"github.com/pwntato/undergroundbb/internal/idgen"
	"github.com/pwntato/undergroundbb/internal/models"
)

// Join requests (#72). Every test builds its own users and group (unique ids), so none depends on
// what another left in the table.

func signedJoinRequest(t *testing.T, user registeredUser, groupID, requestID string) createJoinRequestRequest {
	t.Helper()
	payload := crypto.JoinRequestPayload(requestID, groupID, user.userID, user.signPub, user.wrapPub)
	sig, err := crypto.CompositeSign(user.signKey, crypto.ContextJoinRequest, payload)
	if err != nil {
		t.Fatalf("sign join request: %v", err)
	}
	return createJoinRequestRequest{RequestID: requestID, Signature: base64.StdEncoding.EncodeToString(sig)}
}

func newRequestID(t *testing.T) string {
	t.Helper()
	id, err := idgen.UUID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// requestToJoin has user ask to join groupID and fails the test unless it is accepted.
func requestToJoin(t *testing.T, h *Handler, user registeredUser, cookie *http.Cookie, groupID string) string {
	t.Helper()
	id := newRequestID(t)
	rec := doJSON(t, h, http.MethodPost, "/api/groups/"+groupID+"/join-requests", cookie, signedJoinRequest(t, user, groupID, id))
	if rec.Code != http.StatusCreated {
		t.Fatalf("request to join: %d %s", rec.Code, rec.Body.String())
	}
	return id
}

func approveBodyFor(t *testing.T, h *Handler, approver registeredUser, groupID, requestID string, requester registeredUser) approveJoinRequestRequest {
	t.Helper()
	return approveJoinRequestRequest{
		RequestID:       requestID,
		WrappedGroupKey: wrappedKey{KEMCiphertext: b64(crypto.XWingCiphertextSize), Nonce: b64(12), Ciphertext: b64(48)},
		Generation:      0,
		Admission:       signedAdmission(t, h, approver, groupID, requestID, requester),
	}
}

func joinPath(groupID, rest string) string {
	return "/api/groups/" + groupID + "/join-requests" + rest
}

// setRequestRow rewrites fields of a request row directly, to put it in a state the API alone
// cannot (an expired TTL that DynamoDB has not swept yet).
func setRequestTTL(t *testing.T, groupID, userID string, ttl int64) {
	t.Helper()
	_, err := rawDDB(t).UpdateItem(context.Background(), &dynamodb.UpdateItemInput{
		TableName: aws.String(testTableName()),
		Key: map[string]types.AttributeValue{
			"PK": &types.AttributeValueMemberS{Value: "GROUP#" + groupID},
			"SK": &types.AttributeValueMemberS{Value: "REQ#" + userID},
		},
		UpdateExpression:         aws.String("SET #t = :t"),
		ExpressionAttributeNames: map[string]string{"#t": "TTL"},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":t": &types.AttributeValueMemberN{Value: strconv.FormatInt(ttl, 10)},
		},
		ConditionExpression: aws.String("attribute_exists(PK)"),
	})
	if err != nil {
		t.Fatalf("setRequestTTL: %v", err)
	}
}

type joinFixture struct {
	h            *Handler
	admin        registeredUser
	adminCookie  *http.Cookie
	groupID      string
	requester    registeredUser
	requesterCkE *http.Cookie
}

func newJoinFixture(t *testing.T) joinFixture {
	t.Helper()
	h := New(config.FromEnv(), testDB(t))
	admin, adminCookie := loggedInUser(t, h)
	groupID := createPublicGroup(t, h, admin, adminCookie)
	requester, requesterCookie := loggedInUser(t, h)
	return joinFixture{h: h, admin: admin, adminCookie: adminCookie, groupID: groupID, requester: requester, requesterCkE: requesterCookie}
}

func TestCreateJoinRequestStoresPendingRowWithTheRequestersKeys(t *testing.T) {
	f := newJoinFixture(t)
	id := requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)

	jr, err := f.h.db.GetJoinRequest(t.Context(), f.groupID, f.requester.userID, time.Now())
	if err != nil || jr == nil {
		t.Fatalf("GetJoinRequest = %v, %v", jr, err)
	}
	if jr.Status != models.JoinRequestPending || jr.RequestID != id || jr.RequesterUserID != f.requester.userID {
		t.Errorf("row = %+v", jr)
	}
	if string(jr.SigningPublicKey) != string(f.requester.signPub) || string(jr.WrappingPublicKey) != string(f.requester.wrapPub) {
		t.Error("the row holds keys other than the requester's own")
	}
	if jr.GSI1PK != "USER#"+f.requester.userID || !strings.HasPrefix(jr.GSI1SK, "REQ#"+time.Now().UTC().Format("2006-01-02")+"#") {
		t.Errorf("GSI1 entry = %q / %q, want USER#<requester> / REQ#<day>#<rand>", jr.GSI1PK, jr.GSI1SK)
	}
	// Pending lives about 90 days, rounded to the end of a UTC day.
	ttl := time.Unix(jr.TTL, 0).UTC()
	if d := time.Until(ttl); d < 89*24*time.Hour || d > 91*24*time.Hour || ttl.Format("15:04:05") != "23:59:59" {
		t.Errorf("TTL = %v", ttl)
	}
}

func TestCreateJoinRequestRefusals(t *testing.T) {
	f := newJoinFixture(t)
	private := createTestGroupWithMembers(t, f.h, f.admin, f.adminCookie)

	t.Run("a private group answers like a missing one", func(t *testing.T) {
		id := newRequestID(t)
		for _, gid := range []string{private, newRequestID(t)} {
			rec := doJSON(t, f.h, http.MethodPost, joinPath(gid, ""), f.requesterCkE, signedJoinRequest(t, f.requester, gid, id))
			if rec.Code != http.StatusNotFound {
				t.Errorf("group %s: status = %d, want 404, body %s", gid, rec.Code, rec.Body.String())
			}
		}
	})
	t.Run("not signed in", func(t *testing.T) {
		rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, ""), nil, signedJoinRequest(t, f.requester, f.groupID, newRequestID(t)))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", rec.Code)
		}
	})
	t.Run("a signature over another group, request id or key", func(t *testing.T) {
		id := newRequestID(t)
		other, _ := loggedInUser(t, f.h)
		bad := map[string]createJoinRequestRequest{
			"other group":      signedJoinRequest(t, f.requester, newRequestID(t), id),
			"other request id": {RequestID: id, Signature: signedJoinRequest(t, f.requester, f.groupID, newRequestID(t)).Signature},
			"another user":     signedJoinRequest(t, other, f.groupID, id),
			"ML-DSA half broken": func() createJoinRequestRequest {
				r := signedJoinRequest(t, f.requester, f.groupID, id)
				r.Signature = breakMLDSAHalf(t, r.Signature)
				return r
			}(),
			// The right keys and request, signed over someone else's uuid: a signature for a different account.
			"another user's uuid": {RequestID: id, Signature: func() string {
				payload := crypto.JoinRequestPayload(id, f.groupID, other.userID, f.requester.signPub, f.requester.wrapPub)
				sig, err := crypto.CompositeSign(f.requester.signKey, crypto.ContextJoinRequest, payload)
				if err != nil {
					t.Fatal(err)
				}
				return base64.StdEncoding.EncodeToString(sig)
			}()},
		}
		for name, body := range bad {
			rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, ""), f.requesterCkE, body)
			if rec.Code != http.StatusBadRequest || errCode(t, rec) != "bad_signature" {
				t.Errorf("%s: %d %s, want 400 bad_signature", name, rec.Code, rec.Body.String())
			}
		}
	})
	t.Run("malformed fields", func(t *testing.T) {
		good := signedJoinRequest(t, f.requester, f.groupID, newRequestID(t))
		for name, body := range map[string]createJoinRequestRequest{
			"request id not a uuid": {RequestID: "nope", Signature: good.Signature},
			"signature not base64":  {RequestID: good.RequestID, Signature: "***"},
			"signature wrong size":  {RequestID: good.RequestID, Signature: base64.StdEncoding.EncodeToString([]byte("short"))},
		} {
			if rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, ""), f.requesterCkE, body); rec.Code != http.StatusBadRequest {
				t.Errorf("%s: status = %d, want 400", name, rec.Code)
			}
		}
		if rec := doJSON(t, f.h, http.MethodPost, joinPath("not-a-uuid", ""), f.requesterCkE, good); rec.Code != http.StatusBadRequest {
			t.Errorf("bad group id: status = %d, want 400", rec.Code)
		}
	})
	t.Run("a member cannot ask to join", func(t *testing.T) {
		rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, ""), f.adminCookie, signedJoinRequest(t, f.admin, f.groupID, newRequestID(t)))
		if rec.Code != http.StatusConflict || errCode(t, rec) != "already_member" {
			t.Errorf("%d %s, want 409 already_member", rec.Code, rec.Body.String())
		}
	})
	t.Run("nothing was written by any refusal", func(t *testing.T) {
		if jr, err := f.h.db.GetJoinRequest(t.Context(), f.groupID, f.requester.userID, time.Now()); err != nil || jr != nil {
			t.Errorf("a refused request left a row: %v, %v", jr, err)
		}
	})
}

func TestCreateJoinRequestOneSlotPerUserAndTheCoolOffFreesIt(t *testing.T) {
	f := newJoinFixture(t)
	requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)

	rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, ""), f.requesterCkE, signedJoinRequest(t, f.requester, f.groupID, newRequestID(t)))
	if rec.Code != http.StatusConflict || errCode(t, rec) != "request_pending" {
		t.Fatalf("second request: %d %s, want 409 request_pending", rec.Code, rec.Body.String())
	}

	if rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/deny"), f.adminCookie, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("deny: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, ""), f.requesterCkE, signedJoinRequest(t, f.requester, f.groupID, newRequestID(t)))
	if rec.Code != http.StatusConflict || errCode(t, rec) != "request_cooling_off" {
		t.Fatalf("request while cooling off: %d %s, want 409 request_cooling_off", rec.Code, rec.Body.String())
	}
	jr, _ := f.h.db.GetJoinRequest(t.Context(), f.groupID, f.requester.userID, time.Now())
	if !strings.Contains(rec.Body.String(), retryAfterDay(jr)) {
		t.Errorf("the refusal does not name the day the cool-off ends (%s): %s", retryAfterDay(jr), rec.Body.String())
	}

	// DynamoDB deletes expired rows late. A denied row whose TTL has passed must not block a new request.
	setRequestTTL(t, f.groupID, f.requester.userID, time.Now().Add(-time.Hour).Unix())
	id := requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)
	jr, _ = f.h.db.GetJoinRequest(t.Context(), f.groupID, f.requester.userID, time.Now())
	if jr == nil || jr.Status != models.JoinRequestPending || jr.RequestID != id {
		t.Errorf("after the cool-off the slot holds %+v, want the new pending request %s", jr, id)
	}
}

func TestDenyJoinRequestKeepsADeniedRowWithACoolOffTTL(t *testing.T) {
	f := newJoinFixture(t)
	requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)
	if rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/deny"), f.adminCookie, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("deny: %d %s", rec.Code, rec.Body.String())
	}
	jr, err := f.h.db.GetJoinRequest(t.Context(), f.groupID, f.requester.userID, time.Now())
	if err != nil || jr == nil {
		t.Fatalf("a denied request vanished: %v, %v", jr, err)
	}
	if jr.Status != models.JoinRequestDenied {
		t.Errorf("status = %q, want denied", jr.Status)
	}
	ttl := time.Unix(jr.TTL, 0).UTC()
	if d := time.Until(ttl); d < 6*24*time.Hour || d > 8*24*time.Hour || ttl.Format("15:04:05") != "23:59:59" {
		t.Errorf("cool-off TTL = %v, want about 7 days out at the end of a UTC day", ttl)
	}
	// A denied request is no longer in the admin queue, and cannot be denied or approved again.
	list := doJSON(t, f.h, http.MethodGet, joinPath(f.groupID, ""), f.adminCookie, nil)
	if strings.Contains(list.Body.String(), f.requester.userID) {
		t.Errorf("the queue still lists a denied request: %s", list.Body.String())
	}
	if rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/deny"), f.adminCookie, nil); rec.Code != http.StatusNotFound {
		t.Errorf("denying twice: %d, want 404", rec.Code)
	}
	rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/approve"), f.adminCookie,
		approveBodyFor(t, f.h, f.admin, f.groupID, jr.RequestID, f.requester))
	if rec.Code != http.StatusNotFound {
		t.Errorf("approving a denied request: %d %s, want 404", rec.Code, rec.Body.String())
	}
	if m, _ := f.h.db.GetMembership(t.Context(), f.groupID, f.requester.userID); m != nil {
		t.Error("a denied request produced a membership")
	}
}

func TestOnlyAnAdminOrAmbassadorCanListAndDecide(t *testing.T) {
	f := newJoinFixture(t)
	requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)
	bystander, bystanderCookie := loggedInUser(t, f.h)

	for name, cookie := range map[string]*http.Cookie{"requester": f.requesterCkE, "stranger": bystanderCookie, "signed out": nil} {
		want := http.StatusForbidden
		if cookie == nil {
			want = http.StatusUnauthorized
		}
		for what, rec := range map[string]*httptest.ResponseRecorder{
			"list":    doJSON(t, f.h, http.MethodGet, joinPath(f.groupID, ""), cookie, nil),
			"deny":    doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/deny"), cookie, nil),
			"approve": doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/approve"), cookie, approveBodyFor(t, f.h, f.admin, f.groupID, newRequestID(t), f.requester)),
		} {
			if rec.Code != want {
				t.Errorf("%s %s: status = %d, want %d", name, what, rec.Code, want)
			}
		}
	}
	_ = bystander
	if jr, _ := f.h.db.GetJoinRequest(t.Context(), f.groupID, f.requester.userID, time.Now()); jr == nil || jr.Status != models.JoinRequestPending {
		t.Errorf("a refused decision changed the request: %+v", jr)
	}

	// A plain member is not enough either; an ambassador is.
	member, memberCookie := loggedInUser(t, f.h)
	addMember(t, f.groupID, member, models.RoleMember)
	if rec := doJSON(t, f.h, http.MethodGet, joinPath(f.groupID, ""), memberCookie, nil); rec.Code != http.StatusForbidden {
		t.Errorf("a plain member listing the queue: %d, want 403", rec.Code)
	}
	setMembershipRole(t, f.groupID, member.userID, models.RoleAmbassador)
	rec := doJSON(t, f.h, http.MethodGet, joinPath(f.groupID, ""), memberCookie, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), f.requester.userID) {
		t.Errorf("an ambassador listing the queue: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/deny"), memberCookie, nil); rec.Code != http.StatusNoContent {
		t.Errorf("an ambassador denying: %d %s", rec.Code, rec.Body.String())
	}
}

func TestListJoinRequestsReturnsPendingRequestsWithTheirSignedKeys(t *testing.T) {
	f := newJoinFixture(t)
	id := requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)
	denied, deniedCookie := loggedInUser(t, f.h)
	requestToJoin(t, f.h, denied, deniedCookie, f.groupID)
	if rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+denied.userID+"/deny"), f.adminCookie, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("deny: %d", rec.Code)
	}
	expired, expiredCookie := loggedInUser(t, f.h)
	requestToJoin(t, f.h, expired, expiredCookie, f.groupID)
	setRequestTTL(t, f.groupID, expired.userID, time.Now().Add(-time.Minute).Unix())

	rec := doJSON(t, f.h, http.MethodGet, joinPath(f.groupID, ""), f.adminCookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	var resp listJoinRequestsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Requests) != 1 {
		t.Fatalf("queue = %+v, want only the one pending, unexpired request (not the denied or the expired)", resp.Requests)
	}
	e := resp.Requests[0]
	if e.UserID != f.requester.userID || e.RequestID != id {
		t.Errorf("entry = %+v", e)
	}
	if e.SigningPublicKey != base64.StdEncoding.EncodeToString(f.requester.signPub) || e.WrappingPublicKey != base64.StdEncoding.EncodeToString(f.requester.wrapPub) {
		t.Errorf("the entry does not carry the requester's signed keys: %+v", e)
	}
	// The approver's client verifies this itself.
	sig, _ := base64.StdEncoding.DecodeString(e.Signature)
	if !crypto.CompositeVerify(f.requester.signPub, crypto.ContextJoinRequest, crypto.JoinRequestPayload(e.RequestID, f.groupID, f.requester.userID, f.requester.signPub, f.requester.wrapPub), sig) {
		t.Error("the listed signature does not verify against the listed request id, group and keys")
	}
	if e.Day != time.Now().UTC().Format("2006-01-02") {
		t.Errorf("day = %q", e.Day)
	}
}

func TestListJoinRequestsPages(t *testing.T) {
	f := newJoinFixture(t)
	want := map[string]bool{}
	for i := 0; i < 5; i++ {
		u, c := loggedInUser(t, f.h)
		requestToJoin(t, f.h, u, c, f.groupID)
		want[u.userID] = true
	}
	// Two denied rows between pending ones: a filtered read must still return full pages.
	for i := 0; i < 2; i++ {
		u, c := loggedInUser(t, f.h)
		requestToJoin(t, f.h, u, c, f.groupID)
		doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+u.userID+"/deny"), f.adminCookie, nil)
	}
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 10; page++ {
		path := joinPath(f.groupID, "?limit=2")
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		rec := doJSON(t, f.h, http.MethodGet, path, f.adminCookie, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("page %d: %d %s", page, rec.Code, rec.Body.String())
		}
		var resp listJoinRequestsResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if len(resp.Requests) > 2 {
			t.Fatalf("page %d has %d entries, limit was 2", page, len(resp.Requests))
		}
		for _, e := range resp.Requests {
			if seen[e.UserID] {
				t.Fatalf("%s listed twice", e.UserID)
			}
			seen[e.UserID] = true
		}
		if resp.NextCursor == "" {
			break
		}
		cursor = resp.NextCursor
	}
	if len(seen) != len(want) {
		t.Errorf("paging returned %d requests, want %d", len(seen), len(want))
	}
	for id := range want {
		if !seen[id] {
			t.Errorf("request %s never listed", id)
		}
	}

	for name, q := range map[string]string{"limit 0": "?limit=0", "limit too big": "?limit=101", "limit not a number": "?limit=x", "cursor not issued": "?cursor=abc"} {
		if rec := doJSON(t, f.h, http.MethodGet, joinPath(f.groupID, q), f.adminCookie, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
		}
	}
}

func TestMyJoinRequestsAndWithdraw(t *testing.T) {
	f := newJoinFixture(t)
	id := requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)

	rec := doJSON(t, f.h, http.MethodGet, "/api/join-requests", f.requesterCkE, nil)
	var mine myJoinRequestsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &mine); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("my requests: %d %s", rec.Code, rec.Body.String())
	}
	if len(mine.Requests) != 1 || mine.Requests[0].GroupID != f.groupID || mine.Requests[0].RequestID != id ||
		mine.Requests[0].Status != "pending" || mine.Requests[0].GroupName != "Book Club" || mine.Requests[0].RetryAfter != "" {
		t.Errorf("my requests = %+v", mine.Requests)
	}
	// Nobody else sees them.
	other, otherCookie := loggedInUser(t, f.h)
	_ = other
	rec = doJSON(t, f.h, http.MethodGet, "/api/join-requests", otherCookie, nil)
	if !strings.Contains(rec.Body.String(), `"requests":[]`) {
		t.Errorf("another user's list = %s, want empty", rec.Body.String())
	}

	if rec := doJSON(t, f.h, http.MethodDelete, joinPath(f.groupID, "/mine"), f.requesterCkE, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("withdraw: %d %s", rec.Code, rec.Body.String())
	}
	if jr, _ := f.h.db.GetJoinRequest(t.Context(), f.groupID, f.requester.userID, time.Now()); jr != nil {
		t.Error("the row survived a withdrawal")
	}
	if rec := doJSON(t, f.h, http.MethodDelete, joinPath(f.groupID, "/mine"), f.requesterCkE, nil); rec.Code != http.StatusNotFound {
		t.Errorf("withdrawing nothing: %d, want 404", rec.Code)
	}
	// The slot is free again at once.
	requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)

	// A denied request shows its retry day and cannot be withdrawn to skip the cool-off.
	doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/deny"), f.adminCookie, nil)
	rec = doJSON(t, f.h, http.MethodGet, "/api/join-requests", f.requesterCkE, nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &mine)
	if len(mine.Requests) != 1 || mine.Requests[0].Status != "denied" || mine.Requests[0].RetryAfter == "" {
		t.Errorf("a denied request lists as %+v, want status denied with a retryAfter day", mine.Requests)
	}
	rec = doJSON(t, f.h, http.MethodDelete, joinPath(f.groupID, "/mine"), f.requesterCkE, nil)
	if rec.Code != http.StatusConflict || errCode(t, rec) != "request_denied" {
		t.Errorf("withdrawing a denied request: %d %s, want 409 request_denied", rec.Code, rec.Body.String())
	}
	if jr, _ := f.h.db.GetJoinRequest(t.Context(), f.groupID, f.requester.userID, time.Now()); jr == nil || jr.Status != models.JoinRequestDenied {
		t.Errorf("the denied row after a refused withdrawal = %+v", jr)
	}
}

func TestApproveJoinRequestAdmitsTheRequesterAndStoresTheAdmission(t *testing.T) {
	f := newJoinFixture(t)
	id := requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)

	body := approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester)
	rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/approve"), f.adminCookie, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}

	m, err := f.h.db.GetMembership(t.Context(), f.groupID, f.requester.userID)
	if err != nil || m == nil {
		t.Fatalf("no membership after approval: %v, %v", m, err)
	}
	if m.Role != models.RoleMember || m.Generation != 0 {
		t.Errorf("membership = role %q generation %d", m.Role, m.Generation)
	}
	if got := base64.StdEncoding.EncodeToString(m.WrappedGroupKey.Ciphertext); got != body.WrappedGroupKey.Ciphertext {
		t.Errorf("the stored wrap is not the one the approver sent")
	}
	if jr, _ := f.h.db.GetJoinRequest(t.Context(), f.groupID, f.requester.userID, time.Now()); jr != nil {
		t.Error("the request row survived its approval")
	}
	// The approver's signed record lists the requester, with the REQUEST id in the invite slot, and it is
	// the record a rotating admin later verifies: rebuild the payload from the listed fields and check it.
	lr := doJSON(t, f.h, http.MethodGet, "/api/groups/"+f.groupID+"/admissions", f.requesterCkE, nil)
	var list listAdmissionsResponse
	if err := json.Unmarshal(lr.Body.Bytes(), &list); err != nil || lr.Code != http.StatusOK {
		t.Fatalf("admissions: %d %s", lr.Code, lr.Body.String())
	}
	var rec2 *admissionEntry
	for i := range list.Admissions {
		if list.Admissions[i].InviteeUserID == f.requester.userID {
			rec2 = &list.Admissions[i]
		}
	}
	if rec2 == nil {
		t.Fatalf("no admission record for the requester in %s", lr.Body.String())
	}
	if rec2.InviteID != id || rec2.InviterUserID != f.admin.userID {
		t.Errorf("admission = invite id %q inviter %q, want request id %q and approver %q", rec2.InviteID, rec2.InviterUserID, id, f.admin.userID)
	}
	if rec2.InviteeSigningPublicKey != base64.StdEncoding.EncodeToString(f.requester.signPub) || rec2.InviteeWrappingPublicKey != base64.StdEncoding.EncodeToString(f.requester.wrapPub) {
		t.Error("the admission names keys other than the ones the requester signed")
	}
	admSig, _ := base64.StdEncoding.DecodeString(rec2.Signature)
	admPayload := crypto.AdmissionPayload(f.groupID, f.admin.userID, f.requester.userID, f.requester.signPub, f.requester.wrapPub,
		rec2.InviteID, rec2.InviterGrantRef, rec2.Day, rec2.Generation)
	if !crypto.CompositeVerify(f.admin.signPub, crypto.ContextAdmission, admPayload, admSig) {
		t.Error("the stored admission does not verify under the approver's key from its own listed fields")
	}
	// The approved user is now in the group's own listing.
	if rec := doJSON(t, f.h, http.MethodGet, "/api/groups/"+f.groupID, f.requesterCkE, nil); rec.Code != http.StatusOK {
		t.Errorf("the new member cannot read the group: %d %s", rec.Code, rec.Body.String())
	}
	// And the request cannot be approved twice.
	rec = doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/approve"), f.adminCookie, body)
	if rec.Code != http.StatusNotFound {
		t.Errorf("approving again: %d %s, want 404", rec.Code, rec.Body.String())
	}
}

func TestApproveJoinRequestRefusals(t *testing.T) {
	f := newJoinFixture(t)
	id := requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)
	path := joinPath(f.groupID, "/"+f.requester.userID+"/approve")
	assertStillPending := func(t *testing.T) {
		t.Helper()
		if m, _ := f.h.db.GetMembership(t.Context(), f.groupID, f.requester.userID); m != nil {
			t.Fatal("a refused approval produced a membership")
		}
	}

	t.Run("a request id other than the one the approver verified", func(t *testing.T) {
		body := approveBodyFor(t, f.h, f.admin, f.groupID, newRequestID(t), f.requester)
		rec := doJSON(t, f.h, http.MethodPost, path, f.adminCookie, body)
		if rec.Code != http.StatusConflict || errCode(t, rec) != "request_changed" {
			t.Errorf("%d %s, want 409 request_changed", rec.Code, rec.Body.String())
		}
		assertStillPending(t)
	})
	t.Run("no admission record", func(t *testing.T) {
		body := approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester)
		body.Admission = nil
		rec := doJSON(t, f.h, http.MethodPost, path, f.adminCookie, body)
		if rec.Code != http.StatusBadRequest || errCode(t, rec) != "admission_required" {
			t.Errorf("%d %s, want 400 admission_required", rec.Code, rec.Body.String())
		}
	})
	t.Run("an admission with its ML-DSA half broken", func(t *testing.T) {
		body := approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester)
		body.Admission.Signature = breakMLDSAHalf(t, body.Admission.Signature)
		rec := doJSON(t, f.h, http.MethodPost, path, f.adminCookie, body)
		if rec.Code != http.StatusBadRequest || errCode(t, rec) != "bad_signature" {
			t.Errorf("%d %s, want 400 bad_signature", rec.Code, rec.Body.String())
		}
		assertStillPending(t)
	})
	t.Run("an admission signed for other keys than the ones requested", func(t *testing.T) {
		other, _ := loggedInUser(t, f.h)
		body := approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester)
		body.Admission = signedAdmission(t, f.h, f.admin, f.groupID, id, other)
		rec := doJSON(t, f.h, http.MethodPost, path, f.adminCookie, body)
		if rec.Code != http.StatusBadRequest || errCode(t, rec) != "bad_signature" {
			t.Errorf("%d %s, want 400 bad_signature", rec.Code, rec.Body.String())
		}
		assertStillPending(t)
	})
	t.Run("an admission signed under someone else's key", func(t *testing.T) {
		body := approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester)
		payload := crypto.AdmissionPayload(f.groupID, f.admin.userID, f.requester.userID, f.requester.signPub, f.requester.wrapPub,
			id, body.Admission.InviterGrantRef, body.Admission.Day, 0)
		forged, err := crypto.CompositeSign(f.requester.signKey, crypto.ContextAdmission, payload)
		if err != nil {
			t.Fatal(err)
		}
		body.Admission.Signature = base64.StdEncoding.EncodeToString(forged)
		rec := doJSON(t, f.h, http.MethodPost, path, f.adminCookie, body)
		if rec.Code != http.StatusBadRequest || errCode(t, rec) != "bad_signature" {
			t.Errorf("%d %s, want 400 bad_signature", rec.Code, rec.Body.String())
		}
		assertStillPending(t)
	})
	t.Run("a stale grant reference", func(t *testing.T) {
		body := approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester)
		body.Admission = signedAdmissionWith(t, f.h, f.admin, f.groupID, id, f.requester, "GRANT#"+f.admin.userID+"#2000-01-01#00000000000000000000000000000000", time.Now().UTC().Format("2006-01-02"))
		rec := doJSON(t, f.h, http.MethodPost, path, f.adminCookie, body)
		if rec.Code != http.StatusConflict || errCode(t, rec) != "grantor_ref_stale" {
			t.Errorf("%d %s, want 409 grantor_ref_stale", rec.Code, rec.Body.String())
		}
	})
	t.Run("a day outside the clock tolerance", func(t *testing.T) {
		body := approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester)
		body.Admission = signedAdmissionWith(t, f.h, f.admin, f.groupID, id, f.requester, "", time.Now().UTC().AddDate(0, 0, -5).Format("2006-01-02"))
		rec := doJSON(t, f.h, http.MethodPost, path, f.adminCookie, body)
		if rec.Code != http.StatusBadRequest || errCode(t, rec) != "clock_skew" {
			t.Errorf("%d %s, want 400 clock_skew", rec.Code, rec.Body.String())
		}
	})
	t.Run("a generation that is not the approver's", func(t *testing.T) {
		body := approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester)
		body.Generation = 3
		if rec := doJSON(t, f.h, http.MethodPost, path, f.adminCookie, body); rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", rec.Code)
		}
	})
	t.Run("a malformed wrap", func(t *testing.T) {
		body := approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester)
		body.WrappedGroupKey = wrappedKey{}
		if rec := doJSON(t, f.h, http.MethodPost, path, f.adminCookie, body); rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", rec.Code)
		}
	})
	t.Run("an expired request that has not been swept yet", func(t *testing.T) {
		setRequestTTL(t, f.groupID, f.requester.userID, time.Now().Add(-time.Minute).Unix())
		rec := doJSON(t, f.h, http.MethodPost, path, f.adminCookie, approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%d %s, want 404", rec.Code, rec.Body.String())
		}
		assertStillPending(t)
	})
}

func TestApproveJoinRequestWhenTheRequesterChangedEitherKeyClearsTheRequest(t *testing.T) {
	// The requester's keys change after they asked (#62): the wrap would be dormant on arrival. Either
	// half changing is enough, and neither moves the KeyEpoch here, so the handler's own comparison is
	// what has to notice.
	for _, attr := range []string{"WrappingPublicKey", "SigningPublicKey"} {
		t.Run(attr, func(t *testing.T) {
			f := newJoinFixture(t)
			id := requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)
			newKey := make([]byte, 32)
			newKey[0] = 0x77
			_, err := rawDDB(t).UpdateItem(context.Background(), &dynamodb.UpdateItemInput{
				TableName: aws.String(testTableName()),
				Key: map[string]types.AttributeValue{
					"PK": &types.AttributeValueMemberS{Value: "USER#" + f.requester.userID},
					"SK": &types.AttributeValueMemberS{Value: "PROFILE"},
				},
				UpdateExpression:          aws.String("SET " + attr + " = :k"),
				ExpressionAttributeValues: map[string]types.AttributeValue{":k": &types.AttributeValueMemberB{Value: newKey}},
			})
			if err != nil {
				t.Fatalf("rotate: %v", err)
			}
			rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/approve"), f.adminCookie,
				approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester))
			if rec.Code != http.StatusConflict || errCode(t, rec) != "requester_keys_changed" {
				t.Fatalf("%d %s, want 409 requester_keys_changed", rec.Code, rec.Body.String())
			}
			if m, _ := f.h.db.GetMembership(t.Context(), f.groupID, f.requester.userID); m != nil {
				t.Error("the requester was admitted on keys they no longer hold")
			}
			if jr, _ := f.h.db.GetJoinRequest(t.Context(), f.groupID, f.requester.userID, time.Now()); jr != nil {
				t.Error("the unusable request was left in the queue")
			}
		})
	}
}

func TestApproveJoinRequestForAnExistingMemberClearsTheRequest(t *testing.T) {
	f := newJoinFixture(t)
	id := requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)
	// They join some other way between asking and approval.
	addMember(t, f.groupID, f.requester, models.RoleMember)
	rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/approve"), f.adminCookie,
		approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester))
	if rec.Code != http.StatusConflict || errCode(t, rec) != "already_member" {
		t.Fatalf("%d %s, want 409 already_member", rec.Code, rec.Body.String())
	}
	if jr, _ := f.h.db.GetJoinRequest(t.Context(), f.groupID, f.requester.userID, time.Now()); jr != nil {
		t.Error("a request from a member was left in the queue")
	}
}

func TestApproveJoinRequestRefusesAnApproverDemotedAfterTheRead(t *testing.T) {
	f := newJoinFixture(t)
	id := requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)
	member, memberCookie := loggedInUser(t, f.h)
	addMember(t, f.groupID, member, models.RoleAmbassador)
	body := approveBodyFor(t, f.h, member, f.groupID, id, f.requester)
	setMembershipRole(t, f.groupID, member.userID, models.RoleMember)
	rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/approve"), memberCookie, body)
	if rec.Code != http.StatusForbidden {
		t.Errorf("a demoted approver: %d %s, want 403", rec.Code, rec.Body.String())
	}
	if m, _ := f.h.db.GetMembership(t.Context(), f.groupID, f.requester.userID); m != nil {
		t.Error("a demoted approver admitted someone")
	}
}

// The epoch the requester's keys are at is read from their profile at request time and again at approval, and
// the membership records it, so a rotation after admission shows the new member's entry as behind.
func TestJoinRequestCarriesTheRequestersKeyEpochIntoTheMembership(t *testing.T) {
	f := newJoinFixture(t)
	_, err := rawDDB(t).UpdateItem(context.Background(), &dynamodb.UpdateItemInput{
		TableName: aws.String(testTableName()),
		Key: map[string]types.AttributeValue{
			"PK": &types.AttributeValueMemberS{Value: "USER#" + f.requester.userID},
			"SK": &types.AttributeValueMemberS{Value: "PROFILE"},
		},
		UpdateExpression:          aws.String("SET KeyEpoch = :e"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":e": &types.AttributeValueMemberN{Value: "2"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	id := requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)
	rec := doJSON(t, f.h, http.MethodPost, joinPath(f.groupID, "/"+f.requester.userID+"/approve"), f.adminCookie,
		approveBodyFor(t, f.h, f.admin, f.groupID, id, f.requester))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	m, _ := f.h.db.GetMembership(t.Context(), f.groupID, f.requester.userID)
	if m == nil || m.WrapEpoch != 2 {
		t.Errorf("membership = %+v, want WrapEpoch 2", m)
	}
}

// ---- the Rotating member cap (#60) ----

// createPublicRotatingGroup is a public group in Rotating mode. createGroup now refuses one (#351), so
// the group is made Open and its META row flipped: approval still checks the cap as defence in depth, for
// a group written before the rule or by anything else.
func createPublicRotatingGroup(t *testing.T, h *Handler, user registeredUser, cookie *http.Cookie) string {
	t.Helper()
	gid := createPublicGroup(t, h, user, cookie)
	if _, err := rawDDB(t).UpdateItem(context.Background(), &dynamodb.UpdateItemInput{
		TableName:                 aws.String(testTableName()),
		Key:                       map[string]types.AttributeValue{"PK": s("GROUP#" + gid), "SK": s("META")},
		UpdateExpression:          aws.String("SET RevocationMode = :m"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":m": s("rotating")},
	}); err != nil {
		t.Fatal(err)
	}
	return gid
}

// A public Rotating group is held to the same cap as an invite would hold it to, the request stays pending
// when the group is full, and the approval goes through once the cap allows.
func TestApproveJoinRequestRefusedAtTheCapThenAcceptedWhenRaised(t *testing.T) {
	roomy, full := capHandler(t, 2), capHandler(t, 1)
	admin, adminCookie := loggedInUser(t, roomy)
	groupID := createPublicRotatingGroup(t, roomy, admin, adminCookie)
	requester, requesterCookie := loggedInUser(t, roomy)
	id := requestToJoin(t, roomy, requester, requesterCookie, groupID)
	path := joinPath(groupID, "/"+requester.userID+"/approve")

	rec := doJSON(t, full, http.MethodPost, path, adminCookie, approveBodyFor(t, full, admin, groupID, id, requester))
	if rec.Code != http.StatusConflict || errCode(t, rec) != "group_full" {
		t.Fatalf("approval into a full group: %d %s, want 409 group_full", rec.Code, rec.Body.String())
	}
	if m, _ := full.db.GetMembership(t.Context(), groupID, requester.userID); m != nil {
		t.Fatal("a refused approval produced a membership")
	}
	if jr, _ := full.db.GetJoinRequest(t.Context(), groupID, requester.userID, time.Now()); jr == nil || jr.Status != models.JoinRequestPending {
		t.Fatalf("the refused request should stay pending, got %+v", jr)
	}

	rec = doJSON(t, roomy, http.MethodPost, path, adminCookie, approveBodyFor(t, roomy, admin, groupID, id, requester))
	if rec.Code != http.StatusOK {
		t.Fatalf("approval after the cap allows: %d %s", rec.Code, rec.Body.String())
	}
	if n, err := roomy.db.CountMembers(t.Context(), groupID); err != nil || n != 2 {
		t.Errorf("members = %d, %v, want 2", n, err)
	}
}

// An Open group has no cap, whatever the deployment's setting.
func TestApproveJoinRequestIntoAnOpenGroupIsNotCapped(t *testing.T) {
	h := capHandler(t, 1)
	admin, adminCookie := loggedInUser(t, h)
	groupID := createPublicGroup(t, h, admin, adminCookie)
	requester, requesterCookie := loggedInUser(t, h)
	id := requestToJoin(t, h, requester, requesterCookie, groupID)
	rec := doJSON(t, h, http.MethodPost, joinPath(groupID, "/"+requester.userID+"/approve"), adminCookie, approveBodyFor(t, h, admin, groupID, id, requester))
	if rec.Code != http.StatusOK {
		t.Fatalf("approval into an Open group with a cap of 1: %d %s, want 200", rec.Code, rec.Body.String())
	}
}

// A user who asked to join and then joins by invite has a request that is moot, and must not be able to
// be put back into the group by it after leaving.
func TestJoiningByInviteClearsThePendingJoinRequest(t *testing.T) {
	f := newJoinFixture(t)
	requestToJoin(t, f.h, f.requester, f.requesterCkE, f.groupID)

	inviteID := createTestInvite(t, f.h, f.admin, f.adminCookie, f.groupID, time.Now().Add(24*time.Hour))
	if rec := doJSON(t, f.h, http.MethodPost, "/api/invites/"+inviteID+"/accept", f.requesterCkE, signedAcceptInviteRequest(t, f.requester, inviteID)); rec.Code != http.StatusOK {
		t.Fatalf("accept: %d %s", rec.Code, rec.Body.String())
	}
	body := completeBody(signedAdmission(t, f.h, f.admin, f.groupID, inviteID, f.requester))
	if rec := doJSON(t, f.h, http.MethodPost, "/api/invites/"+inviteID+"/complete", f.adminCookie, body); rec.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
	}

	list := doJSON(t, f.h, http.MethodGet, joinPath(f.groupID, ""), f.adminCookie, nil)
	if strings.Contains(list.Body.String(), f.requester.userID) {
		t.Errorf("the queue still lists a member's request: %s", list.Body.String())
	}
	mine := doJSON(t, f.h, http.MethodGet, "/api/join-requests", f.requesterCkE, nil)
	if !strings.Contains(mine.Body.String(), `"requests":[]`) {
		t.Errorf("a member's own list still holds the request: %s", mine.Body.String())
	}
}

func TestMyJoinRequestsPagesAndNamesEveryGroup(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	admin, adminCookie := loggedInUser(t, h)
	requester, requesterCookie := loggedInUser(t, h)
	want := map[string]bool{}
	for i := 0; i < 5; i++ {
		gid := createPublicGroup(t, h, admin, adminCookie)
		requestToJoin(t, h, requester, requesterCookie, gid)
		want[gid] = true
	}
	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for ; pages < 10; pages++ {
		path := "/api/join-requests?limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		rec := doJSON(t, h, http.MethodGet, path, requesterCookie, nil)
		var resp myJoinRequestsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("page %d: %d %s", pages, rec.Code, rec.Body.String())
		}
		if len(resp.Requests) > 2 {
			t.Fatalf("page %d has %d entries, limit 2", pages, len(resp.Requests))
		}
		for _, e := range resp.Requests {
			if seen[e.GroupID] {
				t.Fatalf("%s listed twice", e.GroupID)
			}
			seen[e.GroupID] = true
			if e.GroupName != "Book Club" {
				t.Errorf("group %s listed with name %q", e.GroupID, e.GroupName)
			}
		}
		if resp.NextCursor == "" {
			break
		}
		cursor = resp.NextCursor
	}
	if len(seen) != len(want) || pages < 2 {
		t.Errorf("saw %d of %d requests over %d page(s)", len(seen), len(want), pages+1)
	}
	for gid := range want {
		if !seen[gid] {
			t.Errorf("request in %s never listed", gid)
		}
	}
	for name, q := range map[string]string{"limit 0": "?limit=0", "limit too big": "?limit=101", "limit not a number": "?limit=x", "cursor not issued": "?cursor=abc", "cursor with a path in it": "?cursor=../x/REQ%232026-01-01%230123456789abcdef"} {
		if rec := doJSON(t, h, http.MethodGet, "/api/join-requests"+q, requesterCookie, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
		}
	}
}
