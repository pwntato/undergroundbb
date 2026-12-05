package handlers

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/pwntato/undergroundbb/internal/config"
)

// Re-admitting a member (#178): a fresh admission by a current admin or
// ambassador replaces a record that can no longer verify.

func readmitBody(t *testing.T, h *Handler, signer registeredUser, gid string, subject registeredUser, gen int64) readmitRequest {
	t.Helper()
	return readmitBodyWith(t, h, signer, gid, subject, newUUID(t), time.Now().UTC().Format("2006-01-02"), gen)
}

// readmitBodyWith signs over the invite id, day and generation it is given, so
// a refusal test is judged by the check it targets and not by a signature that
// no longer matches an edited field.
func readmitBodyWith(t *testing.T, h *Handler, signer registeredUser, gid string, subject registeredUser, inviteID, day string, gen int64) readmitRequest {
	t.Helper()
	adm := signedAdmissionAt(t, h, signer, gid, inviteID, subject, "", day, gen)
	return readmitRequest{InviteID: inviteID, Generation: gen, InviterGrantRef: adm.InviterGrantRef, Day: day, Signature: adm.Signature}
}

func doReadmit(t *testing.T, h *Handler, cookie *http.Cookie, gid, subjectID string, body any) int {
	t.Helper()
	rec := doJSON(t, h, http.MethodPost, "/api/groups/"+gid+"/members/"+subjectID+"/readmit", cookie, body)
	return rec.Code
}

func admissionRow(t *testing.T, gid, userID string) map[string]types.AttributeValue {
	t.Helper()
	return getRow(t, "GROUP#"+gid, "ADMISSION#"+userID)
}

func TestReadmitEndpoint(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	gid, owner, bob, carol, ownerCookie, bobCookie, carolCookie := rotatingGroupWith(t, h)
	dave, _ := loggedInUser(t, h)
	addMember(t, gid, dave, "member")
	putAdmissionRow(t, gid, dave.userID) // the stale record: no signature, no inviter
	stale := strAttr(admissionRow(t, gid, dave.userID), "InviterUserID")

	ok := readmitBody(t, h, owner, gid, dave, 0)
	wrongGen := readmitBody(t, h, owner, gid, dave, 1)
	wrongGen.Generation = 1 // signed for 1, but the owner is at 0
	badID := readmitBodyWith(t, h, owner, gid, dave, "not-a-uuid", time.Now().UTC().Format("2006-01-02"), 0)
	staleRef := ok
	staleRef.InviterGrantRef = "GRANT#" + owner.userID + "#2020-01-01#0000000000000001"
	badDay := readmitBodyWith(t, h, owner, gid, dave, newUUID(t), time.Now().UTC().AddDate(0, 0, -5).Format("2006-01-02"), 0)
	bySomeoneElse := readmitBody(t, h, bob, gid, dave, 0) // signed by bob, sent by the owner
	bySomeoneElse.InviterGrantRef = ok.InviterGrantRef
	forOtherKeys := readmitBody(t, h, owner, gid, carol, 0) // signed over carol's keys, sent for dave
	brokenMLDSA := ok
	brokenMLDSA.Signature = breakMLDSAHalf(t, ok.Signature)

	for name, tc := range map[string]struct {
		cookie  *http.Cookie
		subject string
		body    readmitRequest
		status  int
	}{
		"unauthenticated":              {nil, dave.userID, ok, http.StatusUnauthorized},
		"plain member":                 {carolCookie, dave.userID, ok, http.StatusForbidden},
		"yourself":                     {ownerCookie, owner.userID, readmitBody(t, h, owner, gid, owner, 0), http.StatusBadRequest},
		"not a member":                 {ownerCookie, newUUID(t), ok, http.StatusNotFound},
		"malformed member id":          {ownerCookie, "nope", ok, http.StatusNotFound},
		"bad invite id":                {ownerCookie, dave.userID, badID, http.StatusBadRequest},
		"wrong generation":             {ownerCookie, dave.userID, wrongGen, http.StatusBadRequest},
		"stale grant ref":              {ownerCookie, dave.userID, staleRef, http.StatusConflict},
		"day out of tolerance":         {ownerCookie, dave.userID, badDay, http.StatusBadRequest},
		"signed by someone else":       {ownerCookie, dave.userID, bySomeoneElse, http.StatusBadRequest},
		"ML-DSA half broken":           {ownerCookie, dave.userID, brokenMLDSA, http.StatusBadRequest},
		"signed over another's keys":   {ownerCookie, dave.userID, forOtherKeys, http.StatusBadRequest},
		"admin without a stored grant": {bobCookie, dave.userID, readmitBody(t, h, bob, gid, dave, 0), http.StatusConflict},
	} {
		if got := doReadmit(t, h, tc.cookie, gid, tc.subject, tc.body); got != tc.status {
			t.Errorf("%s: status %d, want %d", name, got, tc.status)
		}
	}
	if strAttr(admissionRow(t, gid, dave.userID), "InviterUserID") != stale {
		t.Fatal("a refused re-admission replaced the admission")
	}

	if got := doReadmit(t, h, ownerCookie, gid, dave.userID, ok); got != http.StatusNoContent {
		t.Fatalf("re-admit: %d", got)
	}
	row := admissionRow(t, gid, dave.userID)
	if strAttr(row, "InviterUserID") != owner.userID || strAttr(row, "InviteID") != ok.InviteID || strAttr(row, "Day") != ok.Day {
		t.Fatalf("the stored admission is not the owner's fresh one: %v", row)
	}
	if _, has := row["CreatedAt"]; has {
		t.Error("re-admitted admission carries CreatedAt; see issue #258")
	}
}

// A day outside the server's window is a 400 with the clock_skew code, in both
// directions; a malformed day is a plain 400 without it.
func TestReadmitRefusedDayIsClockSkew(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	gid, owner, _, _, ownerCookie, _, _ := rotatingGroupWith(t, h)
	dave, _ := loggedInUser(t, h)
	addMember(t, gid, dave, "member")
	putAdmissionRow(t, gid, dave.userID)

	for name, tc := range map[string]struct {
		day  string
		code string
	}{
		"day in the past":   {time.Now().UTC().AddDate(0, 0, -5).Format("2006-01-02"), "clock_skew"},
		"day in the future": {time.Now().UTC().AddDate(0, 0, 5).Format("2006-01-02"), "clock_skew"},
		"malformed day":     {"07/10/2026", ""},
	} {
		body := readmitBodyWith(t, h, owner, gid, dave, newUUID(t), tc.day, 0)
		rec := doJSON(t, h, http.MethodPost, "/api/groups/"+gid+"/members/"+dave.userID+"/readmit", ownerCookie, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400: %s", name, rec.Code, rec.Body.String())
			continue
		}
		if got := errCode(t, rec); got != tc.code {
			t.Errorf("%s: code %q, want %q", name, got, tc.code)
		}
	}
}

func setGrantSortKey(t *testing.T, gid, userID, ref string) {
	t.Helper()
	if _, err := rawDDB(t).UpdateItem(context.Background(), &dynamodb.UpdateItemInput{
		TableName:                 aws.String(testTableName()),
		Key:                       map[string]types.AttributeValue{"PK": &types.AttributeValueMemberS{Value: "GROUP#" + gid}, "SK": &types.AttributeValueMemberS{Value: "MEMBER#" + userID}},
		UpdateExpression:          aws.String("SET GrantSortKey = :r"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":r": &types.AttributeValueMemberS{Value: ref}},
	}); err != nil {
		t.Fatal(err)
	}
}

// A grant dated after the admission would store a record verifyAdmission
// rejects, replacing a working one. The body is signed over the grant it names
// and today's day, so only the grant-day check can refuse it.
func TestReadmitRefusesDayBeforeOwnGrant(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	gid, _, _, _, _, _, _ := rotatingGroupWith(t, h)
	amb, ambCookie := loggedInUser(t, h)
	addMember(t, gid, amb, "ambassador")
	dave, _ := loggedInUser(t, h)
	addMember(t, gid, dave, "member")
	putAdmissionRow(t, gid, dave.userID)
	before := strAttr(admissionRow(t, gid, dave.userID), "InviterUserID")

	setGrantSortKey(t, gid, amb.userID, testGrantSortKey(t, amb.userID, time.Now().AddDate(0, 0, 1)))
	body := readmitBody(t, h, amb, gid, dave, 0)
	rec := doJSON(t, h, http.MethodPost, "/api/groups/"+gid+"/members/"+dave.userID+"/readmit", ambCookie, body)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("grant dated tomorrow, admission today: %d, want 400", rec.Code)
	}
	// A grant dated after an in-window admission day means two device clocks disagree
	// (this one behind, or the granter's ahead) (#335): the client must be able to say so.
	if got := errCode(t, rec); got != "clock_skew" {
		t.Errorf("code %q, want clock_skew", got)
	}
	if strAttr(admissionRow(t, gid, dave.userID), "InviterUserID") != before {
		t.Fatal("a refused re-admission replaced the admission")
	}
}

// An earlier grant dated the same day as the current one means no admission the
// caller signs can ever verify (admission.ts: "the inviter's role changed on or
// before the day of the admission"). Signed over the current ref and today, so
// only the sibling-grant scan can refuse it.
func TestReadmitRefusesSameDayGrants(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	gid, _, _, _, _, _, _ := rotatingGroupWith(t, h)
	amb, ambCookie := loggedInUser(t, h)
	addMember(t, gid, amb, "ambassador")
	dave, _ := loggedInUser(t, h)
	addMember(t, gid, dave, "member")
	putAdmissionRow(t, gid, dave.userID)
	before := strAttr(admissionRow(t, gid, dave.userID), "InviterUserID")

	day := time.Now().AddDate(0, 0, -3)
	first := testGrantSortKey(t, amb.userID, day)
	second := testGrantSortKey(t, amb.userID, day)
	putRaw(t, gid, first, nil)
	putRaw(t, gid, second, nil)
	setGrantSortKey(t, gid, amb.userID, second)
	body := readmitBody(t, h, amb, gid, dave, 0)
	rec := doJSON(t, h, http.MethodPost, "/api/groups/"+gid+"/members/"+dave.userID+"/readmit", ambCookie, body)
	if rec.Code != http.StatusConflict || errCode(t, rec) != "grantor_role_changed_same_day" {
		t.Fatalf("two grants on one day: %d %s", rec.Code, rec.Body.String())
	}
	if strAttr(admissionRow(t, gid, dave.userID), "InviterUserID") != before {
		t.Fatal("a refused re-admission replaced the admission")
	}
}

// Grants outside [ref day, admission day] do not break an admission, and a
// sibling whose key cannot be parsed does, as it does in the verifier.
func TestReadmitSiblingGrantBounds(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	gid, _, _, _, _, _, _ := rotatingGroupWith(t, h)
	amb, ambCookie := loggedInUser(t, h)
	addMember(t, gid, amb, "ambassador")
	dave, _ := loggedInUser(t, h)
	addMember(t, gid, dave, "member")
	putAdmissionRow(t, gid, dave.userID)
	ref := testGrantSortKey(t, amb.userID, time.Now().AddDate(0, 0, -3))
	setGrantSortKey(t, gid, amb.userID, ref)
	earlier := testGrantSortKey(t, amb.userID, time.Now().AddDate(0, 0, -10))
	later := testGrantSortKey(t, amb.userID, time.Now().AddDate(0, 0, 1))
	putRaw(t, gid, earlier, nil)
	putRaw(t, gid, later, nil)
	garbled := "GRANT#" + amb.userID + "#not-a-day"
	putRaw(t, gid, garbled, nil)

	path := "/api/groups/" + gid + "/members/" + dave.userID + "/readmit"
	if rec := doJSON(t, h, http.MethodPost, path, ambCookie, readmitBody(t, h, amb, gid, dave, 0)); rec.Code != http.StatusConflict {
		t.Fatalf("an unparseable sibling grant: %d %s", rec.Code, rec.Body.String())
	}
	deleteRaw(t, gid, garbled)
	if rec := doJSON(t, h, http.MethodPost, path, ambCookie, readmitBody(t, h, amb, gid, dave, 0)); rec.Code != http.StatusNoContent {
		t.Fatalf("grants dated before the ref day and after the admission day: %d %s", rec.Code, rec.Body.String())
	}
}

func TestReadmitEndpointAmbassadorAndRunningRotation(t *testing.T) {
	f := leftRotating(t) // a rotation is running: carol left, owner and bob are admins
	amb, ambCookie := loggedInUser(t, f.h)
	addMember(t, f.gid, amb, "ambassador")
	ref := testGrantSortKey(t, amb.userID, time.Now().AddDate(0, 0, -3))
	setGrantSortKey(t, f.gid, amb.userID, ref)
	putAdmissionRow(t, f.gid, f.dave.userID)
	if getRow(t, "GROUP#"+f.gid, "ROTATION") == nil {
		t.Fatal("fixture: no rotation is running")
	}
	body := readmitBody(t, f.h, amb, f.gid, f.dave, 0)
	if body.InviterGrantRef != ref {
		t.Fatalf("grant ref = %q", body.InviterGrantRef)
	}
	if got := doReadmit(t, f.h, ambCookie, f.gid, f.dave.userID, body); got != http.StatusNoContent {
		t.Fatalf("an ambassador's re-admission during a rotation: %d", got)
	}
	if strAttr(admissionRow(t, f.gid, f.dave.userID), "InviterUserID") != amb.userID {
		t.Fatal("the ambassador's admission was not stored")
	}
}

// A stored grant ref that does not parse is a server data fault, not the caller's clock:
// it keeps the plain 400 with no clock_skew code (#335).
func TestReadmitUnparseableOwnGrantIsNotClockSkew(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	gid, _, _, _, _, _, _ := rotatingGroupWith(t, h)
	amb, ambCookie := loggedInUser(t, h)
	addMember(t, gid, amb, "ambassador")
	dave, _ := loggedInUser(t, h)
	addMember(t, gid, dave, "member")
	putAdmissionRow(t, gid, dave.userID)

	body := readmitBody(t, h, amb, gid, dave, 0)
	setGrantSortKey(t, gid, amb.userID, "not-a-grant-ref")
	body.InviterGrantRef = "not-a-grant-ref"
	rec := doJSON(t, h, http.MethodPost, "/api/groups/"+gid+"/members/"+dave.userID+"/readmit", ambCookie, body)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if got := errCode(t, rec); got != "" {
		t.Errorf("code %q, want none", got)
	}
	// Many earlier refusals are uncoded 400s too: hold this one to the grant-day branch.
	if !strings.Contains(rec.Body.String(), "before your own grant's day") {
		t.Errorf("refused by another check: %s", rec.Body.String())
	}
}
