package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/pwntato/undergroundbb/internal/config"
	"github.com/pwntato/undergroundbb/internal/idgen"
)

// listGroupsPage serves GET /api/groups with the given query string.
func listGroupsPage(t *testing.T, h *Handler, cookie *http.Cookie, query url.Values) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/groups?"+query.Encode(), nil)
	req.AddCookie(cookie)
	mux.ServeHTTP(rec, req)
	return rec
}

// getRawItem reads one item by key, failing the test if it is missing.
func getRawItem(t *testing.T, pk, sk string) map[string]types.AttributeValue {
	t.Helper()
	out, err := rawDDB(t).GetItem(context.Background(), &dynamodb.GetItemInput{
		TableName: aws.String(testTableName()),
		Key: map[string]types.AttributeValue{
			"PK": &types.AttributeValueMemberS{Value: pk},
			"SK": &types.AttributeValueMemberS{Value: sk},
		},
		ConsistentRead: aws.Bool(true),
	})
	if err != nil || out.Item == nil {
		t.Fatalf("GetItem %s/%s: item %v, err %v", pk, sk, out.Item, err)
	}
	return out.Item
}

func cloneItem(item map[string]types.AttributeValue) map[string]types.AttributeValue {
	c := make(map[string]types.AttributeValue, len(item))
	for k, v := range item {
		c[k] = v
	}
	return c
}

// TestListGroupsPagesPastTheResponseLimit is #414's "done when": a user in
// more groups than fit in one 6 MB response still gets every group, a page
// at a time, and no page comes near the limit. The groups are clones of one
// real private group, half kept private with the largest name and
// description ciphertexts the API accepts and half made public with the
// longest names and descriptions, all '<' so the JSON encoder writes each
// byte as the six-byte <. Together they are over 6 MB.
func TestListGroupsPagesPastTheResponseLimit(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	user, cookie := loggedInUser(t, h)

	rec := doCreateGroup(t, h, cookie, signedCreateGroupRequest(t, user))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group: %d %s", rec.Code, rec.Body.String())
	}
	var created createGroupResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	meta := getRawItem(t, "GROUP#"+created.GroupID, "META")
	member := getRawItem(t, "GROUP#"+created.GroupID, "MEMBER#"+user.userID)

	bigBlob := &types.AttributeValueMemberM{Value: map[string]types.AttributeValue{
		"Nonce":      &types.AttributeValueMemberB{Value: make([]byte, 12)},
		"Ciphertext": &types.AttributeValueMemberB{Value: make([]byte, maxGroupCiphertextLen)},
	}}
	const clones = 600
	want := map[string]bool{created.GroupID: true}
	var items []map[string]types.AttributeValue
	for i := 0; i < clones; i++ {
		gid, err := idgen.UUID()
		if err != nil {
			t.Fatal(err)
		}
		want[gid] = true
		m := cloneItem(meta)
		m["PK"] = &types.AttributeValueMemberS{Value: "GROUP#" + gid}
		// No GSI1 key on a clone, so the public ones stay out of the directory.
		delete(m, "GSI1PK")
		delete(m, "GSI1SK")
		if i%2 == 0 {
			m["NameCiphertext"] = bigBlob
			m["DescriptionCiphertext"] = bigBlob
		} else {
			delete(m, "NameCiphertext")
			delete(m, "DescriptionCiphertext")
			m["Visibility"] = &types.AttributeValueMemberS{Value: "public"}
			m["NamePlaintext"] = &types.AttributeValueMemberS{Value: strings.Repeat("<", maxGroupNameLen)}
			m["DescriptionPlaintext"] = &types.AttributeValueMemberS{Value: strings.Repeat("<", maxGroupDescriptionLen)}
		}
		mem := cloneItem(member)
		mem["PK"] = &types.AttributeValueMemberS{Value: "GROUP#" + gid}
		mem["GSI1SK"] = &types.AttributeValueMemberS{Value: "GROUP#" + gid}
		items = append(items, m, mem)
	}
	batchPut(t, items)

	got := map[string]bool{}
	total, pages, maxEntry := 0, 0, 0
	maxEntryPublic, maxEntryPrivate := 0, 0
	cursor := ""
	for {
		q := url.Values{}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		rec := listGroupsPage(t, h, cookie, q)
		if rec.Code != http.StatusOK {
			t.Fatalf("page %d: %d %s", pages, rec.Code, rec.Body.String())
		}
		pages++
		total += rec.Body.Len()
		if rec.Body.Len() >= lambdaResponseLimit {
			t.Fatalf("page %d is %d bytes, at or over Lambda's %d", pages, rec.Body.Len(), lambdaResponseLimit)
		}
		var resp struct {
			Groups     []json.RawMessage `json:"groups"`
			NextCursor string            `json:"nextCursor"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if len(resp.Groups) > maxGroupPageSize {
			t.Fatalf("page %d has %d groups, over %d", pages, len(resp.Groups), maxGroupPageSize)
		}
		for _, raw := range resp.Groups {
			var e struct {
				GroupID    string `json:"groupId"`
				Visibility string `json:"visibility"`
			}
			if err := json.Unmarshal(raw, &e); err != nil {
				t.Fatal(err)
			}
			if got[e.GroupID] {
				t.Fatalf("group %s listed twice", e.GroupID)
			}
			got[e.GroupID] = true
			maxEntry = max(maxEntry, len(raw))
			if e.Visibility == "public" {
				maxEntryPublic = max(maxEntryPublic, len(raw))
			} else {
				maxEntryPrivate = max(maxEntryPrivate, len(raw))
			}
		}
		if resp.NextCursor == "" {
			break
		}
		cursor = resp.NextCursor
		if pages > clones {
			t.Fatal("cursor never ran out")
		}
	}

	if len(got) != len(want) {
		t.Fatalf("listed %d groups over %d pages, want %d", len(got), pages, len(want))
	}
	for gid := range want {
		if !got[gid] {
			t.Fatalf("group %s missing from the list", gid)
		}
	}
	if total <= lambdaResponseLimit {
		t.Fatalf("all pages total %d bytes; the test must list more than one 6 MB response holds", total)
	}
	// A whole page of the largest entry kind, with a byte per entry for the
	// commas, must fit too: the seeded pages above mix both kinds.
	if worst := maxGroupPageSize*(maxEntry+1) + 64; worst >= lambdaResponseLimit {
		t.Fatalf("a full page of %d-byte entries is %d bytes, over Lambda's %d", maxEntry, worst, lambdaResponseLimit)
	}
	t.Logf("%d groups, %d pages, %d bytes in all; largest entry %d bytes (public %d, private %d)",
		len(got), pages, total, maxEntry, maxEntryPublic, maxEntryPrivate)
}

func TestListGroupsRejectsBadPageParams(t *testing.T) {
	h := New(config.FromEnv(), testDB(t))
	_, cookie := loggedInUser(t, h)
	for _, q := range []url.Values{
		{"limit": {"0"}},
		{"limit": {"201"}},
		{"limit": {"ten"}},
		{"cursor": {"GROUP#x"}},
		{"cursor": {"not-a-uuid"}},
	} {
		rec := listGroupsPage(t, h, cookie, q)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (%s)", q.Encode(), rec.Code, rec.Body.String())
		}
	}
	rec := listGroupsPage(t, h, cookie, url.Values{"limit": {"200"}})
	if rec.Code != http.StatusOK {
		t.Errorf("limit=200: status %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
}
