package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/pwntato/undergroundbb/internal/config"
	"github.com/pwntato/undergroundbb/internal/crypto"
	"github.com/pwntato/undergroundbb/internal/models"
)

// A post's ciphertext at the configurable ceilings: the largest title and body,
// plus the envelope allowance.
const ceilingPostCiphertext = config.MaxPostTitleBytesCeiling + config.MaxPostBodyBytesCeiling + postEnvelopeOverhead

func sizedPost(sk string, ct int) models.Post {
	return models.Post{Record: models.Record{SK: sk}, Ciphertext: make([]byte, ct)}
}

func TestFitPostPageKeepsWhatFitsAndAlwaysTheFirst(t *testing.T) {
	ps := []models.Post{sizedPost("POST#a", 100), sizedPost("POST#b", 100), sizedPost("POST#c", 100)}
	one, two := postWireSize(ps[0]), postWireSize(ps[0])+postWireSize(ps[1])
	for _, tc := range []struct {
		name   string
		budget int
		want   int
	}{
		{"everything fits", 1 << 20, 3},
		{"exactly two", two, 2},
		{"one byte short of two", two - 1, 1},
		{"exactly one", one, 1},
		{"nothing fits, the first is kept anyway", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := fitPostPage(ps, tc.budget); got != tc.want {
				t.Errorf("kept %d posts, want %d", got, tc.want)
			}
		})
	}
	if got := fitPostPage(nil, 1); got != 0 {
		t.Errorf("no posts: kept %d", got)
	}
}

// storePostSized writes a post with a ciphertext of ct bytes, a full composite
// signature, and optionally a signed day and a generation, straight into the
// table.
func storePostSized(t *testing.T, gid, sortKey, author string, ct int, signedDay, generation string) {
	t.Helper()
	item := map[string]types.AttributeValue{
		"PK": s("GROUP#" + gid), "SK": s(sortKey), "Type": s("POST"),
		"AuthorUserID": s(author),
		"Generation":   &types.AttributeValueMemberN{Value: generation},
		"Nonce":        &types.AttributeValueMemberB{Value: make([]byte, 12)},
		"Ciphertext":   &types.AttributeValueMemberB{Value: make([]byte, ct)},
		"Signature":    &types.AttributeValueMemberB{Value: make([]byte, crypto.CompositeSignatureSize)},
	}
	if signedDay != "" {
		item["SignedDay"] = s(signedDay)
	}
	if _, err := rawDDB(t).PutItem(context.Background(), &dynamodb.PutItemInput{
		TableName: aws.String(testTableName()), Item: item,
	}); err != nil {
		t.Fatal(err)
	}
}

// The budget compares estimates, so an estimate below the real JSON would let a
// page through that is bigger than it claims. The most negative int64 is the
// longest generation, and only the overhead constant covers it.
func TestPostSizeEstimateNeverUndercountsTheJSON(t *testing.T) {
	h, gid, owner, cookie := postFixture(t)
	minGen := strconv.FormatInt(math.MinInt64, 10)
	for i, size := range []int{0, 1, 2, 3, 100, 10000} {
		storePostSized(t, gid, fmt.Sprintf("POST#2026-10-2%d#000000000000000%d", i, i), owner.userID, size, "2026-10-28", minGen)
	}
	out := decodeList(t, doListPosts(t, h, cookie, gid, "?limit=50"))
	rows, _, err := h.db.ListPosts(context.Background(), gid, "", 50, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Posts) != 6 || len(rows) != 6 {
		t.Fatalf("got %d/%d posts", len(out.Posts), len(rows))
	}
	for i, p := range out.Posts {
		if p.Generation != math.MinInt64 || p.SignedDay == "" {
			t.Fatalf("post %d: generation %d, signed day %q; the fixture did not land", i, p.Generation, p.SignedDay)
		}
		b, _ := json.Marshal(p)
		if est := postWireSize(rows[i]); est < len(b) {
			t.Errorf("post %d: estimate %d is below the %d bytes of JSON", i, est, len(b))
		}
	}
}

// Every field the entry carries must move the estimate by what it adds to the
// JSON; the overhead constant would hide a field not counted at all.
func TestPostSizeEstimateCountsEveryField(t *testing.T) {
	p := models.Post{Record: models.Record{SK: "POST#2026-10-28#0000000000000001"}, AuthorUserID: "u", SignedDay: "2026-10-28"}
	p0 := postWireSize(p)
	for name, grown := range map[string]func(models.Post) models.Post{
		"nonce":      func(p models.Post) models.Post { p.Nonce = make([]byte, 3); return p },
		"ciphertext": func(p models.Post) models.Post { p.Ciphertext = make([]byte, 3); return p },
		"signature":  func(p models.Post) models.Post { p.Signature = make([]byte, 3); return p },
		"sort key":   func(p models.Post) models.Post { p.SK += "1234"; return p },
		"author":     func(p models.Post) models.Post { p.AuthorUserID += "1234"; return p },
		"signed day": func(p models.Post) models.Post { p.SignedDay += "1234"; return p },
	} {
		if got := postWireSize(grown(p)) - p0; got != 4 {
			t.Errorf("post %s: estimate grew by %d, want 4", name, got)
		}
	}
}

// walkPosts reads every page of a group's posts with the given limit and
// returns the sort keys in the order served, how many pages a cursor cut short
// of limit, and each page's body size.
func walkPosts(t *testing.T, h *Handler, cookie *http.Cookie, gid string, limit int) (keys []string, shortPages int, bodies []int) {
	t.Helper()
	cursor := ""
	for page := 0; page < 200; page++ {
		q := "?limit=" + strconv.Itoa(limit)
		if cursor != "" {
			q += "&cursor=" + cursor
		}
		rec := doListPosts(t, h, cookie, gid, q)
		bodies = append(bodies, rec.Body.Len())
		out := decodeList(t, rec)
		for _, p := range out.Posts {
			keys = append(keys, p.SortKey)
		}
		if out.NextCursor == "" {
			return keys, shortPages, bodies
		}
		if len(out.Posts) < limit {
			shortPages++
		}
		cursor = out.NextCursor
	}
	t.Fatal("the walk never ended")
	return nil, 0, nil
}

// A full page of the largest posts the settings allow is about 7 MB, over a
// Lambda's 6 MB synchronous response, which would fail the whole read. The
// default budget cuts the page, and the walk still serves every post once, in
// order.
func TestPostPagesAtTheCeilingsStayUnderALambdaResponse(t *testing.T) {
	h, gid, owner, cookie := postFixture(t)
	const n = maxPostPageSize
	want := make([]string, 0, n)
	for i := n - 1; i >= 0; i-- {
		want = append(want, fmt.Sprintf("POST#2026-10-28#%016d", i))
	}
	for _, sk := range want {
		storePostSized(t, gid, sk, owner.userID, ceilingPostCiphertext, "", "0")
	}
	if full := n * postWireSize(sizedPost(want[0], ceilingPostCiphertext)); full <= 6<<20 {
		t.Fatalf("a full page is %d bytes, not over 6 MB, so this proves nothing", full)
	}
	keys, short, bodies := walkPosts(t, h, cookie, gid, n)
	if short == 0 {
		t.Fatal("the budget never cut a page")
	}
	if fmt.Sprint(keys) != fmt.Sprint(want) {
		t.Errorf("served %d posts, want all %d in order", len(keys), len(want))
	}
	for i, size := range bodies {
		if size > defaultPageBudget {
			t.Errorf("page %d is %d bytes, over the %d budget", i+1, size, defaultPageBudget)
		}
	}
}

func TestPostPagesWithABudgetSmallerThanOnePostStillMakeProgress(t *testing.T) {
	h, gid, owner, cookie := postFixture(t)
	want := []string{"POST#2026-10-28#0000000000000003", "POST#2026-10-28#0000000000000002", "POST#2026-10-28#0000000000000001"}
	for _, sk := range want {
		storePostSized(t, gid, sk, owner.userID, 100, "", "0")
	}
	h.pageBudget = 1
	keys, _, bodies := walkPosts(t, h, cookie, gid, 50)
	if fmt.Sprint(keys) != fmt.Sprint(want) || len(bodies) != 3 {
		t.Errorf("served %v in %d pages, want %v one per page", keys, len(bodies), want)
	}
}
