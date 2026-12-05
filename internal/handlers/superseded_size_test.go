package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/pwntato/undergroundbb/internal/db"
	"github.com/pwntato/undergroundbb/internal/idgen"
	"github.com/pwntato/undergroundbb/internal/models"
)

// lambdaResponseLimit is Lambda's synchronous response payload limit.
const lambdaResponseLimit = 6 * 1024 * 1024

// itemSize approximates DynamoDB's item size: attribute names plus values,
// with the per-element overhead lists and maps carry. Close enough to compare
// against the 400 KB item limit with a wide margin.
func itemSize(item map[string]types.AttributeValue) int {
	n := 0
	for name, v := range item {
		n += len(name) + valueSize(v)
	}
	return n
}

func valueSize(v types.AttributeValue) int {
	switch x := v.(type) {
	case *types.AttributeValueMemberS:
		return len(x.Value)
	case *types.AttributeValueMemberB:
		return len(x.Value)
	case *types.AttributeValueMemberN:
		return len(x.Value)
	case *types.AttributeValueMemberBOOL, *types.AttributeValueMemberNULL:
		return 1
	case *types.AttributeValueMemberL:
		n := 3
		for _, e := range x.Value {
			n += 1 + valueSize(e)
		}
		return n
	case *types.AttributeValueMemberM:
		return 3 + itemSize(x.Value)
	case *types.AttributeValueMemberBS:
		n := 0
		for _, b := range x.Value {
			n += len(b)
		}
		return n
	case *types.AttributeValueMemberSS:
		n := 0
		for _, s := range x.Value {
			n += len(s)
		}
		return n
	}
	return 0
}

// TestSixtyFourRotationsFitTheRowAndTheBatch is #407's size fix: since
// composite keys (#402/#406) each superseded signing key is about 2 KB, and the
// unbounded list put the user row over 400 KB after about 190 rotations and a
// 100-user batch read over 6 MB at about 21 each. A user who rotated 64 times
// must keep a small row, load in a full roster batch, and still have every
// old key served by the single read (from the KEYCHANGE# chain), so a
// signature made under the first key still has its key.
func TestSixtyFourRotationsFitTheRowAndTheBatch(t *testing.T) {
	const rotations = 64
	h := noCooldown(t)
	user, cookie := loggedInUser(t, h)
	var old [][]byte // every superseded signing key, oldest first
	cur := user
	for i := range rotations {
		rot := signedRotation(t, cur, rotateOpts{epoch: uint64(i), credVersion: int64(i + 1)})
		if rec := doRotateKeys(t, h, cookie, rot.req); rec.Code != http.StatusOK {
			t.Fatalf("rotation %d: %d %s", i+1, rec.Code, rec.Body.String())
		}
		old = append(old, cur.signPub)
		cur = rot.next
		cookie = loginCookie(t, h, cur)
	}

	// The row keeps only the last db.RowSupersededKeys.
	row := getRow(t, "USER#"+user.userID, "PROFILE")
	if size := itemSize(row); size > 64*1024 {
		t.Errorf("PROFILE row is about %d bytes after %d rotations, want well under 400 KB (64 KB)", size, rotations)
	} else {
		t.Logf("PROFILE row: about %d bytes after %d rotations", size, rotations)
	}
	stored, err := h.db.GetUserByID(t.Context(), user.userID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.KeyEpoch != rotations {
		t.Fatalf("KeyEpoch = %d, want %d", stored.KeyEpoch, rotations)
	}
	if len(stored.SupersededSigningKeys) != db.RowSupersededKeys {
		t.Fatalf("row holds %d superseded keys, want %d", len(stored.SupersededSigningKeys), db.RowSupersededKeys)
	}
	for i, k := range stored.SupersededSigningKeys {
		if !bytes.Equal(k.PublicKey, old[rotations-db.RowSupersededKeys+i]) {
			t.Fatalf("row entry %d is not the %dth superseded key", i, rotations-db.RowSupersededKeys+i+1)
		}
	}

	// The single read serves every superseded key, oldest first, with the
	// same intervals the row's suffix holds.
	rec := doJSON(t, h, http.MethodGet, "/api/users/"+user.userID, cookie, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET user: %d %s", rec.Code, rec.Body.String())
	}
	t.Logf("single read: %d bytes", rec.Body.Len())
	var detail userDetailProjection
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.SupersededSigningKeys) != rotations {
		t.Fatalf("single read serves %d superseded keys, want %d", len(detail.SupersededSigningKeys), rotations)
	}
	for i, k := range detail.SupersededSigningKeys {
		if k.PublicKey != base64.StdEncoding.EncodeToString(old[i]) {
			t.Fatalf("single read entry %d is not the %dth superseded key", i, i+1)
		}
	}
	suffix := detail.SupersededSigningKeys[rotations-db.RowSupersededKeys:]
	for i, k := range stored.SupersededSigningKeys {
		if suffix[i].From != k.From || suffix[i].Until != k.Until {
			t.Fatalf("entry %d: single read interval %s..%s, row %s..%s", i, suffix[i].From, suffix[i].Until, k.From, k.Until)
		}
	}

	// A full roster batch of 100 users, every one shaped like this one (the
	// row a 64th rotation leaves), plus one whose stored list is far longer
	// than a rotation would leave (written before the cap, or by hand), stays
	// under Lambda's 6 MB response limit.
	ids := []string{user.userID}
	long := make(map[string]types.AttributeValue, len(row))
	for k, v := range row {
		long[k] = v
	}
	long["SupersededSigningKeys"] = longSupersededList(t, 150)
	var seed []map[string]types.AttributeValue
	for i := 1; i < db.MaxBatchUsers; i++ {
		id, err := idgen.UUID()
		if err != nil {
			t.Fatal(err)
		}
		src := row
		if i == 1 {
			src = long
		}
		clone := make(map[string]types.AttributeValue, len(src))
		for k, v := range src {
			clone[k] = v
		}
		clone["PK"] = &types.AttributeValueMemberS{Value: "USER#" + id}
		seed = append(seed, clone)
		ids = append(ids, id)
	}
	batchPut(t, seed)

	rec = doJSON(t, h, http.MethodPost, "/api/users:batch", cookie, batchUsersRequest{IDs: ids})
	if rec.Code != http.StatusOK {
		t.Fatalf("batch: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() >= lambdaResponseLimit {
		t.Fatalf("batch of %d users is %d bytes, over Lambda's %d", len(ids), rec.Body.Len(), lambdaResponseLimit)
	}
	t.Logf("batch of %d users: %d bytes", len(ids), rec.Body.Len())
	var batch batchUsersResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &batch); err != nil {
		t.Fatal(err)
	}
	if len(batch.Users) != len(ids) {
		t.Fatalf("batch served %d users, want %d", len(batch.Users), len(ids))
	}
	for _, u := range batch.Users {
		if u.KeyEpoch != rotations || len(u.SupersededSigningKeys) != db.RowSupersededKeys {
			t.Fatalf("batch entry %s: epoch %d with %d superseded keys, want %d with %d", u.UserID, u.KeyEpoch, len(u.SupersededSigningKeys), rotations, db.RowSupersededKeys)
		}
	}
}

// longSupersededList is a stored superseded-key list of n composite-sized
// keys.
func longSupersededList(t *testing.T, n int) types.AttributeValue {
	t.Helper()
	keys := make([]models.SupersededKey, n)
	for i := range keys {
		keys[i] = models.SupersededKey{PublicKey: newSigningPub(), From: "2026-01-01T00:00:00Z", Until: "2026-01-02T00:00:00Z"}
	}
	av, err := attributevalue.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	return av
}

// batchPut writes items 25 at a time (BatchWriteItem's limit) and deletes
// them when the test ends.
func batchPut(t *testing.T, items []map[string]types.AttributeValue) {
	t.Helper()
	write := func(reqs []types.WriteRequest) {
		for len(reqs) > 0 {
			out, err := rawDDB(t).BatchWriteItem(context.Background(), &dynamodb.BatchWriteItemInput{
				RequestItems: map[string][]types.WriteRequest{testTableName(): reqs},
			})
			if err != nil {
				t.Fatalf("BatchWriteItem: %v", err)
			}
			reqs = out.UnprocessedItems[testTableName()]
		}
	}
	var puts, dels []types.WriteRequest
	for _, it := range items {
		puts = append(puts, types.WriteRequest{PutRequest: &types.PutRequest{Item: it}})
		dels = append(dels, types.WriteRequest{DeleteRequest: &types.DeleteRequest{Key: map[string]types.AttributeValue{"PK": it["PK"], "SK": it["SK"]}}})
	}
	for i := 0; i < len(puts); i += 25 {
		write(puts[i:min(i+25, len(puts))])
	}
	t.Cleanup(func() {
		for i := 0; i < len(dels); i += 25 {
			write(dels[i:min(i+25, len(dels))])
		}
	})
}
