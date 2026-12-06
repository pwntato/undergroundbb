package db

import (
	"context"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// createTestGroups makes n groups created by userID and returns their ids in
// the order ListGroups serves them (group id order).
func createTestGroups(t *testing.T, c *Client, userID string, n int) []string {
	t.Helper()
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		gid := "test-group-" + randomSuffix(t)
		if _, err := c.CreateGroup(context.Background(), testCreateGroupInput(t, gid, userID)); err != nil {
			t.Fatalf("CreateGroup: %v", err)
		}
		ids = append(ids, gid)
	}
	slices.Sort(ids)
	return ids
}

// walkGroups follows ListGroups' cursor to the end and returns every group id
// and the number of pages it took.
func walkGroups(t *testing.T, c *Client, userID string, limit int) ([]string, int) {
	t.Helper()
	var ids []string
	cursor, pages := "", 0
	for {
		memberships, groups, next, err := c.ListGroups(context.Background(), userID, cursor, limit)
		if err != nil {
			t.Fatalf("ListGroups page %d: %v", pages, err)
		}
		pages++
		if len(memberships) > limit || len(groups) != len(memberships) {
			t.Fatalf("page %d: %d memberships, %d groups, limit %d", pages, len(memberships), len(groups), limit)
		}
		for _, m := range memberships {
			ids = append(ids, groupIDFromMembership(m))
		}
		if next == "" {
			return ids, pages
		}
		if pages > 100 {
			t.Fatal("cursor never ran out")
		}
		cursor = next
	}
}

// TestListGroupsPagesInGroupIDOrder: the cursor walks every group once, in
// order, and the last page carries no cursor, including when the count is
// an exact multiple of the page size (no empty page after a full one).
func TestListGroupsPagesInGroupIDOrder(t *testing.T) {
	c := testClient(t)
	userID := "test-user-" + randomSuffix(t)
	want := createTestGroups(t, c, userID, 5)

	for _, tc := range []struct{ limit, pages int }{{2, 3}, {5, 1}, {1, 5}, {100, 1}} {
		got, pages := walkGroups(t, c, userID, tc.limit)
		if !slices.Equal(got, want) {
			t.Errorf("limit %d: got %v, want %v", tc.limit, got, want)
		}
		if pages != tc.pages {
			t.Errorf("limit %d: %d pages, want %d", tc.limit, pages, tc.pages)
		}
	}
}

// TestListGroupsCursorSurvivesLeavingThatGroup: the cursor is a position,
// not a row, so leaving the group it names between pages loses nothing.
func TestListGroupsCursorSurvivesLeavingThatGroup(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	userID := "test-user-" + randomSuffix(t)
	ids := createTestGroups(t, c, userID, 4)

	_, _, next, err := c.ListGroups(ctx, userID, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if next != ids[1] {
		t.Fatalf("next = %q, want %q", next, ids[1])
	}
	if _, err := c.ddb.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName: aws.String(c.table),
		Key: map[string]types.AttributeValue{
			"PK": &types.AttributeValueMemberS{Value: "GROUP#" + ids[1]},
			"SK": &types.AttributeValueMemberS{Value: "MEMBER#" + userID},
		},
	}); err != nil {
		t.Fatal(err)
	}
	memberships, _, next, err := c.ListGroups(ctx, userID, next, 2)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range memberships {
		got = append(got, groupIDFromMembership(m))
	}
	if !slices.Equal(got, ids[2:]) || next != "" {
		t.Fatalf("second page = %v next %q, want %v and no cursor", got, next, ids[2:])
	}
}

// TestListGroupsCursorStaysInTheCallersMemberships: a cursor naming someone
// else's group only positions the read inside the caller's own memberships.
func TestListGroupsCursorStaysInTheCallersMemberships(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	mine := "test-user-" + randomSuffix(t)
	other := "test-user-" + randomSuffix(t)
	want := createTestGroups(t, c, mine, 2)
	theirs := createTestGroups(t, c, other, 1)

	memberships, _, _, err := c.ListGroups(ctx, mine, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	all := len(memberships)
	memberships, _, _, err = c.ListGroups(ctx, mine, theirs[0], 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range memberships {
		if m.SK != "MEMBER#"+mine || !slices.Contains(want, groupIDFromMembership(m)) {
			t.Fatalf("listed %s/%s, not one of the caller's memberships", m.PK, m.SK)
		}
	}
	if all != len(want) {
		t.Fatalf("first page has %d, want %d", all, len(want))
	}
}

// TestListGroupsPagesOnPastTheQuerySizeLimit: a Query stops at 1 MB however
// high its Limit, and says so only through LastEvaluatedKey. Membership rows
// big enough to hit that cut before limit+1 rows must still end the page
// with a cursor, not look like the last page and drop the rest (#419 review;
// real rotated memberships are about 4.9 KB, so about 200 of them come
// within 6% of the cut).
func TestListGroupsPagesOnPastTheQuerySizeLimit(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	const rows, limit, pad = 60, 100, 40000
	userID := "test-user-" + randomSuffix(t)

	var want []string
	var reqs []types.WriteRequest
	put := func(item map[string]types.AttributeValue) {
		reqs = append(reqs, types.WriteRequest{PutRequest: &types.PutRequest{Item: item}})
		if len(reqs) == 25 {
			writeAll(t, c, reqs)
			reqs = nil
		}
	}
	for i := 0; i < rows; i++ {
		gid := "test-group-" + randomSuffix(t)
		want = append(want, gid)
		put(map[string]types.AttributeValue{
			"PK":         &types.AttributeValueMemberS{Value: "GROUP#" + gid},
			"SK":         &types.AttributeValueMemberS{Value: "META"},
			"Visibility": &types.AttributeValueMemberS{Value: "private"},
		})
		put(map[string]types.AttributeValue{
			"PK":     &types.AttributeValueMemberS{Value: "GROUP#" + gid},
			"SK":     &types.AttributeValueMemberS{Value: "MEMBER#" + userID},
			"GSI1PK": &types.AttributeValueMemberS{Value: "USER#" + userID},
			"GSI1SK": &types.AttributeValueMemberS{Value: "GROUP#" + gid},
			"Role":   &types.AttributeValueMemberS{Value: "member"},
			"Pad":    &types.AttributeValueMemberB{Value: make([]byte, pad)},
		})
	}
	if len(reqs) > 0 {
		writeAll(t, c, reqs)
	}
	t.Cleanup(func() {
		var dels []types.WriteRequest
		for _, gid := range want {
			for _, sk := range []string{"META", "MEMBER#" + userID} {
				dels = append(dels, types.WriteRequest{DeleteRequest: &types.DeleteRequest{Key: map[string]types.AttributeValue{
					"PK": &types.AttributeValueMemberS{Value: "GROUP#" + gid},
					"SK": &types.AttributeValueMemberS{Value: sk},
				}}})
			}
		}
		for i := 0; i < len(dels); i += 25 {
			writeAll(t, c, dels[i:min(i+25, len(dels))])
		}
	})
	slices.Sort(want)

	memberships, _, next, err := c.ListGroups(ctx, userID, "", limit)
	if err != nil {
		t.Fatal(err)
	}
	if len(memberships) >= rows {
		t.Fatalf("first page has all %d rows: the 1 MB cut was not reached, so this test proves nothing", rows)
	}
	if next == "" {
		t.Fatalf("first page stopped at the 1 MB cut with %d of %d rows and no cursor: the rest would be dropped", len(memberships), rows)
	}
	got, pages := walkGroups(t, c, userID, limit)
	if !slices.Equal(got, want) {
		t.Fatalf("walk over %d pages returned %d groups, want all %d once", pages, len(got), rows)
	}
}
