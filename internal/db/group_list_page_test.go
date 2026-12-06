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
