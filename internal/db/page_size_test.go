package db

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// A DynamoDB Query stops at 1 MB however high Limit is, and says so only
// through LastEvaluatedKey. Every count-paged lister must still hand back a
// cursor when that cuts a page short, or the caller takes the short page for
// the end of the list (#415 review: a pin the client never sees is first-sight,
// so key-change detection silently stops for that user).
//
// Each case seeds 60 rows padded to 40,000 bytes (2.4 MB), asks for pages of
// 100, and pages to the end: the first page must be short and carry a cursor,
// and the walk must return all 60 in order. The pad attribute is not part of
// any model, so unmarshalling ignores it.
func TestListersPageOnPastTheQuerySizeLimit(t *testing.T) {
	c := testClient(t)
	ctx := context.Background()
	const rows, limit, pad = 60, 100, 40000

	// page returns one page's sort keys and the cursor to the next.
	type lister func(id, cursor string) (sks []string, next string, err error)
	cases := []struct {
		name string
		pk   string // partition prefix; a random id is appended
		sk   func(i int) string
		page lister
	}{
		{"ListPins", "USER#", func(i int) string { return fmt.Sprintf("PIN#u%04d", i) },
			func(id, cur string) ([]string, string, error) {
				ps, next, err := c.ListPins(ctx, id, cur, limit)
				sks := make([]string, len(ps))
				for i, p := range ps {
					sks[i] = p.SK
				}
				return sks, next, err
			}},
		{"ListVerifications", "USER#", func(i int) string { return fmt.Sprintf("VERIFIED#u%04d", i) },
			func(id, cur string) ([]string, string, error) {
				vs, next, err := c.ListVerifications(ctx, id, cur, limit)
				sks := make([]string, len(vs))
				for i, v := range vs {
					sks[i] = v.SK
				}
				return sks, next, err
			}},
		{"listMembers", "GROUP#", func(i int) string { return fmt.Sprintf("MEMBER#u%04d", i) },
			func(id, cur string) ([]string, string, error) {
				ms, next, err := c.listMembers(ctx, id, cur, limit, true)
				sks := make([]string, len(ms))
				for i, m := range ms {
					sks[i] = m.SK
				}
				return sks, next, err
			}},
		{"ListAdmissions", "GROUP#", func(i int) string { return fmt.Sprintf("ADMISSION#u%04d", i) },
			func(id, cur string) ([]string, string, error) {
				as, next, err := c.ListAdmissions(ctx, id, cur, limit)
				sks := make([]string, len(as))
				for i, a := range as {
					sks[i] = a.SK
				}
				return sks, next, err
			}},
		{"ListGrants", "GROUP#", func(i int) string { return fmt.Sprintf("GRANT#u%04d#2026-06-01#00", i) },
			func(id, cur string) ([]string, string, error) {
				gs, next, err := c.ListGrants(ctx, id, cur, limit)
				sks := make([]string, len(gs))
				for i, g := range gs {
					sks[i] = g.SK
				}
				return sks, next, err
			}},
		{"ListDesignations", "GROUP#", func(i int) string { return fmt.Sprintf("DESIGNATION#u%04d#2026-06-01", i) },
			func(id, cur string) ([]string, string, error) {
				ds, next, err := c.ListDesignations(ctx, id, cur, limit)
				sks := make([]string, len(ds))
				for i, d := range ds {
					sks[i] = d.SK
				}
				return sks, next, err
			}},
		{"ListGenerationKeys", "GROUP#", func(i int) string { return GenKeySortKey(int64(i)) },
			func(id, cur string) ([]string, string, error) {
				from := int64(0)
				if cur != "" {
					if _, err := fmt.Sscan(cur, &from); err != nil {
						return nil, "", err
					}
				}
				ls, next, err := c.ListGenerationKeys(ctx, id, from, rows-1, limit)
				sks := make([]string, len(ls))
				for i, l := range ls {
					sks[i] = l.SK
				}
				n := ""
				if next >= 0 {
					n = fmt.Sprint(next)
				}
				return sks, n, err
			}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := "pagesize-" + randomSuffix(t)
			pk := tc.pk + id
			t.Cleanup(func() { _ = c.sweepPartition(context.Background(), pk) })
			var want []string
			var batch []types.WriteRequest
			for i := 0; i < rows; i++ {
				sk := tc.sk(i)
				want = append(want, sk)
				batch = append(batch, types.WriteRequest{PutRequest: &types.PutRequest{Item: map[string]types.AttributeValue{
					"PK":  &types.AttributeValueMemberS{Value: pk},
					"SK":  &types.AttributeValueMemberS{Value: sk},
					"Pad": &types.AttributeValueMemberB{Value: make([]byte, pad)},
				}}})
				if len(batch) == 25 || i == rows-1 {
					writeAll(t, c, batch)
					batch = nil
				}
			}
			var got []string
			cursor := ""
			for pages := 0; pages < 20; pages++ {
				sks, next, err := tc.page(id, cursor)
				if err != nil {
					t.Fatal(err)
				}
				if pages == 0 && (len(sks) >= rows || next == "") {
					t.Fatalf("first page = %d rows, cursor %q; want a page cut short by size with a cursor", len(sks), next)
				}
				got = append(got, sks...)
				if next == "" {
					break
				}
				cursor = next
			}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("paged %d rows, want all %d in order", len(got), rows)
			}
		})
	}
}

// writeAll sends one BatchWriteItem (at most 25 puts), resending whatever
// DynamoDB hands back unprocessed.
func writeAll(t *testing.T, c *Client, reqs []types.WriteRequest) {
	t.Helper()
	for tries := 0; len(reqs) > 0; tries++ {
		if tries == 10 {
			t.Fatalf("%d writes still unprocessed", len(reqs))
		}
		out, err := c.ddb.BatchWriteItem(context.Background(), &dynamodb.BatchWriteItemInput{
			RequestItems: map[string][]types.WriteRequest{c.table: reqs},
		})
		if err != nil {
			t.Fatal(err)
		}
		reqs = out.UnprocessedItems[c.table]
	}
}
