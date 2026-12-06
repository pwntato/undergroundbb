package main

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestDryRunFailsSafe(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"unset", nil, true},
		{"empty", map[string]string{"WIPE_DRY_RUN": ""}, true},
		{"garbage", map[string]string{"WIPE_DRY_RUN": "0"}, true},
		{"true", map[string]string{"WIPE_DRY_RUN": "true"}, true},
		{"capitalised false is not false", map[string]string{"WIPE_DRY_RUN": "False"}, true},
		{"false deletes", map[string]string{"WIPE_DRY_RUN": "false"}, false},
	} {
		if got := dryRun(env(tc.env)); got != tc.want {
			t.Errorf("%s: dryRun = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The table checks run before any AWS client exists. Each case is still a dry
// run aimed at a dead local endpoint, so a broken check can never reach a real
// table through whatever credentials the shell running the tests holds.
func TestRunRefusesWithoutAMatchingConfirmTable(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		env        map[string]string
	}{
		{"no table", "TABLE_NAME is not set", map[string]string{"CONFIRM_TABLE": "x"}},
		{"no confirm", "must equal TABLE_NAME", map[string]string{"TABLE_NAME": "undergroundbb-prod"}},
		{"other table", "must equal TABLE_NAME", map[string]string{"TABLE_NAME": "undergroundbb-prod", "CONFIRM_TABLE": "undergroundbb-staging"}},
		{"case differs", "must equal TABLE_NAME", map[string]string{"TABLE_NAME": "undergroundbb-prod", "CONFIRM_TABLE": "UndergroundBB-prod"}},
	} {
		tc.env["DYNAMODB_ENDPOINT"] = "http://127.0.0.1:1"
		_, err := run(context.Background(), env(tc.env))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want one containing %q", tc.name, err, tc.want)
		}
	}
}

func TestPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"USER#abc":      "USER#",
		"DMPAIR#a#b":    "DMPAIR#",
		"PROFILE":       "PROFILE",
		"":              "",
		"#leading-hash": "#",
	} {
		if got := prefix(in); got != want {
			t.Errorf("prefix(%q) = %q, want %q", in, got, want)
		}
	}
}

// unsafeTableChars matches what a table name may not hold (subtest names carry '#').
var unsafeTableChars = regexp.MustCompile(`[^a-zA-Z0-9_.-]`)

func s(v string) types.AttributeValue { return &types.AttributeValueMemberS{Value: v} }

// freshTable makes a table of its own on DynamoDB Local, so a wipe of it
// cannot touch the shared table other packages' tests use at the same time.
func freshTable(t *testing.T) (*dynamodb.Client, string, string) {
	t.Helper()
	endpoint := os.Getenv("DYNAMODB_ENDPOINT")
	if endpoint == "" {
		t.Skip("DYNAMODB_ENDPOINT not set")
	}
	cfg, err := awsconfig.LoadDefaultConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ddb := dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) { o.BaseEndpoint = aws.String(endpoint) })
	table := fmt.Sprintf("wipe-all-%s-%d", unsafeTableChars.ReplaceAllString(t.Name(), "-"), time.Now().UnixNano())
	_, err = ddb.CreateTable(context.Background(), &dynamodb.CreateTableInput{
		TableName:   aws.String(table),
		BillingMode: types.BillingModePayPerRequest,
		AttributeDefinitions: []types.AttributeDefinition{
			{AttributeName: aws.String("PK"), AttributeType: types.ScalarAttributeTypeS},
			{AttributeName: aws.String("SK"), AttributeType: types.ScalarAttributeTypeS},
		},
		KeySchema: []types.KeySchemaElement{
			{AttributeName: aws.String("PK"), KeyType: types.KeyTypeHash},
			{AttributeName: aws.String("SK"), KeyType: types.KeyTypeRange},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = ddb.DeleteTable(context.Background(), &dynamodb.DeleteTableInput{TableName: aws.String(table)})
	})
	return ddb, table, endpoint
}

func put(t *testing.T, ddb *dynamodb.Client, table, pk, sk string, pad int) {
	t.Helper()
	item := map[string]types.AttributeValue{"PK": s(pk), "SK": s(sk)}
	if pad > 0 {
		item["Pad"] = &types.AttributeValueMemberB{Value: make([]byte, pad)}
	}
	if _, err := ddb.PutItem(context.Background(), &dynamodb.PutItemInput{TableName: &table, Item: item}); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, ddb *dynamodb.Client, table string) int {
	t.Helper()
	keys, _, err := scanKeys(context.Background(), ddb, table)
	if err != nil {
		t.Fatal(err)
	}
	return len(keys)
}

// seed writes one item of each partition prefix the app uses.
func seed(t *testing.T, ddb *dynamodb.Client, table string) {
	t.Helper()
	put(t, ddb, table, "USER#u1", "PROFILE", 0)
	put(t, ddb, table, "USER#u1", "PIN#u2", 0)
	put(t, ddb, table, "USER#u1", "PIN#u3", 0)
	put(t, ddb, table, "USERNAME#alice", "CLAIM", 0)
	put(t, ddb, table, "GROUP#g1", "META", 0)
	put(t, ddb, table, "GROUP#g1", "MEMBER#u1", 0)
	put(t, ddb, table, "POST#p1", "CMT#0001", 0)
	put(t, ddb, table, "INVITE#i1", "META", 0)
	put(t, ddb, table, "DMPAIR#u1#u2", "PAIR", 0)
}

func TestDryRunCountsAndDeletesNothing(t *testing.T) {
	ddb, table, _ := freshTable(t)
	seed(t, ddb, table)

	rep, err := wipeAll(context.Background(), ddb, table, true)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.DryRun || rep.Items != 9 || rep.Deleted != 0 || rep.Remaining != nil {
		t.Fatalf("report = %+v, want a dry run of 9 items deleting none", rep)
	}
	if rep.ByKind["USER# PIN#"] != 2 || rep.ByKind["DMPAIR# PAIR"] != 1 || rep.ByKind["GROUP# MEMBER#"] != 1 {
		t.Fatalf("byKind = %v", rep.ByKind)
	}
	if n := count(t, ddb, table); n != 9 {
		t.Fatalf("a dry run left %d items, want 9", n)
	}
}

func TestWipeDeletesEverything(t *testing.T) {
	ddb, table, _ := freshTable(t)
	seed(t, ddb, table)

	rep, err := wipeAll(context.Background(), ddb, table, false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Items != 9 || rep.Deleted != 9 || rep.Remaining == nil || *rep.Remaining != 0 {
		t.Fatalf("report = %+v, want 9 found, 9 deleted, 0 remaining", rep)
	}
	if n := count(t, ddb, table); n != 0 {
		t.Fatalf("%d items survived the wipe", n)
	}

	rep, err = wipeAll(context.Background(), ddb, table, false)
	if err != nil || rep.Items != 0 || rep.Deleted != 0 {
		t.Fatalf("second run = %+v, %v; want a no-op", rep, err)
	}
}

func TestUnknownPrefixStopsBeforeAnyDelete(t *testing.T) {
	for _, pk := range []string{"ORDER#1", "settings", "user#lowercase"} {
		t.Run(pk, func(t *testing.T) {
			ddb, table, _ := freshTable(t)
			seed(t, ddb, table)
			put(t, ddb, table, pk, "META", 0)

			rep, err := wipeAll(context.Background(), ddb, table, false)
			if err == nil || !strings.Contains(err.Error(), "deleted nothing") {
				t.Fatalf("err = %v, want an unknown-prefix refusal", err)
			}
			if len(rep.Unknown) != 1 || rep.Unknown[0] != prefix(pk) || rep.Deleted != 0 {
				t.Fatalf("report = %+v, want unknown [%s] and nothing deleted", rep, prefix(pk))
			}
			if n := count(t, ddb, table); n != 10 {
				t.Fatalf("%d items left, want all 10", n)
			}
		})
	}
}

// A Scan page stops at 1 MB read, before the projection, so 60 items of 40 KB
// take three pages. A wipe that ignored LastEvaluatedKey would leave most of
// them behind and still report success.
func TestWipeFollowsScanPages(t *testing.T) {
	ddb, table, _ := freshTable(t)
	reqs := make([]types.WriteRequest, 0, 25)
	flush := func() {
		if len(reqs) == 0 {
			return
		}
		if _, err := ddb.BatchWriteItem(context.Background(), &dynamodb.BatchWriteItemInput{
			RequestItems: map[string][]types.WriteRequest{table: reqs},
		}); err != nil {
			t.Fatal(err)
		}
		reqs = reqs[:0]
	}
	for i := range 60 {
		reqs = append(reqs, types.WriteRequest{PutRequest: &types.PutRequest{Item: map[string]types.AttributeValue{
			"PK": s(fmt.Sprintf("GROUP#g%02d", i)), "SK": s("META"), "Pad": &types.AttributeValueMemberB{Value: make([]byte, 40_000)},
		}}})
		if len(reqs) == 25 {
			flush()
		}
	}
	flush()

	first, err := ddb.Scan(context.Background(), &dynamodb.ScanInput{TableName: aws.String(table), ProjectionExpression: aws.String("PK, SK")})
	if err != nil {
		t.Fatal(err)
	}
	if first.LastEvaluatedKey == nil || len(first.Items) >= 60 {
		t.Fatalf("first scan page held %d items and no cursor: the test no longer spans pages", len(first.Items))
	}

	rep, err := wipeAll(context.Background(), ddb, table, false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Items != 60 || rep.Deleted != 60 || *rep.Remaining != 0 {
		t.Fatalf("report = %+v, want 60 found and deleted, 0 remaining", rep)
	}
}

// run end to end, the way the operator invokes it.
func TestRunWipesTheConfirmedTable(t *testing.T) {
	ddb, table, endpoint := freshTable(t)
	seed(t, ddb, table)
	base := map[string]string{"TABLE_NAME": table, "CONFIRM_TABLE": table, "DYNAMODB_ENDPOINT": endpoint}

	rep, err := run(context.Background(), env(base))
	if err != nil || !rep.DryRun || rep.Items != 9 || count(t, ddb, table) != 9 {
		t.Fatalf("default run = %+v, %v; want a dry run that deletes nothing", rep, err)
	}

	base["WIPE_DRY_RUN"] = "false"
	rep, err = run(context.Background(), env(base))
	if err != nil || rep.Deleted != 9 || count(t, ddb, table) != 0 {
		t.Fatalf("real run = %+v, %v; want 9 deleted", rep, err)
	}
}

// fakeWriter answers BatchWriteItem by handing back the first unprocessed[n]
// requests of call n as unprocessed (none once the list runs out).
type fakeWriter struct {
	unprocessed []int
	calls       int
}

func (f *fakeWriter) BatchWriteItem(_ context.Context, in *dynamodb.BatchWriteItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.BatchWriteItemOutput, error) {
	out := &dynamodb.BatchWriteItemOutput{UnprocessedItems: map[string][]types.WriteRequest{}}
	for table, reqs := range in.RequestItems {
		if f.calls < len(f.unprocessed) {
			out.UnprocessedItems[table] = reqs[:min(f.unprocessed[f.calls], len(reqs))]
		}
	}
	f.calls++
	return out, nil
}

func keysN(n int) []map[string]types.AttributeValue {
	keys := make([]map[string]types.AttributeValue, n)
	for i := range keys {
		keys[i] = map[string]types.AttributeValue{"PK": s(fmt.Sprintf("USER#u%d", i)), "SK": s("PROFILE")}
	}
	return keys
}

// waits swaps retryWait for one that records the attempts it was asked about.
func waits(t *testing.T) *[]int {
	t.Helper()
	var got []int
	old := retryWait
	retryWait = func(attempt int) time.Duration { got = append(got, attempt); return 0 }
	t.Cleanup(func() { retryWait = old })
	return &got
}

func TestBatchDeleteBacksOffBeforeEachRetry(t *testing.T) {
	got := waits(t)
	f := &fakeWriter{unprocessed: []int{10, 4}}
	n, err := batchDelete(context.Background(), f, "t", keysN(25))
	if err != nil || n != 25 || f.calls != 3 {
		t.Fatalf("deleted %d in %d calls, err %v; want 25 in 3", n, f.calls, err)
	}
	if fmt.Sprint(*got) != "[1 2]" {
		t.Fatalf("waited before attempts %v, want [1 2] (none before the first call)", *got)
	}
}

func TestBatchDeleteGivesUpAfterFiveTries(t *testing.T) {
	got := waits(t)
	f := &fakeWriter{unprocessed: []int{25, 25, 25, 25, 25, 25}}
	n, err := batchDelete(context.Background(), f, "t", keysN(30))
	if err == nil || n != 0 || f.calls != 5 || len(*got) != 4 {
		t.Fatalf("deleted %d in %d calls with %d waits, err %v; want an error after 5 calls and 4 waits", n, f.calls, len(*got), err)
	}
}

func TestRetryWaitDoubles(t *testing.T) {
	var got []time.Duration
	for a := 1; a <= 4; a++ {
		got = append(got, retryWait(a))
	}
	if fmt.Sprint(got) != "[50ms 100ms 200ms 400ms]" {
		t.Fatalf("retryWait = %v", got)
	}
}
