package main

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// knownPartitionPrefixes is every partition key prefix the app writes
// (docs/DESIGN.md's schema table). A prefix outside this set means the table is
// not this app's, or holds something nobody has accounted for, and the wipe
// stops before deleting anything.
var knownPartitionPrefixes = map[string]bool{
	"USER#":     true,
	"USERNAME#": true,
	"GROUP#":    true,
	"POST#":     true,
	"INVITE#":   true,
	"DMPAIR#":   true,
}

// wipeReport says what a run did, or with DryRun what it would do.
type wipeReport struct {
	DryRun bool `json:"dryRun"`
	// Items is how many items the scan found.
	Items int `json:"items"`
	// ByKind counts them by "<partition prefix> <sort key kind>", for example
	// "USER# PROFILE" or "GROUP# MEMBER#".
	ByKind map[string]int `json:"byKind"`
	// Unknown lists partition prefixes outside knownPartitionPrefixes. Any
	// entry here means nothing was deleted.
	Unknown []string `json:"unknownPrefixes,omitempty"`
	// Deleted is how many items were deleted (0 on a dry run).
	Deleted int `json:"deleted"`
	// Remaining is how many items a second scan found after the deletes:
	// rows written while the wipe ran (a smoke run, say). Not set on a dry run.
	Remaining *int `json:"remaining,omitempty"`
}

// prefix returns key up to and including its first '#', or all of key if it
// has none.
func prefix(key string) string {
	if i := strings.IndexByte(key, '#'); i >= 0 {
		return key[:i+1]
	}
	return key
}

// wipeAll deletes every item in table. It reads every key first, and only once
// it has seen them all and found no unknown partition prefix does it delete.
// Holding every key in memory is fine for the table this is for (a few hundred
// items, #408); it is a one-time operator tool, not a general one.
func wipeAll(ctx context.Context, ddb *dynamodb.Client, table string, dry bool) (wipeReport, error) {
	report := wipeReport{DryRun: dry}
	keys, byKind, err := scanKeys(ctx, ddb, table)
	if err != nil {
		return report, err
	}
	report.Items, report.ByKind = len(keys), byKind

	unknown := map[string]bool{}
	for _, k := range keys {
		pk := k["PK"].(*types.AttributeValueMemberS).Value
		if p := prefix(pk); !knownPartitionPrefixes[p] {
			unknown[p] = true
		}
	}
	for p := range unknown {
		report.Unknown = append(report.Unknown, p)
	}
	sort.Strings(report.Unknown)
	if len(report.Unknown) > 0 {
		return report, fmt.Errorf("unknown partition key prefixes %q: deleted nothing", report.Unknown)
	}
	if dry {
		return report, nil
	}

	n, err := batchDelete(ctx, ddb, table, keys)
	report.Deleted = n
	if err != nil {
		return report, fmt.Errorf("delete: %w", err)
	}
	left, _, err := scanKeys(ctx, ddb, table)
	if err != nil {
		return report, fmt.Errorf("rescan after delete: %w", err)
	}
	remaining := len(left)
	report.Remaining = &remaining
	return report, nil
}

// scanKeys reads every item's key, with a consistent read, and counts them by
// partition prefix and sort key kind.
func scanKeys(ctx context.Context, ddb *dynamodb.Client, table string) ([]map[string]types.AttributeValue, map[string]int, error) {
	in := &dynamodb.ScanInput{
		TableName:            aws.String(table),
		ProjectionExpression: aws.String("PK, SK"),
		ConsistentRead:       aws.Bool(true),
	}
	var keys []map[string]types.AttributeValue
	byKind := map[string]int{}
	for {
		out, err := ddb.Scan(ctx, in)
		if err != nil {
			return nil, nil, fmt.Errorf("scan: %w", err)
		}
		for _, item := range out.Items {
			pk, ok1 := item["PK"].(*types.AttributeValueMemberS)
			sk, ok2 := item["SK"].(*types.AttributeValueMemberS)
			if !ok1 || !ok2 {
				return nil, nil, errors.New("scan: an item has a non-string PK or SK")
			}
			byKind[prefix(pk.Value)+" "+prefix(sk.Value)]++
			keys = append(keys, map[string]types.AttributeValue{"PK": pk, "SK": sk})
		}
		if out.LastEvaluatedKey == nil {
			return keys, byKind, nil
		}
		in.ExclusiveStartKey = out.LastEvaluatedKey
	}
}

// batchWriter is the one DynamoDB call batchDelete makes, so a test can stand
// in for it: DynamoDB Local never returns unprocessed items.
type batchWriter interface {
	BatchWriteItem(context.Context, *dynamodb.BatchWriteItemInput, ...func(*dynamodb.Options)) (*dynamodb.BatchWriteItemOutput, error)
}

// retryWait is how long batchDelete waits before retry number attempt (1 to 4):
// 50 ms doubling to 400 ms. Unprocessed items usually mean throttling, which an
// immediate retry would hit again. A variable so tests need not wait.
var retryWait = func(attempt int) time.Duration { return time.Duration(50<<(attempt-1)) * time.Millisecond }

// batchDelete deletes the given keys, 25 per BatchWriteItem, retrying
// unprocessed items with backoff a bounded number of times. It returns how many
// it deleted.
func batchDelete(ctx context.Context, ddb batchWriter, table string, keys []map[string]types.AttributeValue) (int, error) {
	deleted := 0
	for i := 0; i < len(keys); i += 25 {
		end := min(i+25, len(keys))
		reqs := make([]types.WriteRequest, 0, end-i)
		for _, k := range keys[i:end] {
			reqs = append(reqs, types.WriteRequest{DeleteRequest: &types.DeleteRequest{Key: k}})
		}
		for attempt := 0; len(reqs) > 0; attempt++ {
			if attempt == 5 {
				return deleted, errors.New("unprocessed deletes after retries")
			}
			if attempt > 0 {
				select {
				case <-ctx.Done():
					return deleted, ctx.Err()
				case <-time.After(retryWait(attempt)):
				}
			}
			res, err := ddb.BatchWriteItem(ctx, &dynamodb.BatchWriteItemInput{
				RequestItems: map[string][]types.WriteRequest{table: reqs},
			})
			if err != nil {
				return deleted, err
			}
			left := res.UnprocessedItems[table]
			deleted += len(reqs) - len(left)
			reqs = left
		}
	}
	return deleted, nil
}
