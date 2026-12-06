// Command wipe-all deletes every item in the table: the one-time prod wipe that
// goes with the post-quantum key formats (#408). Those shipped as a breaking
// change with no migration, so the rows written before them are deleted rather
// than converted. Run it from a shell with the operator's own AWS credentials,
// never from a Lambda: the Lambda roles do not (and must not) carry the
// dynamodb:Scan it needs.
//
// It fails safe:
//   - WIPE_DRY_RUN defaults to true and only the exact string "false" turns
//     deletion on, the same convention as cmd/purge and cmd/wipe-v1-keyrows.
//   - CONFIRM_TABLE must equal TABLE_NAME, so the table being wiped is typed
//     twice on the command line, not picked up from ambient state.
//   - It reads the whole table before it deletes anything and stops, deleting
//     nothing, if any partition key has a prefix this app does not write.
//
// It deletes items only. The table, its deletion protection and its
// point-in-time recovery are left alone.
//
// Environment: TABLE_NAME and CONFIRM_TABLE (both required), WIPE_DRY_RUN,
// DYNAMODB_ENDPOINT (local only).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
)

func run(ctx context.Context, getenv func(string) string) (wipeReport, error) {
	table := getenv("TABLE_NAME")
	if table == "" {
		return wipeReport{}, fmt.Errorf("TABLE_NAME is not set")
	}
	if confirm := getenv("CONFIRM_TABLE"); confirm != table {
		return wipeReport{}, fmt.Errorf("CONFIRM_TABLE (%q) must equal TABLE_NAME (%q)", confirm, table)
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return wipeReport{}, fmt.Errorf("load aws config: %w", err)
	}
	var clientOpts []func(*dynamodb.Options)
	if endpoint := getenv("DYNAMODB_ENDPOINT"); endpoint != "" {
		clientOpts = append(clientOpts, func(o *dynamodb.Options) { o.BaseEndpoint = aws.String(endpoint) })
	}
	return wipeAll(ctx, dynamodb.NewFromConfig(cfg, clientOpts...), table, dryRun(getenv))
}

// dryRun is true unless WIPE_DRY_RUN is exactly "false".
func dryRun(getenv func(string) string) bool { return getenv("WIPE_DRY_RUN") != "false" }

func main() {
	report, err := run(context.Background(), os.Getenv)
	out, _ := json.MarshalIndent(report, "", "  ")
	log.Printf("wipe report: %s", out)
	if err != nil {
		log.Fatal(err)
	}
}
