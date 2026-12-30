package classify_test

import (
	"os"
	"testing"

	"github.com/falc0n-researcher/depfuse-oss/internal/testutil/httpcassette"
)

// TestMain replays OSV responses fetched by intel.SeedDemoData from the
// recorded cassette, so tests never depend on live APIs.
func TestMain(m *testing.M) {
	os.Exit(httpcassette.Main(m, nil))
}
